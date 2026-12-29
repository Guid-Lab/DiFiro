//! UI-12. Restrict a preview to one module, never rewrite or subset the plan.
use super::{Form, GetDlgItem, SendMessageW, wide};
use difiro::impact::{CatalogItem, catalog};

pub(super) const MODULE: u16 = 109;
pub(super) const LABEL: u16 = 27;
pub(super) const CHANGE: u16 = 1; // CBN_SELCHANGE
pub(super) const ERROR: &str = "Cannot confirm the module list. Check it with difiro.exe modules.";
const ALL: &str = "All modules from the plan";
const ADD: u32 = 0x143;
const COUNT: u32 = 0x146;
const CURRENT: u32 = 0x147;
const SELECT: u32 = 0x14e;

// For a CBS_DROPDOWNLIST the height passed to Windows includes the popup.
// Geometry and overlap checks only include the collapsed field.
pub(super) fn height(id: u16, h: u16) -> u16 {
    if id == MODULE { 112 } else { h }
}

impl Form {
    pub(super) fn fill_modules(self) -> bool {
        let items = catalog();
        let mut ids = std::collections::BTreeSet::new();
        // SAFETY: local unsorted combo, synchronous string copies during init.
        unsafe {
            let list = GetDlgItem(self.0, MODULE.into());
            !items.is_empty()
                && !list.is_null()
                && std::iter::once(ALL)
                    .chain(items.iter().map(CatalogItem::id))
                    .enumerate()
                    .all(|(i, id)| {
                        !id.is_empty()
                            && !id.contains('\0')
                            && ids.insert(id)
                            && SendMessageW(list, ADD, 0, wide(id).as_ptr() as isize) == i as isize
                    })
                && SendMessageW(list, SELECT, 0, 0) == 0
                && self.selection() == Some(None)
        }
    }

    fn selected(self) -> Option<Option<CatalogItem>> {
        let items = catalog();
        // SAFETY: integer messages to a live child on the UI thread.
        let index = unsafe {
            let list = GetDlgItem(self.0, MODULE.into());
            if list.is_null() || SendMessageW(list, COUNT, 0, 0) != (items.len() + 1) as isize {
                return None;
            }
            usize::try_from(SendMessageW(list, CURRENT, 0, 0)).ok()?
        };
        if index == 0 {
            Some(None)
        } else {
            Some(Some(items.into_iter().nth(index - 1)?))
        }
    }

    // CB_SETCURSEL does not notify the owner. Check again at preview and start.
    pub(super) fn selection(self) -> Option<Option<&'static str>> {
        let id = self.selected()?.map(|m| m.id());
        (self.get(MODULE)? == id.unwrap_or(ALL)).then_some(id)
    }

    pub(super) fn module_changed(self) {
        self.replace(None);
        match self.selected() {
            Some(Some(item)) => self.show(
                "Every plan item must use the selected module.",
                &crate::summary_lines(&item.requirements()),
            ),
            Some(None) => self.show(super::PENDING, ""),
            None => self.show(ERROR, ""),
        };
    }
}

#[cfg(test)]
pub(super) fn exercise(form: Form) {
    use super::{COLLECT, Preview, READY, WM_COMMAND};
    assert_eq!(form.selection(), Some(None));
    let items = catalog();
    // SAFETY: synthetic selections on our dialog with no pointer arguments.
    unsafe {
        let list = GetDlgItem(form.0, MODULE.into());
        for (i, item) in items.iter().enumerate() {
            assert_eq!(SendMessageW(list, SELECT, i + 1, 0), (i + 1) as isize);
            form.handle(
                WM_COMMAND,
                usize::from(MODULE) | (usize::from(CHANGE) << 16),
            );
            assert_eq!(form.selection(), Some(Some(item.id())));
            assert_eq!(
                form.get(super::DETAIL).unwrap(),
                crate::summary_lines(&item.requirements())
            );
        }
        let fields = form.fields().unwrap();
        form.replace(Some(Preview {
            fields,
            reference: "0".repeat(64),
            module: form.selection().unwrap(),
        }));
        assert_eq!(SendMessageW(list, SELECT, 0, 0), 0);
        form.handle(WM_COMMAND, COLLECT.into());
        assert!(READY.take().is_none() && !super::busy());
        assert_eq!(SendMessageW(list, SELECT, usize::MAX, 0), -1);
        assert!(form.selection().is_none());
        form.check();
        assert_eq!(form.get(super::STATUS).as_deref(), Some(ERROR));
        assert_eq!(SendMessageW(list, SELECT, 0, 0), 0);
        form.module_changed();
    }
}

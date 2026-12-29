//! Progress belongs to one worker and never crosses into a different scan.
use std::{
    cell::RefCell,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
};

#[derive(Default)]
pub struct Progress {
    stop: AtomicBool,
    checked: AtomicUsize,
    hits: AtomicUsize,
}

type Observer = Box<dyn Fn(usize, Option<usize>)>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
    static ACTIVE: RefCell<Option<Arc<Progress>>> = const { RefCell::new(None) };
    static OUTPUT: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn scoped<T: 'static, R>(
    key: &'static std::thread::LocalKey<RefCell<Option<T>>>,
    value: T,
    f: impl FnOnce() -> R,
) -> R {
    struct Reset<T: 'static>(
        &'static std::thread::LocalKey<RefCell<Option<T>>>,
        Option<T>,
    );
    impl<T> Drop for Reset<T> {
        fn drop(&mut self) {
            self.0.set(self.1.take());
        }
    }
    let _reset = Reset(key, key.replace(Some(value)));
    f()
}

impl Progress {
    pub fn run<T>(self: &Arc<Self>, f: impl FnOnce() -> T) -> T {
        scoped(&ACTIVE, self.clone(), f)
    }
    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
    }
    pub fn status(&self) -> String {
        let state = if self.stop.load(Relaxed) {
            "Stopping"
        } else {
            "Scanning"
        };
        format!(
            "{state}   |   {} checked   |   {} results",
            self.checked.load(Relaxed),
            self.hits.load(Relaxed)
        )
    }
}

pub(crate) fn excluding<T>(path: &Path, f: impl FnOnce() -> T) -> T {
    scoped(&OUTPUT, super::file::key(path), f)
}

pub(crate) fn excluded(path: &Path) -> bool {
    OUTPUT.with_borrow(|p| p.as_ref().is_some_and(|s| *s == super::file::key(path)))
}

/// Observe counts on the collection worker, independently of live cancellation.
pub fn observe<T>(notice: impl Fn(usize, Option<usize>) + 'static, f: impl FnOnce() -> T) -> T {
    scoped(&OBSERVER, Box::new(notice), f)
}

pub(crate) fn update(checked: usize, hits: usize) -> bool {
    measured(checked, hits, None)
}

pub(crate) fn measured(checked: usize, hits: usize, total: Option<usize>) -> bool {
    OBSERVER.with_borrow(|callback| {
        if let Some(notice) = callback {
            notice(checked, total);
        }
    });
    ACTIVE.with_borrow(|p| {
        p.as_ref().is_some_and(|p| {
            p.checked.store(checked, Relaxed);
            p.hits.store(hits, Relaxed);
            p.stop.load(Relaxed)
        })
    })
}

pub(crate) fn stopped() -> bool {
    ACTIVE.with_borrow(|p| p.as_ref().is_some_and(|p| p.stop.load(Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_and_counts_are_local() {
        let p = Arc::new(Progress::default());
        p.run(|| {
            assert!(!update(7, 2));
            assert!(p.status().contains("7 checked"));
            p.stop();
            assert!(stopped());
        });
        assert!(!stopped());
    }
}

#[cfg(test)]
#[test]
fn a_process_total_stays_with_one_reader() {
    let values = std::rc::Rc::new(RefCell::new(Vec::new()));
    let log = values.clone();
    observe(
        move |n, t| log.borrow_mut().push((n, t)),
        || {
            measured(3, 0, Some(12));
            update(4, 1);
        },
    );
    update(5, 1);
    assert_eq!(*values.borrow(), [(3, Some(12)), (4, None)]);
}

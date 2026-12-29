//! RUN-11. Compares two preserved autostart readings of one kind.
//! Both readings stay as collected. The result is a view rebuilt from the two source.bin files.
//! A missing entry counts as removed only when the later reading finished its answer.
//! Every other absence is "unread" with the reason, never a removal and never "no change".
use super::*;
use crate::clock::Interval;
use std::collections::BTreeMap;

/// Kinds that can be compared: the formats with full names and data and an explicit end of list.
pub(crate) const KINDS: [&str; 5] = [
    machine::MACHINE_FULL,
    profile::PROFILES_FULL,
    startup::STARTUP,
    tasks::TASKS,
    services::SERVICES,
];
const NAME_PREVIEW: usize = 64;
const VALUE_PREVIEW: usize = 128;
/// Characters kept before the first difference when a long value does not fit.
const CONTEXT: usize = 24;
const ROW_BYTES: usize = 64 << 10;
const MAX_GAPS: usize = 24;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Style {
    Text,
    /// Registry text. The usual single terminator is not shown unless it is the difference.
    Terminated,
    Hex,
}
pub(super) enum Value {
    Is(Vec<u8>, Style),
    Unread(String),
    /// The field has no meaning for this entry.
    Absent,
}
impl Value {
    pub(super) fn text(s: &str) -> Self {
        Self::units(&s.encode_utf16().collect::<Vec<_>>())
    }
    pub(super) fn units(units: &[u16]) -> Self {
        Self::Is(
            units.iter().flat_map(|u| u.to_le_bytes()).collect(),
            Style::Text,
        )
    }
    pub(super) fn registry(code: u32, data: &[u8]) -> Self {
        Self::Is(
            data.to_vec(),
            if matches!(code, 1 | 2) {
                Style::Terminated
            } else {
                Style::Hex
            },
        )
    }
}

fn pieces(bytes: &[u8], style: Style, whole: bool) -> Vec<(String, bool)> {
    if style == Style::Hex {
        return bytes.iter().map(|b| (format!("{b:02X} "), false)).collect();
    }
    let (pairs, odd) = bytes.as_chunks::<2>();
    let mut units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    if style == Style::Terminated && !whole && units.last() == Some(&0) {
        units.pop();
    }
    let mut out = wide::pieces(&units);
    out.extend(odd.iter().map(|b| (format!("\\x{{{b:02X}}}"), true)));
    out
}

/// At most `VALUE_PREVIEW` pieces from `start`. Cut ends are marked.
fn window(all: &[(String, bool)], start: usize) -> String {
    if all.is_empty() {
        return "(empty)".into();
    }
    let start = start.min(all.len());
    let end = all.len().min(start + VALUE_PREVIEW);
    let mut out = String::new();
    if start > 0 {
        out.push_str(&format!("[skipped {start}] "));
    }
    out.extend(all[start..end].iter().map(|p| p.0.as_str()));
    if end < all.len() {
        out.push_str(&format!(" [{} more follow]", all.len() - end));
    }
    out
}

pub(super) struct Field {
    pub(super) label: &'static str,
    pub(super) value: Value,
}
pub(super) struct Row {
    pub(super) offset: usize,
    pub(super) sha256: String,
    pub(super) name: Vec<u16>,
    pub(super) fields: Vec<Field>,
    /// The reading holds no arguments of this entry, so they were not compared.
    pub(super) limited: bool,
}
pub(super) struct Scope {
    pub(super) label: String,
    /// Where the scope pointed. Two different places are never one list.
    pub(super) place: Option<Vec<u16>>,
    /// Why a missing entry is not an answer.
    pub(super) gap: Option<String>,
    pub(super) rows: Vec<Row>,
}
pub(crate) struct State {
    pub(super) interval: Option<Interval>,
    /// The account may not see everything, so no absence in this reading is an answer.
    pub(super) view: Option<String>,
    /// The list of scopes itself is not complete.
    pub(super) list_gap: Option<String>,
    pub(super) scopes: Vec<Scope>,
}
impl State {
    /// An item without a checked reading. Nothing is known, so nothing is missing.
    pub(crate) fn unread(reason: String) -> Self {
        Self {
            interval: None,
            view: None,
            list_gap: Some(reason),
            scopes: Vec::new(),
        }
    }
    pub(crate) fn read(kind: &str, raw: &[u8]) -> Result<Self> {
        match kind {
            machine::MACHINE_FULL => machine::readout(raw),
            profile::PROFILES_FULL => profile::readout(raw),
            startup::STARTUP => startup::readout(raw),
            tasks::TASKS => tasks::readout(raw),
            services::SERVICES => services::readout(raw),
            _ => Err(Error::Invalid(
                "This kind of Autostart read has no state comparison".into(),
            )),
        }
    }
    /// Places in Windows ignore case, so the label does too.
    fn scope(&self, label: &str) -> Option<&Scope> {
        let key = label.to_uppercase();
        self.scopes.iter().find(|s| s.label.to_uppercase() == key)
    }
    fn absence<'a>(&'a self, scope: Option<&'a Scope>) -> Option<&'a str> {
        match scope {
            Some(s) => s.gap.as_deref(),
            None => self.list_gap.as_deref(),
        }
        .or(self.view.as_deref())
    }
}

/// A registry entry with its full name and data, not the manifest preview.
pub(super) fn registry_row(raw: &[u8], e: &Entry) -> Row {
    let name_at = e.offset + wide::RECORD;
    let data_at = name_at + 2 * wide::word(raw, e.offset + 16) as usize;
    let end = data_at + wide::word(raw, e.offset + 20) as usize;
    let code = wide::word(raw, e.offset + 12);
    Row {
        offset: e.offset,
        sha256: crate::hash(&raw[e.offset..end]),
        name: units(&raw[name_at..data_at]),
        fields: vec![
            Field {
                label: "Type",
                value: Value::text(&wide::type_name(code)),
            },
            Field {
                label: if matches!(code, 1 | 2) {
                    "Text"
                } else {
                    "Data"
                },
                value: Value::registry(code, &raw[data_at..end]),
            },
        ],
        limited: false,
    }
}
pub(super) fn units(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().copied().map(u16::from_le_bytes).collect()
}
/// A status text of the reading that ends with "luka" is a gap.
pub(super) fn gap(status: &str) -> Option<String> {
    status.contains("· gap").then(|| status.to_owned())
}

/// Windows names ignore case. Characters that grow when folded stay as they are.
fn fold(name: &[u16]) -> Vec<u32> {
    char::decode_utf16(name.iter().copied())
        .map(|c| match c {
            Ok(c) => {
                let mut upper = c.to_uppercase();
                match (upper.next(), upper.next()) {
                    (Some(u), None) => u as u32,
                    _ => c as u32,
                }
            }
            Err(e) => 0x11_0000 + u32::from(e.unpaired_surrogate()),
        })
        .collect()
}

/// Exact names first. A different case matches only when it is unambiguous on both sides.
fn pair(a: &[Row], b: &[Row]) -> Vec<(Option<usize>, Option<usize>)> {
    let exact: BTreeMap<&[u16], usize> = b
        .iter()
        .enumerate()
        .map(|(i, r)| (&r.name[..], i))
        .collect();
    let mut left: Vec<Option<usize>> = a.iter().map(|r| exact.get(&r.name[..]).copied()).collect();
    let mut used = vec![false; b.len()];
    for i in left.iter().flatten() {
        used[*i] = true;
    }
    let group = |rows: &[Row], free: &dyn Fn(usize) -> bool| {
        let mut out: BTreeMap<Vec<u32>, Vec<usize>> = BTreeMap::new();
        for (i, r) in rows.iter().enumerate().filter(|(i, _)| free(*i)) {
            out.entry(fold(&r.name)).or_default().push(i);
        }
        out
    };
    let (ga, gb) = (group(a, &|i| left[i].is_none()), group(b, &|i| !used[i]));
    for (key, from) in ga {
        if let ([i], Some([j])) = (&from[..], gb.get(&key).map(|v| &v[..])) {
            left[*i] = Some(*j);
            used[*j] = true;
        }
    }
    let mut out: Vec<_> = left
        .into_iter()
        .enumerate()
        .map(|(i, j)| (Some(i), j))
        .collect();
    out.extend((0..b.len()).filter(|j| !used[*j]).map(|j| (None, Some(j))));
    out
}

#[derive(Debug, Serialize)]
struct Pointer {
    offset: usize,
    record_sha256: String,
}
#[derive(Debug, Serialize)]
struct FieldChange {
    field: String,
    /// changed, unread or value (an entry known from one side only)
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<String>,
    /// First different character or byte, from 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    differs_from: Option<usize>,
}
#[derive(Debug, Serialize)]
struct Change {
    /// changed, removed, added or unread
    status: &'static str,
    scope: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<Pointer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<Pointer>,
    fields: Vec<FieldChange>,
}
#[derive(Debug, Serialize)]
struct Gap {
    /// before or after
    side: &'static str,
    scope: String,
    reason: String,
}
#[derive(Debug, Serialize)]
pub(crate) struct Side {
    pub(crate) source_id: String,
    pub(crate) folder: String,
    pub(crate) source_sha256: Option<String>,
    pub(crate) interval: Option<Interval>,
}
#[derive(Debug, Serialize)]
pub(crate) struct Comparison {
    schema: &'static str,
    #[serde(skip)]
    label: String,
    kind: String,
    before: Side,
    after: Side,
    /// Station clock only: before, overlap, reversed or unknown.
    order: &'static str,
    changed: usize,
    removed: usize,
    added: usize,
    unread: usize,
    same: usize,
    /// Part of `same` whose arguments are outside the reading.
    same_without_arguments: usize,
    gaps: usize,
    gap_list: Vec<Gap>,
    /// Differences beyond the size limit of this list. The counters above include them.
    omitted: usize,
    rows: Vec<Change>,
}

fn pointer(r: &Row) -> Pointer {
    Pointer {
        offset: r.offset,
        record_sha256: r.sha256.clone(),
    }
}
fn shown_name(name: &[u16]) -> String {
    let all = wide::pieces(name);
    if all.is_empty() {
        return "(default value)".into();
    }
    let shown = wide::show(&all, NAME_PREVIEW);
    if shown.shortened {
        format!("{} [{} more follow]", shown.text, all.len() - NAME_PREVIEW)
    } else {
        shown.text
    }
}
fn single(v: &Value) -> Option<String> {
    match v {
        Value::Is(b, s) => Some(window(&pieces(b, *s, false), 0)),
        Value::Unread(why) => Some(format!("not read · {why}")),
        Value::Absent => None,
    }
}

fn field_change(a: &Field, b: &Field) -> Option<FieldChange> {
    let label = if a.label == b.label {
        a.label.to_string()
    } else {
        format!("{} / {}", a.label, b.label)
    };
    match (&a.value, &b.value) {
        (Value::Absent, _) | (_, Value::Absent) => None,
        (Value::Is(x, sx), Value::Is(y, sy)) => {
            if x == y && sx == sy {
                return None;
            }
            let (mut p, mut q) = (pieces(x, *sx, false), pieces(y, *sy, false));
            if p == q {
                // The same visible text, for example with and without the terminator.
                (p, q) = (pieces(x, *sx, true), pieces(y, *sy, true));
            }
            let at = p.iter().zip(&q).take_while(|(l, r)| l == r).count();
            let start = if p.len().max(q.len()) > VALUE_PREVIEW {
                at.saturating_sub(CONTEXT)
            } else {
                0
            };
            Some(FieldChange {
                field: label,
                status: "changed",
                before: Some(window(&p, start)),
                after: Some(window(&q, start)),
                differs_from: Some(at + 1),
            })
        }
        (x, y) => Some(FieldChange {
            field: label,
            status: "unread",
            before: single(x),
            after: single(y),
            differs_from: None,
        }),
    }
}

impl Comparison {
    pub(crate) fn new(kind: &str, sides: [Side; 2], a: &State, b: &State) -> Result<Self> {
        let [mut before, mut after] = sides;
        let order = match (&a.interval, &b.interval) {
            (Some(x), Some(y)) => x.order(y),
            _ => "unknown",
        };
        before.interval = a.interval.clone();
        after.interval = b.interval.clone();
        let mut out = Self {
            schema: "difiro.run_compare/1",
            label: format!("{} → {}", before.folder, after.folder),
            kind: kind.into(),
            before,
            after,
            order,
            changed: 0,
            removed: 0,
            added: 0,
            unread: 0,
            same: 0,
            same_without_arguments: 0,
            gaps: 0,
            gap_list: Vec::new(),
            omitted: 0,
            rows: Vec::new(),
        };
        for (side, state) in [("before", a), ("after", b)] {
            let all = [
                ("Whole read", &state.view),
                ("Location list", &state.list_gap),
            ]
            .into_iter()
            .filter_map(|(scope, why)| Some((scope, why.as_ref()?)))
            .chain(
                state
                    .scopes
                    .iter()
                    .filter_map(|s| Some((s.label.as_str(), s.gap.as_ref()?))),
            );
            for (scope, reason) in all {
                out.gaps += 1;
                if out.gap_list.len() < MAX_GAPS {
                    out.gap_list.push(Gap {
                        side,
                        scope: scope.into(),
                        reason: reason.clone(),
                    });
                }
            }
        }
        let mut rows = Vec::new();
        let new = b.scopes.iter().filter(|s| a.scope(&s.label).is_none());
        for scope in a.scopes.iter().chain(new) {
            let (sa, sb) = (a.scope(&scope.label), b.scope(&scope.label));
            out.scope(&scope.label, (a, sa), (b, sb), &mut rows);
        }
        let rank = |c: &Change| match c.status {
            "changed" => 0,
            "removed" => 1,
            "added" => 2,
            _ => 3,
        };
        rows.sort_by_key(rank);
        let total = rows.len();
        let mut used = 0;
        for row in rows {
            used += serde_json::to_vec(&row)?.len();
            if used > ROW_BYTES {
                break;
            }
            out.rows.push(row);
        }
        out.omitted = total - out.rows.len();
        Ok(out)
    }

    fn scope(
        &mut self,
        label: &str,
        (a, sa): (&State, Option<&Scope>),
        (b, sb): (&State, Option<&Scope>),
        out: &mut Vec<Change>,
    ) {
        let mut moved = None;
        if let (Some(x), Some(y)) = (
            sa.and_then(|s| s.place.as_ref()),
            sb.and_then(|s| s.place.as_ref()),
        ) && fold(x) != fold(y)
        {
            moved = Some(
                "The startup folder points to a different path; the content of that path is not in the second read",
            );
            let fields = field_change(
                &Field {
                    label: "Folder path",
                    value: Value::units(x),
                },
                &Field {
                    label: "Folder path",
                    value: Value::units(y),
                },
            );
            self.changed += 1;
            out.push(Change {
                status: "changed",
                scope: label.into(),
                name: "(folder location)".into(),
                reason: None,
                before: None,
                after: None,
                fields: fields.into_iter().collect(),
            });
        }
        let (gap_a, gap_b) = (moved.or(a.absence(sa)), moved.or(b.absence(sb)));
        let none: &[Row] = &[];
        let (ra, rb) = (sa.map_or(none, |s| &s.rows), sb.map_or(none, |s| &s.rows));
        // In two different places equal names are two different entries.
        let pairs = if moved.is_some() {
            (0..ra.len())
                .map(|i| (Some(i), None))
                .chain((0..rb.len()).map(|j| (None, Some(j))))
                .collect()
        } else {
            pair(ra, rb)
        };
        for (i, j) in pairs {
            let (x, y) = (i.map(|i| &ra[i]), j.map(|j| &rb[j]));
            let mut change = Change {
                status: "",
                scope: label.into(),
                name: shown_name(&y.or(x).expect("one side").name),
                reason: None,
                before: x.map(pointer),
                after: y.map(pointer),
                fields: Vec::new(),
            };
            match (x, y) {
                (Some(x), Some(y)) => {
                    let name = |r: &Row| Field {
                        label: "Name",
                        value: Value::units(&r.name),
                    };
                    change.fields = std::iter::once((&name(x), &name(y)))
                        .chain(x.fields.iter().zip(&y.fields))
                        .filter_map(|(p, q)| field_change(p, q))
                        .collect();
                    if change.fields.iter().any(|f| f.status == "changed") {
                        change.status = "changed";
                    } else if change.fields.is_empty() {
                        self.same += 1;
                        self.same_without_arguments += usize::from(x.limited || y.limited);
                        continue;
                    } else {
                        change.status = "unread";
                        change.reason = Some(
                            "The entry is in both reads, but some data was not read. It is unknown whether it changed".into(),
                        );
                    }
                }
                (only_a, only_b) => {
                    let row = only_a.or(only_b).expect("one side");
                    let (sure, why, text) = if only_a.is_some() {
                        (
                            "removed",
                            gap_b,
                            "An entry missing from the later state does not prove removal",
                        )
                    } else {
                        ("added", gap_a, "It is unknown whether the entry is new")
                    };
                    change.status = if why.is_some() { "unread" } else { sure };
                    let gone = if only_a.is_some() {
                        sb.is_none()
                    } else {
                        sa.is_none()
                    };
                    change.reason = match why {
                        Some(w) => Some(format!("{text}. Reason: {w}")),
                        None if gone => Some(
                            "In the second state, the full list does not contain this whole location".into(),
                        ),
                        None => None,
                    };
                    change.fields = row
                        .fields
                        .iter()
                        .filter_map(|f| {
                            let shown = Some(single(&f.value)?);
                            let (before, after) = if only_a.is_some() {
                                (shown, None)
                            } else {
                                (None, shown)
                            };
                            Some(FieldChange {
                                field: f.label.into(),
                                status: "value",
                                before,
                                after,
                                differs_from: None,
                            })
                        })
                        .collect();
                }
            }
            match change.status {
                "changed" => self.changed += 1,
                "removed" => self.removed += 1,
                "added" => self.added += 1,
                _ => self.unread += 1,
            }
            out.push(change);
        }
    }

    fn heading(&self) -> String {
        format!(
            "Autostart state comparison · {} · changed {} · removed {} · added {} · not determined due to missing read {} · unchanged in the fields read {}",
            kind_name(&self.kind),
            self.changed,
            self.removed,
            self.added,
            self.unread,
            self.same
        )
    }
    fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.order {
            "before" => (),
            "unknown" => out.push(
                "The order of states was not checked because at least one read has no time.".into(),
            ),
            "reversed" => out.push(
                "According to the computer clock, the state given as earlier is later. Check the order of the items or whether the clock was set back.".into(),
            ),
            _ => out.push("The time ranges of the two reads overlap. The order of states is not determined.".into()),
        }
        if self.before.source_sha256.is_some()
            && self.before.source_sha256 == self.after.source_sha256
        {
            out.push(
                "Both items have an identical source. This is one read, not two states.".into(),
            );
        }
        if self.same_without_arguments > 0 {
            out.push(format!(
                "No comparison of program arguments · {} of {} entries unchanged. The read intentionally omits arguments, so changes to them are not visible.",
                self.same_without_arguments, self.same
            ));
        }
        if self.kind == tasks::TASKS {
            out.push("The task read includes the trigger kind, without times or repetitions. A change of time alone is not visible; the registration date is compared separately.".into());
        }
        if self.removed > 0 && (self.kind == tasks::TASKS || self.kind == services::SERVICES) {
            out.push("Without any error, Windows omits from the list services and tasks whose access rights do not allow them to be checked. A hidden entry looks the same here as a removed one, so confirm a removal in another source, for example the registry.".into());
        }
        if self.gaps > self.gap_list.len() {
            out.push(format!(
                "Read gaps · shown {} of {}.",
                self.gap_list.len(),
                self.gaps
            ));
        }
        if self.omitted > 0 {
            out.push(format!(
                "Difference list shortened · skipped {}. The counts include all.",
                self.omitted
            ));
        }
        out
    }
    /// Both item folders, for a line that starts with a folder name.
    pub(crate) fn folders(&self) -> &str {
        &self.label
    }
    pub(crate) fn summary(&self) -> String {
        let mut out = self.heading();
        for (name, side) in [("Before", &self.before), ("Po", &self.after)] {
            out.push_str(&format!("\n{name} · {}", side.text()));
        }
        for g in &self.gap_list {
            out.push_str(&format!(
                "\nRead gap · {} · {} · {}",
                side_name(g.side),
                g.scope,
                g.reason
            ));
        }
        for n in self.notes() {
            out.push_str(&format!("\nNote · {n}"));
        }
        for c in &self.rows {
            out.push_str(&format!("\n{} · {} · {}", c.label(), c.scope, c.name));
            if let Some(r) = &c.reason {
                out.push_str(&format!(" · {r}"));
            }
            for f in &c.fields {
                out.push_str(&format!("\n    {}", f.label()));
                for (name, value) in [("before", &f.before), ("po", &f.after)] {
                    if let Some(v) = value {
                        out.push_str(&format!("\n        {name} · {v}"));
                    }
                }
            }
        }
        out
    }
    pub(crate) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = format!("<h2>{}</h2><p>", escape(&self.heading()));
        for (name, side) in [("Before", &self.before), ("Po", &self.after)] {
            out.push_str(&format!(
                "{name} · <a href='#{}'>{}</a><br>",
                side.folder,
                escape(&side.text())
            ));
        }
        out.push_str("A removed entry is one that is not in a completed later read of the same location. When the read gave no answer, the entry is not determined. A RunOnce entry also disappears after normal execution. A change does not mean the entry is harmful.</p>");
        for g in &self.gap_list {
            out.push_str(&format!(
                "<p class=warning>Read gap · {} · {} · {}</p>",
                side_name(g.side),
                escape(&g.scope),
                escape(&g.reason)
            ));
        }
        for n in self.notes() {
            out.push_str(&format!("<p class=warning>{}</p>", escape(&n)));
        }
        if self.rows.is_empty() {
            out.push_str("<p>No differences in the fields read.</p>");
            return out;
        }
        out.push_str("<table><thead><tr><th>Result</th><th>Location</th><th>Name</th><th>Before</th><th>After</th></tr></thead><tbody>");
        for c in &self.rows {
            out.push_str(&format!(
                "<tr><td><strong>{}</strong>{}</td><td>{}</td><td>{}</td>",
                c.label(),
                c.reason
                    .as_ref()
                    .map(|r| format!("<br>{}", escape(r)))
                    .unwrap_or_default(),
                escape(&c.scope),
                escape(&c.name)
            ));
            for (pointer, pick) in [
                (
                    &c.before,
                    (|f| &f.before) as fn(&FieldChange) -> &Option<String>,
                ),
                (&c.after, |f| &f.after),
            ] {
                out.push_str("<td>");
                for f in &c.fields {
                    if let Some(v) = pick(f) {
                        out.push_str(&format!(
                            "{}<br><code>{}</code><br>",
                            escape(&f.label()),
                            escape(v)
                        ));
                    }
                }
                match pointer {
                    Some(p) => {
                        out.push_str(&format!("byte {} · SHA-256 {}", p.offset, p.record_sha256))
                    }
                    None if c.fields.iter().all(|f| pick(f).is_none()) => out.push('—'),
                    None => (),
                }
                out.push_str("</td>");
            }
            out.push_str("</tr>");
        }
        out.push_str("</tbody></table>");
        out
    }
}
impl Side {
    fn text(&self) -> String {
        let time = self
            .interval
            .as_ref()
            .map_or_else(|| "no read time".into(), Interval::range);
        let sha = self
            .source_sha256
            .as_ref()
            .map(|h| format!(" · source SHA-256 {h}"))
            .unwrap_or_default();
        format!("{} · {} · {time}{sha}", self.source_id, self.folder)
    }
}
impl Change {
    fn label(&self) -> &'static str {
        match self.status {
            "changed" => "Changed",
            "removed" => "Removed",
            "added" => "Added",
            _ => "Not determined, read missing",
        }
    }
}
impl FieldChange {
    fn label(&self) -> String {
        match (self.status, self.differs_from) {
            ("changed", Some(n)) => format!("{} · change from character {n}", self.field),
            ("unread", _) => format!("{} · not compared", self.field),
            _ => self.field.clone(),
        }
    }
}
fn side_name(side: &str) -> &'static str {
    if side == "before" { "before" } else { "po" }
}
fn kind_name(kind: &str) -> &'static str {
    match kind {
        machine::MACHINE_FULL => "Computer Run and RunOnce",
        profile::PROFILES_FULL => "Profile Run and RunOnce",
        startup::STARTUP => "startup folders",
        tasks::TASKS => "Task Scheduler",
        _ => "services",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const FIRST: u64 = 130_000_000_000_000_000;
    pub(crate) const LATER: u64 = FIRST + 600_000_000;
    type Wpis<'a> = (&'a str, u32, &'a [u8]);

    pub(crate) fn sz(text: &str) -> Vec<u8> {
        let units = text.encode_utf16().chain([0]);
        units.flat_map(u16::to_le_bytes).collect()
    }
    fn head(magic: &[u8], at: u64) -> Vec<u8> {
        let mut raw = magic.to_vec();
        raw.extend(at.to_le_bytes());
        raw.extend((at + 10_000).to_le_bytes());
        raw
    }
    fn records(raw: &mut Vec<u8>, query: [u32; 3], all: &[Wpis]) {
        for (name, code, data) in all {
            let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for v in query
                .into_iter()
                .chain([*code, units.len() as u32 / 2, data.len() as u32])
            {
                raw.extend(v.to_le_bytes());
            }
            raw.extend(units);
            raw.extend(*data);
        }
    }
    /// Run 32, Run 64, RunOnce 32, RunOnce 64: open code, end code, entries.
    pub(crate) fn machine_frame(at: u64, all: [(u32, u32, &[Wpis]); 4]) -> Vec<u8> {
        let mut raw = head(b"DFRN0006", at);
        let queries = [[1, 32], [1, 64], [2, 32], [2, 64]];
        for ([id, view], (open, end, rows)) in queries.into_iter().zip(&all) {
            for v in [id, view, *open, *end, rows.len() as u32] {
                raw.extend(v.to_le_bytes());
            }
        }
        for ([id, view], (_, _, rows)) in queries.into_iter().zip(&all) {
            records(&mut raw, [1, id, view], rows);
        }
        raw
    }
    /// Only Run 64 holds entries.
    pub(crate) fn run64(at: u64, rows: &[Wpis]) -> Vec<u8> {
        machine_frame(at, [(2, 0, &[]), (0, 259, rows), (2, 0, &[]), (2, 0, &[])])
    }
    /// SID, hive open code, Run entries. RunOnce is empty.
    fn profiles_frame(at: u64, list: [u32; 2], all: &[(&str, u32, &[Wpis])]) -> Vec<u8> {
        let mut raw = head(b"DFRN0007", at);
        let n = all.len() as u32;
        for v in [list[0], list[1], n, n] {
            raw.extend(v.to_le_bytes());
        }
        for (sid, hive, rows) in all {
            let mut text: Vec<u8> = sid.encode_utf16().flat_map(u16::to_le_bytes).collect();
            text.resize(128, 0);
            raw.extend(text);
            let end = if *hive == 0 { 259 } else { 0 };
            for v in [*hive, 0, end, rows.len() as u32, 0, end, 0] {
                raw.extend(v.to_le_bytes());
            }
        }
        for (_, _, rows) in all {
            records(&mut raw, [2, 1, 64], rows);
        }
        raw
    }
    pub(crate) fn sides() -> [Side; 2] {
        ["item-0001", "item-0002"].map(|folder| Side {
            source_id: format!("id-{folder}"),
            folder: folder.into(),
            source_sha256: None,
            interval: None,
        })
    }
    pub(crate) fn compare(kind: &str, a: &[u8], b: &[u8]) -> Comparison {
        let read = |raw| State::read(kind, raw).unwrap();
        Comparison::new(kind, sides(), &read(a), &read(b)).unwrap()
    }
    /// changed, removed, added, unread, same
    pub(crate) fn counts(c: &Comparison) -> [usize; 5] {
        [c.changed, c.removed, c.added, c.unread, c.same]
    }
    fn machine(a: &[u8], b: &[u8]) -> Comparison {
        compare(machine::MACHINE_FULL, a, b)
    }

    #[test]
    fn change_removal_and_missing_reading_are_three_answers() {
        let (old, new, same) = (
            sz(r"C:\Lab\atlas.exe /a"),
            sz(r"C:\Lab\atlas.exe /b"),
            sz("same PID"),
        );
        let before: [Wpis; 3] = [
            ("Atlas", 1, &old),
            ("Znika", 1, &same),
            ("Persistent", 2, &same),
        ];
        let after: [Wpis; 3] = [
            ("Atlas", 1, &new),
            ("Persistent", 2, &same),
            ("New", 1, &same),
        ];
        let c = machine(&run64(FIRST, &before), &run64(LATER, &after));
        assert_eq!(counts(&c), [1, 1, 1, 0, 1]);
        assert_eq!((c.order, c.gaps), ("before", 0));
        assert_eq!(
            c.rows.iter().map(|r| r.status).collect::<Vec<_>>(),
            ["changed", "removed", "added"]
        );
        let f = &c.rows[0].fields[..];
        assert_eq!((f.len(), f[0].differs_from), (1, Some(19)));
        assert_eq!(f[0].before.as_deref(), Some(r"C:\Lab\atlas.exe /a"));
        assert_eq!(f[0].after.as_deref(), Some(r"C:\Lab\atlas.exe /b"));
        let text = c.summary();
        assert!(text.contains("changed 1 · removed 1 · added 1 · not determined due to missing read 0 · unchanged in the fields read 1"));
        assert!(text.contains("\nChanged · HKLM Run · 64-bit view · Atlas"));
        assert!(text.contains("\nRemoved · HKLM Run · 64-bit view · Znika"));
        assert!(text.contains("\nAdded · HKLM Run · 64-bit view · New"));
        assert!(!text.contains("Note"));

        // The same entries with an access denied later: nothing is called removed.
        let denied = machine_frame(LATER, [(2, 0, &[]), (5, 0, &[]), (2, 0, &[]), (2, 0, &[])]);
        let c = machine(&run64(FIRST, &before), &denied);
        assert_eq!(counts(&c), [0, 0, 0, 3, 0]);
        let text = c.summary();
        assert!(text.contains("does not prove removal. Reason: Access denied · gap"));
        assert!(text.contains("Read gap · po · HKLM Run · 64-bit view"));
        assert!(!text.contains("\nRemoved"));
        // And denied earlier: nothing is called new.
        let mut early = denied.clone();
        early[8..24].copy_from_slice(&run64(FIRST - 600_000_000, &[])[8..24]);
        let c = machine(&early, &run64(FIRST, &before));
        assert_eq!(counts(&c), [0, 0, 0, 3, 0]);
        assert!(
            c.summary()
                .contains("It is unknown whether the entry is new")
        );
        // A key that does not exist is a complete answer.
        let none = machine_frame(LATER, [(2, 0, &[]); 4]);
        let c = machine(&run64(FIRST, &before), &none);
        assert_eq!(counts(&c), [0, 3, 0, 0, 0]);
    }

    #[test]
    fn interrupted_query_keeps_known_changes_and_hides_no_gap() {
        let (old, new) = (sz("a"), sz("b"));
        let cut = machine_frame(
            LATER,
            [
                (2, 0, &[]),
                (0, 5, &[("Atlas", 1, &new)]),
                (2, 0, &[]),
                (2, 0, &[]),
            ],
        );
        let c = machine(
            &run64(FIRST, &[("Atlas", 1, &old), ("Znika", 1, &old)]),
            &cut,
        );
        assert_eq!(counts(&c), [1, 0, 0, 1, 0]);
    }

    #[test]
    fn names_fold_case_only_without_doubt() {
        let a = sz("a");
        let c = machine(
            &run64(FIRST, &[("ŁÓDŹ", 1, &a)]),
            &run64(LATER, &[("łódź", 1, &a)]),
        );
        assert_eq!(counts(&c), [1, 0, 0, 0, 0]);
        assert_eq!(c.rows[0].fields[0].field, "Name");
        // Two candidates on one side: no guess.
        let c = machine(
            &run64(FIRST, &[("Lab", 1, &a)]),
            &run64(LATER, &[("LAB", 1, &a), ("lab", 1, &a)]),
        );
        assert_eq!(counts(&c), [0, 1, 2, 0, 0]);
    }

    #[test]
    fn hidden_characters_and_types_are_differences() {
        let plain = sz("cmd");
        let one = |code, data: &[u8]| {
            machine(
                &run64(FIRST, &[("X", 1, &plain)]),
                &run64(LATER, &[("X", code, data)]),
            )
        };
        assert_eq!(counts(&one(1, &plain)), [0, 0, 0, 0, 1]);
        // Type only.
        let c = one(2, &plain);
        assert_eq!((c.changed, c.rows[0].fields.len()), (1, 1));
        assert_eq!(c.rows[0].fields[0].field, "Type");
        // Missing terminator and text after NUL are visible.
        let c = one(1, &plain[..6]);
        assert_eq!(c.changed, 1);
        assert_ne!(c.rows[0].fields[0].before, c.rows[0].fields[0].after);
        let c = one(1, &sz("cmd\0ukryte"));
        assert!(
            c.rows[0].fields[0]
                .after
                .as_ref()
                .unwrap()
                .contains("ukryte")
        );
        // Binary data under the same name.
        let c = one(3, &[0xDE, 0xAD]);
        assert!(c.summary().contains("DE AD"));
    }

    #[test]
    fn long_value_shows_the_place_of_the_difference() {
        let long = "x".repeat(900);
        let (a, b) = (sz(&format!("{long}A")), sz(&format!("{long}B")));
        let c = machine(
            &run64(FIRST, &[("X", 1, &a)]),
            &run64(LATER, &[("X", 1, &b)]),
        );
        let f = &c.rows[0].fields[0];
        assert_eq!(f.differs_from, Some(901));
        let (p, q) = (f.before.as_ref().unwrap(), f.after.as_ref().unwrap());
        assert!(p.starts_with("[skipped 876] ") && p.ends_with("xA") && q.ends_with("xB"));
        assert!(f.label().contains("change from character 901"));
    }

    #[test]
    fn order_and_identical_source_are_named() {
        let a = sz("a");
        let raw = run64(FIRST, &[("X", 1, &a)]);
        let later = run64(LATER, &[("X", 1, &a)]);
        assert_eq!(machine(&later, &raw).order, "reversed");
        assert!(
            machine(&later, &raw)
                .summary()
                .contains("clock was set back")
        );
        assert_eq!(machine(&raw, &raw).order, "overlap");
        let mut same = sides();
        for s in &mut same {
            s.source_sha256 = Some(crate::hash(&raw));
        }
        let state = || State::read(machine::MACHINE_FULL, &raw).unwrap();
        let c = Comparison::new(machine::MACHINE_FULL, same, &state(), &state()).unwrap();
        assert!(c.summary().contains("This is one read, not two states"));
    }

    #[test]
    fn failed_item_answers_nothing() {
        let a = sz("a");
        let known = State::read(machine::MACHINE_FULL, &run64(FIRST, &[("X", 1, &a)])).unwrap();
        let lost = State::unread("Item ended with an error · gap".into());
        let c = Comparison::new(machine::MACHINE_FULL, sides(), &known, &lost).unwrap();
        assert_eq!((counts(&c), c.order), ([0, 0, 0, 1, 0], "unknown"));
        let c = Comparison::new(machine::MACHINE_FULL, sides(), &lost, &known).unwrap();
        assert_eq!(counts(&c), [0, 0, 0, 1, 0]);
        assert!(c.html().contains("Item ended with an error"));
    }

    #[test]
    fn unloaded_profile_is_not_an_empty_profile() {
        let a = sz("a");
        let rows: [Wpis; 1] = [("X", 1, &a)];
        let (one, two) = ("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002");
        let before = profiles_frame(FIRST, [0, 259], &[(one, 0, &rows), (two, 0, &rows)]);
        let kind = profile::PROFILES_FULL;
        let unloaded = profiles_frame(LATER, [0, 259], &[(one, 0, &rows), (two, 2, &[])]);
        let c = compare(kind, &before, &unloaded);
        assert_eq!(counts(&c), [0, 0, 0, 1, 1]);
        assert!(c.summary().contains("Profile not loaded · gap"));
        // Gone from a complete list, then from an interrupted one.
        let gone = profiles_frame(LATER, [0, 259], &[(one, 0, &rows)]);
        let c = compare(kind, &before, &gone);
        assert_eq!(counts(&c), [0, 1, 0, 0, 1]);
        assert!(c.summary().contains("does not contain this whole location"));
        let cut = profiles_frame(LATER, [0, 5], &[(one, 0, &rows)]);
        assert_eq!(counts(&compare(kind, &before, &cut)), [0, 0, 0, 1, 1]);
    }

    #[test]
    fn many_differences_keep_the_counters() {
        let state = |count: usize| State {
            interval: None,
            view: None,
            list_gap: None,
            scopes: vec![Scope {
                label: "Services".into(),
                place: None,
                gap: None,
                rows: (0..count)
                    .map(|i| Row {
                        offset: i,
                        sha256: crate::hash(&i.to_le_bytes()),
                        name: format!("Wpis {i:04}").encode_utf16().collect(),
                        fields: vec![Field {
                            label: "Program",
                            value: Value::text(&"w".repeat(120)),
                        }],
                        limited: false,
                    })
                    .collect(),
            }],
        };
        let c = Comparison::new(services::SERVICES, sides(), &state(900), &state(0)).unwrap();
        assert_eq!(c.removed, 900);
        assert!(c.omitted > 0 && c.rows.len() + c.omitted == 900);
        assert!(c.summary().contains("The counts include all"));
    }

    #[test]
    fn html_escapes_collected_text() {
        let (a, b) = (sz("<script>x</script>"), sz("<b>y"));
        let c = machine(
            &run64(FIRST, &[("<i>N", 1, &a)]),
            &run64(LATER, &[("<i>N", 1, &b)]),
        );
        let html = c.html();
        assert!(html.contains("&lt;script&gt;") && html.contains("&lt;i&gt;N"));
        assert!(!html.contains("<script>") && !html.contains("<i>N"));
        assert!(State::read("inny", &[]).is_err());
    }
}

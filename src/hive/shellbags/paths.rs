//! SB-06. Reconstruct labels only, never pass evidence to a path API.
//! See Microsoft "Naming Files, Paths, and Namespaces" and the This PC
//! identifier from [MS-SHLLINK] section 3 used in lnk/idlist.rs.
use super::tree::{Entry, Node};
use serde::Serialize;
use std::{collections::HashMap, fmt::Write};

// Limit expansion when many leaves share a long prefix.
const MAX_TEXT: usize = 4 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 4096;

#[derive(Debug, Serialize)]
pub struct Trace {
    // Reference to the entry that led to this key, within the same source.
    pub parent: Option<Origin>,
    #[serde(flatten)]
    pub path: Label,
}

#[derive(Debug, Serialize, Clone, Copy)]
pub struct Origin {
    pub key_offset: u32,
    pub index: u32,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Label {
    Computer,
    Absolute {
        absolute: String,
    },
    Partial {
        gap: Origin,
        reason: &'static str,
        suffix: String,
    },
}

fn component(name: &str) -> bool {
    if name.is_empty()
        || name.ends_with([' ', '.'])
        || name.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
    {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "AUX" | "CON" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| {
            matches!(
                s,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

fn extend(prefix: &str, name: &str, left: &mut usize) -> Result<String, &'static str> {
    let sep = if prefix.is_empty() || prefix.ends_with('\\') {
        ""
    } else {
        "\\"
    };
    let n = prefix.len() + sep.len() + name.len();
    if n > MAX_PATH_BYTES || n > *left {
        return Err("path_limit");
    }
    *left -= n;
    Ok(format!("{prefix}{sep}{name}"))
}

fn derive(
    e: &Entry,
    parent: Option<&Label>,
    known: bool,
    here: Origin,
    left: &mut usize,
) -> Result<Label, &'static str> {
    if !known {
        return Err("uncertain_key");
    }
    if let Some(&issue) = e.issues.first() {
        return Err(issue);
    }
    let [v] = e.values.as_slice() else {
        return Err("uncertain_value");
    };
    let item = v
        .shell_item
        .as_ref()
        .ok_or(v.issue.unwrap_or("missing_item"))?;
    if let Some(issue) = item.issue {
        return Err(issue);
    }
    match item.kind {
        "root_folder"
            if parent.is_none()
                && item.folder_id.as_deref() == Some("20D04FE0-3AEA-1069-A2D8-08002B30309D") =>
        {
            Ok(Label::Computer)
        }
        "volume" => {
            if !matches!(parent, None | Some(Label::Computer)) {
                return Err("unexpected_volume");
            }
            let drive = item.name.as_deref().unwrap_or("");
            if !matches!(drive.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\']) {
                return Err("unknown_drive");
            }
            Ok(Label::Absolute {
                absolute: extend("", drive, left)?,
            })
        }
        "directory" => {
            let name = item.name.as_deref().unwrap_or("");
            if !component(name) {
                return Err("unsafe_component");
            }
            match parent {
                Some(Label::Absolute { absolute }) => Ok(Label::Absolute {
                    absolute: extend(absolute, name, left)?,
                }),
                Some(Label::Partial {
                    gap,
                    reason,
                    suffix,
                }) => Ok(Label::Partial {
                    gap: *gap,
                    reason,
                    suffix: extend(suffix, name, left)?,
                }),
                _ => Ok(Label::Partial {
                    gap: here,
                    reason: "missing_volume",
                    suffix: extend("", name, left)?,
                }),
            }
        }
        _ => Err("unknown_root"),
    }
}

pub(super) fn resolve(nodes: &mut [Node]) -> bool {
    let mut left = MAX_TEXT;
    let mut complete = true;
    // SB-03 emits parents before children. Store references by position,
    // never copy prefixes into a queue or associate by MRU number alone.
    let mut incoming = HashMap::<u32, (usize, usize)>::new();
    for i in 0..nodes.len() {
        let (previous, rest) = nodes.split_at_mut(i);
        let n = &mut rest[0];
        let key_offset = n.order.key_offset;
        let parent = incoming.remove(&key_offset).and_then(|(p, j)| {
            let ancestor = &previous[p];
            let entry = &ancestor.entries[j];
            (Some(ancestor.order.key_offset) == n.parent_offset).then_some((
                Origin {
                    key_offset: ancestor.order.key_offset,
                    index: entry.index,
                },
                &entry.path.as_ref()?.path,
            ))
        });
        let known =
            n.order.state == "complete" && n.issues.is_empty() && (i == 0 || parent.is_some());
        for (j, e) in n.entries.iter_mut().enumerate() {
            let here = Origin {
                key_offset,
                index: e.index,
            };
            let path =
                derive(e, parent.map(|v| v.1), known, here, &mut left).unwrap_or_else(|reason| {
                    Label::Partial {
                        gap: here,
                        reason,
                        suffix: String::new(),
                    }
                });
            complete &= !matches!(path, Label::Partial { .. });
            e.path = Some(Trace {
                parent: parent.map(|v| v.0),
                path,
            });
            for &child in &e.child_offsets {
                incoming.insert(child, (i, j));
            }
        }
    }
    complete
}

impl Trace {
    pub(super) fn describe(&self, out: &mut String) {
        match &self.path {
            Label::Computer => out.push_str("  This PC · virtual folder\r\n"),
            Label::Absolute { absolute } => {
                let _ = write!(out, "  Reconstructed path · {absolute}\r\n");
            }
            Label::Partial {
                gap,
                reason,
                suffix,
            } => {
                let _ = write!(
                    out,
                    "  Gap · nk {} · index {} · {reason} · fragment: {}\r\n",
                    gap.key_offset,
                    gap.index,
                    if suffix.is_empty() { "none" } else { suffix }
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_ambiguous_names_and_bound_prefix_expansion() {
        for name in [
            "..", "x.", "y ", "A:B", "A\\B", "C/D", "x?", "com1.txt", "LPT²", "NUL .x",
        ] {
            assert!(!component(name), "{name}");
        }
        assert!(component("Com10"));
        let mut left = 5;
        assert_eq!(extend("Q:\\", "ab", &mut left).unwrap(), "Q:\\ab");
        assert_eq!(extend("", "a", &mut left), Err("path_limit"));
        let mut enough = MAX_TEXT;
        assert_eq!(
            extend(&"a".repeat(MAX_PATH_BYTES), "b", &mut enough),
            Err("path_limit")
        );
    }
}

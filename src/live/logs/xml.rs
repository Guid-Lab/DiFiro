//! XML of an event as Windows renders it, into the tree that the readers of
//! log files use.
use crate::evtx::binxml::{Element, Node, to_xml};
use crate::pshist::redact::RedactSet;
use quick_xml::{Reader, escape::resolve_xml_entity, events::Event};

pub const WITHHELD: &str = "Withheld, may hold a secret";
pub const COMMAND: &str = "Withheld, command line";

/// Root element with names without prefixes.
pub fn parse(xml: &str) -> Result<Element, String> {
    let mut reader = Reader::from_str(xml);
    let mut open: Vec<Element> = vec![Element::default()];
    loop {
        let event = reader.read_event().map_err(|e| e.to_string())?;
        let (start, closed) = match event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(_) => {
                let done = open.pop().ok_or("unbalanced XML")?;
                let parent = open.last_mut().ok_or("unbalanced XML")?;
                parent.children.push(Node::Element(done));
                continue;
            }
            Event::Text(t) => {
                add(&mut open, &String::from_utf8_lossy(&t.into_inner()));
                continue;
            }
            Event::CData(t) => {
                add(&mut open, &String::from_utf8_lossy(&t.into_inner()));
                continue;
            }
            Event::GeneralRef(entity) => {
                let text = if entity.is_char_ref() {
                    let c = entity.resolve_char_ref().map_err(|e| e.to_string())?;
                    c.map(String::from).unwrap_or_default()
                } else {
                    let name = String::from_utf8_lossy(&entity).into_owned();
                    resolve_xml_entity(&name).unwrap_or_default().to_owned()
                };
                add(&mut open, &text);
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };
        let mut element = Element {
            name: String::from_utf8_lossy(start.local_name().as_ref()).into_owned(),
            ..Element::default()
        };
        for a in start.attributes() {
            let a = a.map_err(|e| e.to_string())?;
            let value = a
                .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())
                .map_err(|e| e.to_string())?;
            let name = String::from_utf8_lossy(a.key.as_ref()).into_owned();
            element.attributes.push((name, value.into_owned()));
        }
        if closed {
            let parent = open.last_mut().ok_or("unbalanced XML")?;
            parent.children.push(Node::Element(element));
        } else {
            open.push(element);
        }
    }
    let mut top = open.pop().ok_or("unbalanced XML")?;
    if !open.is_empty() {
        return Err("unbalanced XML".into());
    }
    top.children
        .iter_mut()
        .find_map(|n| match n {
            Node::Element(e) => Some(std::mem::take(e)),
            _ => None,
        })
        .ok_or_else(|| "no element".into())
}

fn add(open: &mut [Element], text: &str) {
    let Some(e) = open.last_mut() else { return };
    match e.children.last_mut() {
        Some(Node::Text(t)) => t.push_str(text),
        _ => e.children.push(Node::Text(text.into())),
    }
}

/// Text to show in place of a value, when the value stays hidden.
pub fn hidden(name: &str, value: &str, set: &RedactSet) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    if value.is_empty() {
        None
    } else if name.contains("commandline") {
        Some(COMMAND)
    } else if name.contains("password") || set.hit(value).is_some() {
        Some(WITHHELD)
    } else {
        None
    }
}

/// Replaces the hidden values in the tree.
pub fn withhold(e: &mut Element, set: &RedactSet) {
    let name = e.attribute("Name").unwrap_or(&e.name).to_owned();
    for (key, value) in &mut e.attributes {
        if key != "Name"
            && let Some(text) = hidden(key, value, set)
        {
            *value = text.into();
        }
    }
    let system = e.name == "System";
    for n in &mut e.children {
        match n {
            Node::Text(t) => {
                if let Some(text) = hidden(&name, t, set) {
                    *t = text.into();
                }
            }
            Node::Element(child) if !system => withhold(child, set),
            _ => {}
        }
    }
}

/// Lines of the XML with two spaces for every level.
pub fn lines(root: &Element) -> Vec<String> {
    let mut out = Vec::new();
    write(root, 0, &mut out);
    out
}

fn write(e: &Element, depth: usize, out: &mut Vec<String>) {
    let pad = "  ".repeat(depth);
    let nested = e.children.iter().any(|n| matches!(n, Node::Element(_)));
    if !nested {
        let text = to_xml(&[Node::Element(e.clone())]);
        for (i, line) in text.lines().enumerate() {
            out.push(if i == 0 {
                format!("{pad}{line}")
            } else {
                line.to_owned()
            });
        }
        return;
    }
    let bare = Element {
        children: Vec::new(),
        ..e.clone()
    };
    let start = to_xml(&[Node::Element(bare)]);
    out.push(format!("{pad}{}>", start.trim_end_matches("/>")));
    for n in &e.children {
        match n {
            Node::Element(child) => write(child, depth + 1, out),
            Node::Text(t) if t.trim().is_empty() => {}
            other => out.push(format!("{pad}  {}", to_xml(std::slice::from_ref(other)))),
        }
    }
    out.push(format!("{pad}</{}>", e.name));
}

/// Names and values of the event data, also of a provider's own element.
pub fn data(root: &Element) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for n in &root.children {
        let Node::Element(e) = n else { continue };
        if e.name != "System" {
            leaves(e, &mut out);
        }
    }
    out
}

fn leaves(e: &Element, out: &mut Vec<(String, String)>) {
    let mut nested = false;
    for n in &e.children {
        if let Node::Element(child) = n {
            nested = true;
            leaves(child, out);
        }
    }
    let container = matches!(e.name.as_str(), "EventData" | "UserData");
    if !(nested || container && e.children.is_empty()) {
        let name = e.attribute("Name").unwrap_or(&e.name);
        out.push((name.to_owned(), e.text()));
    }
}

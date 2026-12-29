//! Named values of a small XML file, from texts and from attributes.
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

/// Elements that only build lists and records.
const FRAMES: [&str; 8] = [
    "Seq",
    "Bag",
    "Alt",
    "li",
    "RDF",
    "Description",
    "xmpmeta",
    "xpacket",
];

fn attributes(e: &BytesStart, mut each: impl FnMut(&str, &str)) {
    for a in e.attributes().flatten() {
        let name = String::from_utf8_lossy(a.key.as_ref()).into_owned();
        let value = String::from_utf8_lossy(&a.value).into_owned();
        let value = quick_xml::escape::unescape(&value).map_or(value.clone(), |v| v.into_owned());
        each(&name, &value);
    }
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Calls `each` with the element name and its attributes or text.
/// Attributes come as "element" and "name=value" in `attribute`.
pub struct Item<'a> {
    pub element: &'a str,
    pub attribute: Option<&'a str>,
    pub value: &'a str,
}

/// Reads all values. The name of a list item is the name of its list.
pub fn read(xml: &[u8], mut each: impl FnMut(Item)) -> Result<(), String> {
    let text = String::from_utf8_lossy(xml);
    let mut reader = Reader::from_str(&text);
    let mut path: Vec<String> = Vec::new();
    let mut value = String::new();
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                if path.len() == 100 {
                    return Err("too many levels".into());
                }
                value.clear();
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                attributes(&e, |a, v| {
                    each(Item {
                        element: local(&name),
                        attribute: Some(a),
                        value: v,
                    })
                });
                path.push(name);
            }
            Event::Empty(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                attributes(&e, |a, v| {
                    each(Item {
                        element: local(&name),
                        attribute: Some(a),
                        value: v,
                    })
                });
            }
            Event::Text(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::CData(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::GeneralRef(entity) => {
                if let Ok(Some(c)) = entity.resolve_char_ref() {
                    value.push(c);
                } else {
                    let name = String::from_utf8_lossy(&entity).into_owned();
                    value.push_str(quick_xml::escape::resolve_xml_entity(&name).unwrap_or(""));
                }
            }
            Event::End(_) => {
                let named = path
                    .iter()
                    .rev()
                    .map(|n| local(n))
                    .find(|n| !FRAMES.contains(n));
                if let Some(element) = named.filter(|_| !value.trim().is_empty()) {
                    each(Item {
                        element,
                        attribute: None,
                        value: value.trim(),
                    });
                }
                path.pop();
                value.clear();
            }
            Event::Eof if path.is_empty() => return Ok(()),
            Event::Eof => return Err("the XML is cut".into()),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_take_the_name_of_their_element() {
        let xml = br#"<?xml version="1.0"?><x:xmpmeta><rdf:RDF><rdf:Description xmp:CreatorTool="A &amp; B">
            <dc:creator><rdf:Seq><rdf:li>Lab &#x142;</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>"#;
        let mut out = Vec::new();
        read(xml, |i| {
            out.push(format!("{}|{:?}|{}", i.element, i.attribute, i.value))
        })
        .unwrap();
        assert_eq!(
            out,
            [
                "Description|Some(\"xmp:CreatorTool\")|A & B",
                "creator|None|Lab ł"
            ]
        );
        assert!(read(b"<a><b>", |_| ()).is_err());
    }
}

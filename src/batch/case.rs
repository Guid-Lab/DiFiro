//! DiFiro's bounded CASE/UCO 1.4.0 projection. Only reviewed sessions enter here.
//! The JSON-LD context is local. No input string is used as a term or an IRI.
use super::Session;
use crate::Result;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

// RFC 9562 §5.5, URL namespace. This suffix only identifies a node.
// Keep the full SHA-256 in the IRI and use SHA-256 for all integrity checks.
pub(super) fn iri(key: &str) -> String {
    const URL: u128 = 0x6ba7b811_9dad_11d1_80b4_00c04fd430c8;
    let mut bytes = Sha1::new()
        .chain_update(URL.to_be_bytes())
        .chain_update(key.as_bytes())
        .finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{bytes:x}");
    format!(
        "{key}:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

pub(super) const OPERATION: &str = "session_case_1.4.0/1";

fn reference(id: &str) -> Value {
    json!({"@id":iri(id)})
}

fn file(id: &str, path: &str, sha: &str, size: Option<usize>) -> Value {
    let mut content = json!({
        "@id":iri(&format!("{id}:content")),"@type":"obs:ContentDataFacet",
        "obs:hash":{
            "@id":iri(&format!("{id}:sha256")),"@type":"types:Hash",
            "types:hashMethod":"SHA256",
            "types:hashValue":{"@type":"xsd:hexBinary","@value":sha}
        }
    });
    if let Some(size) = size {
        content["obs:sizeInBytes"] = json!(size);
    }
    json!({
        "@id":iri(id),"@type":"obs:File","core:name":path,
        "core:hasFacet":[{"@id":iri(&format!("{id}:path")),"@type":"obs:FileFacet","obs:filePath":path},content]
    })
}

pub(super) fn base(r: &Session) -> String {
    format!("urn:example:difiro:{}:", r.manifest_sha256)
}

pub(super) fn render(r: &Session) -> Result<String> {
    let base = base(r);
    let batch = format!("{base}batch");
    let index = format!("{base}index");
    let session = format!("{base}session");
    let mut graph = vec![
        json!({
            "@id":iri(&format!("{base}case")),"@type":"case:Investigation",
            "core:name":r.index.case_id,"core:object":reference(&session)
        }),
        file(&batch, "batch.json", &r.index.plan_sha256, None),
        file(&index, "index.json", &r.manifest_sha256, None),
    ];
    let mut members = vec![reference(&batch), reference(&index)];
    for (row, obs) in r.index.items.iter().zip(&r.observations) {
        let item = format!("{base}{}", row.folder);
        let action = format!("{item}:action");
        let record = format!("{item}:record");
        // A plan entry describes only an intended source. It does not assert
        // that this source was found, nor that its original bytes were known.
        graph.push(json!({
            "@id":iri(&item),"@type":"core:Annotation","core:object":reference(&batch),
            "core:name":row.id,
            "core:statement":format!("Declared source: {}",obs.source.name),
            "core:tag":["declared_only",row.profile,obs.state]
        }));
        members.push(reference(&item));
        if obs.state == "not_started" {
            continue;
        }
        let mut results = Vec::new();
        let mut inputs = vec![reference(&item)];
        for stored in &row.files {
            let id = format!("{item}:{}", stored.name);
            let path = format!("{}/{}", row.folder, stored.name);
            graph.push(file(&id, &path, &stored.sha256, Some(stored.bytes)));
            if stored.name == "plan.json" {
                inputs.push(reference(&id));
            } else {
                results.push(reference(&id));
            }
        }
        graph.push(json!({
            "@id":iri(&record),"@type":"case:ProvenanceRecord",
            "core:name":row.folder,"core:tag":[obs.state],"core:object":results
        }));
        results.push(reference(&record));
        graph.push(json!({
            "@id":iri(&action),"@type":"case:InvestigativeAction",
            "core:name":"DiFiro collection attempt","core:tag":[row.profile,obs.state],
            "action:object":inputs,"action:result":results,
            "action:actionStatus":if row.error.is_some() {"Error"} else {"Complete/Finish"}
        }));
        members.push(reference(&action));
    }
    graph.push(json!({
        "@id":iri(&session),"@type":"core:ContextualCompilation",
        "core:name":r.index.session,"core:object":members,
        "core:tag":[OPERATION,r.scope,"identity_unconfirmed","local_clock_unconfirmed"],
        "core:description":"Synthetic data. Consult the receipt for scope, missing items and limitations."
    }));
    Ok(serde_json::to_string_pretty(&json!({
        "@context":{
            "case":"https://ontology.caseontology.org/case/investigation/",
            "core":"https://ontology.unifiedcyberontology.org/uco/core/",
            "action":"https://ontology.unifiedcyberontology.org/uco/action/",
            "obs":"https://ontology.unifiedcyberontology.org/uco/observable/",
            "types":"https://ontology.unifiedcyberontology.org/uco/types/",
            "xsd":"http://www.w3.org/2001/XMLSchema#"
        },
        "@graph":graph
    }))?)
}

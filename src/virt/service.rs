//! A narrow first record of a local SCM observation. Derive the state on replay.
use super::*;

pub(super) const HEADER: &str = "difiro.virt-service/1";
#[derive(Serialize, Debug)]
pub(super) struct Observation {
    #[serde(flatten)]
    pub(super) origin: Origin,
    pub(super) manager_code: u32,
    pub(super) service_code: Option<u32>,
    pub(super) name: &'static str,
}

pub(super) fn decode(
    text: &str,
    scope: &Source,
    rows: &mut [Row],
) -> Result<(String, Observation)> {
    let mut lines = text.lines();
    let (account, origin) = provenance(&mut lines, HEADER, scope, 317)?;
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let ["service", "hyper-v", "vmms", manager, service] = fields[..] else {
        return Err(invalid());
    };
    ensure(lines.next().is_none(), "Excess service read data")?;
    let manager_code = number(manager)?;
    let service_code = match service {
        "-" => None,
        s => Some(number(s)?),
    };
    let row = rows
        .iter_mut()
        .find(|r| r.kind == "service" && r.signal == "hyper-v")
        .ok_or_else(invalid)?;
    row.source_line = Some(3);
    row.state = match (manager_code, service_code) {
        (0, Some(0)) => "present",
        (0, Some(1060)) => "absent",
        (0, Some(5)) | (5, None) => "denied",
        (0, None) | (1.., Some(_)) => return Err(invalid()),
        _ => "partial",
    }
    .into();
    Ok((
        account,
        Observation {
            origin,
            manager_code,
            service_code,
            name: "vmms",
        },
    ))
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Inventory> {
    use difiro_disk_space::service;
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    let (_, rows) = parse_scope(&scope)?;
    ensure(
        rows.iter()
            .any(|r| r.kind == "service" && r.signal == "hyper-v"),
        "Service out of scope",
    )?;
    capture(path, scope, HEADER, || {
        let (manager, service) = service::vmms_registration()?;
        let code = service.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        Ok(format!("service\thyper-v\tvmms\t{manager}\t{code}\n"))
    })
}

#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str) -> Result<Inventory> {
    Err(Error::Invalid("Acquisition requires Windows".into()))
}

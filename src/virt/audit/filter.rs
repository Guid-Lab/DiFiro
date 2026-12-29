//! Microsoft Security 5156/5157, version 1 XML examples only.
//! The PID representation differs between prose and XML. Never use it to
//! identify an application or guest. Only check the example's digit syntax.
use super::*;

pub(super) const ROLES: [&str; 2] = ["filter_permitted", "filter_blocked"];

fn decimal<T: std::str::FromStr + ToString>(s: &str) -> std::result::Result<T, &'static str> {
    s.parse::<T>()
        .ok()
        .filter(|v| v.to_string() == s)
        .ok_or(GAP)
}

pub(super) fn decision(
    system: &Element,
    data: &Element,
    event: u16,
) -> std::result::Result<(&'static str, Detail), &'static str> {
    let label = match (event, outcome(system, event)?) {
        (5156, "success") => ROLES[0],
        (5157, "denied") => ROLES[1],
        (_, "unknown") => return Err("outcome_missing"),
        _ => return Err("outcome_conflict"),
    };
    let fields = named(data)?;
    let value = |k: &str| fields.get(k).and_then(|e| scalar(e)).ok_or(GAP);
    decimal::<u32>(value("ProcessID")?)?;
    value("Application")?;
    for key in ["Direction", "LayerName"] {
        decimal::<u32>(value(key)?.strip_prefix("%%").ok_or(GAP)?)?;
    }
    let src = value("SourceAddress")?
        .parse::<std::net::IpAddr>()
        .map_err(|_| GAP)?;
    let dst = value("DestAddress")?
        .parse::<std::net::IpAddr>()
        .map_err(|_| GAP)?;
    if src.is_ipv4() != dst.is_ipv4() {
        return Err(GAP);
    }
    for key in ["SourcePort", "DestPort"] {
        decimal::<u16>(value(key)?)?;
    }
    decimal::<u64>(value("FilterRTID")?)?;
    decimal::<u16>(value("LayerRTID")?)?;
    let protocol = decimal::<u8>(value("Protocol")?)?;
    if !matches!(protocol, 6 | 17) {
        return Err("other_protocol");
    }
    Ok((
        label,
        Detail::Filter {
            event_id: event,
            event_version: 1,
            protocol,
        },
    ))
}

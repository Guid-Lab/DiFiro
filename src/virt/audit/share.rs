//! VIRT-09. Microsoft Security 5140 v1, 5145 v0, 4663 v1 (File only).
//! Inspect only an operator-supplied slice. Never infer a transfer or a VM.
use super::*;

pub(super) const ROLES: [&str; 3] = [
    "first_share_attempt",
    "share_access_check",
    "object_right_used",
];
pub(super) fn access(
    system: &Element,
    data: &Element,
    event: u16,
) -> std::result::Result<(&'static str, Detail), &'static str> {
    let fields = named(data)?;
    let value = |k: &str| fields.get(k).and_then(|e| scalar(e)).ok_or(GAP);
    if value("ObjectType")? != "File" {
        return Err("other_object");
    }
    hex(value("SubjectLogonId")?).ok_or(GAP)?;
    let access_mask = hex(value("AccessMask")?)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v != 0)
        .ok_or(GAP)?;
    let role = match event {
        5140 | 5145 => {
            value("ShareName")?;
            value("ShareLocalPath")?;
            if event == 5145 {
                value("RelativeTargetName")?;
                value("AccessReason")?;
                ROLES[1]
            } else {
                ROLES[0]
            }
        }
        4663 => {
            value("ObjectName")?;
            hex(value("HandleId")?).ok_or(GAP)?;
            ROLES[2]
        }
        _ => return Err("other_event"),
    };
    Ok((
        role,
        Detail::Access {
            event_id: event,
            event_version: u8::from(event != 5145),
            access_mask,
            outcome: outcome(system, event)?,
        },
    ))
}

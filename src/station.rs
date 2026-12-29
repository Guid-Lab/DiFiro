//! UI-16. The computer that runs DiFiro now, for the start screen and the
//! console. A saved session carries its own origin and never takes it from here.
use crate::rights::Rights;
use serde::Serialize;

pub const SCHEMA: &str = "difiro.station/1";
pub const UNKNOWN: &str = "Not determined";

#[derive(Debug, PartialEq, Serialize)]
pub struct Station {
    pub schema: &'static str,
    /// DNS host name without the domain. `UNKNOWN` when Windows gave none.
    pub name: String,
    pub rights: &'static str,
    pub version: &'static str,
}

// A host name is shown in one line of a window. Control characters would
// break it, so they are dropped. An empty rest is an unknown name.
fn shown(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    if name.trim().is_empty() {
        UNKNOWN.into()
    } else {
        name
    }
}

impl Station {
    pub fn current() -> Self {
        #[cfg(windows)]
        let name =
            difiro_disk_space::computer_name().map_or_else(|_| UNKNOWN.into(), |n| shown(&n));
        #[cfg(not(windows))]
        let name = shown("");
        Self {
            schema: SCHEMA,
            name,
            rights: Rights::current().detail(),
            version: crate::VERSION,
        }
    }

    /// One line for the start screen.
    pub fn line(&self) -> String {
        format!(
            "This computer: {}   ·   Current privileges: {}",
            self.name, self.rights
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_stay_in_one_line() {
        assert_eq!(shown("LAB-WS07"), "LAB-WS07");
        assert_eq!(shown("LAB\r\n-WS\u{7}07"), "LAB-WS07");
        for empty in ["", " ", "\r\n", "\0"] {
            assert_eq!(shown(empty), UNKNOWN);
        }
    }

    #[test]
    fn station_reports_this_computer() {
        crate::rights::NEXT.set(Some(Rights::Standard));
        let station = Station::current();
        assert_eq!(
            (station.schema, station.version, station.rights),
            (SCHEMA, crate::VERSION, "No administrator rights")
        );
        assert!(!station.name.is_empty() && !station.name.chars().any(char::is_control));
        assert_eq!(
            station.line(),
            format!(
                "This computer: {}   ·   Current privileges: No administrator rights",
                station.name
            )
        );
        // Windows sets COMPUTERNAME to the NetBIOS name: the same name in
        // upper case, cut at 15 characters.
        #[cfg(windows)]
        {
            let netbios = std::env::var("COMPUTERNAME").unwrap();
            let head: String = station.name.chars().take(15).collect();
            assert!(head.eq_ignore_ascii_case(&netbios), "{head} {netbios}");
        }
        #[cfg(not(windows))]
        assert_eq!(station.name, UNKNOWN);
    }
}

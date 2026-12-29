//! UI-41. The names of the environment variables of one process and where
//! else each name is set. Values are never read out, because they can hold
//! passwords.
use super::page::{Tab, tab};
use super::process::{opened, same, target};
use super::reading::{Reading, windows as reason};
use super::win::{Key, Names, Root, details, variables};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const ENVIRONMENT: &[Tab] = &[tab(Spec {
    id: "environment",
    title: "Environment",
    rows: "/tables/environment",
    key: &["/number"],
    fields: &[
        spec::text("Name", 260, "/name"),
        spec::text("Set In", 160, "/set"),
        spec::text("Remark", 520, "/remark").or(Missing::None),
    ],
    sort: None,
})];

const SYSTEM: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Names that Windows adds itself when a user logs on or a program starts.
const WINDOWS: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CLIENTNAME",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(ARM)",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "HOMESHARE",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "PROCESSOR_ARCHITEW6432",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(ARM)",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PUBLIC",
    "SESSIONNAME",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "USERDNSDOMAIN",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERNAME",
    "USERPROFILE",
];

/// Names that make a program load other code or change how Windows treats it.
fn remark(name: &str) -> Option<&'static str> {
    Some(match name {
        "COR_ENABLE_PROFILING" | "CORECLR_ENABLE_PROFILING" => {
            "Can make .NET load a profiler DLL into the program"
        }
        "COR_PROFILER"
        | "COR_PROFILER_PATH"
        | "COR_PROFILER_PATH_32"
        | "COR_PROFILER_PATH_64"
        | "CORECLR_PROFILER"
        | "CORECLR_PROFILER_PATH"
        | "CORECLR_PROFILER_PATH_32"
        | "CORECLR_PROFILER_PATH_64" => "Names a profiler DLL that .NET can load",
        "DOTNET_STARTUP_HOOKS" => "Names .NET code that runs before the program",
        "COMPLUS_ETWENABLED" | "DOTNET_ETWENABLED" => "Can turn off .NET events",
        "JAVA_TOOL_OPTIONS" | "_JAVA_OPTIONS" | "JDK_JAVA_OPTIONS" => {
            "Can add options and agents to Java programs"
        }
        "NODE_OPTIONS" => "Can make Node.js load other scripts",
        "PYTHONSTARTUP" | "PYTHONPATH" | "PYTHONHOME" => "Can make Python load other scripts",
        "PERL5OPT" | "PERL5LIB" => "Can make Perl load other scripts",
        "RUBYOPT" | "RUBYLIB" => "Can make Ruby load other scripts",
        "OPENSSL_CONF" => "Names a settings file that can make OpenSSL load a DLL",
        "__COMPAT_LAYER" => "Sets compatibility options for the programs that it starts",
        "SEE_MASK_NOZONECHECKS" => "Can turn off the warning for downloaded programs",
        _ => return None,
    })
}

/// Names set in the registry, in capital letters.
#[derive(Default)]
struct Origins {
    system: BTreeSet<String>,
    user: BTreeSet<String>,
    logon: BTreeSet<String>,
}

fn set_in(name: &str, known: &Origins) -> String {
    let mut out = Vec::new();
    for (names, title) in [
        (&known.system, "System"),
        (&known.user, "User"),
        (&known.logon, "Logon"),
    ] {
        if names.contains(name) {
            out.push(title);
        }
    }
    // "=C:" is the current folder of a drive.
    if out.is_empty() && (name.starts_with('=') || WINDOWS.contains(&name)) {
        out.push("Windows");
    }
    if out.is_empty() {
        out.push("This process only");
    }
    out.join(", ")
}

fn rows(found: &Names, known: &Origins) -> Vec<Value> {
    let row = |(number, name): (usize, &String)| {
        let upper = name.to_uppercase();
        json!({
            "number": number,
            "name": name,
            "set": set_in(&upper, known),
            "remark": remark(&upper),
        })
    };
    found.names.iter().enumerate().map(row).collect()
}

/// Names of values. Windows is not asked for their data.
fn value_names(key: &Key) -> std::result::Result<Vec<String>, u32> {
    let values = key.values_without(|_| true)?;
    Ok(values.into_iter().map(|v| v.name.to_uppercase()).collect())
}

fn absent<T: Default>(got: std::result::Result<T, u32>) -> std::result::Result<T, String> {
    match got {
        Err(2 | 3) => Ok(T::default()),
        got => got.map_err(reason),
    }
}

fn origins(r: &mut Reading, pid: u32) -> Origins {
    const T: &str = "environment";
    let read = |root, path: &str| absent(Key::open(root, path).and_then(|k| value_names(&k)));
    let mut out = Origins::default();
    let system = r.take(
        T,
        "Variables of the system",
        read(Root::LocalMachine, SYSTEM),
    );
    out.system.extend(system.unwrap_or_default());
    let user = details::details(pid).and_then(|d| d.token?.user);
    let Some(user) = r.take(T, "Account of the process", user.map_err(reason)) else {
        return out;
    };
    let path = format!(r"{}\Environment", user.id);
    let names = r.take(T, "Variables of the user", read(Root::Users, &path));
    out.user.extend(names.unwrap_or_default());
    let path = format!(r"{}\Volatile Environment", user.id);
    let logon = || {
        let key = Key::open(Root::Users, &path)?;
        let mut names = value_names(&key)?;
        for session in key.subkeys()? {
            names.extend(value_names(&key.child(&session.name)?)?);
        }
        Ok(names)
    };
    let names = r.take(T, "Variables of the logon", absent(logon()));
    out.logon.extend(names.unwrap_or_default());
    out
}

pub fn environment(scope: &str) -> Result<Value> {
    const T: &str = "environment";
    let (pid, start) = target(scope)?;
    let (created, found) = opened(pid, variables::environment(pid))?;
    same(pid, start, created)?;
    let mut r = Reading::new(T);
    r.note(
        T,
        "Only names are shown. Values are not kept, because they can hold passwords.",
    );
    let Some(found) = found else {
        r.note(T, "This process has no environment variables.");
        r.table(T, Vec::new());
        return r.finish();
    };
    let known = origins(&mut r, pid);
    r.note(
        T,
        "Set In tells where Windows keeps a variable with this name now. The process can have \
         another value.",
    );
    if found.unnamed > 0 {
        r.note(
            T,
            format!(
                "{} entries have no name and are not shown, because their text can be a part of \
                 a value.",
                found.unnamed
            ),
        );
    }
    r.table(T, rows(&found, &known));
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_placed_where_it_is_set() {
        let set = |names: &[&str]| names.iter().map(ToString::to_string).collect();
        let known = Origins {
            system: set(&["PATH", "COMSPEC"]),
            user: set(&["PATH"]),
            logon: set(&["USERNAME"]),
        };
        let found = Names {
            names: ["Path", "=C:", "SystemRoot", "UserName", "cor_profiler", "X"]
                .map(str::to_owned)
                .to_vec(),
            unnamed: 0,
        };
        let rows = rows(&found, &known);
        let set: Vec<_> = rows.iter().map(|r| r["set"].as_str().unwrap()).collect();
        assert_eq!(
            set,
            [
                "System, User",
                "Windows",
                "Windows",
                "Logon",
                "This process only",
                "This process only"
            ]
        );
        assert_eq!(rows[4]["name"], "cor_profiler");
        assert!(rows[4]["remark"].as_str().unwrap().contains("profiler DLL"));
        assert!(rows[5]["remark"].is_null());
        assert_eq!(rows[5]["number"], 5);
    }

    #[test]
    fn a_key_that_is_not_there_has_no_names() {
        assert_eq!(absent::<Vec<String>>(Err(2)), Ok(Vec::new()));
        assert!(absent::<Vec<String>>(Err(5)).is_err());
    }
}

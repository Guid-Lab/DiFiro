//! UI-27. Virtual machines: Hyper-V, WSL, VirtualBox and their disk files.
//! Nothing is started and no disk content is read.
use std::path::{Path, PathBuf};

pub mod hyperv;
pub mod image;
pub mod vdisks;
pub mod virtualbox;
pub mod wsl;

/// A disk file and the machine that names it.
pub struct Used {
    pub path: PathBuf,
    pub by: String,
}

/// A path from a settings file, relative to the folder of that file.
fn place(folder: &Path, text: &str) -> PathBuf {
    if let Some(server) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{server}").into();
    }
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    if text.starts_with(['/', '\\']) || text.as_bytes().get(1) == Some(&b':') {
        text.into()
    } else {
        super::net::under(folder, &text.replace('\\', "/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_settings_are_put_in_place() {
        let at = |text| place(Path::new("base"), text).display().to_string();
        assert_eq!(at(r"\\?\C:\a.vhdx"), r"C:\a.vhdx");
        assert_eq!(at(r"\\?\UNC\server\a.vhdx"), r"\\server\a.vhdx");
        assert_eq!(
            at(r"a\b.vdi"),
            "base/a/b.vdi".replace('/', std::path::MAIN_SEPARATOR_STR)
        );
        assert!(crate::live::net::remote(Path::new(r"\\server\a.vhdx")));
    }
}

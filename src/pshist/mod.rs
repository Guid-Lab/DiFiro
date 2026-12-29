//! DI-007. PowerShell history kept by PSReadLine in a text file per host
//! (`%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\<Host>_history.txt`).
//! The file is read as acquired; nothing in it is ever run.

pub mod history;
pub mod link;
pub mod redact;

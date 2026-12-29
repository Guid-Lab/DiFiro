//! The main window.
#[cfg(windows)]
mod act;
#[cfg(windows)]
mod ask;
#[cfg(windows)]
mod collect;
mod layout;
mod model;
#[cfg(any(windows, test))]
mod progress;
#[cfg(windows)]
mod scanner;
#[cfg(windows)]
mod sync;
#[cfg(windows)]
mod view;
#[cfg(windows)]
mod win32;

#[cfg(windows)]
pub use view::open;
#[cfg(all(windows, test))]
pub(super) use win32::Message;

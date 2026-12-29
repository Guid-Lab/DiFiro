//! An identity is local to the lifetime of the retained handle. It does not authenticate a source.
use crate::{Result, ensure};
use difiro_disk_space::{HandleState, VolumeEntry};
use std::io;

// Tag the identifier domains so a change of query method never compares equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Volume {
    Extended(u64),
    Cdfs(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Id {
    volume: Volume,
    file: [u8; 16],
}

impl Id {
    fn checked(
        volume: Volume,
        file: [u8; 16],
        links: u32,
        pending: bool,
        directory: bool,
        expect_dir: bool,
        attributes: u32,
    ) -> Result<Self> {
        ensure(
            !pending
                && attributes & 0x400 == 0
                && directory == expect_dir
                && (attributes & 0x10 != 0) == directory,
            "Deletion, redirection or wrong type of Windows handle",
        )?;
        ensure(
            !matches!(volume, Volume::Extended(0) | Volume::Cdfs(0)) && file != [0; 16],
            "Windows identifier not determined",
        )?;
        ensure(
            links != 0 && (directory || links == 1),
            "Invalid Windows link count",
        )?;
        Ok(Self { volume, file })
    }

    fn query(
        primary: io::Result<(u64, [u8; 16])>,
        state: HandleState,
        expect_dir: bool,
        attributes: u32,
        optical: impl FnOnce() -> Result<bool>,
        entry: impl FnOnce() -> io::Result<VolumeEntry>,
    ) -> Result<Self> {
        const ERROR_INVALID_PARAMETER: i32 = 87;
        const FILE_READ_ONLY_VOLUME: u32 = 0x00080000;
        let (volume, file) = match primary {
            Ok((number, file)) => (Volume::Extended(number), file),
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER) && optical()? => {
                let info = entry().map_err(|other| {
                    io::Error::new(other.kind(), format!("FileIdInfo: {e}. CD check: {other}"))
                })?;
                ensure(
                    info.filesystem == "CDFS" && info.flags & FILE_READ_ONLY_VOLUME != 0,
                    "FileIdInfo (87). Read-only CDFS not confirmed",
                )?;
                ensure(
                    info.serial == info.entry_serial
                        && info.links == state.links
                        && info.attributes == attributes,
                    "CDFS handle data does not match",
                )?;
                (
                    Volume::Cdfs(info.serial),
                    u128::from(info.index).to_le_bytes(),
                )
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("FileIdInfo: {e}")).into()),
        };
        Self::checked(
            volume,
            file,
            state.links,
            state.pending,
            state.directory,
            expect_dir,
            attributes,
        )
    }

    fn compare(self, current: Self) -> Result<()> {
        ensure(self == current, "Windows object identity changed")
    }

    /// RC-11: printable form, compared later with the same object. The query
    /// method stays part of the text, so CDFS never equals an NTFS identifier.
    fn token(self) -> String {
        let file: String = self.file.iter().map(|b| format!("{b:02x}")).collect();
        match self.volume {
            Volume::Extended(v) => format!("win-ext:{v:016x}:{file}"),
            Volume::Cdfs(s) => format!("win-cdfs:{s:08x}:{file}"),
        }
    }
}

#[cfg(windows)]
mod handles {
    use super::*;
    use std::{
        fs::{File, OpenOptions},
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
    };

    pub(in crate::storage) const OPEN_REPARSE: u32 = 0x00200000;
    const BACKUP_SEMANTICS: u32 = 0x02000000;
    const READ_ATTRIBUTES: u32 = 0x80;

    fn identify(f: &File, path: &Path, dir: bool) -> Result<Id> {
        let state = difiro_disk_space::handle_state(f)
            .map_err(|e| io::Error::new(e.kind(), format!("FileStandardInfo: {e}")))?;
        let attributes = f.metadata()?.file_attributes();
        Id::query(
            difiro_disk_space::file_id(f),
            state,
            dir,
            attributes,
            || {
                let (drive, _) = super::super::windows::resolve(path)?;
                super::super::windows::optical(drive)
            },
            || difiro_disk_space::volume_entry(f),
        )
    }

    struct Pin {
        path: PathBuf,
        handle: File,
        id: Id,
    }

    impl Pin {
        fn new(path: &Path, dir: bool) -> Result<Self> {
            Self::open(path, dir, READ_ATTRIBUTES, 3)
        }

        fn open(path: &Path, dir: bool, access: u32, share: u32) -> Result<Self> {
            // Share read/write so attribute probes work while our writer is
            // open. Only the swap test shares DELETE. Never follow a leaf link.
            let handle = OpenOptions::new()
                .access_mode(access)
                .share_mode(share)
                .custom_flags(OPEN_REPARSE | if dir { BACKUP_SEMANTICS } else { 0 })
                .open(path)?;
            let id = identify(&handle, path, dir)?;
            Ok(Self {
                path: path.into(),
                handle,
                id,
            })
        }

        fn check(&self, dir: bool) -> Result<()> {
            self.id.compare(identify(&self.handle, &self.path, dir)?)?;
            self.id.compare(Self::new(&self.path, dir)?.id)
        }
    }

    pub(in crate::storage) struct Parents(Vec<Pin>);

    impl Parents {
        pub(in crate::storage) fn pin(path: &Path) -> Result<Self> {
            let mut paths: Vec<_> = path.ancestors().skip(1).collect();
            paths.reverse();
            let mut dirs: Vec<Pin> = Vec::new();
            for parent in paths {
                let pin = Pin::new(parent, true)?;
                if let Some(root) = dirs.first() {
                    ensure(
                        pin.id.volume == root.id.volume,
                        "Volume of the Windows path changed",
                    )?;
                }
                dirs.push(pin);
            }
            ensure(!dirs.is_empty(), "No Windows parent folder")?;
            Ok(Self(dirs))
        }

        pub(in crate::storage) fn check(&self, path: &Path) -> Result<()> {
            super::super::windows::local(path)?;
            for dir in &self.0 {
                dir.check(true)?;
            }
            Ok(())
        }

        pub(in crate::storage) fn bind(self, path: &Path) -> Result<Binding> {
            // Windows can refuse a directory before the file handle exists.
            // Classify only a confirmed directory, with the parent pins held.
            // This probe never authorizes a read or retries a failed open.
            let leaf = match Pin::new(path, false) {
                Err(crate::Error::Io(_))
                    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) =>
                {
                    return Err(crate::Error::Invalid("A file was expected".into()));
                }
                result => result?,
            };
            ensure(
                leaf.id.volume == self.0[0].id.volume,
                "Windows file volume does not match",
            )?;
            Ok(Binding {
                parents: self,
                leaf,
            })
        }
    }

    // CORE-07. Only the test executable can model a volume that allows
    // renames despite the normal sharing policy. Scoped to one test thread.
    #[cfg(test)]
    thread_local! {
        pub(crate) static ALLOW_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Keep a tree's original directory handles through the final readback.
    /// No identifiers are serialized: a verified copy may move between runs.
    pub(crate) struct Tree {
        dirs: Vec<Pin>,
        root: PathBuf,
    }

    impl Tree {
        fn retained(path: &Path) -> Result<Pin> {
            const LIST_DIRECTORY: u32 = 1;
            let share = 3;
            #[cfg(test)]
            let share = if ALLOW_RENAME.get() { 7 } else { share };
            Pin::open(path, true, READ_ATTRIBUTES | LIST_DIRECTORY, share)
        }

        pub(crate) fn hold(path: &Path) -> Result<Self> {
            let root = super::super::local(path)?;
            let mut dirs = if root.parent().is_some() {
                Parents::pin(&root)?.0
            } else {
                Vec::new()
            };
            let leaf = Self::retained(&root)?;
            if let Some(first) = dirs.first() {
                ensure(
                    first.id.volume == leaf.id.volume,
                    "Session folder volume changed",
                )?;
            }
            dirs.push(leaf);
            let tree = Self { dirs, root };
            tree.check()?;
            Ok(tree)
        }

        pub(crate) fn parent(path: &Path) -> Result<Self> {
            let path = super::super::local(path)?;
            Self::hold(
                path.parent()
                    .ok_or_else(|| crate::Error::Invalid("Target has no parent".into()))?,
            )
        }

        // Both trees are freshly pinned, before adding any child directories.
        // Match file IDs, including case variants and short path aliases.
        pub(crate) fn require_outside(&self, session: &Self) -> Result<()> {
            let leaf = session
                .dirs
                .last()
                .ok_or_else(|| crate::Error::Invalid("No session folder".into()))?;
            ensure(
                self.dirs.iter().all(|d| d.id != leaf.id),
                "The registry must be outside the session",
            )
        }

        pub(crate) fn add(&mut self, item: &Path) -> Result<()> {
            let path = super::super::local(item)?;
            ensure(
                path.parent() == Some(&self.root),
                "Item folder is outside the session",
            )?;
            let pin = Self::retained(&path)?;
            ensure(
                pin.id.volume == self.dirs[0].id.volume,
                "Item is on a foreign volume",
            )?;
            self.dirs.push(pin);
            self.check()
        }

        pub(crate) fn check(&self) -> Result<()> {
            let check = || -> Result<()> {
                super::super::local(&self.root)?;
                for dir in &self.dirs {
                    dir.check(true)?;
                }
                Ok(())
            };
            check().map_err(|e| {
                crate::Error::Invalid(format!(
                    "Refused: session folder identity changed or unconfirmed. {e}"
                ))
            })
        }
    }

    pub(in crate::storage) struct Binding {
        parents: Parents,
        leaf: Pin,
    }

    impl Binding {
        pub(in crate::storage) fn attribute_ids(&self) -> Result<(String, String)> {
            self.parents.check(&self.leaf.path)?;
            self.leaf.check(false)?;
            let dir = self
                .parents
                .0
                .last()
                .ok_or_else(|| crate::Error::Invalid("File has no parent".into()))?;
            ensure(
                matches!(dir.id.volume, Volume::Extended(_)),
                "FileIdInfo required",
            )?;
            Ok((dir.id.token(), self.identity()))
        }

        pub(in crate::storage) fn identity(&self) -> String {
            self.leaf.id.token()
        }

        pub(in crate::storage) fn check(&self, file: &File) -> Result<()> {
            self.parents.check(&self.leaf.path)?;
            self.leaf
                .id
                .compare(identify(file, &self.leaf.path, false)?)?;
            self.leaf.check(false)
        }
    }
}

#[cfg(all(windows, test))]
pub(crate) use handles::ALLOW_RENAME;
#[cfg(windows)]
pub(crate) use handles::Tree;
#[cfg(windows)]
pub(super) use handles::{Binding, OPEN_REPARSE, Parents};

#[cfg(test)]
mod tests {
    use super::*;
    fn file(volume: u64, id: [u8; 16], links: u32) -> Result<Id> {
        Id::checked(Volume::Extended(volume), id, links, false, false, false, 0)
    }
    #[test]
    fn compares_volume_and_all_128_bits() {
        let id = file(1, [1; 16], 1).unwrap();
        id.compare(file(1, [1; 16], 1).unwrap()).unwrap();
        assert!(id.compare(file(2, [1; 16], 1).unwrap()).is_err());
        for i in 0..16 {
            let mut other = [1; 16];
            other[i] = 2;
            assert!(id.compare(file(1, other, 1).unwrap()).is_err());
        }
    }
    #[test]
    fn token_keeps_method_volume_and_all_128_bits() {
        let id = file(0x1234, [0xab; 16], 1).unwrap();
        assert_eq!(
            id.token(),
            format!("win-ext:0000000000001234:{}", "ab".repeat(16))
        );
        let cd = Id::checked(Volume::Cdfs(0x1234), [0xab; 16], 1, false, false, false, 0).unwrap();
        assert_eq!(cd.token(), format!("win-cdfs:00001234:{}", "ab".repeat(16)));
        let mut other = [0xab; 16];
        other[15] = 0xac;
        assert_ne!(id.token(), file(0x1234, other, 1).unwrap().token());
    }
    #[test]
    fn unknown_ids_or_extra_file_links_fail_closed() {
        assert!(file(0, [1; 16], 1).is_err());
        assert!(file(1, [0; 16], 1).is_err());
        for n in [0, 2, u32::MAX] {
            assert!(file(1, [1; 16], n).is_err());
        }
    }
    #[test]
    fn rejects_pending_reparse_and_type_conflicts() {
        for (pending, dir, expect, attr) in [
            (true, false, false, 0),
            (false, false, false, 0x400),
            (false, true, true, 0x410),
            (false, true, false, 0x10),
            (false, false, true, 0),
            (false, true, true, 0),
            (false, false, false, 0x10),
        ] {
            assert!(
                Id::checked(Volume::Extended(1), [1; 16], 1, pending, dir, expect, attr).is_err()
            );
        }
        Id::checked(Volume::Extended(1), [1; 16], 2, false, true, true, 0x10).unwrap();
    }
    fn cd() -> VolumeEntry {
        VolumeEntry {
            filesystem: "CDFS".into(),
            flags: 0x80002,
            serial: 321,
            entry_serial: 321,
            index: 0x1_0000_0002,
            links: 1,
            attributes: 1,
        }
    }

    fn state() -> HandleState {
        HandleState {
            links: 1,
            pending: false,
            directory: false,
        }
    }

    fn unsupported() -> io::Result<(u64, [u8; 16])> {
        Err(io::Error::from_raw_os_error(87))
    }

    fn read_cd(entry: VolumeEntry) -> Result<Id> {
        Id::query(unsupported(), state(), false, 1, || Ok(true), || Ok(entry))
    }

    #[test]
    fn only_query_optical_media_for_file_id_error_87() {
        for code in [1, 5, 32, 50, 1117] {
            let err = Err(io::Error::from_raw_os_error(code));
            assert!(matches!(
                Id::query(err, state(), false, 1, || panic!(), || panic!()),
                Err(crate::Error::Io(_))
            ));
        }
        let err =
            Id::query(unsupported(), state(), false, 1, || Ok(false), || panic!()).unwrap_err();
        assert!(err.to_string().contains("FileIdInfo"));
        assert!(matches!(
            Id::query(
                unsupported(),
                state(),
                false,
                1,
                || Ok(true),
                || Err(io::ErrorKind::PermissionDenied.into())
            ),
            Err(crate::Error::Io(_))
        ));
        for bytes in [[0; 16], [1; 16]] {
            let id = Id::query(Ok((1, bytes)), state(), false, 1, || panic!(), || panic!());
            assert_eq!(id.is_ok(), bytes != [0; 16]);
        }
    }

    #[test]
    fn optical_requires_read_only_cdfs_and_consistent_nonzero_identity() {
        for bad in [
            VolumeEntry {
                filesystem: "ReFS".into(),
                ..cd()
            },
            VolumeEntry {
                filesystem: "NTFS".into(),
                ..cd()
            },
            VolumeEntry {
                filesystem: "UDF".into(),
                ..cd()
            },
            VolumeEntry { flags: 2, ..cd() },
            VolumeEntry {
                serial: 0,
                entry_serial: 0,
                ..cd()
            },
            VolumeEntry {
                entry_serial: 322,
                ..cd()
            },
            VolumeEntry { index: 0, ..cd() },
            VolumeEntry { links: 2, ..cd() },
            VolumeEntry {
                attributes: 0x401,
                ..cd()
            },
        ] {
            assert!(read_cd(bad).is_err());
        }
    }

    #[test]
    fn optical_compares_every_bit_and_rejects_mixed_identifier_types() {
        let id = read_cd(cd()).unwrap();
        id.compare(read_cd(cd()).unwrap()).unwrap();
        for bit in 0..64 {
            let changed = VolumeEntry {
                index: cd().index ^ (1u64 << bit),
                ..cd()
            };
            assert!(id.compare(read_cd(changed).unwrap()).is_err());
        }
        let changed = VolumeEntry {
            serial: 322,
            entry_serial: 322,
            ..cd()
        };
        assert!(id.compare(read_cd(changed).unwrap()).is_err());
        assert!(id.compare(file(321, id.file, 1).unwrap()).is_err());
    }

    #[test]
    fn optical_still_requires_standard_handle_checks() {
        let check = |state: HandleState, dir, attrs| {
            let entry = VolumeEntry {
                attributes: attrs,
                links: state.links,
                ..cd()
            };
            Id::query(unsupported(), state, dir, attrs, || Ok(true), || Ok(entry))
        };
        check(
            HandleState {
                directory: true,
                ..state()
            },
            true,
            0x11,
        )
        .unwrap();
        assert!(
            check(
                HandleState {
                    pending: true,
                    ..state()
                },
                false,
                1
            )
            .is_err()
        );
        assert!(
            check(
                HandleState {
                    links: 2,
                    ..state()
                },
                false,
                1
            )
            .is_err()
        );
        assert!(check(state(), true, 0x11).is_err());
        assert!(check(state(), false, 0x401).is_err());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "Run directly from an isolated read-only CDFS test disc"]
    fn native_cdfs_probe() {
        use std::{fs::File, os::windows::fs::MetadataExt};
        let path = std::env::current_exe().unwrap();
        let f = File::open(&path).unwrap();
        let (drive, _) = super::super::windows::resolve(&path).unwrap();
        assert!(super::super::windows::optical(drive).unwrap());
        let primary = difiro_disk_space::file_id(&f);
        println!("FileIdInfo = {primary:?}");
        let entry = difiro_disk_space::volume_entry(&f).unwrap();
        println!("CDFS = {entry:?}");
        let id = Id::query(
            primary,
            difiro_disk_space::handle_state(&f).unwrap(),
            false,
            f.metadata().unwrap().file_attributes(),
            || Ok(true),
            || Ok(entry),
        )
        .unwrap();
        assert!(matches!(id.volume, Volume::Cdfs(_)));
        println!("EXE SHA-256 = {}", super::super::program_hash().unwrap());
    }
}

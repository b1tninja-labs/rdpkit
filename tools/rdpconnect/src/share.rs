//! A read-only [`DriveBackend`] over one local directory, for `--share-dir`.
//!
//! The library already refuses a create path that has a `.` or `..` component, a `/`, a `:` or a reserved device name
//! before the backend sees it (`rdpkit::rdpdr::DrivePath`), and a drive announced with `read_only` refuses every
//! request that could change the backend. This module adds the two things the library cannot know: the root is
//! canonicalised once, and every opened path is canonicalised again and must still lie under that root, so a symbolic
//! link or junction inside the share cannot lead out of it. Nothing is ever written: [`DriveBackend::write`] and the
//! setters are not implemented (the trait default is `STATUS_NOT_SUPPORTED`) or refuse with `STATUS_ACCESS_DENIED`.
//!
//! File names and contents are the local user's; no error string here holds either.

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use rdpkit::rdpdr::{
    DirectoryEntry, DriveBackend, FileBasicInformation, FileStandardInformation,
    FsAttributeInformation, FsDeviceInformation, FsFullSizeInformation, FsSizeInformation,
    FsVolumeInformation, NtStatus, OpenRequest, WriteOffset,
};

/// `FILE_ATTRIBUTE_READONLY`.
const ATTR_READONLY: u32 = 0x01;
/// `FILE_ATTRIBUTE_DIRECTORY`.
const ATTR_DIRECTORY: u32 = 0x10;
/// `FILE_ATTRIBUTE_NORMAL`.
const ATTR_NORMAL: u32 = 0x80;
/// `FILE_DEVICE_DISK` (MS-FSCC 2.5.10).
const DEVICE_DISK: u32 = 0x07;
/// `FILE_READ_ONLY_DEVICE`.
const READ_ONLY_DEVICE: u32 = 0x02;
/// `FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK` (MS-FSCC 2.5.1).
const FS_ATTRIBUTES: u32 = 0x02 | 0x04;
/// The most octets one read returns, below the library's own bound.
const MAX_READ: u32 = 1 << 20;
/// The most directory entries listed for one query.
const MAX_ENTRIES: usize = 100_000;
/// The sector size reported to the server.
const SECTOR: u32 = 512;

/// One open file or directory.
#[derive(Debug)]
pub struct Handle {
    path: PathBuf,
    is_dir: bool,
    file: Option<File>,
    listing: Option<Vec<DirectoryEntry>>,
    next: usize,
}

/// What the server did to the share: counts and octet totals, never names or contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShareStats {
    /// Opens that succeeded.
    pub opens: u32,
    /// Opens that were refused (a path outside the share, a missing file, a create disposition).
    pub refused: u32,
    /// Read requests answered.
    pub reads: u32,
    /// Octets returned by those reads.
    pub read_bytes: u64,
    /// Write or delete requests that reached the backend (always refused).
    pub write_attempts: u32,
}

/// A read-only view of one directory.
#[derive(Debug)]
pub struct ReadOnlyDir {
    root: PathBuf,
    stats: Rc<Cell<ShareStats>>,
}

impl ReadOnlyDir {
    /// The share rooted at `dir`.
    ///
    /// # Errors
    /// A message (without the path) when `dir` does not exist or is not a directory.
    pub fn new(dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(dir)
            .map_err(|e| format!("--share-dir: cannot open the directory: {}", e.kind()))?;
        if !root.is_dir() {
            return Err("--share-dir: not a directory".into());
        }
        Ok(Self {
            root,
            stats: Rc::new(Cell::new(ShareStats::default())),
        })
    }

    /// A handle on the counters, still valid once the backend has moved into the session.
    #[must_use]
    pub fn stats(&self) -> Rc<Cell<ShareStats>> {
        Rc::clone(&self.stats)
    }

    fn bump(&self, f: impl FnOnce(&mut ShareStats)) {
        let mut s = self.stats.get();
        f(&mut s);
        self.stats.set(s);
    }

    /// The canonical root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The local path of a validated drive path, which must exist and lie under the root once links are resolved.
    fn resolve(&self, components: &[String]) -> Result<PathBuf, NtStatus> {
        let mut p = self.root.clone();
        for c in components {
            // Defence in depth: the library has refused these already.
            if c == "." || c == ".." || c.contains(['/', '\\', ':', '\0']) {
                return Err(NtStatus::OBJECT_NAME_INVALID);
            }
            p.push(c);
        }
        let real = fs::canonicalize(&p).map_err(|_| NtStatus::OBJECT_NAME_NOT_FOUND)?;
        if !real.starts_with(&self.root) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        Ok(real)
    }

    fn open_inner(&self, request: &OpenRequest) -> Result<Handle, NtStatus> {
        // Create dispositions other than FILE_OPEN (1) would create or replace: refused here as well as by the
        // read-only drive.
        if request.create_disposition != 1 {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let path = self.resolve(request.path.components())?;
        let meta = fs::metadata(&path).map_err(|_| NtStatus::OBJECT_NAME_NOT_FOUND)?;
        if request.is_directory() && !meta.is_dir() {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        let file = if meta.is_dir() {
            None
        } else {
            Some(File::open(&path).map_err(|_| NtStatus::ACCESS_DENIED)?)
        };
        Ok(Handle {
            path,
            is_dir: meta.is_dir(),
            file,
            listing: None,
            next: 0,
        })
    }

    fn read_inner(handle: &mut Handle, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let Some(file) = handle.file.as_mut() else {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        };
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| NtStatus::UNSUCCESSFUL)?;
        let want = usize::try_from(length.min(MAX_READ)).unwrap_or(0);
        let mut buf = vec![0u8; want];
        let mut got = 0;
        while got < want {
            match file.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(NtStatus::UNSUCCESSFUL),
            }
        }
        buf.truncate(got);
        Ok(buf)
    }
}

/// Windows `FILETIME` (100 ns ticks since 1601) of a time, 0 when it is unknown or before 1601.
fn filetime(t: Option<SystemTime>) -> i64 {
    let Some(t) = t else { return 0 };
    let Ok(d) = t.duration_since(UNIX_EPOCH) else {
        return 0;
    };
    let ticks = (d.as_secs().saturating_add(11_644_473_600))
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(d.subsec_nanos() / 100));
    i64::try_from(ticks).unwrap_or(0)
}

fn attributes(meta: &fs::Metadata) -> u32 {
    let mut a = if meta.is_dir() {
        ATTR_DIRECTORY
    } else {
        ATTR_NORMAL
    };
    if meta.permissions().readonly() {
        a |= ATTR_READONLY;
    }
    a
}

fn size_i64(meta: &fs::Metadata) -> i64 {
    if meta.is_dir() {
        0
    } else {
        i64::try_from(meta.len()).unwrap_or(i64::MAX)
    }
}

fn entry_for(name: &str, meta: &fs::Metadata, index: u32) -> DirectoryEntry {
    let size = size_i64(meta);
    DirectoryEntry {
        file_index: index,
        creation_time: filetime(meta.created().ok()),
        last_access_time: filetime(meta.accessed().ok()),
        last_write_time: filetime(meta.modified().ok()),
        change_time: filetime(meta.modified().ok()),
        end_of_file: size,
        allocation_size: size,
        file_attributes: attributes(meta),
        ea_size: 0,
        short_name: Vec::new(),
        file_name: name.encode_utf16().collect(),
    }
}

/// `*`, `?` and `>`/`<`/`"` (the DOS wildcards) are not expanded beyond what a client sends in practice: an empty
/// pattern, `*` and `*.*` list everything; `*.ext` matches a suffix; anything else must equal the name, ignoring case.
fn matches_pattern(pattern: &str, name: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return name
            .to_ascii_lowercase()
            .ends_with(&suffix.to_ascii_lowercase());
    }
    name.eq_ignore_ascii_case(pattern)
}

impl DriveBackend for ReadOnlyDir {
    type Handle = Handle;

    fn open(&mut self, request: &OpenRequest) -> Result<Handle, NtStatus> {
        let r = self.open_inner(request);
        self.bump(|s| match &r {
            Ok(_) => s.opens += 1,
            Err(_) => s.refused += 1,
        });
        r
    }

    fn close(&mut self, _handle: Handle, delete: bool) -> Result<(), NtStatus> {
        if delete {
            self.bump(|s| s.write_attempts += 1);
            return Err(NtStatus::ACCESS_DENIED);
        }
        Ok(())
    }

    fn read(&mut self, handle: &mut Handle, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let data = Self::read_inner(handle, offset, length)?;
        self.bump(|s| {
            s.reads += 1;
            s.read_bytes += data.len() as u64;
        });
        Ok(data)
    }

    fn write(
        &mut self,
        _handle: &mut Handle,
        _offset: WriteOffset,
        _data: &[u8],
    ) -> Result<u32, NtStatus> {
        self.bump(|s| s.write_attempts += 1);
        Err(NtStatus::ACCESS_DENIED)
    }

    fn query_basic(&mut self, handle: &mut Handle) -> Result<FileBasicInformation, NtStatus> {
        let meta = fs::metadata(&handle.path).map_err(|_| NtStatus::UNSUCCESSFUL)?;
        Ok(FileBasicInformation {
            creation_time: filetime(meta.created().ok()),
            last_access_time: filetime(meta.accessed().ok()),
            last_write_time: filetime(meta.modified().ok()),
            change_time: filetime(meta.modified().ok()),
            file_attributes: attributes(&meta),
        })
    }

    fn query_standard(&mut self, handle: &mut Handle) -> Result<FileStandardInformation, NtStatus> {
        let meta = fs::metadata(&handle.path).map_err(|_| NtStatus::UNSUCCESSFUL)?;
        let size = size_i64(&meta);
        Ok(FileStandardInformation {
            allocation_size: size,
            end_of_file: size,
            number_of_links: 1,
            delete_pending: false,
            directory: handle.is_dir,
        })
    }

    fn query_directory(
        &mut self,
        handle: &mut Handle,
        _class: u32,
        pattern: Option<&str>,
    ) -> Result<Option<DirectoryEntry>, NtStatus> {
        if !handle.is_dir {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if let Some(pattern) = pattern {
            let mut names: Vec<(String, fs::Metadata)> = Vec::new();
            for e in fs::read_dir(&handle.path).map_err(|_| NtStatus::UNSUCCESSFUL)? {
                let Ok(e) = e else { continue };
                let Some(name) = e.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !matches_pattern(pattern, &name) {
                    continue;
                }
                // `metadata` follows links; an entry that leads out of the share is not listed.
                let Ok(real) = fs::canonicalize(e.path()) else {
                    continue;
                };
                if !real.starts_with(&self.root) {
                    continue;
                }
                let Ok(meta) = fs::metadata(&real) else {
                    continue;
                };
                names.push((name, meta));
                if names.len() >= MAX_ENTRIES {
                    break;
                }
            }
            names.sort_by(|a, b| a.0.cmp(&b.0));
            handle.listing = Some(
                names
                    .iter()
                    .zip(1u32..)
                    .map(|((n, m), i)| entry_for(n, m, i))
                    .collect(),
            );
            handle.next = 0;
        }
        let Some(list) = handle.listing.as_ref() else {
            return Ok(None);
        };
        let entry = list.get(handle.next).cloned();
        if entry.is_some() {
            handle.next += 1;
        }
        Ok(entry)
    }

    fn volume_information(&mut self, _device_id: u32) -> Result<FsVolumeInformation, NtStatus> {
        Ok(FsVolumeInformation {
            volume_creation_time: 0,
            volume_serial_number: 0x5244_5001,
            supports_objects: false,
            volume_label: "SHARE".encode_utf16().collect(),
        })
    }

    fn size_information(&mut self, _device_id: u32) -> Result<FsSizeInformation, NtStatus> {
        Ok(FsSizeInformation {
            total_allocation_units: 0,
            available_allocation_units: 0,
            sectors_per_allocation_unit: 1,
            bytes_per_sector: SECTOR,
        })
    }

    fn full_size_information(
        &mut self,
        _device_id: u32,
    ) -> Result<FsFullSizeInformation, NtStatus> {
        Ok(FsFullSizeInformation {
            total_allocation_units: 0,
            caller_available_allocation_units: 0,
            actual_available_allocation_units: 0,
            sectors_per_allocation_unit: 1,
            bytes_per_sector: SECTOR,
        })
    }

    fn attribute_information(
        &mut self,
        _device_id: u32,
    ) -> Result<FsAttributeInformation, NtStatus> {
        Ok(FsAttributeInformation {
            file_system_attributes: FS_ATTRIBUTES,
            maximum_component_name_length: 255,
            file_system_name: "FAT32".encode_utf16().collect(),
        })
    }

    fn device_information(&mut self, _device_id: u32) -> Result<FsDeviceInformation, NtStatus> {
        Ok(FsDeviceInformation {
            device_type: DEVICE_DISK,
            characteristics: READ_ONLY_DEVICE,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::rdpdr::DrivePath;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rdpconnect-share-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        d
    }

    fn open_req(path: &str, disposition: u32) -> OpenRequest {
        OpenRequest {
            device_id: 1,
            path: DrivePath::parse(path, 260).unwrap(),
            desired_access: 0x80,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: disposition,
            create_options: 0,
        }
    }

    #[test]
    fn reads_a_file_in_the_share_and_lists_the_directory() {
        let d = scratch("read");
        fs::write(d.join("a.txt"), b"0123456789").unwrap();
        fs::write(d.join("sub").join("b.bin"), b"xy").unwrap();
        let mut b = ReadOnlyDir::new(&d).unwrap();
        let mut h = b.open(&open_req("\\a.txt", 1)).unwrap();
        assert_eq!(b.read(&mut h, 2, 4).unwrap(), b"2345");
        assert_eq!(b.read(&mut h, 8, 100).unwrap(), b"89");
        assert_eq!(b.read(&mut h, 50, 10).unwrap(), b"");
        assert_eq!(b.query_standard(&mut h).unwrap().end_of_file, 10);
        let mut root = b.open(&open_req("\\", 1)).unwrap();
        let first = b.query_directory(&mut root, 3, Some("*")).unwrap().unwrap();
        let second = b.query_directory(&mut root, 3, None).unwrap().unwrap();
        assert!(b.query_directory(&mut root, 3, None).unwrap().is_none());
        let names: Vec<String> = [first, second]
            .iter()
            .map(|e| String::from_utf16(&e.file_name).unwrap())
            .collect();
        assert_eq!(names, ["a.txt", "sub"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_creates_deletes_or_writes() {
        let d = scratch("ro");
        fs::write(d.join("a.txt"), b"x").unwrap();
        let mut b = ReadOnlyDir::new(&d).unwrap();
        // FILE_CREATE (2), FILE_OVERWRITE_IF (5) and FILE_SUPERSEDE (0) are refused.
        for disposition in [0, 2, 3, 4, 5] {
            assert_eq!(
                b.open(&open_req("\\new.txt", disposition)).unwrap_err(),
                NtStatus::ACCESS_DENIED,
                "{disposition}"
            );
        }
        assert!(!d.join("new.txt").exists());
        let mut h = b.open(&open_req("\\a.txt", 1)).unwrap();
        assert_eq!(
            b.write(&mut h, WriteOffset::At(0), b"y").unwrap_err(),
            NtStatus::ACCESS_DENIED
        );
        assert_eq!(b.close(h, true).unwrap_err(), NtStatus::ACCESS_DENIED);
        assert_eq!(fs::read(d.join("a.txt")).unwrap(), b"x");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_file_is_not_found_and_traversal_is_refused_by_the_library_parse() {
        let d = scratch("trav");
        let mut b = ReadOnlyDir::new(&d).unwrap();
        assert_eq!(
            b.open(&open_req("\\nope", 1)).unwrap_err(),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
        // The library refuses these before a backend is asked.
        for p in [
            "\\..\\x",
            "\\sub\\..\\..\\x",
            "\\a/b",
            "\\c:\\x",
            "\\a:stream",
        ] {
            assert_eq!(
                DrivePath::parse(p, 260).unwrap_err(),
                NtStatus::OBJECT_NAME_INVALID,
                "{p}"
            );
        }
        // And the backend itself refuses a component that got past a caller who built the list by hand.
        assert_eq!(
            b.resolve(&["..".to_string()]).unwrap_err(),
            NtStatus::OBJECT_NAME_INVALID
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_share_directory_is_refused_without_naming_it() {
        let e = ReadOnlyDir::new(Path::new("definitely-not-a-directory-xyz")).unwrap_err();
        assert!(!e.contains("definitely"), "{e}");
    }

    #[test]
    fn filetime_is_the_windows_epoch_for_the_unix_epoch() {
        assert_eq!(filetime(Some(UNIX_EPOCH)), 116_444_736_000_000_000);
    }

    #[test]
    fn patterns() {
        assert!(matches_pattern("", "a"));
        assert!(matches_pattern("*", "a"));
        assert!(matches_pattern("*.TXT", "x.txt"));
        assert!(!matches_pattern("*.txt", "x.bin"));
        assert!(matches_pattern("A.txt", "a.TXT"));
        assert!(!matches_pattern("a", "b"));
    }
}

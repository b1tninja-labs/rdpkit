//! `fs.read` version 1: read-only access to one directory named on the command line.
//!
//! No parameters. Two requests, both with a path as [`super::safepath`] takes it:
//!
//! | Method | Payload | Answer |
//! | --- | --- | --- |
//! | [`LIST`] | `u32` first entry, path | `u32` next first entry (0: done), then per entry `u8` kind (0 file, 1 directory), `u64` size, `str16` name |
//! | [`READ`] | `u64` offset, `u32` length, path | at most `MAX_DATA` octets; fewer at the end of the file |
//!
//! Links are neither listed nor followed.

use std::boxed::Box;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::string::String;
use std::vec::Vec;

use super::capability::{Capability, Channel, Fault, Sink};
use super::safepath::{self, Refused};
use crate::proto::{Code, MAX_DATA, Reader};

/// Method: list a directory.
pub const LIST: u16 = 1;
/// Method: read part of a file.
pub const READ: u16 = 2;
/// The most entries of a directory that are looked at.
const MAX_ENTRIES: usize = 10_000;

/// The capability.
#[derive(Clone, Debug)]
pub struct FsRead {
    root: PathBuf,
    name: String,
}

impl FsRead {
    /// Grants reading under `root`; the client is told `name`, not the path.
    ///
    /// # Errors
    /// When `root` is not a directory.
    pub fn new(name: &str, root: impl Into<PathBuf>) -> std::io::Result<Self> {
        let root = root.into().canonicalize()?;
        if !root.is_dir() {
            return Err(std::io::Error::other("the share is not a directory"));
        }
        Ok(Self {
            root,
            name: name.into(),
        })
    }
}

impl Capability for FsRead {
    fn name(&self) -> &'static str {
        "fs.read"
    }

    fn version(&self) -> u16 {
        1
    }

    fn grants(&self) -> Vec<String> {
        std::vec![self.name.clone()]
    }

    fn open(&self, params: &[u8], sink: Sink) -> Result<Box<dyn Channel>, Fault> {
        if !params.is_empty() {
            return Err(Fault::new(Code::BadRequest, "no parameters are taken"));
        }
        sink.opened();
        Ok(Box::new(Share(self.root.clone())))
    }
}

struct Share(PathBuf);

fn bad() -> Fault {
    Fault::new(Code::BadRequest, "the request does not parse")
}

fn failed() -> Fault {
    Fault::new(Code::Io, "the read failed")
}

impl Share {
    fn resolve(&self, path: &[u8]) -> Result<PathBuf, Fault> {
        let path = std::str::from_utf8(path).map_err(|_| bad())?;
        safepath::resolve(&self.0, path).map_err(|e| match e {
            Refused::Name => Fault::new(Code::BadRequest, "not an acceptable path"),
            Refused::Escape => Fault::new(Code::NotGranted, "outside the share"),
            Refused::Missing => Fault::new(Code::NotFound, "no such file"),
        })
    }

    fn list(&self, payload: &[u8]) -> Result<Vec<u8>, Fault> {
        let mut r = Reader::new(payload);
        let first = r.u32().map_err(|_| bad())? as usize;
        let path = self.resolve(r.rest())?;
        let mut entries = Vec::new();
        for e in std::fs::read_dir(path)
            .map_err(|_| failed())?
            .take(MAX_ENTRIES)
        {
            let e = e.map_err(|_| failed())?;
            let (Ok(name), Ok(meta)) = (e.file_name().into_string(), e.metadata()) else {
                continue;
            };
            if meta.is_dir() || meta.is_file() {
                entries.push((name, meta.is_dir(), meta.len()));
            }
        }
        entries.sort();
        let mut out = std::vec![0u8; 4];
        for (i, (name, dir, size)) in entries.iter().enumerate().skip(first) {
            let Ok(n) = u16::try_from(name.len()) else {
                continue;
            };
            if out.len() + 11 + name.len() > MAX_DATA {
                let next = u32::try_from(i).unwrap_or(0);
                out[..4].copy_from_slice(&next.to_le_bytes());
                break;
            }
            out.push(u8::from(*dir));
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        Ok(out)
    }

    fn read(&self, payload: &[u8]) -> Result<Vec<u8>, Fault> {
        let mut r = Reader::new(payload);
        let offset = r.u64().map_err(|_| bad())?;
        let length = r.u32().map_err(|_| bad())? as usize;
        let path = self.resolve(r.rest())?;
        if !path.is_file() {
            return Err(Fault::new(Code::NotFound, "not a file"));
        }
        let mut file = File::open(path).map_err(|_| failed())?;
        file.seek(SeekFrom::Start(offset)).map_err(|_| failed())?;
        let mut out = Vec::new();
        file.take(length.min(MAX_DATA) as u64)
            .read_to_end(&mut out)
            .map_err(|_| failed())?;
        Ok(out)
    }
}

impl Channel for Share {
    fn request(&mut self, method: u16, payload: &[u8]) -> Result<Vec<u8>, Fault> {
        match method {
            LIST => self.list(payload),
            READ => self.read(payload),
            _ => Err(Fault::new(Code::Unsupported, "no such method")),
        }
    }
}

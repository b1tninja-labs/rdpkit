//! A path from the other side, kept inside a directory.
//!
//! The text is `/`-separated and relative. Refused: an empty component, `.` and `..`, a backslash, a colon (drive
//! letters and NTFS streams), a control or wildcard character, a trailing dot or space (Windows drops them), the DOS
//! device names, any component that is a symbolic link or junction, and a result whose canonical form is not under the
//! canonical root. A local process that swaps a directory for a link between the check and the use is not guarded
//! against.

use std::path::{Path, PathBuf};

/// Why a path was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The text is not an acceptable relative path.
    Name,
    /// It leaves the root, or goes through a link.
    Escape,
    /// There is nothing there.
    Missing,
}

fn device(name: &str) -> bool {
    let upper = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
        .is_some_and(|n| n.chars().count() == 1)
}

fn component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with(['.', ' '])
        && !name.contains(['\\', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && !device(name)
}

/// The existing file or directory that `relative` names under `root`; the empty text is the root.
///
/// # Errors
/// [`Refused`].
pub fn resolve(root: &Path, relative: &str) -> Result<PathBuf, Refused> {
    // Every name is judged before the file system is asked about any of them.
    if !relative.is_empty() && !relative.split('/').all(component) {
        return Err(Refused::Name);
    }
    let root = root.canonicalize().map_err(|_| Refused::Missing)?;
    let mut path = root.clone();
    if !relative.is_empty() {
        for name in relative.split('/') {
            path.push(name);
            let meta = path.symlink_metadata().map_err(|_| Refused::Missing)?;
            if meta.file_type().is_symlink() {
                return Err(Refused::Escape);
            }
        }
    }
    let full = path.canonicalize().map_err(|_| Refused::Missing)?;
    if full.starts_with(&root) {
        Ok(full)
    } else {
        Err(Refused::Escape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_climb_or_alias_are_refused() {
        let root = std::env::temp_dir();
        for bad in [
            "..",
            "a/../..",
            "/etc",
            "a//b",
            "./a",
            "C:/Windows",
            "c:",
            "a\\..\\b",
            "file:stream",
            "x.",
            "x ",
            "NUL",
            "nul.txt",
            "COM1",
            "a\0b",
            "a\nb",
        ] {
            assert_eq!(resolve(&root, bad), Err(Refused::Name), "{bad:?}");
        }
        assert!(component("common.txt"));
        assert!(component("compile"));
    }
}

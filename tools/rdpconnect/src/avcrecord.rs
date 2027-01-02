//! `--avc420-record DIR`: a stand-in for an `AVC420` decoder that writes what the server sends and decodes nothing,
//! made to learn how a real server uses the codec (MS-RDPEGFX 2.2.4.4). Giving the graphics driver a decoder is what
//! makes it offer `AVC420`. **The files hold screen content**: keep them out of any repository and treat them as the
//! capture they are.
//!
//! In `DIR`: `NNNNNN.bin` is the `bitmapData` of one command as received (metablock, then the H.264 Annex B byte
//! stream), and `avc420.txt` has one line per file: the surface, `destRect`, each region rectangle with its `qp`,
//! progressive bit and quality, and the offset of the byte stream in the file. A payload whose metablock does not
//! parse is written too and says so. No file is ever overwritten. A run that recorded nothing removes its empty index,
//! so that the directory can be used again. With `--reconnect` each connection has its own, `DIR/first` and
//! `DIR/second`.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rdpkit::avc420::{Avc420Decoder, Avc420Error, Avc420Unit, Yuv420Frame};

/// The index file.
pub const INDEX: &str = "avc420.txt";
/// Most payloads written in one run, a bound on what an unattended run can put on a disk.
pub const MAX_PAYLOADS: u32 = 10_000;
/// Most octets of payload written in one run.
pub const MAX_OCTETS: u64 = 1 << 30;

/// The recorder.
#[derive(Debug)]
pub struct Recorder {
    dir: PathBuf,
    index: File,
    count: u32,
    octets: u64,
}

impl Recorder {
    /// Creates `dir` if needed and the index in it.
    ///
    /// # Errors
    /// The I/O error, which includes an index that is already there.
    pub fn create(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let index = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(INDEX))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            count: 0,
            octets: 0,
        })
    }

    /// Writes one payload and its index line, which is `detail` after the sequence number.
    fn record(&mut self, data: &[u8], detail: &str) -> Result<(), &'static str> {
        let octets = self.octets.saturating_add(data.len() as u64);
        if self.count >= MAX_PAYLOADS || octets > MAX_OCTETS {
            return Err("not recorded: the recording bound is reached");
        }
        self.count += 1;
        self.octets = octets;
        let seq = self.count;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.dir.join(format!("{seq:06}.bin")))
            .and_then(|mut f| f.write_all(data))
            .and_then(|()| writeln!(self.index, "seq={seq} len={} {detail}", data.len()))
            .map_err(|_| "not recorded: a file could not be written")
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        // Only the index this recorder created, and only while it names nothing. A failure leaves it in place.
        if self.count == 0 {
            let _ = std::fs::remove_file(self.dir.join(INDEX));
        }
    }
}

impl Avc420Decoder for Recorder {
    fn decode(&mut self, unit: &Avc420Unit<'_>) -> Result<Yuv420Frame<'_>, Avc420Error> {
        let d = unit.dest_rect;
        let mut line = format!(
            "surface={} dest={},{},{},{} bitstream_offset={} regions={}",
            unit.surface_id,
            d.left,
            d.top,
            d.right,
            d.bottom,
            unit.bitmap_data.len() - unit.bitstream.len(),
            unit.regions.len()
        );
        for r in unit.regions {
            let (a, q) = (r.rect, r.quant);
            let _ = write!(
                line,
                " [{},{},{},{} qp={} p={} quality={}]",
                a.left,
                a.top,
                a.right,
                a.bottom,
                q.qp(),
                u8::from(q.progressive()),
                q.quality_val
            );
        }
        Err(Avc420Error(match self.record(unit.bitmap_data, &line) {
            Ok(()) => "recorded, not decoded",
            Err(e) => e,
        }))
    }

    fn rejected(&mut self, surface_id: u16, bitmap_data: &[u8]) {
        // The driver reports the command as failed; there is nowhere else to report a write error.
        let _ = self.record(
            bitmap_data,
            &format!("surface={surface_id} metablock=unparsed"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::avc420::{QuantQuality, Region};
    use rdpkit::egfx::Rect16;

    #[test]
    fn a_payload_is_written_whole_with_its_index_line_and_nothing_is_overwritten() {
        let dir = std::env::temp_dir().join(format!("rdpconnect-avc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut r = Recorder::create(&dir).unwrap();
        let rect = Rect16 {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        };
        let regions = [Region {
            rect,
            quant: QuantQuality {
                qp_val: 0x96,
                quality_val: 100,
            },
        }];
        let data = [9u8, 8, 7, 6, 5];
        let unit = Avc420Unit {
            surface_id: 7,
            dest_rect: rect,
            bitmap_data: &data,
            regions: &regions,
            bitstream: &data[2..],
        };
        assert_eq!(
            r.decode(&unit).unwrap_err(),
            Avc420Error("recorded, not decoded")
        );
        r.rejected(7, &[1]);
        assert_eq!(std::fs::read(dir.join("000001.bin")).unwrap(), data);
        assert_eq!(std::fs::read(dir.join("000002.bin")).unwrap(), [1]);
        assert_eq!(
            std::fs::read_to_string(dir.join(INDEX)).unwrap(),
            "seq=1 len=5 surface=7 dest=1,2,3,4 bitstream_offset=2 regions=1 [1,2,3,4 qp=22 p=1 quality=100]\n\
             seq=2 len=1 surface=7 metablock=unparsed\n"
        );
        assert!(Recorder::create(&dir).is_err(), "a second run");
        r.count = MAX_PAYLOADS;
        assert!(r.record(&[1], "").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_run_that_recorded_nothing_leaves_the_directory_usable() {
        let dir = std::env::temp_dir().join(format!("rdpconnect-avc-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        drop(Recorder::create(&dir).unwrap());
        assert!(!dir.join(INDEX).exists());
        let mut r = Recorder::create(&dir).unwrap();
        r.rejected(1, &[1]);
        drop(r);
        assert!(dir.join(INDEX).exists());
        assert!(Recorder::create(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

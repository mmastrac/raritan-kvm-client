//! A disk image file served as virtual media (native only).

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::SystemTime;

use anyhow::{bail, Context, Result};

use crate::vmedia::Medium;

pub struct Image {
    file: File,
    pub path: String,
    pub medium: Medium,
    writable: bool,
    /// Size and mtime when opened, to notice the file being replaced.
    stamp: (u64, Option<SystemTime>),
}

impl Image {
    /// An ISO image as a CD-ROM (2048-byte sectors), or a raw disk image as a
    /// removable USB drive (512-byte sectors), like the vendor's RedirectedImage.
    pub fn open(path: &str, cdrom: bool, writable: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(writable && !cdrom)
            .open(path)
            .with_context(|| format!("opening {path}"))?;
        let meta = file.metadata()?;
        let len = meta.len();
        let sector_size: u16 = if cdrom { 2048 } else { 512 };
        let sectors = len / sector_size as u64;
        if sectors == 0 {
            bail!("{path} is smaller than one {sector_size}-byte sector");
        }
        if len % sector_size as u64 != 0 {
            eprintln!("warning: {path} is not a whole number of {sector_size}-byte sectors; the tail is ignored");
        }
        Ok(Image {
            file,
            path: path.to_string(),
            medium: Medium { cdrom, sector_size, sectors, read_only: cdrom || !writable },
            writable,
            stamp: (len, meta.modified().ok()),
        })
    }

    /// Reopens the file, picking up a new size or contents.
    pub fn reopen(&mut self) -> Result<()> {
        *self = Image::open(&self.path, self.medium.cdrom, self.writable)?;
        Ok(())
    }

    /// True if the file on disk has changed since it was opened.
    pub fn changed_on_disk(&self) -> bool {
        match std::fs::metadata(&self.path) {
            Ok(m) => (m.len(), m.modified().ok()) != self.stamp,
            Err(_) => false,
        }
    }

    pub fn read_sectors(&mut self, start: u64, count: u64, buf: &mut Vec<u8>) -> std::io::Result<()> {
        let ss = self.medium.sector_size as u64;
        buf.clear();
        buf.resize((count * ss) as usize, 0);
        // Reads past the end come back as zeros rather than failing.
        let avail = self.medium.sectors.saturating_sub(start).min(count);
        if avail > 0 {
            self.file.seek(SeekFrom::Start(start * ss))?;
            self.file.read_exact(&mut buf[..(avail * ss) as usize])?;
        }
        Ok(())
    }

    pub fn write_sectors(&mut self, start: u64, data: &[u8]) -> std::io::Result<()> {
        let ss = self.medium.sector_size as u64;
        if self.medium.read_only {
            return Err(std::io::Error::other("the image is read-only"));
        }
        if start + (data.len() as u64).div_ceil(ss) > self.medium.sectors {
            return Err(std::io::Error::other("write past the end of the image"));
        }
        self.file.seek(SeekFrom::Start(start * ss))?;
        self.file.write_all(data)
    }
}

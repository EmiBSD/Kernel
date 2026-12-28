/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! `smoke --dump`: whether the crash dump that amd64's kernel wrote to its swap partition is what
//! OpenBSD's libkvm(3) reads there (`lib/libkvm/kvm_amd64.c`): the headers' block, then the memory
//! of each range it lists, up to the partition's end.
//!
//! What is asked of it, each by the dump alone but for what the boot said on the console:
//! - The ranges are the machine's memory: no less than the kernel's `real mem`, no more than QEMU gave,
//!   and what is missing is no more than [`KEPT`], the firmware's.
//! - Each range is in its place: the page that the kernel marked in it (`selftest=dump`,
//!   `kernel::selftest::mem::dump_marks`) has its own address. The memory below 640 KB, of which the
//!   page system has nothing, has the page tables of the first 2 MB instead.
//! - The kernel's constant data, found by its virtual address through the page tables that the header
//!   names, is the kernel file's.
//! - The message buffer is where the start of the kernel puts it, the end of the memory, and has the
//!   line that said where the dump goes.
//!
//! And of the disk: nothing was written in the partition before the headers, and what is before the
//! partition is as it was ([`Before`]), but for the file system, which the boot had mounted.

use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::Result;

/// A sector.
const SECTOR: u64 = 512;
/// A page.
const PAGE: u64 = 4096;
/// `CORE_CPU`, `MID_AMD64` and `KCORE_MAGIC`, as `CORE_SETMAGIC` puts them together.
const MIDMAG: u32 = 1 << 26 | 157 << 16 | 0x8fca;
/// The segment's header and the machine's, before the ranges.
const RANGES_AT: usize = 24;
/// The bytes that a machine's memory may have more than its dump: what the firmware keeps, and the
/// ranges that the start of the kernel leaves out (`kernel::base::memmap`: the hole below 1 MB and
/// the pieces of less than 32 MB). EDK2 keeps some 25 MB.
const KEPT: u64 = 64 << 20;
/// What a marked page starts with, before its address.
const MARK: [u8; 16] = *b"EMIBSD-DUMPMARK\0";
/// `MSGBUFSIZE`: the message buffer, its header included.
const MSGBUF: u64 = 32 * PAGE;
/// `MSG_MAGIC`.
const MSG_MAGIC: u64 = 0x0006_3061;
/// `struct msgbuf`'s header.
const MSG_HEADER: u64 = 40;
/// The address bits of a page table's entry.
const FRAME: u64 = 0x000f_ffff_ffff_f000;

/// The little-endian number of 8 bytes at `at`.
fn le64(b: &[u8], at: usize) -> Option<u64> {
    let b = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

/// The little-endian number of `n` bytes, 8 at most, at `at`.
fn le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(b.get(at..at.checked_add(n)?)?);
    Some(u64::from_le_bytes(v))
}

/// The `len` bytes at `at` of `file`.
fn read_at(file: &mut (impl Read + Seek), at: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut b = vec![0u8; len];
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(&mut b)?;
    Ok(b)
}

/// A range of the machine's memory in a dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: u64,
    size: u64,
    /// Where its bytes are in the file.
    at: u64,
}

impl Range {
    /// Whether the `len` bytes of physical memory at `pa` are its.
    fn has(&self, pa: u64, len: u64) -> bool {
        self.start <= pa
            && pa
                .checked_add(len)
                .is_some_and(|end| end <= self.start + self.size)
    }
}

/// A dump: what its headers' block says, and the file it is in.
struct Dump<F> {
    file: RefCell<F>,
    ranges: Vec<Range>,
    /// The kernel's top page table.
    ptdpaddr: u64,
}

impl<F: Read + Seek> Dump<F> {
    /// Reads the headers at `at` of `file`: the memory they list is the rest of the `len` bytes there.
    fn parse(mut file: F, at: u64, len: u64) -> std::result::Result<Self, String> {
        let head = read_at(&mut file, at, SECTOR as usize)
            .map_err(|e| format!("no block of headers: {e}"))?;
        let midmag = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        if midmag != MIDMAG {
            return Err(format!("c_midmag {midmag:#x}, not {MIDMAG:#x}"));
        }
        let size = le(&head, 4, 4);
        if size != Some(SECTOR - 8) {
            return Err(format!("c_size {size:?}"));
        }
        let ptdpaddr = le64(&head, 8).ok_or("no ptdpaddr")?;
        let n = le64(&head, 16).ok_or("no nmemsegs")?;
        let mut next = at + SECTOR;
        let mut ranges: Vec<Range> = Vec::new();
        for i in 0..n as usize {
            let range = RANGES_AT + 16 * i;
            let (Some(start), Some(size)) = (le64(&head, range), le64(&head, range + 8)) else {
                return Err(format!("{n} ranges in one block"));
            };
            let past = ranges.last().map_or(0, |r| r.start + r.size);
            let end = start.checked_add(size).filter(|_| size != 0);
            if start < past
                || end.is_none()
                || !start.is_multiple_of(PAGE)
                || !size.is_multiple_of(PAGE)
            {
                return Err(format!("range {i}: {size:#x} bytes at {start:#x}"));
            }
            ranges.push(Range {
                start,
                size,
                at: next,
            });
            next += size;
        }
        if ranges.is_empty() || next - at != len {
            return Err(format!(
                "{n} ranges and the headers are {} bytes, and the dump {len}",
                next - at
            ));
        }
        Ok(Dump {
            file: RefCell::new(file),
            ranges,
            ptdpaddr,
        })
    }

    /// The `len` bytes of physical memory at `pa` (`_kvm_pa2off`).
    fn physical(&self, pa: u64, len: usize) -> Option<Vec<u8>> {
        let r = self.ranges.iter().find(|r| r.has(pa, len as u64))?;
        read_at(&mut *self.file.borrow_mut(), r.at + (pa - r.start), len).ok()
    }

    /// The entry `index` of the page table at `table`.
    fn entry(&self, table: u64, index: u64) -> Option<u64> {
        le64(&self.physical((table & FRAME) + 8 * index, 8)?, 0)
    }

    /// Whether the memory is that of a machine of `given` bytes, whose kernel counted `real`: the
    /// bytes there are.
    fn whole(&self, given: u64, real: u64) -> std::result::Result<u64, String> {
        let total = self.ranges.iter().map(|r| r.size).sum();
        if total < real || total > given || given - total > KEPT {
            return Err(format!(
                "{total} bytes in the dump of a machine of {given}, whose kernel counts {real}"
            ));
        }
        Ok(total)
    }

    /// Whether each range is where the headers say: by the pages that the kernel marked at `marks`,
    /// and the range below 640 KB by the page tables of the first 2 MB, one after the other in it.
    fn in_place(&self, marks: &[u64]) -> std::result::Result<(), String> {
        for &pa in marks {
            let page = self.physical(pa, MARK.len() + 8);
            let page = page.ok_or(format!("the mark at {pa:#x} is in no range"))?;
            if page[..MARK.len()] != MARK || le64(&page, MARK.len()) != Some(pa) {
                return Err(format!("no mark at {pa:#x}"));
            }
        }
        let low = |r: &Range| {
            let mut table = self.ptdpaddr;
            let mut last = None;
            (0..3).all(|_| {
                let Some(next) = self.entry(table, 0).filter(|e| e & 1 != 0) else {
                    return false;
                };
                table = next & FRAME;
                let follows = last.is_none_or(|l| table == l + PAGE);
                last = Some(table);
                follows && r.has(table, PAGE)
            })
        };
        for r in &self.ranges {
            let marked = marks.iter().any(|&pa| r.has(pa, 1));
            if !(marked || r.start + r.size <= 640 << 10 && low(r)) {
                return Err(format!(
                    "nothing says that {:#x} is where the range of it is",
                    r.start
                ));
            }
        }
        Ok(())
    }

    /// Whether the message buffer, the last bytes of the memory, has `line`.
    fn said(&self, line: &str) -> std::result::Result<(), String> {
        let end = self.ranges.iter().map(|r| r.start + r.size).max();
        let at = end.and_then(|end| end.checked_sub(MSGBUF));
        let buffer = at.and_then(|at| self.physical(at, MSGBUF as usize));
        let buffer = buffer.ok_or("the last range is shorter than the message buffer")?;
        let sizes = (le64(&buffer, 0), le64(&buffer, 24));
        if sizes != (Some(MSG_MAGIC), Some(MSGBUF - MSG_HEADER)) {
            return Err(format!("no message buffer at the end: {sizes:x?}"));
        }
        if !buffer.windows(line.len()).any(|w| w == line.as_bytes()) {
            return Err(format!("the message buffer of the dump has no {line:?}"));
        }
        Ok(())
    }

    /// Where the kernel's `va` is, and how many bytes from there on are in the same page
    /// (`_kvm_kvatop`).
    fn translate(&self, va: u64) -> Option<(u64, u64)> {
        let mut table = self.ptdpaddr;
        for shift in [39, 30, 21, 12] {
            let entry = self.entry(table, va >> shift & 511)?;
            // libkvm knows no page of 1 GB: it would read one as a table.
            let large = entry & 1 << 7 != 0;
            if entry & 1 == 0 || large && shift == 30 {
                return None;
            }
            if shift == 12 || large && shift == 21 {
                let size = 1u64 << shift;
                let at = va & (size - 1);
                return Some(((entry & FRAME & !(size - 1)) + at, size - at));
            }
            table = entry;
        }
        None
    }

    /// Whether the kernel's memory at `va` is `want`; the first address where it is not.
    fn compare(&self, va: u64, want: &[u8]) -> std::result::Result<(), String> {
        let mut done = 0;
        while done < want.len() {
            let at = va + done as u64;
            let Some((pa, left)) = self.translate(at) else {
                return Err(format!("{at:#x} is not mapped"));
            };
            // A page at a time: the ranges end anywhere in a large one.
            let n = left.min(PAGE - pa % PAGE).min((want.len() - done) as u64) as usize;
            if self.physical(pa, n).as_deref() != Some(&want[done..done + n]) {
                return Err(format!("{at:#x}, at {pa:#x}, is not the kernel file's"));
            }
            done += n;
        }
        Ok(())
    }
}

/// The segments of the ELF file `elf` that are only read (`PF_R` alone): their addresses and bytes, up
/// to what boot(8) fills with random numbers (`PT_OPENBSD_RANDOMIZE`), which ends them.
fn constants(elf: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let (at, size, n) = (
        le64(elf, 32)? as usize,
        le(elf, 54, 2)? as usize,
        le(elf, 56, 2)? as usize,
    );
    /// `PT_LOAD`.
    const LOAD: u64 = 1;
    /// `PT_OPENBSD_RANDOMIZE`.
    const RANDOMIZE: u64 = 0x65a3_dbe6;
    // The type and the flags, then the offset, the address and the bytes in the file.
    let mut segments = Vec::new();
    for i in 0..n {
        let ph = elf.get(at + i * size..)?;
        let kind = (le(ph, 0, 4)?, le(ph, 4, 4)?);
        segments.push((kind, le64(ph, 8)?, le64(ph, 16)?, le64(ph, 32)?));
    }
    let random = segments.iter().filter(|s| s.0.0 == RANDOMIZE).map(|s| s.2);
    let random = random.min().unwrap_or(u64::MAX);
    let mut found = Vec::new();
    for &(_, offset, va, len) in segments.iter().filter(|s| s.0 == (LOAD, 4)) {
        let len = len.min(random.saturating_sub(va));
        found.push((va, elf.get(offset as usize..(offset + len) as usize)?));
    }
    Some(found)
}

/// The block of the partition where the last dump that `serial` tells of starts: the line's end is
/// `offset N`.
fn told(serial: &str) -> Option<(&str, u64)> {
    // The console may send the return after the line feed: it is then the next line's.
    let line = serial
        .lines()
        .map(str::trim)
        .rfind(|l| l.starts_with("dumping to dev "))?;
    Some((line, line.rsplit(' ').next()?.parse().ok()?))
}

/// The numbers after `what` on the lines of `serial`, up to what is no digit of base `radix`.
fn numbers(serial: &str, what: &str, radix: u32) -> Vec<u64> {
    let number = |l: &str| {
        let l = &l[l.find(what)? + what.len()..];
        let end = l.find(|c: char| !c.is_digit(radix)).unwrap_or(l.len());
        u64::from_str_radix(&l[..end], radix).ok()
    };
    serial.lines().filter_map(number).collect()
}

/// Partition `b` of the disklabel `label`: its first sector and how many there are; `None` when it is
/// no swap.
pub(crate) fn swap_of(label: &[u8]) -> Option<(u64, u64)> {
    /// `d_partitions[1]`.
    const B: usize = 148 + 16;
    let swap = le(label, B + 12, 1)? == 1;
    let (size, first) = (le(label, B, 4)?, le(label, B + 4, 4)?);
    swap.then_some((first, size))
}

/// What a boot that dumps may not change of its image, but for the file system: the MBR and the label,
/// with all that is before and between them, and the EFI system partition, which is what is between
/// the file system and the swap (`efiboot.rs`).
#[derive(PartialEq, Eq)]
pub(crate) struct Before {
    lead: Vec<u8>,
    esp: Vec<u8>,
    /// The swap: its first sector and how many there are.
    swap: (u64, u64),
}

impl Before {
    /// Of `image`, as it is.
    pub(crate) fn read(image: &Path) -> Result<Before> {
        let mut file = File::open(image).map_err(|e| format!("{}: {e}", image.display()))?;
        Self::of(&mut file)
    }

    /// [`Before::read`] of an open image.
    fn of(file: &mut (impl Read + Seek)) -> Result<Before> {
        // The label is in the second sector of the OpenBSD partition.
        let lead = read_at(file, 0, 66 * SECTOR as usize)?;
        let swap = swap_of(&lead[65 * SECTOR as usize..]);
        let swap = swap.ok_or("the image has no swap partition")?;
        let esp = crate::efiboot::ESP_SECTORS;
        let first = swap.0.checked_sub(esp).ok_or("a swap before the ESP")?;
        let esp = read_at(file, first * SECTOR, (esp * SECTOR) as usize)?;
        Ok(Before { lead, esp, swap })
    }
}

/// Checks the dump in the swap partition of `image`, which was `before` when it booted, whose kernel is
/// the file `kernel` and whose machine had `mib` megabytes, against what the boot said on `serial`. One
/// line of what it is.
pub(crate) fn check(
    image: &Path,
    before: &Before,
    kernel: &Path,
    mib: u32,
    serial: &str,
) -> Result<String> {
    let (line, dumplo) = told(serial).ok_or("the boot told of no dump")?;
    let mut file = File::open(image).map_err(|e| format!("{}: {e}", image.display()))?;
    let after = Before::of(&mut file)?;
    if after.lead != before.lead {
        return Err("the MBR or the label is not what it was".into());
    }
    if after.esp != before.esp {
        return Err("the EFI system partition is not what it was".into());
    }
    let (first, sectors) = before.swap;
    let length = sectors
        .checked_sub(dumplo)
        .ok_or("the dump starts past its partition")?;
    let ahead = read_at(&mut file, first * SECTOR, (dumplo * SECTOR) as usize)?;
    if ahead.iter().any(|&b| b != 0) {
        return Err("the partition was written before the dump's place".into());
    }

    let dump = Dump::parse(file, (first + dumplo) * SECTOR, length * SECTOR)?;
    let real = numbers(serial, "real mem = ", 10);
    let total = dump.whole(u64::from(mib) << 20, *real.last().ok_or("no real mem")?)?;
    let marks = numbers(serial, "selftest: dump mark at 0x", 16);
    dump.in_place(&marks)?;
    let elf = std::fs::read(kernel).map_err(|e| format!("{}: {e}", kernel.display()))?;
    let constants = constants(&elf).filter(|c| !c.is_empty());
    let constants = constants.ok_or("the kernel file has no segment that is only read")?;
    for (va, want) in &constants {
        dump.compare(*va, want)?;
    }
    dump.said(line)?;
    let same: usize = constants.iter().map(|(_, b)| b.len()).sum();
    Ok(format!(
        "the dump at block {dumplo} is {} MB of the machine's {mib}, in {} ranges, {} of them \
         marked, with the kernel's {} KB of constant data and its message buffer",
        total >> 20,
        dump.ranges.len(),
        marks.len(),
        same >> 10
    ))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Cursor;

    /// Where [`dump`]'s kernel has a page of data.
    const VA: u64 = 0xffff_ffff_8120_3000;
    /// Its second range: 33 pages, a marked one, and the message buffer.
    const HIGH: u64 = 0x20_0000;
    /// Its data's page and the marked one.
    const DATA: u64 = HIGH;
    /// The bytes of its two ranges, and where they are in its file.
    const LOW_BYTES: usize = 10 * PAGE as usize;
    const HEAD: usize = SECTOR as usize;

    /// A dump of two ranges, 10 pages at 0x1000 and [`HIGH`]'s: the page tables of `VA` at 0x2000 to
    /// 0x5000, those of address 0 at 0x7000 to 0x9000.
    fn dump() -> Vec<u8> {
        let mut b = vec![0u8; HEAD + LOW_BYTES + 33 * PAGE as usize];
        b[..4].copy_from_slice(&MIDMAG.to_be_bytes());
        b[4..8].copy_from_slice(&504u32.to_le_bytes());
        let words = [0x2000, 2, 0x1000, LOW_BYTES as u64, HIGH, 33 * PAGE];
        for (i, w) in words.iter().enumerate() {
            b[8 + 8 * i..16 + 8 * i].copy_from_slice(&w.to_le_bytes());
        }
        let mut entry = |table: u64, index: u64, to: u64| {
            let at = HEAD + (table - 0x1000 + 8 * index) as usize;
            b[at..at + 8].copy_from_slice(&(to | 1).to_le_bytes());
        };
        for (i, shift) in [39, 30, 21, 12].into_iter().enumerate() {
            let table = 0x2000 + i as u64 * PAGE;
            let next = if shift == 12 { DATA } else { table + PAGE };
            entry(table, VA >> shift & 511, next);
        }
        for (table, next) in [(0x2000, 0x7000), (0x7000, 0x8000), (0x8000, 0x9000)] {
            entry(table, 0, next);
        }
        let high = &mut b[HEAD + LOW_BYTES..];
        high[..16].copy_from_slice(&MARK);
        high[16..24].copy_from_slice(&HIGH.to_le_bytes());
        let msgbuf = &mut high[PAGE as usize..];
        msgbuf[..8].copy_from_slice(&MSG_MAGIC.to_le_bytes());
        msgbuf[24..32].copy_from_slice(&(MSGBUF - MSG_HEADER).to_le_bytes());
        msgbuf[70..78].copy_from_slice(b"\ndumping");
        b
    }

    /// [`Dump::parse`] of `b`, after a sector that is not the dump's.
    fn parse(b: &[u8]) -> std::result::Result<Dump<Cursor<Vec<u8>>>, String> {
        let mut file = vec![0xff; HEAD];
        file.extend(b);
        Dump::parse(Cursor::new(file), SECTOR, b.len() as u64)
    }

    #[test]
    fn the_kernels_memory_is_found_through_the_dumps_own_tables() {
        let mut b = dump();
        let d = parse(&b).unwrap();
        assert_eq!(d.translate(VA + 2), Some((DATA + 2, PAGE - 2)));
        assert_eq!(d.compare(VA, b"EMIBSD-"), Ok(()));
        assert!(d.compare(VA, b"EMIBSD+").is_err());
        let e = d.compare(VA + PAGE, b"data").unwrap_err();
        assert!(e.contains("not mapped"), "{e}");
        // Past a range, and across two.
        assert_eq!(d.physical(0xb000, 1), None);
        assert_eq!(d.physical(0xaffc, 8), None);
        assert_eq!(d.physical(0xaffc, 4), Some(vec![0; 4]));

        // A page of 2 MB is one; of 1 GB, which libkvm does not know, none.
        let entry = |shift: u64| {
            let table = 0x2000 + (39 - shift) / 9 * PAGE;
            HEAD + (table - 0x1000 + 8 * (VA >> shift & 511)) as usize
        };
        b[entry(21)..][..8].copy_from_slice(&(0x40_0000u64 | 0x81).to_le_bytes());
        let at = VA & 0x1f_ffff;
        let want = Some((0x40_0000 + at, 0x20_0000 - at));
        assert_eq!(parse(&b).unwrap().translate(VA), want);
        b[entry(30)] |= 0x80;
        assert_eq!(parse(&b).unwrap().translate(VA), None);
    }

    #[test]
    fn a_dump_that_is_not_what_its_header_says_is_refused() {
        let good = dump();
        // The magic, the size, fewer ranges, more than the block has, an address and a size that are
        // no page's, and a second range before the first.
        for (at, byte) in [
            (0, 0),
            (4, 0),
            (16, 1),
            (16, 31),
            (25, 0x11),
            (33, 0x91),
            (42, 0),
        ] {
            let mut b = good.clone();
            b[at] = byte;
            assert!(parse(&b).is_err(), "byte {at}");
        }
        assert!(parse(&good[..good.len() - HEAD]).is_err());
        assert!(parse(&good[..100]).is_err());
    }

    #[test]
    fn the_ranges_are_the_machines_memory() {
        let d = parse(&dump()).unwrap();
        let total = 43 * PAGE;
        assert_eq!(d.whole(total, total), Ok(total));
        assert_eq!(d.whole(total + KEPT, total - PAGE), Ok(total));
        for (given, real) in [
            (total + KEPT + 1, total),
            (total - 1, total),
            (total, total + 1),
        ] {
            assert!(d.whole(given, real).is_err(), "{given} {real}");
        }
    }

    #[test]
    fn each_range_has_something_that_says_where_it_is() {
        let good = dump();
        let d = parse(&good).unwrap();
        assert_eq!(d.in_place(&[HIGH]), Ok(()));
        // No mark in the second range, a mark in none, and one that is not there.
        for marks in [&[][..], &[HIGH, 0x80_0000], &[HIGH, 0x1000]] {
            assert!(d.in_place(marks).is_err(), "{marks:x?}");
        }
        // The page of another address, which is what a range that slipped has.
        let mut b = good.clone();
        b[HEAD + LOW_BYTES + 17] ^= 0x10;
        assert!(parse(&b).unwrap().in_place(&[HIGH]).is_err());
        // The low tables: not one after the other, or missing.
        for (at, byte) in [(1, 0x90), (0, 0)] {
            let mut b = good.clone();
            b[HEAD + 0x7000 - 0x1000 + at] = byte;
            assert!(parse(&b).unwrap().in_place(&[HIGH]).is_err(), "{at}");
        }
    }

    #[test]
    fn the_message_buffer_is_at_the_end_of_the_memory() {
        let mut b = dump();
        assert_eq!(parse(&b).unwrap().said("dumping"), Ok(()));
        assert!(parse(&b).unwrap().said("dumped").is_err());
        // The same words elsewhere are no message buffer's.
        b[HEAD + LOW_BYTES + PAGE as usize] = 0;
        let e = parse(&b).unwrap().said("dumping").unwrap_err();
        assert!(e.contains("no message buffer"), "{e}");
    }

    #[test]
    fn what_is_before_the_swap_is_known() {
        let esp = crate::efiboot::ESP_SECTORS;
        let swap = 100 + esp;
        let mut disk = vec![0u8; (swap * SECTOR) as usize];
        let label = &mut disk[65 * HEAD..][..HEAD];
        label[148 + 16..][..4].copy_from_slice(&8u32.to_le_bytes());
        label[148 + 20..][..4].copy_from_slice(&(swap as u32).to_le_bytes());
        label[148 + 28] = 1;
        let of = |disk: &[u8]| Before::of(&mut Cursor::new(disk)).unwrap();
        let before = of(&disk);
        assert_eq!(before.swap, (swap, 8));
        // The file system's bytes are its own; the MBR's, the label's and the ESP's, first and last,
        // are not.
        for (sector, same) in [
            (66, true),
            (99, true),
            (0, false),
            (65, false),
            (100, false),
            (swap - 1, false),
        ] {
            let mut d = disk.clone();
            d[(sector * SECTOR) as usize] ^= 1;
            assert_eq!(of(&d) == before, same, "{sector}");
        }
    }

    #[test]
    fn the_numbers_of_the_console_are_read() {
        let serial = "real mem = 268 (0MB)\r\nselftest: dump mark at 0x1f000\r\n\
                      selftest: dump mark at 0x20\r\n";
        assert_eq!(numbers(serial, "real mem = ", 10), [268]);
        let marks = numbers(serial, "selftest: dump mark at 0x", 16);
        assert_eq!(marks, [0x1f000, 0x20]);
        assert!(numbers(serial, "avail mem = ", 10).is_empty());
    }

    #[test]
    fn the_kernels_constants_are_these() {
        let sys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sys");
        for (file, line) in [
            (
                "kernel/selftest/mem.rs",
                "const DUMP_MARK: [u8; 16] = *b\"EMIBSD-DUMPMARK\\0\";",
            ),
            (
                "hal/arch/amd64/include/param.rs",
                "pub const MSGBUFSIZE: usize = 32 * PAGE_SIZE;",
            ),
        ] {
            let text = std::fs::read_to_string(sys.join(file)).unwrap();
            assert!(text.contains(line), "{file}");
        }
    }

    #[test]
    fn the_place_is_the_last_line_that_tells_it() {
        let line = "dumping to dev 4,1 offset 7";
        for end in ["\r\n", "\n\r"] {
            let serial = ["a", "", line, "dump 1 ", ""].join(end);
            assert_eq!(told(&serial), Some((line, 7)), "{end:?}");
        }
        assert_eq!(told("dump to dev 4,1 not possible"), None);
    }

    /// An ELF file with a segment of code, one that is only read and ends in random numbers, and data.
    #[test]
    fn the_constants_end_where_the_random_numbers_start() {
        let mut elf = vec![0u8; 64 + 4 * 56 + 0x100];
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&4u16.to_le_bytes());
        let segments = [
            (1u32, 5u32, 0x10u64, 0x1000u64, 0x20u64),
            (1, 4, 0x130, 0x2000, 0x40),
            (1, 6, 0x180, 0x3000, 0x10),
            (0x65a3_dbe6, 4, 0x150, 0x2020, 0x20),
        ];
        for (i, (t, flags, offset, va, len)) in segments.into_iter().enumerate() {
            let ph = &mut elf[64 + 56 * i..][..56];
            ph[..4].copy_from_slice(&t.to_le_bytes());
            ph[4..8].copy_from_slice(&flags.to_le_bytes());
            ph[8..16].copy_from_slice(&offset.to_le_bytes());
            ph[16..24].copy_from_slice(&va.to_le_bytes());
            ph[32..40].copy_from_slice(&len.to_le_bytes());
        }
        assert_eq!(constants(&elf), Some(vec![(0x2000, &elf[0x130..0x150])]));
        elf[64 + 3 * 56] = 0;
        assert_eq!(constants(&elf), Some(vec![(0x2000, &elf[0x130..0x170])]));
        assert_eq!(constants(&elf[..100]), None);
    }
}
/* </TESTS> */

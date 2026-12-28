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

/*
 * Copyright (c) 2006 Gordon Willem Klok <gklok@cogeco.ca>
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
/*
 * Copyright (c) 2006 Gordon Willem Klok <gklok@cogeco.ca>
 * Copyright (c) 2005 Jordan Hargrave
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! SMBIOS (DMTF DSP0134), what the firmware says of the machine: its entry point, its table of
//! structures and the strings that become `hw.vendor`, `hw.product`, `hw.version`, `hw.serialno`
//! and `hw.uuid`. `bios.c`'s readers, over bytes copied from the firmware's memory; bios(4)
//! (`kernel::dev::amd64::bios`) finds and copies them.
//!
//! Upstream: sys/arch/amd64/amd64/bios.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/smbiosvar.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/bios.rs@e8249449d905
//! LZ: sys/arch/amd64/include/smbiosvar.rs@e8249449d905
//!
//! Nothing here is a machine's: arm64's smbios(4), when it is written, reads its tables with this
//! module, whose [`EntryPoint`] then gains the version 3 one.
//!
//! **The tables are the firmware's data.** Every length, count, index and offset in them is only
//! ever compared with the bytes there are: a read past them is 0, a search ends with them, and a
//! walk goes forward by two bytes at least at each structure.
//!
//! ## Redesign
//! - The entry point is found in the bytes that may be read, a slice, and is returned as its
//!   fields ([`EntryPoint`]), not as a pointer into them: one cut short by their end is none.
//! - The table is a slice too, and a structure a place in it ([`Structure`]), where the C has
//!   pointers and a length it compares them with. The `cookie`, by which a caller goes on to the
//!   next structure of a type, is an iterator ([`Smbios::structures`]), which counts the same.
//! - The structures of `<machine/smbiosvar.h>` are the offsets of the fields that are read:
//!   nothing overlays the firmware's bytes.
//! - The strings are gathered first ([`Smbios::info`]); who asks for them sets the machine's
//!   names and prints them, in the C's order.
//!
//! ## Deviations
//! - A formatted area cut by the table's end reads as 0 past it.
//! - `smbios_bios_date`, `smbios_bios_version` and the three `smbios_board_*` are not globals:
//!   only drm(4), which is not ported, reads them, and [`smbios`] gives the table they are in.
//! - `struct smb3hdr`, `struct smbios_enclosure`, `struct smbios_cpu`, `struct smbios_ipmi` and the
//!   numbers of the types that nothing asks for wait for who reads them.

use hal::mem::malloc::MArray;
use hal::sync::once::OnceStatic;
use libkern::string::strncasecmp::strncasecmp;

/// `SMBIOS_START`: where the BIOS's entry point may be, in the ISA hole.
pub const SMBIOS_START: usize = 0xf_0000;
/// `SMBIOS_END`: the last byte of that area.
pub const SMBIOS_END: usize = 0xf_ffff;

/// `SMBIOS_UUID_REPLEN`: 16 zero padded values, 4 hyphens, 1 null.
pub const SMBIOS_UUID_REPLEN: usize = 37;

/// `SMBIOS_TYPE_BIOS`.
pub const SMBIOS_TYPE_BIOS: u8 = 0;
/// `SMBIOS_TYPE_SYSTEM`.
pub const SMBIOS_TYPE_SYSTEM: u8 = 1;
/// `SMBIOS_TYPE_BASEBOARD`.
pub const SMBIOS_TYPE_BASEBOARD: u8 = 2;
/// `SMBIOS_TYPE_EOT`: end of table.
pub const SMBIOS_TYPE_EOT: u8 = 127;

/// `sizeof(struct smbhdr)`: the version 2 entry point.
pub const SMBHDR_LEN: usize = 0x1f;
/// Where its length is (`len`).
pub const SMBHDR_LEN_AT: usize = 5;
/// `sizeof(struct smbtblhdr)`: the type, the length and the handle, at the start of every structure.
const SMBTBLHDR_LEN: usize = 4;

/// The fields of the BIOS information (type 0, DSP0134 3.3.1) that are read, as offsets in the
/// formatted area: string numbers.
pub mod bios_info {
    /// `vendor`.
    pub const VENDOR: usize = 0;
    /// `version`.
    pub const VERSION: usize = 1;
    /// `release`: the date.
    pub const RELEASE: usize = 4;
}

/// Those of the system information (type 1, 3.3.2) and, but for [`UUID`](system_info::UUID), of
/// the base board's (type 2, 3.3.3), which has them in the same places.
mod system_info {
    /// `vendor`.
    pub const VENDOR: usize = 0;
    /// `product`.
    pub const PRODUCT: usize = 1;
    /// `version`.
    pub const VERSION: usize = 2;
    /// `serial`.
    pub const SERIAL: usize = 3;
    /// `uuid`, from SMBIOS 2.1 on.
    pub const UUID: usize = 4;
}

/// `smbios_uninfo[]`: what an uninformative string starts with.
const SMBIOS_UNINFO: [&[u8]; 4] = [b"System", b"Not ", b"To be", b"SYS-"];

/// The bytes of a string that are read: the C's callers' `char[64]`.
const STRING_LEN: usize = 64;

/// What an entry point says of the structure table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryPoint {
    /// `majrev`: the specification's major revision.
    pub major: u8,
    /// `minrev`: its minor revision.
    pub minor: u8,
    /// `addr`: the table's physical address.
    pub addr: u32,
    /// `size`: its length in bytes.
    pub size: u16,
    /// `count`: the number of structures in it.
    pub count: u16,
}

/// `smbios_find(p)`: the version 2 entry point that `p` starts with, if its anchor, its
/// intermediate anchor (`_DMI_`) and both checksums are right.
pub fn smbios_find(p: &[u8]) -> Option<EntryPoint> {
    let sum = |b: &[u8]| b.iter().fold(0u8, |c, &x| c.wrapping_add(x));

    if !p.starts_with(b"_SM_") {
        return None;
    }
    let len = *p.get(SMBHDR_LEN_AT)?;
    if sum(p.get(..usize::from(len))?) != 0 {
        return None;
    }
    let dmi = p.get(0x10..SMBHDR_LEN)?;
    if !dmi.starts_with(b"_DMI_") || sum(dmi) != 0 {
        return None;
    }
    let two = |at: usize| u16::from_le_bytes([p[at], p[at + 1]]);
    Some(EntryPoint {
        major: p[6],
        minor: p[7],
        addr: u32::from(two(0x18)) | u32::from(two(0x1a)) << 16,
        size: two(0x16),
        count: two(0x1c),
    })
}

/// `smbios_find(PMAP_DIRECT_MAP(pa))`: the entry point at the physical address `pa`, whose length,
/// which its checksum covers, is in it. `read` copies what is at an address, and answers false when
/// it may not.
pub fn smbios_find_at(pa: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<EntryPoint> {
    let mut p = [0; u8::MAX as usize];
    if !read(pa, &mut p[..SMBHDR_LEN]) {
        return None;
    }
    let len = usize::from(p[SMBHDR_LEN_AT]).max(SMBHDR_LEN);
    let p = &mut p[..len];
    if !read(pa, p) {
        return None;
    }
    smbios_find(p)
}

/// Copies the table that the entry point at `pa` names to the start of `table`, with `read` as
/// [`smbios_find_at`]'s; the entry point when both are there and there is room.
pub fn smbios_copy(
    pa: u64,
    table: &mut [u8],
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<EntryPoint> {
    let e = smbios_find_at(pa, read)?;
    read(u64::from(e.addr), table.get_mut(..usize::from(e.size))?).then_some(e)
}

/// The first entry point of `area`, the bytes from [`SMBIOS_START`] to [`SMBIOS_END`]: one may
/// start at every sixteenth byte.
pub fn smbios_search(area: &[u8]) -> Option<EntryPoint> {
    (0..area.len())
        .step_by(16)
        .find_map(|at| smbios_find(&area[at..]))
}

/// `smbios_entry`: the table of structures and what the entry point says of it.
#[derive(Clone, Copy)]
pub struct Smbios<'a> {
    /// `mjr`: the specification's major revision.
    pub major: u8,
    /// `min`: its minor revision.
    pub minor: u8,
    /// `count`: the number of structures.
    pub count: u16,
    /// `addr` and `len`: the table.
    pub table: &'a [u8],
}

/// A structure of the table, which [`Smbios::structures`] found: `struct smbtable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Structure<'a> {
    /// The whole table: a string may lie anywhere after the structure's formatted area.
    table: &'a [u8],
    /// Where the structure starts in it.
    at: usize,
}

impl Structure<'_> {
    /// The byte of the formatted area at `at`, which counts from the end of the structure's
    /// header; 0 past the table's end.
    pub fn byte(&self, at: usize) -> u8 {
        byte_at(self.table, self.at + SMBTBLHDR_LEN + at)
    }

    /// `smbios_get_string(st, indx, dest, 64)`: the string number `index`, from 1 on, as the 64
    /// bytes from its start; `None` when there is no such string, or when it lies within 64 bytes
    /// of the table's end.
    fn string(&self, index: u8) -> Option<[u8; STRING_LEN]> {
        let t = self.table;
        let mut va = self.at + usize::from(byte_at(t, self.at + 1));
        let mut i = 1;
        while i < index && byte_at(t, va) != 0 {
            va = t.get(va..)?.iter().position(|&c| c == 0)? + va + 1;
            i += 1;
        }
        // The C's `va + len < end`: the table's last 64 bytes give no string.
        let s = t.get(va..va + STRING_LEN + 1)?;
        (i == index).then(|| {
            let mut dest = [0; STRING_LEN];
            dest[..STRING_LEN - 1].copy_from_slice(&s[..STRING_LEN - 1]);
            dest
        })
    }

    /// The string whose number is the byte at `field`: `None` when there is none, `Some(None)`
    /// when [`fixstring`] says that it tells nothing.
    pub fn named(&self, field: usize) -> Option<Option<SmbiosString>> {
        self.string(self.byte(field)).map(fixstring)
    }
}

/// The byte of `t` at `at`, 0 past its end.
fn byte_at(t: &[u8], at: usize) -> u8 {
    t.get(at).copied().unwrap_or(0)
}

/// Past the set of strings that starts at `va`: past its two NULs, or past the table's end.
fn skip_strings(t: &[u8], va: usize) -> usize {
    let two = t.get(va..).map_or(&[][..], |s| s).windows(2);
    va + 2 + two.take_while(|w| *w != [0, 0]).count()
}

impl<'a> Smbios<'a> {
    /// `smbios_find_table(type, st)`, called until it answers 0: the structures of the type
    /// `kind`, in the table's order, up to the end of the table, to its
    /// [`SMBIOS_TYPE_EOT`] or to as many structures as the entry point counts.
    pub fn structures(self, kind: u8) -> impl Iterator<Item = Structure<'a>> {
        let table = self.table;
        let (mut va, mut left) = (0, self.count);
        core::iter::from_fn(move || {
            let at = va;
            if left == 0 || at + SMBTBLHDR_LEN >= table.len() {
                return None;
            }
            left -= 1;
            va = skip_strings(table, at + usize::from(byte_at(table, at + 1)));
            Some(Structure { table, at })
        })
        // The end of the table is of a type that may be asked for.
        .scan(false, move |end, st| {
            let of = byte_at(table, st.at);
            let past = core::mem::replace(end, of == SMBIOS_TYPE_EOT);
            (!past).then_some((of, st))
        })
        .filter_map(move |(of, st)| (of == kind).then_some(st))
    }

    /// The first of them.
    pub fn first(self, kind: u8) -> Option<Structure<'a>> {
        self.structures(kind).next()
    }

    /// `smbios_info`'s strings; `None` before SMBIOS 2, and without the system information, which
    /// the specification requires among others: if it is not there we do not bother with this
    /// SMBIOS implementation.
    pub fn info(self) -> Option<SmbiosInfo> {
        use system_info::{PRODUCT, SERIAL, UUID, VENDOR, VERSION};

        if self.major < 2 {
            return None;
        }
        let sys = self.first(SMBIOS_TYPE_SYSTEM)?;
        let board = self.first(SMBIOS_TYPE_BASEBOARD);
        // Some implementations have no system vendor or product strings, some have very
        // uninformative data, which is harder to work around, and we must rely upon various
        // heuristics to detect this. In both cases we attempt to fall back on the base board
        // information, in the perhaps naive belief that motherboard vendors will supply it.
        let own = |field| sys.named(field).flatten();
        let or_board = |field| own(field).or_else(|| board?.named(field).flatten());
        let uuid = (self.major > 2 || self.minor >= 1)
            .then(|| SmbiosUuid::new(core::array::from_fn(|i| sys.byte(UUID + i))));

        Some(SmbiosInfo {
            vendor: or_board(VENDOR),
            prod: or_board(PRODUCT),
            ver: own(VERSION),
            serial: own(SERIAL),
            uuid,
        })
    }
}

/// A string of a structure, without the blanks around it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SmbiosString {
    /// The string, in the first `len` bytes.
    text: [u8; STRING_LEN],
    /// Its length.
    len: usize,
}

impl SmbiosString {
    /// It.
    pub fn as_bytes(&self) -> &[u8] {
        &self.text[..self.len]
    }
}

/// `fixstring(s)`: `None` for a string that tells nothing (`smbios_uninfo[]`) or is of blanks
/// alone; else the string without its leading and trailing blanks.
fn fixstring(s: [u8; STRING_LEN]) -> Option<SmbiosString> {
    if SMBIOS_UNINFO
        .iter()
        .any(|u| strncasecmp(&s, u, u.len()) == 0)
    {
        return None;
    }
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    let start = s[..end].iter().position(|&c| c != b' ')?;
    let len = end
        - start
        - s[start..end]
            .iter()
            .rev()
            .take_while(|&&c| c == b' ')
            .count();
    let mut text = [0; STRING_LEN];
    text[..len].copy_from_slice(&s[start..start + len]);
    Some(SmbiosString { text, len })
}

/// The system's UUID.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SmbiosUuid {
    /// All zero: not present (`SMBIOS_UUID_NPRESENT`).
    NotPresent,
    /// All 0xff: present but not set (`SMBIOS_UUID_NSET`).
    NotSet,
    /// It.
    Set([u8; 16]),
}

impl SmbiosUuid {
    fn new(uuid: [u8; 16]) -> Self {
        match uuid {
            [0, ..] if uuid == [0; 16] => Self::NotPresent,
            [0xff, ..] if uuid == [0xff; 16] => Self::NotSet,
            _ => Self::Set(uuid),
        }
    }
}

/// `SMBIOS_UUID_REP` of `u`, without the NUL of its [`SMBIOS_UUID_REPLEN`] bytes: section 3.5 of
/// "UUIDs and GUIDs", <http://www.opengroup.org/dce/info/draft-leach-uuids-guids-01.txt>.
pub fn smbios_uuid_rep(u: &[u8; 16]) -> [u8; SMBIOS_UUID_REPLEN - 1] {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut rep = [b'-'; SMBIOS_UUID_REPLEN - 1];
    let mut at = 0;
    for (i, &b) in u.iter().enumerate() {
        // The hyphens are before the bytes 4, 6, 8 and 10.
        at += usize::from(matches!(i, 4 | 6 | 8 | 10));
        rep[at] = HEX[usize::from(b >> 4)];
        rep[at + 1] = HEX[usize::from(b & 0xf)];
        at += 2;
    }
    rep
}

/// The strings that `smbios_info` keeps.
#[derive(Clone, Copy)]
pub struct SmbiosInfo {
    /// `hw_vendor`: the system's vendor, else the board's.
    pub vendor: Option<SmbiosString>,
    /// `hw_prod`: the system's product, else the board's.
    pub prod: Option<SmbiosString>,
    /// `hw_ver`.
    pub ver: Option<SmbiosString>,
    /// `hw_serial`.
    pub serial: Option<SmbiosString>,
    /// `hw_uuid`; `None` before SMBIOS 2.1, which has none.
    pub uuid: Option<SmbiosUuid>,
}

/// The comBIOS's signature of a Soekris board.
const SOEKRIS_SIGNATURE: &[u8] = b"Soekris Engineering";
/// The only Soekris platform that can run amd64.
const SOEKRIS_NET6501: &[u8] = b"net6501";

/// The Soekris comBIOS of `area`, the BIOS's: the vendor, and the product when it is found after
/// the vendor; `None` when the board is not one.
pub fn soekris_search(area: &[u8]) -> Option<(&'static [u8], Option<&'static [u8]>)> {
    let find = |area: &[u8], pat: &[u8]| area.windows(pat.len()).position(|w| w == pat);
    let at = find(area, SOEKRIS_SIGNATURE)?;
    let rest = &area[at + SOEKRIS_SIGNATURE.len()..];
    let prod = find(rest, SOEKRIS_NET6501).map(|_| SOEKRIS_NET6501);
    Some((SOEKRIS_SIGNATURE, prod))
}

/// The machine's table, copied.
struct Kept {
    entry: EntryPoint,
    table: MArray<u8>,
}

/// `smbios_entry`, once bios(4) has found one.
static SMBIOS: OnceStatic<Kept> = OnceStatic::new();

/// Keeps `table`, the bytes that `entry` names, as the machine's: once, by who attaches the
/// firmware's node.
pub fn smbios_keep(entry: EntryPoint, table: MArray<u8>) {
    let _ = SMBIOS.set(Kept { entry, table });
}

/// The machine's SMBIOS table, for whoever asks for a structure; `None` without one.
pub fn smbios() -> Option<Smbios<'static>> {
    SMBIOS.get().map(|k| Smbios {
        major: k.entry.major,
        minor: k.entry.minor,
        count: k.entry.count,
        table: &k.table,
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The tables of QEMU's firmware and of boards that fill them badly; then tables that no
    // firmware should make: cut anywhere, with lengths, counts and string numbers of any value.

    use std::string::String;
    use std::vec::Vec;

    use super::*;

    /// `SMBIOS_TYPE_MEMDEV`, a type that a table has several of.
    const MEMDEV: u8 = 17;

    /// One structure: its header, formatted area and string set.
    fn structure(kind: u8, handle: u16, formatted: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut v = std::vec![kind, (4 + formatted.len()) as u8];
        v.extend_from_slice(&handle.to_le_bytes());
        v.extend_from_slice(formatted);
        for s in strings {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        if strings.is_empty() {
            v.push(0);
        }
        v.push(0);
        v
    }

    /// Type 1, the system information, with these string numbers and this UUID.
    fn system(strings: [u8; 4], uuid: [u8; 16]) -> Vec<u8> {
        let mut f = strings.to_vec();
        f.extend_from_slice(&uuid);
        f.extend_from_slice(&[6, 0, 0]); // wakeup: power switch; no SKU, no family
        f
    }

    /// The table that OVMF gives a q35 guest (type 0 last, as there).
    fn qemu_table(uuid: [u8; 16]) -> Vec<u8> {
        let mut bios = std::vec![1, 2, 0x00, 0xe8, 3, 0];
        bios.extend_from_slice(&[0; 12]); // characteristics, extensions
        bios.extend_from_slice(&[0, 0, 0xff, 0xff]); // releases
        [
            structure(
                SMBIOS_TYPE_SYSTEM,
                0x100,
                &system([1, 2, 3, 0], uuid),
                &["QEMU", "Standard PC (Q35 + ICH9, 2009)", "pc-q35-11.1"],
            ),
            structure(3, 0x300, &[1, 1, 2, 0, 0], &["QEMU", "pc-q35-11.1"]),
            structure(MEMDEV, 0x1100, &[0; 17], &["DIMM 0", "QEMU"]),
            structure(
                SMBIOS_TYPE_BIOS,
                0,
                &bios,
                &["EFI Development Kit II / OVMF", "0.0.0", "02/06/2015"],
            ),
            structure(SMBIOS_TYPE_EOT, 0x7f00, &[], &[]),
        ]
        .concat()
    }

    fn smbios_of(table: &[u8], major: u8, minor: u8, count: u16) -> Smbios<'_> {
        Smbios {
            major,
            minor,
            count,
            table,
        }
    }

    fn handle(st: Structure<'_>) -> u16 {
        u16::from_le_bytes([st.table[st.at + 2], st.table[st.at + 3]])
    }

    fn handles(s: Smbios<'_>, kind: u8) -> Vec<u16> {
        s.structures(kind).map(handle).collect()
    }

    fn text(s: Option<SmbiosString>) -> Option<String> {
        s.map(|s| String::from_utf8_lossy(s.as_bytes()).into_owned())
    }

    fn fixed(s: &str) -> Option<String> {
        let mut b = [0u8; STRING_LEN];
        b[..s.len()].copy_from_slice(s.as_bytes());
        text(fixstring(b))
    }

    /// Makes both checksums of the entry point `p` right.
    fn checksums(p: &mut [u8]) {
        let sum = |b: &[u8]| b.iter().fold(0u8, |c, &x| c.wrapping_add(x));
        p[0x15] = p[0x15].wrapping_sub(sum(&p[0x10..0x1f]));
        p[4] = p[4].wrapping_sub(sum(&p[..0x1f]));
    }

    /// An SMBIOS 2.8 entry point with both checksums right.
    fn entry_point(addr: u32, size: u16, count: u16) -> [u8; SMBHDR_LEN] {
        let mut p = [0u8; SMBHDR_LEN];
        p[..4].copy_from_slice(b"_SM_");
        p[5] = 0x1f;
        p[6] = 2;
        p[7] = 8;
        p[0x10..0x15].copy_from_slice(b"_DMI_");
        p[0x16..0x18].copy_from_slice(&size.to_le_bytes());
        p[0x18..0x1c].copy_from_slice(&addr.to_le_bytes());
        p[0x1c..0x1e].copy_from_slice(&count.to_le_bytes());
        p[0x1e] = 0x28;
        checksums(&mut p);
        p
    }

    #[test]
    fn an_entry_point_needs_both_anchors_and_checksums() {
        let p = entry_point(0x3f58_7000, 0x1a3, 9);
        let want = EntryPoint {
            major: 2,
            minor: 8,
            addr: 0x3f58_7000,
            size: 0x1a3,
            count: 9,
        };
        assert_eq!(smbios_find(&p), Some(want));

        for (i, v) in [(0, b'X'), (4, p[4] ^ 1), (0x12, b'X'), (0x15, p[0x15] ^ 1)] {
            let mut q = p;
            q[i] = v;
            assert!(smbios_find(&q).is_none(), "byte {i:#x}");
        }
        // The anchor of a version 3 one is not this one's.
        let mut q = p;
        q[..5].copy_from_slice(b"_SM3_");
        assert!(smbios_find(&q).is_none());
        // Cut short anywhere, and with a length that is past what may be read.
        for n in 0..p.len() {
            assert!(smbios_find(&p[..n]).is_none(), "{n} bytes");
        }
        let mut q = p;
        q[5] = 0xff;
        q[4] = q[4].wrapping_sub(0xe0);
        assert!(smbios_find(&q).is_none());
        let mut long = [0u8; 0xff];
        long[..SMBHDR_LEN].copy_from_slice(&q);
        assert_eq!(smbios_find(&long), Some(want));
    }

    /// A machine's memory with `parts` in it, each at its address: `read` for the tests. An address
    /// with nothing there is refused, as is what runs past a part's end.
    fn memory(parts: Vec<(u64, Vec<u8>)>) -> impl Fn(u64, &mut [u8]) -> bool {
        move |at, dst| {
            let found = parts.iter().find_map(|(start, bytes)| {
                let from = usize::try_from(at.checked_sub(*start)?).ok()?;
                bytes.get(from..from.checked_add(dst.len())?)
            });
            found.is_some_and(|b| {
                dst.copy_from_slice(b);
                true
            })
        }
    }

    #[test]
    fn a_table_is_copied_with_its_entry_point_or_not_at_all() {
        const ENTRY: u64 = 0x7f00_0010;
        const TABLE: u32 = 0x3f58_7000;
        let table = qemu_table([1; 16]);
        let size = table.len() as u16;
        let entry = entry_point(TABLE, size, 5).to_vec();
        let at = u64::from(TABLE);
        let taken = |parts: Vec<(u64, Vec<u8>)>, pa: u64| {
            let mut t = std::vec![0; u16::MAX.into()];
            let e = smbios_copy(pa, &mut t, &memory(parts))?;
            t.truncate(e.size.into());
            Some((e, t))
        };

        let both = std::vec![(ENTRY, entry.clone()), (at, table.clone())];
        let want = Some((smbios_find(&entry).unwrap(), table.clone()));
        assert_eq!(taken(both.clone(), ENTRY), want);
        // No entry point there, one that is not right, one cut, a table cut or out of reach.
        assert_eq!(taken(both.clone(), ENTRY + 1), None);
        assert_eq!(taken(both.clone(), at), None);
        assert_eq!(taken(both, u64::MAX), None);
        let cut =
            |n: usize, m: usize| std::vec![(ENTRY, entry[..n].to_vec()), (at, table[..m].to_vec())];
        assert_eq!(taken(cut(entry.len() - 1, table.len()), ENTRY), None);
        assert_eq!(taken(cut(entry.len(), table.len() - 1), ENTRY), None);
        assert_eq!(taken(std::vec![(ENTRY, entry.clone())], ENTRY), None);

        // No room for it, by a byte.
        let parts = memory(std::vec![(ENTRY, entry.clone()), (at, table.clone())]);
        let mut room = std::vec![0; table.len()];
        assert!(smbios_copy(ENTRY, &mut room, &parts).is_some());
        assert!(smbios_copy(ENTRY, &mut room[1..], &parts).is_none());

        // The longest table there may be, and an empty one.
        for n in [u16::MAX, 0] {
            let entry = entry_point(TABLE, n, 0).to_vec();
            let long: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let got = taken(std::vec![(ENTRY, entry), (at, long.clone())], ENTRY);
            assert_eq!(got.map(|(_, t)| t), Some(long));
        }
        // An entry point that says it is longer than it was is read again, whole.
        let mut p = entry;
        p[SMBHDR_LEN_AT] = 0xff;
        p[4] = p[4].wrapping_sub(0xe0);
        assert!(smbios_find_at(ENTRY, &memory(std::vec![(ENTRY, p.clone())])).is_none());
        p.resize(0xff, 0);
        assert!(smbios_find_at(ENTRY, &memory(std::vec![(ENTRY, p)])).is_some());
    }

    #[test]
    fn the_bios_area_is_searched_at_every_sixteenth_byte() {
        let p = entry_point(0xf_1000, 64, 1);
        for (at, found) in [
            (0, true),
            (16, true),
            (0xffe0, true),
            (8, false),
            (17, false),
        ] {
            let mut area = std::vec![0u8; SMBIOS_END - SMBIOS_START + 1];
            area[at..at + p.len()].copy_from_slice(&p);
            assert_eq!(smbios_search(&area).is_some(), found, "at {at:#x}");
        }
        // Its last sixteen bytes may start one and cannot hold it.
        let mut area = std::vec![0u8; SMBIOS_END - SMBIOS_START + 1];
        area[0xfff0..].copy_from_slice(&p[..16]);
        assert!(smbios_search(&area).is_none());
        assert!(smbios_search(&[]).is_none());
    }

    #[test]
    fn a_type_is_walked_to_the_end_the_count_or_the_end_structure() {
        let t = [
            structure(MEMDEV, 0x1100, &[0; 17], &["DIMM 0"]),
            structure(
                SMBIOS_TYPE_SYSTEM,
                0x100,
                &system([1, 0, 0, 0], [0; 16]),
                &["A"],
            ),
            structure(MEMDEV, 0x1101, &[0; 17], &["DIMM 1"]),
            structure(SMBIOS_TYPE_EOT, 0x7f00, &[], &[]),
            structure(MEMDEV, 0x1102, &[0; 17], &["after the end"]),
        ]
        .concat();

        for (count, want) in [
            (0, &[][..]),
            (1, &[0x1100]),
            (2, &[0x1100]),
            (3, &[0x1100, 0x1101]),
            (5, &[0x1100, 0x1101]),
            (u16::MAX, &[0x1100, 0x1101]),
        ] {
            assert_eq!(handles(smbios_of(&t, 2, 8, count), MEMDEV), want, "{count}");
        }
        let s = smbios_of(&t, 2, 8, 5);
        assert_eq!(handles(s, SMBIOS_TYPE_SYSTEM), [0x100]);
        assert_eq!(handles(s, SMBIOS_TYPE_EOT), [0x7f00]);
        assert!(s.first(SMBIOS_TYPE_BASEBOARD).is_none());
        assert!(smbios_of(&[], 2, 8, 5).first(SMBIOS_TYPE_BIOS).is_none());
    }

    #[test]
    fn a_string_is_found_by_its_number_and_never_in_the_last_64_bytes() {
        let t = qemu_table([0; 16]);
        let s = smbios_of(&t, 2, 8, 5);
        let sys = s.first(SMBIOS_TYPE_SYSTEM).expect("system information");
        let string = |i| {
            sys.string(i)
                .map(|s| s[..s.iter().position(|&c| c == 0).unwrap()].to_vec())
        };
        assert_eq!(
            string(2).as_deref(),
            Some(&b"Standard PC (Q35 + ICH9, 2009)"[..])
        );
        assert_eq!(string(0), None);
        // One past the last is the empty string that ends the set, which says nothing; two past
        // is none.
        assert_eq!(string(4).as_deref(), Some(&b""[..]));
        assert_eq!(string(4).map(|_| fixed("")), Some(None));
        assert_eq!(string(5), None);

        // OVMF's type 0 is the last: its strings are within 64 bytes of the end, so none is given
        // (OpenBSD 8.0 prints a bare "bios0:" there).
        let bios = s.first(SMBIOS_TYPE_BIOS).expect("BIOS information");
        for (field, number) in [
            (bios_info::VENDOR, 1),
            (bios_info::VERSION, 2),
            (bios_info::RELEASE, 3),
        ] {
            assert_eq!(bios.byte(field), number);
            assert!(bios.named(field).is_none());
        }
        // The 64 bytes and one more after them: with one byte less there is no string.
        let mut t = structure(SMBIOS_TYPE_BIOS, 0, &[1, 0, 0, 0, 0], &["ACME"]);
        t.resize(9 + STRING_LEN + 1, 0);
        for (n, want) in [(t.len(), Some("ACME")), (t.len() - 1, None)] {
            let st = smbios_of(&t[..n], 2, 8, 1).first(SMBIOS_TYPE_BIOS);
            let got = text(st.and_then(|st| st.named(bios_info::VENDOR)).flatten());
            assert_eq!(got.as_deref(), want, "{n} bytes");
        }
        // A string longer than the 64 bytes is cut to 63.
        let long = "x".repeat(100);
        let mut t = structure(SMBIOS_TYPE_BIOS, 0, &[1, 0, 0, 0, 0], &[&long]);
        t.resize(300, 0);
        let st = smbios_of(&t, 2, 8, 1).first(SMBIOS_TYPE_BIOS).expect("it");
        assert_eq!(text(st.named(0).flatten()).map(|s| s.len()), Some(63));
    }

    #[test]
    fn fixstring_trims_and_rejects_placeholders() {
        for (s, want) in [
            ("QEMU", Some("QEMU")),
            ("  Standard PC  ", Some("Standard PC")),
            ("pc-q35-11.1   ", Some("pc-q35-11.1")),
            ("   x", Some("x")),
            ("Nothing", Some("Nothing")),
            ("Syst", Some("Syst")),
            ("  System", Some("System")), // the C asks before it trims
            ("To be filled by O.E.M.", None),
            ("TO BE FILLED", None),
            ("System Product Name", None),
            ("Not Specified", None),
            ("SYS-1234", None),
            ("    ", None),
            ("", None),
        ] {
            assert_eq!(fixed(s).as_deref(), want, "{s:?}");
        }
        // Bytes with no NUL are a string as long as they are.
        assert_eq!(text(fixstring([b'a'; 64])).map(|s| s.len()), Some(64));
    }

    #[test]
    fn the_names_of_qemu_and_those_a_board_lends() {
        let info = |t: &[u8], major, minor| smbios_of(t, major, minor, 5).info();
        let t = qemu_table([0; 16]);
        let i = info(&t, 2, 8).expect("system information");
        assert_eq!(text(i.vendor).as_deref(), Some("QEMU"));
        assert_eq!(
            text(i.prod).as_deref(),
            Some("Standard PC (Q35 + ICH9, 2009)")
        );
        assert_eq!(text(i.ver).as_deref(), Some("pc-q35-11.1"));
        assert_eq!(text(i.serial), None);

        // The UUID, which is read from SMBIOS 2.1 on.
        let u: [u8; 16] = core::array::from_fn(|i| i as u8 * 0x11);
        for (uuid, want) in [
            ([0; 16], SmbiosUuid::NotPresent),
            ([0xff; 16], SmbiosUuid::NotSet),
            (u, SmbiosUuid::Set(u)),
        ] {
            let t = qemu_table(uuid);
            for (major, minor, want) in [
                (2, 8, Some(want)),
                (2, 1, Some(want)),
                (3, 0, Some(want)),
                (2, 0, None),
            ] {
                assert_eq!(info(&t, major, minor).and_then(|i| i.uuid), want);
            }
        }
        assert!(info(&t, 1, 9).is_none());

        // Placeholders of the system's fall back on the base board's.
        let mut t = [
            structure(
                SMBIOS_TYPE_SYSTEM,
                0x100,
                &system([1, 2, 0, 3], [0; 16]),
                &["To Be Filled By O.E.M.", "System Product Name", "  S123  "],
            ),
            structure(
                SMBIOS_TYPE_BASEBOARD,
                0x200,
                &[1, 2, 3, 3, 0, 0, 0, 0, 0, 0, 0],
                &["ACME", "Board 9", "B-77"],
            ),
            structure(SMBIOS_TYPE_EOT, 0x7f00, &[], &[]),
        ]
        .concat();
        t.resize(t.len() + 64, 0);
        let i = info(&t, 2, 8).expect("system information");
        assert_eq!(text(i.vendor).as_deref(), Some("ACME"));
        assert_eq!(text(i.prod).as_deref(), Some("Board 9"));
        assert_eq!(text(i.serial).as_deref(), Some("S123"));
        assert_eq!(
            text(i.ver),
            None,
            "the board lends its vendor and product alone"
        );

        // No system information: nothing.
        let mut t = structure(SMBIOS_TYPE_BASEBOARD, 0x200, &[1; 11], &["ACME"]);
        t.resize(200, 0);
        assert!(info(&t, 2, 8).is_none());
    }

    /// Reads all that a boot reads of a table, and more; what matters is that it ends.
    fn read_all(t: &[u8], count: u16) {
        for major in [1, 2, 3] {
            let _ = smbios_of(t, major, 1, count).info();
        }
        let s = smbios_of(t, 2, 8, count);
        for kind in 0..=u8::MAX {
            let mut found = 0;
            for st in s.structures(kind) {
                found += 1;
                for i in [0, 1, 2, 3, 0xff] {
                    let _ = st.named(i);
                    let _ = st.string(i as u8);
                }
            }
            assert!(found <= t.len() / 2 && found <= usize::from(count));
        }
    }

    #[test]
    fn a_table_cut_anywhere_is_read_to_its_end() {
        let t = qemu_table([7; 16]);
        for n in 0..=t.len() {
            read_all(&t[..n], 5);
        }
        // Cut inside the UUID: what is not there reads as 0.
        let cut = smbios_of(&t[..4 + system_info::UUID + 3], 2, 8, 5).info();
        let mut want = [0; 16];
        want[..3].fill(7);
        assert_eq!(cut.and_then(|i| i.uuid), Some(SmbiosUuid::Set(want)));
    }

    #[test]
    fn no_length_count_or_number_leads_out_of_a_table() {
        let good = qemu_table([1; 16]);
        // Each byte of a good table with each value that a reader could trip on.
        for at in 0..good.len() {
            for v in [0, 1, 3, 4, 0x7f, 0x80, 0xfe, 0xff] {
                let mut t = good.clone();
                t[at] = v;
                read_all(&t, 5);
                let _ = smbios_of(&t, 2, 8, u16::MAX).info();
            }
        }
        // Structures of no length, and tables of one byte's value.
        for v in [0, 1, 0x7f, 0xff] {
            for n in [1, 4, 5, 63, 64, 65, 500] {
                read_all(&std::vec![v; n], u16::MAX);
            }
        }
    }

    #[test]
    fn the_uuid_is_written_as_the_specification_says() {
        let u: [u8; 16] = core::array::from_fn(|i| i as u8 * 0x11);
        assert_eq!(
            smbios_uuid_rep(&u),
            *b"00112233-4455-6677-8899-aabbccddeeff"
        );
    }

    #[test]
    fn a_soekris_is_known_by_its_signature_and_the_product_after_it() {
        let mut area = std::vec![0u8; 256];
        area[10..17].copy_from_slice(SOEKRIS_NET6501);
        assert_eq!(soekris_search(&area), None);
        let end = 40 + SOEKRIS_SIGNATURE.len();
        area[40..end].copy_from_slice(SOEKRIS_SIGNATURE);
        assert_eq!(soekris_search(&area), Some((SOEKRIS_SIGNATURE, None)));
        // At the very end of the area, and cut short by it.
        area[249..].copy_from_slice(SOEKRIS_NET6501);
        let both = Some((SOEKRIS_SIGNATURE, Some(SOEKRIS_NET6501)));
        assert_eq!(soekris_search(&area), both);
        assert_eq!(
            soekris_search(&area[..255]),
            Some((SOEKRIS_SIGNATURE, None))
        );
        assert_eq!(
            soekris_search(&area[..end]),
            Some((SOEKRIS_SIGNATURE, None))
        );
        assert_eq!(soekris_search(&area[..end - 1]), None);
        assert_eq!(soekris_search(&[]), None);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_numbers_are_the_c_header_s() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/smbiosvar.h");
        for (name, value) in [
            ("SMBIOS_START", SMBIOS_START),
            ("SMBIOS_END", SMBIOS_END),
            ("SMBIOS_UUID_REPLEN", SMBIOS_UUID_REPLEN),
            ("SMBIOS_TYPE_BIOS", usize::from(SMBIOS_TYPE_BIOS)),
            ("SMBIOS_TYPE_SYSTEM", usize::from(SMBIOS_TYPE_SYSTEM)),
            ("SMBIOS_TYPE_BASEBOARD", usize::from(SMBIOS_TYPE_BASEBOARD)),
            ("SMBIOS_TYPE_MEMDEV", usize::from(MEMDEV)),
            ("SMBIOS_TYPE_EOT", usize::from(SMBIOS_TYPE_EOT)),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(value as i64),
                "{name}"
            );
        }
    }
}
/* </TESTS> */

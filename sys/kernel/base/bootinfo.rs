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

/*-
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */
/* </LICENSES> */

/* <CODE> */
//! boot(8)'s argument list, as amd64's kernel reads it: `getbootinfo`'s walk (`machdep.c`).
//! Compiled for amd64, the machine whose boot programs write one, and for the host tests.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! The list is a page of records, `bootarg32_t`: a type, the record's size, a word for the
//! loader's own use, then what the type says (`sysdefs::dev::biosvar`). `hal` holds the copy that
//! the landing made of it and lends its bytes; [`BootArgs`] reads the records out of them, and
//! `kernel::base::amd64::machdep`'s `getbootinfo` gives each to its owner.
//!
//! ## Deviations
//! - A record whose size does not hold its own header ends the walk. The C adds the size as it is,
//!   so a record of size 0 stops the boot there without a word (OPENBSD_BUGS 1531).
//! - A record that goes past the end of the list, or is shorter than what its type says, is not
//!   read. The C reads what follows it. The loader is trusted for what the list says, not for
//!   where it ends.
//!
//! ## Redesign
//! - N10.4.10: `bios_diskinfo`, `bios_cksumlen` and `bootdev` are one record ([`BiosDisks`]),
//!   copied out of the list, with `bios_getdiskinfo` its method.
//! - The C keeps pointers into its copy of the list; here a record is copied out, whole, by
//!   whoever reads it.

use hal::cpu::intr::IPL_NONE;
use hal::mem::explicit_bzero;
use hal::sync::mutex::Mutexed;
use hal::user::pod_from_bytes;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, major, minor};
use sysdefs::dev::biosvar::{
    BCD_MMIO, BOOTARG_CKSUMLEN, BOOTARG_CONSDEV, BOOTARG_DISKINFO, BOOTSR_CRYPTO_MAXKEYBYTES,
    BOOTSR_UUID_MAX, BiosBootsr, BiosConsdev, BiosDiskinfo,
};
use sysdefs::proc::reboot::{B_DEVMAGIC, B_MAGICMASK};

use crate::dev::ic::com::{COMMAJOR, ComConsole};

/// `BOOTARG_END`: the type of the record that ends the list (`stand/boot/bootarg.h`).
const BOOTARG_END: i32 = -1;
/// The bytes of a record before `ba_arg`: `ba_type`, `ba_size`, `ba_nextX`.
const HEADER: usize = 12;
/// The largest record [`BootArgs::get`] copies out, `bios_efiinfo_t`'s size and some.
const POD_MAX: usize = 128;

/// boot(8)'s argument list.
#[derive(Clone, Copy)]
pub struct BootArgs<'a> {
    /// Copies the bytes from an offset on; `false` when the list does not hold them all.
    read: &'a dyn Fn(usize, &mut [u8]) -> bool,
}

/// A record of the list: its type and where its argument is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootArg {
    /// `ba_type` (`BOOTARG_*`).
    pub ba_type: i32,
    /// Where `ba_arg` starts in the list.
    at: usize,
    /// How long it is.
    len: usize,
}

impl BootArg {
    /// What to wipe of the list once a `BOOTARG_BOOTSR` was read, `(offset, bytes)`: a whole
    /// `bios_bootsr_t`, whatever size the record says, as the C, or the record when it is longer.
    /// The end may be past the list's.
    pub fn softraid_place(&self) -> (usize, usize) {
        (self.at, self.len.max(size_of::<BiosBootsr>()))
    }
}

impl<'a> BootArgs<'a> {
    /// The list `read` reads.
    pub fn new(read: &'a dyn Fn(usize, &mut [u8]) -> bool) -> Self {
        Self { read }
    }

    /// The records, in the loader's order.
    pub fn records(self) -> impl Iterator<Item = BootArg> + 'a {
        let mut q = 0usize;
        core::iter::from_fn(move || {
            let word = |at: usize| {
                let mut w = [0u8; 4];
                (self.read)(at, &mut w).then_some(i32::from_le_bytes(w))
            };
            let ba_type = word(q).filter(|&t| t != BOOTARG_END)?;
            let size = usize::try_from(word(q.checked_add(4)?)?).ok()?;
            let at = q.checked_add(HEADER)?;
            let len = size.checked_sub(HEADER)?;
            q = q.checked_add(size)?;
            Some(BootArg { ba_type, at, len })
        })
    }

    /// The console of the last `BOOTARG_CONSDEV` that names a com(4) at an address that is known.
    pub fn com_console(self) -> Option<ComConsole> {
        self.records()
            .filter(|q| q.ba_type == BOOTARG_CONSDEV)
            .filter_map(|q| com_console(&self.get(&q)?))
            .last()
    }

    /// The last record of the type `t`, which is the one the C keeps.
    pub fn last(self, t: i32) -> Option<BootArg> {
        self.records().filter(|q| q.ba_type == t).last()
    }

    /// The argument of `a` as a `T`; `None` when the record is shorter or not all in the list.
    pub fn get<T: AbiPod>(self, a: &BootArg) -> Option<T> {
        self.get_nth(a, 0)
    }

    /// Element `i` of the argument of `a`, an array of `T`s; `None` past the last that is whole
    /// in the record and in the list.
    pub fn get_nth<T: AbiPod>(self, a: &BootArg, i: usize) -> Option<T> {
        const { assert!(size_of::<T>() <= POD_MAX) };
        let from = size_of::<T>().checked_mul(i)?;
        if a.len.checked_sub(from)? < size_of::<T>() {
            return None;
        }
        let mut b = [0u8; POD_MAX];
        let b = b.get_mut(..size_of::<T>())?;
        (self.read)(a.at.checked_add(from)?, b)
            .then(|| pod_from_bytes(b))
            .flatten()
    }

    /// A `BOOTARG_BOOTSR`'s argument, softraid(4)'s boot volume and the key that opens it, handed
    /// to `take` and wiped from here on every way out; the copy in the list is the caller's to
    /// wipe. `take` is not called when the record is shorter.
    pub fn with_softraid(
        self,
        a: &BootArg,
        take: impl FnOnce(&[u8; BOOTSR_UUID_MAX], &[u8; BOOTSR_CRYPTO_MAXKEYBYTES]),
    ) {
        const _: () =
            assert!(size_of::<BiosBootsr>() == BOOTSR_UUID_MAX + BOOTSR_CRYPTO_MAXKEYBYTES);
        if a.len < size_of::<BiosBootsr>() {
            return;
        }
        let mut b = [0u8; size_of::<BiosBootsr>()];
        if (self.read)(a.at, &mut b)
            && let Some((uuid, key)) = b.split_first_chunk()
            && let Some(key) = key.first_chunk()
        {
            take(uuid, key);
        }
        explicit_bzero(&mut b);
    }
}

/// The disks [`BiosDisks`] has room for: more than a boot program finds on any machine there is.
const BIOS_DISKS_MAX: usize = 64;

/// What boot(8) says of the machine's disks, and of the one it booted from.
pub struct BiosDisks {
    /// `bios_diskinfo[]`, the first `n`.
    disk: [BiosDiskinfo; BIOS_DISKS_MAX],
    n: usize,
    /// `bios_cksumlen`: the blocks of `DEV_BSIZE` bytes that each disk's checksum is of; 0 when
    /// boot(8) did not say.
    pub cksumlen: u32,
    /// `bootdev`: the boot device (`MAKEBOOTDEV`), as boot(8) counts the disks and, once the
    /// machine's `dkcsumattach` has matched them, as the kernel does.
    pub bootdev: u32,
}

/// The machine's.
pub static BIOS_DISKS: Mutexed<BiosDisks> = Mutexed::new(IPL_NONE, BiosDisks::new());

impl Default for BiosDisks {
    fn default() -> Self {
        Self::new()
    }
}

impl BiosDisks {
    /// The record that ends the loader's: no disk.
    pub const NONE: BiosDiskinfo = BiosDiskinfo {
        bios_number: -1,
        bios_cylinders: 0,
        bios_heads: 0,
        bios_sectors: 0,
        bios_edd: 0,
        bsd_dev: 0,
        checksum: 0,
        flags: 0,
    };

    /// None.
    pub const fn new() -> Self {
        Self {
            disk: [Self::NONE; BIOS_DISKS_MAX],
            n: 0,
            cksumlen: 0,
            bootdev: 0,
        }
    }

    /// Reads them out of boot(8)'s list: the last `BOOTARG_DISKINFO`, up to the record of number
    /// -1, and the last `BOOTARG_CKSUMLEN`. How many disks there was no room for.
    pub fn read(&mut self, list: BootArgs<'_>, bootdev: u32) -> usize {
        self.bootdev = bootdev;
        self.cksumlen = list
            .last(BOOTARG_CKSUMLEN)
            .and_then(|q| list.get(&q))
            .unwrap_or(0);
        let Some(q) = list.last(BOOTARG_DISKINFO) else {
            return 0;
        };
        let mut all = 0;
        let told = (0..).map_while(|i| list.get_nth::<BiosDiskinfo>(&q, i));
        for d in told.take_while(|d| d.bios_number != -1) {
            if let Some(slot) = self.disk.get_mut(all) {
                *slot = d;
            }
            all += 1;
        }
        self.n = all.min(BIOS_DISKS_MAX);
        all - self.n
    }

    /// Them, in the loader's order.
    pub fn all(&self) -> &[BiosDiskinfo] {
        &self.disk[..self.n]
    }

    /// [`BiosDisks::all`], to say which is which.
    pub fn all_mut(&mut self) -> &mut [BiosDiskinfo] {
        &mut self.disk[..self.n]
    }

    /// `bios_getdiskinfo(dev)`: the disk that is `dev`, a boot device (`MAKEBOOTDEV`) or a BIOS
    /// number; `None` when boot(8) named no such disk.
    pub fn get(&self, dev: u32) -> Option<BiosDiskinfo> {
        let is = |d: &&BiosDiskinfo| {
            if dev & B_MAGICMASK == B_DEVMAGIC {
                d.bsd_dev as u32 == dev
            } else {
                d.bios_number as u32 == dev
            }
        };
        self.all().iter().find(is).copied()
    }
}

/// `BOOTARG_CONSDEV`: the console of `cdp`, when it is a com(4) at an address that is known.
fn com_console(cdp: &BiosConsdev) -> Option<ComConsole> {
    /// Where a PC's four ports are.
    const PORTS: [u64; 4] = [0x3f8, 0x2f8, 0x3e8, 0x2e8];
    let dev: Dev = { cdp.consdev };
    let unit = minor(dev);
    let addr = match cdp.consaddr {
        u64::MAX => *PORTS.get(unit as usize)?,
        a => a,
    };
    (major(dev) == COMMAJOR).then_some(ComConsole {
        unit,
        addr,
        rate: cdp.conspeed,
        freq: cdp.consfreq,
        mmio: cdp.flags & BCD_MMIO != 0,
        // Bytes in the C too (`u_char`).
        reg_width: cdp.reg_width as u8,
        reg_shift: cdp.reg_shift as u8,
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Lists as boot(8) makes them, and lists it would not: the walk ends, reads nothing outside
    // and gives each record's argument whole or not at all.

    use std::vec::Vec;

    use hal::user::pod_to_bytes;
    use sysdefs::base::types::makedev;
    use sysdefs::dev::biosvar::{
        BOOTARG_BOOTDUID, BOOTARG_BOOTSR, BOOTARG_DDB, BOOTARG_MEMMAP, BiosBootduid, BiosDdb,
        BiosMemmap,
    };
    use sysdefs::proc::reboot::makebootdev;

    use super::*;

    /// A list, with the offsets it was read at checked against its end.
    struct List(Vec<u8>);

    impl List {
        fn new() -> Self {
            Self(Vec::new())
        }

        /// A record whose size field is `size`.
        fn raw(mut self, t: i32, size: i32, arg: &[u8]) -> Self {
            for w in [t, size, 0] {
                self.0.extend(w.to_le_bytes());
            }
            self.0.extend(arg);
            self
        }

        fn arg(self, t: i32, arg: &[u8]) -> Self {
            let size = (HEADER + arg.len()) as i32;
            self.raw(t, size, arg)
        }

        fn end(self) -> Self {
            self.raw(BOOTARG_END, 0, &[])
        }

        fn reader(&self) -> impl Fn(usize, &mut [u8]) -> bool + '_ {
            |at, dst| {
                let end = at.checked_add(dst.len());
                match end.and_then(|e| self.0.get(at..e)) {
                    Some(s) => {
                        dst.copy_from_slice(s);
                        true
                    }
                    None => false,
                }
            }
        }

        fn types(&self) -> Vec<i32> {
            BootArgs::new(&self.reader())
                .records()
                .take(100)
                .map(|a| a.ba_type)
                .collect()
        }
    }

    fn consdev_bytes(c: &BiosConsdev) -> Vec<u8> {
        let mut b = std::vec![0u8; size_of::<BiosConsdev>()];
        assert!(pod_to_bytes(c, &mut b));
        b
    }

    #[test]
    fn the_records_are_read_in_order_up_to_the_end() {
        let com = BiosConsdev {
            consdev: makedev(8, 1),
            conspeed: 115_200,
            consaddr: u64::MAX,
            ..Default::default()
        };
        let l = List::new()
            .arg(BOOTARG_BOOTDUID, &[1, 2, 3, 4, 5, 6, 7, 8])
            .arg(BOOTARG_CONSDEV, &consdev_bytes(&com))
            .arg(BOOTARG_DDB, &1i32.to_le_bytes())
            .end()
            .arg(BOOTARG_DDB, &2i32.to_le_bytes());
        assert_eq!(l.types(), [BOOTARG_BOOTDUID, BOOTARG_CONSDEV, BOOTARG_DDB]);
        let read = l.reader();
        let args = BootArgs::new(&read);
        let r: Vec<_> = args.records().collect();
        assert_eq!(
            args.get::<BiosBootduid>(&r[0]).map(|d| d.duid),
            Some([1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(args.get::<BiosDdb>(&r[2]).map(|d| d.db_console), Some(1));
        let c = args.get::<BiosConsdev>(&r[1]).unwrap();
        assert_eq!(
            com_console(&c),
            Some(ComConsole {
                rate: 115_200,
                ..ComConsole::at(1, 0x2f8)
            })
        );
    }

    #[test]
    fn a_list_that_is_not_one_ends_the_walk() {
        // No end record: the end of the bytes is the end.
        assert_eq!(List::new().arg(3, &[0; 4]).types(), [3]);
        assert_eq!(List::new().types(), []);
        // A size that holds no header, one below zero, and one past everything.
        for size in [0, 11, -1, i32::MIN] {
            assert_eq!(
                List::new().raw(3, size, &[0; 8]).end().types(),
                [],
                "{size}"
            );
        }
        let l = List::new().raw(BOOTARG_DDB, i32::MAX, &[0; 2]);
        assert_eq!(l.types(), [BOOTARG_DDB]);
        let read = l.reader();
        let args = BootArgs::new(&read);
        let a = args.records().next().unwrap();
        // Its argument is not all in the list.
        assert!(args.get::<BiosDdb>(&a).is_none());
        // A record shorter than its type says is not read into the next one.
        let l = List::new().arg(BOOTARG_DDB, &[1, 2]).arg(3, &[9; 8]).end();
        let read = l.reader();
        let args = BootArgs::new(&read);
        let a = args.records().next().unwrap();
        assert!(args.get::<BiosDdb>(&a).is_none());
    }

    /// The memory map, an array in one record: its elements end with the record, or with the list
    /// when that is shorter.
    #[test]
    fn an_array_ends_with_its_record() {
        let entry = |addr, t| {
            let mut b = [0u8; size_of::<BiosMemmap>()];
            let e = BiosMemmap {
                addr,
                size: 0x1000,
                r#type: t,
            };
            assert!(pod_to_bytes(&e, &mut b));
            b
        };
        let two = [entry(0x1000, 1), entry(0x8000, 2)].concat();
        let addrs = |l: &List| {
            let read = l.reader();
            let args = BootArgs::new(&read);
            let a = args.last(BOOTARG_MEMMAP).unwrap();
            let e = (0..).map_while(|i| args.get_nth::<BiosMemmap>(&a, i));
            e.map(|m| m.addr).collect::<Vec<_>>()
        };
        assert_eq!(
            addrs(&List::new().arg(BOOTARG_MEMMAP, &two).end()),
            [0x1000, 0x8000]
        );
        // Bytes after the last whole one.
        assert_eq!(
            addrs(&List::new().arg(BOOTARG_MEMMAP, &two[..39])),
            [0x1000]
        );
        // The record says more than the list has.
        let l = List::new().raw(BOOTARG_MEMMAP, i32::MAX, &two);
        assert_eq!(addrs(&l), [0x1000, 0x8000]);
        // Of two maps, the last.
        let l = List::new().arg(BOOTARG_MEMMAP, &two);
        let l = l.arg(BOOTARG_MEMMAP, &entry(0x5000, 1)).end();
        assert_eq!(addrs(&l), [0x5000]);
        let read = l.reader();
        let args = BootArgs::new(&read);
        let a = args.last(BOOTARG_MEMMAP).unwrap();
        assert!(args.get_nth::<BiosMemmap>(&a, usize::MAX).is_none());
        assert!(args.last(BOOTARG_DDB).is_none());
    }

    #[test]
    fn softraid_gets_its_volume_and_its_key() {
        let mut arg = [0x11u8; 48];
        arg[16..].fill(0x22);
        let l = List::new().arg(BOOTARG_BOOTSR, &arg).end();
        let read = l.reader();
        let args = BootArgs::new(&read);
        let a = args.records().next().unwrap();
        let mut got = None;
        args.with_softraid(&a, |u, k| got = Some((*u, *k)));
        assert_eq!(got, Some(([0x11; 16], [0x22; 32])));
        assert_eq!(a.softraid_place(), (HEADER, 48));
        // A short one is nobody's key.
        let l = List::new().arg(BOOTARG_BOOTSR, &arg[..47]).end();
        let read = l.reader();
        let args = BootArgs::new(&read);
        let a = args.records().next().unwrap();
        args.with_softraid(&a, |_, _| panic!("47 bytes"));
    }

    /// The loader wrote a whole key and the record says less, down to no argument at all: what is
    /// wiped is the C's `sizeof(bios_bootsr_t)`, so nothing of the key is left; a record that says
    /// more is wiped whole.
    #[test]
    fn no_byte_of_a_key_stays_whatever_the_record_says() {
        for said in [0, 1, 15, 16, 17, 40, 47, 48, 60] {
            let mut l = List::new()
                .arg(BOOTARG_DDB, &1i32.to_le_bytes())
                .raw(BOOTARG_BOOTSR, (HEADER + said) as i32, &[0x5a; 48])
                .raw(BOOTARG_END, 0, &[0x5a; 4]);
            let a = {
                let read = l.reader();
                BootArgs::new(&read).records().nth(1).unwrap()
            };
            assert_eq!(a.ba_type, BOOTARG_BOOTSR);
            let (at, len) = a.softraid_place();
            // As `LoaderArgs::wipe_args`: what the list does not hold is nobody's.
            for b in l.0.iter_mut().skip(at).take(len) {
                *b = 0;
            }
            assert!(l.0[at..at + 48].iter().all(|&b| b == 0), "{said}");
            assert_eq!(l.types()[0], BOOTARG_DDB, "what is before it stays");
            assert_eq!(l.0[at - HEADER], BOOTARG_BOOTSR as u8, "its header stays");
            assert_eq!(l.0[at + 48], if said > 48 { 0 } else { 0xff }, "{said}");
        }
        // One that the end of the list cuts.
        let l = List::new().raw(BOOTARG_BOOTSR, HEADER as i32, &[0x5a; 20]);
        let read = l.reader();
        let a = BootArgs::new(&read).records().next().unwrap();
        assert_eq!(a.softraid_place(), (HEADER, 48));
    }

    /// Of several consoles, the last that is one: the C writes over the globals at each.
    #[test]
    fn the_last_console_is_the_one() {
        let c = |consdev| {
            consdev_bytes(&BiosConsdev {
                consdev,
                consaddr: u64::MAX,
                ..Default::default()
            })
        };
        let unit = |l: List| {
            let read = l.reader();
            BootArgs::new(&read).com_console().map(|c| c.unit)
        };
        let one = |dev| List::new().arg(BOOTARG_CONSDEV, &c(dev));
        assert_eq!(unit(one(makedev(8, 0)).end()), Some(0));
        let two = || one(makedev(8, 0)).arg(BOOTARG_CONSDEV, &c(makedev(8, 1)));
        assert_eq!(unit(two().end()), Some(1));
        // wsdisplay's, a com(4) at no known address and a short record change nothing.
        let l = two()
            .arg(BOOTARG_CONSDEV, &c(makedev(12, 0)))
            .arg(BOOTARG_CONSDEV, &c(makedev(8, 9)))
            .arg(BOOTARG_CONSDEV, &[0; 4]);
        assert_eq!(unit(l.end()), Some(1));
        assert_eq!(unit(one(makedev(12, 0)).end()), None);
        assert_eq!(unit(List::new().end()), None);
    }

    #[test]
    fn the_console_is_a_com_at_a_known_address() {
        let c = |consdev, consaddr, flags| {
            com_console(&BiosConsdev {
                consdev,
                consaddr,
                flags,
                reg_width: 4,
                reg_shift: 2,
                ..Default::default()
            })
        };
        for (unit, port) in [(0, 0x3f8), (1, 0x2f8), (2, 0x3e8), (3, 0x2e8)] {
            let got = c(makedev(8, unit), u64::MAX, 0).unwrap();
            assert_eq!((got.unit, got.addr, got.mmio), (unit, port, false));
            assert_eq!((got.reg_width, got.reg_shift), (4, 2));
        }
        // No address for a fifth port; not a com(4), wsdisplay's 12.
        assert_eq!(c(makedev(8, 4), u64::MAX, 0), None);
        assert_eq!(c(makedev(12, 0), 0x3f8, 0), None);
        // The firmware's own address, in memory.
        let got = c(makedev(8, 4), 0xfedc_6000, BCD_MMIO).unwrap();
        assert_eq!((got.addr, got.mmio), (0xfedc_6000, true));
    }

    fn disk(bios_number: i32, bsd_dev: i32) -> BiosDiskinfo {
        BiosDiskinfo {
            bios_number,
            bsd_dev,
            ..BiosDisks::NONE
        }
    }

    fn disk_bytes(all: &[BiosDiskinfo]) -> Vec<u8> {
        let mut out = Vec::new();
        for d in all {
            let mut b = [0u8; size_of::<BiosDiskinfo>()];
            assert!(pod_to_bytes(d, &mut b));
            out.extend(b);
        }
        out
    }

    /// The disks end at number -1, at the record's end or where there is no more room; each is
    /// found by its BSD device or by its number.
    #[test]
    fn the_disks_end_where_the_loader_says() {
        let sd = |unit| makebootdev(4, 0, 0, unit, 2);
        let hd = |n: i32| disk(0x80 + n, sd(n as u32) as i32);
        let two = [hd(0), hd(1)];
        let read = |l: &List| {
            let read = l.reader();
            let mut d = BiosDisks::new();
            let left = d.read(BootArgs::new(&read), sd(1));
            assert_eq!(d.bootdev, sd(1));
            (d, left)
        };
        let ended = [&two[..], &[disk(-1, 0), hd(2)]].concat();
        let l = List::new()
            .arg(BOOTARG_CKSUMLEN, &8u32.to_le_bytes())
            .arg(BOOTARG_DISKINFO, &disk_bytes(&ended))
            .end();
        let (d, left) = read(&l);
        assert_eq!((d.all().len(), left, d.cksumlen), (2, 0, 8));
        assert_eq!(d.get(sd(1)).map(|d| d.bios_number), Some(0x81));
        assert_eq!(d.get(0x80).map(|d| d.bsd_dev as u32), Some(sd(0)));
        assert!(d.get(sd(2)).is_none() && d.get(0x82).is_none());
        // No disk's number is the end's, whatever is asked.
        assert!(d.get(u32::MAX).is_none());

        // Without the end's record, and cut in the middle of one.
        let cut = disk_bytes(&two);
        let (d, _) = read(&List::new().arg(BOOTARG_DISKINFO, &cut).end());
        assert_eq!(d.all().len(), 2);
        let (d, _) = read(&List::new().arg(BOOTARG_DISKINFO, &cut[..63]).end());
        assert_eq!((d.all().len(), d.cksumlen), (1, 0));
        // None, or none said.
        let (d, _) = read(&List::new().arg(BOOTARG_DISKINFO, &[]).end());
        assert!(d.all().is_empty());
        let (d, _) = read(&List::new().end());
        assert!(d.all().is_empty());

        let many = std::vec![hd(0); BIOS_DISKS_MAX + 3];
        let (d, left) = read(&List::new().arg(BOOTARG_DISKINFO, &disk_bytes(&many)));
        assert_eq!((d.all().len(), left), (BIOS_DISKS_MAX, 3));
    }
}
/* </TESTS> */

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
//! `machdep.*` on amd64 (`cpu_sysctl`, `bios_sysctl`): what the loader and the processor say of
//! themselves, and the few numbers that the superuser sets.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! The names and their numbers are `sysdefs`'s, held to `<machine/cpu.h>` by a C compiler; nothing
//! here answers with an address of the kernel's. sysctl(2) has let the superuser alone give a value.
//! Then `machdep.kbdreset` is for reading once `kern.securelevel` is above 0, `machdep.allowaperture`
//! may only go down (`option APERTURE`, as GENERIC has it), and the lid's and the button's numbers
//! have their limits at any level.
//!
//! ## Deviations
//! - `machdep.vmmode` knows no memory encryption: nothing here asks an AMD guest for it.
//! - Under feature `qemu`, `machdep.invarianttsc` is 1 and `machdep.tscfreq` the frequency that was
//!   measured, on a processor that does not say that its counter is invariant (`dev/amd64/tsc.rs`):
//!   OpenBSD answers 0 to both there.
//! - `machdep.xcrypt` is 0: VIA's instructions (`via_nano_setup`) are not ported.
//!
//! ## Redesign
//! - What the processor says is lent by the caller ([`Machine`]), so that the host tests ask every
//!   name of a machine of their own; LZ read each from its global.
//! - A name that only answers is not in the table of the integers that `sysctl_bounded_arr` finds,
//!   since its value is no `int` in memory; the order of its refusals is that function's.
//! - `machdep.bios` reads the loader's disks under their lock and copies its answer out after it.
//!   The C asks first whether the loader passed a list at all; one that did not is refused at the
//!   start (`hal`'s landing).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::mutex::Mutexed;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::NODEV;
use sysdefs::dev::biosvar::{BIOS_CKSUMLEN, BIOS_DEV, BIOS_DISKINFO};
use sysdefs::proc::machdep::amd64::{
    CPU_ALLOWAPERTURE, CPU_BIOS, CPU_CHR2BLK, CPU_CONSDEV, CPU_CPUFEATURE, CPU_CPUID,
    CPU_CPUVENDOR, CPU_FORCEUKBD, CPU_HIBERNATEDELAY, CPU_INVARIANTTSC, CPU_KBDRESET,
    CPU_LIDACTION, CPU_PWRACTION, CPU_RETPOLINE, CPU_TSCFREQ, CPU_VMMODE, CPU_XCRYPT,
};
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use crate::base::bootinfo::BiosDisks;
use crate::base::sysctl::{
    LID_ACTION, PWR_ACTION, SECURELEVEL, SysctlReq, bounded_arr, int, int_bounded, int_lower,
    rdint, rdquad, rdstring, rdstruct, securelevel_int,
};
use crate::dev::amd64::identcpu::BootCpu;
use crate::dev::amd64::mem::ALLOWAPERTURE;
use crate::dev::cons::cn_tab;
use crate::dev::ic::pckbc::pckbc_release_console;
use crate::fs::spec::devsw;
use crate::proc::ProcGlue;

/// `kbd_reset`: what the keyboard's reset combination does (`wskbd(4)`): 1 halts the machine, 2 enters
/// ddb(4), and 0 is nothing.
pub static KBD_RESET: AtomicI32 = AtomicI32::new(0);

/// `forceukbd`: whether ukbd(4) was made the console keyboard, which is once.
static FORCEUKBD: AtomicI32 = AtomicI32::new(0);

/// `hibernate_delay`: the seconds between a suspend and a hibernation; 0 for none.
static HIBERNATE_DELAY: AtomicI32 = AtomicI32::new(0);

/// `cpuctl_vars[]`: the integers that have limits.
static CPUCTL_VARS: [SysctlBoundedArgs; 3] = [
    SysctlBoundedArgs::new(CPU_HIBERNATEDELAY, &HIBERNATE_DELAY, 0, 86400),
    SysctlBoundedArgs::new(CPU_LIDACTION, &LID_ACTION, -1, 2),
    SysctlBoundedArgs::new(CPU_PWRACTION, &PWR_ACTION, 0, 2),
];

/// What the machine says of itself.
pub struct Machine<'a> {
    /// `cpu_vendor`, `cpu_id`, `cpu_feature` and `cpu_ecxfeature`.
    pub cpu: &'a BootCpu,
    /// `tsc_frequency`.
    pub tsc_frequency: u64,
    /// `tsc_is_invariant`.
    pub tsc_is_invariant: bool,
    /// `need_retpoline`.
    pub need_retpoline: bool,
    /// `bios_diskinfo`, `bios_cksumlen` and `bootdev`.
    pub disks: &'a Mutexed<BiosDisks>,
}

impl Machine<'_> {
    /// `cpu_sysctl(name, namelen, ...)`, the names below `CTL_MACHDEP`.
    pub fn sysctl<G: ProcGlue>(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        let Some((&first, rest)) = name.split_first() else {
            return Err(Errno::ENOTDIR);
        };
        match first {
            CPU_CONSDEV => {
                terminal(rest)?;
                let consdev = cn_tab().map_or(NODEV, |cn| cn.cn_dev.get());
                rdstruct(req, &consdev.to_ne_bytes())
            }
            CPU_CHR2BLK => {
                let &[dev] = rest else {
                    return Err(Errno::ENOTDIR); // overloaded
                };
                rdstruct(req, &devsw::<G>().chrtoblk(dev).to_ne_bytes())
            }
            CPU_BIOS => bios_sysctl(rest, req, self.disks),
            CPU_CPUVENDOR => rdstring(req, &self.cpu.name),
            CPU_KBDRESET => securelevel_int(req, &KBD_RESET),
            CPU_ALLOWAPERTURE => {
                terminal(rest)?;
                if SECURELEVEL.load(Ordering::Relaxed) > 0 {
                    int_lower(req, &ALLOWAPERTURE)
                } else {
                    int(req, &ALLOWAPERTURE)
                }
            }
            CPU_FORCEUKBD => match FORCEUKBD.load(Ordering::Relaxed) {
                0 => {
                    let answer = int(req, &FORCEUKBD);
                    if FORCEUKBD.load(Ordering::Relaxed) != 0 {
                        pckbc_release_console();
                    }
                    answer
                }
                forced => rdint(req, forced),
            },
            CPU_TSCFREQ => rdquad(req, self.tsc_frequency.cast_signed()),
            CPU_VMMODE => rdstring(
                req,
                if self.cpu.is_guest() {
                    b"guest"
                } else {
                    b"host"
                },
            ),
            _ => match self.fixed(first) {
                Some(value) => {
                    terminal(rest)?;
                    // SYSCTL_INT_READONLY
                    int_bounded(req, &AtomicI32::new(value), 1, 0)
                }
                None => bounded_arr(&CPUCTL_VARS, name, req),
            },
        }
    }

    /// The integers of `cpuctl_vars[]` that nobody sets.
    fn fixed(&self, name: i32) -> Option<i32> {
        Some(match name {
            CPU_CPUID => self.cpu.signature.cast_signed(),
            CPU_CPUFEATURE => self.cpu.edx.cast_signed(),
            CPU_XCRYPT => 0,
            CPU_INVARIANTTSC => self.tsc_is_invariant.into(),
            CPU_RETPOLINE => self.need_retpoline.into(),
            _ => return None,
        })
    }
}

/// A name that has nothing below it: `rest` is what was asked for there.
fn terminal(rest: &[i32]) -> Result<(), Errno> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(Errno::ENOTDIR) // overloaded
    }
}

/// `bios_sysctl(name, namelen, ...)`, the names below `machdep.bios`: the disk that the machine
/// booted from, by the loader's number; what the loader said of a disk, by that number or by its
/// device; and how much of each disk its checksum is of.
fn bios_sysctl(
    name: &[i32],
    req: &mut SysctlReq<'_>,
    disks: &Mutexed<BiosDisks>,
) -> Result<(), Errno> {
    match *name {
        [] | [BIOS_DEV | BIOS_CKSUMLEN, _, ..] | [BIOS_DISKINFO] | [BIOS_DISKINFO, _, _, ..] => {
            Err(Errno::ENOTDIR) // overloaded
        }
        [BIOS_DEV] => {
            let booted = {
                let disks = disks.lock();
                disks.get(disks.bootdev)
            };
            rdint(req, booted.ok_or(Errno::ENXIO)?.bios_number)
        }
        [BIOS_DISKINFO, dev] => {
            let disk = disks.lock().get(dev.cast_unsigned());
            rdstruct(req, bytes_of(&[disk.ok_or(Errno::ENXIO)?]))
        }
        [BIOS_CKSUMLEN] => {
            let blocks = disks.lock().cksumlen;
            rdint(req, blocks.cast_signed())
        }
        _ => Err(Errno::EOPNOTSUPP),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::bootinfo::BootArgs;
    use crate::fs::testfs::{self, TestGlue};
    use crate::testutil::{self, USER_BASE};
    use hal::cpu::intr::IPL_NONE;
    use hal::user::UserPtr;
    use std::vec::Vec;
    use sysdefs::dev::biosvar::{BOOTARG_CKSUMLEN, BOOTARG_DISKINFO, BiosDiskinfo};
    use sysdefs::proc::reboot::makebootdev;

    /// Where an answer goes and a new value comes from.
    const OUT: usize = USER_BASE + 0x100;
    const NEW: usize = USER_BASE + 0x180;

    /// A processor of a hypervisor's.
    fn cpu() -> BootCpu {
        BootCpu {
            name: *b"AuthenticAMD",
            signature: 0x8000_0f61,
            ecx: 1 << 31,
            edx: 0x178b_fbff,
            ..BootCpu::default()
        }
    }

    /// What boot(8) tells of `disks`, and that it booted from `bootdev`.
    fn told(disks: &[BiosDiskinfo], bootdev: u32) -> BiosDisks {
        let mut list = Vec::new();
        let mut record = |t: i32, arg: &[u8]| {
            for w in [t, 12 + arg.len() as i32, 0] {
                list.extend(w.to_ne_bytes());
            }
            list.extend(arg);
        };
        record(BOOTARG_DISKINFO, bytes_of(disks));
        record(BOOTARG_CKSUMLEN, &16u32.to_ne_bytes());
        record(-1, &[]);
        let read = |at: usize, dst: &mut [u8]| {
            let from = list.get(at..at + dst.len());
            from.map(|s| dst.copy_from_slice(s)).is_some()
        };
        let mut all = BiosDisks::new();
        assert_eq!(all.read(BootArgs::new(&read), bootdev), 0);
        all
    }

    /// One request: room for `room` bytes, and `new` to set. The answer, its length and its bytes.
    fn ask(name: &[i32], room: usize, new: Option<i32>) -> (Result<(), Errno>, usize, Vec<u8>) {
        ask_of(BiosDisks::new(), name, room, new)
    }

    /// [`ask`], of a machine that has `disks`.
    fn ask_of(
        disks: BiosDisks,
        name: &[i32],
        room: usize,
        new: Option<i32>,
    ) -> (Result<(), Errno>, usize, Vec<u8>) {
        testutil::install();
        UserPtr::<u8>::new(OUT).copyout_slice(&[0xee; 64]).unwrap();
        if let Some(v) = new {
            UserPtr::<i32>::new(NEW).copyout(&v).unwrap();
        }
        let cpu = cpu();
        let machine = Machine {
            cpu: &cpu,
            tsc_frequency: 0x1_2345_6789,
            tsc_is_invariant: true,
            need_retpoline: false,
            disks: &Mutexed::new(IPL_NONE, disks),
        };
        let mut len = room;
        let r = machine.sysctl::<TestGlue>(
            name,
            &mut SysctlReq {
                oldp: if room == 0 { 0 } else { OUT },
                oldlenp: &mut len,
                newp: if new.is_some() { NEW } else { 0 },
                newlen: if new.is_some() { 4 } else { 0 },
            },
        );
        let bytes = testutil::user_bytes(OUT, len.min(64)).unwrap();
        (r, len, bytes)
    }

    /// What only answers says the machine's own number, has nothing below it, and takes no value from
    /// anybody. A string's name and the frequency's do not look at what is asked below them.
    #[test]
    fn the_machine_says_what_it_is_and_nobody_changes_it() {
        let (_g, _p) = testfs::test_thread();
        let int = |v: i32| v.to_ne_bytes().to_vec();
        let answers: [(i32, Vec<u8>); 9] = [
            (CPU_CPUVENDOR, b"AuthenticAMD\0".to_vec()),
            (CPU_CPUID, 0x8000_0f61u32.to_ne_bytes().to_vec()),
            (CPU_CPUFEATURE, int(0x178b_fbff)),
            (CPU_XCRYPT, int(0)),
            (CPU_INVARIANTTSC, int(1)),
            (CPU_RETPOLINE, int(0)),
            (CPU_TSCFREQ, 0x1_2345_6789u64.to_ne_bytes().to_vec()),
            (CPU_VMMODE, b"guest\0".to_vec()),
            (
                CPU_CONSDEV,
                cn_tab()
                    .map_or(NODEV, |cn| cn.cn_dev.get())
                    .to_ne_bytes()
                    .to_vec(),
            ),
        ];
        for (name, want) in answers {
            assert_eq!(
                ask(&[name], 64, None),
                (Ok(()), want.len(), want.clone()),
                "machdep {name}"
            );
            // Too little room.
            let short = ask(&[name], want.len() - 1, None).0;
            assert_eq!(short, Err(Errno::ENOMEM), "machdep {name}");
            // Not even the superuser, whom sysctl(2) lets by.
            assert_eq!(ask(&[name], 64, Some(0)).0, Err(Errno::EPERM));
        }
        for name in [CPU_CONSDEV, CPU_CPUID, CPU_CPUFEATURE, CPU_RETPOLINE] {
            assert_eq!(ask(&[name, 0], 64, None).0, Err(Errno::ENOTDIR));
        }
        assert!(ask(&[CPU_TSCFREQ, 0], 64, None).0.is_ok());
    }

    /// The numbers that are set: each within its limits.
    #[test]
    fn the_integers_are_set_within_their_limits() {
        let (_g, _p) = testfs::test_thread();
        for (name, var, low, high) in [
            (CPU_HIBERNATEDELAY, &HIBERNATE_DELAY, 0, 86400),
            (CPU_LIDACTION, &LID_ACTION, -1, 2),
            (CPU_PWRACTION, &PWR_ACTION, 0, 2),
        ] {
            let was = var.load(Ordering::Relaxed);
            for refused in [low - 1, high + 1] {
                let r = ask(&[name], 0, Some(refused)).0;
                assert_eq!(r, Err(Errno::EINVAL), "machdep {name}={refused}");
            }
            assert_eq!(var.load(Ordering::Relaxed), was);
            for taken in [low, high] {
                assert_eq!(ask(&[name], 0, Some(taken)).0, Ok(()));
                assert_eq!(ask(&[name], 4, None).2, taken.to_ne_bytes());
            }
            assert_eq!(ask(&[name], 4, Some(was)).2, high.to_ne_bytes());
            assert_eq!(ask(&[name, 0], 4, None).0, Err(Errno::ENOTDIR));
        }
    }

    /// The two that the level guards: the keyboard's reset cannot be set above 0, and the aperture
    /// can only be closed.
    #[test]
    fn the_security_level_holds_the_reset_and_the_aperture() {
        let (_g, _p) = testfs::test_thread();
        let level = SECURELEVEL.swap(0, Ordering::Relaxed);
        let first = ask(&[CPU_KBDRESET], 4, None).2;
        let open = [
            ask(&[CPU_KBDRESET], 0, Some(1)).0,
            ask(&[CPU_ALLOWAPERTURE], 0, Some(2)).0,
        ];
        SECURELEVEL.store(1, Ordering::Relaxed);
        let secure = [
            ask(&[CPU_KBDRESET], 0, Some(0)).0,
            ask(&[CPU_ALLOWAPERTURE], 0, Some(3)).0,
            ask(&[CPU_ALLOWAPERTURE], 0, Some(-1)).0,
            ask(&[CPU_ALLOWAPERTURE], 0, Some(1)).0,
        ];
        let read = (
            ask(&[CPU_KBDRESET], 4, None).2,
            ask(&[CPU_ALLOWAPERTURE], 4, None).2,
        );
        SECURELEVEL.store(level, Ordering::Relaxed);
        KBD_RESET.store(0, Ordering::Relaxed);
        ALLOWAPERTURE.store(0, Ordering::Relaxed);

        assert_eq!(first, 0i32.to_ne_bytes());
        assert_eq!(open, [Ok(()), Ok(())]);
        let eperm = Err(Errno::EPERM);
        assert_eq!(secure, [eperm, eperm, eperm, Ok(())]);
        assert_eq!(read, (1i32.to_ne_bytes().into(), 1i32.to_ne_bytes().into()));
        assert_eq!(ask(&[CPU_ALLOWAPERTURE, 0], 4, None).0, Err(Errno::ENOTDIR));
    }

    /// `machdep.bios`: the disk of the boot by the loader's number, each disk whole by either of its
    /// names, and the checksum's length; no disk for a number that the loader did not say, and
    /// nothing is set.
    #[test]
    fn the_loader_s_disks_are_told_by_number_and_by_device() {
        let (_g, _p) = testfs::test_thread();
        let sd0 = makebootdev(4, 0, 0, 0, 0);
        let disk = |bios_number, bsd_dev: u32, checksum| BiosDiskinfo {
            bios_number,
            bsd_dev: bsd_dev.cast_signed(),
            checksum,
            ..BiosDiskinfo::default()
        };
        let disks = [disk(0x80, sd0, 7), disk(0x81, 0, 9)];
        let ask = |booted: u32, name: &[i32], room, new| {
            let name = [&[CPU_BIOS], name].concat();
            ask_of(told(&disks, booted), &name, room, new)
        };

        let number = 0x80i32.to_ne_bytes().to_vec();
        assert_eq!(ask(sd0, &[BIOS_DEV], 4, None), (Ok(()), 4, number));
        assert_eq!(ask(0x82, &[BIOS_DEV], 4, None).0, Err(Errno::ENXIO));
        let blocks = 16i32.to_ne_bytes().to_vec();
        assert_eq!(ask(sd0, &[BIOS_CKSUMLEN], 4, None), (Ok(()), 4, blocks));
        for (name, i) in [(0x80, 0), (sd0.cast_signed(), 0), (0x81, 1)] {
            let whole = bytes_of(&disks[i..=i]).to_vec();
            let got = ask(sd0, &[BIOS_DISKINFO, name], 64, None);
            assert_eq!(got, (Ok(()), whole.len(), whole), "{name:#x}");
        }
        for name in [0, 0x82, -1] {
            let got = ask(sd0, &[BIOS_DISKINFO, name], 64, None).0;
            assert_eq!(got, Err(Errno::ENXIO), "{name:#x}");
        }
        for name in [&[BIOS_DEV][..], &[BIOS_DISKINFO, 0x80], &[BIOS_CKSUMLEN]] {
            assert_eq!(ask(sd0, name, 64, Some(1)).0, Err(Errno::EPERM));
            assert_eq!(ask(sd0, name, 3, None).0, Err(Errno::ENOMEM));
        }
        for name in [
            &[][..],
            &[BIOS_DEV, 0],
            &[BIOS_DISKINFO],
            &[BIOS_DISKINFO, 0x80, 0],
            &[BIOS_CKSUMLEN, 0],
        ] {
            assert_eq!(ask(sd0, name, 64, None).0, Err(Errno::ENOTDIR), "{name:?}");
        }
        for name in [&[0][..], &[4], &[-1, 3]] {
            assert_eq!(ask(sd0, name, 64, None).0, Err(Errno::EOPNOTSUPP));
        }
    }

    /// The console keyboard is given to USB once: from then on the number is only read.
    #[test]
    fn the_usb_keyboard_is_the_console_s_once() {
        let (_g, _p) = testfs::test_thread();
        let zero = 0i32.to_ne_bytes().to_vec();
        assert_eq!(ask(&[CPU_FORCEUKBD], 4, None), (Ok(()), 4, zero.clone()));
        assert_eq!(ask(&[CPU_FORCEUKBD], 4, Some(0)), (Ok(()), 4, zero));
        assert_eq!(ask(&[CPU_FORCEUKBD], 0, Some(2)).0, Ok(()));
        let two = 2i32.to_ne_bytes().to_vec();
        assert_eq!(ask(&[CPU_FORCEUKBD], 4, None), (Ok(()), 4, two));
        assert_eq!(ask(&[CPU_FORCEUKBD], 4, Some(0)).0, Err(Errno::EPERM));
        FORCEUKBD.store(0, Ordering::Relaxed);
    }

    /// The names that this kernel does not have, and the character device's block one.
    #[test]
    fn other_names_are_refused() {
        use sysdefs::base::types::makedev;
        use sysdefs::proc::machdep::amd64::CPU_BLK2CHR;

        let (_g, _p) = testfs::test_thread();
        let none = Err(Errno::EOPNOTSUPP);
        for name in [0, 9, 11, CPU_BLK2CHR, 21, -1] {
            assert_eq!(ask(&[name], 0, None).0, none, "machdep {name}");
        }
        assert_eq!(ask(&[], 0, None).0, Err(Errno::ENOTDIR));
        assert_eq!(ask(&[CPU_BIOS], 0, None).0, Err(Errno::ENOTDIR));
        assert_eq!(ask(&[CPU_CHR2BLK], 4, None).0, Err(Errno::ENOTDIR));
        // A major past every table, and a number that is no device.
        for dev in [makedev(200, 0), NODEV] {
            let (r, len, b) = ask(&[CPU_CHR2BLK, dev], 4, None);
            assert_eq!((r, len), (Ok(()), 4));
            assert_eq!(b, NODEV.to_ne_bytes());
        }
    }
}
/* </TESTS> */

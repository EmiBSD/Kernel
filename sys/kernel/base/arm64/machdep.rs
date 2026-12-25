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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2021 Mark Kettenis <kettenis@openbsd.org>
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
 * Copyright (c) 2016 Dale Rahn <drahn@dalerahn.com>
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
 * Copyright (c) 1990 The Regents of the University of California.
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
 *	@(#)vmparam.h	5.9 (Berkeley) 5/12/91
 */

/*
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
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
//! arm64's `machdep.c`: the machine's own part of `sysctl(2)`, `machdep.*` ([`cpu_sysctl`]),
//! and its numbers for the virtual memory system ([`VM_MACHINE`]).
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/cpu.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/vmparam.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/exec.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//! LZ: sys/arch/arm64/include/cpu.rs@e8249449d905
//! LZ: sys/arch/arm64/include/vmparam.rs@e8249449d905
//! LZ: sys/arch/arm64/include/exec.rs@e8249449d905
//!
//! ## Redesign
//! - `sysctl(2)`'s dispatcher (`kernel::base::sysctl`) calls [`cpu_sysctl`] by its name, as the
//!   C's `switch` does (LZ's `bsd` registered it as a node, through a bridge). Another machine
//!   has its own `machdep.rs` with a function of this name and its own names below `machdep`
//!   (amd64 has `machdep.console_device`, `machdep.cpuvendor`, ...); the dispatcher then picks
//!   the machine's by `target_arch`.
//! - The request is a [`SysctlReq`], and the process, which the C passes and does not read, is
//!   not an argument.
//!
//! ## Deviations
//! - `dma_constraint` is a constant, every address, where the C narrows it to the device tree's
//!   `openbsd,dma-constraint` (efiboot writes it for the boards whose devices reach less than
//!   the whole memory): `bus_dma(9)` has no bounce pages yet, and a machine that needs them is
//!   told so at boot (inherited).
//! - `CPU_LED_BLINK` does not start `blink_led_timeout` when it turns on: no LED driver is
//!   ported, so no `blink_led` is ever registered, and with none the C's function returns at
//!   once.

use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use hal::arch::current::param::{PAGE_SIZE, USPACE};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;
use sysdefs::proc::machdep::arm64::{CPU_ID_AA64ISAR0, CPU_ID_AA64ISAR1};
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use crate::base::sysctl::{LID_ACTION, SysctlReq, bounded_arr, int, rdquad, rdstring};
use crate::dev::arm64::cpu;
use crate::dev::ofw::fdt::{OF_finddevice, OF_getprop, OF_getproplen};
use crate::vm::init::VmMachine;
use crate::vm::page::{SegPolicy, SegStrat};
use crate::vm::types::UvmConstraintRange;

/// `VM_PHYSSEG_MAX`: how many segments of physical memory there may be.
pub const VM_PHYSSEG_MAX: usize = 32;
/// `USRIOSIZE`: the pages of the map user memory is wired through for physio.
const USRIOSIZE: usize = 300;
/// `VM_PHYS_SIZE`: the bytes of that map (`phys_map`).
pub const VM_PHYS_SIZE: usize = USRIOSIZE * PAGE_SIZE;

/// `dma_constraint`: every address (see the module's deviations).
static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(usize::MAX),
};

/// The machine's numbers for the virtual memory system (`vm::init::machine`).
pub const VM_MACHINE: VmMachine = VmMachine {
    ldpgsz: 4096,
    uspace: USPACE,
    uspace_align: 0,
    have_uspace_guard: true,
    dma_constraint: &DMA_CONSTRAINT,
    md_constraints: &[&DMA_CONSTRAINT],
    segs: SegPolicy {
        max: VM_PHYSSEG_MAX,
        strat: SegStrat::Bsearch,
    },
};

/// `CPU_COMPATIBLE`: the root node's `compatible` property.
const CPU_COMPATIBLE: i32 = 1;
/// `CPU_ID_AA64ISAR2`: `ID_AA64ISAR2_EL1`.
const CPU_ID_AA64ISAR2: i32 = 4;
/// `CPU_ID_AA64MMFR0`: `ID_AA64MMFR0_EL1`.
const CPU_ID_AA64MMFR0: i32 = 5;
/// `CPU_ID_AA64MMFR1`: `ID_AA64MMFR1_EL1`.
const CPU_ID_AA64MMFR1: i32 = 6;
/// `CPU_ID_AA64MMFR2`: `ID_AA64MMFR2_EL1`.
const CPU_ID_AA64MMFR2: i32 = 7;
/// `CPU_ID_AA64PFR0`: `ID_AA64PFR0_EL1`.
const CPU_ID_AA64PFR0: i32 = 8;
/// `CPU_ID_AA64PFR1`: `ID_AA64PFR1_EL1`.
const CPU_ID_AA64PFR1: i32 = 9;
/// `CPU_ID_AA64SMFR0`: `ID_AA64SMFR0_EL1`.
const CPU_ID_AA64SMFR0: i32 = 10;
/// `CPU_ID_AA64ZFR0`: `ID_AA64ZFR0_EL1`.
const CPU_ID_AA64ZFR0: i32 = 11;
/// `CPU_LIDACTION`: what closing the lid does.
const CPU_LIDACTION: i32 = 12;
/// `CPU_LED_BLINK`: whether the LEDs blink.
const CPU_LED_BLINK: i32 = 13;

/// `led_blink`: whether the LEDs blink with the load.
static LED_BLINK: AtomicI32 = AtomicI32::new(1);

/// `cpuctl_vars[]`: the `machdep` integers `sysctl_bounded_arr` serves.
static CPUCTL_VARS: [SysctlBoundedArgs; 1] =
    [SysctlBoundedArgs::new(CPU_LIDACTION, &LID_ACTION, 0, 2)];

/// `cpu_sysctl(name, namelen, ...)`: the machine-dependent variables, the names below
/// `CTL_MACHDEP`. Called by `sysctl(2)`'s dispatcher under `sysctl_vslock`, which has checked
/// that only the superuser gives a new value.
pub fn cpu_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    // all sysctl names at this level are terminal
    let &[first] = name else {
        return Err(Errno::ENOTDIR); // overloaded
    };

    let id = |req: &mut SysctlReq<'_>, v: &AtomicU64| {
        rdquad(req, v.load(Ordering::Relaxed).cast_signed())
    };
    match first {
        CPU_COMPATIBLE => {
            let node = OF_finddevice(b"/");
            let len = match usize::try_from(OF_getproplen(node, b"compatible")) {
                Ok(len) if len > 0 => len,
                _ => return Err(Errno::EOPNOTSUPP),
            };
            let mut compatible = alloc::vec![0u8; len];
            OF_getprop(node, b"compatible", &mut compatible);
            compatible[len - 1] = 0;
            rdstring(req, &compatible)
        }
        CPU_ID_AA64ISAR0 => id(req, &cpu::CPU_ID_AA64ISAR0),
        CPU_ID_AA64ISAR1 => id(req, &cpu::CPU_ID_AA64ISAR1),
        CPU_ID_AA64ISAR2 => id(req, &cpu::CPU_ID_AA64ISAR2),
        CPU_ID_AA64PFR0 => id(req, &cpu::CPU_ID_AA64PFR0),
        CPU_ID_AA64PFR1 => id(req, &cpu::CPU_ID_AA64PFR1),
        CPU_ID_AA64MMFR0 => id(req, &cpu::CPU_ID_AA64MMFR0),
        CPU_ID_AA64MMFR1 => id(req, &cpu::CPU_ID_AA64MMFR1),
        CPU_ID_AA64MMFR2 => id(req, &cpu::CPU_ID_AA64MMFR2),
        CPU_ID_AA64SMFR0 => rdquad(req, 0),
        CPU_ID_AA64ZFR0 => id(req, &cpu::CPU_ID_AA64ZFR0),
        CPU_LED_BLINK => int(req, &LED_BLINK),
        _ => bounded_arr(&CPUCTL_VARS, name, req),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `machdep.*`: each name's answer, its refusal of a write, and the names below it.

    use hal::user::UserPtr;
    use std::sync::MutexGuard;

    use super::*;
    use crate::dev::ofw::fdt::testfdt;
    use crate::testutil;

    /// This module's range of the user memory's double (the memory's lock is its turn).
    const U: usize = testutil::USER_BASE + 0x2_d100;

    /// The memory's lock, before the views' and the tree's, which a test may take after it.
    fn turn() -> MutexGuard<'static, ()> {
        testutil::install();
        testutil::memory()
    }

    /// Reads `machdep.<id>` into `len` bytes of room: the answer, the length and the bytes.
    fn read(id: i32, len: usize) -> (Result<(), Errno>, usize, std::vec::Vec<u8>) {
        let mut oldlen = len;
        let req = &mut SysctlReq {
            oldp: U,
            oldlenp: &mut oldlen,
            newp: 0,
            newlen: 0,
        };
        let r = cpu_sysctl(&[id], req);
        (r, oldlen, testutil::user_bytes(U, oldlen.min(len)).unwrap())
    }

    /// Writes the `int` `v` to `machdep.<id>`.
    fn write(id: i32, v: i32) -> Result<(), Errno> {
        UserPtr::<i32>::new(U + 0x40).copyout(&v).unwrap();
        cpu_sysctl(
            &[id],
            &mut SysctlReq {
                oldp: 0,
                oldlenp: &mut 0,
                newp: U + 0x40,
                newlen: 4,
            },
        )
    }

    /// The feature registers: the views the kernel computed, a quad each, read only.
    #[test]
    fn the_id_registers_are_the_kernel_s_views() {
        let _turn = turn();
        let _views = crate::trap::ID_VIEWS_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let views: [(i32, &AtomicU64); 9] = [
            (CPU_ID_AA64ISAR0, &cpu::CPU_ID_AA64ISAR0),
            (CPU_ID_AA64ISAR1, &cpu::CPU_ID_AA64ISAR1),
            (CPU_ID_AA64ISAR2, &cpu::CPU_ID_AA64ISAR2),
            (CPU_ID_AA64MMFR0, &cpu::CPU_ID_AA64MMFR0),
            (CPU_ID_AA64MMFR1, &cpu::CPU_ID_AA64MMFR1),
            (CPU_ID_AA64MMFR2, &cpu::CPU_ID_AA64MMFR2),
            (CPU_ID_AA64PFR0, &cpu::CPU_ID_AA64PFR0),
            (CPU_ID_AA64PFR1, &cpu::CPU_ID_AA64PFR1),
            (CPU_ID_AA64ZFR0, &cpu::CPU_ID_AA64ZFR0),
        ];
        for (id, var) in views {
            // A value of its own for each, so no name answers for another.
            let want = 0x8000_0000_0000_0000 | (id as u64) << 32 | 0x1111;
            let was = var.swap(want, Ordering::Relaxed);
            let (r, len, b) = read(id, 8);
            var.store(was, Ordering::Relaxed);
            assert_eq!((r, len), (Ok(()), 8), "machdep {id}");
            assert_eq!(b, want.to_ne_bytes(), "machdep {id}");
            assert_eq!(write(id, 1), Err(Errno::EPERM), "machdep {id}");
        }
        // SMFR0 is 0 whatever the CPU says.
        let (r, len, b) = read(CPU_ID_AA64SMFR0, 8);
        assert_eq!((r, len, b), (Ok(()), 8, std::vec![0; 8]));
        assert_eq!(read(CPU_ID_AA64SMFR0, 4).0, Err(Errno::ENOMEM));
    }

    /// `machdep.compatible`: the root's first string; none without a tree or a property.
    #[test]
    fn compatible_is_the_root_s_first_string() {
        let _turn = turn();
        let mut b = testfdt::FdtBuilder::new();
        b.begin(b"");
        b.prop(b"compatible", b"linux,dummy-virt\0emibsd,test\0");
        b.end();
        let tree = testfdt::install(b.finish());
        let (r, len, s) = read(CPU_COMPATIBLE, 64);
        assert_eq!((r, len), (Ok(()), 17));
        assert_eq!(s, b"linux,dummy-virt\0");
        assert_eq!(write(CPU_COMPATIBLE, 1), Err(Errno::EPERM));
        drop(tree);

        let _none = testfdt::empty();
        assert_eq!(read(CPU_COMPATIBLE, 64).0, Err(Errno::EOPNOTSUPP));
    }

    /// The two integers a superuser may set: the lid's within its bounds, the LEDs' any.
    #[test]
    fn the_integers_are_set_within_their_bounds() {
        let _turn = turn();
        let was = LID_ACTION.load(Ordering::Relaxed);
        assert_eq!(write(CPU_LIDACTION, 3), Err(Errno::EINVAL));
        assert_eq!(write(CPU_LIDACTION, -1), Err(Errno::EINVAL));
        assert_eq!(write(CPU_LIDACTION, was), Ok(()));
        let (r, len, _) = read(CPU_LIDACTION, 4);
        assert_eq!((r, len), (Ok(()), 4));

        assert_eq!(write(CPU_LED_BLINK, 0), Ok(()));
        assert_eq!(read(CPU_LED_BLINK, 4).2, 0i32.to_ne_bytes());
        assert_eq!(write(CPU_LED_BLINK, 1), Ok(()));
        assert_eq!(read(CPU_LED_BLINK, 4).2, 1i32.to_ne_bytes());
    }

    /// Every name is terminal, and one the machine does not have is not supported.
    #[test]
    fn other_names_are_refused() {
        let _turn = turn();
        let mut len = 0;
        let mut ask = |name: &[i32]| {
            cpu_sysctl(
                name,
                &mut SysctlReq {
                    oldp: 0,
                    oldlenp: &mut len,
                    newp: 0,
                    newlen: 0,
                },
            )
        };
        assert_eq!(ask(&[]), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[CPU_LIDACTION, 0]), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[0]), Err(Errno::EOPNOTSUPP));
        assert_eq!(ask(&[14]), Err(Errno::EOPNOTSUPP));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn ctl_machdep_names_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/arm64/include/cpu.h");
        let ours: &[(&str, i64)] = &[
            ("CPU_COMPATIBLE", i64::from(CPU_COMPATIBLE)),
            ("CPU_ID_AA64ISAR0", i64::from(CPU_ID_AA64ISAR0)),
            ("CPU_ID_AA64ISAR1", i64::from(CPU_ID_AA64ISAR1)),
            ("CPU_ID_AA64ISAR2", i64::from(CPU_ID_AA64ISAR2)),
            ("CPU_ID_AA64MMFR0", i64::from(CPU_ID_AA64MMFR0)),
            ("CPU_ID_AA64MMFR1", i64::from(CPU_ID_AA64MMFR1)),
            ("CPU_ID_AA64MMFR2", i64::from(CPU_ID_AA64MMFR2)),
            ("CPU_ID_AA64PFR0", i64::from(CPU_ID_AA64PFR0)),
            ("CPU_ID_AA64PFR1", i64::from(CPU_ID_AA64PFR1)),
            ("CPU_ID_AA64SMFR0", i64::from(CPU_ID_AA64SMFR0)),
            ("CPU_ID_AA64ZFR0", i64::from(CPU_ID_AA64ZFR0)),
            ("CPU_LIDACTION", i64::from(CPU_LIDACTION)),
            ("CPU_LED_BLINK", i64::from(CPU_LED_BLINK)),
            ("CPU_MAXID", 14),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_memory_numbers_match_the_c_headers() {
        let mut defs = crate::reftest::defines("sys/arch/arm64/include/vmparam.h");
        defs.extend(crate::reftest::defines("sys/arch/arm64/include/exec.h"));
        for (name, value) in [
            ("VM_PHYSSEG_MAX", VM_MACHINE.segs.max),
            ("USRIOSIZE", USRIOSIZE),
            ("__LDPGSZ", VM_MACHINE.ldpgsz),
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

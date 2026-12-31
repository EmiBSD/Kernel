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
 *	@(#)autoconf.c	7.1 (Berkeley) 5/9/91
 */
/* </LICENSES> */

/* <CODE> */
//! What amd64 gives autoconfiguration: the machine's devices attached, the root's disk chosen.
//!
//! Upstream: sys/arch/amd64/amd64/autoconf.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/autoconf.rs@e8249449d905
//!
//! ## Deviations
//! - Each step of [`cpu_configure`] that belongs to a later one of N10.4 or to N10.7 is a visible gap
//!   where the C has it.
//! - `viac3_rnd`, `viac3_crypto_setup` (VIA's processors), `pclmul_setup` and `aesni_setup` (the
//!   processor's instructions for crypto(9), which the software driver does without) are not ported:
//!   one line says it, after `rdrand`'s.
//! - A partition of `bootdev` that no disk can have, which no loader gives, names no boot disk: the
//!   root is then `a` of the disk of the loader's DUID. `HIBERNATE` is not configured.
//! - Under the smokes (feature `qemu`), `cpu_configure` runs the check of `bus_dma(9)` over the
//!   machine's tag as soon as there is one.
//!
//! ## Redesign
//! - The two are functions of the machine's module that `main` calls by name, as arm64's.
//! - `device_register` has an empty body in the C (autoconf.c:221), for this machine and for arm64:
//!   `kernel::dev::autoconf` has it for both. `nam2blk[]` is a field of the machine's tables
//!   ([`ioconf`](super::ioconf)).
//! - `bios_bootmac` and the search for its interface are the disk layer's, for every machine
//!   (`kernel::dev::disk`); `bootdev` is a field of what the loader said of the disks
//!   (`base::bootinfo`), which `dkcsumattach` ([`dkcsum`](super::dkcsum)) has made the kernel's.

use core::sync::atomic::Ordering;

use hal::cpu::intr::{IPL_NONE, spllower};
use hal::cpu::ipi::online;
use hal::cpu::take_all_priorities;
use sysdefs::dev::disklabel::MAXPARTITIONS;
use sysdefs::proc::reboot::{B_DEVMAGIC, B_MAGICMASK, RB_USERREQ, b_partition, b_type, b_unit};

use crate::assert::kpanic;
use crate::base::bootinfo::BIOS_DISKS;
use crate::base::dump::dumpconf;
#[cfg(feature = "nfsclient")]
use crate::base::prf::printf;
use crate::base::prf::{Str, snprintf, unported};
use crate::base::reboot::COLD;
use crate::dev::amd64::bus_dma::bus_dma_init;
use crate::dev::amd64::cpu::rdrand_start;
use crate::dev::amd64::dkcsum::dkcsumattach;
use crate::dev::amd64::ioapic::ioapic_enable;
use crate::dev::amd64::lapic::lapic_set_lvt;
use crate::dev::autoconf::config_rootfound;
use crate::dev::device::{Aux, DevRef};
#[cfg(feature = "nfsclient")]
use crate::dev::disk::{boot_interface, bootmac};
use crate::dev::disk::{findblkname, parsedisk, setroot};
use crate::kern::Kern;
#[cfg(feature = "nfsclient")]
use crate::net::if_ethersubr::ether_sprintf;
use crate::net::mbuf::mbuf_dma_64bit_enable;

/// `cpu_configure()`: attaches the machine's devices, from mainbus(4) down, and ends the cold
/// start. Called once, by `main` on the boot processor, at the level `init_x86_64` left.
pub fn cpu_configure() {
    // x86_64_proc0_tss_ldt_init(): `hal` made process 0's stack the processor's with its tables.
    let _ = unported!("amd64 gap N10.7: pmap_randomize");
    bus_dma_init();
    #[cfg(feature = "qemu")]
    crate::dev::bus_dma::bus_dma_selftest(&super::bus_dma::MAINBUS_DMA_TAG);

    if config_rootfound(b"mainbus", &Aux::Typed(&())).is_none() {
        kpanic(format_args!("configure: mainbus not configured"));
    }

    // intr_printconfig(): `option INTRDEBUG`'s.
    mbuf_dma_64bit_enable();
    lapic_set_lvt();
    ioapic_enable();
    let _ = unported!("amd64 gap N10.7: unmap_startup");
    // lcr8(0)
    take_all_priorities();
    // From here on this processor answers the others, which `main` lets go later.
    online();

    // spl0(), before `cold` goes, as the C.
    spllower(IPL_NONE);
    COLD.store(false, Ordering::Relaxed);

    rdrand_start();
    let _ = unported!("viac3_rnd, viac3_crypto_setup, pclmul_setup and aesni_setup");
}

/// `diskconf()`: chooses the root, swap and dump devices by what boot(8) said of its disk.
/// Called by `main` once every device has attached.
pub fn diskconf() {
    dkcsumattach::<Kern>();

    let bootdev = BIOS_DISKS.lock().bootdev;
    let mut bootdv = None;
    let mut part = 0;
    if bootdev & B_MAGICMASK == B_DEVMAGIC && (b_partition(bootdev) as usize) < MAXPARTITIONS {
        part = b_partition(bootdev);
        bootdv = boot_disk(b_type(bootdev), b_unit(bootdev), part);
    }

    #[cfg(feature = "nfsclient")]
    if let Some(mac) = bootmac() {
        let s = ether_sprintf(&mac);
        if let Some(ifp) = boot_interface(mac) {
            ifp.if_xname.with_str(|name| {
                printf(format_args!(
                    "PXE boot MAC address {}, interface {}\n",
                    Str(&s),
                    Str(name)
                ));
                bootdv = parsedisk(name, 0).map(|(dv, _)| dv);
            });
            part = 0;
        } else {
            printf(format_args!(
                "PXE boot MAC address {}, interface unknown\n",
                Str(&s)
            ));
        }
    }

    setroot::<Kern>(bootdv, part, RB_USERREQ);
    dumpconf::<Kern>();
}

/// The kernel's disk of block major `maj` and number `unit`, asked for by its partition `part`.
fn boot_disk(maj: u32, unit: u32, part: u32) -> Option<DevRef> {
    let name = findblkname(maj as i32)?;
    let mut buf = [0u8; 32];
    let len = snprintf(&mut buf, format_args!("{}{unit}", Str(name)));
    let (dv, _) = parsedisk(buf.get(..len)?, part)?;
    Some(dv)
}
/* </CODE> */

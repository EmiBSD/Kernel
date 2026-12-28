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
 * Copyright (c) 2018 Mark Kettenis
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
 * Copyright (c) 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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

/*
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles M. Hannum.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Charles M. Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's PCI configuration space as ACPI describes it: what acpimcfg(4) and the interpreter
//! ask of the machine by name.
//!
//! Upstream: sys/arch/amd64/pci/acpipci.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/pci/pci_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/pci/acpipci.rs@e8249449d905
//! LZ: sys/arch/amd64/pci/pci_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - acpipci(4) and the PCI bus are N10.4.9's. Until then the machine is one without any PCI
//!   device: a word of the configuration space reads as all ones, what a bus answers for a device
//!   that is not there, and a line says so once. What would need a real one is a `panic(9)` that
//!   names the step.
//!
//! ## Redesign
//! - `pci_lookup_segment` answers the chipset itself, as arm64's; the C's answers a pointer.

use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::dev::device::DevRef;
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pcivar::{
    PciArgs, PciBusArgs, PciChipset, PciEstablished, PciIntr, PciIntrStr, PciSpace, Pcireg, Pcitag,
};

/// `pci_mcfg_init(iot, addr, segment, min_bus, max_bus)`: the window of a segment's
/// configuration space that the MCFG table describes (pci_machdep.c:151).
pub fn pci_mcfg_init(_addr: u64, _segment: i32, _min_bus: i32, _max_bus: i32) {
    let _ = unported!("amd64 gap N10.4.9: pci_mcfg_init");
}

/// `pci_lookup_segment(segment, bus)`: the chipset of `segment` (pci_machdep.c:163).
pub fn pci_lookup_segment(_segment: i32, _bus: i32) -> &'static dyn PciChipset {
    &NoPci
}

/// The PCI of a machine without a device (see the module's deviations).
struct NoPci;

/// What needs a device.
fn gap(what: &str) -> ! {
    kpanic(format_args!("amd64 gap N10.4.9: {what}"))
}

impl PciChipset for NoPci {
    fn attach_hook(&self, _: Option<&DevRef>, _: &DevRef, _: &PciBusArgs) {
        gap("pci_attach_hook")
    }
    fn bus_maxdevs(&self, _: u32) -> u32 {
        gap("pci_bus_maxdevs")
    }
    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag {
        // PCI's own address of a function.
        Pcitag(u64::from(bus << 16 | dev << 11 | func << 8))
    }
    fn decompose_tag(&self, _: Pcitag) -> (u32, u32, u32) {
        gap("pci_decompose_tag")
    }
    fn conf_size(&self, _: Pcitag) -> i32 {
        gap("pci_conf_size")
    }
    fn conf_read(&self, _: Pcitag, _: i32) -> Pcireg {
        let _ = unported!("amd64 gap N10.4.9: pci_conf_read");
        !0
    }
    fn conf_write(&self, _: Pcitag, _: i32, _: Pcireg) {
        gap("pci_conf_write")
    }
    fn probe_device_hook(&self, _: &mut PciArgs) -> bool {
        gap("pci_probe_device_hook")
    }
    fn intr_map(&self, _: &PciArgs) -> Option<PciIntr> {
        gap("pci_intr_map")
    }
    fn intr_map_msi(&self, _: &PciArgs) -> Option<PciIntr> {
        gap("pci_intr_map_msi")
    }
    fn intr_map_msivec(&self, _: &PciArgs, _: u32) -> Option<PciIntr> {
        gap("pci_intr_map_msivec")
    }
    fn intr_map_msix(&self, _: &PciArgs, _: u32) -> Option<PciIntr> {
        gap("pci_intr_map_msix")
    }
    fn intr_string(&self, _: PciIntr) -> PciIntrStr {
        gap("pci_intr_string")
    }
    fn intr_establish(
        &self,
        _: PciIntr,
        _: i32,
        _: Option<usize>,
        _: IntrHandler,
        _: &'static str,
    ) -> Option<PciEstablished> {
        gap("pci_intr_establish")
    }
    fn intr_disestablish(&self, _: PciEstablished) {
        gap("pci_intr_disestablish")
    }
    fn io_is_ports(&self) -> bool {
        true
    }
    fn translate(&self, _: PciSpace, _: u64, _: u64) -> Result<Paddr, Errno> {
        gap("bus_space_map")
    }
}
/* </CODE> */

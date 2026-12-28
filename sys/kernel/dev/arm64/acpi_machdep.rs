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
/* </LICENSES> */

/* <CODE> */
//! The arm64 half of acpi(4) in the kernel: `arch/arm64/arm64/acpi_machdep.c`. The global lock
//! arm64 does not have, `acpi_attach_machdep`, the IOMMU's mapping of a child's DMA tag and the
//! machine's choices acpi(4)'s core reads (`pwr_action`, the `#ifdef __arm64__` walks, the
//! processors' ACPI ids), acpi0's attachment to the device tree node efiboot makes for the ACPI
//! tables (`openbsd,acpi-5.0`, its `reg` the RSDP), and the interrupts of acpi0's children on
//! the GIC. `cfdata[41]` names [`AcpiFdtDriver`] since N7.11a part D, which deleted `bsd`'s
//! copy (`arch/arm64/arm64/acpi_machdep.rs`).
//!
//! Upstream: sys/arch/arm64/arm64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - `acpi_attach_machdep`'s `apm_setinfohook(acpi_apminfo)` (`NAPM > 0`: arm64 GENERIC has
//!   `apm0 at mainbus?`) is reported, as in LZ: `apm(4)` and `acpi_apm.c` are not ported.
//! - `pwr_action` is the constant 1, as in LZ (nothing on arm64 writes it).
//! - A node without `reg` ends the attach after its line (`acpi_fdt_attach`, as LZ's
//!   port): the C reads `fa_reg[0]` without looking at `fa_nreg` (`OPENBSD_BUGS`
//!   row 440).
//!
//! ## Redesign
//! - N10.2: `acpi_map`, `acpi_unmap`, `acpi_bus_space_map` and `acpi_bus_space_unmap` are in
//!   [`crate::dev::acpi::acpi`], one for every machine.
//! - `ci->ci_acpi_proc_id`, which arm64's `cpu.c` never sets (0 on every CPU), is
//!   [`acpi_proc_id_known`]: whether some CPU has that id.
//! - `acpi_acquire_glk` and `acpi_release_glk` take the FACS mapping as an option (the C
//!   passes the address of `sc_facs->global_lock`, NULL plus an offset when the machine has
//!   no FACS, which arm64's functions never read) and answer a `bool`.
//! - `acpi_fdt_ca` with `acpi_cd`'s constants (LZ: a `Cfattach` over a `#[repr(C)]`
//!   softc; four `unsafe`: the aux cast in the match and in the attach, the softc's, and
//!   the coherent tag written into a `malloc`) -> [`AcpiFdtDriver`], a [`Driver`] on the [`Fdt`] bus, generic over
//!   the process glue (the acpi thread and the power button; docs/SCAFFOLDING.md, the glue
//!   generic), its units `acpi_cd`'s ([`ACPI_CD_UNITS`], `acpi.c`'s). The node's softc
//!   ([`AcpiFdt`]) holds acpi0's [`AcpiSoftc`], which the attach builds whole (its device,
//!   the node's DMA tag, the coherent copy [`crate::dev::bus_dma::DmaTag::coherent`] makes, the glue's power
//!   button) and leaks, because acpi(4) keeps it for the machine's life (`acpi_softc`) and
//!   its thread and timeouts name it. `sc_memt` is not kept: efiboot puts the node at the
//!   root, whose tag is the kernel's own device mapping
//!   ([`crate::dev::acpi::acpi::acpi_bus_space_map`]).
//! - `acpi_intr_establish` takes the kernel's [`IntrHandler`] and answers the kernel's
//!   [`IntrHandle`] (the controller and its cookie, by value: the C's `struct
//!   machine_intr_handle`, `malloc`ed); `acpi_intr_disestablish` takes it back through the
//!   controller (`arm_intr_disestablish_fdt`), with nothing to free. The specifier is
//!   [`acpi_intr_cell`].

use core::marker::PhantomData;

use hal::dev::mmio::{Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::base::reboot::powerbutton_event;
use crate::dev::acpi::acpi::{ACPI_CD_UNITS, AmlLock, acpi_attach_common};
use crate::dev::acpi::acpivar::AcpiSoftc;
use crate::dev::acpi::amltypes::NodeId;
use crate::dev::acpi::dsdt::{LR_EXTIRQ_MODE, LR_EXTIRQ_POLARITY};
use crate::dev::arm64::acpiiort::acpiiort_device_map;
use crate::dev::arm64::fdt::{Fdt, FdtArgs};
use crate::dev::arm64::intr::{IntrHandle, arm_intr_disestablish_fdt, controllers};
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::OF_is_compatible;
use crate::proc::ProcGlue;

/// `pwr_action`: what the power button does (1: power down; 2: suspend).
pub const PWR_ACTION: i32 = 1;

/// `#ifdef __arm64__` in `acpi_attach_common`: the Surface Pro X's `ECTC` walk
/// (`acpisectwo`).
pub const ACPI_SECTWO: bool = true;

/// `#if defined(__amd64__) || defined(__i386__)`: the `_PRT` walk (`acpiprt`).
pub const ACPI_PRT: bool = false;

/// `acpi_fdt_ca` with `acpi_cd`'s constants: acpi0 on the device tree.
pub struct AcpiFdtDriver<G>(PhantomData<fn() -> G>);

/// acpi0's node softc (the C's node is the `struct acpi_softc`): the softc its attach
/// made, once it did.
pub struct AcpiFdt {
    /// acpi0's softc, leaked by the attach (the module docs).
    sc: OnceStatic<&'static AcpiSoftc>,
}

impl AcpiFdt {
    /// acpi0's softc, `None` before the attach made it.
    pub fn softc(&self) -> Option<&'static AcpiSoftc> {
        self.sc.get().copied()
    }
}

/// `acpi_fdt_match(parent, match, aux)`: the node efiboot made for the ACPI tables.
pub fn acpi_fdt_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"openbsd,acpi-5.0"))
}

/// `acpi_fdt_attach(parent, self, aux)`: acpi0's softc, with the node's DMA tag and its
/// coherent copy, then the common attach from the RSDP at the node's first `reg`. The
/// process glue `G` makes the acpi thread and answers the power button.
pub fn acpi_fdt_attach<G: ProcGlue>(dev: &DevRef, node: &AcpiFdt, fa: &FdtArgs) {
    // sc->sc_memt = faa->fa_iot: the root's own mapping (the module docs).
    let ci_dmat = fa.dmat();

    // Create coherent DMA tag.
    let cc_dmat = ci_dmat.coherent();

    let Some(sc) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        AcpiSoftc::new(
            dev.clone(),
            Some(ci_dmat),
            Some(cc_dmat),
            powerbutton_event::<G>,
        ),
    ) else {
        kpanic(format_args!(
            "acpi_fdt_attach: allocation of the softc failed"
        ));
    };
    let sc = MBox::leak(sc);
    // The node is new and this is its one attach: the cell is empty.
    let _ = node.sc.set(sc);

    // No `reg`: nothing to read the RSDP from (OPENBSD_BUGS row 440).
    let Some(reg) = fa.reg().first() else {
        return;
    };
    acpi_attach_common::<G>(sc, reg.addr);
}

impl<G: ProcGlue> Driver for AcpiFdtDriver<G> {
    const NAME: &'static [u8] = b"acpi";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Fdt;
    type Softc = AcpiFdt;
    fn units() -> &'static UnitTable {
        &ACPI_CD_UNITS
    }
    fn softc(_id: &Ident<'_>) -> AcpiFdt {
        AcpiFdt {
            sc: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        acpi_fdt_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &AcpiFdt, fa: &FdtArgs) {
        acpi_fdt_attach::<G>(dev, sc, fa);
    }
}

/// A range of the I/O ports that `sc_iot` would name (N10.4.5, amd64's): arm64 has no port, so this
/// has no value and every map answers `ENXIO`.
#[cfg(not(test))]
pub enum AcpiPorts {}

#[cfg(test)]
pub use testports::AcpiPorts;

#[cfg(not(test))]
impl AcpiPorts {
    /// `bus_space_map(sc->sc_iot, base, size, 0, &ioh)` of a register that the FADT names.
    pub fn map(_base: u64, _size: usize) -> Result<Self, Errno> {
        Err(Errno::ENXIO)
    }

    /// `acpi_bus_space_map(sc->sc_iot, base, size, 0, &ioh)` for the interpreter.
    pub fn lend(_base: u64, _size: usize) -> Result<Self, Errno> {
        Err(Errno::ENXIO)
    }

    /// `bus_space_read_{1,2,4}`.
    pub fn read(&self, _off: usize, _width: usize) -> Option<u32> {
        match *self {}
    }

    /// `bus_space_write_{1,2,4}`.
    pub fn write(&self, _off: usize, _width: usize, _v: u32) -> Option<()> {
        match *self {}
    }
}

/// Whether the firmware's memory at `pa` may be mapped: arm64's always, its tables lying in memory
/// that uvm never manages.
pub fn acpi_pa_ok(_pa: u64, _len: usize) -> bool {
    true
}

/// `acpi_acquire_glk(lock)`: no global lock; always ours.
pub fn acpi_acquire_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    // No global lock.
    true
}

/// `acpi_release_glk(lock)`: no global lock; nobody waits for it.
pub fn acpi_release_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    // No global lock.
    false
}

/// `acpi_attach_machdep(sc)`: `apm_setinfohook(acpi_apminfo)`, reported (the module docs).
pub fn acpi_attach_machdep(_sc: &'static AcpiSoftc) {
    let _ = unported!("acpi_attach_machdep: apm_setinfohook (apm.c, acpi_apm.c)");
}

/// The GIC's three-cell specifier of global interrupt `irq` with the `_CRS` flags `flags`
/// (`acpi_intr_establish`'s `interrupt[]`): an SPI, numbered from 32 (the C's unsigned
/// `irq - 32`), edge rising or falling, level high or low.
pub fn acpi_intr_cell(irq: i32, flags: i32) -> [u32; 3] {
    let edge = flags & i32::from(LR_EXTIRQ_MODE) != 0;
    let low = flags & i32::from(LR_EXTIRQ_POLARITY) != 0;
    let mode = match (edge, low) {
        (true, true) => 0x2,   // edge, falling
        (true, false) => 0x1,  // edge, rising
        (false, true) => 0x8,  // level, low
        (false, false) => 0x4, // level, high
    };
    [0, irq.wrapping_sub(32).cast_unsigned(), mode]
}

/// `acpi_intr_establish(irq, flags, level, func, arg, name)`: `h` on global interrupt `irq`
/// at the GIC, the controller with phandle 1 (efiboot's tree gives the GIC that phandle;
/// the first of the registry's walk, `LIST_FOREACH` on `interrupt_controllers`), on no
/// particular CPU; `None` when there is no such controller or it refuses.
pub fn acpi_intr_establish(
    irq: i32,
    flags: i32,
    level: i32,
    h: IntrHandler,
    name: &'static str,
) -> Option<IntrHandle> {
    let ic = controllers().find(|ic| ic.phandle() == 1)?;
    ic.establish(&acpi_intr_cell(irq, flags), level, None, h, name)
}

/// `acpi_intr_disestablish(cookie)`: through the controller that took it.
pub fn acpi_intr_disestablish(ih: IntrHandle) {
    arm_intr_disestablish_fdt(ih);
}

/// `acpi_iommu_device_map(node, dmat)`: `acpiiort_device_map(node, dmat)`, the tag as the
/// IORT maps the device.
pub fn acpi_iommu_device_map(
    w: &mut AmlLock,
    node: NodeId,
    dmat: Option<DmaRef>,
) -> Option<DmaRef> {
    acpiiort_device_map(w, node, dmat)
}

/// `CPU_INFO_FOREACH(cii, ci) if (ci->ci_acpi_proc_id == proc_id)`: whether a CPU has ACPI
/// processor id `proc_id`. The walk always visits a CPU (`cpu_info_list` starts with
/// `cpu_info_primary`), and arm64's `cpu.c` never sets the id, so every CPU's is 0: only id
/// 0 is known.
pub fn acpi_proc_id_known(proc_id: i32) -> bool {
    proc_id == 0
}
/* </CODE> */

/* <TESTS> */
/// The ports of acpi(4)'s host tests: none, as arm64's, until a test says that its machine has them
/// ([`have_ports`](testports::have_ports)); then a range of `dev::pio`'s, over `hal`'s double.
#[cfg(test)]
pub mod testports {
    use core::cell::Cell;

    use super::Errno;
    use crate::dev::pio::PortRange;

    std::thread_local! {
        static HAVE: Cell<bool> = const { Cell::new(false) };
    }

    /// The thread's machine has ports while this lives.
    pub struct Have(());

    /// From now on this thread's machine has ports.
    pub fn have_ports() -> Have {
        HAVE.set(true);
        Have(())
    }

    impl Drop for Have {
        fn drop(&mut self) {
            HAVE.set(false);
        }
    }

    /// The machine's `AcpiPorts`.
    pub struct AcpiPorts(PortRange);

    impl AcpiPorts {
        /// A range of ports, claimed; `ENXIO` on a machine that has none.
        pub fn map(base: u64, size: usize) -> Result<Self, Errno> {
            if !HAVE.get() {
                return Err(Errno::ENXIO);
            }
            PortRange::map(base, size).map(Self)
        }

        /// The same, borrowed.
        pub fn lend(base: u64, size: usize) -> Result<Self, Errno> {
            if !HAVE.get() {
                return Err(Errno::ENXIO);
            }
            PortRange::lend(base, size).map(Self)
        }

        /// `width` ports at `off`.
        pub fn read(&self, off: usize, width: usize) -> Option<u32> {
            self.0.read(off, width)
        }

        /// `v` to `width` ports at `off`.
        pub fn write(&self, off: usize, width: usize, v: u32) -> Option<()> {
            self.0.write(off, width, v)
        }
    }
}

#[cfg(test)]
mod tests {
    // arm64 has no global lock: taking it always succeeds and releasing it never asks the
    // firmware to be told. The FDT attachment: its match over a tree built here, the
    // driver's constants, and an attach of a node with no `reg`, which makes acpi0's softc
    // and stops before the tables (row 440). The GIC specifier of each trigger and
    // polarity.

    use std::vec::Vec;

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::device::{ConfigRow, Device, DriverOps, FSTATE_NOTFOUND, Typed};
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::file::event::tests::Kg;
    use crate::testutil;

    static DRV: Typed<AcpiFdtDriver<Kg>> = Typed::NEW;

    /// `cfdata[]`'s `acpi0 at mainbus?`, by hand.
    struct Row;
    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &DRV
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            FSTATE_NOTFOUND
        }
        fn set_fstate(&self, _fstate: i16) {}
    }
    static ROW: Row = Row;

    fn tree() -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"acpi");
        b.prop(b"compatible", b"openbsd,acpi-5.0\0");
        b.end();
        b.begin(b"other");
        b.prop(b"compatible", b"arm,pl011\0");
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn arm64_has_no_global_lock() {
        assert!(acpi_acquire_glk(None));
        assert!(!acpi_release_glk(None));
    }

    #[test]
    fn only_processor_id_0_is_known() {
        // Every arm64 CPU's ACPI processor id is 0, and the boot CPU is always there.
        for (proc_id, known) in [(0, true), (1, false), (255, false), (-1, false)] {
            assert_eq!(acpi_proc_id_known(proc_id), known, "{proc_id}");
        }
    }

    #[test]
    fn the_driver_is_acpi_cd() {
        assert!(core::ptr::eq(DRV.units(), &ACPI_CD_UNITS));
        assert_eq!(
            (DRV.name(), DRV.class(), DRV.mode()),
            (&b"acpi"[..], DV_DULL, CD_COCOVM)
        );
    }

    #[test]
    fn a_node_without_reg_makes_the_softc_and_reads_no_tables() {
        // Memory first, then the tree (plrtc's order of the two locks): the bus is malloc'd.
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let _t = install(tree());
        let bus = FdtBus::root();
        let acpi = FdtArgs::of_node(OF_finddevice(b"/acpi"), &bus, 2, 2);
        let other = FdtArgs::of_node(OF_finddevice(b"/other"), &bus, 2, 2);
        assert_eq!(acpi_fdt_match(&acpi), 1);
        assert_eq!(acpi_fdt_match(&other), 0);
        assert!(acpi.reg().is_empty());

        let mut xname = [0u8; 16];
        xname[..5].copy_from_slice(b"acpi0");
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        let dev = Device::new(&id, 0, DRV.make_softc(&id));
        let node = dev
            .softc()
            .downcast_ref::<AcpiFdt>()
            .expect("acpi0's node softc");
        assert!(node.softc().is_none());
        let maps = testutil::printf_count(": can't map memory\n");

        DRV.attach(None, &dev, &crate::dev::device::Aux::Typed(&acpi));

        let sc = node.softc().expect("acpi0's softc");
        assert_eq!(sc.xname(), "acpi0");
        // The node's tag is mainbus's (N7.11c), and the coherent one its coherent copy.
        let addr = |t: Option<DmaRef>| t.map(|t| core::ptr::from_ref(t).addr());
        let ours = |c| {
            let t: DmaRef = crate::dev::arm64::bus_dma::BusDmaTag::mainbus(c);
            Some(core::ptr::from_ref(t).addr())
        };
        assert_eq!(addr(sc.sc_ci_dmat), ours(false));
        assert_eq!(addr(sc.sc_cc_dmat), ours(true));
        // The attach stopped before acpi_attach_common.
        assert!(sc.sc_fadt.get().is_none());
        assert_eq!(testutil::printf_count(": can't map memory\n"), maps);
    }

    #[test]
    fn the_specifier_is_an_spi_with_the_crs_trigger() {
        let mode = i32::from(LR_EXTIRQ_MODE);
        let low = i32::from(LR_EXTIRQ_POLARITY);
        for (flags, want) in [(0, 0x4), (low, 0x8), (mode, 0x1), (mode | low, 0x2)] {
            assert_eq!(acpi_intr_cell(48, flags), [0, 16, want], "flags {flags:#x}");
        }
        // The C's unsigned difference: a GSI below 32 wraps.
        assert_eq!(acpi_intr_cell(31, 0)[1], u32::MAX);
    }
}
/* </TESTS> */

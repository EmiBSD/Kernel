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
 * Copyright (c) 2020 Patrick Wildt <patrick@blueri.se>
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
//! acpige(4) in the kernel: `dev/acpi/acpige.c`, the ACPI Generic Event Device (`_HID`
//! `ACPI0013`). A hardware-reduced machine (QEMU's `virt,acpi=on`) has no SCI: it signals
//! its events (the power button, memory and CPU hot-plug) on this device's interrupts. Each
//! interrupt queues a task for the acpi thread, which evaluates the device's `_EVT` with
//! the interrupt's number; the AML then reads the event and sends its `Notify`.
//!
//! Upstream: sys/dev/acpi/acpige.c @ 3ce1f3f79392
//!
//! LZ never ported the file; it is written here from the C (N7.14c, decision 51's driver
//! and the test of `docs/DRIVERS.md`). On QEMU's `virt,acpi=on` it prints `acpige0 at acpi0
//! irq 41` where the boot printed `"ACPI0013" at acpi0 not configured`, as OpenBSD 8.0 does
//! on the same machine (`cargo xtask diff-openbsd --arch arm64 --acpi probe`).
//!
//! ## Deviations
//! - Memory: one `M_DEVBUF` block per interrupt's record and one for the interrupts' name
//!   (a leaked copy of the device's name: an interrupt's name is `&'static`), where the C
//!   makes one array of records and names the interrupts with `dv_xname` itself: with
//!   QEMU's one interrupt `vmstat -m`'s `devbuf` counts three blocks for acpige0 (softc,
//!   record, name), OpenBSD two (softc, array). The `_EVT` argument is an `M_ACPI` block
//!   (`acpi_os_malloc`, as every argument of the kernel's interpreter), freed with the
//!   evaluation, where the C's is on the stack.
//! - An attach without a namespace node, which the probe never lets through (it answers 0
//!   without one), ends its line and establishes nothing; the C would establish the
//!   interrupts and its task would search `_EVT` from the root.
//! - When the name's block cannot be had (out of memory only), the interrupts are named
//!   `"acpige"`, as the PCI drivers' are; the C names them with `dv_xname` itself.
//! - The handler answers 0 and queues nothing for an argument that is not acpige's record
//!   (unreachable: the attach is the one establisher); the C casts its `void *` and
//!   answers 1.
//!
//! ## Redesign
//! - `struct acpige_softc` -> [`Acpige`]: `sc_dev` is the kernel's `Device` node, `sc_acpi`
//!   is acpi0 found when the interrupt fires ([`acpi_softc`]), and `sc_devnode` lives in
//!   each interrupt's record, the one place the C reads it from. What stays is each
//!   interrupt's handle (`ai_ih`), inline, one slot per `_CRS` interrupt (`aaa_irq`'s
//!   bound, 8); a slot stays empty where the establishment failed.
//! - `struct acpige_irq` -> [`AcpigeIrq`], one counted `M_DEVBUF` record per interrupt,
//!   built whole before its establishment (the handler can run at once, as the C fills
//!   `ai` first) and handed to the controller as the handler's argument
//!   (`IntrHandler::Shared`), which keeps it for good: the C has no detach.
//! - `acpi_addtask(sc->sc_acpi, acpige_event_task, sc, ai->ai_irq)` ->
//!   `acpi_addtask(AcpiTask::Node(acpige_event_task, node, irq))`: the queue's variant for a
//!   driver's own task (`acpi.rs`), with the device's node where the C passes the softc it
//!   reads the node from, in the C's 32-byte `acpiwqpl` item.

use hal::cpu::intr::{IPL_BIO, InIrq};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::acpi::acpi::{
    AcpiTask, AmlLock, acpi_addtask, acpi_matchhids, acpi_softc, acpi_wakeup,
};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::acpi::amltypes::{AmlValue, NodeId};
use crate::dev::acpi::dsdt::aml_evalname;
use crate::dev::arm64::acpi_machdep::acpi_intr_establish;
use crate::dev::arm64::intr::IntrHandle;
use crate::dev::device::{
    DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;

/// `acpige_hids[]`.
pub const ACPIGE_HIDS: [&str; 1] = ["ACPI0013"];

/// The interrupts a device may have: `aaa_irq`'s bound.
const ACPIGE_MAXIRQ: usize = 8;

/// `acpige_ca` with `acpige_cd`'s constants.
pub struct AcpigeDriver;

/// `struct acpige_irq`: what an interrupt's handler is given (`ai_sc->sc_devnode`, the
/// device's node, and `ai_irq`).
pub struct AcpigeIrq {
    /// The device's namespace node, whose `_EVT` the task evaluates.
    node: NodeId,
    /// `ai_irq`: the interrupt's number, `_EVT`'s argument.
    irq: i32,
}

/// `struct acpige_softc`: each interrupt's handle (`sc_irq[i].ai_ih`).
pub struct Acpige {
    /// `ai_ih`, one slot per `_CRS` interrupt; empty where none was established.
    ih: [OnceStatic<IntrHandle>; ACPIGE_MAXIRQ],
}

impl Acpige {
    /// A softc with no interrupt established.
    fn new() -> Self {
        Self {
            ih: [const { OnceStatic::new() }; ACPIGE_MAXIRQ],
        }
    }

    /// `sc_irq[i].ai_ih`: the handle of the device's interrupt `i`, if it was established
    /// (for the tests: the C never reads `ai_ih` back).
    #[cfg(test)]
    pub fn intr_handle(&self, i: usize) -> Option<IntrHandle> {
        self.ih.get(i).and_then(|s| s.get().copied())
    }
}

/// The driver `cfdata[]`'s `acpige* at acpi?` row names (`Cfdata::native`).
pub static ACPIGE: Typed<AcpigeDriver> = Typed::NEW;

/// `acpige_cd`'s `cd_devs`.
static ACPIGE_UNITS: UnitTable = UnitTable::new();

/// `acpige_match(parent, match, aux)`: an `ACPI0013` device.
pub fn acpige_match(aaa: &AcpiAttachArgs) -> i32 {
    acpi_matchhids(aaa, &ACPIGE_HIDS, "acpige")
}

/// `dv_xname` for the interrupts' names: a copy leaked once per device (`"acpige"` when
/// memory is short, as the PCI drivers' names).
fn acpige_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("acpige"),
        None => "acpige",
    }
}

/// `acpige_attach(parent, self, aux)`: every interrupt of `_CRS` established at `IPL_BIO`,
/// each with its record, in order; the first refusal ends the line and the attach, the
/// handlers before it staying established, as the C leaves them.
pub fn acpige_attach(dev: &DevRef, sc: &Acpige, aaa: &AcpiAttachArgs) {
    if aaa.nirq < 1 {
        printf(format_args!(": no interrupt\n"));
        return;
    }
    let Some(node) = aaa.node else {
        // The probe answered 0 without a node (module docs, Deviations).
        printf(format_args!("\n"));
        return;
    };

    let name = acpige_intrname(dev);
    let irqs = aaa.irq.iter().zip(aaa.irq_flags.iter()).zip(sc.ih.iter());
    for (i, ((&irq, &flags), slot)) in irqs.take(aaa.nirq).enumerate() {
        printf(format_args!(
            "{} {}",
            if i != 0 { "," } else { " irq" },
            irq.cast_signed()
        ));
        let ai = AcpigeIrq {
            node,
            irq: irq.cast_signed(),
        };
        let Some(ai) = MArc::new(M_DEVBUF, M_WAITOK, ai) else {
            kpanic(format_args!("acpige_attach: out of memory"));
        };
        let Some(ih) = acpi_intr_establish(
            irq.cast_signed(),
            flags.cast_signed(),
            IPL_BIO,
            IntrHandler::Shared(acpige_intr, MArc::erase(ai)),
            name,
        ) else {
            printf(format_args!(": can't establish interrupt\n"));
            return;
        };
        // The softc is new and this is its one attach: the slot is empty.
        let _ = slot.set(ih);
    }

    printf(format_args!("\n"));
}

/// `acpige_intr(arg)`: the event's task queued for the acpi thread, which is woken; 1.
pub fn acpige_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let Some(ai) = arg.downcast_ref::<AcpigeIrq>() else {
        return 0;
    };
    acpi_addtask(AcpiTask::Node(acpige_event_task, ai.node, ai.irq));
    if let Some(sc) = acpi_softc() {
        acpi_wakeup(sc);
    }
    1
}

/// `acpige_event_task(sc, irq)`: the device's `_EVT` evaluated with the interrupt's
/// number; its result, and a device without one, ignored.
pub fn acpige_event_task(w: &mut AmlLock, node: NodeId, irq: i32) {
    let cmd = AmlValue::integer(i64::from(irq)).into_ref();
    let _ = aml_evalname(w, Some(node), b"_EVT", &[cmd]);
}

impl Driver for AcpigeDriver {
    const NAME: &'static [u8] = b"acpige";
    const CLASS: Devclass = DV_DULL;
    type Bus = Acpi;
    type Softc = Acpige;
    fn units() -> &'static UnitTable {
        &ACPIGE_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Acpige {
        Acpige::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        acpige_match(aaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &Acpige, aaa: &AcpiAttachArgs) {
        acpige_attach(dev, sc, aaa);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use super::*;
    use crate::dev::acpi::acpi::{ACPIWQPOOL, acpi_dotask, acpi_lock};
    use crate::dev::acpi::acpivar::AcpiId;
    use crate::dev::acpi::dsdt::{
        AML_TEST_LOCK, acpi_parse_aml, aml_create_defaultobjects, aml_evalinteger, aml_root,
        aml_searchname, aml_test_reset,
    };
    use crate::dev::device::{Aux, ConfigRow, Device, DriverOps};
    use crate::testutil;

    /// An `acpige* at acpi?` row.
    struct Row;
    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &ACPIGE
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
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }
    static ROW: Row = Row;

    /// The namespace below: `Name (SEEN, 0)`, a GED whose `_EVT` stores its argument in
    /// `SEEN`, and a GED without `_EVT`.
    ///
    /// ```text
    /// Name (SEEN, Zero)
    /// Device (GED0) { Name (_HID, "ACPI0013")  Method (_EVT, 1) { Store (Arg0, \SEEN) } }
    /// Device (GED1) { Name (_HID, "ACPI0013") }
    /// ```
    const AML: &[u8] = &[
        0x08, b'S', b'E', b'E', b'N', 0x00, // Name (SEEN, Zero)
        0x5b, 0x82, 0x22, b'G', b'E', b'D', b'0', // Device (GED0), 34 bytes
        0x08, b'_', b'H', b'I', b'D', 0x0d, b'A', b'C', b'P', b'I', b'0', b'0', b'1', b'3',
        0x00, // Name (_HID, "ACPI0013")
        0x14, 0x0d, b'_', b'E', b'V', b'T', 0x01, // Method (_EVT, 1), 13 bytes
        0x70, 0x68, 0x5c, b'S', b'E', b'E', b'N', // Store (Arg0, \SEEN)
        0x5b, 0x82, 0x14, b'G', b'E', b'D', b'1', // Device (GED1), 20 bytes
        0x08, b'_', b'H', b'I', b'D', 0x0d, b'A', b'C', b'P', b'I', b'0', b'0', b'1', b'3',
        0x00, // Name (_HID, "ACPI0013")
    ];

    /// Kernel memory, a fresh namespace holding [`AML`], the task pool and the witness.
    /// Fields drop in order: the witness, the namespace's lock, the memory.
    struct Machine {
        w: AmlLock,
        _ns: MutexGuard<'static, ()>,
        _mem: MutexGuard<'static, ()>,
    }

    fn machine() -> Machine {
        let mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        testutil::install();
        let ns = AML_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut w = acpi_lock();
        aml_test_reset(&mut w);
        aml_create_defaultobjects(&mut w);
        let aml: &'static [u8] = Box::leak(AML.to_vec().into_boxed_slice());
        assert_eq!(acpi_parse_aml(&mut w, None, aml), 0);
        let _ = ACPIWQPOOL.init(IPL_BIO, 0, "acpiwqpl");
        Machine {
            w,
            _ns: ns,
            _mem: mem,
        }
    }

    /// The node of `path`.
    fn node(m: &Machine, path: &[u8]) -> NodeId {
        aml_searchname(&m.w, Some(aml_root()), path).expect("node")
    }

    /// `\SEEN`'s value.
    fn seen(m: &mut Machine) -> i64 {
        aml_evalinteger(&mut m.w, None, b"\\SEEN", &[]).expect("SEEN")
    }

    /// The arguments acpi0 hands a device `dev` (`_HID`) and `cdev` (`_CID`) at `node`.
    fn args(node: Option<NodeId>, dev: &[u8], cdev: &[u8]) -> AcpiAttachArgs {
        let mut aaa = AcpiAttachArgs::new();
        aaa.node = node;
        aaa.dev = Some(AcpiId::new(dev));
        aaa.cdev = Some(AcpiId::new(cdev));
        aaa
    }

    /// An unattached acpige0 node.
    fn device() -> DevRef {
        let xname = *b"acpige0\0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        Device::new(&id, 0, ACPIGE.make_softc(&id))
    }

    /// The device's softc.
    fn softc(dev: &DevRef) -> &Acpige {
        dev.softc().downcast_ref::<Acpige>().expect("acpige")
    }

    /// An interrupt's record, erased as the controller holds it.
    fn record(node: NodeId, irq: i32) -> AnyArc {
        MArc::erase(MArc::new(M_DEVBUF, M_WAITOK, AcpigeIrq { node, irq }).expect("record"))
    }

    #[test]
    fn the_probe_answers_a_generic_event_device() {
        let m = machine();
        let ged = node(&m, b"GED0");
        let r = Match::Row(&ROW);
        let rows: &[(Option<NodeId>, &[u8], &[u8], i32)] = &[
            (Some(ged), b"ACPI0013", b"", 2),
            (Some(ged), b"PNP0C0C", b"ACPI0013", 1),
            (Some(ged), b"PNP0C0C", b"PNP0C02", 0),
            (None, b"ACPI0013", b"", 0),
        ];
        for &(n, dev, cdev, want) in rows {
            let aaa = args(n, dev, cdev);
            assert_eq!(acpige_match(&aaa), want, "{dev:?} {cdev:?}");
            assert_eq!(ACPIGE.probe(None, &r, &Aux::Typed(&aaa)), want);
        }
        // Another bus's arguments.
        assert_eq!(ACPIGE.probe(None, &r, &Aux::Typed(&7u32)), 0);
        assert_eq!(
            (ACPIGE.name(), ACPIGE.class(), ACPIGE.mode()),
            (&b"acpige"[..], DV_DULL, 0)
        );
        assert!(core::ptr::eq(ACPIGE.units(), &ACPIGE_UNITS));
    }

    #[test]
    fn a_device_without_interrupts_says_so_and_allocates_nothing() {
        let m = machine();
        let dev = device();
        let mut aaa = args(Some(node(&m, b"GED0")), b"ACPI0013", b"");
        aaa.nirq = 0;
        let line = ": no interrupt\n";
        let before = testutil::printf_count_here(line);
        let (reqs, _) = testutil::malloc_requests(M_DEVBUF);
        ACPIGE.attach(None, &dev, &Aux::Typed(&aaa));
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert_eq!(testutil::malloc_requests(M_DEVBUF).0, reqs);
        assert!(softc(&dev).intr_handle(0).is_none());
    }

    #[test]
    fn a_refused_interrupt_ends_the_line_with_the_c_s_message() {
        // No interrupt controller is registered on the host: the establishment fails.
        let m = machine();
        let dev = device();
        let mut aaa = args(Some(node(&m, b"GED0")), b"ACPI0013", b"");
        aaa.irq[0] = 41;
        aaa.irq[1] = 42;
        aaa.nirq = 2;
        let line = " irq 41: can't establish interrupt\n";
        let before = testutil::printf_count_here(line);
        let second = testutil::printf_count_here(", 42");
        let (reqs, _) = testutil::malloc_requests(M_DEVBUF);
        ACPIGE.attach(None, &dev, &Aux::Typed(&aaa));
        assert_eq!(testutil::printf_count_here(line), before + 1);
        // The first refusal ends the attach: the second interrupt is not tried.
        assert_eq!(testutil::printf_count_here(", 42"), second);
        // The interrupts' name and the first record.
        assert_eq!(testutil::malloc_requests(M_DEVBUF).0, reqs + 2);
        assert!(softc(&dev).intr_handle(0).is_none());
        assert!(softc(&dev).intr_handle(1).is_none());
    }

    #[test]
    fn an_interrupt_queues_the_device_s_evt_with_its_number() {
        let mut m = machine();
        let ged = node(&m, b"GED0");
        assert_eq!(seen(&mut m), 0);
        let rec = record(ged, 41);
        assert_eq!(acpige_intr(&rec, &InIrq::host()), 1);
        assert!(acpi_dotask(&mut m.w));
        assert_eq!(seen(&mut m), 41);
        assert!(!acpi_dotask(&mut m.w));

        // Two interrupts queue in their order.
        let other = record(ged, 42);
        assert_eq!(acpige_intr(&rec, &InIrq::host()), 1);
        assert_eq!(acpige_intr(&other, &InIrq::host()), 1);
        let mut order = Vec::new();
        while acpi_dotask(&mut m.w) {
            order.push(seen(&mut m));
        }
        assert_eq!(order, [41, 42]);

        // Not a record of acpige's: nothing is queued.
        let stray = MArc::erase(MArc::new(M_DEVBUF, M_WAITOK, 7u32).expect("stray"));
        assert_eq!(acpige_intr(&stray, &InIrq::host()), 0);
        assert!(!acpi_dotask(&mut m.w));
    }

    #[test]
    fn a_device_without_evt_runs_its_task_and_nothing_fails() {
        let mut m = machine();
        let ged = node(&m, b"GED1");
        assert_eq!(acpige_intr(&record(ged, 41), &InIrq::host()), 1);
        assert!(acpi_dotask(&mut m.w));
        assert_eq!(seen(&mut m), 0);
        assert!(!acpi_dotask(&mut m.w));
    }
}
/* </TESTS> */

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
 * Copyright (c) 2006 Mark Kettenis <kettenis@openbsd.org>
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
//! acpiprt(4): how ACPI says that the pins of PCI's devices reach the interrupt controllers.
//! amd64's; what the tables say is read by functions that the host tests run too.
//!
//! Upstream: sys/dev/acpi/acpiprt.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpiprt.rs@e8249449d905
//!
//! acpi0 attaches one for each `_PRT` of a bus that is present. An entry of the table names a device
//! and a pin, and either a global interrupt or a link device: `_CRS` says which interrupt the link is
//! set to, `_PRS` which it may have, and `_SRS` sets it. With I/O APICs an entry is a route that
//! `pci_intr_map` looks up; without them the interrupt is written in the line register of the
//! functions that have the pin. [`acpiprt_route_interrupt`] sets a link when a handler is
//! established.
//!
//! ## Deviations
//! - The firmware's answers are checked before they are used: a device number past 31, a pin that is not
//!   0 to 3, a global interrupt that is negative, a source that is neither a device nor a number
//!   and a link whose resources name no interrupt make no route; an interrupt past 255 is not
//!   written in the line register, nor one past 15 in a mask of 16 (OPENBSD_BUGS 1597 and 1600).
//! - A link that is set to no interrupt is given one of `_PRS`, as one set to 0, 2 or 13 is (OPENBSD_BUGS 1598).
//! - A link given an interrupt past 15 has the polarity and the trigger that `_PRS` says (OPENBSD_BUGS 1599).
//! - A link that is not present when its interrupt is established is left as it is (OPENBSD_BUGS 1602).
//!
//! ## Redesign
//! - What an entry says is a value, [`Entry`], and reading it is apart from what is done with it.
//! - `struct acpiprt_irq`'s four `int`s are [`Irq`], and none of them is used before the table gave it.
//! - `acpiprt_map_list` is a list of leaked records, as the C's `malloc`s, which nobody frees.
//!   `struct mp_intr_map` is `pci_machdep`'s route and the I/O APIC's pin.

use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_NOWAIT, MBox};
use sysdefs::base::malloc::M_ACPI;

use crate::base::prf::printf;
use crate::dev::acpi::acpi::{AmlLock, acpi_getsta};
use crate::dev::acpi::acpidev::{STA_ENABLED, STA_PRESENT};
use crate::dev::acpi::acpireg::acpi_adr_pcidev;
use crate::dev::acpi::amltypes::{
    AML_OBJTYPE_BUFFER, AML_OBJTYPE_DEVICE, AML_OBJTYPE_INTEGER, AML_OBJTYPE_NAMEREF,
    AML_OBJTYPE_OBJREF, AML_OBJTYPE_PACKAGE, AmlValue, AmlValueRef, NodeId,
};
use crate::dev::acpi::dsdt::{
    AcpiResource, LR_EXTIRQ, LR_EXTIRQ_MODE, LR_EXTIRQ_POLARITY, SR_IRQ, SR_IRQ_MODE,
    SR_IRQ_POLARITY, aml_crslen, aml_crstype, aml_evalname, aml_getname, aml_nodevalue,
    aml_parse_resource, aml_searchrel, aml_val2int,
};

/// `struct acpiprt_irq`: an interrupt and how its line signals. The C's `_shr`, whether it is shared,
/// is read by nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Irq {
    /// `_int`: a global interrupt; `None` for a link that is set to none.
    pub int: Option<u32>,
    /// `_ll`: active low.
    pub low: bool,
    /// `_he`: by its edge.
    pub edge: bool,
}

/// `acpiprt_getirq(crsidx, crs, arg)`: the interrupt that a link's `_CRS` says in `crs`; `None` for a
/// resource that is none.
fn getirq(crs: &AcpiResource<'_>) -> Option<Irq> {
    match aml_crstype(crs) {
        SR_IRQ => {
            let mask = crs.sr_irq_irq_mask();
            Some(sr_irq(crs, (mask != 0).then(|| mask.trailing_zeros())))
        }
        LR_EXTIRQ => Some(lr_extirq(crs, extirqs(crs).next())),
        typ => {
            printf(format_args!("unknown interrupt: {typ:x}\n"));
            None
        }
    }
}

/// `int`, signalling as the short descriptor says.
fn sr_irq(crs: &AcpiResource<'_>, int: Option<u32>) -> Irq {
    let flags = crs.sr_irq_irq_flags();
    Irq {
        int,
        low: flags & SR_IRQ_POLARITY != 0,
        edge: flags & SR_IRQ_MODE != 0,
    }
}

/// `int`, signalling as the extended descriptor says.
fn lr_extirq(crs: &AcpiResource<'_>, int: Option<u32>) -> Irq {
    let flags = crs.lr_extirq_flags();
    Irq {
        int,
        low: flags & LR_EXTIRQ_POLARITY != 0,
        edge: flags & LR_EXTIRQ_MODE != 0,
    }
}

/// The interrupts of an extended descriptor: as many as it counts and has room for.
fn extirqs<'a>(crs: &'a AcpiResource<'a>) -> impl Iterator<Item = u32> + 'a {
    let room = (aml_crslen(crs) as usize)
        .min(crs.bytes().len())
        .saturating_sub(5)
        / 4;
    let count = usize::from(crs.lr_extirq_irq_count());
    (0..count.min(room)).map(|i| crs.lr_extirq_irq(i))
}

/// `acpiprt_pri[]`: how good each of the PC's interrupts is for a PCI link, by who else has it.
const ACPIPRT_PRI: [i8; 16] = [
    0, // 8254 Counter 0
    1, // Keyboard
    0, // 8259 Slave
    2, // Serial Port A
    2, // Serial Port B
    5, // Parallel Port / Generic
    2, // Floppy Disk
    4, // Parallel Port / Generic
    1, // RTC
    6, // Generic
    7, // Generic
    7, // Generic
    1, // Mouse
    0, // FPU
    2, // Primary IDE
    3, // Secondary IDE
];

/// The first of the best of `irqs` (all below 16).
fn best(irqs: impl Iterator<Item = u32>) -> Option<u32> {
    let mut best: Option<(i8, u32)> = None;
    for i in irqs {
        let Some(&pri) = ACPIPRT_PRI.get(i as usize) else {
            continue;
        };
        if best.is_none_or(|(b, _)| pri > b) {
            best = Some((pri, i));
        }
    }
    best.map(|(_, i)| i)
}

/// `acpiprt_chooseirq(crsidx, crs, arg)`: the best interrupt of those that a link's `_PRS` allows in
/// `crs`; `None` for a resource that is none.
fn chooseirq(crs: &AcpiResource<'_>) -> Option<Irq> {
    match aml_crstype(crs) {
        SR_IRQ => {
            let mask = crs.sr_irq_irq_mask();
            Some(sr_irq(crs, best((0..16).filter(|i| mask & 1 << i != 0))))
        }
        LR_EXTIRQ => {
            // First try non-8259 interrupts.
            let int = extirqs(crs).find(|&i| i > 15);
            Some(lr_extirq(crs, int.or_else(|| best(extirqs(crs)))))
        }
        typ => {
            printf(format_args!("unknown interrupt: {typ:x}\n"));
            None
        }
    }
}

/// The last interrupt that `read` finds in the resources `res`, as the C's walk leaves it.
fn last_irq(
    w: &AmlLock,
    res: &AmlValue,
    read: fn(&AcpiResource<'_>) -> Option<Irq>,
) -> Option<Irq> {
    let mut irq = None;
    aml_parse_resource(w, res, &mut |_, crs| {
        irq = read(crs).or(irq);
        0
    });
    irq
}

/// `_CRS` of the link `node`, a buffer of resources; `None`, said, when it is not.
fn link_crs(w: &mut AmlLock, node: NodeId) -> Option<AmlValueRef> {
    let Ok(res) = aml_evalname(w, Some(node), b"_CRS", &[]) else {
        printf(format_args!("no _CRS method\n"));
        return None;
    };
    if res.r#type(w) != AML_OBJTYPE_BUFFER || res.length(w) < 5 {
        printf(format_args!("invalid _CRS object\n"));
        return None;
    }
    Some(res)
}

/// An entry of a `_PRT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The device.
    pub dev: u8,
    /// Its pin, INTA 0.
    pub pin: u8,
    /// Where it goes.
    pub irq: Irq,
    /// The link device that it goes through.
    pub link: Option<NodeId>,
}

/// `acpiprt_prt_add`'s first half: what the element `v` of the `_PRT` at `prt` says. `None` for one that
/// makes no sense, and for a link that is not present.
pub fn entry(w: &mut AmlLock, prt: NodeId, v: &AmlValueRef) -> Option<Entry> {
    let fields = |w: &AmlLock| {
        if v.r#type(w) != AML_OBJTYPE_PACKAGE || v.length(w) != 4 {
            return None;
        }
        Some((
            v.v_package(w, 0)?,
            v.v_package(w, 1)?,
            v.v_package(w, 2)?,
            v.v_package(w, 3)?,
        ))
    };
    let Some((address, pin, mut source, index)) = fields(w) else {
        printf(format_args!("invalid mapping object\n"));
        return None;
    };

    let dev = acpi_adr_pcidev(aml_val2int(w, Some(&address)).cast_unsigned());
    let dev = u8::try_from(dev).ok().filter(|&dev| dev < 32)?;
    let pin = u8::try_from(aml_val2int(w, Some(&pin)))
        .ok()
        .filter(|&pin| pin < 4)?;

    if source.r#type(w) == AML_OBJTYPE_NAMEREF {
        let name = source.v_nameref(w).map(|p| aml_getname(p.tail()));
        let node = aml_searchrel(w, Some(prt), &name.unwrap_or_default());
        let Some(value) = node.and_then(|n| aml_nodevalue(w, n)) else {
            printf(format_args!("Invalid device\n"));
            return None;
        };
        source = value;
    }
    if source.r#type(w) == AML_OBJTYPE_OBJREF
        && let Some(value) = source.v_objref(w).and_then(|o| o.r#ref)
    {
        source = value;
    }

    match source.r#type(w) {
        AML_OBJTYPE_DEVICE => {
            let node = source.node(w)?;
            let irq = link_irq(w, node)?;
            Some(Entry {
                dev,
                pin,
                irq,
                link: Some(node),
            })
        }
        AML_OBJTYPE_INTEGER => {
            let int = u32::try_from(aml_val2int(w, Some(&index))).ok()?;
            let irq = Irq {
                int: Some(int),
                low: true,
                edge: false,
            };
            Some(Entry {
                dev,
                pin,
                irq,
                link: None,
            })
        }
        _ => {
            printf(format_args!("Invalid device\n"));
            None
        }
    }
}

/// The interrupt that the link `node` has, or is to be given.
fn link_irq(w: &mut AmlLock, node: NodeId) -> Option<Irq> {
    if acpi_getsta(w, Some(node)) & i64::from(STA_PRESENT) == 0 {
        return None;
    }
    let res = link_crs(w, node)?;
    let irq = last_irq(w, &res, getirq);

    // Pick a new IRQ if necessary.
    let int = irq.and_then(|irq| irq.int);
    if matches!(int, None | Some(0 | 2 | 13))
        && let Ok(res) = aml_evalname(w, Some(node), b"_PRS", &[])
    {
        let new = last_irq(w, &res, chooseirq);
        return new.filter(|irq| irq.int.is_some()).or(irq);
    }
    irq
}

/// `struct acpiprt_map`: a pin that goes through a link, and the interrupt chosen for it.
pub struct AcpiprtMap {
    /// The bus.
    bus: u32,
    /// The device and the pin, INTA 0.
    dev: u8,
    pin: u8,
    /// `irq`.
    irq: u32,
    /// `node`: the link.
    node: NodeId,
    /// `list`.
    list: ListEntry<AcpiprtMap>,
}

hal::list_adapter!(
    /// `acpiprt_map_list`.
    pub AcpiprtMapList: AcpiprtMap, list
);

/// `acpiprt_map_list`: in the order of the tables. Nothing is taken off it.
static ACPIPRT_MAP_LIST: List<AcpiprtMapList> = List::new();

/// Keeps the link of `e`, of bus `bus`, for [`acpiprt_route_interrupt`]; `false` without memory.
pub fn keep_link(bus: u32, e: &Entry) -> bool {
    let (Some(node), Some(irq)) = (e.link, e.irq.int) else {
        return true;
    };
    let map = AcpiprtMap {
        bus,
        dev: e.dev,
        pin: e.pin,
        irq,
        node,
        list: ListEntry::new(),
    };
    let map = MBox::new(M_ACPI, M_NOWAIT, map);
    let kept = map.is_some();
    if let Some(map) = map {
        ACPIPRT_MAP_LIST.insert_tail(MBox::leak(map));
    }
    kept
}

/// The resources `crs` of a link with the interrupt of the first one changed to `irq`; `None` when that
/// one cannot have it.
fn with_irq(mut crs: alloc::vec::Vec<u8>, irq: u32) -> Option<alloc::vec::Vec<u8>> {
    match aml_crstype(&AcpiResource::new(&crs)) {
        SR_IRQ => {
            let mask = 1u16.checked_shl(irq)?;
            crs.get_mut(1..3)?.copy_from_slice(&mask.to_le_bytes());
        }
        LR_EXTIRQ => crs.get_mut(5..9)?.copy_from_slice(&irq.to_le_bytes()),
        _ => {}
    }
    Some(crs)
}

/// `acpiprt_route_interrupt(bus, dev, pin)`: sets the link that pin `pin` (INTA 1) of device `dev` goes
/// through to the interrupt that its table was given, unless it is set. Nothing for a pin without a
/// link.
pub fn acpiprt_route_interrupt(w: &mut AmlLock, bus: u32, dev: u32, pin: u32) {
    let is =
        |p: &&AcpiprtMap| p.bus == bus && u32::from(p.dev) == dev && u32::from(p.pin) + 1 == pin;
    let Some(p) = ACPIPRT_MAP_LIST.iter().find(is) else {
        return;
    };

    let sta = acpi_getsta(w, Some(p.node));
    if sta & i64::from(STA_PRESENT) == 0 {
        return;
    }
    let Some(res) = link_crs(w, p.node) else {
        return;
    };
    // Only re-route interrupts when necessary.
    let int = last_irq(w, &res, getirq).and_then(|irq| irq.int);
    if sta & i64::from(STA_ENABLED) != 0 && int == Some(p.irq) {
        return;
    }
    let Some(crs) = with_irq(res.v_buffer(w), p.irq) else {
        return;
    };
    let arg = [AmlValue::buffer(&crs).into_ref()];
    if aml_evalname(w, Some(p.node), b"_SRS", &arg).is_err() {
        printf(format_args!("no _SRS method\n"));
    }
}

#[cfg(target_arch = "x86_64")]
pub use attach::ACPIPRT;

/// The driver: only amd64 has where a route goes.
#[cfg(target_arch = "x86_64")]
mod attach {
    use sysdefs::base::errno::Errno;

    use super::{Entry, entry, keep_link};
    use crate::base::prf::{Str, printf};
    use crate::dev::acpi::acpi::{AmlLock, acpi_lock};
    use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
    use crate::dev::acpi::amltypes::{AML_OBJTYPE_PACKAGE, NodeId};
    use crate::dev::acpi::dsdt::{aml_evalnode, aml_node, aml_parent, cstr};
    use crate::dev::device::{
        CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
    };
    use crate::dev::machine::acpipci::pci_lookup_segment;
    use crate::dev::machine::pci_machdep::{ioapic_route, mp_tables, pci_route_add};
    use crate::dev::pci::pcireg::{
        PCI_BHLC_REG, PCI_INTERRUPT_LINE_MASK, PCI_INTERRUPT_LINE_SHIFT, PCI_INTERRUPT_REG,
        pci_hdrtype_multifn, pci_interrupt_pin,
    };

    /// `acpiprt_ca` with `acpiprt_cd`'s constants.
    pub struct AcpiprtDriver;

    /// The driver `cfdata[]`'s `acpiprt* at acpi?` row names.
    pub static ACPIPRT: Typed<AcpiprtDriver> = Typed::NEW;

    /// `acpiprt_cd`'s `cd_devs`.
    static ACPIPRT_UNITS: UnitTable = UnitTable::new();

    impl Driver for AcpiprtDriver {
        const NAME: &'static [u8] = b"acpiprt";
        const CLASS: Devclass = DV_DULL;
        const MODE: i32 = CD_COCOVM;
        type Bus = Acpi;
        type Softc = ();

        fn units() -> &'static UnitTable {
            &ACPIPRT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        /// `acpiprt_match`: asked for by its name, and not for a table.
        fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
            i32::from(aaa.name == Some(Self::NAME) && aaa.table.is_none())
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
            if let Some(node) = aaa.node {
                acpiprt_attach(&mut acpi_lock(), dev, node);
            }
        }
    }

    /// `acpiprt_attach(parent, self, aux)`: the entries of the table `node`.
    fn acpiprt_attach(w: &mut AmlLock, dev: &DevRef, node: NodeId) {
        // acpiprt_getpcibus: the bus of the parent device, if it has a PCI mapping.
        let parent = aml_parent(w, node).and_then(|p| aml_node(w, p));
        let bus = parent.and_then(|p| p.pci).map_or(-1, |pci| pci.sub);
        let name = parent.map_or(&[][..], |p| cstr(p.name()));
        printf(format_args!(": bus {bus} ({})", Str(name)));

        let Ok(bus) = u8::try_from(bus) else {
            printf(format_args!("\n"));
            return;
        };
        let Ok(res) = aml_evalnode(w, Some(node), &[]) else {
            printf(format_args!(": no PCI interrupt routing table\n"));
            return;
        };
        if res.r#type(w) != AML_OBJTYPE_PACKAGE {
            printf(format_args!(": _PRT is not a package\n"));
            return;
        }
        printf(format_args!("\n"));

        for i in 0..usize::try_from(res.length(w)).unwrap_or(0) {
            if let Some(v) = res.v_package(w, i)
                && let Some(e) = entry(w, node, &v)
                && keep_link(bus.into(), &e)
            {
                prt_add(dev, bus, &e);
            }
        }
    }

    /// `acpiprt_prt_add`'s last half: the entry `e` of bus `bus` where `pci_intr_map` looks.
    fn prt_add(prt: &DevRef, bus: u8, e: &Entry) {
        if mp_tables() {
            let int = e.irq.int;
            let route = |gsi| ioapic_route(gsi, e.irq.low, e.irq.edge);
            match int.map_or(Err(Errno::ENOENT), route) {
                Ok(ih) => pci_route_add(bus, e.dev, e.pin, ih),
                // The gap has said its step.
                Err(Errno::ENOSYS) => {}
                Err(_) => printf(format_args!(
                    "{}: no apic found for irq {}\n",
                    prt.xname(),
                    int.map_or(-1, i64::from)
                )),
            }
            return;
        }

        let Some(irq) = e.irq.int.and_then(|int| u8::try_from(int).ok()) else {
            return;
        };
        let pc = pci_lookup_segment(0, bus.into());
        let tag = |func| pc.make_tag(bus.into(), e.dev.into(), func);
        let nfuncs = if pci_hdrtype_multifn(pc.conf_read(tag(0), PCI_BHLC_REG)) {
            8
        } else {
            1
        };
        for func in 0..nfuncs {
            let reg = pc.conf_read(tag(func), PCI_INTERRUPT_REG);
            if pci_interrupt_pin(reg) == u32::from(e.pin) + 1 {
                let reg = reg & !(PCI_INTERRUPT_LINE_MASK << PCI_INTERRUPT_LINE_SHIFT)
                    | u32::from(irq) << PCI_INTERRUPT_LINE_SHIFT;
                pc.conf_write(tag(func), PCI_INTERRUPT_REG, reg);
            }
        }
    }
}

/// Host tests: forgets the links' records, which name an earlier test's namespace.
#[cfg(test)]
pub(crate) fn acpiprt_test_reset() {
    while ACPIPRT_MAP_LIST.pop_head().is_some() {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The resources of a link as firmwares write them, and the entries of a table over a namespace of
    // hand-assembled AML (each block says the ASL that it encodes).

    use std::boxed::Box;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use super::*;
    use crate::dev::acpi::acpi::acpi_lock;
    use crate::dev::acpi::dsdt::{
        AML_TEST_LOCK, LR_EXTIRQ_SHR, SR_IRQ_SHR, acpi_parse_aml, aml_create_defaultobjects,
        aml_evalinteger, aml_root, aml_searchname, aml_test_reset,
    };
    use crate::testutil;

    /// `IRQ (...) {mask}` with its flags.
    fn short(mask: u16, flags: u8) -> Vec<u8> {
        [&[0x23][..], &mask.to_le_bytes(), &[flags]].concat()
    }

    /// `Interrupt (...) {irqs}` with its flags.
    fn long(irqs: &[u32], flags: u8) -> Vec<u8> {
        let len = (2 + 4 * irqs.len()) as u8;
        let mut d = std::vec![0x89, len, 0, flags, irqs.len() as u8];
        d.extend(irqs.iter().flat_map(|i| i.to_le_bytes()));
        d
    }

    fn irq(int: impl Into<Option<u32>>, low: bool, edge: bool) -> Irq {
        let int = int.into();
        Irq { int, low, edge }
    }

    #[test]
    fn getirq_reads_the_set_interrupt() {
        let get = |d: &[u8]| getirq(&AcpiResource::new(d));
        // IRQ 11, level, active low, shared (the PIIX links' _CRS).
        let d = short(1 << 11, SR_IRQ_SHR | SR_IRQ_POLARITY);
        assert_eq!(get(&d), Some(irq(11, true, false)));
        // GSI 16, level, active high, shared (Q35's GSIx links).
        let d = long(&[16], LR_EXTIRQ_SHR | 0x1);
        assert_eq!(get(&d), Some(irq(16, false, false)));
        let d = long(&[16], LR_EXTIRQ_MODE | LR_EXTIRQ_POLARITY);
        assert_eq!(get(&d), Some(irq(16, true, true)));
        // No interrupt set; one that is counted and not there.
        assert_eq!(get(&short(0, 0)), Some(irq(None, false, false)));
        assert_eq!(get(&long(&[], 0)), Some(irq(None, false, false)));
        let mut d = long(&[], 0);
        d[4] = 1;
        assert_eq!(get(&d), Some(irq(None, false, false)));
        // Ports are no interrupt.
        assert_eq!(get(&[0x47, 1, 0, 0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn chooseirq_prefers_the_generic_lines_and_the_ioapic() {
        let choose = |d: &[u8]| chooseirq(&AcpiResource::new(d));
        // 5, 10 and 11 allowed: 10 and 11 weigh 7, the first of them wins.
        let d = short(1 << 5 | 1 << 10 | 1 << 11, SR_IRQ_POLARITY);
        assert_eq!(choose(&d), Some(irq(10, true, false)));
        // An I/O APIC input (> 15) is taken before any 8259 line, with its own signalling.
        let d = long(&[5, 10, 20], LR_EXTIRQ_MODE | LR_EXTIRQ_POLARITY);
        assert_eq!(choose(&d), Some(irq(20, true, true)));
        assert_eq!(choose(&long(&[3, 9], 0)), Some(irq(9, false, false)));
        assert_eq!(choose(&short(0, 0)), Some(irq(None, false, false)));
    }

    #[test]
    fn a_link_is_set_by_its_first_interrupt() {
        let end = [0x79, 0];
        let d = [&short(1 << 11, 0x18)[..], &end].concat();
        let set = [&short(1 << 5, 0x18)[..], &end].concat();
        assert_eq!(with_irq(d.clone(), 5), Some(set));
        // Its mask has sixteen.
        assert_eq!(with_irq(d, 20), None);
        let d = [&long(&[10, 11], 0)[..], &end].concat();
        let set = [&long(&[20, 11], 0)[..], &end].concat();
        assert_eq!(with_irq(d, 20), Some(set));
    }

    /// `op PkgLength body`, of less than 4,094 bytes.
    fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
        let n = body.len() + 2;
        let len = [0x40 | (n & 0xf) as u8, (n >> 4) as u8];
        [op, &len, body].concat()
    }

    /// `Name (name, Buffer {b})`.
    fn buffer(name: &[u8; 4], b: &[u8]) -> Vec<u8> {
        let b = [&[0x0a, b.len() as u8][..], b].concat();
        [&[0x08][..], name, &pkg(&[0x11], &b)].concat()
    }

    /// `Device (name) {Name (_STA, sta), Name (_CRS, crs), Name (_PRS, prs), Method (_SRS, 1) {Store
    /// (Arg0, \\SET)}}`.
    fn link(name: &[u8; 4], sta: u8, crs: &[u8], prs: &[u8]) -> Vec<u8> {
        let mut b = name.to_vec();
        b.extend([0x08, b'_', b'S', b'T', b'A', 0x0a, sta]);
        b.extend(buffer(b"_CRS", crs));
        b.extend(buffer(b"_PRS", prs));
        b.extend(pkg(&[0x14], b"_SRS\x01\x70\x68\\SET_"));
        pkg(&[0x5b, 0x82], &b)
    }

    /// `Package () {address, pin, source, index}`.
    fn element(address: u32, pin: u8, source: &[u8], index: u8) -> Vec<u8> {
        let mut b = std::vec![4, 0x0c];
        b.extend(address.to_le_bytes());
        b.extend([0x0a, pin]);
        b.extend(source);
        b.extend([0x0a, index]);
        pkg(&[0x12], &b)
    }

    /// The witness, the namespace's lock and the memory, dropped in this order.
    type Turn = (AmlLock, MutexGuard<'static, ()>, MutexGuard<'static, ()>);

    /// A namespace with links and `_PRT`, of the `elements`; `SET_` keeps what `_SRS` was given.
    fn machine(elements: &[Vec<u8>]) -> Turn {
        let mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        testutil::install();
        let ns = AML_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut w = acpi_lock();
        acpiprt_test_reset();
        aml_test_reset(&mut w);
        aml_create_defaultobjects(&mut w);
        let prs = |d: &[u8]| [d, &[0x79, 0]].concat();
        let irqs = prs(&short(1 << 5 | 1 << 10 | 1 << 11, SR_IRQ_POLARITY));
        let gsis = prs(&long(&[20, 21], LR_EXTIRQ_POLARITY));
        let mut aml = std::vec![0x08, b'S', b'E', b'T', b'_', 0x00];
        // Set to 11; to none; to none, and it may have 20; not present; and one whose _CRS is short.
        aml.extend(link(
            b"LNKA",
            0x0b,
            &prs(&short(1 << 11, SR_IRQ_POLARITY)),
            &irqs,
        ));
        aml.extend(link(b"LNKB", 0x09, &prs(&short(0, SR_IRQ_POLARITY)), &irqs));
        aml.extend(link(b"LNKC", 0x0b, &prs(&long(&[0], 0)), &gsis));
        aml.extend(link(b"LNKD", 0x00, &prs(&short(1 << 11, 0)), &irqs));
        aml.extend(link(b"LNKE", 0x0b, &[0x79, 0], &irqs));
        aml.extend(link(
            b"LNKF",
            0x0b,
            &prs(&[0x47, 1, 0, 0, 0, 0, 0, 1]),
            &prs(&[]),
        ));
        let mut b = std::vec![elements.len() as u8];
        b.extend(elements.concat());
        aml.extend([&[0x08][..], b"_PRT", &pkg(&[0x12], &b)].concat());
        let aml: &'static [u8] = Box::leak(aml.into_boxed_slice());
        assert_eq!(acpi_parse_aml(&mut w, None, aml), 0);
        (w, ns, mem)
    }

    /// The entry that each element makes.
    fn entries(elements: &[Vec<u8>]) -> Vec<Option<Entry>> {
        let (mut w, _ns, _mem) = machine(elements);
        let prt = aml_searchname(&w, Some(aml_root()), b"_PRT").expect("_PRT");
        let table = aml_nodevalue(&w, prt).expect("a value");
        (0..elements.len())
            .map(|i| {
                let v = table.v_package(&w, i).expect("an element");
                entry(&mut w, prt, &v)
            })
            .collect()
    }

    /// What of an entry a test looks at.
    fn brief(e: &Option<Entry>) -> Option<(u8, u8, Irq, bool)> {
        e.map(|e| (e.dev, e.pin, e.irq, e.link.is_some()))
    }

    #[test]
    fn an_entry_is_a_global_interrupt_or_a_link() {
        let got = entries(&[
            element(0x0002_ffff, 1, &[0], 22),
            element(0x001f_ffff, 0, b"LNKA", 0),
            // A link set to none is given the best that it may have.
            element(0x0003_ffff, 3, b"LNKB", 0),
            element(0x0003_ffff, 2, b"LNKC", 0),
        ]);
        let want = [
            Some((2, 1, irq(22, true, false), false)),
            Some((31, 0, irq(11, true, false), true)),
            Some((3, 3, irq(10, true, false), true)),
            Some((3, 2, irq(20, true, false), true)),
        ];
        assert_eq!(got.iter().map(brief).collect::<Vec<_>>(), want);
    }

    #[test]
    fn an_entry_that_makes_no_sense_makes_no_route() {
        let got = entries(&[
            // Device 32, pin 4, a name of nothing, a link that is not present, one without
            // resources and one whose resources are ports, a string for a source, and no package.
            element(0x0020_ffff, 0, &[0], 22),
            element(0x0002_ffff, 4, &[0], 22),
            element(0x0002_ffff, 0, b"NONE", 0),
            element(0x0002_ffff, 0, b"LNKD", 0),
            element(0x0002_ffff, 0, b"LNKE", 0),
            element(0x0002_ffff, 0, b"LNKF", 0),
            element(0x0002_ffff, 0, b"\x0dx\0", 0),
            std::vec![0x0a, 7],
        ]);
        assert!(got.iter().all(Option::is_none), "{got:?}");
    }

    #[test]
    fn a_link_is_set_when_its_pin_is_established() {
        let table = [
            element(0x0003_ffff, 3, b"LNKB", 0),
            element(0x001f_ffff, 0, b"LNKA", 0),
        ];
        let (mut w, _ns, _mem) = machine(&table);
        let prt = aml_searchname(&w, Some(aml_root()), b"_PRT").expect("_PRT");
        let value = aml_nodevalue(&w, prt).expect("a value");
        for i in 0..table.len() {
            let v = value.v_package(&w, i).expect("an element");
            let e = entry(&mut w, prt, &v).expect("an entry");
            assert!(keep_link(0, &e));
        }
        // A buffer stored in a number is its first bytes.
        let set = |w: &mut AmlLock| {
            aml_evalinteger(w, Some(aml_root()), b"SET_", &[]).map(i64::to_le_bytes)
        };
        // Link A is on and set to its interrupt; another pin, another bus: none is set.
        for (bus, dev, pin) in [(0, 31, 1), (0, 3, 1), (1, 3, 4)] {
            acpiprt_route_interrupt(&mut w, bus, dev, pin);
            assert_eq!(set(&mut w), Ok([0; 8]));
        }
        acpiprt_route_interrupt(&mut w, 0, 3, 4);
        let want = [&short(1 << 10, SR_IRQ_POLARITY)[..], &[0x79, 0, 0, 0]].concat();
        assert_eq!(set(&mut w).map(Vec::from), Ok(want));
        acpiprt_test_reset();
    }
}
/* </TESTS> */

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
//! acpimadt(4): the ACPI Multiple APIC Description Table, which lists the local APICs of the
//! processors and the I/O APICs, and how the ISA interrupts are wired to their pins. amd64's; the
//! reading of the table is compiled for the host tests too.
//!
//! Upstream: sys/dev/acpi/acpimadt.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpimadt.rs@e8249449d905
//!
//! ## Deviations
//! - A processor that is not the boot's is counted (`ncpusfound`) and not attached, a visible gap said
//!   once (N10.4.15).
//! - An override whose interrupt no I/O APIC has is a `bogus override` too (OPENBSD_BUGS 1578), and an
//!   NMI of every processor, whose number is 0xff, is every processor's (OPENBSD_BUGS 1576).
//! - A table shorter than its fixed part, or whose last entry has no room for its own length, is
//!   ": invalid, skipping", as any whose entries do not fit.
//!
//! ## Redesign
//! - The table is checked once, whole ([`Madt::new`]), and an entry is then an [`Entry`], what it says
//!   as fields: `union acpi_madt_entry` and the sizes that its cases check are that function's
//!   alone. LZ read each structure again at its offset where it was used.
//! - What an entry says of a wire is `dev::amd64`'s: the I/O APICs have how their pins are wired and
//!   which one an interrupt of the ISA comes by (`ioapic`), the local APICs' pins are a list that each
//!   processor reads (`lapic`). So `mp_busses` and `mp_intrs`, tables of tables, are not here.
//! - The two passes are one iterator, walked twice as the C does, so what each prints is in its order.

use hal::user::pod_from_bytes;

use crate::dev::acpi::acpireg::{
    ACPI_APIC_PCAT_COMPAT, ACPI_MADT_IO_SAPIC, ACPI_MADT_IOAPIC, ACPI_MADT_LAPIC,
    ACPI_MADT_LAPIC_NMI, ACPI_MADT_LAPIC_OVERRIDE, ACPI_MADT_LOCAL_SAPIC, ACPI_MADT_NMI,
    ACPI_MADT_OEM_RSVD, ACPI_MADT_OVERRIDE, ACPI_MADT_PLATFORM_INT, ACPI_MADT_X2APIC,
    ACPI_MADT_X2APIC_NMI, ACPI_PROC_ENABLE, AcpiMadt, AcpiMadtIoSapic, AcpiMadtIoapic,
    AcpiMadtLapic, AcpiMadtLapicNmi, AcpiMadtLapicOverride, AcpiMadtLocalSapic, AcpiMadtNmi,
    AcpiMadtOverride, AcpiMadtPlatformInt, AcpiMadtX2apic, AcpiMadtX2apicNmi, AcpiTableHeader,
    MADT_SIG,
};

sysdefs::abi_pod!(AcpiMadt {
    hdr: AcpiTableHeader,
    local_apic_address: u32,
    flags: u32,
});

sysdefs::abi_pod!(AcpiMadtLapic {
    apic_type: u8,
    length: u8,
    acpi_proc_id: u8,
    apic_id: u8,
    flags: u32,
});

sysdefs::abi_pod!(AcpiMadtX2apic {
    apic_type: u8,
    length: u8,
    reserved: [u8; 2],
    apic_id: u32,
    flags: u32,
    acpi_proc_uid: u32,
});

sysdefs::abi_pod!(AcpiMadtIoapic {
    apic_type: u8,
    length: u8,
    acpi_ioapic_id: u8,
    reserved: u8,
    address: u32,
    global_int_base: u32,
});

sysdefs::abi_pod!(AcpiMadtOverride {
    apic_type: u8,
    length: u8,
    bus: u8,
    source: u8,
    global_int: u32,
    flags: u16,
});

sysdefs::abi_pod!(AcpiMadtLapicNmi {
    apic_type: u8,
    length: u8,
    acpi_proc_id: u8,
    flags: u16,
    local_apic_lint: u8,
});

sysdefs::abi_pod!(AcpiMadtLapicOverride {
    apic_type: u8,
    length: u8,
    reserved: u16,
    lapic_address: u64,
});

/// What an entry of the table says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `ACPI_MADT_LAPIC`, and `ACPI_MADT_X2APIC` with a number that a local APIC may have: a
    /// processor.
    Processor {
        /// `apic_id`.
        apic_id: u32,
        /// `acpi_proc_id`, `acpi_proc_uid`.
        acpi_proc_id: u32,
        /// `flags & ACPI_PROC_ENABLE`.
        enabled: bool,
    },
    /// `ACPI_MADT_IOAPIC`.
    Ioapic {
        /// `acpi_ioapic_id`.
        id: u8,
        /// `address`.
        address: u32,
        /// `global_int_base`: the machine's interrupt that its first pin is.
        base: u32,
    },
    /// `ACPI_MADT_OVERRIDE`: an ISA interrupt that is not at its own pin, or not wired as the ISA's.
    Override {
        /// `source`: the ISA's number of it.
        source: u8,
        /// `global_int`: the machine's.
        global_int: u32,
        /// `flags`: how it is wired.
        flags: u16,
    },
    /// `ACPI_MADT_LAPIC_NMI`: the pin of a local APIC that is the NMI.
    LapicNmi {
        /// `acpi_proc_id`: whose; [`ALL_PROCESSORS`] is every one's.
        acpi_proc_id: u8,
        /// `local_apic_lint`: the pin, 0 or 1.
        lint: u8,
        /// `flags`: how it is wired.
        flags: u16,
    },
    /// `ACPI_MADT_LAPIC_OVERRIDE`, and the address it says.
    LapicOverride(u64),
    /// Another type below `ACPI_MADT_OEM_RSVD`, which the second pass names ([`Entry::unknown`]).
    Unknown(u8),
    /// One that means nothing to this machine, and is not said.
    Ignored,
}

/// The processor number of an NMI that is every processor's.
pub const ALL_PROCESSORS: u8 = 0xff;

impl Entry {
    /// The type that the second pass names as one it does not know. The local APIC's address is the
    /// first pass's alone.
    pub fn unknown(self) -> Option<u8> {
        match self {
            Self::Unknown(kind) => Some(kind),
            Self::LapicOverride(_) => Some(ACPI_MADT_LAPIC_OVERRIDE),
            _ => None,
        }
    }
}

/// The table, its entries known to fit it.
pub struct Madt<'a> {
    /// `madt->local_apic_address`.
    pub local_apic_address: u32,
    /// `madt->flags & ACPI_APIC_PCAT_COMPAT`: it has the two 8259s too.
    pub pcat_compat: bool,
    /// What comes after the fixed part, up to `hdr.length`.
    entries: &'a [u8],
}

impl<'a> Madt<'a> {
    /// `acpimadt_validate(madt)`: `table` with each entry checked: at least its type and its length,
    /// inside the table, and as long as its type is. `None` for one that fails.
    pub fn new(table: &'a [u8]) -> Option<Self> {
        let fixed = pod_from_bytes::<AcpiMadt>(table)?;
        let len = fixed.hdr.length as usize;
        let entries = table.get(size_of::<AcpiMadt>()..len)?;

        let mut rest = entries;
        while !rest.is_empty() {
            let (kind, e, after) = split_entry(rest)?;
            if size_of_type(kind).is_some_and(|size| size != e.len()) {
                return None;
            }
            rest = after;
        }
        Some(Self {
            local_apic_address: fixed.local_apic_address,
            pcat_compat: fixed.flags & ACPI_APIC_PCAT_COMPAT != 0,
            entries,
        })
    }

    /// The entries, in the table's order.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + 'a {
        let mut rest = self.entries;
        core::iter::from_fn(move || {
            let (kind, e, after) = split_entry(rest)?;
            rest = after;
            Some(entry(kind, e))
        })
    }
}

/// The type of the first entry of `b`, its bytes and what is after it; `None` when it is shorter
/// than its head or longer than `b`.
fn split_entry(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &[kind, len, ..] = b else {
        return None;
    };
    let len = usize::from(len);
    if len < 2 {
        return None;
    }
    let (e, after) = b.split_at_checked(len)?;
    Some((kind, e, after))
}

/// How long an entry of type `kind` is; `None` for a type that this file has no layout of.
fn size_of_type(kind: u8) -> Option<usize> {
    Some(match kind {
        ACPI_MADT_LAPIC => size_of::<AcpiMadtLapic>(),
        ACPI_MADT_IOAPIC => size_of::<AcpiMadtIoapic>(),
        ACPI_MADT_OVERRIDE => size_of::<AcpiMadtOverride>(),
        ACPI_MADT_NMI => size_of::<AcpiMadtNmi>(),
        ACPI_MADT_LAPIC_NMI => size_of::<AcpiMadtLapicNmi>(),
        ACPI_MADT_LAPIC_OVERRIDE => size_of::<AcpiMadtLapicOverride>(),
        ACPI_MADT_IO_SAPIC => size_of::<AcpiMadtIoSapic>(),
        ACPI_MADT_LOCAL_SAPIC => size_of::<AcpiMadtLocalSapic>(),
        ACPI_MADT_PLATFORM_INT => size_of::<AcpiMadtPlatformInt>(),
        ACPI_MADT_X2APIC => size_of::<AcpiMadtX2apic>(),
        ACPI_MADT_X2APIC_NMI => size_of::<AcpiMadtX2apicNmi>(),
        _ => return None,
    })
}

/// The entry `e` of type `kind`, whose length [`Madt::new`] checked.
fn entry(kind: u8, e: &[u8]) -> Entry {
    let read = match kind {
        ACPI_MADT_LAPIC => pod_from_bytes::<AcpiMadtLapic>(e).map(|e| Entry::Processor {
            apic_id: e.apic_id.into(),
            acpi_proc_id: e.acpi_proc_id.into(),
            enabled: e.flags & ACPI_PROC_ENABLE != 0,
        }),
        ACPI_MADT_X2APIC => pod_from_bytes::<AcpiMadtX2apic>(e)
            .filter(|e| e.apic_id <= 255)
            .map(|e| Entry::Processor {
                apic_id: e.apic_id,
                acpi_proc_id: e.acpi_proc_uid,
                enabled: e.flags & ACPI_PROC_ENABLE != 0,
            }),
        ACPI_MADT_LAPIC_OVERRIDE => pod_from_bytes::<AcpiMadtLapicOverride>(e)
            .map(|e| Entry::LapicOverride(e.lapic_address)),
        ACPI_MADT_IOAPIC => pod_from_bytes::<AcpiMadtIoapic>(e).map(|e| Entry::Ioapic {
            id: e.acpi_ioapic_id,
            address: e.address,
            base: e.global_int_base,
        }),
        ACPI_MADT_OVERRIDE => pod_from_bytes::<AcpiMadtOverride>(e).map(|e| Entry::Override {
            source: e.source,
            global_int: e.global_int,
            flags: e.flags,
        }),
        ACPI_MADT_LAPIC_NMI => pod_from_bytes::<AcpiMadtLapicNmi>(e).map(|e| Entry::LapicNmi {
            acpi_proc_id: e.acpi_proc_id,
            lint: e.local_apic_lint,
            flags: e.flags,
        }),
        ACPI_MADT_X2APIC_NMI | ACPI_MADT_OEM_RSVD.. => None,
        kind => Some(Entry::Unknown(kind)),
    };
    read.unwrap_or(Entry::Ignored)
}

/// Whether `table` is a MADT, by its signature.
pub fn is_madt(table: &[u8]) -> bool {
    table.starts_with(MADT_SIG)
}

#[cfg(target_arch = "x86_64")]
pub use attach::ACPIMADT;

/// The driver: what only amd64 has is what it attaches.
#[cfg(target_arch = "x86_64")]
mod attach {
    use core::sync::atomic::Ordering;

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use sysdefs::base::malloc::M_DEVBUF;
    use sysdefs::base::types::Paddr;

    use super::{ALL_PROCESSORS, Entry, Madt, is_madt};
    use crate::base::prf::{printf, unported};
    use crate::base::sysctl::NCPUSFOUND;
    use crate::dev::acpi::acpi::acpi_lock;
    use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
    use crate::dev::acpi::amltypes::AmlValue;
    use crate::dev::acpi::dsdt::aml_evalname;
    use crate::dev::device::{
        CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
    };
    use crate::dev::machine::cpu::{CpuArgs, Role};
    use crate::dev::machine::ioapic::{ApicArgs, Wire, wire_isa, wire_isa_rest};
    use crate::dev::machine::lapic::{Lint, lapic_boot_init, lapic_cpu_number, lints_set};
    use crate::dev::machine::mainbus::{attach_cpu, attach_ioapic};

    /// `acpimadt_ca` with `acpimadt_cd`'s constants.
    pub struct AcpimadtDriver;

    /// The driver `cfdata[]`'s `acpimadt0 at acpi?` row names.
    pub static ACPIMADT: Typed<AcpimadtDriver> = Typed::NEW;

    /// `acpimadt_cd`'s `cd_devs`.
    static ACPIMADT_UNITS: UnitTable = UnitTable::new();

    impl Driver for AcpimadtDriver {
        const NAME: &'static [u8] = b"acpimadt";
        const CLASS: Devclass = DV_DULL;
        const MODE: i32 = CD_COCOVM;
        type Bus = Acpi;
        type Softc = ();

        fn units() -> &'static UnitTable {
            &ACPIMADT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        /// `acpimadt_match`: a table, and a MADT.
        fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
            i32::from(aaa.table.is_some_and(is_madt))
        }
        fn attach(parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
            // acpi0 is at bios0, and bios0 at mainbus0.
            let mainbus = parent.and_then(|acpi| acpi.parent()?.parent());
            if let (Some(mainbus), Some(table)) = (mainbus, aaa.table) {
                acpimadt_attach(mainbus, dev, table);
            }
        }
    }

    /// `acpimadt_attach(parent, self, aux)`.
    fn acpimadt_attach(mainbus: &DevRef, dev: &DevRef, table: &[u8]) {
        // Do some sanity checks before committing to run in APIC mode.
        let Some(madt) = Madt::new(table) else {
            printf(format_args!(": invalid, skipping\n"));
            return;
        };

        printf(format_args!(" addr 0x{:x}", madt.local_apic_address));
        if madt.pcat_compat {
            printf(format_args!(": PC-AT compat"));
        }
        printf(format_args!("\n"));

        // Tell the BIOS we will be using APIC mode.
        let arg = [AmlValue::integer(1).into_ref()];
        let _ = aml_evalname(&mut acpi_lock(), None, b"\\_PIC", &arg);

        lapic_boot_init(Paddr::new(madt.local_apic_address as usize));

        // lapic_map[]: a processor's APIC's number by the one that ACPI has for it.
        let mut lapic_map = [0u8; 256];
        let mut nlapic_nmis = 0;

        // 1st pass, get CPUs and IOAPICs
        for entry in madt.entries() {
            match entry {
                Entry::LapicOverride(address) if address != madt.local_apic_address.into() => {
                    printf(format_args!(
                        "{}: ignored LAPIC override 0x{address:x}\n",
                        dev.xname()
                    ));
                }
                Entry::Processor {
                    apic_id,
                    acpi_proc_id,
                    enabled: true,
                } => {
                    // An x2APIC's number for a processor may have 32 bits, which no NMI below has.
                    if let Some(at) = lapic_map.get_mut(acpi_proc_id as usize) {
                        *at = apic_id as u8;
                    }
                    if lapic_cpu_number() == apic_id {
                        let role = Role::Boot { acpi_proc_id };
                        attach_cpu(
                            mainbus,
                            CpuArgs {
                                role,
                                apicid: apic_id,
                            },
                        );
                    } else {
                        NCPUSFOUND.fetch_add(1, Ordering::Relaxed);
                        let _ = unported!("amd64 gap N10.4.15: the other processors");
                    }
                }
                Entry::Ioapic { id, address, base } => {
                    let args = ApicArgs {
                        apicid: id,
                        address: Paddr::new(address as usize),
                        vecbase: base,
                    };
                    attach_ioapic(mainbus, args);
                }
                Entry::LapicNmi { .. } => nlapic_nmis += 1,
                _ => {}
            }
        }

        let Some(mut lints) = MArray::new(M_DEVBUF, M_NOWAIT, nlapic_nmis, |_| None) else {
            return;
        };
        let mut free = lints.iter_mut();

        // 2nd pass, get interrupt overrides
        for entry in madt.entries() {
            if let Some(kind) = entry.unknown() {
                printf(format_args!(
                    "{}: unknown apic structure type {kind:x}\n",
                    dev.xname()
                ));
            }
            match entry {
                Entry::Override {
                    source,
                    global_int,
                    flags,
                } => {
                    let wired = Wire::from_mps(flags)
                        .is_some_and(|wire| wire_isa(source, global_int, wire));
                    if !wired {
                        printf(format_args!(
                            "{}: bogus override for pin {global_int}\n",
                            dev.xname()
                        ));
                    }
                }
                Entry::LapicNmi {
                    acpi_proc_id,
                    lint,
                    flags,
                } => {
                    let apicid = lapic_map[usize::from(acpi_proc_id)];
                    match (lint, Wire::from_mps(flags), free.next()) {
                        (0 | 1, Some(wire), Some(at)) => {
                            let one = acpi_proc_id != ALL_PROCESSORS;
                            *at = Some(Lint {
                                apicid: one.then(|| apicid.into()),
                                second: lint == 1,
                                entry: wire.nmi(),
                            });
                        }
                        _ => printf(format_args!(
                            "{}: bogus nmi for apid {apicid}\n",
                            dev.xname()
                        )),
                    }
                }
                _ => {}
            }
        }
        lints_set(lints);

        // ISA interrupts are supposed to be identity mapped unless there is an override, in which
        // case we will already have a mapping for the interrupt.
        wire_isa_rest();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The table's check and its walk, over tables made here: QEMU's entries, each type's length, an
    // entry that does not fit, and a table cut short.

    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// A MADT of `entries`, at QEMU's address, with its flags.
    fn table(entries: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![0u8; size_of::<AcpiMadt>()];
        b[..4].copy_from_slice(MADT_SIG);
        b[36..40].copy_from_slice(&0xfee0_0000_u32.to_le_bytes());
        b[40] = 1;
        for e in entries {
            b.extend_from_slice(e);
        }
        let len = b.len() as u32;
        b[4..8].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn walk(entries: &[&[u8]]) -> Option<Vec<Entry>> {
        Madt::new(&table(entries)).map(|m| m.entries().collect())
    }

    /// QEMU's entries: two local APICs, an I/O APIC, an override of IRQ 0 and an NMI pin.
    const LAPIC0: [u8; 8] = [ACPI_MADT_LAPIC, 8, 0, 0, 1, 0, 0, 0];
    const LAPIC1: [u8; 8] = [ACPI_MADT_LAPIC, 8, 1, 4, 1, 0, 0, 0];
    const IOAPIC0: [u8; 12] = [ACPI_MADT_IOAPIC, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0];
    const OVERRIDE0: [u8; 10] = [ACPI_MADT_OVERRIDE, 10, 0, 0, 2, 0, 0, 0, 0, 0];
    const LAPIC_NMI: [u8; 6] = [ACPI_MADT_LAPIC_NMI, 6, 0xff, 0, 0, 1];

    fn processor(apic_id: u32, acpi_proc_id: u32, enabled: bool) -> Entry {
        Entry::Processor {
            apic_id,
            acpi_proc_id,
            enabled,
        }
    }

    #[test]
    fn a_table_is_read_in_its_order() {
        let b = table(&[&LAPIC0, &LAPIC1, &IOAPIC0, &OVERRIDE0, &LAPIC_NMI]);
        assert!(is_madt(&b));
        let m = Madt::new(&b).expect("a table");
        assert_eq!((m.local_apic_address, m.pcat_compat), (0xfee0_0000, true));
        let want = [
            processor(0, 0, true),
            processor(4, 1, true),
            Entry::Ioapic {
                id: 0,
                address: 0xfec0_0000,
                base: 0,
            },
            Entry::Override {
                source: 0,
                global_int: 2,
                flags: 0,
            },
            Entry::LapicNmi {
                acpi_proc_id: ALL_PROCESSORS,
                lint: 1,
                flags: 0,
            },
        ];
        assert!(m.entries().eq(want));
        // The same again: each pass starts at the first.
        assert!(m.entries().eq(want));
        assert_eq!(walk(&[]), Some(vec![]));
        assert!(!is_madt(b"FACP"));
    }

    #[test]
    fn what_an_entry_says_is_its_fields() {
        let mut off = LAPIC1;
        off[4] = 0;
        assert_eq!(walk(&[&off]), Some(vec![processor(4, 1, false)]));

        // The fields that are 0 in QEMU's.
        let wires: [&[u8]; 3] = [
            &[ACPI_MADT_IOAPIC, 12, 2, 0, 0, 0x10, 0xc0, 0xfe, 24, 0, 0, 0],
            &[ACPI_MADT_OVERRIDE, 10, 0, 9, 20, 1, 0, 0, 0x0d, 0],
            &[ACPI_MADT_LAPIC_NMI, 6, 3, 0x0f, 0, 0],
        ];
        assert_eq!(
            walk(&wires).expect("a table"),
            [
                Entry::Ioapic {
                    id: 2,
                    address: 0xfec0_1000,
                    base: 24,
                },
                Entry::Override {
                    source: 9,
                    global_int: 276,
                    flags: 0x0d,
                },
                Entry::LapicNmi {
                    acpi_proc_id: 3,
                    lint: 0,
                    flags: 0x0f,
                },
            ]
        );

        // An x2APIC's number past a local APIC's is no processor's here.
        let x2 = |id: u32| {
            let mut e = [0u8; 16];
            e[..2].copy_from_slice(&[ACPI_MADT_X2APIC, 16]);
            e[4..8].copy_from_slice(&id.to_le_bytes());
            e[8] = 1;
            e[12..].copy_from_slice(&0x0102_0304_u32.to_le_bytes());
            e
        };
        assert_eq!(
            walk(&[&x2(255), &x2(256)]),
            Some(vec![processor(255, 0x0102_0304, true), Entry::Ignored])
        );

        let mut address = [0u8; 12];
        address[..2].copy_from_slice(&[ACPI_MADT_LAPIC_OVERRIDE, 12]);
        address[4..].copy_from_slice(&0x1_fee0_0000_u64.to_le_bytes());
        // Types that are said, and those of the maker's own, which are not.
        let entries: [&[u8]; 5] = [
            &address,
            &[ACPI_MADT_NMI, 8, 0, 0, 0, 0, 0, 0],
            &[127, 2],
            &[ACPI_MADT_OEM_RSVD, 3, 0],
            &[255, 2],
        ];
        let read = walk(&entries).expect("a table");
        assert_eq!(
            read,
            [
                Entry::LapicOverride(0x1_fee0_0000),
                Entry::Unknown(ACPI_MADT_NMI),
                Entry::Unknown(127),
                Entry::Ignored,
                Entry::Ignored,
            ]
        );
        // What the second pass says: the address, which is the first pass's, too.
        let said: Vec<_> = read.iter().map(|e| e.unknown()).collect();
        assert_eq!(said, [Some(5), Some(ACPI_MADT_NMI), Some(127), None, None]);
        let known = walk(&[&LAPIC0, &IOAPIC0, &OVERRIDE0, &LAPIC_NMI, &x2(1)]).expect("a table");
        assert!(known.iter().all(|e| e.unknown().is_none()));
    }

    #[test]
    fn an_entry_is_as_long_as_its_type() {
        // acpireg.h's structures.
        let sizes = [
            (ACPI_MADT_LAPIC, 8),
            (ACPI_MADT_IOAPIC, 12),
            (ACPI_MADT_OVERRIDE, 10),
            (ACPI_MADT_NMI, 8),
            (ACPI_MADT_LAPIC_NMI, 6),
            (ACPI_MADT_LAPIC_OVERRIDE, 12),
            (ACPI_MADT_IO_SAPIC, 16),
            (ACPI_MADT_LOCAL_SAPIC, 17),
            (ACPI_MADT_PLATFORM_INT, 16),
            (ACPI_MADT_X2APIC, 16),
            (ACPI_MADT_X2APIC_NMI, 12),
        ];
        for (kind, size) in sizes {
            for len in [size - 1, size, size + 1] {
                let mut e = vec![0u8; len];
                e[0] = kind;
                e[1] = len as u8;
                assert_eq!(walk(&[&e]).is_some(), len == size, "{kind} {len}");
            }
        }
    }

    #[test]
    fn an_entry_that_does_not_fit_is_refused() {
        for short in [0, 1] {
            assert_eq!(walk(&[&LAPIC0, &[127, short]]), None, "{short}");
        }
        // One byte, with no room for a length; one longer than what is left.
        assert_eq!(walk(&[&LAPIC0, &[127]]), None);
        assert_eq!(walk(&[&LAPIC0, &[127, 255, 0, 0]]), None);

        // The header's length is the table's: more than there is, or less than the fixed part.
        let mut b = table(&[&LAPIC0]);
        for len in [0, 43, 53, u32::MAX] {
            b[4..8].copy_from_slice(&len.to_le_bytes());
            assert!(Madt::new(&b).is_none(), "{len}");
        }
        // Less than there is ends the walk there.
        b[4..8].copy_from_slice(&44_u32.to_le_bytes());
        assert_eq!(Madt::new(&b).map(|m| m.entries().count()), Some(0));
        assert!(Madt::new(&b[..43]).is_none());
    }
}
/* </TESTS> */

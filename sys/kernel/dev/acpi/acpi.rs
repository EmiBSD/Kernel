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
 * Copyright (c) 2005 Thorsten Lockert <tholo@sigmasoft.com>
 * Copyright (c) 2005 Jordan Hargrave <jordan@openbsd.org>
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
//! acpi(4) in the kernel: `dev/acpi/acpi.c`. What the AML interpreter ([`super::dsdt`])
//! calls of it so far (N7.11a part B): the lock every evaluation holds, acpi0's slot, its
//! table list, the global lock's FACS, `acpi_gasio` (the default operation regions' access to
//! memory, I/O and PCI configuration space) and the queue of AML work. acpi0's attach, the
//! tables, the fixed registers, the events, the sleep states, the children and the thread
//! come with acpi(4)'s core (part C); until then `bsd`'s copy (`dev/acpi/acpi.rs`) is the one
//! the image runs, and nothing calls the kernel's interpreter.
//!
//! Upstream: sys/dev/acpi/acpi.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpi.rs@e8249449d905
//!
//! ## Deviations
//! - `acpi_gasio` with no acpi0 fails (-1); the C dereferences NULL. Accesses past the end
//!   of `buffer` are not made (the C overruns it). `GAS_EMBEDDED` reaches `acpiec_read`/
//!   `acpiec_write` only through `sc_ec`, which no arm64 driver sets (acpiec(4) is not
//!   configured), so it answers "EC not initialized" as the C does then. `GAS_SYSTEM_IOSPACE`
//!   has no tag on arm64 (`acpi_fdt_attach` sets only `sc_memt`): "unable to map iospace"
//!   and -1, where the C calls through the NULL tag; amd64's port I/O is N10's.
//! - Visible gaps until the parts of N7.11a that own them land (`unported!`, the interpreter
//!   is wired to nothing before then): `acpi_maptable` (part C: AML `Load` fails as the C
//!   does when the table cannot be mapped), `acpi_read_pmreg`/`acpi_write_pmreg` (part C:
//!   only the release of a pending global lock reaches them, which arm64 never has),
//!   `pci_lookup_segment` (part D, acpipci's MCFG windows: `acpi_gasio`'s PCI arm answers -1
//!   and `aml_rdpciaddr` takes no bridge's bus), and the task queue (`acpi_addtask`,
//!   `acpi_dotask`, `acpi_wakeup`: it waits for the user's F2, whether `acpiwqpl` comes back
//!   in `vmstat -m`).
//!
//! ## Redesign
//! - `sc_lck` is [`ACPI_LCK`], a `static` (acpi0 is the machine's only one, the C's
//!   `acpi_softc` global), and every evaluation holds it: the interpreter's values and
//!   namespace are cells of it, opened by the [`AmlLock`] witness every interpreter function
//!   takes. In the C only the acpi thread takes it and every other evaluator relies on the
//!   kernel lock (`docs/OPENBSD_BUGS.md` row 424: `acpi_event_wait` sleeps on a lock only
//!   the thread holds). An entry point ([`acpi_lock`]) takes it once; nothing holds it across
//!   `config_found` (the witness's `unlocked`).
//! - acpi0's state the interpreter reads is module state of its own: [`ACPI_SOFTC`] (the
//!   device, for the messages), [`ACPI_TABLES`] (`sc_tables`, under the lock) and
//!   [`ACPI_FACS`] (`sc_facs`), set by acpi0's attach (part C).
//! - `acpi_gasio` maps memory through the machine's `acpi_bus_space_map` (a typed mapping,
//!   [`Mmio`]) and reaches PCI configuration space through the segment's [`PciChipset`].

use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::AtomicI32;

use hal::dev::mmio::{Mmio, Untyped};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Guarded, RawRwlock, WriteWitness};

use super::acpireg::{
    GAS_EMBEDDED, GAS_PCI_CFG_SPACE, GAS_SYSTEM_IOSPACE, GAS_SYSTEM_MEMORY, acpi_pci_bus,
    acpi_pci_dev, acpi_pci_fn, acpi_pci_reg, acpi_pci_seg,
};
use super::acpivar::{ACPI_IOREAD, AcpiQ};
use super::amltypes::NodeId;
use crate::assert::kassert;
use crate::base::prf::{printf, unported};
use crate::dev::arm64::acpi_machdep::{acpi_bus_space_map, acpi_bus_space_unmap};
use crate::dev::device::DevRef;
use crate::dev::pci::pcivar::{PciChipset, Pcitag};
use crate::time::timeout::Timeout;

/// The holder's proof of [`ACPI_LCK`]: what every function of the interpreter takes.
pub type AmlLock = WriteWitness<'static>;

/// What the acpi thread runs for an interrupt, a notification or a timeout (`struct
/// acpi_taskq`'s handler and arguments), as data.
pub enum AcpiTask {
    /// `aml_notify_task(node, value)`: the notify handlers registered on `node`.
    Notify(NodeId, i32),
    /// `acpi_poll_notify_task(NULL, 0)`: every handler registered to be polled.
    PollNotify,
}

/// `sc_lck` (`"acpilk"`): the lock of the AML interpreter's values and namespace.
pub static ACPI_LCK: RawRwlock = RawRwlock::new("acpilk");

/// `acpi_softc`: acpi0, once it attached (acpi(4)'s core sets it).
pub static ACPI_SOFTC: OnceStatic<DevRef> = OnceStatic::new();

/// `sc_tables`: the tables `acpi_maptable` copied, in the order they were loaded.
pub static ACPI_TABLES: Guarded<Vec<AcpiQ>> = Guarded::new_static(&ACPI_LCK, Vec::new());

/// `sc_facs`: the FACS, mapped by acpi0's attach when the FADT names one.
pub static ACPI_FACS: OnceStatic<Mmio<Untyped>> = OnceStatic::new();

/// `acpi_poll_enabled`: the fixed events are polled (no SCI); the `ACPIDEV_POLL` devices
/// then ride on that poll instead of `sc_dev_timeout`.
pub static ACPI_POLL_ENABLED: AtomicI32 = AtomicI32::new(0);

/// `sc_wakeup`: a `Notify` reached a device registered with `ACPIDEV_WAKEUP`.
pub static ACPI_WAKEUP: AtomicI32 = AtomicI32::new(0);

/// `sc_dev_timeout`: polls the `ACPIDEV_POLL` devices every ten seconds (`acpi_poll`).
pub static ACPI_DEV_TIMEOUT: Timeout = Timeout::new(super::dsdt::acpi_poll, ptr::null_mut());

/// `rw_enter_write(&sc->sc_lck)`: the witness an entry point of the interpreter takes.
pub fn acpi_lock() -> AmlLock {
    ACPI_LCK.write()
}

/// `DEVNAME(sc)`: acpi0's name, for the messages of a device that attached.
fn devname(sc: &DevRef) -> &str {
    sc.xname()
}

/// `pci_lookup_segment(segment, bus)` (`<machine/pci_machdep.h>`): the chipset of the
/// segment's buses. arm64's is acpipci's list of MCFG windows (N7.11a part D); until then a
/// visible gap, `None`.
pub fn pci_lookup_segment(_segment: i32, _bus: i32) -> Option<&'static dyn PciChipset> {
    let _ = unported!("pci_lookup_segment");
    None
}

/// `acpi_pci_conf_read_1(pc, tag, reg)`.
pub fn acpi_pci_conf_read_1(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> u8 {
    let val = pc.conf_read(tag, reg & !0x3);
    (val >> ((reg & 0x3) << 3)) as u8
}

/// `acpi_pci_conf_read_2(pc, tag, reg)`.
pub fn acpi_pci_conf_read_2(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> u16 {
    let val = pc.conf_read(tag, reg & !0x2);
    (val >> ((reg & 0x2) << 3)) as u16
}

/// `acpi_pci_conf_read_4(pc, tag, reg)`.
pub fn acpi_pci_conf_read_4(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> u32 {
    pc.conf_read(tag, reg)
}

/// `acpi_pci_conf_write_1(pc, tag, reg, val)`: read, merge the byte, write back.
pub fn acpi_pci_conf_write_1(pc: &dyn PciChipset, tag: Pcitag, reg: i32, val: u8) {
    let mut tmp = pc.conf_read(tag, reg & !0x3);
    tmp &= !(0xff << ((reg & 0x3) << 3));
    tmp |= u32::from(val) << ((reg & 0x3) << 3);
    pc.conf_write(tag, reg & !0x3, tmp);
}

/// `acpi_pci_conf_write_2(pc, tag, reg, val)`.
pub fn acpi_pci_conf_write_2(pc: &dyn PciChipset, tag: Pcitag, reg: i32, val: u16) {
    let mut tmp = pc.conf_read(tag, reg & !0x2);
    tmp &= !(0xffff << ((reg & 0x2) << 3));
    tmp |= u32::from(val) << ((reg & 0x2) << 3);
    pc.conf_write(tag, reg & !0x2, tmp);
}

/// `acpi_pci_conf_write_4(pc, tag, reg, val)`.
pub fn acpi_pci_conf_write_4(pc: &dyn PciChipset, tag: Pcitag, reg: i32, val: u32) {
    pc.conf_write(tag, reg, val);
}

/// The `n` bytes of `buffer` at `at`, or `None` past its end (the C writes past it).
fn chunk(buffer: &mut [u8], at: usize, n: usize) -> Option<&mut [u8]> {
    buffer.get_mut(at..at.checked_add(n)?)
}

/// `acpi_gasio(sc, iodir, iospace, address, access_size, len, buffer)`: reads or writes
/// `len` bytes of address space `iospace` (`GAS_*`) at `address`, `access_size` bytes at a
/// time, into or from `buffer`; 0, or -1 when the space cannot be reached.
pub fn acpi_gasio(
    iodir: i32,
    iospace: i32,
    address: u64,
    access_size: i32,
    len: i32,
    buffer: &mut [u8],
) -> i32 {
    let Some(sc) = ACPI_SOFTC.get() else {
        return -1;
    };

    kassert!(access_size != 0 && len % access_size == 0);

    let step = access_size.max(1) as usize;
    let len_u = len.max(0) as usize;
    match iospace {
        GAS_SYSTEM_MEMORY => {
            let Ok(m) = acpi_bus_space_map(address, len_u) else {
                printf(format_args!("{}: unable to map iospace\n", devname(sc)));
                return -1;
            };
            let mut reg = 0;
            let mut ret = 0;
            while reg < len_u {
                if let Some(b) = chunk(buffer, reg, step) {
                    match (iodir == ACPI_IOREAD, access_size) {
                        (true, 1) => b[0] = m.read_at::<u8>(reg),
                        (true, 2) => b.copy_from_slice(&m.read_at::<u16>(reg).to_le_bytes()),
                        (true, 4) => b.copy_from_slice(&m.read_at::<u32>(reg).to_le_bytes()),
                        (false, 1) => m.write_at::<u8>(reg, b[0]),
                        (false, 2) => m.write_at::<u16>(reg, u16::from_le_bytes([b[0], b[1]])),
                        (false, 4) => {
                            m.write_at::<u32>(reg, u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                        }
                        (read, _) => {
                            let what = if read { "rdio" } else { "wrio" };
                            printf(format_args!(
                                "{}: {what}: invalid size {access_size}\n",
                                devname(sc)
                            ));
                            ret = -1;
                            break;
                        }
                    }
                }
                reg += step;
            }
            acpi_bus_space_unmap(m);
            if ret != 0 {
                return ret;
            }
        }

        GAS_SYSTEM_IOSPACE => {
            // sc_iot: arm64 has no I/O port space.
            printf(format_args!("{}: unable to map iospace\n", devname(sc)));
            return -1;
        }

        GAS_PCI_CFG_SPACE => {
            // The ACPI standard says that a function number of FFFF can be used to refer
            // to all functions on a device. This makes no sense though in the context of
            // accessing PCI config space. Yet there is AML out there that does this. We
            // simulate a read from a nonexistent device here. Writes will panic when we
            // try to construct the tag below.
            if acpi_pci_fn(address) == 0xffff && iodir == ACPI_IOREAD {
                let n = len_u.min(buffer.len());
                buffer[..n].fill(0xff);
                return 0;
            }

            let Some(pc) = pci_lookup_segment(
                i32::from(acpi_pci_seg(address)),
                i32::from(acpi_pci_bus(address)),
            ) else {
                return -1;
            };
            let tag = pc.make_tag(
                u32::from(acpi_pci_bus(address)),
                u32::from(acpi_pci_dev(address)),
                u32::from(acpi_pci_fn(address)),
            );

            let reg = i32::from(acpi_pci_reg(address));
            let mut idx = 0;
            while idx < len_u {
                let r = reg + idx as i32;
                if let Some(b) = chunk(buffer, idx, step) {
                    match (iodir == ACPI_IOREAD, access_size) {
                        (true, 1) => b[0] = acpi_pci_conf_read_1(pc, tag, r),
                        (true, 2) => {
                            b.copy_from_slice(&acpi_pci_conf_read_2(pc, tag, r).to_le_bytes());
                        }
                        (true, 4) => {
                            b.copy_from_slice(&acpi_pci_conf_read_4(pc, tag, r).to_le_bytes());
                        }
                        (false, 1) => acpi_pci_conf_write_1(pc, tag, r, b[0]),
                        (false, 2) => {
                            acpi_pci_conf_write_2(pc, tag, r, u16::from_le_bytes([b[0], b[1]]));
                        }
                        (false, 4) => acpi_pci_conf_write_4(
                            pc,
                            tag,
                            r,
                            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                        ),
                        (read, _) => {
                            let what = if read { "rdcfg" } else { "wrcfg" };
                            printf(format_args!(
                                "{}: {what}: invalid size {access_size}\n",
                                devname(sc)
                            ));
                            return -1;
                        }
                    }
                }
                idx += step;
            }
        }

        GAS_EMBEDDED => {
            // sc_ec: set by acpiec(4), which arm64 does not configure.
            printf(format_args!(
                "{}: WARNING EC not initialized\n",
                devname(sc)
            ));
            return -1;
        }
        _ => {}
    }
    0
}

/// `acpi_maptable(sc, addr, sig, oem, tbl, flag)`: maps the table at `addr` and, if it
/// matches, copies it into acpi0's list. acpi(4)'s core (N7.11a part C) brings the mapping;
/// until then a visible gap, `None` (the C's answer for a table it cannot map).
pub fn acpi_maptable(
    _w: &mut AmlLock,
    _addr: u64,
    _sig: Option<&[u8]>,
    _oem: Option<&[u8]>,
    _tbl: Option<&[u8]>,
    _flag: i32,
) -> Option<AcpiQ> {
    let _ = unported!("acpi_maptable");
    None
}

/// `acpi_read_pmreg(sc, reg, offset)`: a fixed register. acpi(4)'s core (N7.11a part C)
/// maps them; until then a visible gap, 0.
pub fn acpi_read_pmreg(_reg: i32, _offset: i32) -> i32 {
    let _ = unported!("acpi_read_pmreg");
    0
}

/// `acpi_write_pmreg(sc, reg, offset, regval)`: a fixed register. acpi(4)'s core (N7.11a
/// part C) maps them; until then a visible gap, nothing written.
pub fn acpi_write_pmreg(_reg: i32, _offset: i32, _regval: i32) {
    let _ = unported!("acpi_write_pmreg");
}

/// `acpi_addtask(sc, handler, arg0, arg1)`: queues `task` for the acpi thread. The queue
/// waits for the user's F2 (whether `acpiwqpl` comes back in `vmstat -m`); until then a
/// visible gap, the task dropped.
pub fn acpi_addtask(_task: AcpiTask) {
    let _ = unported!("acpi_addtask");
}

/// `acpi_dotask(sc)`: runs the first queued task; `false` when there was none. A visible gap
/// until the queue lands (F2): nothing is ever queued.
pub fn acpi_dotask(_w: &mut AmlLock) -> bool {
    false
}

/// `acpi_wakeup(sc)`: tells the acpi thread there is work (`sc_threadwaiting = 0;
/// wakeup(sc)`). A visible gap until the queue lands (F2).
pub fn acpi_wakeup() {
    let _ = unported!("acpi_wakeup");
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::acpi::acpivar::ACPI_IOWRITE;
    use crate::dev::pci::pcivar::FakeChipset;

    #[test]
    fn pci_conf_byte_and_word_writes_merge_into_the_dword() {
        let mut c = FakeChipset::new();
        c.add(0, 1, 0, 0x1234_5678, 0);
        let tag = c.make_tag(0, 1, 0);
        acpi_pci_conf_write_4(&c, tag, 0x40, 0x1122_3344);
        // (the access's width, the register, the value, the dword after it): a byte or a
        // word is merged into the dword read back, the other bytes kept.
        let rows: &[(u8, i32, u16, u32)] = &[
            (1, 0x41, 0xAA, 0x1122_AA44),
            (1, 0x43, 0xBB, 0xBB22_AA44),
            (1, 0x40, 0x00, 0xBB22_AA00),
            (2, 0x42, 0xCCDD, 0xCCDD_AA00),
            (2, 0x40, 0xEEFF, 0xCCDD_EEFF),
        ];
        for &(width, reg, val, dword) in rows {
            if width == 1 {
                acpi_pci_conf_write_1(&c, tag, reg, val as u8);
            } else {
                acpi_pci_conf_write_2(&c, tag, reg, val);
            }
            assert_eq!(
                acpi_pci_conf_read_4(&c, tag, 0x40),
                dword,
                "{width} {reg:#x}"
            );
        }
        // The reads take their byte or word out of the same dword.
        assert_eq!(acpi_pci_conf_read_1(&c, tag, 0x43), 0xCC);
        assert_eq!(acpi_pci_conf_read_1(&c, tag, 0x41), 0xEE);
        assert_eq!(acpi_pci_conf_read_2(&c, tag, 0x42), 0xCCDD);
        assert_eq!(acpi_pci_conf_read_2(&c, tag, 0x40), 0xEEFF);
    }

    #[test]
    fn gasio_chunks_stay_inside_the_buffer() {
        // (where, how many bytes, the chunk's length or None): an access past the buffer's
        // end is not made (the C reads or writes past it).
        let rows: &[(usize, usize, Option<usize>)] = &[
            (0, 4, Some(4)),
            (4, 4, Some(4)),
            (6, 4, None),
            (8, 1, None),
            (8, 0, Some(0)),
            (usize::MAX, 2, None),
        ];
        let mut buffer = [0u8; 8];
        for &(at, n, len) in rows {
            assert_eq!(chunk(&mut buffer, at, n).map(|b| b.len()), len, "{at} {n}");
        }
        // Without acpi0, acpi_gasio fails (the C dereferences NULL).
        assert!(ACPI_SOFTC.get().is_none());
        assert_eq!(
            acpi_gasio(ACPI_IOWRITE, GAS_SYSTEM_MEMORY, 0x1000, 4, 8, &mut buffer),
            -1
        );
    }
}
/* </TESTS> */

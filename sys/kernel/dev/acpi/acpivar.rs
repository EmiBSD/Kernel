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
//! `<dev/acpi/acpivar.h>` in the kernel: acpi0's softc ([`AcpiSoftc`]), the bus its
//! children attach to ([`Acpi`]) and their arguments ([`AcpiAttachArgs`]), the records of a
//! loaded table, a wakeup device, a fixed register, a sleep state and a general-purpose
//! event, the fixed registers' indices, the direction of an access and the global lock's
//! bits. acpi(4)'s core (`acpi.rs`), the AML interpreter (`dsdt.rs`) and acpi0's children
//! read them (`bsd`'s copy went with N7.11a part D).
//!
//! Upstream: sys/dev/acpi/acpivar.h @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpivar.rs@e8249449d905
//!
//! ## Deviations
//! - `ACPI_DEBUG` is not configured: `dprintf`/`dnprintf` are compiled out, as in C.
//! - Members whose types are not ported are left out and wait for their files, as in LZ:
//!   `sc_note` (`acpi.c`'s kqueue filter), `sc_pwrresdevs` (`acpipwrres.c`; `NACPIPWRRES`
//!   is 0), `sc_ac`, `sc_bat`, `sc_sbs` (`acpiac.c`, `acpibat.c`, `acpisbs.c`), `sc_ec`
//!   (`acpiec.c`, not configured on arm64: the C's pointer stays NULL there) and the
//!   `sc_pmc_*` hooks of the suspend path (`subr_suspend.c`). `struct acpivideo_softc`
//!   waits for `acpivideo.c`.
//! - `sc_iot` is the machine's `AcpiPorts` (N10.4.5), which has no value on arm64, whose C sets
//!   only `sc_memt` (`acpi_fdt_attach`); a fixed register's handle (`acpi_reg_map`'s `ioh`) is one.
//!   `sc_ioh_pm1a_evt` and the SCI's handle are not members; an I/O range of a child is
//!   [`AcpiSpace::Io`], which [`AcpiAttachArgs::map`] refuses (`ENXIO`; `OPENBSD_BUGS` row 409): the
//!   driver that wants one on amd64 brings its way.
//!   `sc_interrupt` is whether an SCI handler was established, which arm64 never does; amd64's
//!   comes with its interrupts (N10.4.7).
//!
//! ## Redesign
//! - `TAILQ_HEAD(acpi_devlist_head, acpi_devlist)` is a `Vec` of [`AcpiDevlist`], as in LZ:
//!   the lists are built by `acpi_getdevlist` and dropped by `acpi_freedevlist`, never
//!   shared; a device is its node's [`NodeId`].
//! - `struct acpi_q` is [`AcpiQ`], the table's id and its bytes (a `&'static [u8]` of its
//!   header's length: the copy `acpi_maptable` makes, an `M_DEVBUF` `MArray` leaked, as the
//!   C never frees it), a record of its own (`M_DEVBUF`, leaked) linked on acpi0's table
//!   list ([`AcpiSoftc::sc_tables`], a `hal` [`List`] under the interpreter's lock: the DSDT
//!   goes to its head, the rest to its tail, both O(1) as the C's `SIMPLEQ`), where LZ
//!   linked a raw `q_table` pointer and a `SIMPLEQ` entry (N7.11b: a `VecDeque` of `M_TEMP`
//!   before). The C's one block per table (`sizeof(*entry) + len`) is two here, the record
//!   and the bytes: a record with a tail of any length is not a Rust type.
//! - `struct acpi_wakeq` is [`AcpiWakeq`], an `M_DEVBUF` record leaked on
//!   [`AcpiSoftc::sc_wakedevs`] (a `hal` [`List`], N7.11b), whose `q_enabled`, the one
//!   member `acpi_toggle_wakedev` changes in place, is an atomic (written under the
//!   interpreter's lock, as the C's).
//! - The softc holds each member inside what guards it: what the interpreter and the
//!   thread read and write (the tables, the wakeup devices, the GPE handlers) in
//!   [`Guarded`] cells of `ACPI_LCK` (the C's `sc_lck`), what attach computes once (the
//!   FADT's copy, the fixed registers, the sleep types, the methods) in set-once slots, and
//!   what an interrupt touches (a GPE's `active` and `flags`, the wake source, the thread's
//!   flag) in atomics. `sc_fadt` is a copy of the table (`struct acpi_fadt` by value), not
//!   a pointer into it; `sc_facs` the FACS's typed mapping (the firmware writes it);
//!   `sc_root` is the interpreter's root, `aml_root()`.
//! - `struct acpi_attach_args` is [`AcpiAttachArgs`], the [`Acpi`] bus's arguments: its
//!   strings are byte slices and device ids ([`AcpiId`], the C's `char[32]` locals
//!   `acpi_parsehid` fills, held by value) instead of NUL-terminated pointers; `aaa_iot`,
//!   `aaa_memt` and `aaa_bst[]` are one [`AcpiSpace`] per range, and a child maps its
//!   range through [`AcpiAttachArgs::map`]; `aaa_table` is the table's bytes.
//! - `struct gpe_block`'s handler is a function with an argument the C's `void *` was
//!   ([`GpeHandler`]: `acpi.c`'s own method node, or a driver's counted handle).
//! - `struct acpi_taskq` is [`AcpiTaskq`], a `BoxPool` item of the C's `acpiwqpl` pool whose
//!   `next` link owns the task queued after it (`hal::ds::owned::SlistLink`) and whose
//!   handler and arguments are one `acpi.rs` `AcpiTask` (acpi.c's own handlers as data, a
//!   driver's as `AcpiTask::Node`: its function, its node and the integer), where LZ kept
//!   the C's function pointer and `void *` in a `VecDeque` element whose link was unused.
//!   It is padded to the C's 32 bytes, so `vmstat -m`'s `acpiwqpl` row is OpenBSD's (the
//!   session's decision on part C's review); a compile-time check keeps it there.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32};

use hal::dev::mmio::{DevCache, Mmio, RegBlock, Untyped};
use hal::ds::list::{List, ListEntry};
use hal::ds::owned::SlistLink;
use hal::mem::malloc::{MArc, MArray};
use hal::mem::pool::{AnyArc, BoxPool, Pooled};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Paddr;

use super::acpi::{ACPI_LCK, ACPIWQPOOL, AcpiTask, AmlLock};
use super::acpireg::AcpiFadt;
use super::amltypes::{AmlValueRef, NodeId};
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{Bus, DevRef};
use crate::dev::machine::acpi_machdep::{AcpiPorts, acpi_pa_ok};
use crate::time::timeout::Timeout;
use crate::vm::km;

/// `ACPIREG_PM1A_STS`: the index of a fixed register in `sc_pmregs`.
pub const ACPIREG_PM1A_STS: i32 = 0x00;
/// `ACPIREG_PM1A_EN`.
pub const ACPIREG_PM1A_EN: i32 = 0x01;
/// `ACPIREG_PM1A_CNT`.
pub const ACPIREG_PM1A_CNT: i32 = 0x02;
/// `ACPIREG_PM1B_STS`.
pub const ACPIREG_PM1B_STS: i32 = 0x03;
/// `ACPIREG_PM1B_EN`.
pub const ACPIREG_PM1B_EN: i32 = 0x04;
/// `ACPIREG_PM1B_CNT`.
pub const ACPIREG_PM1B_CNT: i32 = 0x05;
/// `ACPIREG_PM2_CNT`.
pub const ACPIREG_PM2_CNT: i32 = 0x06;
/// `ACPIREG_PM_TMR`.
pub const ACPIREG_PM_TMR: i32 = 0x07;
/// `ACPIREG_GPE0_STS`.
pub const ACPIREG_GPE0_STS: i32 = 0x08;
/// `ACPIREG_GPE0_EN`.
pub const ACPIREG_GPE0_EN: i32 = 0x09;
/// `ACPIREG_GPE1_STS`.
pub const ACPIREG_GPE1_STS: i32 = 0x0A;
/// `ACPIREG_GPE1_EN`.
pub const ACPIREG_GPE1_EN: i32 = 0x0B;
/// `ACPIREG_SMICMD`.
pub const ACPIREG_SMICMD: i32 = 0x0C;
/// `ACPIREG_MAXREG`: the number of mapped registers.
pub const ACPIREG_MAXREG: usize = 0x0D;

/// `ACPIREG_PM1_STS`: a special register, both PM1 status blocks.
pub const ACPIREG_PM1_STS: i32 = 0x0E;
/// `ACPIREG_PM1_EN`.
pub const ACPIREG_PM1_EN: i32 = 0x0F;
/// `ACPIREG_PM1_CNT`.
pub const ACPIREG_PM1_CNT: i32 = 0x10;
/// `ACPIREG_GPE_STS`.
pub const ACPIREG_GPE_STS: i32 = 0x11;
/// `ACPIREG_GPE_EN`.
pub const ACPIREG_GPE_EN: i32 = 0x12;

/// `ACPI_IOREAD`: the direction of `acpi_gasio`/`acpi_genio` and of field accesses.
pub const ACPI_IOREAD: i32 = 0;
/// `ACPI_IOWRITE`.
pub const ACPI_IOWRITE: i32 = 1;

/// `GL_BIT_PENDING`: the firmware waits for the global lock (section 5.2.10.1).
pub const GL_BIT_PENDING: u32 = 0x01;
/// `GL_BIT_OWNED`.
pub const GL_BIT_OWNED: u32 = 0x02;

/// `struct acpi_q`: a table `acpi_maptable` copied, in acpi0's list (`sc_tables`); a
/// leaked `M_DEVBUF` record.
pub struct AcpiQ {
    /// `q_next`: the link in `sc_tables`.
    pub q_next: ListEntry<AcpiQ>,
    /// `q_id`: the table's index, also the DDB handle `Load` returns.
    pub q_id: i32,
    /// `q_table`: the copy of the table (`struct acpi_table_header` first), for good (an
    /// `M_DEVBUF` block, the C's `q_data`).
    pub q_table: &'static [u8],
}

hal::list_adapter!(
    /// `SIMPLEQ_HEAD(, acpi_q)` through `q_next`: `sc_tables`.
    pub AcpiQList: AcpiQ, q_next
);

/// `ACPI_TRAMPOLINE`: the page the wakeup code runs from (amd64's resume path, N10).
pub const ACPI_TRAMPOLINE: usize = 19 * PAGE_SIZE;
/// `ACPI_TRAMP_DATA`: the page after it, for the wakeup code's data.
pub const ACPI_TRAMP_DATA: usize = 20 * PAGE_SIZE;

/// `ACPI_UUID(a, b, c, d, e)`: the 16 bytes of a UUID as ACPI stores it (the first three
/// fields little-endian, the last two big-endian).
pub const fn acpi_uuid(a: u32, b: u16, c: u16, d: u16, e: u64) -> [u8; 16] {
    [
        a as u8,
        (a >> 8) as u8,
        (a >> 16) as u8,
        (a >> 24) as u8,
        b as u8,
        (b >> 8) as u8,
        c as u8,
        (c >> 8) as u8,
        (d >> 8) as u8,
        d as u8,
        (e >> 40) as u8,
        (e >> 32) as u8,
        (e >> 24) as u8,
        (e >> 16) as u8,
        (e >> 8) as u8,
        e as u8,
    ]
}

/// `ACPIDEVCF_ADDR`: the locator index of an ACPI device's address.
pub const ACPIDEVCF_ADDR: usize = 0;
/// `ACPIDEVCF_ADDR_UNK`: an unknown address.
pub const ACPIDEVCF_ADDR_UNK: i32 = -1;

/// `ACPI_SST_INDICATOR_OFF`: a system status (`_SST`) code.
pub const ACPI_SST_INDICATOR_OFF: i32 = 0;
/// `ACPI_SST_WORKING`.
pub const ACPI_SST_WORKING: i32 = 1;
/// `ACPI_SST_WAKING`.
pub const ACPI_SST_WAKING: i32 = 2;
/// `ACPI_SST_SLEEPING`.
pub const ACPI_SST_SLEEPING: i32 = 3;
/// `ACPI_SST_SLEEP_CONTEXT`.
pub const ACPI_SST_SLEEP_CONTEXT: i32 = 4;

/// `WAKEGPE_NONE`: what woke the machine (`sc_wakegpe`): nothing yet.
pub const WAKEGPE_NONE: i32 = -1;
/// `WAKEGPE_PWRBTN`.
pub const WAKEGPE_PWRBTN: i32 = -2;
/// `WAKEGPE_SLPBTN`.
pub const WAKEGPE_SLPBTN: i32 = -3;
/// `WAKEGPE_RTC`.
pub const WAKEGPE_RTC: i32 = -4;
/// `WAKEGPE_GPIO`.
pub const WAKEGPE_GPIO: i32 = -5;

/// `SCFLAG_OREAD`: `/dev/acpi` is open for reading (`sc_flags`).
pub const SCFLAG_OREAD: i32 = 0x0000001;
/// `SCFLAG_OWRITE`.
pub const SCFLAG_OWRITE: i32 = 0x0000002;
/// `SCFLAG_OPEN`.
pub const SCFLAG_OPEN: i32 = SCFLAG_OREAD | SCFLAG_OWRITE;

/// `GPE_NONE`: a GPE's trigger (`struct gpe_block`'s `flags`).
pub const GPE_NONE: i32 = 0x00;
/// `GPE_LEVEL`.
pub const GPE_LEVEL: i32 = 0x01;
/// `GPE_EDGE`.
pub const GPE_EDGE: i32 = 0x02;

/// `acpi_cd`'s children: the bus acpi0 attaches them on.
pub struct Acpi;

impl Bus for Acpi {
    type Args = AcpiAttachArgs;
    const MISS: &'static str = "acpi";
}

/// The space of a child's range: `aaa_bst[i]`, acpi0's memory tag or its I/O tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiSpace {
    /// `sc_memt`: memory.
    Mem,
    /// `sc_iot`: I/O ports (none on arm64).
    Io,
}

/// A device id `acpi_parsehid` copied (`char dev[32]`, `cdev[32]`), NUL-padded: at most 31
/// bytes, as `strlcpy` leaves them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AcpiId([u8; 32]);

impl AcpiId {
    /// `strlcpy(id, s, sizeof(id))`.
    pub fn new(s: &[u8]) -> Self {
        let mut id = [0u8; 32];
        let n = s.len().min(id.len() - 1);
        id[..n].copy_from_slice(&s[..n]);
        AcpiId(id)
    }

    /// The id without its NUL.
    pub fn as_bytes(&self) -> &[u8] {
        let n = self.0.iter().position(|&c| c == 0).unwrap_or(self.0.len());
        &self.0[..n]
    }
}

/// `struct acpi_attach_args`: what acpi0 hands a child.
pub struct AcpiAttachArgs {
    /// `aaa_name`: the driver asked for by name (`acpitimer`, `acpiec`, ...), or `None`.
    pub name: Option<&'static [u8]>,
    /// `aaa_table`: the table a table driver attaches for (`acpimcfg`, `acpiiort`, ...).
    pub table: Option<&'static [u8]>,
    /// `aaa_node`: the device's namespace node.
    pub node: Option<NodeId>,
    /// `aaa_dev`: its `_HID`.
    pub dev: Option<AcpiId>,
    /// `aaa_cdev`: its first `_CID` (empty when it has none).
    pub cdev: Option<AcpiId>,
    /// `aaa_addr`: the ranges of its `_CRS`.
    pub addr: [u64; 8],
    /// `aaa_size`.
    pub size: [u64; 8],
    /// `aaa_bst`: each range's space.
    pub space: [AcpiSpace; 8],
    /// `aaa_naddr`.
    pub naddr: usize,
    /// `aaa_irq`: the interrupts of its `_CRS`.
    pub irq: [u32; 8],
    /// `aaa_irq_flags`: as `LR_EXTIRQ_*`.
    pub irq_flags: [u32; 8],
    /// `aaa_nirq`.
    pub nirq: usize,
    /// `aaa_dmat`: the coherent or non-coherent tag (`_CCA`), as the IOMMU maps it.
    pub dmat: Option<DmaRef>,
}

impl AcpiAttachArgs {
    /// `memset(&aaa, 0, sizeof(aaa))`.
    pub const fn new() -> Self {
        AcpiAttachArgs {
            name: None,
            table: None,
            node: None,
            dev: None,
            cdev: None,
            addr: [0; 8],
            size: [0; 8],
            space: [AcpiSpace::Mem; 8],
            naddr: 0,
            irq: [0; 8],
            irq_flags: [0; 8],
            nirq: 0,
            dmat: None,
        }
    }

    /// `bus_space_map(aaa_bst[i], aaa_addr[i], aaa_size[i], 0, &ioh)`: range `i` as device
    /// memory; `EINVAL` past `aaa_naddr` or for a range the machine cannot address, `ENXIO`
    /// for I/O ports, which arm64 does not have.
    pub fn map<R: RegBlock>(&self, i: usize) -> Result<Mmio<R>, Errno> {
        if i >= self.naddr.min(self.addr.len()) {
            return Err(Errno::EINVAL);
        }
        match self.space[i] {
            AcpiSpace::Mem => {
                let pa = usize::try_from(self.addr[i]).map_err(|_| Errno::EINVAL)?;
                let size = usize::try_from(self.size[i]).map_err(|_| Errno::EINVAL)?;
                if !acpi_pa_ok(self.addr[i], size) {
                    return Err(Errno::EINVAL);
                }
                km::map_device::<R>(Paddr::new(pa), size, DevCache::Device)
            }
            AcpiSpace::Io => Err(Errno::ENXIO),
        }
    }
}

impl Default for AcpiAttachArgs {
    fn default() -> Self {
        Self::new()
    }
}

/// `sizeof(struct acpi_taskq)` on LP64: the link, the handler, `arg0`, `arg1` and the
/// padding after it. [`AcpiTaskq`] is this size, so `vmstat -m` shows `acpiwqpl`'s items as
/// OpenBSD's.
const ACPI_TASKQ_SIZE: usize = 32;

/// The bytes [`AcpiTaskq`] adds after its link (a pointer) and its task to reach
/// [`ACPI_TASKQ_SIZE`]; a task that outgrows the C's item does not compile.
const ACPI_TASKQ_PAD: usize = ACPI_TASKQ_SIZE - size_of::<usize>() - size_of::<AcpiTask>();

/// `struct acpi_taskq`: a task queued for the acpi thread, an item of the `acpiwqpl` pool
/// ([`ACPIWQPOOL`]) that the queue (`acpi.rs`'s `ACPI_TASKQ`) owns until `acpi_dotask` has
/// run it. Padded to the C's size ([`ACPI_TASKQ_SIZE`]).
pub struct AcpiTaskq {
    /// `next`: the task queued after this one, owned through this link.
    next: SlistLink<AcpiTaskq>,
    /// `handler(arg0, arg1)`: the work, as data.
    pub task: AcpiTask,
    /// The rest of the C's item, never read.
    _pad: [u8; ACPI_TASKQ_PAD],
}

impl AcpiTaskq {
    /// A task on no queue yet.
    pub fn new(task: AcpiTask) -> Self {
        Self {
            next: SlistLink::new(),
            task,
            _pad: [0; ACPI_TASKQ_PAD],
        }
    }
}

impl Pooled for AcpiTaskq {
    const POOL: &'static BoxPool<Self> = &ACPIWQPOOL;
}

hal::slist_adapter!(
    /// `SIMPLEQ_ENTRY(acpi_taskq) next`: the queue's order, the first queued first.
    pub AcpiTaskqList: AcpiTaskq, next
);

/// `struct acpi_wakeq`: a device that can wake the machine (`_PRW`); a leaked `M_DEVBUF`
/// record on `sc_wakedevs`.
pub struct AcpiWakeq {
    /// `q_next`: the link in `sc_wakedevs`.
    pub q_next: ListEntry<AcpiWakeq>,
    /// `q_node`: the device.
    pub q_node: Option<NodeId>,
    /// `q_wakepkg`: its `_PRW` package.
    pub q_wakepkg: Option<AmlValueRef>,
    /// `q_gpe`.
    pub q_gpe: i32,
    /// `q_state`: the deepest sleep state it wakes the machine from.
    pub q_state: i32,
    /// `q_enabled`: changed in place by `acpi_toggle_wakedev`, under the interpreter's lock.
    pub q_enabled: AtomicI32,
}

hal::list_adapter!(
    /// `SIMPLEQ_HEAD(, acpi_wakeq)` through `q_next`: `sc_wakedevs`.
    pub AcpiWakeqList: AcpiWakeq, q_next
);

/// `struct acpi_reg_map`: one fixed register the FADT names.
pub struct AcpiRegMap {
    /// `addr`.
    pub addr: i32,
    /// `size`.
    pub size: i32,
    /// `access`: the width of an access, in bytes.
    pub access: i32,
    /// `name`: `None` (the C's NULL) for a register the FADT does not name.
    pub name: Option<&'static str>,
    /// `ioh`: its ports; `None` when they could not be mapped, and on a machine without ports.
    pub ioh: Option<AcpiPorts>,
}

impl AcpiRegMap {
    /// A register that the FADT does not name.
    pub const NONE: Self = Self {
        addr: 0,
        size: 0,
        access: 0,
        name: None,
        ioh: None,
    };
}

/// `struct acpi_thread`: what the acpi thread runs with.
pub struct AcpiThread {
    /// `sc`.
    pub sc: &'static AcpiSoftc,
    /// `running` (`volatile int`).
    pub running: AtomicI32,
}

/// A GPE's handler (`struct gpe_block`'s `handler(sc, gpe, arg)`): the function and what
/// the C's `void *arg` was.
#[derive(Clone)]
pub struct GpeHandler {
    /// `handler`.
    pub func: fn(&mut AmlLock, &AcpiSoftc, i32, &GpeArg) -> i32,
    /// `arg`.
    pub arg: GpeArg,
}

/// The argument of a [`GpeHandler`].
#[derive(Clone)]
pub enum GpeArg {
    /// `acpi_gpe`'s: the `\_GPE._Lxx`/`_Exx` method.
    Method(NodeId),
    /// A driver's softc (acpiec(4) on amd64), counted.
    Driver(AnyArc),
}

/// `struct gpe_block`: one general-purpose event.
pub struct GpeBlock {
    /// `handler` and `arg`, under the interpreter's lock.
    pub handler: Guarded<Option<GpeHandler>>,
    /// `active`: the SCI saw the event and queued its task.
    pub active: AtomicI32,
    /// `flags`: `GPE_LEVEL` or `GPE_EDGE`.
    pub flags: AtomicI32,
}

impl GpeBlock {
    /// A block with no handler (`M_ZERO`).
    pub fn new() -> Self {
        GpeBlock {
            handler: Guarded::new_static(&ACPI_LCK, None),
            active: AtomicI32::new(0),
            flags: AtomicI32::new(0),
        }
    }
}

impl Default for GpeBlock {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct acpi_devlist`: one device of a `_EDL`/`_EJD`-style package.
pub struct AcpiDevlist {
    /// `dev_node`.
    pub dev_node: NodeId,
}

/// `struct acpi_devlist_head`.
pub type AcpiDevlistHead = Vec<AcpiDevlist>;

/// One `sc_sleeptype[]` entry: the `SLP_TYP` values of a sleep state (-1 for a state the
/// firmware does not have).
#[derive(Clone, Copy)]
pub struct AcpiSleeptype {
    /// `slp_typa`.
    pub slp_typa: i32,
    /// `slp_typb`.
    pub slp_typb: i32,
}

/// The sleep and resume methods `acpi_init_pm` finds (`sc_tts`, `sc_pts`, ...).
#[derive(Clone, Copy, Default)]
pub struct AcpiPm {
    /// `sc_tts`: `\_TTS`.
    pub tts: Option<NodeId>,
    /// `sc_pts`: `\_PTS`.
    pub pts: Option<NodeId>,
    /// `sc_bfs`: `\_BFS`.
    pub bfs: Option<NodeId>,
    /// `sc_gts`: `\_GTS`.
    pub gts: Option<NodeId>,
    /// `sc_sst`: `\_SI_._SST`.
    pub sst: Option<NodeId>,
    /// `sc_wak`: `\_WAK`.
    pub wak: Option<NodeId>,
}

/// `struct acpi_softc`: acpi0, leaked by its attachment (never freed, as in C).
pub struct AcpiSoftc {
    /// `sc_dev`.
    pub sc_dev: DevRef,
    /// `sc_cc_dmat`: the DMA tag for cache-coherent devices.
    pub sc_cc_dmat: Option<DmaRef>,
    /// `sc_ci_dmat`: the DMA tag for the others.
    pub sc_ci_dmat: Option<DmaRef>,
    /// `sc_fadt`: the FADT, copied (zero-filled past a short table).
    pub sc_fadt: OnceStatic<AcpiFadt>,
    /// `sc_tables`: every table loaded.
    pub sc_tables: Guarded<List<AcpiQList>>,
    /// `sc_wakedevs`.
    pub sc_wakedevs: Guarded<List<AcpiWakeqList>>,
    /// `sc_hw_reduced`.
    pub sc_hw_reduced: AtomicI32,
    /// `sc_facs`: shared with the firmware.
    pub sc_facs: OnceStatic<Mmio<Untyped>>,
    /// `sc_pmregs`.
    pub sc_pmregs: OnceStatic<[AcpiRegMap; ACPIREG_MAXREG]>,
    /// `sc_interrupt != NULL`: an SCI handler is established (the module docs).
    pub sc_interrupt: AtomicBool,
    /// `sc_sleeptype`.
    pub sc_sleeptype: OnceStatic<[AcpiSleeptype; 6]>,
    /// `sc_lastgpe`.
    pub sc_lastgpe: AtomicI32,
    /// `sc_wakegpe`.
    pub sc_wakegpe: AtomicI32,
    /// `sc_wakegpio`.
    pub sc_wakegpio: AtomicI32,
    /// `gpe_table`: `sc_lastgpe` blocks.
    pub gpe_table: OnceStatic<MArray<GpeBlock>>,
    /// `sc_threadwaiting`: the acpi thread sleeps while it is set; `acpi_wakeup` clears it
    /// before its `wakeup`. `SeqCst` on both sides: the thread is on the channel's sleep
    /// queue before it reads the flag (`acpi.rs`, `acpi_thread_wait`).
    pub sc_threadwaiting: AtomicI32,
    /// `sc_gpe_sts`.
    pub sc_gpe_sts: AtomicU32,
    /// `sc_gpe_en`.
    pub sc_gpe_en: AtomicU32,
    /// `sc_thread`.
    pub sc_thread: OnceStatic<MArc<AcpiThread>>,
    /// `sc_tts`, `sc_pts`, `sc_bfs`, `sc_gts`, `sc_sst`, `sc_wak`.
    pub sc_pm: OnceStatic<AcpiPm>,
    /// `sc_state`.
    pub sc_state: AtomicI32,
    /// `sc_wakeup`.
    pub sc_wakeup: AtomicI32,
    /// `sc_wakeups`.
    pub sc_wakeups: AtomicI32,
    /// `sc_havesbs`.
    pub sc_havesbs: AtomicI32,
    /// `sc_dev_timeout`: polls the `ACPIDEV_POLL` devices (`acpi_poll`).
    pub sc_dev_timeout: Timeout,
    /// `sc_major`.
    pub sc_major: AtomicI32,
    /// `sc_minor`.
    pub sc_minor: AtomicI32,
    /// `sc_pse`: passive cooling enabled.
    pub sc_pse: AtomicI32,
    /// `sc_flags`.
    pub sc_flags: AtomicI32,
    /// `sc_skip_processor`.
    pub sc_skip_processor: AtomicI32,
    /// What the power button calls (`powerbutton_event`, over the attachment's process
    /// glue).
    pub powerbutton: fn(),
}

impl AcpiSoftc {
    /// acpi0's softc as `config_attach` zeroes it, with the attachment's device, DMA tags
    /// and power button.
    pub fn new(
        sc_dev: DevRef,
        sc_ci_dmat: Option<DmaRef>,
        sc_cc_dmat: Option<DmaRef>,
        powerbutton: fn(),
    ) -> Self {
        AcpiSoftc {
            sc_dev,
            sc_cc_dmat,
            sc_ci_dmat,
            sc_fadt: OnceStatic::new(),
            sc_tables: Guarded::new_static(&ACPI_LCK, List::new()),
            sc_wakedevs: Guarded::new_static(&ACPI_LCK, List::new()),
            sc_hw_reduced: AtomicI32::new(0),
            sc_facs: OnceStatic::new(),
            sc_pmregs: OnceStatic::new(),
            sc_interrupt: AtomicBool::new(false),
            sc_sleeptype: OnceStatic::new(),
            sc_lastgpe: AtomicI32::new(0),
            sc_wakegpe: AtomicI32::new(0),
            sc_wakegpio: AtomicI32::new(0),
            gpe_table: OnceStatic::new(),
            sc_threadwaiting: AtomicI32::new(0),
            sc_gpe_sts: AtomicU32::new(0),
            sc_gpe_en: AtomicU32::new(0),
            sc_thread: OnceStatic::new(),
            sc_pm: OnceStatic::new(),
            sc_state: AtomicI32::new(0),
            sc_wakeup: AtomicI32::new(0),
            sc_wakeups: AtomicI32::new(0),
            sc_havesbs: AtomicI32::new(0),
            sc_dev_timeout: Timeout::new(super::dsdt::acpi_poll, core::ptr::null_mut()),
            sc_major: AtomicI32::new(0),
            sc_minor: AtomicI32::new(0),
            sc_pse: AtomicI32::new(0),
            sc_flags: AtomicI32::new(0),
            sc_skip_processor: AtomicI32::new(0),
            powerbutton,
        }
    }

    /// `DEVNAME(sc)`.
    pub fn xname(&self) -> &str {
        self.sc_dev.xname()
    }

    /// The FADT's copy (`sc->sc_fadt`); all zero before `acpi_attach_common` found it.
    pub fn fadt(&self) -> AcpiFadt {
        self.sc_fadt
            .get()
            .copied()
            .unwrap_or_else(hal::user::zeroed::<AcpiFadt>)
    }

    /// The GPE blocks (`gpe_table`, `sc_lastgpe` of them; none before `acpi_init_gpes`).
    pub fn gpes(&self) -> &[GpeBlock] {
        self.gpe_table.get().map_or(&[], |t| &t[..])
    }
}

const _: () = assert!(size_of::<AcpiTaskq>() == ACPI_TASKQ_SIZE);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_layout() {
        // The _OSC UUID of the PCI host bridge, 33db4d5b-1ff7-401c-9657-7441c03dd766.
        let u = acpi_uuid(0x33db4d5b, 0x1ff7, 0x401c, 0x9657, 0x7441c03dd766);
        assert_eq!(&u[..4], &[0x5b, 0x4d, 0xdb, 0x33]);
        assert_eq!(&u[8..10], &[0x96, 0x57]);
        assert_eq!(u[15], 0x66);
    }

    #[test]
    fn device_ids_are_cut_as_strlcpy_cuts_them() {
        // (the source, the id kept): at most 31 bytes, the C's `char[32]` with its NUL.
        let long = [b'A'; 40];
        let rows: &[(&[u8], &[u8])] = &[(b"PNP0C0F", b"PNP0C0F"), (b"", b""), (&long, &long[..31])];
        for &(src, kept) in rows {
            assert_eq!(AcpiId::new(src).as_bytes(), kept);
        }
    }

    #[test]
    fn a_child_maps_memory_and_never_ports() {
        let mut aaa = AcpiAttachArgs::new();
        aaa.addr[0] = 0x3f8;
        aaa.size[0] = 8;
        aaa.space[0] = AcpiSpace::Io;
        aaa.naddr = 1;
        // An I/O range: arm64 has no port space (the C maps through a NULL tag).
        assert_eq!(aaa.map::<Untyped>(0).err(), Some(Errno::ENXIO));
        // Past aaa_naddr: nothing to map.
        assert_eq!(aaa.map::<Untyped>(1).err(), Some(Errno::EINVAL));
        assert_eq!(aaa.map::<Untyped>(9).err(), Some(Errno::EINVAL));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/acpi/acpivar.h");
        crate::reftest::assert_defines!(defs;
            ACPIDEVCF_ADDR, ACPIDEVCF_ADDR_UNK, ACPIREG_PM1A_STS, ACPIREG_PM1A_EN,
            ACPIREG_PM1A_CNT, ACPIREG_PM1B_STS, ACPIREG_PM1B_EN, ACPIREG_PM1B_CNT,
            ACPIREG_PM2_CNT, ACPIREG_PM_TMR, ACPIREG_GPE0_STS, ACPIREG_GPE0_EN,
            ACPIREG_GPE1_STS, ACPIREG_GPE1_EN, ACPIREG_SMICMD, ACPIREG_MAXREG,
            ACPIREG_PM1_STS, ACPIREG_PM1_EN, ACPIREG_PM1_CNT, ACPIREG_GPE_STS, ACPIREG_GPE_EN,
            ACPI_SST_INDICATOR_OFF, ACPI_SST_WORKING, ACPI_SST_WAKING, ACPI_SST_SLEEPING,
            ACPI_SST_SLEEP_CONTEXT, WAKEGPE_NONE, WAKEGPE_PWRBTN,
            WAKEGPE_SLPBTN, WAKEGPE_RTC, WAKEGPE_GPIO, SCFLAG_OREAD, SCFLAG_OWRITE,
            SCFLAG_OPEN, GPE_NONE, GPE_LEVEL, GPE_EDGE, ACPI_IOREAD, ACPI_IOWRITE,
            GL_BIT_PENDING, GL_BIT_OWNED,
        );
    }
}
/* </TESTS> */

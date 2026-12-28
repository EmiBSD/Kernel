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
//! acpi(4) in the kernel: `dev/acpi/acpi.c`, the ACPI core. acpi0 finds the firmware's
//! tables (the RSDP, then the XSDT or the RSDT), copies them, reads the fixed
//! power-management registers the FADT names, loads the DSDT and the SSDTs into the AML
//! interpreter ([`super::dsdt`]), takes ACPI mode over from the firmware (`SMI_CMD`), sets
//! up the general-purpose events, finds the sleep states and the devices that can wake the
//! machine, attaches its children (the PM timer, the tables' drivers, and the namespace's
//! devices by `_HID`, with their `_CRS` in [`AcpiAttachArgs`]), and runs its thread.
//! `acpi_powerdown` enters S5; `acpi_reset` writes the FADT's reset register. arm64's
//! `cfdata[41]` names the kernel's attachment since N7.11a part D, which deleted `bsd`'s copy.
//!
//! Upstream: sys/dev/acpi/acpi.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpi.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/acpi_machdep.rs@e8249449d905
//!
//! The machine's half (`acpi_attach_machdep`, the global lock, the interrupts, ...) is its
//! `acpi_machdep` ([`crate::dev::machine::acpi_machdep`]). Options as in
//! arm64 GENERIC: `SMALL_KERNEL` is not defined, `SUSPEND` is; `ACPI_DEBUG` is not
//! configured (`dnprintf` compiled out); `NACPIPWRRES` and `NWD` are 0.
//!
//! ## Deviations
//! - acpi0's children are matched against the `cfdata` table, as in C: the drivers that
//!   are not ported (`acpiec`, `acpitz`, ...) and the devices found by `_HID` with no driver
//!   print "not configured" (or nothing, for the quiet ones), as an OpenBSD kernel without
//!   them does.
//! - `acpi_maptable` refuses a table shorter than its header, and `sc_fadt` is a copy
//!   zero-filled past a short FADT (`OPENBSD_BUGS` rows 435, 436; the C reads past
//!   a short table). `acpi_loadtables` reads the XSDT's or the RSDT's entries from its copy,
//!   not past it. A table copy kept in no list (`flag` 0) is dropped: `acpi_loadtables`,
//!   the C's only such caller, frees it too, so `q_id`s are numbered as in C.
//! - `acpi_gasio` with no acpi0 fails (-1); the C dereferences NULL. Accesses past the end
//!   of `buffer` are not made (the C overruns it). `GAS_EMBEDDED` reaches `acpiec_read`/
//!   `acpiec_write` only through `sc_ec`, which no arm64 driver sets (acpiec(4) is not
//!   configured), so it answers "EC not initialized" as the C does then. `GAS_SYSTEM_IOSPACE`
//!   has no tag on arm64 (`acpi_fdt_attach` sets only `sc_memt`): "unable to map iospace"
//!   and -1; amd64's is its ports (N10.4.5).
//! - A fixed register whose ports cannot be mapped, or are another's, reads 0 and is not
//!   written, and no access ends past its register; GPE0's two are read and written a byte at a
//!   time, whatever width the FADT says (`OPENBSD_BUGS` row 1549). acpi0 keeps the ports of its
//!   fixed registers when "ACPI control unavailable" ends its attach (`acpi_unmap_pmregs`).
//! - A FADT with no address for the FACS has none, and none is asked for; one whose address is
//!   not a multiple of 4, where the global lock could not be changed, is refused (" !FACS").
//! - The fixed registers are not mapped on arm64: the C maps them through `sc_iot`, NULL
//!   there, whatever the FADT's address space (`OPENBSD_BUGS` row 438). A register
//!   reads 0 and a write goes nowhere, as in LZ; hardware-reduced ACPI (QEMU's arm64 `virt`
//!   machine's FADT is) emulates `PM1A_STS`, `PM1A_CNT` and `PM1B_CNT` through `acpi_gasio`.
//!   `acpi_map_pmregs` starts every register from address 0, where the C keeps the previous
//!   register's for a block an ACPI 1.0 FADT leaves out (row 439); an extended block whose
//!   access size no `int` shift can give (31 and up, undefined in the C) has no width (row
//!   441).
//! - `acpi_attach_common` with no DSDT prints " !DSDT" and parses nothing (the C dereferences
//!   NULL, row 437).
//! - The `#ifdef __arm64__` (`ECTC`, `acpisectwo`) and `#if defined(__amd64__) ||
//!   defined(__i386__)` (`_PRT`, `acpiprt`) walks are chosen by the machine's
//!   `ACPI_SECTWO`/`ACPI_PRT` constants, not by `cfg(target_arch)`.
//! - `SUSPEND` paths of `subr_suspend.c`, which is not ported, are reported where reached:
//!   `sleep_state` (`acpi_sleep_task`, the power button set to suspend) and
//!   `device_register_wakeup` (`acpi_attach_common` when a device can wake the machine);
//!   `resuming()` is false. The S3 machinery (`acpi_x86.c`, the wakeup code) is amd64's.
//! - `sc_note`, `sc_ac`, `sc_bat`, `sc_sbs` wait for `acpi_apm.c`, `acpiac.c`, `acpibat.c`
//!   and `acpisbs.c` (`acpivar.rs`): `acpi_attach_common`'s walk of `alldevs` that fills the
//!   three lists, `acpi_batcount` and `acpi_apminfo` come with them. `acpi_record_event`
//!   returns 1 while `SCFLAG_OPEN` is never set (no `acpiopen`); its `knote_locked` is
//!   reported.
//! - The interpreter runs under `acpilk` alone, on the way down too. There the lock is asked for with
//!   [`acpi_lock_or_down`], which takes no for an answer: the lock is this thread's own (a panic or ddb
//!   inside a method), or who has it did not let it go within the one second that the whole way down
//!   waits ([`LAST_WAIT`]). Without it a PCI function goes to the state it has, with no `_PSx`, and
//!   `acpi_powerdown` leaves out `_PTS`, `_GTS` and `acpi_enable_wakegpes`: the machine goes off, but
//!   what wakes it from S5 (a lid, a network card) is not armed. No arm64 code calls either; amd64's
//!   `boot` does.
//! - `acpi_pciroots_attach` reserves no bus numbers (`extent_alloc_region` on `pba_busex`)
//!   and reports it, as in LZ (U430); only amd64's mainbus calls it.
//! - `aml_intlen` stays 64: `acpi.c` at the pin never sets it to 32 for a revision-1 DSDT.
//! - `vmstat -m` counts acpi0's tables in `M_DEVBUF`, as the C (`acpi.c:1451`), but in two
//!   blocks per table where the C makes one (`malloc(sizeof(*entry) + len, M_DEVBUF,
//!   M_NOWAIT)`): the [`AcpiQ`] record and the table's bytes (`acpivar.rs`, its module
//!   docs). So for them the row's `InUse` and `Requests` are twice the C's, and its
//!   `MemUse` differs too: the record and the bytes are rounded to their own buckets, where
//!   the C rounds `sizeof(*entry) + len` to one. Either failing is the C's failed `malloc`:
//!   no entry, no id, the other block freed.
//! - A wake device (`acpi_foundprw`) is one `M_DEVBUF` block here, the [`AcpiWakeq`]
//!   record, where the C makes two (`acpi.c:2455`, the record, and `:2459`, the `struct
//!   aml_value` `aml_evalnode` copies `_PRW`'s package into): `q_wakepkg` is the
//!   interpreter's counted handle, and the package is counted wherever the interpreter
//!   allocates it. So `M_DEVBUF`'s `InUse` and `Requests` have one block less per wake
//!   device than the C's. The record is still allocated before `_PRW` is evaluated, as the
//!   C, so a failed `M_NOWAIT` skips the evaluation as it does there.
//!
//! ## Redesign
//! - acpi0's softc is [`AcpiSoftc`] (`acpivar.rs`), leaked by its attachment and published
//!   in [`ACPI_SOFTC`] (the C's `acpi_softc`) before anything reads it; part B's temporary
//!   statics (the tables, the FACS, the wakeup flag, the poll timeout) are its members.
//! - `sc_lck` is [`ACPI_LCK`], a `static` (acpi0 is the machine's only one), and every
//!   evaluation holds it: the interpreter's values and namespace are cells of it, opened by
//!   the [`AmlLock`] witness every interpreter function takes, and so are acpi0's table and
//!   wakeup lists and its GPE handlers. In the C only the acpi thread takes it and every
//!   other evaluator relies on the kernel lock (`OPENBSD_BUGS` row 424). An entry
//!   point (`acpi_attach_common`, the thread, a child's evaluation) takes it once;
//!   `config_found` runs with it released (the witness's `unlocked`), so a child's attach
//!   may evaluate, and the namespace walks re-read the tree after each callback.
//! - The firmware's tables are copied once out of a `Cacheable` mapping (`acpi_map`, a
//!   typed window given back after the copy) into an `M_DEVBUF` `MArray` kept for good
//!   (`MArray::leak`, N7.11b; LZ's copy was a `Vec` of the global allocator, `M_TEMP`); the
//!   header and the RSDP are read from their mappings into a buffer on the stack, and the
//!   checksum and the signature checks read the table's mapping, before the copy, as the
//!   C's casts of `handle.va`; the RSDP, the headers and the FADT are read through
//!   `sysdefs::abi_pod!` layouts
//!   (`hal::user::pod_from_bytes`), the XSDT's or the RSDT's entries as little-endian
//!   words of 8 or 4 bytes (`sdt_entries`). No pointer into firmware memory is kept but the
//!   FACS's window, which the firmware writes.
//! - N10.2: the mappings are here, one for every machine (`arch/arm64/arm64/acpi_machdep.c`'s;
//!   amd64's `acpi_machdep.c` has the same four functions). `acpi_map` is
//!   [`km::map_device`] with [`DevCache::Cacheable`] (the C's `km_alloc` and
//!   `pmap_kenter_pa` of normal memory), a typed [`Mmio`] window the caller copies the
//!   table out of and gives back (`acpi_unmap` is [`km::unmap_device`]); a managed frame is
//!   refused, as `map_device` refuses every one (on arm64 the firmware's tables lie in memory
//!   uvm never manages; amd64's `acpi_pa_ok` answers first, N10.4.5). The handle (`struct
//!   acpi_mem_map`) is the window itself.
//!   `acpi_bus_space_map` answers the mapping of the kernel's device memory
//!   ([`DevCache::Device`], what `bus_space_map` on acpi0's memory tag gives),
//!   `acpi_bus_space_unmap` takes it back: no tag, no handle. It is the memory space only:
//!   the I/O space is the machine's `AcpiPorts`. Like every
//!   kernel `map_device`, a mapping takes whole pages of the device window that the unmap
//!   does not give back until the window is spent (LZ's vmmap deviation of
//!   `bus_space_map`, `dev/pci/pci.rs`'s deviations).
//! - `acpi_attach_common` publishes acpi0, takes the lock, and runs its first half,
//!   `acpi_attach_tables` (the tables through acpi0's "wakeup devices" line), which takes
//!   any softc, published or not: the host tests drive it and compare acpi0's lines with
//!   the C's byte for byte. The second half (the timer, the children, the thread) follows
//!   it unchanged.
//! - `struct acpi_attach_args`' strings are slices and [`AcpiId`]s; a child's range is a
//!   space and an address, mapped by [`AcpiAttachArgs::map`] (`acpivar.rs`). `acpi_print`,
//!   `acpi_noprint` and `acpi_submatch` read the [`Acpi`] bus's typed arguments.
//! - The PCI lists (`acpi_pcidevs`, `acpi_pcirootdevs`), acpi0's tables (`sc_tables`) and
//!   its wakeup devices (`sc_wakedevs`) are `hal` `List`s of leaked `M_DEVBUF` records
//!   under the interpreter's lock, as the C's `TAILQ`s and `SIMPLEQ`s (N7.11b; `Vec`s and a
//!   `VecDeque` of the global allocator, `M_TEMP`, before); a record is built whole before
//!   it is shared, and a wakeup record's `q_enabled` is an atomic, the one member changed in
//!   place. The walks that release the lock around a child's attach step with `next`, as
//!   the C's `SIMPLEQ_FOREACH`, O(1) a step. `acpi_pci_notify`'s argument is the record's
//!   handle.
//! - `struct gpe_block`'s handler is a [`GpeHandler`] (a function and the C's `void *`, the
//!   method's node or a driver's counted handle) in a cell of the lock; its `active` and
//!   `flags`, which the SCI reads and writes, are atomics.
//! - A GPIO event keeps its controller's `struct acpi_gpio` (read once, when the event is
//!   established), so its interrupt handler reads no namespace: the C reads `node->gpio` in
//!   the interrupt, which here would need the interpreter's lock.
//! - The queued work is [`AcpiTask`], data naming the handler (`acpi_gpe_task`,
//!   `acpi_pbtn_task`, ...), where the C queues a function and its `void *`; a driver's own
//!   handler is [`AcpiTask::Node`] (N7.14c, acpige(4)), the function with its device's
//!   namespace node, the `sc_devnode` the C's handler reads from the softc it is given, and
//!   the C's integer, so `acpi.c` never names a driver. The queue is
//!   the C's again (the user's F2: `acpiwqpl` is a row of `vmstat -m`, as OpenBSD's): an
//!   [`AcpiTaskq`] per task from [`ACPIWQPOOL`] (`IPL_BIO`, `PR_NOWAIT`, low-water mark 16),
//!   owned by [`ACPI_TASKQ`], a `SIMPLEQ` (`OwnedSlist`: tail insert and head removal O(1))
//!   inside a mutex at `IPL_BIO`, where the C raises `splbio` and leans on the kernel lock.
//!   LZ's `VecDeque` grew from the global allocator inside an interrupt. The item is padded
//!   to the C's 32 bytes, so `vmstat -m`'s `acpiwqpl` row equals OpenBSD's.
//! - The acpi thread is a kernel thread made by `kthread_create_deferred`'s kernel side
//!   with a counted [`AcpiThread`]; it holds the witness and lets it go while it sleeps, as
//!   the C holds `sc_lck` and drops it around its `tsleep`. The C closes the window between
//!   reading `sc_threadwaiting` and sleeping with `splbio` and the kernel lock, which the
//!   SCI's `acpi_wakeup` also holds; here the thread is on the channel's sleep queue
//!   (`sleep_setup`) before it reads the flag, so a wakeup after the read finds it there
//!   (`acpi_thread_wait`, as `sensor_quiesce`).
//! - `acpi_sleep_pm` keeps interrupts off with a guard held to its end: the C leaves them
//!   off for its caller, and its only caller here (`acpi_powerdown`) never returns.
//! - Cost against the C, the task queue: `acpi_addtask` takes the pool and one mutex pair
//!   at `IPL_BIO` (the C's `splbio` pair), `acpi_dotask` one mutex pair and gives the item
//!   back, `acpi_wakeup` stores the flag and wakes, as the C's; the thread's wait takes no
//!   `spl` pair (the C's `splbio` around it) and lets the witness go once for the whole
//!   wait, not per `tsleep`.
//! - Cost against the C: one `acpilk` pair per evaluation from outside the acpi thread
//!   (attach, a child), a namespace lookup per node a walk visits (the slab, O(1)); a
//!   table's mapping takes device-window pages (`km::map_device`) that the kernel never
//!   reuses (two mappings per table, as the C's two `acpi_map`s); the DSDT goes to the head
//!   of the table list in O(1) (`insert_head`); two `malloc(9)` calls per table where the C
//!   makes one (the deviations). Boot and events only.

use alloc::format;
use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_BIO, IPL_WAKEUP, splhigh, splraise};
use hal::cpu::{intr_disable, ncpus};
use hal::dev::mmio::{DevCache, Mmio, RegBlock, Untyped};
use hal::dev::regs::BusRegs;
use hal::ds::list::{List, ListEntry};
use hal::ds::owned::OwnedSlist;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::{AnyArc, BoxPool, PR_NOWAIT};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Guarded, RawRwlock, WriteWitness};
use hal::sync::sleep::{INFSLP, PWAIT, sleep_finish, sleep_setup, wakeup};
use hal::user::pod_from_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;
use sysdefs::proc::reboot::RB_POWERDOWN;

use super::acpidev::{STA_BATTERY, STA_DEV_OK, STA_ENABLED, STA_PRESENT, STA_SHOW_UI};
use super::acpireg::{
    ACPI_DEV_ECD, ACPI_DEV_MOUSE, ACPI_DEV_PCIB, ACPI_DEV_PCIEB, ACPI_DEV_SBD, ACPI_DEV_SBS,
    ACPI_OPREG_GPIO, ACPI_OPREG_GSB, ACPI_PM1_ALL_STS, ACPI_PM1_PWRBTN_EN, ACPI_PM1_PWRBTN_STS,
    ACPI_PM1_RTC_EN, ACPI_PM1_RTC_STS, ACPI_PM1_SCI_EN, ACPI_PM1_SLP_EN, ACPI_PM1_SLP_TYPX_MASK,
    ACPI_PM1_SLPBTN_EN, ACPI_PM1_SLPBTN_STS, ACPI_PM1_WAK_STS, ACPI_PM2_ARB_DIS, ACPI_STATE_D0,
    ACPI_STATE_S0, ACPI_STATE_S3, ACPI_STATE_S4, ACPI_STATE_S5, AcpiFadt, AcpiGas, AcpiRsdp,
    AcpiRsdp1, AcpiSpcr, AcpiTableHeader, FADT_HW_REDUCED_ACPI, FADT_POWER_S0_IDLE_CAPABLE,
    FADT_PWR_BUTTON, FADT_RESET_REG_SUP, FADT_SIG, FADT_SLP_BUTTON, GAS_EMBEDDED,
    GAS_PCI_CFG_SPACE, GAS_SYSTEM_IOSPACE, GAS_SYSTEM_MEMORY, SPCR_SIG, SSDT_SIG, acpi_adr_pcidev,
    acpi_adr_pcifun, acpi_pci_bus, acpi_pci_dev, acpi_pci_fn, acpi_pci_reg, acpi_pci_seg,
    acpi_pm1_slp_typx,
};
use super::acpivar::{
    ACPI_IOREAD, ACPI_IOWRITE, ACPIREG_GPE_EN, ACPIREG_GPE_STS, ACPIREG_GPE0_EN, ACPIREG_GPE0_STS,
    ACPIREG_GPE1_EN, ACPIREG_GPE1_STS, ACPIREG_MAXREG, ACPIREG_PM1_CNT, ACPIREG_PM1_EN,
    ACPIREG_PM1_STS, ACPIREG_PM1A_CNT, ACPIREG_PM1A_EN, ACPIREG_PM1A_STS, ACPIREG_PM1B_CNT,
    ACPIREG_PM1B_EN, ACPIREG_PM1B_STS, ACPIREG_PM2_CNT, ACPIREG_SMICMD, AcpiAttachArgs, AcpiId,
    AcpiPm, AcpiQ, AcpiQList, AcpiRegMap, AcpiSleeptype, AcpiSoftc, AcpiSpace, AcpiTaskq,
    AcpiTaskqList, AcpiThread, AcpiWakeq, GPE_EDGE, GPE_LEVEL, GpeArg, GpeBlock, GpeHandler,
    SCFLAG_OPEN, WAKEGPE_GPIO, WAKEGPE_NONE, WAKEGPE_PWRBTN, WAKEGPE_RTC, WAKEGPE_SLPBTN,
};
use super::amltypes::{
    AML_OBJTYPE_BUFFER, AML_OBJTYPE_DEVICE, AML_OBJTYPE_INTEGER, AML_OBJTYPE_NAMEREF,
    AML_OBJTYPE_OBJREF, AML_OBJTYPE_PACKAGE, AML_OBJTYPE_POWERRSRC, AML_OBJTYPE_PROCESSOR,
    AML_OBJTYPE_STRING, AML_OBJTYPE_THERMZONE, AcpiGpio, AcpiPci, AcpiPciList, AmlValue,
    AmlValueRef, NodeId,
};
use super::dsdt::{
    AML_BUSY, AML_WALK_PRE, AcpiResource, LR_DWORD, LR_EXTIRQ, LR_EXTIRQ_MODE, LR_EXTIRQ_POLARITY,
    LR_EXTIRQ_SHR, LR_GPIO, LR_GPIO_INT, LR_GPIO_LEVEL, LR_GPIO_MODE, LR_MEM24, LR_MEM32,
    LR_MEM32FIXED, LR_QWORD, LR_TYPE_IO, LR_TYPE_MEMORY, LR_WORD, SR_FIXEDPORT, SR_IOPORT, SR_IRQ,
    SR_IRQ_MODE, SR_IRQ_POLARITY, SR_IRQ_SHR, acpi_parse_aml, acpi_poll_notify_task,
    aml_create_defaultobjects, aml_crslen, aml_crstype, aml_eisaid, aml_evalhid, aml_evalinteger,
    aml_evalname, aml_evalnode, aml_find_node, aml_getname, aml_node, aml_node_mut,
    aml_node_setval, aml_nodevalue, aml_notify_dev, aml_notify_task, aml_parent,
    aml_parse_resource, aml_postparse, aml_register_notify, aml_root, aml_searchname,
    aml_searchrel, aml_val2int, aml_walknodes, cstr,
};
use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf, unported};
use crate::base::reboot::{BOOTHOWTO, COLD, LAST_WAIT};
use crate::base::sysctl::PWR_ACTION;
use crate::dev::autoconf::{Print, config_found, config_found_sm};
use crate::dev::device::{Aux, DevRef, M_DEVBUF, Match, QUIET, UNCONF, UnitTable};
use crate::dev::machine::acpi_machdep::{
    ACPI_PRT, ACPI_SECTWO, AcpiPorts, acpi_attach_machdep, acpi_iommu_device_map, acpi_pa_ok,
    acpi_proc_id_known,
};
pub use crate::dev::machine::acpipci::pci_lookup_segment;
use crate::dev::machine::cpu::CPU_SUSPENDED;
use crate::dev::pci::pci::{PCI_DOPM, pci_get_capability, pci_get_powerstate};
use crate::dev::pci::pcidevs::PCI_VENDOR_INVALID;
use crate::dev::pci::pcireg::{
    PCI_CAP_PWRMGMT, PCI_CLASS_BRIDGE, PCI_CLASS_REG, PCI_ID_REG, PCI_PMCSR, PCI_PMCSR_STATE_D0,
    PCI_PMCSR_STATE_D3, PCI_SUBCLASS_BRIDGE_PCI, pci_class, pci_subclass, pci_vendor,
};
use crate::dev::pci::pcivar::{PciArgs, PciBusArgs, PciChipset, Pcireg, Pcitag};
use crate::dev::pci::ppbreg::{PPB_REG_BUSINFO, ppb_businfo_secondary};
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::dev::pio;
use crate::proc::ProcGlue;
use crate::proc::thread;
use crate::sched::sched_peg_curproc;
use crate::time::clock::delay;
use crate::vm::km;

/// `printf(...)`, as the C's.
macro_rules! kprintf {
    ($($arg:tt)*) => {
        printf(format_args!($($arg)*))
    };
}

/// `ACPIEN_RETRIES`: how many times `acpi_enable` reads PM1 waiting for `SCI_EN`.
const ACPIEN_RETRIES: i32 = 15;

/// `APM_NORMAL_RESUME` (`<machine/apmvar.h>`): the event `acpi_record_event` reports
/// after a resume.
pub const APM_NORMAL_RESUME: u32 = 0x0003;
/// `APM_POWER_CHANGE` (`<machine/apmvar.h>`): the A/C or battery status may have changed.
pub const APM_POWER_CHANGE: u32 = 0x0006;

/// `SLEEP_SUSPEND` (`<sys/device.h>`): the sleep `acpi_sleep_task` asks for.
const SLEEP_SUSPEND: i32 = 1;

/// The UUID of `_DSD` device properties, daffd814-6eba-4d8c-8a91-bc9bbf4aa301.
const DSD_PROP_GUID: [u8; 16] = [
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
];

/// `sbtn_pnp[]`: the Synaptics devices with a 'top button area' (from Linux's list, which
/// Synaptics supplies). Clickpads with these PNP ids get a wscons mouse type of their own,
/// which defines trackpad regions that emulate mouse buttons.
static SBTN_PNP: [&str; 33] = [
    "LEN0017", "LEN0018", "LEN0019", "LEN0023", "LEN002A", "LEN002B", "LEN002C", "LEN002D",
    "LEN002E", "LEN0033", "LEN0034", "LEN0035", "LEN0036", "LEN0037", "LEN0038", "LEN0039",
    "LEN0041", "LEN0042", "LEN0045", "LEN0047", "LEN0049", "LEN2000", "LEN2001", "LEN2002",
    "LEN2003", "LEN2004", "LEN2005", "LEN2006", "LEN2007", "LEN2008", "LEN2009", "LEN200A",
    "LEN200B",
];

/// `acpi_skip_hids[]`: devices for which we don't want to attach a driver.
static ACPI_SKIP_HIDS: [&str; 13] = [
    "INT0800", // Intel 82802Firmware Hub Device
    "PNP0000", // 8259-compatible Programmable Interrupt Controller
    "PNP0001", // EISA Interrupt Controller
    "PNP0100", // PC-class System Timer
    "PNP0103", // HPET System Timer
    "PNP0200", // PC-class DMA Controller
    "PNP0201", // EISA DMA Controller
    "PNP0800", // Microsoft Sound System Compatible Device
    "PNP0C01", // System Board
    "PNP0C02", // PNP Motherboard Resources
    "PNP0C04", // x87-compatible Floating Point Processing Unit
    "PNP0C09", // Embedded Controller Device
    "PNP0C0F", // PCI Interrupt Link Device
];

/// `acpi_isa_hids[]`: ISA devices for which we attach a driver later.
static ACPI_ISA_HIDS: [&str; 3] = [
    "PNP0400", // Standard LPT Parallel Port
    "PNP0401", // ECP Parallel Port
    "PNP0700", // PC-class Floppy Disk Controller
];

/// `acpi_quiet_hids[]`: overly abundant devices to avoid printing details for.
static ACPI_QUIET_HIDS: [&str; 1] = ["ACPI0007"];

/// The holder's proof of [`ACPI_LCK`]: what every function of the interpreter takes.
pub type AmlLock = WriteWitness<'static>;

/// What the acpi thread runs for an interrupt, a notification or a timeout (`struct
/// acpi_taskq`'s handler and arguments), as data; [`acpi_runtask`] runs it.
pub enum AcpiTask {
    /// `aml_notify_task(node, value)`: the notify handlers registered on `node`.
    Notify(NodeId, i32),
    /// `acpi_poll_notify_task(NULL, 0)`: every handler registered to be polled.
    PollNotify,
    /// `acpi_gpe_task(NULL, gpe)`: the handler of an event the SCI saw.
    Gpe(i32),
    /// `acpi_pbtn_task(sc, 0)`: the power button.
    PowerButton,
    /// `acpi_sbtn_task(sc, 0)`: the sleep button.
    SleepButton,
    /// `acpi_sleep_task(sc, sleepmode)`.
    Sleep(i32),
    /// `acpi_gpio_event_task(ev, pin)`: a GPIO-signalled event.
    GpioEvent(MArc<AcpiGpioEvent>, i32),
    /// `handler(arg0, arg1)` of a driver (`acpige_event_task(sc, irq)`): the function, its
    /// device's node (what the handler reads of the softc it is given as `arg0`) and
    /// `arg1`. With the link it fills the C's 32-byte item (`acpivar.rs`'s size check).
    Node(AcpiNodeTask, NodeId, i32),
}

/// A driver's task for the acpi thread ([`AcpiTask::Node`]): run under the interpreter's
/// lock with its device's node and its integer argument.
pub type AcpiNodeTask = fn(&mut AmlLock, NodeId, i32);

/// `struct acpi_gpio_event`: an event a GPIO pin signals (`_AEI`), with its controller.
pub struct AcpiGpioEvent {
    /// `node`: the device whose `_AEI` names the event.
    node: NodeId,
    /// `node->gpio`, read when the event was established (the module docs).
    gpio: Option<&'static dyn AcpiGpio>,
    /// `tflags`.
    tflags: u16,
    /// `pin`.
    pin: u16,
}

/// `sc_lck` (`"acpilk"`): the lock of the AML interpreter's values and namespace, and of
/// acpi0's lists.
pub static ACPI_LCK: RawRwlock = RawRwlock::new("acpilk");

/// `acpi_softc`: acpi0, once it attached.
pub static ACPI_SOFTC: OnceStatic<&'static AcpiSoftc> = OnceStatic::new();

/// `acpi_cd`'s units (`cd_devs`, `cd_ndevs`): the machine's attachment of acpi(4) numbers
/// from them (arm64's `AcpiFdtDriver`).
pub static ACPI_CD_UNITS: UnitTable = UnitTable::new();

/// `acpi_poll_enabled`: the fixed events are polled (no SCI); the `ACPIDEV_POLL` devices
/// then ride on that poll instead of `sc_dev_timeout`.
pub static ACPI_POLL_ENABLED: AtomicI32 = AtomicI32::new(0);
/// `acpi_hasprocfvs`: a processor has `_PSS` frequencies (`acpicpu.c` sets it).
pub static ACPI_HASPROCFVS: AtomicI32 = AtomicI32::new(0);
/// `acpi_haspci`: ACPI found the PCI host bridges (`acpipci.c` sets it), so mainbus leaves
/// `pci0` to `acpipci_attach_busses`.
pub static ACPI_HASPCI: AtomicI32 = AtomicI32::new(0);
/// `acpi_legacy_free`: the machine has no legacy ISA devices.
pub static ACPI_LEGACY_FREE: AtomicI32 = AtomicI32::new(0);
/// `acpi_enabled`: acpi0 took the hardware over (`acpi_attach_common`).
pub static ACPI_ENABLED: AtomicI32 = AtomicI32::new(0);
/// `mouse_has_softbtn`: the touchpad is a Synaptics clickpad with a top button area.
pub static MOUSE_HAS_SOFTBTN: AtomicI32 = AtomicI32::new(0);
/// `acpi_force_bm`: or'ed into PM1 control on resume.
pub static ACPI_FORCE_BM: AtomicU32 = AtomicU32::new(0);
/// `acpi_evindex`: the index of the last event `acpi_record_event` composed.
pub static ACPI_EVINDEX: AtomicI32 = AtomicI32::new(0);

/// `acpiwqpool` (`"acpiwqpl"`): the queued tasks' pool, made by `acpi_attach_common`.
pub static ACPIWQPOOL: BoxPool<AcpiTaskq> = BoxPool::new();

/// `acpi_taskq`: the tasks queued for the acpi thread, the first queued first. Interrupts
/// add to it (the SCI, a GPIO event): a mutex at `IPL_BIO`, the C's `splbio`.
static ACPI_TASKQ: Mutexed<OwnedSlist<AcpiTaskqList>> = Mutexed::new(IPL_BIO, OwnedSlist::new());

/// `acpi_pcidevs`: the PCI devices the namespace describes (`acpi_getpci`), their leaked
/// `M_DEVBUF` records linked through `next`.
static ACPI_PCIDEVS: Guarded<List<AcpiPciList>> = Guarded::new_static(&ACPI_LCK, List::new());
/// `acpi_pcirootdevs`: the PCI host bridges, the same way.
static ACPI_PCIROOTDEVS: Guarded<List<AcpiPciList>> = Guarded::new_static(&ACPI_LCK, List::new());

/// `tblid` (`acpi_maptable`'s): the id of the last table copied.
static TBLID: AtomicI32 = AtomicI32::new(0);

/// `nacpicpus`: the `acpicpu` children `acpi_add_device` made.
static NACPICPUS: AtomicI32 = AtomicI32::new(0);

/// `save_led_state`: the last state `acpi_indicator` set.
static SAVE_LED_STATE: AtomicI32 = AtomicI32::new(-1);

sysdefs::abi_pod!(AcpiRsdp1 {
    signature: [u8; 8],
    checksum: u8,
    oemid: [u8; 6],
    revision: u8,
    rsdt: u32,
});
sysdefs::abi_pod!(AcpiRsdp {
    rsdp1: AcpiRsdp1,
    rsdp_length: u32,
    rsdp_xsdt: u64,
    rsdp_extchecksum: u8,
    rsdp_reserved: [u8; 3],
});
sysdefs::abi_pod!(AcpiTableHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oemid: [u8; 6],
    oemtableid: [u8; 8],
    oemrevision: u32,
    aslcompilerid: [u8; 4],
    aslcompilerrevision: u32,
});
sysdefs::abi_pod!(AcpiGas {
    address_space_id: u8,
    register_bit_width: u8,
    register_bit_offset: u8,
    access_size: u8,
    address: u64,
});
sysdefs::abi_pod!(AcpiFadt {
    hdr: AcpiTableHeader,
    firmware_ctl: u32,
    dsdt: u32,
    int_model: u8,
    pm_profile: u8,
    sci_int: u16,
    smi_cmd: u32,
    acpi_enable: u8,
    acpi_disable: u8,
    s4bios_req: u8,
    pstate_cnt: u8,
    pm1a_evt_blk: u32,
    pm1b_evt_blk: u32,
    pm1a_cnt_blk: u32,
    pm1b_cnt_blk: u32,
    pm2_cnt_blk: u32,
    pm_tmr_blk: u32,
    gpe0_blk: u32,
    gpe1_blk: u32,
    pm1_evt_len: u8,
    pm1_cnt_len: u8,
    pm2_cnt_len: u8,
    pm_tmr_len: u8,
    gpe0_blk_len: u8,
    gpe1_blk_len: u8,
    gpe1_base: u8,
    cst_cnt: u8,
    p_lvl2_lat: u16,
    p_lvl3_lat: u16,
    flush_size: u16,
    flush_stride: u16,
    duty_offset: u8,
    duty_width: u8,
    day_alrm: u8,
    mon_alrm: u8,
    century: u8,
    iapc_boot_arch: u16,
    reserved1: u8,
    flags: u32,
    reset_reg: AcpiGas,
    reset_value: u8,
    reserved2a: u8,
    reserved2b: u8,
    fadt_minor: u8,
    x_firmware_ctl: u64,
    x_dsdt: u64,
    x_pm1a_evt_blk: AcpiGas,
    x_pm1b_evt_blk: AcpiGas,
    x_pm1a_cnt_blk: AcpiGas,
    x_pm1b_cnt_blk: AcpiGas,
    x_pm2_cnt_blk: AcpiGas,
    x_pm_tmr_blk: AcpiGas,
    x_gpe0_blk: AcpiGas,
    x_gpe1_blk: AcpiGas,
    sleep_control_reg: AcpiGas,
    sleep_status_reg: AcpiGas,
});
sysdefs::abi_pod!(AcpiSpcr {
    hdr: AcpiTableHeader,
    interface_type: u8,
    reserved1: [u8; 3],
    base_address: AcpiGas,
    interrupt_type: u8,
    irq: u8,
    gsiv: u32,
    baud_rate: u8,
    parity: u8,
    stop_bits: u8,
    flow_control: u8,
    terminal_type: u8,
    reserved2: u8,
    pci_device_id: u16,
    pci_vendor_id: u16,
    pci_bus: u8,
    pci_device: u8,
    pci_function: u8,
    pci_flags: u32,
    pci_segment: u8,
    reserved3: u32,
});

/// `rw_enter_write(&sc->sc_lck)`: the witness an entry point of the interpreter takes.
pub fn acpi_lock() -> AmlLock {
    ACPI_LCK.write()
}

/// [`acpi_lock`], for what the way down of the machine asks too: there `None` when the lock is this
/// thread's already, or another's that keeps it past [`LAST_WAIT`].
pub fn acpi_lock_or_down() -> Option<AmlLock> {
    LAST_WAIT.take_or_wait(ACPI_LCK.status(), || ACPI_LCK.try_write(), acpi_lock)
}

/// `acpi_softc`, read: acpi0's softc, `None` before it attached.
pub fn acpi_softc() -> Option<&'static AcpiSoftc> {
    ACPI_SOFTC.get().copied()
}

/// Whether the SPCR `table` names system memory at `addr`.
fn spcr_names(table: &[u8], addr: u64) -> bool {
    if !table.starts_with(SPCR_SIG) {
        return false;
    }
    let Some(spcr) = pod_from_bytes::<AcpiSpcr>(table) else {
        return false;
    };
    let base = spcr.base_address;
    i32::from(base.address_space_id) == GAS_SYSTEM_MEMORY && base.address == addr
}

/// Whether an SPCR among acpi0's tables names the UART whose registers are in memory at `addr` as
/// the console: `pluart_acpi_is_console` and `com_acpi_is_console`.
pub fn acpi_spcr_names(addr: u64) -> bool {
    let Some(sc) = acpi_softc() else {
        return false;
    };
    let w = acpi_lock();
    sc.sc_tables
        .get(&w)
        .iter()
        .any(|q| spcr_names(q.q_table, addr))
}

/// `DEVNAME(sc)`: acpi0's name.
fn devname(sc: &AcpiSoftc) -> &str {
    sc.xname()
}

/// The table header at the start of `t`, `None` for fewer bytes than a header.
fn table_header(t: &[u8]) -> Option<AcpiTableHeader> {
    pod_from_bytes::<AcpiTableHeader>(t)
}

/// The FADT `t` holds, zero-filled past a short table (`OPENBSD_BUGS` row 436).
fn fadt_of(t: &[u8]) -> Option<AcpiFadt> {
    let mut b = [0u8; size_of::<AcpiFadt>()];
    let n = t.len().min(b.len());
    b[..n].copy_from_slice(&t[..n]);
    pod_from_bytes::<AcpiFadt>(&b)
}

/// `config_found(&sc->sc_dev, &aaa, print)`, with the interpreter's lock released for the
/// child's attach.
fn acpi_config_found(w: &mut AmlLock, sc: &AcpiSoftc, aaa: &AcpiAttachArgs, print: Print<'_>) {
    w.unlocked(|| {
        let _ = config_found(&sc.sc_dev, &Aux::Typed(aaa), Some(print));
    });
}

/// The value `v` refers to when it is an `ObjRef` (`v->v_objref.ref`), else `v`.
fn deref_objref(w: &AmlLock, v: AmlValueRef) -> AmlValueRef {
    if v.r#type(w) == AML_OBJTYPE_OBJREF
        && let Some(r) = v.v_objref(w).and_then(|o| o.r#ref)
    {
        return r;
    }
    v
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
    let Some(sc) = acpi_softc() else {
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
            let Ok(ports) = AcpiPorts::lend(address, len_u) else {
                printf(format_args!("{}: unable to map iospace\n", devname(sc)));
                return -1;
            };
            for reg in (0..len_u).step_by(step) {
                let Some(b) = chunk(buffer, reg, step) else {
                    continue;
                };
                let done = if iodir == ACPI_IOREAD {
                    ports.read(reg, step).map(|v| {
                        b.copy_from_slice(&v.to_le_bytes()[..step]);
                    })
                } else {
                    let mut v = [0; 4];
                    v[..step.min(4)].copy_from_slice(&b[..step.min(4)]);
                    ports.write(reg, step, u32::from_le_bytes(v))
                };
                if done.is_none() {
                    let what = if iodir == ACPI_IOREAD { "rdio" } else { "wrio" };
                    printf(format_args!(
                        "{}: {what}: invalid size {access_size}\n",
                        devname(sc)
                    ));
                    return -1;
                }
            }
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

            let pc = pci_lookup_segment(
                i32::from(acpi_pci_seg(address)),
                i32::from(acpi_pci_bus(address)),
            );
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

/// `acpi_inidev(node, sc)`: `aml_find_node`'s callback for `_INI`: runs it when the device
/// is present; nonzero stops the walk below a device that is neither present nor enabled.
fn acpi_inidev(w: &mut AmlLock, node: NodeId) -> i32 {
    // Per the ACPI spec 6.5.1, only run _INI when device is there or when there is no
    // _STA. We terminate the tree walk (with return 1) early if necessary.

    // Evaluate _STA to decide _INI fate and walk fate
    let parent = aml_parent(w, node);
    let sta = acpi_getsta(w, parent);

    // Evaluate _INI if we are present
    if sta & i64::from(STA_PRESENT) != 0 {
        let _ = aml_evalnode(w, Some(node), &[]);
    }

    // If we are functioning, we walk/search our children
    if sta & i64::from(STA_DEV_OK) != 0 {
        return 0;
    }

    // If we are not enabled, or not present, terminate search
    if sta & i64::from(STA_PRESENT | STA_ENABLED) == 0 {
        return 1;
    }

    // Default just continue search
    0
}

/// `acpi_foundprt(node, sc)`: attaches `acpiprt` for a `_PRT` (PCI interrupt routing).
fn acpi_foundprt(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    // Evaluate _STA to decide _PRT fate and walk fate
    let parent = aml_parent(w, node);
    let sta = acpi_getsta(w, parent);
    if sta & i64::from(STA_PRESENT) != 0 {
        let mut aaa = AcpiAttachArgs::new();
        aaa.node = Some(node);
        aaa.name = Some(b"acpiprt");

        acpi_config_found(w, sc, &aaa, &acpi_print);
    }

    // If we are functioning, we walk/search our children
    if sta & i64::from(STA_DEV_OK) != 0 {
        return 0;
    }

    // If we are not enabled, or not present, terminate search
    if sta & i64::from(STA_PRESENT | STA_ENABLED) == 0 {
        return 1;
    }

    // Default just continue search
    0
}

/// `acpi_getminbus(crsidx, crs, &bbn)`: a host bridge's first bus number, from the bus
/// range of its `_CRS`; -1 for an invalid range.
fn acpi_getminbus(_crsidx: i32, crs: &AcpiResource<'_>, bbn: &mut i32) -> i32 {
    let typ = aml_crstype(crs);

    // Check for embedded bus number
    if typ == LR_WORD && crs.lr_word_type() == 2 {
        // If _MIN > _MAX, the resource is considered to be invalid.
        if crs.lr_word__min() > crs.lr_word__max() {
            return -1;
        }
        *bbn = i32::from(crs.lr_word__min());
    }
    0
}

/// `acpi_matchcls(aaa, class, subclass, interface)`: the device's `_CLS` is that PCI
/// class code.
pub fn acpi_matchcls(
    w: &mut AmlLock,
    aaa: &AcpiAttachArgs,
    class: i64,
    subclass: i64,
    interface: i64,
) -> i32 {
    if aaa.dev.is_none() || aaa.node.is_none() {
        return 0;
    }

    let Ok(res) = aml_evalname(w, aaa.node, b"_CLS", &[]) else {
        return 0;
    };

    if res.r#type(w) != AML_OBJTYPE_PACKAGE || res.length(w) != 3 {
        return 0;
    }
    let int = |i: usize| {
        res.v_package(w, i)
            .filter(|v| v.r#type(w) == AML_OBJTYPE_INTEGER)
            .map(|v| v.v_integer(w))
    };
    let (Some(c), Some(s), Some(i)) = (int(0), int(1), int(2)) else {
        return 0;
    };

    i32::from(c == class && s == subclass && i == interface)
}

/// `_acpi_matchhids(hid, hids)`: `hid` is one of `hids`.
pub fn _acpi_matchhids(hid: &[u8], hids: &[&str]) -> i32 {
    i32::from(hids.iter().any(|h| h.as_bytes() == hid))
}

/// `acpi_matchhids(aa, hids, driver)`: 2 when the device's `_HID` is one of `hids`, 1 when
/// its `_CID` is, else 0.
pub fn acpi_matchhids(aa: &AcpiAttachArgs, hids: &[&str], _driver: &str) -> i32 {
    let (Some(dev), Some(_)) = (aa.dev, aa.node) else {
        return 0;
    };

    if _acpi_matchhids(dev.as_bytes(), hids) != 0 {
        return 2;
    }
    if let Some(cdev) = aa.cdev
        && _acpi_matchhids(cdev.as_bytes(), hids) != 0
    {
        return 1;
    }

    0
}

/// `acpi_getsta(sc, node)`: the device's `_STA`, or everything present and working when it
/// has none.
pub fn acpi_getsta(w: &mut AmlLock, node: Option<NodeId>) -> i64 {
    aml_evalinteger(w, node, b"_STA", &[]).unwrap_or(i64::from(
        STA_PRESENT | STA_ENABLED | STA_SHOW_UI | STA_DEV_OK | STA_BATTERY,
    ))
}

/// The properties package of a `_DSD` result `dsd` whose UUID is `guid`.
fn dsd_properties(w: &AmlLock, dsd: &AmlValue, guid: &[u8; 16]) -> Option<AmlValueRef> {
    if dsd.r#type(w) != AML_OBJTYPE_PACKAGE || dsd.length(w) != 2 {
        return None;
    }
    let uuid = dsd.v_package(w, 0)?;
    let props = dsd.v_package(w, 1)?;
    if uuid.r#type(w) != AML_OBJTYPE_BUFFER || props.r#type(w) != AML_OBJTYPE_PACKAGE {
        return None;
    }

    // Check UUID.
    if uuid.length(w) as usize != guid.len() || uuid.bytes(w) != &guid[..] {
        return None;
    }
    Some(props)
}

/// The value of property `prop` in a `_DSD` properties package, an `ObjRef` followed: the
/// first entry of that name whose value is of a type in `want` (the C's loop goes on past an
/// entry of another type).
fn dsd_property(w: &AmlLock, props: &AmlValue, prop: &[u8], want: &[i32]) -> Option<AmlValueRef> {
    // Check properties.
    for i in 0..props.length(w).max(0) as usize {
        let Some(res) = props.v_package(w, i) else {
            continue;
        };
        let Some(name) = res.v_package(w, 0) else {
            continue;
        };
        if res.r#type(w) != AML_OBJTYPE_PACKAGE
            || res.length(w) != 2
            || name.r#type(w) != AML_OBJTYPE_STRING
            || name.v_string(w) != cstr(prop)
        {
            continue;
        }
        if let Some(val) = res.v_package(w, 1).map(|v| deref_objref(w, v))
            && want.contains(&val.r#type(w))
        {
            return Some(val);
        }
    }
    None
}

/// `acpi_storaged3enable(sc, node)`: the device's `_DSD` sets `StorageD3Enable`.
pub fn acpi_storaged3enable(w: &mut AmlLock, node: NodeId) -> i32 {
    // 5025030f-842f-4ab4-a561-99a5189762d0
    const PROP_GUID: [u8; 16] = [
        0x0f, 0x03, 0x25, 0x50, 0x2f, 0x84, 0xb4, 0x4a, 0xa5, 0x61, 0x99, 0xa5, 0x18, 0x97, 0x62,
        0xd0,
    ];

    let Ok(dsd) = aml_evalname(w, Some(node), b"_DSD", &[]) else {
        return 0;
    };
    let Some(props) = dsd_properties(w, &dsd, &PROP_GUID) else {
        return 0;
    };
    dsd_property(w, &props, b"StorageD3Enable", &[AML_OBJTYPE_INTEGER])
        .map_or(0, |val| val.v_integer(w) as i32)
}

/// An integer method's value, or -1 when there is none (`_S0W`, `_S3D`, ...).
fn eval_or_minus1(w: &mut AmlLock, node: NodeId, name: &[u8]) -> i32 {
    aml_evalinteger(w, Some(node), name, &[]).map_or(-1, |v| v as i32)
}

/// A leaked `struct acpi_pci` (`malloc(sizeof(*pci), M_DEVBUF, M_WAITOK|M_ZERO)`), built
/// whole before it is shared (never freed, as in C).
fn acpi_pci_leak(pci: AcpiPci) -> &'static AcpiPci {
    let Some(pci) = MBox::new(M_DEVBUF, M_WAITOK, pci) else {
        kpanic(format_args!("acpi_pci: out of memory"));
    };
    MBox::leak(pci)
}

/// `acpi_getpci(node, sc)`: maps an ACPI device node to PCI: host bridges go to
/// `acpi_pcirootdevs`, devices with an `_ADR` below one to `acpi_pcidevs`; nonzero stops the
/// walk below a device without PCI children.
fn acpi_getpci(w: &mut AmlLock, node: NodeId) -> i32 {
    let pcihid: [&str; 3] = [ACPI_DEV_PCIB, ACPI_DEV_PCIEB, "HWP0002"];

    let sta = acpi_getsta(w, Some(node));
    if sta & i64::from(STA_PRESENT) == 0 {
        return 0;
    }

    if aml_nodevalue(w, node).is_none_or(|v| v.r#type(w) != AML_OBJTYPE_DEVICE) {
        return 0;
    }
    if let Ok(res) = aml_evalhid(w, node) {
        // Check if this is a PCI Root node
        if _acpi_matchhids(&res.v_string(w), &pcihid) != 0 {
            let mut bus = -1;
            let seg = aml_evalinteger(w, Some(node), b"_SEG", &[]).map_or(0, |v| v as i32);
            if let Ok(crs) = aml_evalname(w, Some(node), b"_CRS", &[]) {
                aml_parse_resource(w, &crs, &mut |i, r| acpi_getminbus(i, r, &mut bus));
            }
            if let Ok(val) = aml_evalinteger(w, Some(node), b"_BBN", &[])
                && bus == -1
            {
                bus = val as i32;
            }
            // The host bridge's record names no node (the C leaves `pci->node` NULL).
            let pci = acpi_pci_leak(AcpiPci {
                next: ListEntry::new(),
                node: None,
                device: OnceStatic::new(),
                sub: bus,
                seg,
                bus,
                dev: 0,
                fun: 0,
                s0w: 0,
                s3d: 0,
                s3w: 0,
                s4d: 0,
                s4w: 0,
                d3cold: 0,
            });
            if let Some(n) = aml_node_mut(w, node) {
                n.pci = Some(pci);
            }
            ACPI_PCIROOTDEVS.get_mut(w).insert_tail(pci);
        }
        return 0;
    }

    // If parent is not PCI, or device does not have _ADR, return
    let Some(ppci) = aml_parent(w, node).and_then(|p| aml_node(w, p)?.pci) else {
        return 0;
    };
    let Ok(val) = aml_evalinteger(w, Some(node), b"_ADR", &[]) else {
        return 0;
    };

    let seg = ppci.seg;
    let bus = ppci.sub;
    let dev = i32::from(acpi_adr_pcidev(val as u64));
    let fun = i32::from(acpi_adr_pcifun(val as u64));

    // Collect device power state information.
    let s0w = eval_or_minus1(w, node, b"_S0W");
    let s3d = eval_or_minus1(w, node, b"_S3D");
    let s3w = eval_or_minus1(w, node, b"_S3W");
    let s4d = eval_or_minus1(w, node, b"_S4D");
    let s4w = eval_or_minus1(w, node, b"_S4W");
    let d3cold = acpi_storaged3enable(w, node);

    // Check if PCI device exists
    if dev > 0x1F || fun > 7 {
        return 1;
    }
    let pc = pci_lookup_segment(seg, bus);
    let tag = pc.make_tag(bus as u32, dev as u32, fun as u32);
    let reg = pc.conf_read(tag, PCI_ID_REG);
    if pci_vendor(reg) == PCI_VENDOR_INVALID {
        return 1;
    }

    // Check if this is a PCI bridge
    let class = pc.conf_read(tag, PCI_CLASS_REG);
    let bridge =
        pci_class(class) == PCI_CLASS_BRIDGE && pci_subclass(class) == PCI_SUBCLASS_BRIDGE_PCI;
    let sub = if bridge {
        ppb_businfo_secondary(pc.conf_read(tag, PPB_REG_BUSINFO)) as i32
    } else {
        -1
    };
    let pci = acpi_pci_leak(AcpiPci {
        next: ListEntry::new(),
        node: Some(node),
        device: OnceStatic::new(),
        sub,
        seg,
        bus,
        dev,
        fun,
        s0w,
        s3d,
        s3w,
        s4d,
        s4w,
        d3cold,
    });
    if let Some(n) = aml_node_mut(w, node) {
        n.pci = Some(pci);
    }
    ACPI_PCIDEVS.get_mut(w).insert_tail(pci);

    if bridge {
        // Continue scanning
        return 0;
    }

    // Device does not have children, stop scanning
    1
}

/// The `acpi_pcidevs` entry of the function at `bus`, `dev`, `fun`.
fn acpi_pcidev(w: &AmlLock, bus: i32, dev: i32, fun: i32) -> Option<&'static AcpiPci> {
    ACPI_PCIDEVS
        .get(w)
        .iter()
        .find(|p| p.bus == bus && p.dev == dev && p.fun == fun)
}

/// The bus, device and function of `tag`, as the C's `int`s.
fn decompose(pc: &dyn PciChipset, tag: Pcitag) -> (i32, i32, i32) {
    let (bus, dev, fun) = pc.decompose_tag(tag);
    (bus as i32, dev as i32, fun as i32)
}

/// `acpi_find_pci(pc, tag)`: the namespace node of PCI device `tag`.
pub fn acpi_find_pci(w: &AmlLock, pc: &dyn PciChipset, tag: Pcitag) -> Option<NodeId> {
    let (bus, dev, fun) = decompose(pc, tag);
    acpi_pcidev(w, bus, dev, fun).and_then(|p| p.node)
}

/// `acpi_pci_match(dev, pa)`: ties a PCI device that attached to its namespace node, sets
/// up the power resources it depends on, and listens to its wake notifications.
pub fn acpi_pci_match(w: &mut AmlLock, dev: &DevRef, pa: &PciArgs) -> Option<NodeId> {
    let pdev = acpi_pcidev(w, pa.bus as i32, pa.device as i32, pa.function as i32)?;

    let _ = pdev.device.set(dev.clone());

    // If some Power Resources are dependent on this device initialize them.
    let state = pci_get_powerstate(pa.pc, pa.tag);
    acpi_pci_set_powerstate(w, pa.pc, pa.tag, state, 1);
    acpi_pci_set_powerstate(w, pa.pc, pa.tag, state, 0);

    let node = pdev.node?;
    if let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, AcpiPciRef(pdev)) {
        aml_register_notify(w, node, None, acpi_pci_notify, MArc::erase(arg), 0);
    }

    Some(node)
}

/// `acpi_pci_notify`'s argument: the device's record (the C's `void *`).
struct AcpiPciRef(&'static AcpiPci);

/// `acpi_pci_min_powerstate(pc, tag)`: the lowest power state the device may enter in the
/// sleep state the machine goes to.
pub fn acpi_pci_min_powerstate(w: &AmlLock, pc: &dyn PciChipset, tag: Pcitag) -> Pcireg {
    let mut defaultstate = pci_get_powerstate(pc, tag);

    let (bus, dev, fun) = decompose(pc, tag);
    let Some(sc) = acpi_softc() else {
        return defaultstate as Pcireg;
    };
    let mut state = -1;
    for pdev in ACPI_PCIDEVS.get(w) {
        if pdev.bus == bus && pdev.dev == dev && pdev.fun == fun {
            match sc.sc_state.load(Ordering::Relaxed) {
                s if s == i32::from(ACPI_STATE_S0) => {
                    if BOOTHOWTO.load(Ordering::Relaxed) & RB_POWERDOWN != 0 {
                        defaultstate = PCI_PMCSR_STATE_D3 as i32;
                        state = pdev.s0w;
                    }
                }
                s if s == i32::from(ACPI_STATE_S3) => {
                    defaultstate = PCI_PMCSR_STATE_D3 as i32;
                    state = pdev.s3d.max(pdev.s3w);
                }
                s if s == i32::from(ACPI_STATE_S4) => {
                    state = pdev.s4d.max(pdev.s4w);
                }
                _ => {}
            }

            if state >= PCI_PMCSR_STATE_D0 as i32 && state <= PCI_PMCSR_STATE_D3 as i32 {
                return state as Pcireg;
            }
        }
    }

    defaultstate as Pcireg
}

/// `acpi_pci_set_powerstate(pc, tag, state, pre)`: runs the device's `_PSx` around a
/// power-state change (before it with `pre`, after it otherwise).
pub fn acpi_pci_set_powerstate(
    w: &mut AmlLock,
    pc: &dyn PciChipset,
    tag: Pcitag,
    state: i32,
    pre: i32,
) {
    let (bus, dev, fun) = decompose(pc, tag);
    let Some(pdev) = acpi_pcidev(w, bus, dev, fun) else {
        return;
    };
    let node = pdev.node;

    if state != i32::from(ACPI_STATE_D0) && pre == 0 {
        let name = format!("_PS{state}");
        let _ = aml_evalname(w, node, name.as_bytes(), &[]);
    }

    // NACPIPWRRES > 0: the power resources of sc_pwrresdevs (acpipwrres.c, not
    // configured).

    if state == i32::from(ACPI_STATE_D0) && pre != 0 {
        let _ = aml_evalname(w, node, b"_PS0", &[]);
    }
}

/// `acpi_pci_notify(node, ntype, pdev)`: clears the PME status of a device that signalled
/// a wake (notification 2).
fn acpi_pci_notify(_w: &mut AmlLock, _node: NodeId, ntype: i32, arg: &AnyArc) -> i32 {
    let Some(AcpiPciRef(pdev)) = arg.downcast_ref::<AcpiPciRef>() else {
        return 0;
    };

    // We're only interested in Device Wake notifications.
    if ntype != 2 {
        return 0;
    }

    let pc = pci_lookup_segment(pdev.seg, pdev.bus);
    let tag = pc.make_tag(pdev.bus as u32, pdev.dev as u32, pdev.fun as u32);
    if let Some((offset, _)) = pci_get_capability(pc, tag, PCI_CAP_PWRMGMT) {
        // Clear the PME Status bit if it is set.
        let reg = pc.conf_read(tag, offset + PCI_PMCSR);
        pc.conf_write(tag, offset + PCI_PMCSR, reg);
    }

    0
}

/// `acpi_pciroots_attach(dev, pba, pr)`: attaches a `pci` bus below `dev` for every host
/// bridge the namespace describes.
pub fn acpi_pciroots_attach(w: &mut AmlLock, dev: &DevRef, pba: &mut PciBusArgs, pr: Print<'_>) {
    // KASSERT(pba->pba_busex != NULL); extent_alloc_region(pba->pba_busex, bus, 1,
    // EX_NOWAIT) before each bus: kept visible (the module docs).
    let _ = unported!("acpi_pciroots_attach: extent_alloc_region (pba_busex)");

    let mut next = ACPI_PCIROOTDEVS.get(w).first();
    while let Some(pdev) = next {
        pba.bus = pdev.bus as u32;
        let args: &PciBusArgs = pba;
        w.unlocked(|| {
            let _ = config_found(dev, &Aux::Typed(args), Some(pr));
        });
        next = List::<AcpiPciList>::next(pdev);
    }
}

// GPIO support

/// `acpi_gpio_event_task(ev, pin)`: runs the `_Lxx`/`_Exx` method (or `_EVT`) of a
/// GPIO-signalled event, then unmasks a level-triggered pin.
fn acpi_gpio_event_task(w: &mut AmlLock, ev: &AcpiGpioEvent, pin: i32) {
    let mut done = false;
    if (0..256).contains(&pin) {
        let name = if ev.tflags & LR_GPIO_MODE == LR_GPIO_LEVEL {
            format!("_L{pin:02X}")
        } else {
            format!("_E{pin:02X}")
        };
        done = aml_evalname(w, Some(ev.node), name.as_bytes(), &[]).is_ok();
    }

    if !done {
        let evt = [AmlValue::integer(i64::from(pin)).into_ref()];
        let _ = aml_evalname(w, Some(ev.node), b"_EVT", &evt);
    }

    // intr_enable:
    if ev.tflags & LR_GPIO_MODE == LR_GPIO_LEVEL
        && let Some(gpio) = ev.gpio
    {
        gpio.intr_enable(pin);
    }
}

/// `acpi_gpio_event(ev)`: the interrupt handler of a GPIO-signalled event: masks a
/// level-triggered pin and queues the event's method for the acpi thread.
fn acpi_gpio_event(arg: &AnyArc) -> i32 {
    let Some(sc) = acpi_softc() else {
        return 0;
    };
    let Some(ev) = arg.clone().downcast_arc::<AcpiGpioEvent>() else {
        return 0;
    };

    if ev.tflags & LR_GPIO_MODE == LR_GPIO_LEVEL
        && let Some(gpio) = ev.gpio
    {
        gpio.intr_disable(i32::from(ev.pin));
    }

    if CPU_SUSPENDED.load(Ordering::Relaxed) != 0 {
        CPU_SUSPENDED.store(0, Ordering::Relaxed);
    }
    if sc.sc_wakegpe.load(Ordering::Relaxed) == WAKEGPE_NONE {
        sc.sc_wakegpe.store(WAKEGPE_GPIO, Ordering::Relaxed);
        sc.sc_wakegpio.store(i32::from(ev.pin), Ordering::Relaxed);
    }

    let pin = i32::from(ev.pin);
    acpi_addtask(AcpiTask::GpioEvent(ev, pin));
    acpi_wakeup(sc);

    1
}

/// `acpi_gpio_parse_events(crsidx, crs, devnode)`: the GPIO interrupt resources of an
/// `_AEI`, read: the controller each names, its pin and its flags (`None` for another
/// resource type, which the C reports).
fn acpi_gpio_parse_events(crs: &AcpiResource<'_>) -> Option<(Vec<u8>, u16, u16)> {
    match aml_crstype(crs) {
        LR_GPIO => {
            let res_off = usize::from(crs.lr_gpio_res_off());
            let name: Vec<u8> = crs.bytes().get(res_off..).unwrap_or(&[]).to_vec();
            let pin_off = usize::from(crs.lr_gpio_pin_off());
            let pin = u16::from_le_bytes([crs.byte(pin_off), crs.byte(pin_off + 1)]);
            (crs.lr_gpio_type() == LR_GPIO_INT).then_some((name, pin, crs.lr_gpio_tflags()))
        }
        t => {
            kprintf!("acpi_gpio_parse_events: unknown resource type {}\n", t);
            None
        }
    }
}

/// `_REG(space, 1)`: tells the device's AML that address space `space` is available.
fn acpi_reg_space(w: &mut AmlLock, devnode: NodeId, space: i32) {
    let arg = [
        AmlValue::integer(i64::from(space)).into_ref(),
        AmlValue::integer(1).into_ref(),
    ];
    if let Some(node) = aml_searchname(w, Some(devnode), b"_REG")
        && aml_evalnode(w, Some(node), &arg).is_err()
    {
        let name = aml_node(w, node)
            .map(|n| n.name().to_vec())
            .unwrap_or_default();
        kprintf!("{}: _REG failed\n", Str(&name));
    }
}

/// `acpi_register_gpio(sc, devnode)`: a GPIO controller's driver attached (its node's
/// `gpio` set): registers the GeneralPurposeIO address space and the events its `_AEI`
/// signals.
pub fn acpi_register_gpio(w: &mut AmlLock, devnode: NodeId) {
    // Register GeneralPurposeIO address space.
    acpi_reg_space(w, devnode, ACPI_OPREG_GPIO);

    // Register GPIO signaled ACPI events.
    let Ok(res) = aml_evalname(w, Some(devnode), b"_AEI", &[]) else {
        return;
    };
    let mut events = Vec::new();
    aml_parse_resource(w, &res, &mut |_, crs| {
        if let Some(ev) = acpi_gpio_parse_events(crs) {
            events.push(ev);
        }
        0
    });
    let devgpio = aml_node(w, devnode).and_then(|n| n.gpio);
    for (name, pin, tflags) in events {
        let gpio = aml_searchname(w, Some(devnode), &name).and_then(|n| aml_node(w, n)?.gpio);
        let Some(gpio) = gpio else {
            continue;
        };
        let ev = AcpiGpioEvent {
            node: devnode,
            gpio: devgpio,
            tflags,
            pin,
        };
        let Some(ev) = MArc::new(M_DEVBUF, M_WAITOK, ev) else {
            continue;
        };
        gpio.intr_establish(
            i32::from(pin),
            i32::from(tflags),
            IPL_BIO | IPL_WAKEUP,
            acpi_gpio_event,
            MArc::erase(ev),
        );
    }
}

/// `acpi_register_gsb(sc, devnode)`: registers the GenericSerialBus address space.
pub fn acpi_register_gsb(w: &mut AmlLock, devnode: NodeId) {
    acpi_reg_space(w, devnode, ACPI_OPREG_GSB);
}

/// `acpi_attach_common`'s first half, for acpi0 `sc` (published or not): the tables from
/// the RSDP at `base`, the FADT, the fixed registers, the FACS, the DSDT and the SSDTs
/// parsed, the sleep states, the GPEs, and acpi0's own lines up to its wakeup devices;
/// `false` when the attach stops there (the line printed says why).
fn acpi_attach_tables(w: &mut AmlLock, sc: &AcpiSoftc, base: u64) -> bool {
    let mut b = [0u8; size_of::<AcpiRsdp>()];
    let Some(rsdp) = acpi_read(base, &mut b).and_then(|()| pod_from_bytes::<AcpiRsdp>(&b)) else {
        kprintf!(": can't map memory\n");
        return false;
    };

    acpiwqpool_init();

    if acpi_loadtables(w, sc, &rsdp) != 0 {
        kprintf!(": can't load tables\n");
        return false;
    }

    // Find the FADT
    let fadt = sc
        .sc_tables
        .get(w)
        .iter()
        .find(|q| q.q_table.starts_with(FADT_SIG))
        .and_then(|q| fadt_of(q.q_table));
    let Some(f) = fadt else {
        kprintf!(": no FADT\n");
        return false;
    };
    let _ = sc.sc_fadt.set(f);

    sc.sc_major
        .store(i32::from(f.hdr.revision), Ordering::Relaxed);
    if sc.sc_major.load(Ordering::Relaxed) > 4 {
        sc.sc_minor
            .store(i32::from(f.fadt_minor), Ordering::Relaxed);
    }
    kprintf!(
        ": ACPI {}.{}",
        sc.sc_major.load(Ordering::Relaxed),
        sc.sc_minor.load(Ordering::Relaxed)
    );

    // A bunch of things need to be done differently for Hardware-reduced ACPI.
    if f.hdr.revision >= 5 && { f.flags } & FADT_HW_REDUCED_ACPI != 0 {
        sc.sc_hw_reduced.store(1, Ordering::Relaxed);
    }

    // Map Power Management registers
    acpi_map_pmregs(sc);

    // Check if we can and need to enable ACPI control.
    let pm1 = acpi_read_pmreg(sc, ACPIREG_PM1_CNT, 0) as u16;
    if pm1 & ACPI_PM1_SCI_EN == 0 && { f.smi_cmd } != 0 && f.acpi_enable == 0 && f.acpi_disable == 0
    {
        kprintf!(", ACPI control unavailable\n");
        acpi_unmap_pmregs(sc);
        return false;
    }

    // Set up a pointer to the firmware control structure
    let facspa = if f.hdr.revision < 3 || { f.x_firmware_ctl } == 0 {
        u64::from(f.firmware_ctl)
    } else {
        f.x_firmware_ctl
    };

    if facspa != 0 {
        // The global lock in it is a word, which is changed as one.
        let m = facspa
            .is_multiple_of(4)
            .then(|| acpi_map(facspa, size_of::<super::acpireg::AcpiFacs>()).ok());
        match m.flatten() {
            None => kprintf!(" !FACS"),
            Some(m) => {
                let _ = sc.sc_facs.set(m);
            }
        }
    }

    // Create opcode hashtable: built at compile time (dsdt.rs).

    // Create Default AML objects
    aml_create_defaultobjects(w);

    // Load the DSDT from the FADT pointer -- use the extended (64-bit) pointer if it exists
    let dsdt = if f.hdr.revision < 3 || { f.x_dsdt } == 0 {
        u64::from(f.dsdt)
    } else {
        f.x_dsdt
    };
    match acpi_maptable(w, sc, dsdt, None, None, None, -1) {
        None => kprintf!(" !DSDT"),
        Some(entry) => {
            acpi_parse_aml(w, None, table_aml(entry.q_table));
        }
    }

    // Load SSDT's
    let mut next = sc.sc_tables.get(w).first();
    while let Some(entry) = next {
        if entry.q_table.starts_with(SSDT_SIG) {
            acpi_parse_aml(w, None, table_aml(entry.q_table));
        }
        next = List::<AcpiQList>::next(entry);
    }

    // Perform post-parsing fixups
    aml_postparse(w);

    // #if 0: acpi_legacy_free from FADT_LEGACY_DEVICES.

    // Find available sleeping states
    acpi_init_states(w, sc);

    // Find available sleep/resume related methods.
    acpi_init_pm(w, sc);

    // Initialize GPE handlers (the C at splbio: the SCI is not established yet).
    acpi_init_gpes(w, sc);

    // some devices require periodic polling: sc_dev_timeout was set with the softc.

    ACPI_ENABLED.store(1, Ordering::Relaxed);

    // Take over ACPI control. Note that once we do this, we effectively tell the system
    // that we have ownership of the ACPI hardware registers, and that SMI should leave
    // them alone
    //
    // This may prevent thermal control on some systems where that actually does work
    if pm1 & ACPI_PM1_SCI_EN == 0 && { f.smi_cmd } != 0 && acpi_enable(sc).is_err() {
        kprintf!(", can't enable ACPI\n");
        return false;
    }

    kprintf!("\n{}: tables", devname(sc));
    for entry in sc.sc_tables.get(w) {
        kprintf!(" {}", Str(entry.q_table.get(..4).unwrap_or(&[])));
    }
    kprintf!("\n");

    // Display wakeup devices and lowest S-state
    let mut wakeup_dev_ct = 0;
    kprintf!("{}: wakeup devices", devname(sc));
    for wentry in sc.sc_wakedevs.get(w) {
        if wakeup_dev_ct < 16 {
            let name = wentry
                .q_node
                .and_then(|n| aml_node(w, n))
                .map(|n| n.name().to_vec())
                .unwrap_or_default();
            kprintf!(" {}(S{})", Str(&name[..name.len().min(4)]), wentry.q_state);
        } else if wakeup_dev_ct == 16 {
            kprintf!(" [...]");
        }
        wakeup_dev_ct += 1;
    }
    kprintf!("\n");

    // SUSPEND
    if wakeup_dev_ct > 0 {
        let _ = unported!("device_register_wakeup (subr_suspend.c)");
    }

    true
}

/// `acpi_attach_common(sc, base)`: acpi0's attachment, from the RSDP at physical address
/// `base`; `sc` is published as `acpi_softc` first. The process glue `G` makes the acpi
/// thread.
pub fn acpi_attach_common<G: ProcGlue>(sc: &'static AcpiSoftc, base: u64) {
    let _ = ACPI_SOFTC.set(sc);
    let mut w = acpi_lock();
    if !acpi_attach_tables(&mut w, sc, base) {
        return;
    }
    let f = sc.fadt();
    let root = aml_root();

    // ACPI is enabled now -- attach timer
    if sc.sc_hw_reduced.load(Ordering::Relaxed) == 0
        && ({ f.pm_tmr_blk } != 0 || { f.x_pm_tmr_blk.address } != 0)
    {
        let mut aaa = AcpiAttachArgs::new();
        aaa.name = Some(b"acpitimer");
        acpi_config_found(&mut w, sc, &aaa, &acpi_print);
    }

    // Attach table-defined devices
    let mut next = sc.sc_tables.get(&w).first();
    while let Some(entry) = next {
        let mut aaa = AcpiAttachArgs::new();
        aaa.dmat = sc.sc_ci_dmat;
        aaa.table = Some(entry.q_table);
        w.unlocked(|| {
            let _ = config_found_sm(
                &sc.sc_dev,
                &Aux::Typed(&aaa),
                Some(&acpi_print),
                Some(&acpi_submatch),
            );
        });
        next = List::<AcpiQList>::next(entry);
    }

    // initialize runtime environment
    aml_find_node(&mut w, root, b"_INI", &mut |w, n| acpi_inidev(w, n));

    if ACPI_SECTWO {
        aml_find_node(&mut w, root, b"ECTC", &mut |w, n| {
            acpi_foundsectwo(w, sc, n)
        });
    }

    // Get PCI mapping
    aml_walknodes(&mut w, Some(root), AML_WALK_PRE, &mut |w, n| {
        acpi_getpci(w, n)
    });

    // attach pci interrupt routing tables (amd64, i386)
    if ACPI_PRT {
        aml_find_node(&mut w, root, b"_PRT", &mut |w, n| acpi_foundprt(w, sc, n));
    }

    aml_find_node(&mut w, root, b"_HID", &mut |w, n| acpi_foundec(w, sc, n));

    // check if we're running on a sony
    aml_find_node(&mut w, root, b"GBRT", &mut |w, n| acpi_foundsony(w, sc, n));

    // try to find smart battery first
    aml_find_node(&mut w, root, b"_HID", &mut |w, n| acpi_foundsbs(w, sc, n));

    // attach battery, power supply and button devices
    aml_find_node(&mut w, root, b"_HID", &mut |w, n| acpi_foundhid(w, sc, n));

    aml_walknodes(&mut w, Some(root), AML_WALK_PRE, &mut |w, n| {
        acpi_add_device(w, sc, n)
    });

    // NWD > 0: attach IDE bay (acpi_foundide): wd is not configured.

    // attach docks
    aml_find_node(&mut w, root, b"_DCK", &mut |w, n| acpi_founddock(w, sc, n));

    // attach video
    aml_find_node(&mut w, root, b"_DOS", &mut |w, n| acpi_foundvideo(w, sc, n));

    // create list of devices we want to query when APM comes in: sc_ac, sc_bat and sc_sbs
    // (the module docs: none of those drivers exists, so the lists would stay empty).

    // Setup threads
    let th = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        AcpiThread {
            sc,
            running: AtomicI32::new(1),
        },
    );

    // Enable PCI Power Management.
    PCI_DOPM.store(1, Ordering::Relaxed);

    drop(w);
    acpi_attach_machdep(sc);

    if let Some(th) = th {
        let arg = MArc::erase(th.clone());
        let _ = sc.sc_thread.set(th);
        thread::create_deferred(thread::Start::Shared(acpi_create_thread::<G>, arg));
    }
}

/// The byte code of a definition block: the bytes after its header.
fn table_aml(t: &'static [u8]) -> &'static [u8] {
    t.get(size_of::<AcpiTableHeader>()..).unwrap_or(&[])
}

/// `acpi_submatch(parent, match, aux)`: only attachment arguments that carry a table are
/// offered to the drivers (`config_found_sm` for the tables).
pub fn acpi_submatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let Some(aaa) = aux.downcast_ref::<AcpiAttachArgs>() else {
        return 0;
    };

    if aaa.table.is_none() {
        return 0;
    }
    m.row().driver().probe(parent, m, aux)
}

/// `acpi_noprint(aux, pnp)`: prints nothing.
pub fn acpi_noprint(_aux: &Aux<'_>, _pnp: Option<&[u8]>) -> i32 {
    QUIET
}

/// `acpi_print(aux, pnp)`: names a child that found no driver.
pub fn acpi_print(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    let Some(aa) = aux.downcast_ref::<AcpiAttachArgs>() else {
        return QUIET;
    };

    if let Some(pnp) = pnp {
        if let Some(name) = aa.name {
            kprintf!("{} at {}", Str(name), Str(pnp));
        } else if let Some(dev) = aa.dev {
            kprintf!("\"{}\" at {}", Str(dev.as_bytes()), Str(pnp));
        } else {
            return QUIET;
        }
    }

    UNCONF
}

/// `acpi_map(pa, len, &handle)`: `len` bytes of firmware memory at `pa`, as normal memory.
pub fn acpi_map(pa: u64, len: usize) -> Result<Mmio<Untyped>, Errno> {
    if !acpi_pa_ok(pa, len) {
        return Err(Errno::EINVAL);
    }
    let pa = usize::try_from(pa).map_err(|_| Errno::EINVAL)?;
    km::map_device::<Untyped>(Paddr::new(pa), len, DevCache::Cacheable)
}

/// `acpi_unmap(&handle)`.
pub fn acpi_unmap(m: Mmio<Untyped>) {
    km::unmap_device(m);
}

/// `acpi_bus_space_map(t, addr, size, flags, &bsh)`: `bus_space_map` of acpi0's memory
/// space, `size` bytes at `addr`, as device memory.
pub fn acpi_bus_space_map<R: RegBlock>(addr: u64, size: usize) -> Result<Mmio<R>, Errno> {
    if !acpi_pa_ok(addr, size) {
        return Err(Errno::EINVAL);
    }
    let pa = usize::try_from(addr).map_err(|_| Errno::EINVAL)?;
    km::map_device(Paddr::new(pa), size, DevCache::Device)
}

/// `acpi_bus_space_unmap(t, bsh, size)`.
pub fn acpi_bus_space_unmap(m: Mmio<Untyped>) {
    km::unmap_device(m);
}

/// `out.len()` bytes of firmware memory at `pa` read through `acpi_map`'s window into the
/// caller's buffer (a header, the RSDP: read from the mapping, as the C's casts of
/// `handle.va`); `None` when it cannot be mapped.
fn acpi_read(pa: u64, out: &mut [u8]) -> Option<()> {
    let m = acpi_map(pa, out.len()).ok()?;
    mapped_read(&m, out);
    acpi_unmap(m);
    Some(())
}

/// The first `out.len()` bytes of the mapping `m`.
fn mapped_read(m: &Mmio<Untyped>, out: &mut [u8]) {
    for (i, b) in out.iter_mut().enumerate() {
        *b = m.read_at::<u8>(i);
    }
}

/// `acpi_maptable`'s mapping, validation and copy: the table at `addr` if its signature
/// (and OEM ids, when given) match, its header's `length` bytes copied into an `M_DEVBUF`
/// block (`malloc(sizeof(*entry) + len, M_DEVBUF, M_NOWAIT)`'s `q_data`). The caller numbers
/// it ([`next_tblid`]) once its entry exists.
fn acpi_maptable_copy(
    sc: &AcpiSoftc,
    addr: u64,
    sig: Option<&[u8]>,
    oem: Option<&[u8]>,
    tbl: Option<&[u8]>,
) -> Option<MArray<u8>> {
    let hlen = size_of::<AcpiTableHeader>();

    // Check if we can map address
    if addr == 0 {
        return None;
    }
    let mut h = [0u8; size_of::<AcpiTableHeader>()];
    acpi_read(addr, &mut h)?;
    let len = table_header(&h)?.length as usize;
    if len < hlen {
        // Shorter than its own header (OPENBSD_BUGS row 435).
        return None;
    }

    // Validate length/checksum
    let m = acpi_map(addr, len).ok()?;
    mapped_read(&m, &mut h);
    let copy = table_check(sc, &m, len, &h, sig, oem, tbl).and_then(|()| {
        // Allocate copy
        MArray::new(M_DEVBUF, M_NOWAIT, len, |i| m.read_at::<u8>(i))
    });
    acpi_unmap(m);
    copy
}

/// `++tblid`: the id of the next table copied.
fn next_tblid() -> i32 {
    TBLID.fetch_add(1, Ordering::Relaxed) + 1
}

/// The checks `acpi_maptable` makes on the table mapped at `m` (`len` bytes, its header
/// `h` read from the same mapping): the checksum (a mismatch is printed, not refused) and
/// the signature and OEM ids asked for; `None` when one of those differs.
fn table_check(
    sc: &AcpiSoftc,
    m: &Mmio<Untyped>,
    len: usize,
    h: &[u8],
    sig: Option<&[u8]>,
    oem: Option<&[u8]>,
    tbl: Option<&[u8]>,
) -> Option<()> {
    let hdr = table_header(h)?;
    let sum = (0..len).fold(0u8, |s, i| s.wrapping_add(m.read_at::<u8>(i)));
    if sum != 0 {
        kprintf!(
            "\n{}: {} checksum error",
            devname(sc),
            Str(&{ hdr.signature })
        );
    }

    if sig.is_some_and(|s| s.get(..4) != Some(&{ hdr.signature }[..]))
        || oem.is_some_and(|o| o.get(..6) != Some(&{ hdr.oemid }[..]))
        || tbl.is_some_and(|t| t.get(..8) != Some(&{ hdr.oemtableid }[..]))
    {
        return None;
    }
    Some(())
}

/// `acpi_maptable(sc, addr, sig, oem, tbl, flag)`: copies the table at physical address
/// `addr`, if its signature (and OEM ids, when given) match, into an entry that goes at
/// the head of `sc_tables` (`flag` < 0), its tail (`flag` > 0), or nowhere; the entry and
/// its copy are `M_DEVBUF` blocks kept for good (with `flag` 0 too: the one caller that
/// frees its copy, `acpi_loadtables`, uses [`acpi_maptable_copy`]).
pub fn acpi_maptable(
    w: &mut AmlLock,
    sc: &AcpiSoftc,
    addr: u64,
    sig: Option<&[u8]>,
    oem: Option<&[u8]>,
    tbl: Option<&[u8]>,
    flag: i32,
) -> Option<&'static AcpiQ> {
    let data = acpi_maptable_copy(sc, addr, sig, oem, tbl)?;
    // The record, then the bytes kept in it: no record frees the copy (`data` dropped).
    let mut entry = MBox::new(
        M_DEVBUF,
        M_NOWAIT,
        AcpiQ {
            q_next: ListEntry::new(),
            q_id: 0,
            q_table: &[],
        },
    )?;
    entry.q_id = next_tblid();
    entry.q_table = MArray::leak(data);
    let entry: &'static AcpiQ = MBox::leak(entry);

    if flag < 0 {
        sc.sc_tables.get_mut(w).insert_head(entry);
    } else if flag > 0 {
        sc.sc_tables.get_mut(w).insert_tail(entry);
    }
    Some(entry)
}

/// `acpi_loadtables(sc, rsdp)`: copies every table the XSDT (or, for an ACPI 1.0 RSDP, the
/// RSDT) lists into `sc_tables`; 0 or `ENOMEM`.
pub fn acpi_loadtables(w: &mut AmlLock, sc: &AcpiSoftc, rsdp: &AcpiRsdp) -> i32 {
    let xsdt = { rsdp.rsdp_xsdt };
    let (sdt_addr, width, what) = if rsdp.rsdp1.revision == 2 && xsdt != 0 {
        (xsdt, 8, "xsdt")
    } else {
        (u64::from(rsdp.rsdp1.rsdt), 4, "rsdt")
    };

    let Some(sdt) = acpi_maptable_copy(sc, sdt_addr, None, None, None) else {
        kprintf!("couldn't map {}\n", what);
        return Errno::ENOMEM as i32;
    };
    // The C's `acpi_maptable(.., 0)` numbers the root table too.
    let _ = next_tblid();

    for addr in sdt_entries(&sdt, width) {
        let _ = acpi_maptable(w, sc, addr, None, None, None, 1);
    }

    0
}

/// The table addresses a root table lists (`table_offsets[]`): after its header, as many
/// whole entries of `width` bytes (8 for the XSDT, 4 for the RSDT, zero-extended) as its
/// copy holds, little-endian.
fn sdt_entries(sdt: &[u8], width: usize) -> impl Iterator<Item = u64> + '_ {
    let hlen = size_of::<AcpiTableHeader>();
    sdt.get(hlen..)
        .unwrap_or(&[])
        .chunks_exact(width)
        .map(move |e| {
            if width == 8 {
                u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]])
            } else {
                u64::from(u32::from_le_bytes([e[0], e[1], e[2], e[3]]))
            }
        })
}

/// `sc->sc_pmregs[reg]`: `None` for a pseudo-register, and before [`acpi_map_pmregs`].
fn pmreg(sc: &AcpiSoftc, reg: i32) -> Option<&AcpiRegMap> {
    sc.sc_pmregs.get()?.get(usize::try_from(reg).ok()?)
}

/// How an access of fixed register `reg` at `offset` reaches it: its ports, the offset and the
/// width. `None` for a register that has no ports, and where [`pm_width`] has none.
fn pmreg_access(sc: &AcpiSoftc, reg: i32, offset: i32) -> Option<(&AcpiPorts, usize, usize)> {
    let r = pmreg(sc, reg)?;
    // Whoever reads and writes GPE0's registers means the eight events of the byte at `offset`: a
    // wider access would change its neighbours'.
    let access = match reg {
        ACPIREG_GPE0_STS | ACPIREG_GPE0_EN => 1,
        _ => r.access,
    };
    let width = pm_width(r.size, access, offset)?;
    Some((r.ioh.as_ref()?, usize::try_from(offset).ok()?, width))
}

/// The width of an access at `offset`: the smaller of the register's size and its access width.
/// `None` when that is no width, or ends outside the register.
fn pm_width(size: i32, access: i32, offset: i32) -> Option<usize> {
    match size.min(access) {
        w @ (1 | 2 | 4) if (0..=size - w).contains(&offset) => Some(w as usize),
        _ => None,
    }
}

/// The FADT's sleep status or control register, as `acpi_gasio` reaches it: one byte.
fn pm1_gas(iodir: i32, g: AcpiGas, value: &mut [u8; 1]) {
    let _ = acpi_gasio(
        iodir,
        i32::from(g.address_space_id),
        g.address,
        i32::from(g.register_bit_width / 8),
        i32::from(g.access_size),
        value,
    );
}

/// `acpi_read_pmreg(sc, reg, offset)`: reads fixed register `reg` (`ACPIREG_*`); the
/// `ACPIREG_PM1_*` pseudo-registers read both blocks or'ed together.
pub fn acpi_read_pmreg(sc: &AcpiSoftc, reg: i32, offset: i32) -> i32 {
    let mut reg = reg;
    let hw_reduced = sc.sc_hw_reduced.load(Ordering::Relaxed) != 0;

    // For Hardware-reduced ACPI we emulate PM1B_CNT to reflect that the system is always
    // in ACPI mode.
    if hw_reduced && reg == ACPIREG_PM1B_CNT {
        kassert!(offset == 0);
        return i32::from(ACPI_PM1_SCI_EN);
    }

    // For Hardware-reduced ACPI we also emulate PM1A_STS using SLEEP_STATUS_REG.
    if hw_reduced && reg == ACPIREG_PM1A_STS {
        let g = { sc.fadt().sleep_status_reg };
        if g.register_bit_width > 0 {
            let mut value = [0u8; 1];

            kassert!(offset == 0);
            pm1_gas(ACPI_IOREAD, g, &mut value);
            return i32::from(value[0]) << 8;
        }
    }

    // Special cases: 1A/1B blocks can be OR'ed together
    let gpe0_half = i32::from(sc.fadt().gpe0_blk_len >> 1);
    match reg {
        ACPIREG_PM1_EN => {
            return acpi_read_pmreg(sc, ACPIREG_PM1A_EN, offset)
                | acpi_read_pmreg(sc, ACPIREG_PM1B_EN, offset);
        }
        ACPIREG_PM1_STS => {
            return acpi_read_pmreg(sc, ACPIREG_PM1A_STS, offset)
                | acpi_read_pmreg(sc, ACPIREG_PM1B_STS, offset);
        }
        ACPIREG_PM1_CNT => {
            return acpi_read_pmreg(sc, ACPIREG_PM1A_CNT, offset)
                | acpi_read_pmreg(sc, ACPIREG_PM1B_CNT, offset);
        }
        ACPIREG_GPE_STS if offset < gpe0_half => reg = ACPIREG_GPE0_STS,
        ACPIREG_GPE_EN if offset < gpe0_half => reg = ACPIREG_GPE0_EN,
        _ => {}
    }

    // bus_space_read_{1,2,4}(sc->sc_iot, ioh, offset); 0 for one that is not mapped, as none is
    // on arm64 (the module docs).
    pmreg_access(sc, reg, offset)
        .and_then(|(ports, offset, width)| ports.read(offset, width))
        .map_or(0, u32::cast_signed)
}

/// `acpi_write_pmreg(sc, reg, offset, regval)`: writes fixed register `reg`; the
/// `ACPIREG_PM1_*` pseudo-registers write both blocks.
pub fn acpi_write_pmreg(sc: &AcpiSoftc, reg: i32, offset: i32, regval: i32) {
    let hw_reduced = sc.sc_hw_reduced.load(Ordering::Relaxed) != 0;

    // For Hardware-reduced ACPI we also emulate PM1A_STS using SLEEP_STATUS_REG, and
    // PM1A_CNT using SLEEP_CONTROL_REG.
    if hw_reduced && (reg == ACPIREG_PM1A_STS || reg == ACPIREG_PM1A_CNT) {
        let f = sc.fadt();
        let g = if reg == ACPIREG_PM1A_STS {
            f.sleep_status_reg
        } else {
            f.sleep_control_reg
        };
        if g.register_bit_width > 0 {
            let mut value = [(regval >> 8) as u8];

            kassert!(offset == 0);
            pm1_gas(ACPI_IOWRITE, g, &mut value);
            return;
        }
    }

    // Special cases: 1A/1B blocks can be written with same value
    let gpe0_half = i32::from(sc.fadt().gpe0_blk_len >> 1);
    let reg = match reg {
        ACPIREG_PM1_EN => {
            acpi_write_pmreg(sc, ACPIREG_PM1A_EN, offset, regval);
            acpi_write_pmreg(sc, ACPIREG_PM1B_EN, offset, regval);
            return;
        }
        ACPIREG_PM1_STS => {
            acpi_write_pmreg(sc, ACPIREG_PM1A_STS, offset, regval);
            acpi_write_pmreg(sc, ACPIREG_PM1B_STS, offset, regval);
            return;
        }
        ACPIREG_PM1_CNT => {
            acpi_write_pmreg(sc, ACPIREG_PM1A_CNT, offset, regval);
            acpi_write_pmreg(sc, ACPIREG_PM1B_CNT, offset, regval);
            return;
        }
        ACPIREG_GPE_STS if offset < gpe0_half => ACPIREG_GPE0_STS,
        ACPIREG_GPE_EN if offset < gpe0_half => ACPIREG_GPE0_EN,
        reg => reg,
    };

    // bus_space_write_{1,2,4}(sc->sc_iot, ioh, offset, regval); nowhere for one that is not
    // mapped, as none is on arm64 (the module docs).
    if let Some((ports, offset, width)) = pmreg_access(sc, reg, offset) {
        let _ = ports.write(offset, width, regval.cast_unsigned());
    }
}

/// An `x_*_blk` register of the FADT: its address and access width (`1 << access_size`).
/// A width the shift cannot give (`access_size` 31 and up, which the C's `int` shift leaves
/// undefined) is 0: no width (`OPENBSD_BUGS` row 441).
fn gas_reg(g: AcpiGas) -> (u64, i32) {
    let access = 1i32
        .checked_shl(u32::from(g.access_size))
        .filter(|&a| a > 0)
        .unwrap_or(0);
    ({ g.address }, access)
}

/// `acpi_map_pmregs(sc)`: maps the power-management registers the FADT names, where the machine
/// has ports, and records them. An enable register's address is
/// its block's plus half the block, wrapping as the C's `bus_addr_t`.
pub fn acpi_map_pmregs(sc: &AcpiSoftc) {
    let f = sc.fadt();
    let rev3 = f.hdr.revision >= 3;
    let mut regs = [const { AcpiRegMap::NONE }; ACPIREG_MAXREG];

    for (reg, r) in (0i32..).zip(regs.iter_mut()) {
        let mut size: i32 = 0;
        let mut access: i32 = 0;
        let mut addr: u64 = 0;
        let mut name = "";
        // The legacy block when there is one, else the extended one (revision 3 and later).
        let blk = |legacy: u32, x: AcpiGas, legacy_access: i32| -> (u64, i32) {
            if legacy != 0 {
                (u64::from(legacy), legacy_access)
            } else if rev3 {
                gas_reg(x)
            } else {
                (0, 0)
            }
        };
        match reg {
            ACPIREG_SMICMD => {
                name = "smi";
                size = 1;
                access = 1;
                addr = u64::from(f.smi_cmd);
            }
            ACPIREG_PM1A_STS | ACPIREG_PM1A_EN => {
                name = "pm1a_sts";
                size = i32::from(f.pm1_evt_len >> 1);
                (addr, access) = blk(f.pm1a_evt_blk, f.x_pm1a_evt_blk, 2);
                if reg == ACPIREG_PM1A_EN && addr != 0 {
                    addr = addr.wrapping_add(size as u64);
                    name = "pm1a_en";
                }
            }
            ACPIREG_PM1A_CNT => {
                name = "pm1a_cnt";
                size = i32::from(f.pm1_cnt_len);
                (addr, access) = blk(f.pm1a_cnt_blk, f.x_pm1a_cnt_blk, 2);
            }
            ACPIREG_PM1B_STS | ACPIREG_PM1B_EN => {
                name = "pm1b_sts";
                size = i32::from(f.pm1_evt_len >> 1);
                (addr, access) = blk(f.pm1b_evt_blk, f.x_pm1b_evt_blk, 2);
                if reg == ACPIREG_PM1B_EN && addr != 0 {
                    addr = addr.wrapping_add(size as u64);
                    name = "pm1b_en";
                }
            }
            ACPIREG_PM1B_CNT => {
                name = "pm1b_cnt";
                size = i32::from(f.pm1_cnt_len);
                (addr, access) = blk(f.pm1b_cnt_blk, f.x_pm1b_cnt_blk, 2);
            }
            ACPIREG_PM2_CNT => {
                name = "pm2_cnt";
                size = i32::from(f.pm2_cnt_len);
                (addr, access) = blk(f.pm2_cnt_blk, f.x_pm2_cnt_blk, size);
            }
            // #if 0: ACPIREG_PM_TMR is allocated in acpitimer.
            ACPIREG_GPE0_STS | ACPIREG_GPE0_EN => {
                name = "gpe0_sts";
                size = i32::from(f.gpe0_blk_len >> 1);
                (addr, access) = blk(f.gpe0_blk, f.x_gpe0_blk, 1);
                if reg == ACPIREG_GPE0_EN && addr != 0 {
                    addr = addr.wrapping_add(size as u64);
                    name = "gpe0_en";
                }
            }
            ACPIREG_GPE1_STS | ACPIREG_GPE1_EN => {
                name = "gpe1_sts";
                size = i32::from(f.gpe1_blk_len >> 1);
                (addr, access) = blk(f.gpe1_blk, f.x_gpe1_blk, 1);
                if reg == ACPIREG_GPE1_EN && addr != 0 {
                    addr = addr.wrapping_add(size as u64);
                    name = "gpe1_en";
                }
            }
            _ => {}
        }
        if size != 0 && addr != 0 {
            // Size and address exist; map register space
            *r = AcpiRegMap {
                addr: addr as i32,
                size,
                access: access.min(4),
                name: Some(name),
                ioh: AcpiPorts::map(addr, size as usize).ok(),
            };
        }
    }
    let _ = sc.sc_pmregs.set(regs);
}

/// `acpi_unmap_pmregs(sc)`: acpi0 keeps what `acpi_map_pmregs` mapped (the module docs).
pub fn acpi_unmap_pmregs(_sc: &AcpiSoftc) {}

/// `acpi_enable(sc)`: asks the firmware for ACPI mode through `SMI_CMD` and waits for
/// `SCI_EN`.
pub fn acpi_enable(sc: &AcpiSoftc) -> Result<(), Errno> {
    acpi_write_pmreg(sc, ACPIREG_SMICMD, 0, i32::from(sc.fadt().acpi_enable));
    let mut idx = 0;
    loop {
        if idx > ACPIEN_RETRIES {
            return Err(Errno::ETIMEDOUT);
        }
        idx += 1;
        if acpi_read_pmreg(sc, ACPIREG_PM1_CNT, 0) & i32::from(ACPI_PM1_SCI_EN) != 0 {
            return Ok(());
        }
    }
}

// ACPI Workqueue support

/// `pool_init(&acpiwqpool, sizeof(struct acpi_taskq), 0, IPL_BIO, 0, "acpiwqpl", NULL)`
/// and `pool_setlowat(&acpiwqpool, 16)`: `acpi_attach_common`'s. A second call finds the
/// pool made (`EBUSY`) and only sets the mark again.
fn acpiwqpool_init() {
    let _ = ACPIWQPOOL.init(IPL_BIO, 0, "acpiwqpl");
    ACPIWQPOOL.set_lowat(16);
}

/// `acpi_addtask(sc, handler, arg0, arg1)`: queues `task` for the acpi thread, last. From
/// an interrupt too: the item is taken without sleeping (`PR_NOWAIT`); when the pool has
/// none, the task is dropped and "unable to create task" printed, as the C's.
pub fn acpi_addtask(task: AcpiTask) {
    let Some(wq) = ACPIWQPOOL.get(PR_NOWAIT, || AcpiTaskq::new(task)) else {
        kprintf!("unable to create task");
        return;
    };
    ACPI_TASKQ.lock().push_tail(wq);
}

/// `acpi_dotask(sc)`: runs the first queued task and gives its item back to the pool;
/// `false` when there was none. The queue's lock is let go before the task runs, so a task
/// may queue another.
pub fn acpi_dotask(w: &mut AmlLock) -> bool {
    let wq = ACPI_TASKQ.lock().pop_head();
    let Some(wq) = wq else {
        // we don't have anything to do
        return false;
    };
    acpi_runtask(w, &wq.task);
    // pool_put
    drop(wq);
    true
}

/// `wq->handler(wq->arg0, wq->arg1)`: what `acpi_dotask` runs for a task it took.
pub fn acpi_runtask(w: &mut AmlLock, task: &AcpiTask) {
    match *task {
        AcpiTask::Notify(node, value) => aml_notify_task(w, node, value),
        AcpiTask::PollNotify => acpi_poll_notify_task(w),
        AcpiTask::Gpe(gpe) => acpi_gpe_task(w, gpe),
        AcpiTask::PowerButton => acpi_pbtn_task(),
        AcpiTask::SleepButton => acpi_sbtn_task(w),
        AcpiTask::Sleep(sleepmode) => acpi_sleep_task(sleepmode),
        AcpiTask::GpioEvent(ref ev, pin) => acpi_gpio_event_task(w, ev, pin),
        AcpiTask::Node(f, node, arg) => f(w, node, arg),
    }
}

/// `is_ata(node)`: the node has the methods of an ATA channel or drive.
pub fn is_ata(w: &AmlLock, node: NodeId) -> bool {
    [b"_GTM", b"_GTF", b"_STM", b"_SDD"]
        .iter()
        .any(|n| aml_searchname(w, Some(node), *n).is_some())
}

/// `is_ejectable(node)`.
pub fn is_ejectable(w: &AmlLock, node: NodeId) -> bool {
    aml_searchname(w, Some(node), b"_EJ0").is_some()
}

/// `is_ejectable_bay(node)`: an ejectable ATA drive (an IDE bay).
pub fn is_ejectable_bay(w: &AmlLock, node: NodeId) -> bool {
    (is_ata(w, node) || aml_parent(w, node).is_some_and(|p| is_ata(w, p))) && is_ejectable(w, node)
}

/// `acpi_sleep_task(sc, sleepmode)`: the power button asked to suspend.
fn acpi_sleep_task(sleepmode: i32) {
    // SUSPEND
    let _ = sleepmode;
    let _ = unported!("sleep_state (subr_suspend.c, acpi_x86.c: S3 suspend)");

    // Tell userland to recheck A/C and battery status
    if let Some(sc) = acpi_softc() {
        acpi_record_event(sc, APM_POWER_CHANGE);
    }
}

/// `acpi_reset()`: resets the machine through the FADT's reset register; returns when
/// there is none (`cpu_reset` then tries another way).
pub fn acpi_reset() {
    if ACPI_ENABLED.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(sc) = acpi_softc() else {
        return;
    };
    let f = sc.fadt();

    // RESET_REG_SUP is not properly set in some implementations, but not testing against
    // it breaks more machines than it fixes
    let reset_reg = { f.reset_reg };
    if f.hdr.revision <= 1 || { f.flags } & FADT_RESET_REG_SUP == 0 || { reset_reg.address } == 0 {
        return;
    }

    let mut value = u32::from(f.reset_value).to_le_bytes();

    let mut reset_as = i32::from(reset_reg.register_bit_width / 8);
    if reset_as == 0 {
        reset_as = 1;
    }

    let mut reset_len = i32::from(reset_reg.access_size);
    if reset_len == 0 {
        reset_len = reset_as;
    }

    let _ = acpi_gasio(
        ACPI_IOWRITE,
        i32::from(reset_reg.address_space_id),
        reset_reg.address,
        reset_as,
        reset_len,
        &mut value,
    );

    delay(100000);
}

/// `acpi_gpe_task(arg0, gpe)`: runs the handler of an event the SCI saw.
fn acpi_gpe_task(w: &mut AmlLock, gpe: i32) {
    let Some(sc) = acpi_softc() else {
        return;
    };
    let Some(pgpe) = usize::try_from(gpe).ok().and_then(|i| sc.gpes().get(i)) else {
        return;
    };

    if let Some(h) = pgpe.handler.get(w).clone()
        && pgpe.active.load(Ordering::Relaxed) != 0
    {
        pgpe.active.store(0, Ordering::Relaxed);
        (h.func)(w, sc, gpe, &h.arg);
    }
}

/// `acpi_pbtn_task(sc, dummy)`: the power button was pressed.
fn acpi_pbtn_task() {
    let Some(sc) = acpi_softc() else {
        return;
    };

    // Reset the latch and re-enable the GPE
    {
        let _s = splraise(IPL_BIO);
        let en = acpi_read_pmreg(sc, ACPIREG_PM1_EN, 0) as u16;
        acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en | ACPI_PM1_PWRBTN_EN));
    }

    // SUSPEND: ignore button events if we're resuming; resuming() (subr_suspend.c) is
    // false, as the machine never suspends.

    match PWR_ACTION.load(Ordering::Relaxed) {
        1 => (sc.powerbutton)(),
        2 => acpi_addtask(AcpiTask::Sleep(SLEEP_SUSPEND)),
        _ => {}
    }
}

/// `acpi_sbtn_task(sc, dummy)`: the sleep button was pressed.
fn acpi_sbtn_task(w: &mut AmlLock) {
    let Some(sc) = acpi_softc() else {
        return;
    };

    aml_notify_dev(w, Some(ACPI_DEV_SBD.as_bytes()), 0x80);

    // Reset the latch and re-enable the GPE
    let _s = splraise(IPL_BIO);
    let en = acpi_read_pmreg(sc, ACPIREG_PM1_EN, 0) as u16;
    acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en | ACPI_PM1_SLPBTN_EN));
}

/// Clears `cpu_suspended` and records the first wake source.
fn acpi_wake_source(sc: &AcpiSoftc, which: i32) {
    if CPU_SUSPENDED.load(Ordering::Relaxed) != 0 {
        CPU_SUSPENDED.store(0, Ordering::Relaxed);
    }
    if sc.sc_wakegpe.load(Ordering::Relaxed) == WAKEGPE_NONE {
        sc.sc_wakegpe.store(which, Ordering::Relaxed);
    }
}

/// `acpi_interrupt(sc)`: the SCI: masks and queues the general-purpose events that fired,
/// and handles the fixed power, sleep and RTC events. Atomics and the fixed registers
/// only: it takes no lock. (arm64 establishes no SCI; amd64's at N10.)
pub fn acpi_interrupt(sc: &AcpiSoftc) -> i32 {
    let mut processed = 0;

    let table = sc.gpes();
    let mut idx = 0;
    while idx < sc.sc_lastgpe.load(Ordering::Relaxed) {
        let sts = acpi_read_pmreg(sc, ACPIREG_GPE_STS, idx >> 3) as u16;
        let en = acpi_read_pmreg(sc, ACPIREG_GPE_EN, idx >> 3) as u16;
        if en & sts != 0 {
            // Mask the GPE until it is serviced
            acpi_write_pmreg(sc, ACPIREG_GPE_EN, idx >> 3, i32::from(en & !sts));
            for jdx in 0..8 {
                if en & sts & (1 << jdx) == 0 {
                    continue;
                }

                acpi_wake_source(sc, idx + jdx);

                // Signal this GPE
                let gpe = idx + jdx;
                let mut flags = 0;
                if let Some(b) = table.get(gpe as usize) {
                    b.active.store(1, Ordering::Relaxed);
                    flags = b.flags.load(Ordering::Relaxed);
                }
                acpi_addtask(AcpiTask::Gpe(gpe));

                // Edge interrupts need their STS bits cleared now. Level interrupts will
                // have their STS bits cleared just before they are re-enabled.
                if flags & GPE_EDGE != 0 {
                    acpi_write_pmreg(sc, ACPIREG_GPE_STS, idx >> 3, 1 << jdx);
                }

                processed = 1;
            }
        }
        idx += 8;
    }

    let mut sts = acpi_read_pmreg(sc, ACPIREG_PM1_STS, 0) as u16;
    let mut en = acpi_read_pmreg(sc, ACPIREG_PM1_EN, 0) as u16;
    if sts & en != 0 {
        sts &= en;
        if sts & ACPI_PM1_PWRBTN_STS != 0 {
            // Mask and acknowledge
            en &= !ACPI_PM1_PWRBTN_EN;
            acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en));
            acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_PWRBTN_STS));
            sts &= !ACPI_PM1_PWRBTN_STS;

            acpi_wake_source(sc, WAKEGPE_PWRBTN);

            acpi_addtask(AcpiTask::PowerButton);
        }
        if sts & ACPI_PM1_SLPBTN_STS != 0 {
            // Mask and acknowledge
            en &= !ACPI_PM1_SLPBTN_EN;
            acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en));
            acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_SLPBTN_STS));
            sts &= !ACPI_PM1_SLPBTN_STS;

            acpi_wake_source(sc, WAKEGPE_SLPBTN);

            acpi_addtask(AcpiTask::SleepButton);
        }
        if sts & ACPI_PM1_RTC_STS != 0 {
            // Mask and acknowledge
            en &= !ACPI_PM1_RTC_EN;
            acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en));
            acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_RTC_STS));
            sts &= !ACPI_PM1_RTC_STS;

            acpi_wake_source(sc, WAKEGPE_RTC);
        }

        if sts != 0 {
            kprintf!(
                "{}: PM1 stuck (en 0x{:x} st 0x{:x}), clearing\n",
                devname(sc),
                en,
                sts
            );
            acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en & !sts));
            acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(sts));
        }
        processed = 1;
    }

    if processed != 0 {
        acpi_wakeup(sc);
    }

    processed
}

/// `acpi_add_device(node, sc)`: attaches `acpicpu`, `acpitz` and `acpipwrres` for the
/// processors, thermal zones and power resources of the namespace.
fn acpi_add_device(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let mut aaa = AcpiAttachArgs::new();
    aaa.node = Some(node);
    let Some(value) = aml_nodevalue(w, node) else {
        return 0;
    };

    match value.r#type(w) {
        AML_OBJTYPE_PROCESSOR => {
            if sc.sc_skip_processor.load(Ordering::Relaxed) != 0 {
                return 0;
            }
            if NACPICPUS.load(Ordering::Relaxed) as usize >= ncpus() {
                return 0;
            }
            let proc_id = aml_evalnode(w, Some(node), &[])
                .ok()
                .and_then(|res| res.v_processor(w))
                .map_or(-1, |p| i32::from(p.proc_id));
            if !acpi_proc_id_known(proc_id) {
                return 0;
            }
            NACPICPUS.fetch_add(1, Ordering::Relaxed);

            aaa.name = Some(b"acpicpu");
        }
        AML_OBJTYPE_THERMZONE => {
            let sta = acpi_getsta(w, Some(node));
            if sta & i64::from(STA_PRESENT) == 0 {
                return 0;
            }

            aaa.name = Some(b"acpitz");
        }
        AML_OBJTYPE_POWERRSRC => {
            aaa.name = Some(b"acpipwrres");
        }
        _ => return 0,
    }
    acpi_config_found(w, sc, &aaa, &acpi_print);
    0
}

/// `acpi_enable_onegpe(sc, gpe)`.
pub fn acpi_enable_onegpe(sc: &AcpiSoftc, gpe: i32) {
    // Read enabled register
    let mask = 1u8 << (gpe & 7);
    let en = acpi_read_pmreg(sc, ACPIREG_GPE_EN, gpe >> 3) as u8;
    acpi_write_pmreg(sc, ACPIREG_GPE_EN, gpe >> 3, i32::from(en | mask));
    #[cfg(test)]
    ENABLED_GPES.with(|e| e.borrow_mut().push(gpe));
}

/// `acpi_disable_allgpes(sc)`: clears all GPEs.
pub fn acpi_disable_allgpes(sc: &AcpiSoftc) {
    let mut idx = 0;
    while idx < sc.sc_lastgpe.load(Ordering::Relaxed) {
        acpi_write_pmreg(sc, ACPIREG_GPE_EN, idx >> 3, 0);
        acpi_write_pmreg(sc, ACPIREG_GPE_STS, idx >> 3, -1);
        idx += 8;
    }
}

/// `acpi_enable_rungpes(sc)`: enables the runtime GPEs.
pub fn acpi_enable_rungpes(w: &AmlLock, sc: &AcpiSoftc) {
    for (idx, b) in (0i32..).zip(sc.gpes()) {
        if b.handler.get(w).is_some() {
            acpi_enable_onegpe(sc, idx);
        }
    }
}

/// `acpi_enable_wakegpes(sc, state)`: enables the wakeup GPEs that may wake the machine
/// from `state`.
pub fn acpi_enable_wakegpes(w: &AmlLock, sc: &AcpiSoftc, state: i32) {
    for wentry in sc.sc_wakedevs.get(w) {
        if wentry.q_enabled.load(Ordering::Relaxed) != 0 && state <= wentry.q_state {
            acpi_enable_onegpe(sc, wentry.q_gpe);
        }
    }
}

/// `acpi_set_gpehandler(sc, gpe, handler, arg, flags)`: 0, or `-EINVAL`.
pub fn acpi_set_gpehandler(
    w: &mut AmlLock,
    sc: &AcpiSoftc,
    gpe: i32,
    handler: Option<GpeHandler>,
    flags: i32,
) -> i32 {
    let (Some(ptbl), Some(handler)) = (acpi_find_gpe(sc, gpe), handler) else {
        return -(Errno::EINVAL as i32);
    };
    if flags & GPE_LEVEL != 0 && flags & GPE_EDGE != 0 {
        return -(Errno::EINVAL as i32);
    }
    if flags & (GPE_LEVEL | GPE_EDGE) == 0 {
        return -(Errno::EINVAL as i32);
    }
    if ptbl.handler.get(w).is_some() {
        kprintf!("{}: GPE 0x{:02x} already enabled\n", devname(sc), gpe);
    }

    *ptbl.handler.get_mut(w) = Some(handler);
    ptbl.flags.store(flags, Ordering::Relaxed);

    0
}

/// `acpi_gpe(sc, gpe, node)`: the handler of a `\_GPE._Lxx`/`_Exx` method: runs it, then
/// acknowledges a level-triggered event and unmasks it.
fn acpi_gpe(w: &mut AmlLock, sc: &AcpiSoftc, gpe: i32, arg: &GpeArg) -> i32 {
    let GpeArg::Method(node) = *arg else {
        return 0;
    };

    let _ = aml_evalnode(w, Some(node), &[]);

    let mask = 1u8 << (gpe & 7);
    let flags = acpi_find_gpe(sc, gpe).map_or(0, |b| b.flags.load(Ordering::Relaxed));
    if flags & GPE_LEVEL != 0 {
        acpi_write_pmreg(sc, ACPIREG_GPE_STS, gpe >> 3, i32::from(mask));
    }
    let en = acpi_read_pmreg(sc, ACPIREG_GPE_EN, gpe >> 3) as u8;
    acpi_write_pmreg(sc, ACPIREG_GPE_EN, gpe >> 3, i32::from(en | mask));
    0
}

/// `acpi_foundprw(node, sc)`: records a device that can wake the system. `_PRW` returns a
/// package: `pkg[0]` the GPE bit (an integer, or a GPE block and bit), `pkg[1]` the lowest
/// sleep state, `pkg[2+]` its power resources. To enable it, `_ON` of each power resource
/// and `_PSW` are evaluated.
fn acpi_foundprw(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let parent = aml_parent(w, node);
    let sta = acpi_getsta(w, parent);
    if sta & i64::from(STA_PRESENT) == 0 {
        return 0;
    }

    // `malloc(sizeof(struct acpi_wakeq), M_DEVBUF, M_NOWAIT | M_ZERO)`, before `_PRW` is
    // evaluated, as the C: none, no record and no evaluation.
    let Some(mut wq) = MBox::new(
        M_DEVBUF,
        M_NOWAIT,
        AcpiWakeq {
            q_next: ListEntry::new(),
            q_node: None,
            q_wakepkg: None,
            q_gpe: 0,
            q_state: 0,
            q_enabled: AtomicI32::new(0),
        },
    ) else {
        return 0;
    };
    let pkg = aml_evalnode(w, Some(node), &[]).ok();
    wq.q_node = parent;
    wq.q_gpe = -1;

    // Get GPE of wakeup device, and lowest sleep level
    if let Some(pkg) = &pkg
        && pkg.r#type(w) == AML_OBJTYPE_PACKAGE
        && pkg.length(w) >= 2
    {
        if let Some(v) = pkg.v_package(w, 0)
            && v.r#type(w) == AML_OBJTYPE_INTEGER
        {
            wq.q_gpe = v.v_integer(w) as i32;
        }
        if let Some(v) = pkg.v_package(w, 1)
            && v.r#type(w) == AML_OBJTYPE_INTEGER
        {
            wq.q_state = v.v_integer(w) as i32;
        }
        *wq.q_enabled.get_mut() = 0;
    }
    wq.q_wakepkg = pkg;
    sc.sc_wakedevs.get_mut(w).insert_tail(MBox::leak(wq));
    0
}

/// `acpi_toggle_wakedev(sc, node, enable)`: lets device `node` wake the machine, or not; 0,
/// or -1 when it cannot wake it.
pub fn acpi_toggle_wakedev(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId, enable: i32) -> i32 {
    for wentry in sc.sc_wakedevs.get_mut(w).iter() {
        if wentry.q_node == Some(node) {
            wentry
                .q_enabled
                .store(i32::from(enable != 0), Ordering::Relaxed);
            return 0;
        }
    }

    -1
}

/// `acpi_find_gpe(sc, gpe)`: the block of event `gpe`, if acpi0 has one.
pub fn acpi_find_gpe(sc: &AcpiSoftc, gpe: i32) -> Option<&GpeBlock> {
    if gpe >= sc.sc_lastgpe.load(Ordering::Relaxed) {
        return None;
    }
    sc.gpes().get(usize::try_from(gpe).ok()?)
}

/// `acpi_init_gpes(sc)`: allocates the GPE table, clears the events, gives each
/// `\_GPE._Lxx` (level) or `_Exx` (edge) method its event, and records the wakeup devices.
pub fn acpi_init_gpes(w: &mut AmlLock, sc: &AcpiSoftc) {
    let lastgpe = i32::from(sc.fadt().gpe0_blk_len) << 2;
    sc.sc_lastgpe.store(lastgpe, Ordering::Relaxed);

    // Allocate GPE table
    let n = usize::try_from(lastgpe).unwrap_or(0);
    let Some(table) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| GpeBlock::new()) else {
        kpanic(format_args!("acpi_init_gpes: out of memory"));
    };
    let _ = sc.gpe_table.set(table);

    // Clear GPE status
    acpi_disable_allgpes(sc);
    let root = Some(aml_root());
    for idx in 0..lastgpe {
        // Search Level-sensitive GPES
        let name = format!("\\_GPE._L{idx:02X}");
        let mut gpe = aml_searchname(w, root, name.as_bytes());
        if let Some(g) = gpe {
            let h = GpeHandler {
                func: acpi_gpe,
                arg: GpeArg::Method(g),
            };
            acpi_set_gpehandler(w, sc, idx, Some(h), GPE_LEVEL);
        }
        if gpe.is_none() {
            // Search Edge-sensitive GPES
            let name = format!("\\_GPE._E{idx:02X}");
            gpe = aml_searchname(w, root, name.as_bytes());
            if let Some(g) = gpe {
                let h = GpeHandler {
                    func: acpi_gpe,
                    arg: GpeArg::Method(g),
                };
                acpi_set_gpehandler(w, sc, idx, Some(h), GPE_EDGE);
            }
        }
    }
    aml_find_node(w, aml_root(), b"_PRW", &mut |w, n| acpi_foundprw(w, sc, n));
}

/// `acpi_init_pm(sc)`: finds the sleep and resume methods.
pub fn acpi_init_pm(w: &mut AmlLock, sc: &AcpiSoftc) {
    let root = Some(aml_root());
    let find = |name: &[u8]| aml_searchname(w, root, name);
    let _ = sc.sc_pm.set(AcpiPm {
        tts: find(b"_TTS"),
        pts: find(b"_PTS"),
        wak: find(b"_WAK"),
        bfs: find(b"_BFS"),
        gts: find(b"_GTS"),
        sst: find(b"_SI_._SST"),
    });
}

/// `acpi_init_states(sc)`: reads the `SLP_TYP` values of each sleep state the firmware
/// has (`\_S0_` .. `\_S5_`) and prints them.
pub fn acpi_init_states(w: &mut AmlLock, sc: &AcpiSoftc) {
    let root = Some(aml_root());
    let mut types = [AcpiSleeptype {
        slp_typa: -1,
        slp_typb: -1,
    }; 6];

    kprintf!("\n{}: sleep states", devname(sc));
    for i in ACPI_STATE_S0..=ACPI_STATE_S5 {
        let name = format!("_S{i}_");
        let Ok(res) = aml_evalname(w, root, name.as_bytes(), &[]) else {
            continue;
        };
        if res.r#type(w) != AML_OBJTYPE_PACKAGE || res.length(w) < 2 {
            continue;
        }
        let a = res.v_package(w, 0);
        let b = res.v_package(w, 1);
        types[usize::from(i)] = AcpiSleeptype {
            slp_typa: aml_val2int(w, a.as_deref()) as i32,
            slp_typb: aml_val2int(w, b.as_deref()) as i32,
        };

        kprintf!(" S{}", i);
        if i == 0 && { sc.fadt().flags } & FADT_POWER_S0_IDLE_CAPABLE != 0 {
            kprintf!("ix");
        }
    }
    let _ = sc.sc_sleeptype.set(types);
}

/// The `SLP_TYP` values of sleep state `state`, -1 for one the firmware does not have.
fn sleeptype(sc: &AcpiSoftc, state: i32) -> AcpiSleeptype {
    usize::try_from(state)
        .ok()
        .and_then(|s| sc.sc_sleeptype.get()?.get(s).copied())
        .unwrap_or(AcpiSleeptype {
            slp_typa: -1,
            slp_typb: -1,
        })
}

/// The PM1 control value of `reg` with sleep type `typ` (`SLP_EN` clear).
fn pm1_slp_typ(sc: &AcpiSoftc, reg: i32, typ: i32) -> u16 {
    let mut v = acpi_read_pmreg(sc, reg, 0) as u16;
    v &= !(ACPI_PM1_SLP_TYPX_MASK | ACPI_PM1_SLP_EN);
    v | acpi_pm1_slp_typx(typ as u16)
}

/// `acpi_sleep_pm(sc, state)`: writes the sleep type of `state` and `SLP_EN` until the
/// machine wakes (`WAK_STS`); for S5 it does not come back.
pub fn acpi_sleep_pm(sc: &AcpiSoftc, state: i32) {
    let mut retry = 0;
    let st = sleeptype(sc, state);

    // Interrupts stay off until this returns (the module docs).
    let _intr = intr_disable();

    // Clear WAK_STS bit
    acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_WAK_STS));

    // Disable BM arbitration at deep sleep and beyond
    let f = sc.fadt();
    if state >= i32::from(ACPI_STATE_S3) && { f.pm2_cnt_blk } != 0 && f.pm2_cnt_len != 0 {
        acpi_write_pmreg(sc, ACPIREG_PM2_CNT, 0, i32::from(ACPI_PM2_ARB_DIS));
    }

    // Write SLP_TYPx values
    let mut rega = pm1_slp_typ(sc, ACPIREG_PM1A_CNT, st.slp_typa);
    let mut regb = pm1_slp_typ(sc, ACPIREG_PM1B_CNT, st.slp_typb);
    acpi_write_pmreg(sc, ACPIREG_PM1A_CNT, 0, i32::from(rega));
    acpi_write_pmreg(sc, ACPIREG_PM1B_CNT, 0, i32::from(regb));

    // Loop on WAK_STS, setting the SLP_EN bits once in a while
    rega |= ACPI_PM1_SLP_EN;
    regb |= ACPI_PM1_SLP_EN;
    loop {
        if retry == 0 {
            acpi_write_pmreg(sc, ACPIREG_PM1A_CNT, 0, i32::from(rega));
            acpi_write_pmreg(sc, ACPIREG_PM1B_CNT, 0, i32::from(regb));
        }
        retry = (retry + 1) % 100000;

        let regra = acpi_read_pmreg(sc, ACPIREG_PM1A_STS, 0) as u16;
        let regrb = acpi_read_pmreg(sc, ACPIREG_PM1B_STS, 0) as u16;
        if regra & ACPI_PM1_WAK_STS != 0 || regrb & ACPI_PM1_WAK_STS != 0 {
            break;
        }
    }
}

/// `acpi_resume_pm(sc, fromstate)`: puts PM1 back in S0 after a wake and runs `_BFS` and
/// `_WAK`.
pub fn acpi_resume_pm(w: &mut AmlLock, sc: &AcpiSoftc, fromstate: i32) {
    let s0 = sleeptype(sc, i32::from(ACPI_STATE_S0));
    let pm = sc.sc_pm.get().copied().unwrap_or_default();

    // Write SLP_TYPx values
    let rega = pm1_slp_typ(sc, ACPIREG_PM1A_CNT, s0.slp_typa);
    let regb = pm1_slp_typ(sc, ACPIREG_PM1B_CNT, s0.slp_typb);
    acpi_write_pmreg(sc, ACPIREG_PM1A_CNT, 0, i32::from(rega));
    acpi_write_pmreg(sc, ACPIREG_PM1B_CNT, 0, i32::from(regb));

    // Force SCI_EN on resume to fix horribly broken machines
    acpi_write_pmreg(
        sc,
        ACPIREG_PM1_CNT,
        0,
        (u32::from(ACPI_PM1_SCI_EN) | ACPI_FORCE_BM.load(Ordering::Relaxed)) as i32,
    );

    // Clear fixed event status
    acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_ALL_STS));

    // acpica-reference.pdf page 148 says do not call _BFS
    // 1st resume AML step: _BFS(fromstate)
    let _ = aml_node_setval(w, pm.bfs, i64::from(fromstate));

    // Enable runtime GPEs
    acpi_disable_allgpes(sc);
    acpi_enable_rungpes(w, sc);

    // 2nd resume AML step: _WAK(fromstate)
    let _ = aml_node_setval(w, pm.wak, i64::from(fromstate));

    // Clear WAK_STS bit
    acpi_write_pmreg(sc, ACPIREG_PM1_STS, 0, i32::from(ACPI_PM1_WAK_STS));

    let f = sc.fadt();
    let mut en = acpi_read_pmreg(sc, ACPIREG_PM1_EN, 0) as u16;
    if { f.flags } & FADT_PWR_BUTTON == 0 {
        en |= ACPI_PM1_PWRBTN_EN;
    }
    if { f.flags } & FADT_SLP_BUTTON == 0 {
        en |= ACPI_PM1_SLPBTN_EN;
    }
    acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en));

    // If PM2 exists, re-enable BM arbitration (reportedly some BIOS forget to)
    if { f.pm2_cnt_blk } != 0 && f.pm2_cnt_len != 0 {
        let mut rega = acpi_read_pmreg(sc, ACPIREG_PM2_CNT, 0) as u16;
        rega &= !ACPI_PM2_ARB_DIS;
        acpi_write_pmreg(sc, ACPIREG_PM2_CNT, 0, i32::from(rega));
    }
}

/// `acpi_indicator(sc, led_state)`: sets the indicator light to some state (`_SST`).
pub fn acpi_indicator(w: &mut AmlLock, sc: &AcpiSoftc, led_state: i32) {
    if SAVE_LED_STATE.load(Ordering::Relaxed) != led_state {
        let sst = sc.sc_pm.get().and_then(|pm| pm.sst);
        let _ = aml_node_setval(w, sst, i64::from(led_state));
        SAVE_LED_STATE.store(led_state, Ordering::Relaxed);
    }
}

/// `acpi_powerdown()`: enters S5 (`boot(RB_POWERDOWN)`); returns only when acpi0 did not
/// take the machine over.
///
/// XXX We are going to do AML execution but are not in the acpi thread. We do not know if
/// the acpi thread is sleeping on acpiec in some intermediate context. Wish us luck.
///
/// Who has the interpreter may never give it back, since nothing is scheduled any more
/// ([`acpi_lock_or_down`]): then the machine goes off by its registers alone.
pub fn acpi_powerdown() {
    let state = i32::from(ACPI_STATE_S5);

    if ACPI_ENABLED.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(sc) = acpi_softc() else {
        return;
    };
    let mut w = acpi_lock_or_down();

    let _s = splhigh();
    let _intr = intr_disable();
    COLD.store(true, Ordering::Relaxed);

    acpi_prepare_s5(w.as_mut(), sc);

    acpi_sleep_pm(sc, state);
    kpanic(format_args!("acpi S5 transition did not happen"));
}

/// `acpi_powerdown` as far as the registers that turn the machine off: the firmware told and what wakes
/// it armed, with the interpreter's lock; without it, only no GPE left on.
fn acpi_prepare_s5(mut w: Option<&mut AmlLock>, sc: &AcpiSoftc) {
    let state = i32::from(ACPI_STATE_S5);
    let pm = sc.sc_pm.get().copied().unwrap_or_default();

    // 1st powerdown AML step: _PTS(tostate)
    if let Some(w) = w.as_deref_mut() {
        let _ = aml_node_setval(w, pm.pts, i64::from(state));
    }

    acpi_disable_allgpes(sc);
    if let Some(w) = w {
        acpi_enable_wakegpes(w, sc, state);

        // 2nd powerdown AML step: _GTS(tostate)
        let _ = aml_node_setval(w, pm.gts, i64::from(state));
    }
}

/// `acpi_map_address(sc, gas, base, size, &ioh, &iot)`: the `size` bytes at `base` past the generic
/// address `gas` as `R`'s registers, in the space that `gas` says: memory, or I/O ports, which is what
/// no `gas` is. The C's -1 is an `Err`: `EINVAL` for a space that this machine has no registers in
/// (I/O ports on arm64) and for memory that is no device's, and what the mapping says of itself.
pub fn acpi_map_address<R: RegBlock>(
    gas: Option<&AcpiGas>,
    base: u64,
    size: usize,
) -> Result<BusRegs<R>, Errno> {
    // No GAS structure, default to I/O space
    let (at, iospace) = gas.map_or((0, GAS_SYSTEM_IOSPACE), |g| {
        (g.address, g.address_space_id.into())
    });
    let base = base.wrapping_add(at);
    match iospace {
        GAS_SYSTEM_MEMORY => acpi_bus_space_map(base, size).map(BusRegs::Mem),
        #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
        GAS_SYSTEM_IOSPACE => pio::map(base, size).map(BusRegs::Port),
        _ => Err(Errno::EINVAL),
    }
}

/// `acpi_wakeup(sc)`: tells the acpi thread there is work. From an interrupt too: no lock
/// (the thread's wait closes the window, `acpi_thread_wait`).
pub fn acpi_wakeup(sc: &AcpiSoftc) {
    sc.sc_threadwaiting.store(0, Ordering::SeqCst);
    wakeup(ptr::from_ref(sc));
}

/// The acpi thread's `while (sc->sc_threadwaiting) tsleep_nsec(sc, PWAIT, "acpi0",
/// INFSLP)`, with acpi(4)'s lock let go by the caller. The thread goes on `sc`'s sleep
/// queue before it reads the flag: an `acpi_wakeup` whose store this read missed wakes it
/// after, through that queue's lock, and one whose store it saw is not waited for.
fn acpi_thread_wait(sc: &AcpiSoftc) {
    loop {
        sleep_setup(ptr::from_ref(sc), PWAIT, "acpi0");
        let waiting = sc.sc_threadwaiting.load(Ordering::SeqCst) != 0;
        let _ = sleep_finish(INFSLP, waiting);
        if !waiting {
            break;
        }
    }
}

/// `acpi_thread(thread)`: the acpi thread: enables the fixed button events and the runtime
/// GPEs, then runs the task queue whenever it is woken, pegged to the boot CPU.
#[allow(
    clippy::needless_pass_by_value,
    reason = "a thread's function owns its counted argument (thread::Start::Shared)"
)]
fn acpi_thread<G: ProcGlue>(arg: AnyArc) {
    let Some(th) = arg.downcast_ref::<AcpiThread>() else {
        return;
    };
    let sc = th.sc;

    // AML/SMI cannot be trusted -- only run on the BSP
    sched_peg_curproc::<G>(0);

    let mut w = acpi_lock();

    // If we have an interrupt handler, we can get notification when certain status bits
    // changes in the ACPI registers, so let us enable some events we can forward to
    // userland
    if sc.sc_interrupt.load(Ordering::Relaxed) {
        sc.sc_threadwaiting.store(1, Ordering::SeqCst);

        // Enable Sleep/Power buttons if they exist
        let _s = splraise(IPL_BIO);
        let f = sc.fadt();
        let mut en = acpi_read_pmreg(sc, ACPIREG_PM1_EN, 0) as u16;
        if { f.flags } & FADT_PWR_BUTTON == 0 {
            en |= ACPI_PM1_PWRBTN_EN;
        }
        if { f.flags } & FADT_SLP_BUTTON == 0 {
            en |= ACPI_PM1_SLPBTN_EN;
        }
        acpi_write_pmreg(sc, ACPIREG_PM1_EN, 0, i32::from(en));

        // Enable handled GPEs here
        acpi_enable_rungpes(&w, sc);
    }

    while th.running.load(Ordering::Relaxed) != 0 {
        if sc.sc_threadwaiting.load(Ordering::SeqCst) != 0 {
            w.unlocked(|| acpi_thread_wait(sc));
        }
        sc.sc_threadwaiting.store(1, Ordering::SeqCst);
        if AML_BUSY.load(Ordering::Relaxed) != 0 {
            kpanic(format_args!("thread woke up to find aml was busy"));
        }

        // Run ACPI taskqueue
        while acpi_dotask(&mut w) {}
    }
}

/// `acpi_create_thread(sc)`: starts the acpi thread, once kernel threads can be made.
#[allow(
    clippy::needless_pass_by_value,
    reason = "a deferred creation owns its counted argument (thread::Start::Shared)"
)]
fn acpi_create_thread<G: ProcGlue>(arg: AnyArc) {
    let Some(th) = arg.downcast_ref::<AcpiThread>() else {
        return;
    };
    let sc = th.sc;

    if thread::create(
        devname(sc).as_bytes(),
        thread::Start::Shared(acpi_thread::<G>, arg.clone()),
    )
    .is_err()
    {
        kprintf!(
            "{}: unable to create isr thread, GPEs disabled\n",
            devname(sc)
        );
    }
}

/// `acpi_foundsectwo(node, sc)` (`__arm64__`): attaches `acpisectwo`, the Surface Pro X's
/// embedded controller.
fn acpi_foundsectwo(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let mut aaa = AcpiAttachArgs::new();
    aaa.node = aml_parent(w, node);
    aaa.name = Some(b"acpisectwo");

    acpi_config_found(w, sc, &aaa, &acpi_print);

    0
}

/// The device id a `_HID`/`_CID` value names: its string, or the EISA id of its integer.
fn hid_string(w: &AmlLock, v: &AmlValue) -> Vec<u8> {
    match v.r#type(w) {
        AML_OBJTYPE_STRING => v.v_string(w),
        AML_OBJTYPE_INTEGER => aml_eisaid(aml_val2int(w, Some(v)) as u32).to_vec(),
        _ => b"unknown".to_vec(),
    }
}

/// `acpi_foundec(node, sc)`: attaches `acpiec` for the embedded controller (`PNP0C09`).
fn acpi_foundec(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let Ok(res) = aml_evalnode(w, Some(node), &[]) else {
        return 0;
    };

    let dev = hid_string(w, &res);
    if dev != ACPI_DEV_ECD.as_bytes() {
        return 0;
    }

    // Check if we're already attached: sc->sc_ec->sc_devnode == node->parent (sc_ec stays
    // NULL: acpiec(4) is not configured).

    let mut aaa = AcpiAttachArgs::new();
    aaa.node = aml_parent(w, node);
    aaa.dev = Some(AcpiId::new(&dev));
    aaa.name = Some(b"acpiec");
    acpi_config_found(w, sc, &aaa, &acpi_print);

    0
}

/// `acpi_foundsony(node, sc)`: attaches `acpisony`.
fn acpi_foundsony(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let mut aaa = AcpiAttachArgs::new();
    aaa.node = aml_parent(w, node);
    aaa.name = Some(b"acpisony");

    acpi_config_found(w, sc, &aaa, &acpi_print);

    0
}

// Support for _DSD Device Properties.

/// `acpi_getprop(node, prop, buf, buflen)`: copies the buffer or string property `prop`
/// of the device's `_DSD` into `buf`; its length, or -1.
pub fn acpi_getprop(w: &mut AmlLock, node: NodeId, prop: &[u8], buf: &mut [u8]) -> i32 {
    let Ok(dsd) = aml_evalname(w, Some(node), b"_DSD", &[]) else {
        return -1;
    };
    let Some(props) = dsd_properties(w, &dsd, &DSD_PROP_GUID) else {
        return -1;
    };

    // Check properties.
    let want = [AML_OBJTYPE_BUFFER, AML_OBJTYPE_STRING];
    let Some(val) = dsd_property(w, &props, prop, &want) else {
        return -1;
    };
    let len = val.length(w);
    let b = val.bytes(w);
    let n = (len.max(0) as usize).min(buf.len()).min(b.len());
    buf[..n].copy_from_slice(&b[..n]);
    len
}

/// `acpi_getpropint(node, prop, defval)`: the integer property `prop` of the device's
/// `_DSD`, or `defval`.
pub fn acpi_getpropint(w: &mut AmlLock, node: NodeId, prop: &[u8], defval: u64) -> u64 {
    let Ok(dsd) = aml_evalname(w, Some(node), b"_DSD", &[]) else {
        return defval;
    };
    let Some(props) = dsd_properties(w, &dsd, &DSD_PROP_GUID) else {
        return defval;
    };

    dsd_property(w, &props, prop, &[AML_OBJTYPE_INTEGER])
        .map_or(defval, |val| val.v_integer(w) as u64)
}

/// `acpi_parsehid(node, sc, outcdev, outdev, devlen)`: the device ids of the device whose
/// `_HID` is `node`: its `_CID` (the first, for a package; empty without one) and its
/// `_HID`; `None` when `_HID` cannot be evaluated.
pub fn acpi_parsehid(w: &mut AmlLock, node: NodeId) -> Option<(AcpiId, AcpiId)> {
    let parent = aml_parent(w, node);
    let cdev = match aml_evalname(w, parent, b"_CID", &[]) {
        Ok(res) => {
            let cid = if res.r#type(w) == AML_OBJTYPE_PACKAGE && res.length(w) >= 1 {
                res.v_package(w, 0)
            } else {
                None
            };
            AcpiId::new(&match &cid {
                Some(c) => hid_string(w, c),
                None => hid_string(w, &res),
            })
        }
        Err(_) => AcpiId::new(b""),
    };

    let res = aml_evalnode(w, Some(node), &[]).ok()?;
    let dev = AcpiId::new(&hid_string(w, &res));

    Some((cdev, dev))
}

/// `acpi_attach_deps(sc, node)`: attaches first the devices the device depends on
/// (`_DEP`).
pub fn acpi_attach_deps(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) {
    let Ok(res) = aml_evalname(w, Some(node), b"_DEP", &[]) else {
        return;
    };

    if res.r#type(w) != AML_OBJTYPE_PACKAGE {
        return;
    }

    let mut node = Some(node);
    for i in 0..res.length(w).max(0) as usize {
        let Some(mut val) = res.v_package(w, i) else {
            continue;
        };
        if val.r#type(w) == AML_OBJTYPE_NAMEREF {
            let name = val
                .v_nameref(w)
                .map(|p| aml_getname(p.tail()))
                .unwrap_or_default();
            node = aml_searchrel(w, node, &name);
            if let Some(v) = node.and_then(|n| aml_nodevalue(w, n)) {
                val = v;
            }
        }
        let val = deref_objref(w, val);
        if val.r#type(w) != AML_OBJTYPE_DEVICE {
            continue;
        }
        let Some(dep) = val.node(w) else {
            continue;
        };
        if aml_node(w, dep).is_none_or(|d| d.attached != 0) {
            continue;
        }
        if let Some(hid) = aml_searchname(w, Some(dep), b"_HID") {
            acpi_foundhid(w, sc, hid);
        }
    }
}

/// `acpi_parse_resources(crsidx, crs, aaa)`: records the address ranges and interrupts of
/// a device's `_CRS` in its attach arguments.
pub fn acpi_parse_resources(_crsidx: i32, crs: &AcpiResource<'_>, aaa: &mut AcpiAttachArgs) -> i32 {
    let typ = aml_crstype(crs);
    let na = aaa.naddr;
    let ni = aaa.nirq;

    match typ {
        SR_IOPORT | SR_FIXEDPORT | LR_MEM24 | LR_MEM32 | LR_MEM32FIXED | LR_WORD | LR_DWORD
        | LR_QWORD
            if na >= aaa.addr.len() =>
        {
            return 0;
        }
        SR_IRQ | LR_EXTIRQ if ni >= aaa.irq.len() => return 0,
        _ => {}
    }

    match typ {
        SR_IOPORT | SR_FIXEDPORT => aaa.space[na] = AcpiSpace::Io,
        LR_MEM24 | LR_MEM32 | LR_MEM32FIXED => aaa.space[na] = AcpiSpace::Mem,
        LR_WORD | LR_DWORD | LR_QWORD => match crs.lr_word_type() {
            LR_TYPE_MEMORY => aaa.space[na] = AcpiSpace::Mem,
            LR_TYPE_IO => aaa.space[na] = AcpiSpace::Io,
            // Bus number range or something else; skip.
            _ => return 0,
        },
        _ => {}
    }

    let range = match typ {
        SR_IOPORT => Some((
            u64::from(crs.sr_ioport__min()),
            u64::from(crs.sr_ioport__len()),
        )),
        SR_FIXEDPORT => Some((
            u64::from(crs.sr_fioport__bas()),
            u64::from(crs.sr_fioport__len()),
        )),
        LR_MEM24 => Some((u64::from(crs.lr_m24__min()), u64::from(crs.lr_m24__len()))),
        LR_MEM32 => Some((u64::from(crs.lr_m32__min()), u64::from(crs.lr_m32__len()))),
        LR_MEM32FIXED => Some((
            u64::from(crs.lr_m32fixed__bas()),
            u64::from(crs.lr_m32fixed__len()),
        )),
        LR_WORD => Some((u64::from(crs.lr_word__min()), u64::from(crs.lr_word__len()))),
        LR_DWORD => Some((
            u64::from(crs.lr_dword__min()),
            u64::from(crs.lr_dword__len()),
        )),
        LR_QWORD => Some((crs.lr_qword__min(), crs.lr_qword__len())),
        _ => None,
    };
    if let Some((a, s)) = range {
        aaa.addr[na] = a;
        aaa.size[na] = s;
        aaa.naddr += 1;
    }

    match typ {
        SR_IRQ => {
            let mask = crs.sr_irq_irq_mask();
            aaa.irq[ni] = if mask == 0 {
                u32::MAX
            } else {
                mask.trailing_zeros()
            };
            // Default is exclusive, active-high, edge triggered.
            let flags = if aml_crslen(crs) < 4 {
                SR_IRQ_MODE
            } else {
                crs.sr_irq_irq_flags()
            };
            // Map flags to those of the extended interrupt descriptor.
            if flags & SR_IRQ_SHR != 0 {
                aaa.irq_flags[ni] |= u32::from(LR_EXTIRQ_SHR);
            }
            if flags & SR_IRQ_POLARITY != 0 {
                aaa.irq_flags[ni] |= u32::from(LR_EXTIRQ_POLARITY);
            }
            if flags & SR_IRQ_MODE != 0 {
                aaa.irq_flags[ni] |= u32::from(LR_EXTIRQ_MODE);
            }
            aaa.nirq += 1;
        }
        LR_EXTIRQ => {
            aaa.irq[ni] = crs.lr_extirq_irq(0);
            aaa.irq_flags[ni] = u32::from(crs.lr_extirq_flags());
            aaa.nirq += 1;
        }
        _ => {}
    }

    0
}

/// `acpi_parse_crs(sc, aaa)`: the device's `_CRS` into its attach arguments.
pub fn acpi_parse_crs(w: &mut AmlLock, aaa: &mut AcpiAttachArgs) {
    let Ok(res) = aml_evalname(w, aaa.node, b"_CRS", &[]) else {
        return;
    };

    aml_parse_resource(w, &res, &mut |i, crs| acpi_parse_resources(i, crs, aaa));
}

/// `acpi_foundhid(node, sc)`: attaches a driver for the device whose `_HID` is `node`
/// (unless it is skipped or left to ISA), with the resources of its `_CRS`.
fn acpi_foundhid(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let Some((cdev, dev)) = acpi_parsehid(w, node) else {
        return 0;
    };
    let Some(parent) = aml_parent(w, node) else {
        return 0;
    };

    let sta = acpi_getsta(w, Some(parent));
    if sta & i64::from(STA_PRESENT) == 0 && sta & i64::from(STA_DEV_OK) == 0 {
        return 1;
    }
    if sta & i64::from(STA_ENABLED) == 0 {
        return 0;
    }

    let cca = aml_evalinteger(w, Some(parent), b"_CCA", &[]).unwrap_or(1);

    acpi_attach_deps(w, sc, parent);

    let mut aaa = AcpiAttachArgs::new();
    aaa.dmat = if cca != 0 {
        sc.sc_cc_dmat
    } else {
        sc.sc_ci_dmat
    };
    aaa.node = Some(parent);
    aaa.dev = Some(dev);
    aaa.cdev = Some(cdev);

    if cdev.as_bytes() == ACPI_DEV_MOUSE.as_bytes()
        && SBTN_PNP.iter().any(|p| p.as_bytes() == dev.as_bytes())
    {
        MOUSE_HAS_SOFTBTN.store(1, Ordering::Relaxed);
    }

    if acpi_matchhids(&aaa, &ACPI_SKIP_HIDS, "none") != 0
        || acpi_matchhids(&aaa, &ACPI_ISA_HIDS, "none") != 0
    {
        return 0;
    }

    acpi_parse_crs(w, &mut aaa);

    aaa.dmat = acpi_iommu_device_map(w, parent, aaa.dmat);

    if aml_node(w, parent).is_some_and(|p| p.attached == 0) {
        if let Some(p) = aml_node_mut(w, parent) {
            p.attached = 1;
        }
        if acpi_matchhids(&aaa, &ACPI_QUIET_HIDS, "none") != 0 {
            acpi_config_found(w, sc, &aaa, &acpi_noprint);
        } else {
            acpi_config_found(w, sc, &aaa, &acpi_print);
        }
    }

    0
}

/// `acpi_founddock(node, sc)`: attaches `acpidock`.
fn acpi_founddock(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let mut aaa = AcpiAttachArgs::new();
    aaa.node = aml_parent(w, node);
    aaa.name = Some(b"acpidock");

    acpi_config_found(w, sc, &aaa, &acpi_print);

    0
}

/// `acpi_foundvideo(node, sc)`: attaches `acpivideo`.
fn acpi_foundvideo(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let mut aaa = AcpiAttachArgs::new();
    aaa.node = aml_parent(w, node);
    aaa.name = Some(b"acpivideo");

    acpi_config_found(w, sc, &aaa, &acpi_print);

    0
}

/// `acpi_foundsbs(node, sc)`: attaches `acpisbs` for a smart battery subsystem.
fn acpi_foundsbs(w: &mut AmlLock, sc: &AcpiSoftc, node: NodeId) -> i32 {
    let Some((cdev, dev)) = acpi_parsehid(w, node) else {
        return 0;
    };
    let Some(parent) = aml_parent(w, node) else {
        return 0;
    };

    let sta = acpi_getsta(w, Some(parent));
    if sta & i64::from(STA_PRESENT) == 0 {
        return 0;
    }

    acpi_attach_deps(w, sc, parent);

    if dev.as_bytes() != ACPI_DEV_SBS.as_bytes() {
        return 0;
    }

    if aml_node(w, parent).is_none_or(|p| p.attached != 0) {
        return 0;
    }

    let mut aaa = AcpiAttachArgs::new();
    aaa.node = Some(parent);
    aaa.dev = Some(dev);
    aaa.cdev = Some(cdev);

    acpi_config_found(w, sc, &aaa, &acpi_print);
    if let Some(p) = aml_node_mut(w, parent) {
        p.attached = 1;
    }

    0
}

/// `acpi_record_event(sc, type)`: tells the processes that opened acpi(4) about a power
/// event; 1 when none did.
pub fn acpi_record_event(sc: &AcpiSoftc, r#type: u32) -> i32 {
    if sc.sc_flags.load(Ordering::Relaxed) & SCFLAG_OPEN == 0 {
        return 1;
    }

    ACPI_EVINDEX.fetch_add(1, Ordering::Relaxed);
    let _ = r#type;
    let _ = unported!("acpi_record_event: knote_locked(sc_note) (acpi_apm.c)");
    0
}

/// Forgets the tasks queued for the acpi thread, for a host test that starts the
/// interpreter afresh (`aml_test_reset`, which calls it): they name nodes of the namespace
/// it forgets. The items are leaked, never given back (`testing.md`).
#[cfg(any(test, feature = "doubles"))]
pub fn acpi_taskq_test_reset() {
    core::mem::forget(core::mem::replace(
        &mut *ACPI_TASKQ.lock(),
        OwnedSlist::new(),
    ));
}

#[cfg(test)]
std::thread_local! {
    /// The GPEs `acpi_enable_onegpe` enabled on this thread, oldest first: arm64 maps no
    /// fixed register (the module docs), so the write goes nowhere and a test reads the
    /// enables here.
    static ENABLED_GPES: core::cell::RefCell<Vec<i32>> =
        const { core::cell::RefCell::new(Vec::new()) };
}

/// The GPEs `acpi_enable_onegpe` enabled on this thread since the last call.
#[cfg(test)]
fn take_enabled_gpes() -> Vec<i32> {
    ENABLED_GPES.with(|e| core::mem::take(&mut *e.borrow_mut()))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of acpi(4)'s core. The firmware's tables are written into page-aligned host
    // memory through a device mapping and read back by acpi0 through its own (`acpi_map`),
    // as on a machine; the namespace is the interpreter's, reset under its tests' lock. The
    // acpi0 of a test is a softc of its own that is never published (`acpi_softc` is the
    // process's, set once), so what reads `acpi_softc` (`acpi_gasio`) sees no acpi0.

    use core::mem::offset_of;
    use std::boxed::Box;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec;

    use hal::dev::mmio::DevCache;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::acpi::amltypes::AmlObj;
    use crate::dev::acpi::dsdt::{
        AML_TEST_LOCK, SR_IRQ_MODE, SR_IRQ_POLARITY, SR_IRQ_SHR, aml_test_reset,
    };
    use crate::dev::device::{ConfigRow, DV_DULL, Device, DriverOps, FSTATE_NOTFOUND, Ident};
    use crate::dev::pci::pcivar::FakeChipset;
    use crate::testutil;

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
        assert!(acpi_softc().is_none());
        assert_eq!(
            acpi_gasio(ACPI_IOWRITE, GAS_SYSTEM_MEMORY, 0x1000, 4, 8, &mut buffer),
            -1
        );
    }

    /// The interpreter's values and the witness, one test at a time (the witness's holder is
    /// the test's thread).
    fn values() -> (MutexGuard<'static, ()>, AmlLock) {
        testutil::install();
        let ns = AML_TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        (ns, acpi_lock())
    }

    /// acpi0's row: the node is made by hand, never attached through it.
    struct Row;
    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            panic!("acpi0 is made by hand")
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

    fn no_powerbutton() {}

    /// Kernel memory and its maps, a fresh namespace and the witness, and an acpi0 softc of
    /// the test's own. Fields drop in order: the witness, the namespace's lock, the memory.
    struct Machine {
        w: AmlLock,
        sc: &'static AcpiSoftc,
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
        let mut xname = [0u8; 16];
        xname[..5].copy_from_slice(b"acpi0");
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        let softc = MArc::erase(MArc::new(M_DEVBUF, M_WAITOK, ()).expect("softc"));
        let dev = Device::new(&id, 0, softc);
        let sc = Box::leak(Box::new(AcpiSoftc::new(dev, None, None, no_powerbutton)));
        Machine {
            w,
            sc,
            _ns: ns,
            _mem: mem,
        }
    }

    const PAGE: usize = 4096;

    /// Four pages of host memory for the firmware's tables: their physical address.
    fn firmware() -> u64 {
        #[repr(C, align(4096))]
        struct Pages([u8; 4 * PAGE]);
        let p = Box::into_raw(Box::new(Pages([0; 4 * PAGE])));
        p.expose_provenance() as u64
    }

    /// Writes `bytes` at physical address `pa`, as the firmware left them.
    fn poke(pa: u64, bytes: &[u8]) {
        let m = crate::vm::km::map_device::<Untyped>(
            Paddr::new(pa as usize),
            bytes.len(),
            DevCache::Device,
        )
        .expect("map");
        for (i, &b) in bytes.iter().enumerate() {
            m.write_at::<u8>(i, b);
        }
        crate::vm::km::unmap_device(m);
    }

    /// A table: its header (`sig`, revision `rev`, the OEM's ids), `body`, and the checksum
    /// that makes its bytes sum to zero.
    fn table(sig: &[u8; 4], rev: u8, oem: &[u8; 6], tbl: &[u8; 8], body: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; size_of::<AcpiTableHeader>()];
        t[..4].copy_from_slice(sig);
        t.extend_from_slice(body);
        let len = u32::try_from(t.len()).expect("length");
        let at = offset_of!(AcpiTableHeader, length);
        t[at..at + 4].copy_from_slice(&len.to_le_bytes());
        t[offset_of!(AcpiTableHeader, revision)] = rev;
        let at = offset_of!(AcpiTableHeader, oemid);
        t[at..at + 6].copy_from_slice(oem);
        let at = offset_of!(AcpiTableHeader, oemtableid);
        t[at..at + 8].copy_from_slice(tbl);
        let sum = t.iter().fold(0u8, |s, &b| s.wrapping_add(b));
        t[offset_of!(AcpiTableHeader, checksum)] = 0u8.wrapping_sub(sum);
        t
    }

    /// A FADT's body (the bytes after its header), each field written at its offset.
    struct FadtBody(Vec<u8>);
    impl FadtBody {
        fn new() -> Self {
            Self(vec![
                0u8;
                size_of::<AcpiFadt>() - size_of::<AcpiTableHeader>()
            ])
        }
        fn put(&mut self, off: usize, v: &[u8]) -> &mut Self {
            let at = off - size_of::<AcpiTableHeader>();
            self.0[at..at + v.len()].copy_from_slice(v);
            self
        }
        fn fadt(&self, rev: u8) -> AcpiFadt {
            fadt_of(&table(FADT_SIG, rev, b"EMIBSD", b"EMIBSDFA", &self.0)).expect("fadt")
        }
    }

    /// The signatures of acpi0's table list, in order.
    fn listed(m: &Machine) -> Vec<[u8; 4]> {
        m.sc.sc_tables
            .get(&m.w)
            .iter()
            .map(|q| q.q_table[..4].try_into().expect("signature"))
            .collect()
    }

    #[test]
    fn tables_are_copied_checked_and_listed() {
        let mut m = machine();
        let b = firmware();
        let hlen = size_of::<AcpiTableHeader>() as u32;

        // The tables the XSDT lists: the FADT; an SSDT whose checksum is off (printed, kept);
        // a header shorter than itself (refused: row 435); an APIC with the OEM's ids.
        let mut fb = FadtBody::new();
        fb.put(
            offset_of!(AcpiFadt, dsdt),
            &((b + 0x800) as u32).to_le_bytes(),
        );
        poke(
            b + 0x200,
            &table(FADT_SIG, 6, b"EMIBSD", b"EMIBSDFA", &fb.0),
        );
        let mut ssdt = table(SSDT_SIG, 2, b"EMIBSD", b"EMIBSDSS", &[0x10, 0x20]);
        ssdt[37] ^= 1;
        poke(b + 0x400, &ssdt);
        let mut short = table(b"BAD!", 2, b"EMIBSD", b"EMIBSDBA", &[]);
        short[4..8].copy_from_slice(&(hlen - 16).to_le_bytes());
        poke(b + 0x600, &short);
        poke(
            b + 0x700,
            &table(b"APIC", 3, b"EMIBSD", b"EMIBSDTB", &[1, 2, 3, 4]),
        );
        poke(b + 0x800, &table(b"DSDT", 2, b"EMIBSD", b"EMIBSDDS", &[]));

        // The XSDT: five entries (an address 0 among them, skipped) and a stray half entry.
        let mut entries = Vec::new();
        for a in [b + 0x200, 0, b + 0x400, b + 0x600, b + 0x700] {
            entries.extend_from_slice(&a.to_le_bytes());
        }
        entries.extend_from_slice(&[0xff; 4]);
        poke(
            b + 0x100,
            &table(b"XSDT", 1, b"EMIBSD", b"EMIBSDXS", &entries),
        );

        // The RSDP, revision 2, with its XSDT.
        let mut rsdp = vec![0u8; size_of::<AcpiRsdp>()];
        rsdp[..8].copy_from_slice(b"RSD PTR ");
        rsdp[offset_of!(AcpiRsdp1, revision)] = 2;
        let at = offset_of!(AcpiRsdp, rsdp_xsdt);
        rsdp[at..at + 8].copy_from_slice(&(b + 0x100).to_le_bytes());
        poke(b, &rsdp);

        let mut r = [0u8; size_of::<AcpiRsdp>()];
        let rsdp = acpi_read(b, &mut r)
            .and_then(|()| pod_from_bytes::<AcpiRsdp>(&r))
            .expect("rsdp");
        let first = TBLID.load(Ordering::Relaxed);
        let (out, (reqs, _)) = (
            testutil::malloc_out(M_DEVBUF),
            testutil::malloc_requests(M_DEVBUF),
        );
        assert_eq!(acpi_loadtables(&mut m.w, m.sc, &rsdp), 0);
        assert_eq!(listed(&m), [*b"FACP", *b"SSDT", *b"APIC"]);
        // The copies are M_DEVBUF, as the C's (acpi.c:1451): each kept table a record and
        // its bytes, held for good; the XSDT's copy made and freed again (its free(9)).
        let kept: usize =
            m.sc.sc_tables
                .get(&m.w)
                .iter()
                .map(|q| q.q_table.len())
                .sum();
        assert_eq!(
            testutil::malloc_out(M_DEVBUF) - out,
            (kept + 3 * size_of::<AcpiQ>()) as i64
        );
        assert_eq!(testutil::malloc_requests(M_DEVBUF).0 - reqs, 1 + 3 * 2);
        // Each copy takes the next id, the XSDT's (kept in no list) first.
        let ids: Vec<i32> = m.sc.sc_tables.get(&m.w).iter().map(|q| q.q_id).collect();
        assert_eq!(ids, [first + 2, first + 3, first + 4]);
        // A copy is the whole table, the header's length.
        let apic = m.sc.sc_tables.get(&m.w).iter().nth(2).expect("APIC");
        assert_eq!(apic.q_table.len(), hlen as usize + 4);
        assert_eq!(table_aml(apic.q_table), &[1, 2, 3, 4]);

        // The DSDT goes to the head; a table refused by its signature or ids, or one at
        // address 0, goes nowhere; with flag 0 the copy is made and listed nowhere.
        let dsdt = acpi_maptable(&mut m.w, m.sc, b + 0x800, None, None, None, -1);
        assert_eq!(dsdt.map(|q| q.q_table.len()), Some(hlen as usize));
        assert_eq!(listed(&m)[0], *b"DSDT");
        let apic = b + 0x700;
        let rows: &[(u64, Option<&[u8]>, Option<&[u8]>, Option<&[u8]>, bool)] = &[
            (
                apic,
                Some(b"APIC"),
                Some(b"EMIBSD"),
                Some(b"EMIBSDTB"),
                true,
            ),
            (apic, Some(b"SSDT"), None, None, false),
            (apic, Some(b"APIC"), Some(b"OTHERS"), None, false),
            (apic, Some(b"APIC"), None, Some(b"EMIBSDXX"), false),
            (apic, Some(b"AP"), None, None, false),
            (0, None, None, None, false),
            (b + 0x600, None, None, None, false),
        ];
        for &(addr, sig, oem, tbl, found) in rows {
            let q = acpi_maptable(&mut m.w, m.sc, addr, sig, oem, tbl, 0);
            assert_eq!(q.is_some(), found, "{addr:#x} {sig:?} {oem:?} {tbl:?}");
        }
        assert_eq!(listed(&m).len(), 4);

        // No XSDT (or an ACPI 1.0 RSDP) and no RSDT: nothing to load.
        let mut none = rsdp;
        none.rsdp_xsdt = 0;
        assert_eq!(acpi_loadtables(&mut m.w, m.sc, &none), Errno::ENOMEM as i32);
        assert_eq!(listed(&m).len(), 4);
    }

    /// An RSDP of revision `rev` naming the RSDT at `rsdt` and the XSDT at `xsdt`.
    fn rsdp_bytes(rev: u8, rsdt: u32, xsdt: u64) -> Vec<u8> {
        let mut r = vec![0u8; size_of::<AcpiRsdp>()];
        r[..8].copy_from_slice(b"RSD PTR ");
        r[offset_of!(AcpiRsdp1, revision)] = rev;
        let at = offset_of!(AcpiRsdp1, rsdt);
        r[at..at + 4].copy_from_slice(&rsdt.to_le_bytes());
        let at = offset_of!(AcpiRsdp, rsdp_xsdt);
        r[at..at + 8].copy_from_slice(&xsdt.to_le_bytes());
        r
    }

    #[test]
    fn the_rsdt_lists_four_byte_addresses() {
        // An RSDT's entries are 32-bit (the C's `table_offsets[]` read as `uint32_t`):
        // zero-extended, never sign-extended, the stray half entry left out. A host test
        // cannot place tables below 4 GiB (the first 4 GiB of a 64-bit macOS process are
        // its `__PAGEZERO`), so the RSDT's walk is tested over its bytes and its choice
        // through acpi_loadtables below; the XSDT's walk over memory is the test above.
        let mut body = Vec::new();
        for a in [0x1000u32, 0, 0xffff_fff0, 0x8000_0000] {
            body.extend_from_slice(&a.to_le_bytes());
        }
        body.extend_from_slice(&[0xaa, 0xbb]);
        let rsdt = table(b"RSDT", 1, b"EMIBSD", b"EMIBSDRS", &body);
        let rows: &[(&[u8], usize, &[u64])] = &[
            (&rsdt, 4, &[0x1000, 0, 0xffff_fff0, 0x8000_0000]),
            // The same bytes as an XSDT's: two whole 8-byte entries.
            (&rsdt, 8, &[0x1000, 0x8000_0000_ffff_fff0]),
            (&rsdt[..size_of::<AcpiTableHeader>() + 3], 4, &[]),
            (&rsdt[..size_of::<AcpiTableHeader>()], 4, &[]),
            (&rsdt[..10], 4, &[]),
        ];
        for &(sdt, width, want) in rows {
            let got: Vec<u64> = sdt_entries(sdt, width).collect();
            assert_eq!(got, want, "{} bytes, width {width}", sdt.len());
        }

        // An ACPI 1.0 RSDP (revision 0) walks its RSDT even with an XSDT address, as does
        // a revision 2 one without an XSDT; only a revision 2 one with an XSDT takes it.
        let mut m = machine();
        let b = firmware();
        poke(b + 0x100, &table(b"XSDT", 1, b"EMIBSD", b"EMIBSDXS", &[]));
        // (revision, XSDT address, the RSDT's and the XSDT's "couldn't map" lines, result)
        let rows: &[(u8, u64, (usize, usize), i32)] = &[
            (0, b + 0x100, (1, 0), Errno::ENOMEM as i32),
            (2, 0, (1, 0), Errno::ENOMEM as i32),
            (2, b + 0x100, (0, 0), 0),
        ];
        let lines = || {
            (
                testutil::printf_count_here("couldn't map rsdt\n"),
                testutil::printf_count_here("couldn't map xsdt\n"),
            )
        };
        for &(rev, xsdt, printed, rc) in rows {
            let r = pod_from_bytes::<AcpiRsdp>(&rsdp_bytes(rev, 0, xsdt)).expect("rsdp");
            let before = lines();
            assert_eq!(acpi_loadtables(&mut m.w, m.sc, &r), rc, "revision {rev}");
            let after = lines();
            assert_eq!(
                (after.0 - before.0, after.1 - before.1),
                printed,
                "revision {rev}, xsdt {xsdt:#x}"
            );
            assert!(listed(&m).is_empty());
        }
    }

    /// An ACPI 6.3 machine's firmware at `b`: its FACS, a DSDT with `\_S5_` and one wakeup
    /// device (`SLPB`, GPE 0x0B, S3), and an APIC, the FADT's extended pointers naming them.
    fn slpb_firmware(b: u64) {
        let mut fb = FadtBody::new();
        fb.put(offset_of!(AcpiFadt, fadt_minor), &[3])
            .put(
                offset_of!(AcpiFadt, x_firmware_ctl),
                &(b + 0x800).to_le_bytes(),
            )
            .put(offset_of!(AcpiFadt, x_dsdt), &(b + 0x600).to_le_bytes());
        poke(
            b + 0x200,
            &table(FADT_SIG, 6, b"EMIBSD", b"EMIBSDFA", &fb.0),
        );
        poke(
            b + 0x400,
            &table(b"APIC", 3, b"EMIBSD", b"EMIBSDTB", &[0; 8]),
        );
        // Name (_S5_, Package () { 5, 5 })
        // Device (SLPB) { Name (_PRW, Package () { 0x0B, 3 }) }
        let aml: &[u8] = &[
            0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x02, 0x0a, 0x05, 0x0a, 0x05, 0x5b, 0x82,
            0x11, b'S', b'L', b'P', b'B', 0x08, b'_', b'P', b'R', b'W', 0x12, 0x06, 0x02, 0x0a,
            0x0b, 0x0a, 0x03,
        ];
        poke(b + 0x600, &table(b"DSDT", 2, b"EMIBSD", b"EMIBSDDS", aml));
        let mut facs = vec![0u8; size_of::<crate::dev::acpi::acpireg::AcpiFacs>()];
        facs[..4].copy_from_slice(b"FACS");
        poke(b + 0x800, &facs);
        let mut entries = Vec::new();
        for a in [b + 0x200, b + 0x400] {
            entries.extend_from_slice(&a.to_le_bytes());
        }
        poke(
            b + 0x100,
            &table(b"XSDT", 1, b"EMIBSD", b"EMIBSDXS", &entries),
        );
        poke(b, &rsdp_bytes(2, 0, b + 0x100));
    }

    #[test]
    fn acpi0_prints_the_c_s_attach_lines() {
        let mut m = machine();
        // acpi_attach_tables makes the default objects itself.
        aml_test_reset(&mut m.w);
        let b = firmware();

        slpb_firmware(b);

        // The C's lines, byte for byte: the DSDT first in the list (acpi_maptable's -1).
        let lines = ": ACPI 6.3\nacpi0: sleep states S5\nacpi0: tables DSDT FACP APIC\n\
                     acpi0: wakeup devices SLPB(S3)\n";
        let before = testutil::printf_count_here(lines);
        assert!(acpi_attach_tables(&mut m.w, m.sc, b));
        ACPI_ENABLED.store(0, Ordering::Relaxed);
        assert_eq!(testutil::printf_count_here(lines), before + 1);
        assert!(m.sc.sc_facs.get().is_some());
        assert_eq!(m.sc.sc_major.load(Ordering::Relaxed), 6);
        assert_eq!(sleeptype(m.sc, 5).slp_typa, 5);
        assert_eq!(sleeptype(m.sc, 3).slp_typa, -1);
    }

    #[test]
    fn a_wake_device_is_toggled_in_place_and_enabled_for_its_states() {
        let mut m = machine();
        aml_test_reset(&mut m.w);
        let b = firmware();
        slpb_firmware(b);
        assert!(acpi_attach_tables(&mut m.w, m.sc, b));
        ACPI_ENABLED.store(0, Ordering::Relaxed);
        let prw = aml_searchname(&m.w, Some(aml_root()), b"\\SLPB._PRW").expect("_PRW");
        let slpb = aml_parent(&m.w, prw).expect("SLPB");

        // _PRW's package: GPE 0x0B, S3; found disabled.
        let wq = m.sc.sc_wakedevs.get(&m.w).first().expect("SLPB's record");
        assert_eq!((wq.q_node, wq.q_gpe, wq.q_state), (Some(slpb), 0x0b, 3));
        assert_eq!(wq.q_enabled.load(Ordering::Relaxed), 0);
        let _ = take_enabled_gpes();
        acpi_enable_wakegpes(&m.w, m.sc, 3);
        assert!(take_enabled_gpes().is_empty());

        // Enabled in place: its GPE for S3 and lighter, not for S4.
        assert_eq!(acpi_toggle_wakedev(&mut m.w, m.sc, slpb, 1), 0);
        assert_eq!(wq.q_enabled.load(Ordering::Relaxed), 1);
        acpi_enable_wakegpes(&m.w, m.sc, 3);
        assert_eq!(take_enabled_gpes(), [0x0b]);
        acpi_enable_wakegpes(&m.w, m.sc, 1);
        assert_eq!(take_enabled_gpes(), [0x0b]);
        acpi_enable_wakegpes(&m.w, m.sc, 4);
        assert!(take_enabled_gpes().is_empty());

        // S5: with the lock what may wake the machine from there is armed, and without it nothing is.
        let wol = ACPI_STATE_S5.into();
        assert!(wq.q_state < wol);
        acpi_prepare_s5(Some(&mut m.w), m.sc);
        assert!(take_enabled_gpes().is_empty());
        let lid = AcpiWakeq {
            q_next: ListEntry::new(),
            q_node: None,
            q_wakepkg: None,
            q_gpe: 0x1d,
            q_state: wol,
            q_enabled: AtomicI32::new(1),
        };
        let lid = MBox::new(M_DEVBUF, M_NOWAIT, lid).expect("a record");
        m.sc.sc_wakedevs
            .get_mut(&mut m.w)
            .insert_tail(MBox::leak(lid));
        acpi_prepare_s5(Some(&mut m.w), m.sc);
        assert_eq!(take_enabled_gpes(), [0x1d]);
        acpi_prepare_s5(None, m.sc);
        assert!(take_enabled_gpes().is_empty());
        for wentry in m.sc.sc_wakedevs.get(&m.w) {
            if wentry.q_gpe == 0x1d {
                wentry.q_enabled.store(0, Ordering::Relaxed);
            }
        }

        // Any nonzero enables; 0 disables; a node with no record answers -1.
        assert_eq!(acpi_toggle_wakedev(&mut m.w, m.sc, slpb, 0), 0);
        acpi_enable_wakegpes(&m.w, m.sc, 3);
        assert!(take_enabled_gpes().is_empty());
        assert_eq!(acpi_toggle_wakedev(&mut m.w, m.sc, slpb, 7), 0);
        assert_eq!(wq.q_enabled.load(Ordering::Relaxed), 1);
        assert_eq!(acpi_toggle_wakedev(&mut m.w, m.sc, prw, 1), -1);

        // The record is one M_DEVBUF block (the module docs, Deviations).
        let (out, reqs) = (
            testutil::malloc_out(M_DEVBUF),
            testutil::malloc_requests(M_DEVBUF).0,
        );
        assert_eq!(acpi_foundprw(&mut m.w, m.sc, prw), 0);
        assert_eq!(
            testutil::malloc_out(M_DEVBUF) - out,
            size_of::<AcpiWakeq>() as i64
        );
        assert_eq!(testutil::malloc_requests(M_DEVBUF).0 - reqs, 1);
        assert_eq!(m.sc.sc_wakedevs.get(&m.w).iter().count(), 3);
    }

    #[test]
    fn acpi0_says_what_it_could_not_find() {
        let mut m = machine();
        aml_test_reset(&mut m.w);
        let b = firmware();

        // No RSDP: the line of acpi_loadtables, then acpi0's.
        let lines = "couldn't map rsdt\n: can't load tables\n";
        let before = testutil::printf_count_here(lines);
        poke(b, &rsdp_bytes(0, 0, 0));
        assert!(!acpi_attach_tables(&mut m.w, m.sc, b));
        assert_eq!(testutil::printf_count_here(lines), before + 1);

        // An XSDT that lists no FADT.
        poke(b + 0x100, &table(b"XSDT", 1, b"EMIBSD", b"EMIBSDXS", &[]));
        poke(b, &rsdp_bytes(2, 0, b + 0x100));
        let before = testutil::printf_count_here(": no FADT\n");
        assert!(!acpi_attach_tables(&mut m.w, m.sc, b));
        assert_eq!(testutil::printf_count_here(": no FADT\n"), before + 1);
        assert!(m.sc.sc_fadt.get().is_none());

        // A revision 3 FADT whose FACS cannot be mapped and with no DSDT: acpi0 attaches,
        // and says so on its first line; no sleep state, no wakeup device.
        let mut fb = FadtBody::new();
        fb.put(
            offset_of!(AcpiFadt, x_firmware_ctl),
            &(u64::MAX - 7).to_le_bytes(),
        );
        poke(
            b + 0x200,
            &table(FADT_SIG, 3, b"EMIBSD", b"EMIBSDFA", &fb.0),
        );
        poke(
            b + 0x100,
            &table(
                b"XSDT",
                1,
                b"EMIBSD",
                b"EMIBSDXS",
                &(b + 0x200).to_le_bytes(),
            ),
        );
        let lines = ": ACPI 3.0 !FACS !DSDT\nacpi0: sleep states\nacpi0: tables FACP\n\
                     acpi0: wakeup devices\n";
        let before = testutil::printf_count_here(lines);
        assert!(acpi_attach_tables(&mut m.w, m.sc, b));
        ACPI_ENABLED.store(0, Ordering::Relaxed);
        assert_eq!(testutil::printf_count_here(lines), before + 1);
        assert!(m.sc.sc_facs.get().is_none());
        assert_eq!(listed(&m), [*FADT_SIG]);
    }

    #[test]
    fn the_facs_is_the_one_whose_lock_can_be_changed() {
        // Where the FADT says it is, past the start of the firmware's memory; whether acpi0 has it,
        // and its first line. An address of 0 is no FACS, which is not worth a word.
        for (at, has, line) in [
            (Some(0x400), true, ": ACPI 3.0 !DSDT\n"),
            (Some(0x404), true, ": ACPI 3.0 !DSDT\n"),
            (Some(0x401), false, ": ACPI 3.0 !FACS !DSDT\n"),
            (Some(0x402), false, ": ACPI 3.0 !FACS !DSDT\n"),
            (None, false, ": ACPI 3.0 !DSDT\n"),
        ] {
            let mut m = machine();
            let b = firmware();
            let mut fb = FadtBody::new();
            fb.put(
                offset_of!(AcpiFadt, x_firmware_ctl),
                &at.map_or(0, |at: u64| b + at).to_le_bytes(),
            );
            poke(
                b + 0x200,
                &table(FADT_SIG, 3, b"EMIBSD", b"EMIBSDFA", &fb.0),
            );
            let list = (b + 0x200).to_le_bytes();
            poke(b + 0x100, &table(b"XSDT", 1, b"EMIBSD", b"EMIBSDXS", &list));
            poke(b, &rsdp_bytes(2, 0, b + 0x100));
            let before = testutil::printf_count_here(line);
            assert!(acpi_attach_tables(&mut m.w, m.sc, b));
            ACPI_ENABLED.store(0, Ordering::Relaxed);
            assert_eq!(testutil::printf_count_here(line), before + 1, "{at:x?}");
            assert_eq!(m.sc.sc_facs.get().is_some(), has, "{at:x?}");
        }
    }

    #[test]
    fn a_short_fadt_reads_as_zeros_past_its_end() {
        // Row 436: the FADT is a copy, zero-filled past a short table.
        let mut fb = FadtBody::new();
        fb.put(offset_of!(AcpiFadt, smi_cmd), &0xb2u32.to_le_bytes());
        fb.put(
            offset_of!(AcpiFadt, flags),
            &FADT_HW_REDUCED_ACPI.to_le_bytes(),
        );
        let full = table(FADT_SIG, 6, b"EMIBSD", b"EMIBSDFA", &fb.0);
        let cut = offset_of!(AcpiFadt, flags);
        let f = fadt_of(&full[..cut]).expect("fadt");
        assert_eq!({ f.smi_cmd }, 0xb2);
        assert_eq!({ f.flags }, 0);
        assert_eq!(
            { fadt_of(&full).expect("fadt").flags },
            FADT_HW_REDUCED_ACPI
        );
        assert!(fadt_of(&[]).is_some_and(|f| f.hdr.revision == 0));
    }

    #[test]
    fn pm_registers_follow_the_fadt() {
        let m = machine();
        // A revision 1 FADT with only the A blocks: the B blocks stay unmapped (row 439: the
        // C's stale `addr` gives them the A control block's address).
        let mut fb = FadtBody::new();
        fb.put(offset_of!(AcpiFadt, smi_cmd), &0xb2u32.to_le_bytes())
            .put(offset_of!(AcpiFadt, acpi_enable), &[0xa0])
            .put(offset_of!(AcpiFadt, pm1a_evt_blk), &0x400u32.to_le_bytes())
            .put(offset_of!(AcpiFadt, pm1a_cnt_blk), &0x404u32.to_le_bytes())
            .put(offset_of!(AcpiFadt, gpe0_blk), &0x420u32.to_le_bytes())
            .put(offset_of!(AcpiFadt, pm1_evt_len), &[4])
            .put(offset_of!(AcpiFadt, pm1_cnt_len), &[2])
            .put(offset_of!(AcpiFadt, gpe0_blk_len), &[8]);
        let _ = m.sc.sc_fadt.set(fb.fadt(1));
        acpi_map_pmregs(m.sc);

        // (the register, its address, size and width)
        let rows: &[(i32, i32, i32, i32)] = &[
            (ACPIREG_PM1A_STS, 0x400, 2, 2),
            (ACPIREG_PM1A_EN, 0x402, 2, 2),
            (ACPIREG_PM1A_CNT, 0x404, 2, 2),
            (ACPIREG_PM1B_STS, 0, 0, 0),
            (ACPIREG_PM1B_EN, 0, 0, 0),
            (ACPIREG_PM1B_CNT, 0, 0, 0),
            (ACPIREG_PM2_CNT, 0, 0, 0),
            (ACPIREG_GPE0_STS, 0x420, 4, 1),
            (ACPIREG_GPE0_EN, 0x424, 4, 1),
            (ACPIREG_GPE1_STS, 0, 0, 0),
            (ACPIREG_SMICMD, 0xb2, 1, 1),
        ];
        for &(reg, addr, size, access) in rows {
            let r = pmreg(m.sc, reg).expect("a fixed register");
            assert!(r.ioh.is_none());
            assert_eq!(
                (r.addr, r.size, r.access),
                (addr, size, access),
                "reg {reg}"
            );
        }
        assert_eq!(
            pmreg(m.sc, ACPIREG_PM1A_EN).and_then(|r| r.name),
            Some("pm1a_en")
        );
        assert!(pmreg(m.sc, ACPIREG_MAXREG as i32).is_none());
        assert!(pmreg(m.sc, -1).is_none());

        // arm64 has no port space: every register reads 0, and SCI_EN never comes.
        assert_eq!(acpi_read_pmreg(m.sc, ACPIREG_PM1_CNT, 0), 0);
        assert_eq!(acpi_read_pmreg(m.sc, ACPIREG_GPE_EN, 3), 0);
        assert_eq!(acpi_enable(m.sc), Err(Errno::ETIMEDOUT));
        assert_eq!(acpi_interrupt(m.sc), 0);
        drop(m);

        // A revision 3 FADT with the extended blocks only, as a firmware may write them: an
        // access size no shift can give (row 441: no width, the C's int shift is undefined)
        // and addresses at the top of the space (the enable halves wrap, as the C's
        // bus_addr_t; the C's int addr keeps the low word).
        let m = machine();
        let gas = |access_size: u8, addr: u64| {
            let mut g = [0u8; 12];
            g[1] = 32;
            g[3] = access_size;
            g[4..].copy_from_slice(&addr.to_le_bytes());
            g
        };
        let mut fb = FadtBody::new();
        fb.put(offset_of!(AcpiFadt, pm1_evt_len), &[4])
            .put(offset_of!(AcpiFadt, pm1_cnt_len), &[2])
            .put(offset_of!(AcpiFadt, gpe0_blk_len), &[8])
            .put(offset_of!(AcpiFadt, x_pm1a_evt_blk), &gas(0x40, u64::MAX))
            .put(
                offset_of!(AcpiFadt, x_pm1a_cnt_blk),
                &gas(31, 0x1_0000_0404),
            )
            .put(offset_of!(AcpiFadt, x_gpe0_blk), &gas(2, u64::MAX - 1));
        let _ = m.sc.sc_fadt.set(fb.fadt(3));
        acpi_map_pmregs(m.sc);
        // (the register, its address, size and width)
        let rows: &[(i32, i32, i32, i32)] = &[
            (ACPIREG_PM1A_STS, -1, 2, 0),
            (ACPIREG_PM1A_EN, 1, 2, 0),
            (ACPIREG_PM1A_CNT, 0x404, 2, 0),
            (ACPIREG_GPE0_STS, -2, 4, 4),
            (ACPIREG_GPE0_EN, 2, 4, 4),
        ];
        for &(reg, addr, size, access) in rows {
            let r = pmreg(m.sc, reg).expect("a fixed register");
            assert!(r.ioh.is_none());
            assert_eq!(
                (r.addr, r.size, r.access),
                (addr, size, access),
                "reg {reg}"
            );
        }
    }

    #[test]
    fn a_fixed_register_is_accessed_by_its_width_and_not_past_its_end() {
        for (size, access, offset, width) in [
            // PM1's blocks, whole; the C's `min(size, access)`.
            (2, 2, 0, Some(2)),
            (4, 2, 0, Some(2)),
            (4, 2, 2, Some(2)),
            (1, 1, 0, Some(1)),
            (4, 4, 0, Some(4)),
            (1, 4, 0, Some(1)),
            // GPE0's bytes.
            (4, 1, 3, Some(1)),
            (8, 1, 7, Some(1)),
            // Past the register's end, before it, none, and a size that is no width.
            (4, 2, 3, None),
            (8, 4, 5, None),
            (4, 1, 4, None),
            (4, 4, -1, None),
            (0, 0, 0, None),
            (2, 0, 0, None),
            (3, 4, 0, None),
        ] {
            assert_eq!(
                pm_width(size, access, offset),
                width,
                "{size} {access} {offset}"
            );
        }
    }

    #[test]
    fn gpe0_s_registers_are_accessed_a_byte_at_a_time() {
        use crate::dev::machine::acpi_machdep::testports;
        use hal::dev::pio::{peek, poke, port_test_reset, written};
        /// Four bytes of status and four of enable.
        const STS: u16 = 0x620;
        const EN: u16 = 0x624;

        // The legacy block, then the extended one by each access width: any, 1, 2, 4 and 8 bytes.
        for wide in [None, Some(0), Some(1), Some(2), Some(3)] {
            let mut m = machine();
            port_test_reset();
            crate::dev::pio::pio_test_reset();
            let _ports = testports::have_ports();
            let mut fb = FadtBody::new();
            fb.put(offset_of!(AcpiFadt, gpe0_blk_len), &[8]);
            match wide {
                None => fb.put(
                    offset_of!(AcpiFadt, gpe0_blk),
                    &u32::from(STS).to_le_bytes(),
                ),
                Some(access_size) => {
                    let at = offset_of!(AcpiFadt, x_gpe0_blk);
                    fb.put(at, &[GAS_SYSTEM_IOSPACE as u8, 64, 0, access_size]);
                    fb.put(at + 4, &u64::from(STS).to_le_bytes())
                }
            };
            let _ = m.sc.sc_fadt.set(fb.fadt(3));
            acpi_map_pmregs(m.sc);
            acpiwqpool_init();
            let en = || [0, 1, 2, 3].map(|i| peek(EN + i));

            // Every event off, and its status cleared.
            acpi_init_gpes(&mut m.w, m.sc);
            let want: Vec<_> = (0..4)
                .flat_map(|i| [(EN + i, 0), (STS + i, 0xff)])
                .collect();
            assert_eq!(written(), want, "{wide:?}");

            // One turned on: its neighbours' bytes are not written.
            for (i, b) in [0x01, 0x80, 0x42, 0x10].into_iter().enumerate() {
                poke(EN + i as u16, b);
                poke(STS + i as u16, 0);
            }
            acpi_enable_onegpe(m.sc, 18);
            assert_eq!(en(), [0x01, 0x80, 0x46, 0x10], "{wide:?}");

            // An event in each of two bytes, both pending: each is masked, and each is queued.
            poke(STS, 0x01);
            poke(STS + 1, 0x80);
            assert_eq!(acpi_interrupt(m.sc), 1);
            assert_eq!(en(), [0, 0, 0x46, 0x10], "{wide:?}");
            let active = |gpe: usize| m.sc.gpes()[gpe].active.load(Ordering::Relaxed);
            assert_eq!([0, 15].map(active), [1, 1], "{wide:?}");
            assert!(acpi_dotask(&mut m.w) && acpi_dotask(&mut m.w));
            assert!(!acpi_dotask(&mut m.w));

            // The second handled: its own status cleared and itself on again, no other.
            let method = GpeArg::Method(aml_root());
            let h = GpeHandler {
                func: acpi_gpe,
                arg: GpeArg::Method(aml_root()),
            };
            assert_eq!(
                acpi_set_gpehandler(&mut m.w, m.sc, 15, Some(h), GPE_LEVEL),
                0
            );
            let before = written().len();
            acpi_gpe(&mut m.w, m.sc, 15, &method);
            assert_eq!(
                written()[before..],
                [(STS + 1, 0x80), (EN + 1, 0x80)],
                "{wide:?}"
            );
            assert_eq!(en(), [0, 0x80, 0x46, 0x10], "{wide:?}");
        }
        crate::dev::pio::pio_test_reset();
        port_test_reset();
    }

    #[test]
    fn a_hardware_reduced_machine_is_always_in_acpi_mode() {
        let m = machine();
        let mut fb = FadtBody::new();
        fb.put(
            offset_of!(AcpiFadt, flags),
            &FADT_HW_REDUCED_ACPI.to_le_bytes(),
        );
        let _ = m.sc.sc_fadt.set(fb.fadt(6));
        m.sc.sc_hw_reduced.store(1, Ordering::Relaxed);
        acpi_map_pmregs(m.sc);

        let sci = i32::from(ACPI_PM1_SCI_EN);
        assert_eq!(acpi_read_pmreg(m.sc, ACPIREG_PM1B_CNT, 0), sci);
        assert_eq!(acpi_read_pmreg(m.sc, ACPIREG_PM1_CNT, 0), sci);
        // No SLEEP_STATUS_REG: PM1A_STS is the (absent) register.
        assert_eq!(acpi_read_pmreg(m.sc, ACPIREG_PM1A_STS, 0), 0);
        assert_eq!(acpi_enable(m.sc), Ok(()));
    }

    fn gpe_handler(_w: &mut AmlLock, _sc: &AcpiSoftc, _gpe: i32, _arg: &GpeArg) -> i32 {
        0
    }

    #[test]
    fn gpe_handlers_are_checked_as_in_c() {
        let mut m = machine();
        let mut fb = FadtBody::new();
        fb.put(offset_of!(AcpiFadt, gpe0_blk_len), &[2]);
        let _ = m.sc.sc_fadt.set(fb.fadt(2));
        acpi_init_gpes(&mut m.w, m.sc);
        assert_eq!(m.sc.sc_lastgpe.load(Ordering::Relaxed), 8);
        assert_eq!(m.sc.gpes().len(), 8);

        let h = || {
            Some(GpeHandler {
                func: gpe_handler,
                arg: GpeArg::Method(aml_root()),
            })
        };
        let einval = -(Errno::EINVAL as i32);
        // (the event, a handler, the flags, the answer)
        let rows: &[(i32, bool, i32, i32)] = &[
            (8, true, GPE_LEVEL, einval),
            (3, false, GPE_LEVEL, einval),
            (3, true, GPE_LEVEL | GPE_EDGE, einval),
            (3, true, 0, einval),
            (3, true, GPE_LEVEL, 0),
            (3, true, GPE_EDGE, 0),
        ];
        for &(gpe, with, flags, want) in rows {
            let handler = if with { h() } else { None };
            assert_eq!(
                acpi_set_gpehandler(&mut m.w, m.sc, gpe, handler, flags),
                want,
                "gpe {gpe} flags {flags}"
            );
        }
        let b = acpi_find_gpe(m.sc, 3).expect("gpe 3");
        assert_eq!(b.flags.load(Ordering::Relaxed), GPE_EDGE);
        assert!(b.handler.get(&m.w).is_some());
        assert!(acpi_find_gpe(m.sc, 8).is_none());
        assert!(acpi_find_gpe(m.sc, -1).is_none());

        // No _PRW in the namespace: no wakeup device to toggle; and no queued task.
        assert!(m.sc.sc_wakedevs.get(&m.w).is_empty());
        assert_eq!(acpi_toggle_wakedev(&mut m.w, m.sc, aml_root(), 1), -1);
        assert!(!acpi_dotask(&mut m.w));
    }

    #[test]
    fn hids_match_as_in_c() {
        let mut aa = AcpiAttachArgs::new();
        aa.dev = Some(AcpiId::new(b"PNP0C0F"));
        aa.cdev = Some(AcpiId::new(b"PNP0400"));
        // Without a node nothing matches (the C's `aaa_node == NULL`).
        assert_eq!(acpi_matchhids(&aa, &ACPI_SKIP_HIDS, "none"), 0);
        aa.node = Some(aml_root());
        // The _HID first, then the _CID; whole ids only.
        assert_eq!(acpi_matchhids(&aa, &ACPI_SKIP_HIDS, "none"), 2);
        assert_eq!(acpi_matchhids(&aa, &ACPI_ISA_HIDS, "none"), 1);
        assert_eq!(acpi_matchhids(&aa, &ACPI_QUIET_HIDS, "none"), 0);
        assert_eq!(_acpi_matchhids(b"PNP0C0", &ACPI_SKIP_HIDS), 0);
        assert_eq!(_acpi_matchhids(b"PNP0C0FF", &ACPI_SKIP_HIDS), 0);
        assert_eq!(_acpi_matchhids(b"ACPI0007", &ACPI_QUIET_HIDS), 1);
        aa.dev = None;
        assert_eq!(acpi_matchhids(&aa, &ACPI_ISA_HIDS, "none"), 0);
    }

    /// The bytes of a resource template: a buffer value for `aml_parse_resource`.
    fn resources(parts: &[&[u8]]) -> AmlValueRef {
        let mut b = parts.concat();
        b.extend_from_slice(&[0x79, 0x00]);
        AmlValue::buffer(&b).into_ref()
    }

    #[test]
    fn resources_fill_the_attach_args() {
        let (_ns, w) = values();
        let irq4: &[u8] = &[0x22, 0x10, 0x00];
        let irq_none_shared: &[u8] = &[0x23, 0x00, 0x00, SR_IRQ_SHR | SR_IRQ_POLARITY];
        let ioport: &[u8] = &[0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08];
        let mem: &[u8] = &[
            0x86, 0x09, 0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0x00, 0x10, 0x00, 0x00,
        ];
        let extirq: &[u8] = &[0x89, 0x06, 0x00, 0x0b, 0x01, 33, 0, 0, 0];
        // A word range of bus numbers (type 2): _MIN 3, _MAX 9.
        let busnr: &[u8] = &[
            0x88, 0x0d, 0x00, 0x02, 0x0c, 0x00, 0x00, 0x00, 0x03, 0x00, 0x09, 0x00, 0x00, 0x00,
            0x07, 0x00,
        ];
        let crs = resources(&[irq4, irq_none_shared, ioport, mem, extirq, busnr]);

        let mut aaa = AcpiAttachArgs::new();
        aml_parse_resource(&w, &crs, &mut |i, r| acpi_parse_resources(i, r, &mut aaa));
        assert_eq!(aaa.naddr, 2);
        assert_eq!(
            (aaa.addr[0], aaa.size[0], aaa.space[0]),
            (0x3f8, 8, AcpiSpace::Io)
        );
        assert_eq!(
            (aaa.addr[1], aaa.size[1], aaa.space[1]),
            (0x0900_0000, 0x1000, AcpiSpace::Mem)
        );
        assert_eq!(aaa.nirq, 3);
        // A short IRQ descriptor is exclusive, active-high, edge-triggered; an empty mask is
        // the C's `ffs(0) - 1`.
        assert_eq!(
            (aaa.irq[0], aaa.irq_flags[0]),
            (4, u32::from(LR_EXTIRQ_MODE))
        );
        assert_eq!(
            (aaa.irq[1], aaa.irq_flags[1]),
            (u32::MAX, u32::from(LR_EXTIRQ_SHR | LR_EXTIRQ_POLARITY))
        );
        assert_eq!((aaa.irq[2], aaa.irq_flags[2]), (33, 0x0b));
        assert_eq!(SR_IRQ_MODE, 1);

        // At most eight ranges and eight interrupts are kept.
        let many: Vec<&[u8]> = [ioport; 9].into_iter().chain([irq4; 9]).collect();
        let mut aaa = AcpiAttachArgs::new();
        aml_parse_resource(&w, &resources(&many), &mut |i, r| {
            acpi_parse_resources(i, r, &mut aaa)
        });
        assert_eq!((aaa.naddr, aaa.nirq), (8, 8));

        // The bus number range is acpi_getminbus's; _MIN above _MAX is refused.
        let mut bbn = -1;
        aml_parse_resource(&w, &resources(&[busnr]), &mut |i, r| {
            acpi_getminbus(i, r, &mut bbn)
        });
        assert_eq!(bbn, 3);
        let mut bad = busnr.to_vec();
        bad[8] = 0x0a;
        let mut bbn = -1;
        aml_parse_resource(&w, &resources(&[&bad]), &mut |i, r| {
            acpi_getminbus(i, r, &mut bbn)
        });
        assert_eq!(bbn, -1);
    }

    #[test]
    fn device_properties_are_found_by_name_and_type() {
        let (_ns, w) = values();
        let pkg = |v: Vec<AmlValueRef>| AmlValue::from_obj(AmlObj::Package(v)).into_ref();
        let s = |b: &[u8]| AmlValue::string(b).into_ref();
        let props = pkg(vec![
            pkg(vec![s(b"a"), AmlValue::integer(5).into_ref()]),
            pkg(vec![s(b"b"), AmlValue::buffer(b"xyz").into_ref()]),
            pkg(vec![s(b"a"), s(b"text")]),
            pkg(vec![s(b"c")]),
        ]);
        let dsd = pkg(vec![
            AmlValue::buffer(&DSD_PROP_GUID).into_ref(),
            props.clone(),
        ]);
        let found = dsd_properties(&w, &dsd, &DSD_PROP_GUID).expect("properties");

        let int = |name: &[u8]| {
            dsd_property(&w, &found, name, &[AML_OBJTYPE_INTEGER]).map(|v| v.v_integer(&w))
        };
        let text = |name: &[u8]| {
            let want = [AML_OBJTYPE_BUFFER, AML_OBJTYPE_STRING];
            dsd_property(&w, &found, name, &want).map(|v| v.bytes(&w).to_vec())
        };
        assert_eq!(int(b"a"), Some(5));
        // The C's loop goes on past an entry of another type.
        assert_eq!(text(b"a"), Some(b"text".to_vec()));
        assert_eq!(text(b"b"), Some(b"xyz".to_vec()));
        assert_eq!(int(b"b"), None);
        // A malformed entry (one element) and an absent name match nothing.
        assert_eq!(int(b"c"), None);
        assert_eq!(text(b"d"), None);

        // Another UUID, or a _DSD that is not a pair, has no properties.
        let mut guid = DSD_PROP_GUID;
        guid[0] ^= 1;
        assert!(dsd_properties(&w, &dsd, &guid).is_none());
        let three = pkg(vec![
            AmlValue::buffer(&DSD_PROP_GUID).into_ref(),
            props.clone(),
            props,
        ]);
        assert!(dsd_properties(&w, &three, &DSD_PROP_GUID).is_none());
    }

    #[test]
    fn hid_strings_follow_the_value() {
        let (_ns, w) = values();
        // (the _HID value, the id): a string, a compressed EISA id, anything else.
        let rows: &[(AmlValueRef, &[u8])] = &[
            (AmlValue::string(b"ACPI0007").into_ref(), b"ACPI0007"),
            (AmlValue::integer(0x090C_D041).into_ref(), b"PNP0C09"),
            (AmlValue::buffer(b"PNP0C09").into_ref(), b"unknown"),
        ];
        for (v, id) in rows {
            assert_eq!(hid_string(&w, v), *id);
        }
    }

    /// `PkgLength` of a body of `n` bytes (the length counts its own bytes).
    fn pkglen(n: usize) -> Vec<u8> {
        if n < 0x3F {
            vec![(n + 1) as u8]
        } else {
            let t = n + 2;
            vec![0x40 | (t & 0xF) as u8, (t >> 4) as u8]
        }
    }

    #[test]
    fn a_device_s_ids_and_resources_are_read_from_the_namespace() {
        let mut m = machine();
        // Device (DEV0) { Name (_HID, "ACPI0007") Name (_CID, EisaId ("PNP0C02"))
        //   Name (_CRS, ResourceTemplate () { IO (Decode16, 0x3F8, 0x3F8, 1, 8) }) }
        let io: &[u8] = &[0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08, 0x79, 0x00];
        let mut buf = vec![0x0a, io.len() as u8];
        buf.extend_from_slice(io);
        let mut body = b"DEV0".to_vec();
        body.extend_from_slice(b"\x08_HID\x0dACPI0007\x00");
        body.extend_from_slice(b"\x08_CID\x0c\x41\xd0\x0c\x02");
        body.extend_from_slice(b"\x08_CRS\x11");
        body.extend_from_slice(&pkglen(buf.len()));
        body.extend_from_slice(&buf);
        let mut aml = vec![0x5b, 0x82];
        aml.extend_from_slice(&pkglen(body.len()));
        aml.extend_from_slice(&body);
        let aml: &'static [u8] = Box::leak(aml.into_boxed_slice());
        assert_eq!(acpi_parse_aml(&mut m.w, None, aml), 0);

        let hid = aml_searchname(&m.w, Some(aml_root()), b"\\DEV0._HID").expect("_HID");
        let (cdev, dev) = acpi_parsehid(&mut m.w, hid).expect("ids");
        assert_eq!(
            (cdev.as_bytes(), dev.as_bytes()),
            (&b"PNP0C02"[..], &b"ACPI0007"[..])
        );

        let mut aaa = AcpiAttachArgs::new();
        aaa.node = aml_parent(&m.w, hid);
        aaa.dev = Some(dev);
        aaa.cdev = Some(cdev);
        acpi_parse_crs(&mut m.w, &mut aaa);
        assert_eq!((aaa.naddr, aaa.addr[0], aaa.size[0]), (1, 0x3f8, 8));
        // ACPI0007 is quiet; PNP0C02 (the _CID) is skipped.
        assert_eq!(acpi_matchhids(&aaa, &ACPI_QUIET_HIDS, "none"), 2);
        assert_eq!(acpi_matchhids(&aaa, &ACPI_SKIP_HIDS, "none"), 1);
        // No _STA: present, enabled, shown, working, and a battery present (the C's).
        assert_eq!(acpi_getsta(&mut m.w, aaa.node), 0x1f);
        // Not a device of the namespace walk's kinds: acpi_add_device attaches nothing.
        assert_eq!(acpi_add_device(&mut m.w, m.sc, hid), 0);
    }

    #[test]
    fn acpi_print_names_a_child_without_a_driver() {
        let mut aaa = AcpiAttachArgs::new();
        // Nothing to name: quiet when there is a parent's name.
        assert_eq!(acpi_print(&Aux::Typed(&aaa), Some(b"acpi0")), QUIET);
        assert_eq!(acpi_print(&Aux::Typed(&aaa), None), UNCONF);
        aaa.dev = Some(AcpiId::new(b"PNP0C0F"));
        assert_eq!(acpi_print(&Aux::Typed(&aaa), Some(b"acpi0")), UNCONF);
        aaa.name = Some(b"acpitimer");
        assert_eq!(acpi_print(&Aux::Typed(&aaa), Some(b"acpi0")), UNCONF);
        assert_eq!(acpi_noprint(&Aux::Typed(&aaa), Some(b"acpi0")), QUIET);
        // Not acpi0's arguments: quiet.
        assert_eq!(acpi_print(&Aux::Typed(&7u32), Some(b"acpi0")), QUIET);
    }

    /// What [`heard`] was told, in order: the node and the value.
    static HEARD: std::sync::Mutex<Vec<(NodeId, i32)>> = std::sync::Mutex::new(Vec::new());

    /// A notify callback that records what it hears and, told 0x81, queues one more task:
    /// a task may queue another, the queue's lock being let go before it runs.
    fn heard(_w: &mut AmlLock, node: NodeId, value: i32, _arg: &AnyArc) -> i32 {
        HEARD
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((node, value));
        if value == 0x81 {
            acpi_addtask(AcpiTask::Notify(node, 0x90));
        }
        0
    }

    #[test]
    fn tasks_queued_from_an_interrupt_run_in_their_order() {
        let mut m = machine();
        acpiwqpool_init();
        // The C's struct acpi_taskq is 32 bytes on LP64 (a link, a function, a pointer and
        // an int): vmstat -m shows the same item size.
        assert_eq!(ACPIWQPOOL.item_size(), Some(32));
        HEARD.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let root = aml_root();
        let sb = aml_searchname(&m.w, Some(root), b"_SB_").expect("_SB_");
        for node in [root, sb] {
            let arg = MArc::erase(MArc::new(M_DEVBUF, M_WAITOK, ()).expect("arg"));
            aml_register_notify(&mut m.w, node, None, heard, arg, 0);
        }

        // Queued at the SCI's level, as acpi_interrupt and acpi_gpio_intr do, and the
        // thread told.
        m.sc.sc_threadwaiting.store(1, Ordering::SeqCst);
        {
            let _s = splraise(IPL_BIO);
            acpi_addtask(AcpiTask::Notify(sb, 0x80));
            acpi_addtask(AcpiTask::Notify(root, 0x81));
            acpi_addtask(AcpiTask::Notify(sb, 0x82));
            acpi_wakeup(m.sc);
        }
        // Told, the thread does not wait.
        assert_eq!(m.sc.sc_threadwaiting.load(Ordering::SeqCst), 0);
        acpi_thread_wait(m.sc);

        let mut ran = 0;
        while acpi_dotask(&mut m.w) {
            ran += 1;
        }
        assert_eq!(ran, 4);
        assert_eq!(
            *HEARD.lock().unwrap_or_else(PoisonError::into_inner),
            [(sb, 0x80), (root, 0x81), (sb, 0x82), (root, 0x90)]
        );
        assert!(!acpi_dotask(&mut m.w));
    }

    /// What [`ran_on`] was given, in order: the node and the argument.
    static RAN_ON: std::sync::Mutex<Vec<(NodeId, i32)>> = std::sync::Mutex::new(Vec::new());

    /// A driver's task that records its node and argument.
    fn ran_on(_w: &mut AmlLock, node: NodeId, arg: i32) {
        RAN_ON
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((node, arg));
    }

    #[test]
    fn a_driver_s_task_runs_its_function_with_its_node_and_argument() {
        let mut m = machine();
        acpiwqpool_init();
        // The variant with a function, a node and an int keeps the C's 32-byte item.
        assert_eq!(ACPIWQPOOL.item_size(), Some(32));
        RAN_ON
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let root = aml_root();
        let sb = aml_searchname(&m.w, Some(root), b"_SB_").expect("_SB_");
        {
            let _s = splraise(IPL_BIO);
            acpi_addtask(AcpiTask::Node(ran_on, sb, 41));
            acpi_addtask(AcpiTask::Node(ran_on, root, -1));
        }
        assert!(acpi_dotask(&mut m.w));
        assert!(acpi_dotask(&mut m.w));
        assert!(!acpi_dotask(&mut m.w));
        assert_eq!(
            *RAN_ON.lock().unwrap_or_else(PoisonError::into_inner),
            [(sb, 41), (root, -1)]
        );
    }

    #[test]
    fn a_task_the_pool_cannot_hold_is_dropped_with_the_c_s_line() {
        let mut m = machine();
        acpiwqpool_init();
        let line = "unable to create task";
        let before = testutil::printf_count_here(line);
        testutil::fail_pool("acpiwqpl", 1);
        acpi_addtask(AcpiTask::Notify(aml_root(), 1));
        testutil::fail_pool("acpiwqpl", 0);
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert!(!acpi_dotask(&mut m.w));

        // The pool has items again: queued, run once, the queue empty after.
        acpi_addtask(AcpiTask::Notify(aml_root(), 2));
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert!(acpi_dotask(&mut m.w));
        assert!(!acpi_dotask(&mut m.w));
    }

    #[test]
    fn the_queue_is_forgotten_with_the_namespace() {
        let mut m = machine();
        acpiwqpool_init();
        acpi_addtask(AcpiTask::PollNotify);
        acpi_addtask(AcpiTask::Notify(aml_root(), 3));
        aml_test_reset(&mut m.w);
        assert!(!acpi_dotask(&mut m.w));
    }

    /// An SPCR of `len` bytes whose base address is `space`:`addr`.
    fn spcr(space: u8, addr: u64, len: usize) -> std::vec::Vec<u8> {
        let mut t = vec![0u8; len];
        t[..4].copy_from_slice(SPCR_SIG);
        // `base_address` follows the header (36 bytes) and four bytes of interface type.
        t[40] = space;
        t[44..52].copy_from_slice(&addr.to_le_bytes());
        t
    }

    #[test]
    fn the_spcr_names_its_uart_in_system_memory() {
        let t = spcr(0, 0x0900_0000, size_of::<AcpiSpcr>());
        assert!(spcr_names(&t, 0x0900_0000));
        assert!(!spcr_names(&t, 0x0900_1000));
    }

    #[test]
    fn other_spaces_tables_and_short_spcrs_name_nothing() {
        // System I/O space.
        assert!(!spcr_names(&spcr(1, 0x3f8, size_of::<AcpiSpcr>()), 0x3f8));
        // Another table.
        let mut t = spcr(0, 0x0900_0000, size_of::<AcpiSpcr>());
        t[..4].copy_from_slice(b"MCFG");
        assert!(!spcr_names(&t, 0x0900_0000));
        // Cut short of a whole SPCR.
        assert!(!spcr_names(&spcr(0, 0x0900_0000, 60), 0x0900_0000));
    }
}
/* </TESTS> */

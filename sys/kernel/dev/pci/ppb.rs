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
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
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
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
//! `ppb*`: PCI-PCI bridges (`ppb* at pci?`, `pci* at ppb?`), see `ppb(4)`.
//!
//! Upstream: sys/dev/pci/ppb.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/ppb.rs@e8249449d905
//!
//! A bridge is a function of class bridge, subclass PCI, header type 1. The attachment reads
//! the secondary and subordinate bus numbers the firmware gave it (or takes a range from the
//! parent's bus extent when it has none), sets up PCI Express native hot plug when the port
//! has a slot (an interrupt on presence-detect changes that rescans or detaches the bus behind
//! it), maps the four INTx pins so the devices behind it can be routed through the bridge,
//! describes the bridge's I/O, memory and prefetchable windows as extents and attaches the
//! `pci*` bus behind it. Suspend saves and resume restores the bridge's configuration
//! registers.
//!
//! ## Deviations
//! - The extents come down from the host bridge (`pa_*ex`, `pba_*ex`): arm64's pciecam and
//!   acpipci give theirs; amd64's host bridge makes none until its `pci_init_extents` is
//!   written (N10), so there `ppb_alloc_busrange` is never called (a bridge the firmware left
//!   without bus numbers prints `not configured by system firmware`, as the C does without a
//!   bus extent) and `ppb_alloc_resources` returns at its `pa_memex == NULL` test.
//! - The hot-plug interrupt is established on arm64 only: `PciChipset::intr_establish` is
//!   arm64's until N10 (`pcivar`'s Deviations); elsewhere the slot's tasks are set and no
//!   interrupt is, as when the C's establish fails.
//! - `sc_ih` holds `Option`s ([`PciBridge::ih`]): `None` is a pin `pci_intr_map` could not
//!   map, which the C marks inside the handle (`pcivar`; LZ's).
//! - `ppbattach` maps the pins through copies of the attach arguments with each pin written
//!   into one (`PciArgs::with_pin`); the C writes the parent's, which nothing reads after the
//!   attach (LZ's).
//! - `ppb_hotplug_insert` returns when the bus behind the bridge did not attach (`sc_psc`
//!   NULL), where the C dereferences it (LZ's port; docs/OPENBSD_BUGS.md, row 78).
//! - An extent the attach cannot make (its name's `malloc` or `extent_create` failing, both
//!   `M_NOWAIT`) leaves the window without one, where the C passes the NULL extent to
//!   `extent_free` (LZ's port; row 79).
//! - `ppbdetach` stops the hot-plug work before the softc goes: the interrupt disestablished
//!   and its barrier, then the insert and remove tasks deleted and the queue's barrier, then
//!   the timeout with its barrier, then the rescan task with a second barrier; the C deletes
//!   none of them, waits for no running handler, and frees the softc under a pending task or
//!   timeout (U87; row 77).
//! - The slot's record ([`PpbSlot`], about 100 bytes) outlives the detach of a bridge whose
//!   hot-plug interrupt was established, held by its controller, which frees no handler (as
//!   the C's agintc and ampintc keep their `intrhand`s); it holds nothing else and is never
//!   queued again.
//! - `ppbdetach` destroys only the bridge's own windows: a subtractive bridge's I/O or memory
//!   extent borrowed from its parent (`sc_ioex = pa->pa_ioex`) is left to the parent, where
//!   the C destroys the parent's extent and frees its name (row 80).
//! - The names of the windows (`"%s pciio"`, ...) and the hot-plug interrupt's name are kept
//!   for good: an extent's name and an interrupt's are `&'static` here (the extent outlives
//!   the softc while the child bus holds it), so each attach of a bridge keeps at most four
//!   32-byte names and one 16-byte one; the C frees the extents' names at detach. Visible as
//!   `vmstat -m`'s `devbuf` growing by that much at each hot-unplug and re-plug of a bridge
//!   (bounded per attach, never per I/O). Owned extent names that go with the extent's last
//!   handle are N12's (its deferred list); `Extent` is not redesigned here.
//! - The C's `#if 0` check of the primary bus number against the tag stays out, as there.
//! - An I/O window's base is masked to its bits 15:12 before it is shifted into the base
//!   byte of `PPB_REG_IOSTATUS` (resume and `ppb_alloc_resources`); the C shifts it unmasked,
//!   so a window at or above 64 KB sets bits of the limit byte (at 1 MB, the limit 4 KB too
//!   large) or, at 16 MB, the register's write-one-to-clear status bits (row 81).
//!
//! ## Redesign
//! - N7.5c: written in the kernel beside `bsd`'s (which the image uses until N7.5d), over the
//!   typed arguments of `pcivar` ([`PciArgs`], [`PciBusArgs`]) and the host's
//!   [`PciChipset`]; the `cfattach`/`cfdriver` pair is [`PpbDriver`] (`DriverOps`).
//! - The softc ([`Ppb`]): `sc_pc` and `sc_tag` set once, first thing in the attach (as the
//!   C, so an unconfigured bridge still suspends); `sc_cap_off` an atomic the activation
//!   reads; the rest (`sc_intrhand` apart) inside one `Rwlocked<PpbState>`, the C's members
//!   that the attach, the hot-plug tasks, the detach and the activation change, where the C
//!   has no lock (autoconfiguration and `systq` are serial). `sc_intrhand` is the
//!   [`PciEstablished`] cookie in a `Mutexed` of its own (the cookie owns a DMA map, which is
//!   `Send` and not `Sync`), consumed by the disestablish.
//! - `sc_ih` and `sc_tag` are no longer lent to the child bus: [`PciBridge`] carries the tag
//!   and the four mapped pins by value (LZ's once-cells and their `&'static` lends are gone),
//!   so the softc does not keep the pins at all.
//! - `sc_psc` is the child bus's counted handle; the child holds its parent and so the softc:
//!   `ppbdetach` breaks that cycle by taking it, after detaching the children.
//! - The extents are counted handles (`ExtentHandle`): the child bus clones them; the detach
//!   destroys the bridge's own ones (`Extent::destroy`, the C's `extent_destroy`) and drops
//!   its handles. A borrowed window is marked so in the state.
//! - The tasks and the timeout are armed with `Task::set_shared`/`Timeout::set_shared` on
//!   the softc's counted handle (docs/IDIOMS.md, the callback argument row). The rescan task
//!   and the timeout are embedded in the softc, as the C's; the insert and remove tasks, which
//!   the interrupt queues, live in the slot's record ([`PpbSlot`]: the bridge's identity, the
//!   capability's offset and those two tasks), a counted record made by the attach of a port
//!   with a slot, and the interrupt is `IntrHandler::Shared` on the record, not on the softc
//!   (N7.5c's review, B1): agintc and ampintc keep a handler's argument for ever, so a
//!   handler on the softc would keep every detached bridge's softc. A handler reaches the
//!   pinned task or timeout through `downcast_arc` and `hal::ds::pin::project`: one count up
//!   and one down per event where the C has none (a hot-plug interrupt, a task run: rare,
//!   never on a hot path). The detach disestablishes the interrupt and waits for it
//!   (`intr_barrier`, split in `intr_barrier_target` and `intr_barrier_wait`: a dispatch
//!   running on another CPU may call the handler once after the disestablish; the CPU to
//!   wait for is asked before the disestablish, since ampintc's v2m frame forgets it then),
//!   then stops and clears the tasks and the timeout, so the softc's count goes back to the device's and a record its controller
//!   keeps holds nothing and queues nothing again.
//! - Cost against the C: the configuration accesses and the extent operations are the C's;
//!   each call of the attach, the detach, the activation and the tasks takes the state's lock
//!   once or twice, uncontended; the detach waits for two task-queue barriers and one timeout
//!   barrier (cold, at hot-unplug). The kernel's one caller of `ppbdetach` is `systq` (the
//!   upstream bridge's remove task, through `pci_detach_devices`), where the barrier counts
//!   its caller and cannot wait for itself. A detach from another thread that may sleep is
//!   safe while no rescan of the bridge runs (the host tests detach so, from the test
//!   thread); one that overlapped a rescan task blocked in `config_attach` behind that very
//!   detach would wait for it for ever. No such caller exists, so nothing asserts the thread
//!   (the C asserts nothing either).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::InIrq;
#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_BIO, IPL_NONE};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
#[cfg(target_arch = "aarch64")]
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::extent::{EX_CONFLICTOK, EX_FILLED, EX_NOWAIT, Extent, ExtentHandle};
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::base::reboot::COLD;
use crate::base::task::{SYSTQ, Task, task_add, task_del, taskq_barrier};
#[cfg(target_arch = "aarch64")]
use crate::dev::arm64::intr::{intr_barrier_target, intr_barrier_wait};
use crate::dev::autoconf::{config_activate_children, config_detach_children, config_found};
use crate::dev::device::{
    Aux, CD_COCOVM, DETACH_FORCE, DV_DULL, DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef,
    Devclass, DriverOps, Ident, M_DEVBUF, Match, UNCONF, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::OF_getpropintarray;
use crate::dev::pci::pci::{
    PCI_DOPM, PciSoftc, pci_detach_devices, pci_enumerate_bus, pci_get_capability,
    pci_get_powerstate, pci_min_powerstate, pci_set_powerstate,
};
use crate::dev::pci::pci_map::{
    PCI_IO_END, PCI_IO_START, PCI_MEM_END, PCI_MEM_START, pci_mapreg_probe,
};
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_INTEL_82801BA_HPB, PCI_PRODUCT_INTEL_82801BAM_HPB, PCI_PRODUCT_SUN_SIMBA,
    PCI_PRODUCT_VIATECH_VT82C586_PWR, PCI_VENDOR_INTEL, PCI_VENDOR_INVALID, PCI_VENDOR_SUN,
    PCI_VENDOR_VIATECH,
};
use crate::dev::pci::pcireg::{
    PCI_BHLC_REG, PCI_CAP_MSI, PCI_CAP_PCIEXPRESS, PCI_CLASS_BRIDGE, PCI_COMMAND_IO_ENABLE,
    PCI_COMMAND_MASTER_ENABLE, PCI_COMMAND_MEM_ENABLE, PCI_COMMAND_STATUS_REG, PCI_ID_REG,
    PCI_INTERRUPT_PIN_A, PCI_INTERRUPT_PIN_D, PCI_INTERRUPT_REG, PCI_MAPREG_END,
    PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_PCB_END, PCI_MAPREG_PPB_END, PCI_MAPREG_START,
    PCI_MAPREG_TYPE_IO, PCI_MAPREG_TYPE_MEM, PCI_MSI_MA, PCI_MSI_MAU32, PCI_MSI_MC, PCI_MSI_MC_C64,
    PCI_MSI_MD32, PCI_MSI_MD64, PCI_PCIE_SLCSR, PCI_PCIE_SLCSR_HPE, PCI_PCIE_SLCSR_PDC,
    PCI_PCIE_SLCSR_PDE, PCI_PCIE_SLCSR_PDS, PCI_PCIE_XCAP_SI, PCI_ROM_ENABLE, PCI_ROM_REG,
    PCI_SUBCLASS_BRIDGE_PCI, PciIntrPin, pci_class, pci_hdrtype_type, pci_interface, pci_product,
    pci_rom_size, pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciEstablished;
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MRM_OKAY, PciArgs, PciBridge, PciBusArgs, PciChipsetRef, PciIntr, Pcireg, Pcitag,
};
use crate::dev::pci::ppbreg::{
    PPB_INTERFACE_SUBTRACTIVE, PPB_IO_MASK, PPB_IO_MIN, PPB_IO_SHIFT, PPB_MEM_MASK, PPB_MEM_MIN,
    PPB_MEM_SHIFT, PPB_REG_BRIDGECONTROL, PPB_REG_BUSINFO, PPB_REG_IO_HI, PPB_REG_IOSTATUS,
    PPB_REG_MEM, PPB_REG_PREFBASE_HI32, PPB_REG_PREFLIM_HI32, PPB_REG_PREFMEM,
    ppb_businfo_secondary, ppb_businfo_subordinate,
};
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `PPB_EXNAMLEN`: the size of an extent's name.
const PPB_EXNAMLEN: usize = 32;

/// `sc_pc` and `sc_tag`: the bridge's host and its own tag, set first thing in the attach.
#[derive(Clone, Copy)]
struct PpbId {
    /// `sc_pc`: our PCI chipset...
    pc: PciChipsetRef,
    /// `sc_tag`: ...and tag.
    tag: Pcitag,
}

/// The registers `ppbactivate` saves on suspend and writes back on resume.
#[derive(Clone, Copy, Default)]
struct PpbSaved {
    /// `sc_csr`.
    csr: Pcireg,
    /// `sc_bhlcr`.
    bhlcr: Pcireg,
    /// `sc_bir`.
    bir: Pcireg,
    /// `sc_bcr`.
    bcr: Pcireg,
    /// `sc_int`.
    int: Pcireg,
    /// `sc_slcsr`.
    slcsr: Pcireg,
    /// `sc_msi_mc`.
    msi_mc: Pcireg,
    /// `sc_msi_ma`.
    msi_ma: Pcireg,
    /// `sc_msi_mau32`.
    msi_mau32: Pcireg,
    /// `sc_msi_md`.
    msi_md: Pcireg,
    /// `sc_pmcsr_state`.
    pmcsr_state: i32,
}

/// The members of `struct ppb_softc` the attach, the hot-plug tasks, the detach and the
/// activation change; the default is a softc's before its attach (`M_ZERO`).
#[derive(Default)]
struct PpbState {
    /// `sc_parent_busex`.
    parent_busex: Option<ExtentHandle>,
    /// `sc_busex`.
    busex: Option<ExtentHandle>,
    /// `sc_ioex`.
    ioex: Option<ExtentHandle>,
    /// `sc_memex`.
    memex: Option<ExtentHandle>,
    /// `sc_pmemex`.
    pmemex: Option<ExtentHandle>,
    /// A subtractive bridge's `sc_ioex` is its parent's (`pa_ioex`): not its own to destroy.
    ioex_borrowed: bool,
    /// The same for `sc_memex`.
    memex_borrowed: bool,
    /// `sc_psc`: the `pci*` behind the bridge.
    psc: Option<DevRef>,
    /// `sc_busnum`.
    busnum: u64,
    /// `sc_busrange`.
    busrange: u64,
    /// `sc_iobase`.
    iobase: u64,
    /// `sc_iolimit`.
    iolimit: u64,
    /// `sc_membase`.
    membase: u64,
    /// `sc_memlimit`.
    memlimit: u64,
    /// `sc_pmembase`.
    pmembase: u64,
    /// `sc_pmemlimit`.
    pmemlimit: u64,
    /// The registers saved across suspend.
    saved: PpbSaved,
}

/// What the hot-plug interrupt holds (its argument): the bridge's identity, the capability's
/// offset and the two tasks the interrupt queues. An interrupt controller keeps a handler's
/// argument for ever (agintc and ampintc free no handler record), so the interrupt holds this
/// record, never the softc: only the record outlives a detach. Its tasks are armed on the
/// softc's handle and cleared by the detach after the interrupt's barrier, so a record kept
/// by its controller holds nothing else and no task of it is queued again.
struct PpbSlot {
    /// `sc_pc` and `sc_tag`.
    id: PpbId,
    /// `sc_cap_off`.
    cap_off: i32,
    /// `sc_insert_task`.
    insert_task: Task,
    /// `sc_remove_task`.
    remove_task: Task,
}

/// `struct ppb_softc` but `sc_dev` (the device node is autoconfiguration's).
pub struct Ppb {
    /// `sc_pc` and `sc_tag`, once.
    id: OnceStatic<PpbId>,
    /// `sc_cap_off`: the PCI Express capability's offset (0: none).
    cap_off: AtomicI32,
    /// The slot's record, set by the attach of a PCI Express port with a slot.
    slot: OnceStatic<MArc<PpbSlot>>,
    /// `sc_intrhand`: the hot-plug interrupt's cookie.
    #[cfg(target_arch = "aarch64")]
    intrhand: Mutexed<Option<PciEstablished>>,
    /// The members the attach, the tasks, the detach and the activation change.
    st: Rwlocked<PpbState>,
    /// `sc_rescan_task`.
    rescan_task: Task,
    /// `sc_to`.
    to: Timeout,
}

impl Ppb {
    /// A softc before its attach.
    pub fn new() -> Self {
        Self {
            id: OnceStatic::new(),
            cap_off: AtomicI32::new(0),
            slot: OnceStatic::new(),
            #[cfg(target_arch = "aarch64")]
            intrhand: Mutexed::new(IPL_NONE, None),
            st: Rwlocked::new("ppb", PpbState::default()),
            rescan_task: Task::unset(),
            to: Timeout::unset(),
        }
    }

    /// `sc_pc` and `sc_tag`, `None` before the attach.
    fn id(&self) -> Option<PpbId> {
        self.id.get().copied()
    }

    /// The `pci*` behind the bridge, when it attached.
    fn psc(&self) -> Option<DevRef> {
        self.st.read().psc.clone()
    }
}

impl Default for Ppb {
    fn default() -> Self {
        Self::new()
    }
}

/// ppb(4)'s `cfattach` and `cfdriver`.
pub struct PpbDriver;

/// ppb(4).
pub static PPB: PpbDriver = PpbDriver;

/// `ppb_cd.cd_devs`.
static PPB_UNITS: UnitTable = UnitTable::new();

/// The softc of a ppb(4) device; another driver's device panics.
fn softc(dev: &DevRef) -> &Ppb {
    match dev.softc().downcast_ref::<Ppb>() {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not a ppb", dev.xname())),
    }
}

/// `ppbmatch`: a PCI-PCI bridge, but for the VT82C586's power management function, which says
/// it is one.
pub fn ppbmatch(pa: &PciArgs) -> i32 {
    // This device is mislabeled. It is not a PCI bridge.
    if pci_vendor(pa.id) == PCI_VENDOR_VIATECH
        && pci_product(pa.id) == PCI_PRODUCT_VIATECH_VT82C586_PWR
    {
        return 0;
    }
    // Check the ID register to see that it's a PCI bridge. If it is, we assume that we can
    // deal with it; it _should_ work in a standardized way...
    if pci_class(pa.class) == PCI_CLASS_BRIDGE && pci_subclass(pa.class) == PCI_SUBCLASS_BRIDGE_PCI
    {
        return 1;
    }

    0
}

/// `malloc(PPB_EXNAMLEN, M_DEVBUF, M_NOWAIT)` and `snprintf(name, PPB_EXNAMLEN, "%s <what>",
/// sc->sc_dev.dv_xname)`: an extent's name, kept for good (see the deviations); `None` when
/// memory is short, where the C makes no extent.
fn ppb_exname(xname: &str, what: &str) -> Option<&'static [u8]> {
    let mut buf = [0u8; PPB_EXNAMLEN];
    let n = snprintf(&mut buf, format_args!("{xname} {what}")).min(PPB_EXNAMLEN - 1);
    let name = MBox::leak(MBox::new(M_DEVBUF, M_NOWAIT, buf)?);
    Some(&name[..n])
}

/// One of the bridge's extents over `[0, end]`, all of it allocated but `[base, base + size)`,
/// named `"<xname> <what>"`: the C's `extent_create(.., EX_NOWAIT | EX_FILLED)` and
/// `extent_free` pair; `None` when the name or the extent cannot be had (`M_NOWAIT`).
fn ppb_window_extent(
    xname: &str,
    what: &str,
    end: u64,
    base: u64,
    size: u64,
) -> Option<ExtentHandle> {
    let name = ppb_exname(xname, what)?;
    let ex = Extent::create_shared(name, 0, end, M_DEVBUF, EX_NOWAIT | EX_FILLED)?;
    let _ = ex.free(base, size, EX_NOWAIT);
    Some(ex)
}

/// The hot-plug interrupt's name (`self->dv_xname`), kept for good: an interrupt's name is
/// `&'static` (its event counter keeps it).
#[cfg(target_arch = "aarch64")]
fn ppb_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("ppb"),
        None => "ppb",
    }
}

/// `ppbattach`.
pub fn ppbattach(_parent: Option<&DevRef>, dev: &DevRef, pa: &PciArgs) {
    let sc = softc(dev);
    let pc = pa.pc;
    let xname = dev.xname();

    if sc.id.set(PpbId { pc, tag: pa.tag }).is_err() {
        kpanic(format_args!("{xname}: attached twice"));
    }

    let mut busdata = pc.conf_read(pa.tag, PPB_REG_BUSINFO);

    // When the bus number isn't configured, try to allocate one ourselves.
    if busdata == 0
        && let Some(busex) = &pa.busex
    {
        ppb_alloc_busrange(pc, pa, busex, &mut busdata);
    }

    // When the bus number still isn't set correctly, give up.
    if ppb_businfo_secondary(busdata) == 0 {
        printf(format_args!(": not configured by system firmware\n"));
        return;
    }

    let sec = u64::from(ppb_businfo_secondary(busdata));
    let sub = u64::from(ppb_businfo_subordinate(busdata));
    {
        let mut st = sc.st.write();
        if sub > sec {
            st.busex = ppb_window_extent(xname, "pcibus", 0xff, sec + 1, sub - sec);
        }
        st.parent_busex.clone_from(&pa.busex);
        st.busnum = sec;
        st.busrange = (sub + 1).wrapping_sub(sec);
    }

    // Check for PCI Express capabilities and setup hotplug support. (`sc_cap_off` is set
    // whenever the capability exists, slot or not, as the C's `pci_get_capability(..,
    // &sc->sc_cap_off, ..)` does; ppbactivate saves SLCSR by it.)
    let pcie = pci_get_capability(pc, pa.tag, PCI_CAP_PCIEXPRESS);
    if let Some((off, _)) = pcie {
        sc.cap_off.store(off, Ordering::Relaxed);
    }
    if let Some((off, reg)) = pcie
        && reg & PCI_PCIE_XCAP_SI != 0
    {
        let me = dev.softc();
        let Some(slot) = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            PpbSlot {
                id: PpbId { pc, tag: pa.tag },
                cap_off: off,
                insert_task: Task::unset(),
                remove_task: Task::unset(),
            },
        ) else {
            kpanic(format_args!("{xname}: no malloc(9) for the slot"));
        };
        slot.insert_task.set_shared(ppb_hotplug_insert, me.clone());
        slot.remove_task.set_shared(ppb_hotplug_remove, me.clone());
        sc.rescan_task.set_shared(ppb_hotplug_rescan, me.clone());
        sc.to
            .set_shared(ppb_hotplug_insert_finish, me.clone(), KCLOCK_NONE, 0);
        let arg = MArc::erase(slot.clone());
        if sc.slot.set(slot).is_err() {
            kpanic(format_args!("{xname}: attached twice"));
        }

        // (`__i386__` maps INTx only; every other machine tries MSI first.)
        if let Some(ih) = pc.intr_map_msi(pa).or_else(|| pc.intr_map(pa))
            && ppb_intr_establish(sc, dev, pc, ih, arg)
        {
            printf(format_args!(": {}", pc.intr_string(ih)));

            // Enable hotplug interrupt.
            let reg = pc.conf_read(pa.tag, off + PCI_PCIE_SLCSR)
                | PCI_PCIE_SLCSR_HPE
                | PCI_PCIE_SLCSR_PDE;
            pc.conf_write(pa.tag, off + PCI_PCIE_SLCSR, reg);
        }
    }

    printf(format_args!("\n"));

    let mut interface = pci_interface(pa.class);

    // The Intel 82801BAM Hub-to-PCI can decode subtractively but doesn't advertise itself as
    // such.
    if pci_vendor(pa.id) == PCI_VENDOR_INTEL
        && (pci_product(pa.id) == PCI_PRODUCT_INTEL_82801BA_HPB
            || pci_product(pa.id) == PCI_PRODUCT_INTEL_82801BAM_HPB)
    {
        interface = PPB_INTERFACE_SUBTRACTIVE;
    }

    if interface != PPB_INTERFACE_SUBTRACTIVE {
        ppb_alloc_resources(sc, pa);
    }

    let mut ih: [Option<PciIntr>; 4] = [None; 4];
    for pin in PCI_INTERRUPT_PIN_A..=PCI_INTERRUPT_PIN_D {
        ih[(pin - PCI_INTERRUPT_PIN_A) as usize] = pc.intr_map(&pa.with_pin(pin as PciIntrPin));
    }

    // The UltraSPARC-IIi APB doesn't implement the standard address range registers.
    if !(pci_vendor(pa.id) == PCI_VENDOR_SUN && pci_product(pa.id) == PCI_PRODUCT_SUN_SIMBA) {
        ppb_windows(sc, xname, pa, interface);
    }

    // attach: Attach the PCI bus that hangs off of it.
    //
    // XXX Don't pass-through Memory Read Multiple. Should we?
    // XXX Consult the spec...
    let pba = {
        let st = sc.st.read();
        PciBusArgs {
            busname: b"pci",
            dmat: pa.dmat,
            pc,
            flags: pa.flags & !PCI_FLAGS_MRM_OKAY,
            ioex: st.ioex.clone(),
            memex: st.memex.clone(),
            pmemex: st.pmemex.clone(),
            busex: st.busex.clone(),
            domain: pa.domain,
            bus: ppb_businfo_secondary(busdata),
            bridge: Some(PciBridge { tag: pa.tag, ih }),
            intrswiz: pa.intrswiz,
            intrtag: pa.intrtag,
        }
    };

    let psc = config_found(dev, &Aux::Typed(&pba), Some(&ppbprint));
    sc.st.write().psc = psc;
}

/// `pci_intr_establish(pc, ih, IPL_BIO, ppb_intr, sc, self->dv_xname)`, the cookie kept as
/// `sc_intrhand`; `false` when the controller refused. The handler's argument is the slot's
/// record (`slot`), not the softc ([`PpbSlot`]).
#[cfg(target_arch = "aarch64")]
fn ppb_intr_establish(
    sc: &Ppb,
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    slot: AnyArc,
) -> bool {
    let h = IntrHandler::Shared(ppb_intr, slot);
    match pc.intr_establish(ih, IPL_BIO, None, h, ppb_intrname(dev)) {
        Some(e) => {
            *sc.intrhand.lock() = Some(e);
            true
        }
        None => false,
    }
}

/// The hot-plug interrupt is arm64's until N10 (see the deviations): none is established,
/// as when the C's establish fails.
#[cfg(not(target_arch = "aarch64"))]
fn ppb_intr_establish(
    _sc: &Ppb,
    _dev: &DevRef,
    _pc: PciChipsetRef,
    _ih: PciIntr,
    _slot: AnyArc,
) -> bool {
    false
}

/// The I/O, memory and prefetchable windows of `ppbattach`: read from the bridge, each made
/// an extent; a subtractive bridge falls back on its parent's.
fn ppb_windows(sc: &Ppb, xname: &str, pa: &PciArgs, interface: u32) {
    let pc = pa.pc;
    let mut st = sc.st.write();

    // Figure out the I/O address range of the bridge.
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_IOSTATUS));
    st.iobase = (blr & 0x0000_00f0) << 8;
    st.iolimit = (blr & 0x0000_f000) | 0x0000_0fff;
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_IO_HI));
    st.iobase |= (blr & 0x0000_ffff) << 16;
    st.iolimit |= blr & 0xffff_0000;
    if st.iolimit > st.iobase {
        st.ioex = ppb_window_extent(
            xname,
            "pciio",
            0xffff_ffff,
            st.iobase,
            st.iolimit - st.iobase + 1,
        );
    }

    // Figure out the memory mapped I/O address range of the bridge.
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_MEM));
    st.membase = (blr & 0x0000_fff0) << 16;
    st.memlimit = (blr & 0xfff0_0000) | 0x000f_ffff;
    if st.memlimit > st.membase {
        st.memex = ppb_window_extent(
            xname,
            "pcimem",
            u64::MAX,
            st.membase,
            st.memlimit - st.membase + 1,
        );
    }

    // Figure out the prefetchable MMI/O address range of the bridge.
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_PREFMEM));
    st.pmembase = (blr & 0x0000_fff0) << 16;
    st.pmemlimit = (blr & 0xfff0_0000) | 0x000f_ffff;
    // __LP64__
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_PREFBASE_HI32));
    st.pmembase |= blr << 32;
    let blr = u64::from(pc.conf_read(pa.tag, PPB_REG_PREFLIM_HI32));
    st.pmemlimit |= blr << 32;
    if st.pmemlimit > st.pmembase {
        st.pmemex = ppb_window_extent(
            xname,
            "pcipmem",
            u64::MAX,
            st.pmembase,
            st.pmemlimit - st.pmembase + 1,
        );
    }

    if interface == PPB_INTERFACE_SUBTRACTIVE {
        if st.ioex.is_none() {
            st.ioex.clone_from(&pa.ioex);
            st.ioex_borrowed = st.ioex.is_some();
        }
        if st.memex.is_none() {
            st.memex.clone_from(&pa.memex);
            st.memex_borrowed = st.memex.is_some();
        }
    }
}

/// `ppbdetach`.
pub fn ppbdetach(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    let sc = softc(dev);

    // The interrupt disestablished and waited for (a handler already running on another CPU
    // returns first), so nothing queues the slot's tasks any more.
    ppb_intr_disestablish(sc);

    // The slot's work, stopped and waited for (U87, docs/OPENBSD_BUGS.md row 77): with the
    // interrupt gone only the insert task arms the timeout and only the timeout queues the
    // rescan, so each is stopped after what feeds it.
    if let Some(slot) = sc.slot.get() {
        let _ = task_del(&SYSTQ, &slot.insert_task);
        let _ = task_del(&SYSTQ, &slot.remove_task);
        taskq_barrier(&SYSTQ);
        let _ = sc.to.del_barrier();
        let _ = task_del(&SYSTQ, &sc.rescan_task);
        taskq_barrier(&SYSTQ);
        // The softc -> task -> softc cycles broken; the record a controller keeps holds
        // nothing of the softc after this.
        slot.insert_task.clear();
        slot.remove_task.clear();
        sc.rescan_task.clear();
        sc.to.clear();
    }

    let rv = config_detach_children(dev, flags);

    let mut st = sc.st.write();
    // The child bus held its parent, and so this softc.
    let psc = st.psc.take();
    let own = [
        st.busex.take(),
        if st.ioex_borrowed {
            None
        } else {
            st.ioex.take()
        },
        if st.memex_borrowed {
            None
        } else {
            st.memex.take()
        },
        st.pmemex.take(),
    ];
    // A borrowed window is the parent's (row 80): only the handle goes.
    st.ioex = None;
    st.memex = None;
    let parent = st
        .parent_busex
        .clone()
        .map(|ex| (ex, st.busnum, st.busrange));
    drop(st);
    drop(psc);

    for ex in own.into_iter().flatten() {
        // The extent came from `ppb_window_extent` in the attach: emptied and off the list of
        // extents now, as `extent_destroy`; its memory goes with the last handle.
        ex.destroy();
    }

    if let Some((busex, busnum, busrange)) = parent
        && busrange > 0
    {
        let _ = busex.free(busnum, busrange, EX_NOWAIT);
    }

    rv
}

/// `pci_intr_disestablish(sc->sc_pc, sc->sc_intrhand)`, when the attach established it,
/// then `intr_barrier` on its handle: a dispatch already running on another CPU (which the
/// controllers allow once after the disestablish) has returned when this does.
#[cfg(target_arch = "aarch64")]
fn ppb_intr_disestablish(sc: &Ppb) {
    let cookie = sc.intrhand.lock().take();
    if let (Some(id), Some(e)) = (sc.id(), cookie) {
        // The CPU to wait for is asked while the handler is established: a controller may
        // forget it at the disestablish (ampintc's v2m frame answers nothing then).
        let target = intr_barrier_target(e.handle());
        id.pc.intr_disestablish(e);
        intr_barrier_wait(target);
    }
}

/// No hot-plug interrupt off arm64 (see the deviations).
#[cfg(not(target_arch = "aarch64"))]
fn ppb_intr_disestablish(_sc: &Ppb) {}

/// `ppbactivate`: saves the bridge's registers on suspend and restores them on resume.
pub fn ppbactivate(dev: &DevRef, act: i32) -> Result<(), Errno> {
    let sc = softc(dev);
    let Some(PpbId { pc, tag }) = sc.id() else {
        return config_activate_children(dev, act);
    };
    let cap_off = sc.cap_off.load(Ordering::Relaxed);

    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);

            // Save registers that may get lost.
            let mut st = sc.st.write();
            let s = &mut st.saved;
            s.csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
            s.bhlcr = pc.conf_read(tag, PCI_BHLC_REG);
            s.bir = pc.conf_read(tag, PPB_REG_BUSINFO);
            s.bcr = pc.conf_read(tag, PPB_REG_BRIDGECONTROL);
            s.int = pc.conf_read(tag, PCI_INTERRUPT_REG);
            if cap_off != 0 {
                s.slcsr = pc.conf_read(tag, cap_off + PCI_PCIE_SLCSR);
            }

            if let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) {
                s.msi_ma = pc.conf_read(tag, off + PCI_MSI_MA);
                if reg & PCI_MSI_MC_C64 != 0 {
                    s.msi_mau32 = pc.conf_read(tag, off + PCI_MSI_MAU32);
                    s.msi_md = pc.conf_read(tag, off + PCI_MSI_MD64);
                } else {
                    s.msi_md = pc.conf_read(tag, off + PCI_MSI_MD32);
                }
                s.msi_mc = reg;
            }
            rv
        }
        DVACT_RESUME => {
            {
                let st = sc.st.read();
                let s = st.saved;
                if PCI_DOPM.load(Ordering::Relaxed) != 0 {
                    // Restore power.
                    pci_set_powerstate(pc, tag, s.pmcsr_state);
                }

                // Restore the registers saved above.
                pc.conf_write(tag, PCI_BHLC_REG, s.bhlcr);
                pc.conf_write(tag, PPB_REG_BUSINFO, s.bir);
                pc.conf_write(tag, PPB_REG_BRIDGECONTROL, s.bcr);
                pc.conf_write(tag, PCI_INTERRUPT_REG, s.int);
                if cap_off != 0 {
                    pc.conf_write(tag, cap_off + PCI_PCIE_SLCSR, s.slcsr);
                }

                // Restore I/O window.
                let blr = pc.conf_read(tag, PPB_REG_IOSTATUS);
                pc.conf_write(
                    tag,
                    PPB_REG_IOSTATUS,
                    ppb_iostatus(blr, st.iobase, st.iolimit),
                );
                pc.conf_write(tag, PPB_REG_IO_HI, ppb_io_hi(st.iobase, st.iolimit));

                // Restore memory mapped I/O window.
                pc.conf_write(tag, PPB_REG_MEM, ppb_mem(st.membase, st.memlimit));

                // Restore prefetchable MMI/O window.
                pc.conf_write(
                    tag,
                    PPB_REG_PREFMEM,
                    ppb_mem(st.pmembase & u64::from(PPB_MEM_MASK), st.pmemlimit),
                );
                // __LP64__
                pc.conf_write(tag, PPB_REG_PREFBASE_HI32, (st.pmembase >> 32) as Pcireg);
                pc.conf_write(tag, PPB_REG_PREFLIM_HI32, (st.pmemlimit >> 32) as Pcireg);

                if let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) {
                    pc.conf_write(tag, off + PCI_MSI_MA, s.msi_ma);
                    if reg & PCI_MSI_MC_C64 != 0 {
                        pc.conf_write(tag, off + PCI_MSI_MAU32, s.msi_mau32);
                        pc.conf_write(tag, off + PCI_MSI_MD64, s.msi_md);
                    } else {
                        pc.conf_write(tag, off + PCI_MSI_MD32, s.msi_md);
                    }
                    pc.conf_write(tag, off + PCI_MSI_MC, s.msi_mc);
                }

                // Restore command register last to avoid exposing uninitialised windows.
                let reg = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
                pc.conf_write(
                    tag,
                    PCI_COMMAND_STATUS_REG,
                    (reg & 0xffff_0000) | (s.csr & 0x0000_ffff),
                );
            }

            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);

            if PCI_DOPM.load(Ordering::Relaxed) != 0 {
                // Place the bridge into the lowest possible power state.
                sc.st.write().saved.pmcsr_state = pci_get_powerstate(pc, tag);
                pci_set_powerstate(pc, tag, pci_min_powerstate(pc, tag) as i32);
            }
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// The I/O base and limit register (`PPB_REG_IOSTATUS`) for a window, keeping the status in
/// the upper half of `blr`: bits 15:12 of the limit in the limit byte, bits 15:12 of the base
/// in the base byte; the upper halves go to `PPB_REG_IO_HI` ([`ppb_io_hi`]). The C shifts the
/// base unmasked (docs/OPENBSD_BUGS.md row 81): fixed here.
const fn ppb_iostatus(blr: Pcireg, iobase: u64, iolimit: u64) -> Pcireg {
    (blr & 0xffff_0000)
        | (iolimit as Pcireg & PPB_IO_MASK)
        | ((iobase as Pcireg & PPB_IO_MASK) >> PPB_IO_SHIFT)
}

/// The upper 16 bits of an I/O window's base and limit (`PPB_REG_IO_HI`).
const fn ppb_io_hi(iobase: u64, iolimit: u64) -> Pcireg {
    (((iobase & 0xffff_0000) >> 16) | (iolimit & 0xffff_0000)) as Pcireg
}

/// A memory window's base and limit register (`PPB_REG_MEM`, `PPB_REG_PREFMEM`).
const fn ppb_mem(base: u64, limit: u64) -> Pcireg {
    (limit as Pcireg & PPB_MEM_MASK) | (base >> PPB_MEM_SHIFT) as Pcireg
}

/// `ppb_alloc_busrange`: takes a bus range for the bridge from its parent's bus extent (the
/// device tree's `bus-range` when the node has one, else the largest of 16, 8, ... buses that
/// fits) and programs the bridge's bus numbers.
fn ppb_alloc_busrange(pc: PciChipsetRef, pa: &PciArgs, busex: &Extent, busdata: &mut Pcireg) {
    let mut busnum: u64 = 0;
    let mut busrange: u64 = 0;

    // __HAVE_FDT: the tag's node is 0 where there is no device tree.
    let node = pa.tag.node();
    let mut bus_range = [0u32; 2];
    if node != 0
        && OF_getpropintarray(node, b"bus-range", &mut bus_range) == size_of_val(&bus_range) as i32
    {
        let n = u64::from(bus_range[1].wrapping_sub(bus_range[0])) + 1;
        if busex
            .alloc_region(u64::from(bus_range[0]), n, EX_NOWAIT)
            .is_ok()
        {
            busnum = u64::from(bus_range[0]);
            busrange = n;
        }
    }

    if busrange == 0 {
        busrange = 16;
        while busrange > 0 {
            if let Ok(b) = busex.alloc(busrange, 1, 0, 0, EX_NOWAIT) {
                busnum = b;
                break;
            }
            busrange >>= 1;
        }
    }

    if busrange > 0 {
        *busdata |= pa.bus;
        *busdata |= (busnum << 8) as Pcireg;
        *busdata |= ((busnum + busrange - 1) << 16) as Pcireg;
        pc.conf_write(pa.tag, PPB_REG_BUSINFO, *busdata);
    }
}

/// `ppb_alloc_resources`: when there are devices behind the bridge, opens I/O and memory
/// windows for them out of the parent's extents if the firmware left none, and turns on the
/// bridge's decoding and bus mastering.
fn ppb_alloc_resources(sc: &Ppb, pa: &PciArgs) {
    let pc = pa.pc;
    let tag = pa.tag;
    let mut io_count = 0;
    let mut mem_count = 0;

    let Some(memex) = &pa.memex else {
        return;
    };

    let busdata = pc.conf_read(tag, PPB_REG_BUSINFO);
    let bus = ppb_businfo_secondary(busdata);
    if bus == 0 {
        return;
    }

    // Count number of devices. If there are no devices behind this bridge, there's no point
    // in allocating any address space.
    for dev in 0..pc.bus_maxdevs(bus) {
        let dtag = pc.make_tag(bus, dev, 0);
        let id = pc.conf_read(dtag, PCI_ID_REG);

        if pci_vendor(id) == PCI_VENDOR_INVALID || pci_vendor(id) == 0 {
            continue;
        }

        let bhlcr = pc.conf_read(dtag, PCI_BHLC_REG);
        let (reg_start, reg_end, reg_rom) = match pci_hdrtype_type(bhlcr) {
            0 => (PCI_MAPREG_START, PCI_MAPREG_END, PCI_ROM_REG),
            1 => {
                // PCI-PCI bridge
                io_count += 1;
                mem_count += 1;
                (PCI_MAPREG_START, PCI_MAPREG_PPB_END, 0) // 0x38
            }
            2 => {
                // PCI-Cardbus bridge
                io_count += 1;
                mem_count += 1;
                (PCI_MAPREG_START, PCI_MAPREG_PCB_END, 0)
            }
            _ => return,
        };

        let mut reg = reg_start;
        while reg < reg_end {
            if let Some(type_) = pci_mapreg_probe(pc, dtag, reg) {
                if type_ == PCI_MAPREG_TYPE_IO {
                    io_count += 1;
                } else {
                    mem_count += 1;
                }
                if type_ == (PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT) {
                    reg += 4;
                }
            }
            reg += 4;
        }

        if reg_rom != 0 {
            let addr = pc.conf_read(dtag, reg_rom);
            pc.conf_write(dtag, reg_rom, !PCI_ROM_ENABLE);
            let mask = pc.conf_read(dtag, reg_rom);
            pc.conf_write(dtag, reg_rom, addr);
            if pci_rom_size(mask) != 0 {
                mem_count += 1;
            }
        }
    }

    let mut csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);

    // Get the bridge in a consistent state. If memory mapped I/O or port I/O is disabled,
    // disabled the associated windows as well.
    if csr & PCI_COMMAND_MEM_ENABLE == 0 {
        pc.conf_write(tag, PPB_REG_MEM, 0x0000_ffff);
        pc.conf_write(tag, PPB_REG_PREFMEM, 0x0000_ffff);
        pc.conf_write(tag, PPB_REG_PREFBASE_HI32, 0);
        pc.conf_write(tag, PPB_REG_PREFLIM_HI32, 0);
    }
    if csr & PCI_COMMAND_IO_ENABLE == 0 {
        pc.conf_write(tag, PPB_REG_IOSTATUS, 0x0000_00ff);
        pc.conf_write(tag, PPB_REG_IO_HI, 0x0000_ffff);
    }

    let mut st = sc.st.write();

    // Allocate I/O address space if necessary.
    if io_count > 0
        && let Some(ioex) = &pa.ioex
    {
        let blr = u64::from(pc.conf_read(tag, PPB_REG_IOSTATUS));
        st.iobase = (blr << PPB_IO_SHIFT) & u64::from(PPB_IO_MASK);
        st.iolimit = (blr & u64::from(PPB_IO_MASK)) | 0x0000_0fff;
        let blr = u64::from(pc.conf_read(tag, PPB_REG_IO_HI));
        st.iobase |= (blr & 0x0000_ffff) << 16;
        st.iolimit |= blr & 0xffff_0000;
        if st.iolimit < st.iobase || st.iobase == 0 {
            #[allow(
                clippy::unnecessary_min_or_max,
                reason = "the C's max(); PCI_IO_START is 0 on arm64"
            )]
            let start = PCI_IO_START.max(ioex.ex_start);
            let end = PCI_IO_END.min(ioex.ex_end);
            let mut size: u64 = 0x2000;
            let mut base = 0;
            while size >= u64::from(PPB_IO_MIN) {
                if let Ok(b) = ioex.alloc_subregion(start, end, size, size, 0, 0, 0) {
                    base = b;
                    break;
                }
                size >>= 1;
            }
            if size >= u64::from(PPB_IO_MIN) {
                st.iobase = base;
                st.iolimit = base + size - 1;
                let blr = pc.conf_read(tag, PPB_REG_IOSTATUS);
                pc.conf_write(
                    tag,
                    PPB_REG_IOSTATUS,
                    ppb_iostatus(blr, base, base + size - 1),
                );
                pc.conf_write(tag, PPB_REG_IO_HI, ppb_io_hi(base, base + size - 1));

                csr |= PCI_COMMAND_IO_ENABLE;
            }
        }
    }

    // Allocate memory mapped I/O address space if necessary.
    if mem_count > 0 {
        let blr = u64::from(pc.conf_read(tag, PPB_REG_MEM));
        st.membase = (blr << PPB_MEM_SHIFT) & u64::from(PPB_MEM_MASK);
        st.memlimit = (blr & u64::from(PPB_MEM_MASK)) | 0x000f_ffff;
        if st.memlimit < st.membase || st.membase == 0 {
            #[allow(
                clippy::unnecessary_min_or_max,
                reason = "the C's max(); PCI_MEM_START is 0 on arm64"
            )]
            let start = PCI_MEM_START.max(memex.ex_start);
            let end = PCI_MEM_END.min(memex.ex_end);
            let mut size: u64 = 0x200_0000;
            let mut base = 0;
            while size >= u64::from(PPB_MEM_MIN) {
                if let Ok(b) = memex.alloc_subregion(start, end, size, size, 0, 0, 0) {
                    base = b;
                    break;
                }
                size >>= 1;
            }
            if size >= u64::from(PPB_MEM_MIN) {
                st.membase = base;
                st.memlimit = base + size - 1;
                pc.conf_write(tag, PPB_REG_MEM, ppb_mem(base, base + size - 1));

                csr |= PCI_COMMAND_MEM_ENABLE;
            }
        }
    }
    drop(st);

    // Enable bus master.
    csr |= PCI_COMMAND_MASTER_ENABLE;

    pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
}

/// `ppb_intr`: a presence-detect change on the slot queues the insert or the remove task.
#[cfg_attr(
    not(target_arch = "aarch64"),
    allow(dead_code, reason = "established on arm64 only until N10")
)]
fn ppb_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    // XXX ignore hotplug events while in autoconf. On some machines with onboard re(4), we
    // get a bogus hotplug remove event when we reset that device. Ignoring that event makes
    // sure we will not try to forcibly detach re(4) when it isn't ready to deal with that.
    if COLD.load(Ordering::Relaxed) {
        return 0;
    }
    match arg.clone().downcast_arc::<PpbSlot>() {
        Some(slot) => ppb_slot_event(&slot),
        None => 0,
    }
}

/// `ppb_intr` past its `cold` test, over the slot's record: the slot's status read, the task
/// queued, the change acknowledged; 1 when it was a presence-detect change.
fn ppb_slot_event(slot: &MArc<PpbSlot>) -> i32 {
    let PpbId { pc, tag } = slot.id;
    let off = slot.cap_off;

    let reg = pc.conf_read(tag, off + PCI_PCIE_SLCSR);
    if reg & PCI_PCIE_SLCSR_PDC != 0 {
        let task = if reg & PCI_PCIE_SLCSR_PDS != 0 {
            project(slot.as_pin(), |s| &s.insert_task)
        } else {
            project(slot.as_pin(), |s| &s.remove_task)
        };
        let _ = task_add(&SYSTQ, task);

        // Clear interrupts.
        pc.conf_write(tag, off + PCI_PCIE_SLCSR, reg);
        return 1;
    }

    0
}

/// `ppb_hotplug_insert`: a card appeared in an empty slot; rescan once it settled.
fn ppb_hotplug_insert(arg: &AnyArc) {
    let Some(sc) = arg.clone().downcast_arc::<Ppb>() else {
        return;
    };
    let Some(psc) = sc.psc() else {
        return;
    };

    if psc
        .softc()
        .downcast_ref::<PciSoftc>()
        .is_some_and(|bus| !bus.devs_empty())
    {
        return;
    }

    // XXX Powerup the card.

    // XXX Turn on LEDs.

    // Wait a second for things to settle.
    let _ = project(sc.as_pin(), |s| &s.to).add_sec(1);
}

/// `ppb_hotplug_insert_finish`.
fn ppb_hotplug_insert_finish(arg: &AnyArc) {
    if let Some(sc) = arg.clone().downcast_arc::<Ppb>() {
        let _ = task_add(&SYSTQ, project(sc.as_pin(), |s| &s.rescan_task));
    }
}

/// `ppb_hotplug_rescan`: probes the bus behind the bridge again.
fn ppb_hotplug_rescan(arg: &AnyArc) {
    if let Some(psc) = arg.downcast_ref::<Ppb>().and_then(Ppb::psc) {
        pci_enumerate_bus(&psc, None, None);
    }
}

/// `ppb_hotplug_remove`: the card left: detach what was behind the bridge and give its
/// windows back.
fn ppb_hotplug_remove(arg: &AnyArc) {
    let Some(sc) = arg.downcast_ref::<Ppb>() else {
        return;
    };
    let Some(psc) = sc.psc() else {
        return;
    };

    let _ = pci_detach_devices(&psc, DETACH_FORCE);

    // XXX Allocate the entire window with EX_CONFLICTOK such that we can easily free it.
    let st = sc.st.read();
    for (ex, base, limit) in [
        (&st.ioex, st.iobase, st.iolimit),
        (&st.memex, st.membase, st.memlimit),
        (&st.pmemex, st.pmembase, st.pmemlimit),
    ] {
        if let Some(ex) = ex {
            let size = limit.wrapping_sub(base).wrapping_add(1);
            let _ = ex.alloc_region(base, size, EX_NOWAIT | EX_CONFLICTOK);
            let _ = ex.free(base, size, EX_NOWAIT);
        }
    }
}

/// `ppbprint`: only PCIs can attach to PPBs; easy.
pub fn ppbprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("pci at {}", Str(pnp)));
    }
    if let Some(pba) = PciBusArgs::of_aux(aux) {
        printf(format_args!(" bus {}", pba.bus));
    }
    UNCONF
}

impl DriverOps for PpbDriver {
    fn name(&self) -> &'static [u8] {
        b"ppb"
    }
    fn class(&self) -> Devclass {
        DV_DULL
    }
    fn mode(&self) -> i32 {
        CD_COCOVM
    }
    fn units(&self) -> &'static UnitTable {
        &PPB_UNITS
    }
    fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
        match MArc::new(M_DEVBUF, M_NOWAIT, Ppb::new()) {
            Some(sc) => MArc::erase(sc),
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
        PciArgs::of_aux(aux).map_or(0, ppbmatch)
    }
    fn attach(&self, parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let Some(pa) = PciArgs::of_aux(aux) else {
            kpanic(format_args!(
                "{}: not a pci function's arguments",
                dev.xname()
            ));
        };
        ppbattach(parent, dev, pa);
    }
    fn detach(&self, dev: &DevRef, flags: i32) -> Result<(), Errno> {
        ppbdetach(dev, flags)
    }
    fn activate(&self, dev: &DevRef, act: i32) -> Option<Result<(), Errno>> {
        Some(ppbactivate(dev, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's two tests (the match, the window encodings) over the kernel's arguments, then the
    // C's behaviour on the fake host: the firmware's bus numbers and windows read into the
    // child bus's arguments (the bridge by value, its pins mapped, MRM cleared), the refusal
    // of an unconfigured bridge, a bus range taken from the parent and given back at the
    // detach, windows opened from the parent's extents, the registers kept across suspend,
    // and the hot-plug path (U94: a host test only): an event ignored while cold, an insert
    // that rescans after a second, a remove that detaches, and the detach that stops a pending
    // timeout and a pending task and gives the softc's handles back (U87, row 77).

    use core::ptr;
    use core::sync::atomic::AtomicBool;
    use std::sync::{Mutex as StdMutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};
    use std::vec::Vec;

    use hal::ds::pin::pin_static;

    use super::*;
    use crate::base::extent::EXTENT_TEST_LOCK;
    use crate::base::task::taskq_init_once;
    use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
    use crate::dev::autoconf::{config_detach, config_rootfound, device_lookup};
    use crate::dev::device::FSTATE_STAR;
    use crate::dev::pci::pci::{PCI, pci_vga_test_reset};
    use crate::dev::pci::pcireg::{
        PCI_CAPLISTPTR_REG, PCI_CLASS_MASS_STORAGE, PCI_STATUS_CAPLIST_SUPPORT, pci_id_code,
    };
    use crate::dev::pci::pcivar::{FakeChipset, PciChipset, fake_bus};
    use crate::testutil;

    /// A function at pci behind the bridge: takes virtio's vendor, detaches on demand.
    struct Leaf;

    static LEAF_UNITS: UnitTable = UnitTable::new();

    impl DriverOps for Leaf {
        fn name(&self) -> &'static [u8] {
            b"tppbl"
        }
        fn class(&self) -> Devclass {
            DV_DULL
        }
        fn mode(&self) -> i32 {
            0
        }
        fn units(&self) -> &'static UnitTable {
            &LEAF_UNITS
        }
        fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
            let Some(sc) = MArc::new(M_DEVBUF, M_NOWAIT, ()) else {
                panic!("softc");
            };
            MArc::erase(sc)
        }
        fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
            PciArgs::of_aux(aux).map_or(0, |pa| i32::from(pci_vendor(pa.id) == 0x1af4))
        }
        fn attach(&self, _parent: Option<&DevRef>, _dev: &DevRef, _aux: &Aux<'_>) {
            printf(format_args!("\n"));
        }
        fn detach(&self, _dev: &DevRef, _flags: i32) -> Result<(), Errno> {
            Ok(())
        }
    }

    static LEAF: Leaf = Leaf;

    /// QEMU's pci-bridge (1b36:000c), a PCI-PCI bridge.
    const BRIDGE_ID: u32 = pci_id_code(0x1b36, 0x000c);
    const BRIDGE_CLASS: u32 = 0x0604_0000;

    /// The bridge's slot on bus 0.
    const BR: (u32, u32, u32) = (0, 1, 0);

    /// The test machine: pci0 at the root, ppb at pci0 or at a pci behind a ppb, pci at ppb,
    /// the leaf at a pci behind a ppb; the memory, then the extents' lock (pci's order).
    fn machine() -> (MutexGuard<'static, ()>, MutexGuard<'static, ()>) {
        let mem = setup_root(&PCI);
        let ex = EXTENT_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pci_vga_test_reset();
        add_row(row_loc(&PPB, &[0, 2], &[-1, -1], 0, FSTATE_STAR, 0));
        add_row(row_loc(&PCI, &[1], &[-1], 0, FSTATE_STAR, 0));
        add_row(row_loc(&LEAF, &[2], &[-1, -1], 0, FSTATE_STAR, 0));
        (mem, ex)
    }

    /// Sets registers of the function `f` of `fake` before it is leaked.
    fn set_regs(fake: &mut FakeChipset, f: (u32, u32, u32), regs: &[(i32, u32)]) {
        let funcs = fake.funcs.get_mut().unwrap();
        let func = funcs.entry(f).or_default();
        for &(reg, v) in regs {
            func.regs[(reg / 4) as usize] = v;
        }
    }

    /// A host with the bridge at 0:1:0, its registers as `regs` (word, value) set them.
    fn host(regs: &[(i32, u32)]) -> FakeChipset {
        let mut fake = FakeChipset::new();
        let f = fake
            .add(BR.0, BR.1, BR.2, BRIDGE_ID, BRIDGE_CLASS)
            .hdrtype(1);
        for &(reg, v) in regs {
            f.regs[(reg / 4) as usize] = v;
        }
        fake
    }

    /// pci0 over `pba`, enumerated; the bridge's device and softc.
    fn attach(pba: &PciBusArgs) -> (DevRef, DevRef, MArc<Ppb>) {
        let Some(pci0) = config_rootfound(b"pci", &Aux::Typed(pba)) else {
            panic!("pci0");
        };
        let Some(dev) = device_lookup(&PPB_UNITS, 0) else {
            panic!("ppb0");
        };
        let Some(sc) = dev.softc().clone().downcast_arc::<Ppb>() else {
            panic!("ppb0's softc");
        };
        (pci0, dev, sc)
    }

    /// The bus behind the bridge.
    fn child(sc: &Ppb) -> DevRef {
        match sc.psc() {
            Some(psc) => psc,
            None => panic!("no pci behind ppb0"),
        }
    }

    /// Its softc.
    fn bus(psc: &DevRef) -> &PciSoftc {
        match psc.softc().downcast_ref::<PciSoftc>() {
            Some(bus) => bus,
            None => panic!("not a pci"),
        }
    }

    fn set(pc: &FakeChipset, f: (u32, u32, u32), reg: i32, v: u32) {
        pc.funcs.lock().unwrap().entry(f).or_default().regs[(reg / 4) as usize] = v;
    }

    /// Polls `f` for five seconds (a task runs on `systq`'s thread).
    #[track_caller]
    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn matches(id: Pcireg, class: Pcireg) -> i32 {
        let pc = FakeChipset::new().leak();
        let mut pa = PciArgs::new(&fake_bus(pc), 4, 0, pc.make_tag(0, 4, 0));
        pa.id = id;
        pa.class = class;
        ppbmatch(&pa)
    }

    #[test]
    fn matches_pci_bridges_but_the_vt82c586_power_function() {
        // Class 0x06 (bridge), subclass 0x04 (PCI): QEMU's root port and its pci-bridge.
        let bridge = 0x0604_0000;
        assert_eq!(matches(0x000c_1b36, bridge), 1);
        assert_eq!(matches(0x0001_1b36, bridge | 0x0100), 1);
        assert_eq!(matches(0x3040_1106, bridge), 0);
        assert_eq!(matches(0x1001_1af4, PCI_CLASS_MASS_STORAGE << 24), 0);
        // A host bridge (subclass 0) is not one.
        assert_eq!(matches(0x29c0_8086, 0x0600_0000), 0);
    }

    #[test]
    fn window_registers_encode_as_in_c() {
        // I/O: base 0x1000, limit 0x1fff, the status half kept.
        assert_eq!(ppb_iostatus(0x2280_0101, 0x1000, 0x1fff), 0x2280_1010);
        // The upper halves of an I/O window above 64 KB.
        assert_eq!(ppb_io_hi(0x1_2000, 0x1_ffff), 0x0001_0001);
        // Memory: 0xfe000000..0xfe1fffff.
        assert_eq!(ppb_mem(0xfe00_0000, 0xfe1f_ffff), 0xfe10_fe00);
    }

    // Row 81: an I/O window above 64 KB. Its base's bits 15:12 only go to the base byte; the
    // upper halves are IO_HI's. The C's unmasked shift gave, for 0x100000-0x101fff, a limit
    // nibble of 2 (0x101fff read back as 0x102fff), and, for 0x1000000, status bit 16.
    #[test]
    fn an_io_window_above_64k_keeps_its_limit_and_the_status() {
        for (blr, base, limit, iostatus, io_hi) in [
            (0x0000_0101, 0x10_0000, 0x10_1fff, 0x0000_1000, 0x0010_0010),
            (0x0000_0101, 0x1_2000, 0x1_ffff, 0x0000_f020, 0x0001_0001),
            (
                0x2280_0101,
                0x100_0000,
                0x100_0fff,
                0x2280_0000,
                0x0100_0100,
            ),
            (0x0000_0101, 0x1000, 0x1fff, 0x0000_1010, 0x0000_0000),
        ] {
            assert_eq!(ppb_iostatus(blr, base, limit), iostatus, "{base:#x}");
            assert_eq!(ppb_io_hi(base, limit), io_hi, "{base:#x}");
            // Read back as ppb_windows reads them: the same window.
            let r = u64::from(iostatus);
            let hi = u64::from(io_hi);
            assert_eq!(((r & 0xf0) << 8) | ((hi & 0xffff) << 16), base);
            assert_eq!((r & 0xf000) | 0xfff | (hi & 0xffff_0000), limit);
        }
    }

    // ppbattach with the firmware's bus numbers (secondary 1, subordinate 2) and windows
    // (I/O 0x1000-0x1fff, memory 0xfe000000-0xfe1fffff, no prefetchable one): pci1 attaches
    // on bus 1 with an extent per window and one of the buses behind it, named after the
    // bridge, the bridge's tag and its four mapped pins, MRM not passed through; the detach
    // takes the child down and drops the bridge's own extents.
    #[test]
    fn attach_reads_the_firmware_bus_numbers_and_windows() {
        let _g = machine();
        let pc = host(&[
            (PPB_REG_BUSINFO, 0x0002_0100),
            (PPB_REG_IOSTATUS, 0x0000_1010),
            (PPB_REG_MEM, 0xfe10_fe00),
            (PPB_REG_PREFMEM, 0x0000_fff0),
        ])
        .leak();
        let mut pba = fake_bus(pc);
        pba.flags |= PCI_FLAGS_MRM_OKAY;
        let line = "pci1 at ppb0 bus 1\n";
        let before = testutil::printf_count(line);

        let (_pci0, dev, sc) = attach(&pba);
        assert_eq!(testutil::printf_count(line), before + 1);
        let psc = child(&sc);
        assert_eq!(psc.xname(), "pci1");

        let args = bus(&psc).conf().args.clone();
        assert_eq!(args.bus, 1);
        assert_eq!(args.flags & PCI_FLAGS_MRM_OKAY, 0);
        let name = |ex: &Option<ExtentHandle>| ex.as_ref().map(|ex| ex.ex_name);
        assert_eq!(name(&args.ioex), Some(&b"ppb0 pciio"[..]));
        assert_eq!(name(&args.memex), Some(&b"ppb0 pcimem"[..]));
        assert_eq!(name(&args.pmemex), None);
        assert_eq!(name(&args.busex), Some(&b"ppb0 pcibus"[..]));
        // Only the windows are free in them: the I/O one, the memory one, bus 2.
        let Some(memex) = &args.memex else {
            panic!("no memory window")
        };
        assert!(memex.alloc_region(0xfdff_f000, 0x1000, EX_NOWAIT).is_err());
        assert_eq!(
            memex.alloc_region(0xfe00_0000, 0x20_0000, EX_NOWAIT),
            Ok(())
        );
        assert_eq!(memex.free(0xfe00_0000, 0x20_0000, EX_NOWAIT), Ok(()));
        let Some(busex) = &args.busex else {
            panic!("no bus extent")
        };
        assert!(busex.alloc_region(1, 1, EX_NOWAIT).is_err());
        let Some(ioex) = &args.ioex else {
            panic!("no I/O window")
        };
        assert!(ioex.alloc_region(0x2000, 1, EX_NOWAIT).is_err());

        // The bridge, by value: its tag and INTA..INTD as the host maps them for it.
        let Some(bridge) = args.bridge else {
            panic!("no bridge")
        };
        assert_eq!(bridge.tag, pc.make_tag(BR.0, BR.1, BR.2));
        let pins: Vec<_> = bridge.ih.iter().map(|ih| ih.map(|ih| ih.pin)).collect();
        assert_eq!(pins, [Some(1), Some(2), Some(3), Some(4)]);
        // No slot, so no hot-plug work set.
        assert!(sc.slot.get().is_none());
        drop(args);
        drop(psc);

        // The detach: the bus behind gone, the bridge's extents given up.
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        assert!(sc.psc().is_none());
        let st = sc.st.read();
        assert!(st.ioex.is_none() && st.memex.is_none() && st.busex.is_none());
    }

    // The bus number not set by firmware and no bus extent above: the bridge says so and
    // attaches nothing behind it.
    #[test]
    fn an_unconfigured_bridge_attaches_nothing() {
        let _g = machine();
        let pc = host(&[]).leak();
        let line = ": not configured by system firmware\n";
        let before = testutil::printf_count(line);
        let (_pci0, dev, sc) = attach(&fake_bus(pc));
        assert_eq!(testutil::printf_count(line), before + 1);
        assert!(sc.psc().is_none());
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
    }

    // ppb_alloc_busrange: with no bus numbers but a bus extent above (bus 0 taken by pci0),
    // the bridge takes 16 buses from 1, programs them, and gives them back at the detach.
    #[test]
    fn a_bus_range_is_taken_from_the_parent_and_given_back() {
        let _g = machine();
        let pc = host(&[]).leak();
        let Some(busex) = Extent::create_shared(b"test pcibus", 0, 0xff, M_DEVBUF, EX_NOWAIT)
        else {
            panic!("extent_create");
        };
        let mut pba = fake_bus(pc);
        pba.busex = Some(busex.clone());
        let (_pci0, dev, sc) = attach(&pba);

        assert_eq!(pc.reg(BR.0, BR.1, BR.2, PPB_REG_BUSINFO), Some(0x0010_0100));
        assert_eq!(child(&sc).xname(), "pci1");
        assert!(busex.alloc_region(1, 16, EX_NOWAIT).is_err());
        assert_eq!(busex.alloc_region(17, 1, EX_NOWAIT), Ok(()));

        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        assert_eq!(busex.alloc_region(1, 16, EX_NOWAIT), Ok(()));
        busex.destroy();
    }

    // ppb_alloc_resources: a function with a memory BAR behind a bridge the firmware left
    // closed (memory decoding off): the memory window opened at the parent's first free
    // 32 MB, programmed, decoding and mastering on, and that window is the child's extent.
    #[test]
    fn windows_are_opened_from_the_parent_for_the_devices_behind() {
        let _g = machine();
        let mut fake = host(&[(PPB_REG_BUSINFO, 0x0001_0100)]);
        fake.add(1, 0, 0, pci_id_code(0x1af4, 0x1000), 0x0200_0000)
            .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0);
        let pc = fake.leak();
        let Some(memex) =
            Extent::create_shared(b"test pcimem", 0, u64::MAX, M_DEVBUF, EX_NOWAIT | EX_FILLED)
        else {
            panic!("extent_create");
        };
        assert_eq!(memex.free(0x1000_0000, 0x1000_0000, EX_NOWAIT), Ok(()));
        let mut pba = fake_bus(pc);
        pba.memex = Some(memex.clone());
        let (_pci0, dev, sc) = attach(&pba);

        assert_eq!(pc.reg(BR.0, BR.1, BR.2, PPB_REG_MEM), Some(0x11f0_1000));
        let csr = pc
            .reg(BR.0, BR.1, BR.2, PCI_COMMAND_STATUS_REG)
            .unwrap_or(0);
        assert_eq!(
            csr & (PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE | PCI_COMMAND_IO_ENABLE),
            PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE
        );
        assert!(memex.alloc_region(0x1000_0000, 0x1000, EX_NOWAIT).is_err());
        let args = bus(&child(&sc)).conf().args.clone();
        let Some(window) = &args.memex else {
            panic!("no window")
        };
        assert_eq!(window.ex_name, b"ppb0 pcimem");
        assert!(window.alloc_region(0x0fff_f000, 0x1000, EX_NOWAIT).is_err());
        drop(args);

        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        memex.destroy();
    }

    // Row 80: a subtractive bridge with no window of its own passes its parent's I/O and
    // memory extents down (`sc_ioex = pa->pa_ioex`); its detach leaves them to the parent,
    // whose regions stay allocated and whose name stays, where the C's `extent_destroy`
    // would empty the parent's extent and free its name.
    #[test]
    fn a_subtractive_bridge_leaves_its_parents_windows_at_detach() {
        let _g = machine();
        let mut fake = FakeChipset::new();
        let f = fake
            .add(
                BR.0,
                BR.1,
                BR.2,
                BRIDGE_ID,
                BRIDGE_CLASS | (PPB_INTERFACE_SUBTRACTIVE << 8),
            )
            .hdrtype(1);
        for (reg, v) in [
            (PPB_REG_BUSINFO, 0x0001_0100),
            // No window: each base above its limit.
            (PPB_REG_IOSTATUS, 0x0000_00f0),
            (PPB_REG_MEM, 0x0000_fff0),
            (PPB_REG_PREFMEM, 0x0000_fff0),
        ] {
            f.regs[(reg / 4) as usize] = v;
        }
        let pc = fake.leak();
        let window = |name: &'static [u8], end: u64| {
            let Some(ex) = Extent::create_shared(name, 0, end, M_DEVBUF, EX_NOWAIT) else {
                panic!("extent_create");
            };
            // A sibling's region, which must stay allocated.
            assert_eq!(ex.alloc_region(0x1000, 0x1000, EX_NOWAIT), Ok(()));
            ex
        };
        let ioex = window(b"test pciio", 0xffff_ffff);
        let memex = window(b"test pcimem", u64::MAX);
        let mut pba = fake_bus(pc);
        pba.ioex = Some(ioex.clone());
        pba.memex = Some(memex.clone());
        let (_pci0, dev, sc) = attach(&pba);

        // The bus behind the bridge sees its parent's extents.
        let args = bus(&child(&sc)).conf().args.clone();
        let name = |ex: &Option<ExtentHandle>| ex.as_ref().map(|ex| ex.ex_name);
        assert_eq!(name(&args.ioex), Some(&b"test pciio"[..]));
        assert_eq!(name(&args.memex), Some(&b"test pcimem"[..]));
        assert_eq!(name(&args.pmemex), None);
        drop(args);
        {
            let st = sc.st.read();
            assert!(st.ioex_borrowed && st.memex_borrowed);
        }

        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        for ex in [&ioex, &memex] {
            // Not emptied: the sibling's region is still taken, the rest still free.
            assert!(ex.alloc_region(0x1000, 0x1000, EX_NOWAIT).is_err());
            assert_eq!(ex.alloc_region(0x4000, 0x1000, EX_NOWAIT), Ok(()));
        }
        assert_eq!(ioex.ex_name, b"test pciio");
        assert_eq!(memex.ex_name, b"test pcimem");
        // The bridge kept no handle on them.
        let st = sc.st.read();
        assert!(st.ioex.is_none() && st.memex.is_none());
        drop(st);
        ioex.destroy();
        memex.destroy();
    }

    // ppbactivate: suspend saves the bus numbers and the bridge registers; resume writes
    // them back, and the windows from what the attach read.
    #[test]
    fn suspend_and_resume_keep_the_bridge_registers() {
        let _g = machine();
        let pc = host(&[
            (PPB_REG_BUSINFO, 0x0001_0100),
            (PPB_REG_IOSTATUS, 0x0000_1010),
            (PPB_REG_MEM, 0xfe10_fe00),
            // The bridge control register is the upper half of the interrupt word.
            (PPB_REG_BRIDGECONTROL, 0x0003_012b),
        ])
        .leak();
        let (_pci0, dev, _sc) = attach(&fake_bus(pc));
        assert_eq!(ppbactivate(&dev, DVACT_SUSPEND), Ok(()));
        for reg in [
            PPB_REG_BUSINFO,
            PPB_REG_IOSTATUS,
            PPB_REG_MEM,
            PPB_REG_BRIDGECONTROL,
        ] {
            set(pc, BR, reg, 0);
        }
        assert_eq!(ppbactivate(&dev, DVACT_RESUME), Ok(()));
        assert_eq!(pc.reg(BR.0, BR.1, BR.2, PPB_REG_BUSINFO), Some(0x0001_0100));
        assert_eq!(
            pc.reg(BR.0, BR.1, BR.2, PPB_REG_IOSTATUS),
            Some(0x0000_1010)
        );
        assert_eq!(pc.reg(BR.0, BR.1, BR.2, PPB_REG_MEM), Some(0xfe10_fe00));
        assert_eq!(
            pc.reg(BR.0, BR.1, BR.2, PCI_INTERRUPT_REG),
            Some(0x0003_012b)
        );
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
    }

    /// The PCI Express capability at 0x40 with a slot (`PCI_PCIE_XCAP_SI`).
    const PCIE_OFF: i32 = 0x40;

    /// A bridge whose PCI Express port has a slot, its interrupt pin `pin`.
    fn slot_fake(pin: u32) -> FakeChipset {
        host(&[
            (PPB_REG_BUSINFO, 0x0001_0100),
            (PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT),
            (PCI_CAPLISTPTR_REG, PCIE_OFF as u32),
            (PCIE_OFF, PCI_PCIE_XCAP_SI | PCI_CAP_PCIEXPRESS as u32),
            (PCI_INTERRUPT_REG, pin << 8),
        ])
    }

    fn slot_host() -> &'static FakeChipset {
        slot_fake(0).leak()
    }

    /// The slot's record of an attached bridge with a slot.
    fn slot(sc: &Ppb) -> &MArc<PpbSlot> {
        match sc.slot.get() {
            Some(slot) => slot,
            None => panic!("no slot"),
        }
    }

    /// The wheel's lock (`timeout`'s tests'), taken first, as every test that ticks it.
    fn wheel() -> MutexGuard<'static, ()> {
        let g = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        crate::time::timeout::startup(100, 10_000, 10_000_000);
        g
    }

    /// Serialises the tests that run the slot's work on `systq`.
    static SYSTQ_HELD: StdMutex<()> = StdMutex::new(());

    // The slot's events: ignored while cold; a presence change with a card present queues
    // the insert, which arms the timeout (the bus behind is empty), whose second passing
    // queues the rescan that attaches the card's function; a change without one queues the
    // remove, which detaches it. The detach then leaves nothing pending and gives back the
    // four handles the tasks and the timeout held on the softc.
    #[test]
    fn hot_plug_inserts_and_removes_the_card_behind_the_slot() {
        let _w = wheel();
        let _g = machine();
        let _q = SYSTQ_HELD.lock().unwrap_or_else(PoisonError::into_inner);
        taskq_init_once();
        let pc = slot_host();
        let (_pci0, dev, sc) = attach(&fake_bus(pc));
        assert!(sc.slot.get().is_some());
        assert_eq!(sc.cap_off.load(Ordering::Relaxed), PCIE_OFF);
        let psc = child(&sc);
        assert!(bus(&psc).devs_empty());
        let slcsr = PCIE_OFF + PCI_PCIE_SLCSR;

        // While cold (the tests' boot never ends), the interrupt claims nothing.
        assert!(COLD.load(Ordering::Relaxed));
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDC | PCI_PCIE_SLCSR_PDS);
        assert_eq!(ppb_intr(&MArc::erase(slot(&sc).clone()), &InIrq::host()), 0);
        assert!(!slot(&sc).insert_task.pending());
        // No presence change: not ours.
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDS);
        assert_eq!(ppb_slot_event(slot(&sc)), 0);

        // The card arrives.
        set(pc, (1, 0, 0), PCI_ID_REG, pci_id_code(0x1af4, 0x1000));
        set(pc, (1, 0, 0), 0x08, 0x0200_0000);
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDC | PCI_PCIE_SLCSR_PDS);
        let line = "tppbl0 at pci1 dev 0 function 0";
        let before = testutil::printf_count(line);
        assert_eq!(ppb_slot_event(slot(&sc)), 1);
        wait_until("the timeout", || sc.to.pending());
        // A second of ticks: the rescan runs on systq and attaches the leaf.
        for _ in 0..=100 {
            crate::time::timeout::tick_once();
        }
        wait_until("the leaf", || !bus(&psc).devs_empty());
        assert_eq!(testutil::printf_count(line), before + 1);
        assert!(device_lookup(&LEAF_UNITS, 0).is_some());

        // The card leaves.
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDC);
        assert_eq!(ppb_slot_event(slot(&sc)), 1);
        wait_until("the remove", || bus(&psc).devs_empty());
        assert!(device_lookup(&LEAF_UNITS, 0).is_none());
        drop(psc);

        let held = MArc::count(&sc);
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        assert!(!sc.to.pending());
        assert!(!slot(&sc).insert_task.pending() && !sc.rescan_task.pending());
        assert!(!slot(&sc).remove_task.pending());
        assert_eq!(MArc::count(&sc), held - 4);
    }

    /// An interrupt controller as agintc and ampintc are: it keeps every handler it was given
    /// for ever (their arguments included), and counts its disestablishes and barriers. Its
    /// barrier answers CPU 1 while the handler is established and nothing once it is
    /// disestablished, as ampintc's v2m frame (`AmpintcMsiSoftc`) frees its slot and then
    /// finds no parent to name: only a barrier target asked before the disestablish waits.
    #[cfg(target_arch = "aarch64")]
    struct KeepingIc {
        handlers: StdMutex<Vec<crate::dev::intr::IntrHandler>>,
        disestablished: core::sync::atomic::AtomicUsize,
        barriers: core::sync::atomic::AtomicUsize,
    }

    #[cfg(target_arch = "aarch64")]
    impl crate::dev::arm64::intr::InterruptController for KeepingIc {
        fn establish(
            &self,
            _cell: &[u32],
            _level: i32,
            _cpu: Option<usize>,
            h: crate::dev::intr::IntrHandler,
            _name: &'static str,
        ) -> Option<crate::dev::arm64::intr::IcCookie> {
            let mut handlers = self.handlers.lock().unwrap();
            handlers.push(h);
            Some(crate::dev::arm64::intr::IcCookie::Word(handlers.len() - 1))
        }
        fn disestablish(&self, _ih: crate::dev::arm64::intr::IcCookie) {
            self.disestablished.fetch_add(1, Ordering::Relaxed);
        }
        fn barrier(
            &self,
            _ih: crate::dev::arm64::intr::IcCookie,
        ) -> crate::dev::arm64::intr::BarrierWait {
            self.barriers.fetch_add(1, Ordering::Relaxed);
            if self.disestablished.load(Ordering::Relaxed) == 0 {
                crate::dev::arm64::intr::BarrierWait::Cpu(1)
            } else {
                crate::dev::arm64::intr::BarrierWait::Nothing
            }
        }
    }

    /// The CPUs the scheduler's barrier was asked to wait for, in order.
    #[cfg(target_arch = "aarch64")]
    static SCHED_WAITS: StdMutex<Vec<Option<usize>>> = StdMutex::new(Vec::new());

    /// The scheduler's barrier of these tests: no scheduler runs here, so it records the
    /// CPU it is asked to wait for. Installed once for the process: nothing in the kernel's
    /// tests runs `sched_init`, which would publish the real one.
    #[cfg(target_arch = "aarch64")]
    fn sched_waits_record(n: Option<usize>) {
        SCHED_WAITS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(n);
    }

    /// The waits [`sched_waits_record`] saw from now on: its index, with it installed.
    #[cfg(target_arch = "aarch64")]
    fn sched_waits_mark() -> usize {
        let _ = crate::sched::SCHED_BARRIER.set(sched_waits_record as fn(Option<usize>));
        assert!(
            crate::sched::SCHED_BARRIER
                .get()
                .is_some_and(|f| ptr::fn_addr_eq(*f, sched_waits_record as fn(Option<usize>))),
            "another scheduler barrier is installed"
        );
        SCHED_WAITS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    // B1 of N7.5c's review: on arm64 the controller keeps the hot-plug handler's argument
    // for ever, so the handler holds the slot's record, not the softc. A bridge with its
    // interrupt established: the attach establishes it (": irq 1"), the detach disestablishes
    // it and waits for its barrier, and the softc's count returns to what it was without the
    // slot's four handles, while the controller still holds the record (whose tasks are
    // cleared and never queued). B1' of the closing review: the barrier waits on the CPU the
    // controller named before the disestablish, which it no longer names after.
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn the_interrupt_holds_the_slot_record_and_not_the_softc() {
        let _g = machine();
        // The detach waits for systq: its thread must exist (whichever test runs first).
        let _q = SYSTQ_HELD.lock().unwrap_or_else(PoisonError::into_inner);
        taskq_init_once();
        let ic: &'static KeepingIc = std::boxed::Box::leak(std::boxed::Box::new(KeepingIc {
            handlers: StdMutex::new(Vec::new()),
            disestablished: core::sync::atomic::AtomicUsize::new(0),
            barriers: core::sync::atomic::AtomicUsize::new(0),
        }));
        let mut fake = slot_fake(1);
        fake.ic = Some(crate::dev::arm64::intr::test_register(
            crate::dev::arm64::intr::IcDesc {
                node: 0,
                gic_its_id: 0,
                ops: ic,
            },
        ));
        let pc = fake.leak();
        let line = "ppb0 at pci0 dev 1 function 0";
        let before = testutil::printf_count(line);
        let (_pci0, dev, sc) = attach(&fake_bus(pc));
        assert_eq!(testutil::printf_count(line), before + 1);
        assert!(sc.intrhand.lock().is_some());
        assert_eq!(ic.handlers.lock().unwrap().len(), 1);
        let rec = slot(&sc).clone();
        let rec_held = MArc::count(&rec);
        // The interrupt reaches the slot through the record (cold: nothing claimed).
        {
            let handlers = ic.handlers.lock().unwrap();
            let crate::dev::intr::IntrHandler::Shared(f, arg) = &handlers[0] else {
                panic!("not a shared handler")
            };
            assert!(arg.clone().downcast_arc::<PpbSlot>().is_some());
            assert!(arg.clone().downcast_arc::<Ppb>().is_none());
            assert_eq!(f(&arg.clone(), &InIrq::host()), 0);
        }

        let held = MArc::count(&sc);
        let mark = sched_waits_mark();
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        assert_eq!(ic.disestablished.load(Ordering::Relaxed), 1);
        assert_eq!(ic.barriers.load(Ordering::Relaxed), 1);
        assert_eq!(
            SCHED_WAITS.lock().unwrap_or_else(PoisonError::into_inner)[mark..],
            [Some(1)]
        );
        assert!(sc.intrhand.lock().is_none());
        // The tasks' and the timeout's handles given back; the controller's handler holds the
        // record only, whose tasks hold nothing.
        assert_eq!(MArc::count(&sc), held - 4);
        assert!(rec.insert_task.work().is_none() && rec.remove_task.work().is_none());
        assert_eq!(MArc::count(&rec), rec_held);
    }

    // The production path of a detach (N7.5c review, S5): ppb1 behind ppb0's slot, both with
    // a slot. The card leaves ppb0's slot: ppb0's remove task, on systq, detaches the bus
    // behind it and so ppb1, whose ppbdetach runs on systq's own thread and waits for systq
    // there (the barrier counts its caller: no deadlock), then ppb1's softc goes.
    #[test]
    fn a_hot_unplug_detaches_the_bridge_behind_on_systq() {
        let _g = machine();
        let _q = SYSTQ_HELD.lock().unwrap_or_else(PoisonError::into_inner);
        taskq_init_once();
        let mut fake = slot_fake(0);
        set_regs(&mut fake, BR, &[(PPB_REG_BUSINFO, 0x0002_0100)]);
        let f = fake.add(1, 0, 0, BRIDGE_ID, BRIDGE_CLASS).hdrtype(1);
        for (reg, v) in [
            (PPB_REG_BUSINFO, 0x0002_0201),
            (PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT),
            (PCI_CAPLISTPTR_REG, PCIE_OFF as u32),
            (PCIE_OFF, PCI_PCIE_XCAP_SI | PCI_CAP_PCIEXPRESS as u32),
        ] {
            f.regs[(reg / 4) as usize] = v;
        }
        let pc = fake.leak();
        let (_pci0, dev, sc) = attach(&fake_bus(pc));
        let Some(dev1) = device_lookup(&PPB_UNITS, 1) else {
            panic!("ppb1");
        };
        assert_eq!(dev1.xname(), "ppb1");
        let Some(sc1) = dev1.softc().clone().downcast_arc::<Ppb>() else {
            panic!("ppb1's softc");
        };
        drop(dev1);
        assert!(sc1.slot.get().is_some());
        assert_eq!(child(&sc1).xname(), "pci2");

        // The card behind ppb0 leaves.
        set(pc, BR, PCIE_OFF + PCI_PCIE_SLCSR, PCI_PCIE_SLCSR_PDC);
        assert_eq!(ppb_slot_event(slot(&sc)), 1);
        // Polled, not a barrier: ppb1's own barrier, taken on systq's thread, counts that
        // thread, so a barrier from here that overlaps it returns with it, before ppb1's
        // detach is done (the C's barriers leave together).
        wait_until("ppb1's detach", || sc1.psc().is_none());
        assert!(device_lookup(&PPB_UNITS, 1).is_none());
        assert!(slot(&sc1).insert_task.work().is_none());
        assert!(sc1.rescan_task.work().is_none());
        // Its softc goes once the device does: only this handle is left.
        wait_until("ppb1's softc", || MArc::count(&sc1) == 1);

        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
    }

    static RELEASE: AtomicBool = AtomicBool::new(false);
    static RUNNING: AtomicBool = AtomicBool::new(false);

    /// Holds `systq`'s thread until [`RELEASE`].
    fn block(_arg: *mut core::ffi::c_void) {
        RUNNING.store(true, Ordering::SeqCst);
        while !RELEASE.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    static BLOCKER: Task = Task::new(block, ptr::null_mut());

    // ppbdetach with the insert's timeout armed and the remove task queued behind a busy
    // systq: the C leaves both to run on the freed softc (row 77); here the timeout is
    // deleted with its barrier, the task taken off the queue, the queue waited for, and
    // nothing of the slot's work is left set or pending.
    #[test]
    fn the_detach_stops_the_pending_timeout_and_tasks() {
        let _w = wheel();
        let _g = machine();
        let _q = SYSTQ_HELD.lock().unwrap_or_else(PoisonError::into_inner);
        taskq_init_once();
        let pc = slot_host();
        let (_pci0, dev, sc) = attach(&fake_bus(pc));
        let slcsr = PCIE_OFF + PCI_PCIE_SLCSR;

        // The insert runs and arms the timeout (no ticks: it stays armed).
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDC | PCI_PCIE_SLCSR_PDS);
        assert_eq!(ppb_slot_event(slot(&sc)), 1);
        wait_until("the timeout", || sc.to.pending());

        // systq busy; the remove queued behind it.
        RELEASE.store(false, Ordering::SeqCst);
        RUNNING.store(false, Ordering::SeqCst);
        assert!(task_add(&SYSTQ, pin_static(&BLOCKER)));
        wait_until("the blocker", || RUNNING.load(Ordering::SeqCst));
        set(pc, BR, slcsr, PCI_PCIE_SLCSR_PDC);
        assert_eq!(ppb_slot_event(slot(&sc)), 1);
        assert!(slot(&sc).remove_task.pending());

        let releaser = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            RELEASE.store(true, Ordering::SeqCst);
        });
        let held = MArc::count(&sc);
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        releaser.join().unwrap();

        assert!(!sc.to.pending());
        assert!(!slot(&sc).remove_task.pending() && !slot(&sc).insert_task.pending());
        assert!(!sc.rescan_task.pending());
        assert!(slot(&sc).remove_task.work().is_none() && sc.rescan_task.work().is_none());
        assert_eq!(MArc::count(&sc), held - 4);
        // A second of ticks fires nothing of ours.
        for _ in 0..=100 {
            crate::time::timeout::tick_once();
        }
        assert!(!sc.rescan_task.pending());
    }
}
/* </TESTS> */

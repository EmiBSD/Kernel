# Writing a driver

The guide for adding a driver to the kernel crate (decision 45, `docs/ZERO_UNSAFE.md`; the
model fixed at N7.6). It is written from viornd(4), the smallest native driver, and checked
by `cargo xtask drivers --check`.

## 1. The limit

Until phase 3 a "new driver" is one OpenBSD has, or one behind a major and an interface that
already exist: a new major, ioctl or `/dev` node is visible to userland, and what userland
sees never changes (CLAUDE.md, Non-negotiables). A driver OpenBSD has and LZ never ported is
written here from the C (the user's decision of 2026-11-29; section 7).

The test of this guide (decision 45 (5)): a developer adds such a driver by touching only
`sys/kernel/dev/` and the registry row. If `hal`, `bsd` beyond the registry row, or a
`// SAFETY:` has to be opened, the guide has failed: stop and ask (section 6). Section 9 lists
where it fails today.

## 2. Where the file goes

`sys/kernel/dev/` mirrors OpenBSD's `sys/dev/` one directory to one (decision 45 (1)), so
`lz trace` and the `lz-sync` cherry-picks keep mapping:

| The C | The driver |
|---|---|
| `sys/dev/pv/viornd.c` | `sys/kernel/dev/pv/viornd.rs` |
| `sys/dev/pci/ppb.c` | `sys/kernel/dev/pci/ppb.rs` |
| `sys/dev/rnd.c` (a pseudo-device: `cdevsw[45]`, with `getentropy(2)` and the kernel's generator) | `sys/kernel/dev/rnd.rs` |
| `sys/dev/fdt/plrtc.c` | `sys/kernel/dev/fdt/plrtc.rs` |
| `sys/dev/ic/pluart.c` (the chip) | `sys/kernel/dev/ic/pluart.rs` |
| `sys/arch/arm64/dev/simplebus.c` | `sys/kernel/dev/arm64/simplebus.rs` (under `#[cfg(target_arch = "aarch64")]`) |
| `sys/scsi/sd.c` (a driver directory outside `sys/dev/`) | `sys/kernel/dev/scsi/sd.rs` |
| `sys/dev/audio.c` (a midlayer; its drivers' interface `audio_if.h` beside it) | `sys/kernel/dev/audio.rs` (with `sys/kernel/dev/audio_if.rs`) |
| `sys/dev/softraid.c` (a pseudo-device at `root`; its disciplines `softraid_raid*.c`, `softraid_concat.c` and `softraidvar.h` beside it) and `sys/dev/bio.c` (the `bio(4)` registry its ioctls reach) | `sys/kernel/dev/softraid.rs` (with `softraid_raid0.rs` .. `softraid_raid6.rs`, `softraid_concat.rs`, `softraidvar.rs`) and `sys/kernel/dev/bio.rs`; CRYPTO and RAID 1C implement `SrDiscipline` from `bsd` until N8 |
| `sys/dev/rd.c` and `sys/dev/vnd.c` (pseudo-devices: disks whose data the CPU copies, from the kernel image or through a vnode) | `sys/kernel/dev/rd.rs` and `sys/kernel/dev/vnd.rs`; their device switch entry points stay `bsd`'s thunks until N8 |

A chip on several buses is one type in `ic/` and one `impl Driver` per bus front end, in the
bus's directory, as the C splits `ic/` from `pci/`. The file is declared in its directory's
`mod.rs`; a directory of one architecture's drivers is declared under its `cfg`.
A driver directory the C keeps outside `sys/dev/` (`sys/scsi/`: the midlayer, sd(4), cd(4))
is `sys/kernel/dev/<its name>/`, one row of the checker's `TOP_DIRS` each, since a driver is
a device whichever directory the C files it in.
`cargo xtask drivers --check` refuses a driver outside the directory of its source's name.

## 3. The worked example: viornd(4)

viornd asks the virtio entropy device for 16 bytes every few seconds and hands them to
rnd(4). The pieces, in `sys/kernel/dev/pv/viornd.rs`:

**The softc.** What the C's `struct viornd_softc` holds, minus `sc_dev` (the node is the
kernel's `Device`). Autoconf allocates it before the attach (`Driver::softc`) and lends it to
the attach, detach and activate; what the attach builds goes in a slot of it. viornd's is a
`OnceStatic<MArc<ViorndCore>>`: the core is built whole at attach, because the timeout, the
transport's interrupt and the node all hold it (`sys/kernel/dev/pv/viornd.rs:133`). Fields
that change after the attach sit inside the lock that guards them (`Mutexed<ViorndState>` at
`IPL_NET`): the data inside the lock, never beside it. Driver memory is
`crate::dev::device::M_DEVBUF`; an `M_WAITOK` request answers `Some`, as the C's `malloc`
never fails, and a driver that gets `None` panics with its function's name
(`kpanic(format_args!("acpige_attach: out of memory"))`, `sys/kernel/dev/acpi/acpige.rs`).

**The `impl Driver`.** The C's `struct cfattach` and `struct cfdriver`, typed
(`sys/kernel/dev/device.rs`, `Driver`):

```rust
pub struct ViorndDriver;
pub static VIORND: Typed<ViorndDriver> = Typed::NEW;   // what the row names
static VIORND_UNITS: UnitTable = UnitTable::new();     // the C's cd_devs

impl Driver for ViorndDriver {
    const NAME: &'static [u8] = b"viornd";             // cd_name
    const CLASS: Devclass = DV_DULL;                   // cd_class
    const MODE: i32 = CD_COCOVM;                       // cd_mode
    type Bus = Virtio;                                 // the probe and attach get VirtioArgs
    type Softc = Viornd;                               // ca_devsize, typed
    fn units() -> &'static UnitTable { &VIORND_UNITS }
    fn softc(_id: &Ident<'_>) -> Viornd { Viornd { core: OnceStatic::new() } }
    fn probe(_parent: Option<&DevRef>, _m: &Match, va: &VirtioArgs) -> i32 { viornd_match(va) }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &Viornd, va: &VirtioArgs) { .. }
}
```

`detach` and `activate` have defaults (`EOPNOTSUPP` and "no `ca_activate`"); a driver with a
`ca_detach` or `ca_activate` writes them (section 5). The arguments arrive already typed: the
C's first line of every match and attach, `struct virtio_attach_args *va = aux;`, is
`Typed<D>`'s, written once. A driver on the wrong bus does not compile; a row that hands it
another bus's arguments probes 0 and, at attach, panics with the bus's text (`Bus::MISS`).

**The attach.** The C's order and messages, one for one: claim the device, negotiate, the
buffer, the queue, the first request, `virtio_attach_finish`; each failure prints the C's
message and marks the child failed (`sys/kernel/dev/pv/viornd.rs:285`). The attach line
(`viornd0 at virtio1`), the unit number and every message are autoconf's and the C's: the
model changes none of them.

**The registry row.** Today the machine's `cfdata[]` table, `sys/bsd/arch/arm64/conf/ioconf.rs`
(the one file of `bsd` this guide touches, until the registry is the kernel's at N9.1,
decision 45 (3)). Three pieces, beside the other rows:

```rust
use kernel::dev::pv::viornd::VIORND;

/// `viornd_cd`: the name `cfdata[71]` prints in UKC's listings, `CD_COCOVM` as the C's.
pub static VIORND_CD: Cfdriver = Cfdriver::new(b"viornd", DV_DULL, CD_COCOVM);

    // 71: viornd* at virtio? (M16d; the kernel's driver, N7.3a)
    Cfdata::new(&CFATTACH_NATIVE, &VIORND_CD, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0)
        .native(&VIORND),
```

The row's place, locators, parents (`PV_VIRTIO`), flags and `FSTATE_STAR` are the C's
`ioconf.c` row for the same line of `GENERIC`: `boot -c` and UKC list it, so they never
change. A row for a line the table did not have yet goes last, after `cpu*` and before the
free slots, so no `pv[]` index moves, and `NCFDATA` grows by one in both its values (with
and without `multiprocessor`); the table's own order is already not `config(8)`'s (N7.14c's
`77: acpige* at acpi?`). The comment `// N: name* at parent?` is how `cargo xtask drivers` reads the row's
driver; `.native(&VIORND)` is its attachment. The `Cfdriver` stub only gives UKC its name
(scaffolding, `docs/SCAFFOLDING.md`). amd64's table is not touched before N10 (decision 44).

**The test.** Host tests in the file's `<TESTS>` zone drive the driver through its
attachment, as autoconf does, over a fake bus (`sys/kernel/dev/pv/viornd.rs`, `mod tests`):

```rust
let t = FakeTransport::make(qsize, 0);                // a virtio device in memory
let parent = test_node(row, "virtio28");              // the transport's node
let dev = Device::new(&id, 0, VIORND.make_softc(&id));
let va = VirtioArgs { devid: PCI_PRODUCT_VIRTIO_ENTROPY, nintr: 1,
                      transport: fake_transport };
VIORND.attach(Some(&parent), &dev, &Aux::Typed(&va));
```

The tests then play the device: write the answer into the buffer, mark the slot used, run
the interrupt, and check what reached rnd(4); the probe is checked against the entropy device
and every other id; each attach failure against the C's message. A driver no QEMU device
exercises is listed by `cargo xtask drivers --untested`: its host tests are all it has.

## 4. The buses

A bus is a marker type with its arguments (`impl Bus`, beside the arguments' struct, in the
bus's own directory: U93). Its name is config(8)'s interface attribute, the word after `at`
in `GENERIC`.

### fdt (`kernel::dev::arm64::fdt::Fdt`, `FdtArgs`)

- **Probe**: `OF_is_compatible(fa.node, b"arm,pl031")` and the C's other tests on the node.
- **Registers**: `fa.reg()` is the node's `reg`; `fa.bus.map::<R>(reg.addr, reg.size,
  DevCache::Device)` translates through the parent buses' `ranges` and maps the block as
  `Mmio<R>`, an `R: RegBlock` marker the driver declares with its size and its registers as
  `const RTCDR: Reg<Pl031, u32> = Reg::new(0x00)` (`sys/kernel/dev/fdt/plrtc.rs:77`,
  `:176`). Every access is a method of `Mmio<R>` on a `Reg` of that layout: no address, no
  `read_volatile`, no `unsafe`.
- **Interrupts**: `arm_intr_establish_fdt(node, level, IntrHandler::Shared(f, arg), name)`
  (`sys/kernel/dev/arm64/intr.rs:886`, and its `_idx`/`_cpu` forms) returns an `IntrHandle`;
  `f(&AnyArc, &InIrq) -> i32` gets back the counted handle `arg` (the softc or the record
  the handler needs), named by its type with `downcast_ref`. The `name` is `&'static` (the
  interrupt's event counter keeps it): the C's `dv_xname` is a copy of the device's name
  leaked once into an `M_DEVBUF` block (`ppb_intrname`, `sys/kernel/dev/pci/ppb.rs`; every
  bus below names it the same way).
- **DMA memory**: `fa.dmat()` is the node's tag, mapped through its IOMMU when it names one
  (`iommus`, or a bus an IOMMU translates; the C's `iommu_device_map`, N7.11b/c): maps with
  `map_create` and memory with `DmaBuf::alloc(fa.dmat().memory(), &req)`.
  `km::bus_dma_memory(fa.dma_coherent)` is correct only for a node no IOMMU translates.
- **Clocks, resets, pins, regulators**: `kernel::dev::ofw::{ofw_clock, ofw_pinctrl, ...}`,
  the C's `clock_enable`, `pinctrl_byname`, with the C's names.
- **Children**: a bus driver offers its child nodes with `config_found_sm` and a fresh
  `FdtArgs` per node, as simplebus(4) does (`sys/kernel/dev/arm64/simplebus.rs`).

### virtio (`kernel::dev::pv::virtio::Virtio`, `VirtioArgs`)

- **Probe**: `va.devid` against the device id.
- **The transport**: `let t = (va.transport)(parent)` gives the `Box<dyn VirtioTransport>`
  of the parent (pci or mmio, the driver does not know which); `t.claim(dev, IPL)` makes the
  driver the device's one child (a second panics, as the C's), `t.negotiate_features(..)`.
  Both parents are the kernel's since N7.3d (`kernel::dev::pci::virtio_pci`,
  `kernel::dev::fdt::virtio_mmio`), units of one table, `VIRTIO_UNITS` (`virtio0`, ...).
- **Registers**: none of the device's own; the device's configuration space is the
  transport's `read_config_{1,2,4,8}`/`write_config_{1,2,4,8}`.
- **Interrupts**: the transport's; the driver implements `VirtioChild` (`vq_intr`,
  `config_change`) on its core and hands it with `ChildRef::of(&core, dev)` to
  `virtio_attach_finish(&*t, va, child, &[queues])`.
- **DMA memory**: `DmaBuf::alloc(t.dma(), &req)` for buffers, `Virtqueue::alloc(&*t, &f, index,
  maxnsegs, name)` for the rings: the transport knows its bus's DMA.
- **Failure**: `t.child_failed()` after the C's message (the transport prints "virtio
  configuration failed").
- **Tests**: `FakeTransport::make(qsize, features)`, `fake_transport`, `test_node`
  (section 3).

### pci (`kernel::dev::pci::pcivar::Pci`, `PciArgs`; a bus driver: `Pcibus`, `PciBusArgs`)

- **Probe**: `PCI_VENDOR(pa.id)`, `PCI_PRODUCT(pa.id)`, `pa.class`, or `pci_matchbyid`.
- **Configuration space**: `pa.pc.conf_read(pa.tag, reg)` and `conf_write`.
- **Registers (a BAR)**: `pci_mapreg_info(pa.pc, pa.tag, reg, type)` gives the bus address
  and size, `pa.pc.translate(space, addr, size)` the CPU's physical address,
  `km::map_device::<R>(pa, size, DevCache::Device)` the `Mmio<R>`.
  `pci_mapreg_map::<R>(pa, reg, type, DevCache::Device, maxsize)` does the three in one call,
  the BAR assigned first if the firmware left it unplaced, and returns the `Mmio<R>` and the
  BAR's base (`sys/kernel/dev/pci/pci_map.rs`, N7.10a; arm64 only until N10, with a twin
  returning `ENXIO` elsewhere; the USB controllers' fronts, mpi(4), N7.7c, azalia, N7.12c,
  and nvme_pci, N7.7a, use it).
- **Interrupts**: `pa.pc.intr_map(pa)` (or `intr_map_msi`, `intr_map_msix`), then
  `pa.pc.intr_establish(ih, level, cpu, IntrHandler::Shared(f, arg), name)`, which returns the
  `PciEstablished` the detach hands to `intr_disestablish`; `intr_string(ih)` is the attach
  line's text. `name` is `&'static`, as fdt's.
- **DMA**: `pa.dmat` is the bus's tag for maps (`map_create`) and, through `memory()`, for
  the memory a controller shares with the device (`DmaBuf::alloc(dmat.memory(), ..)`, the C's
  one `sc_dmat`): both halves from the function's tag are correct behind an IOMMU (the
  SMMU's tag is the function's). `km::bus_dma_memory(coherent)` is correct only without one.
  A host adapter
  (mpi(4), N7.7c; nvme(4), N7.7a) takes its command memory from that tag: one buffer for the
  frames or queues inside its state lock, and an `XsMap` per slot for the transfers.
- **Bridges**: a driver that is itself a bus (ppb(4)) offers a `PciBusArgs` with
  `config_found_sm`, and clones the extents it lends (counted `ExtentHandle`s).

### usb (`kernel::dev::usb::usbdi::Usb`, `UsbAttachArg`)

- **Probe**: `uaa.vendor`, `uaa.product` (`usb_lookup` over a `UsbDevno` table), and with
  `uaa.iface` an interface's class, subclass and protocol (`usbd_get_interface_descriptor`);
  the C's `UMATCH_*` answers.
- **Transfers**: the copy-based driver interface of `kernel::dev::usb::usbdi`
  (`usbd_open_pipe_intr`, `usbd_setup_xfer`, `usbd_transfer`, `usbd_xfer_copy_in`/`_out`);
  a callback is `fn(&XferRef, Option<&AnyArc>, UsbdStatus)` and gets back the counted
  handle the driver gave. Requests are `usbdi_util`'s (`usbd_set_idle`,
  `usbd_get_report_descriptor`, ...), the data a slice the request fills.
- **Isochronous streams** (uaudio(4), N7.10d): each transfer keeps its own DMA buffer
  (`usbd_alloc_buffer`, `USBD_NO_COPY`, synced by `usb_syncmem`) and one `MArray<u16>` of
  frame lengths that moves into it at `usbd_setup_isoc_xfer_n` and back at the completion
  with the lengths the controller wrote; prepare under the driver's lock, start after it.
- **Children**: uhub(4) offers each device and interface; uhidev(4) is the model of a class
  driver that is itself a bus (below); ugen(4) (N7.10e, `sys/kernel/dev/usb/ugen.rs`) of a
  device-level child with a device node of its own (`bsd` keeps its `cdevsw` row's entry
  points as a shim over the kernel's until N8) and of an isochronous pipe; cdce(4) (N7.10e,
  `sys/kernel/dev/usb/if_cdce.rs`) of an interface child that is a network interface (a
  `NetDriver` on its leaked interface record, the transfers' state in a `LoanSlot`).
- **Storage**: umass(4) (N7.10c, `kernel::dev::usb::umass`) is an interface driver over the
  kernel's scsibus (`umass_scsi`, its adapter); a transfer's data the kernel has only as an
  address is copied through the midlayer's `ScsiXfer::data_read`/`data_write`.
- **Tests**: usbdi's `fake_hc` (a controller double: `FakeHc::make`, `attach`, `serialize`)
  and uhidev's `HidDev` fixture for a HID child (`sys/kernel/dev/usb/uhidev.rs`, `mod
  tests`).

### uhidbus (`kernel::dev::usb::uhidev::Uhidbus`, `UhidevAttachArg`; N7.10b)

- **Probe**: the report descriptor (`uhidev_report_desc(&uha.parent)`, a read guard) with
  `hid_is_collection` and `hid_locate`, `uha.reportid`, and `uha.claim_multiple_reportid()`
  for a driver that takes every report ID (the C's `UHIDEV_CLAIM_MULTIPLE_REPORTID`).
- **The header**: `Uhidev::new(&uha.parent, repid)` reads the report sizes; the child keeps
  it counted (`MArc<Uhidev>`), opens and closes the interrupt pipe with `uhidev_open` and
  `uhidev_close`, and sends reports with `uhidev_set_report` and its async form.
- **Reports**: the child registers one handler, `uha.register(hdev, Box<dyn UhidevChild>)`, whose `intr(&self, &mut [u8])` gets each report (the C's `sc_intr`).
- **Children of the child**: ukbd(4) offers `WsKbdArgs`, ums(4) and uwacom(4) `WsMouseArgs`
  (the kernel's wscons), a constructor of the driver's `WsKbd`/`WsMouse` ops over its counted
  core.

### ucombus (`kernel::dev::usb::ucomvar::Ucombus<G>`, `UcomAttachArgs<G>`; N7.10e)

- **Probe**: ucom(4) takes every port (`ucom_match`); the `portno` locator is tested by
  `ucomsubmatch`, the parent's `config_found_sm` submatch, with `ucomprint`.
- **The parent**: a USB serial driver (uftdi(4) is the model, `sys/kernel/dev/usb/uftdi.rs`)
  hands its bulk endpoints, buffer sizes and packet header with its methods,
  `Box<dyn UcomMethods<G>>` over its own core (`UcomAttachArgs::new`): `self` is the C's
  `void *sc`, a method the C leaves `NULL` is the trait's default, and `read` gets the calling
  port for `ucom_status_change`. ucom owns the methods until its softc goes, so the parent keeps
  only the child's node, for its detach.
- **Tests**: uftdi's `Adapter` fixture (a device of `fake_hc` with an FTDI configuration, rows
  `uftdi at usbtst` and `ucom at uftdi`) and ucom's `Port` (`sys/kernel/dev/usb/ucom.rs`).

### mii (`kernel::dev::mii::miivar::Mii`, `MiiAttachArgs`; N7.8a)

- **Probe**: `mii_phy_match(ma, table)` over a `MiiPhydesc` table of OUIs and models
  (`miidevs`); the C's `MII_OUI`, `MII_MODEL`, `MII_REV` are `mii_oui`, `mii_model`, `mii_rev`.
- **The parent**: an interface driver keeps a `MiiData` in its core (`MiiData::new()`, made
  before the core is leaked), names itself with `set_parent(ifp, core)` (its core implements
  `MiiBus`: `readreg`, `writereg`, `statchg`) and calls `mii_attach`, `mii_mediachg`,
  `mii_tick` (which returns the instance's two words, read under its lock), `mii_pollstat`,
  `mii_down` and `mii_detach`. Every `MiiBus` method runs under the instance's lock at
  `IPL_NET`: it may not sleep or call into mii(4).
- **The PHY**: implements `MiiPhy` (`service`, `status`, `reset`) over a `MiiCtx`, the PHY
  being served, and attaches through `mii_phy_attach` with its own work; the shared routines
  are `mii_physubr`'s and `ukphy_subr`'s.
- **Tests**: mii's bus double (a `MiiBus` of registers a test sets) in the PHYs' tests
  (`sys/kernel/dev/mii/rlphy.rs`, `rgephy.rs`) and re(4)'s 8139C+ test of the PHY at address
  0 (`sys/kernel/dev/ic/re.rs`).

### sdmmcbus (`kernel::dev::sdmmc::sdmmcchip::Sdmmcbus`, `SdmmcbusAttachArgs`; N7.7d)

- **The host**: an SD/MMC host controller (sdhc(4) is the model, `sys/kernel/dev/sdmmc/sdhc.rs`,
  with its PCI front `sys/kernel/dev/pci/sdhc_pci.rs`) implements `SdmmcChip` over its own
  counted host (`self` is the C's `sdmmc_chipset_handle_t`; an entry the C may leave `NULL`
  is the trait's default, with `has_card_intr` beside the card interrupt pair) and hands it,
  its DMA tag, `SMC_CAPS_*` and its limits in the arguments' `LoanSlot`, which sdmmc(4)'s
  attach takes. After `config_found` the host reaches the bus's core with `sdmmc_core(&child)`
  for its interrupt: `sdmmc_needs_discover` on a card change, `sdmmc_card_intr` on an SDIO
  card interrupt.
- **Tests**: sdhc's `Machine` fixture (`Regs::Fake`, a `FakeSdhc` of registers a test
  scripts, rows `sdhc at root` and `sdmmc at sdhc`) in `sys/kernel/dev/sdmmc/sdhc.rs`.

### sdmmc (`kernel::dev::sdmmc::sdmmcvar::Sdmmc`, `SdmmcAttachArgs`; N7.7d)

- **Probe**: an SDIO function's driver is handed, for each function the bus found, the bus's
  counted core, the function's handle (`FnId`) and its number; it reads the function's CIS
  under the bus's lock. Memory cards are the bus's own (`sdmmc_scsi`, over the kernel's
  scsibus). No driver attaches here yet: arm64's `GENERIC` has `bwfm* at sdmmc?`, which the
  table leaves out (`sys/bsd/arch/arm64/conf/ioconf.rs`, its doc's list).
- **The function**: the child calls `sdmmc_io_*` with the core and the function's handle,
  holding the bus's lock (`&mut BusState`: the C's `rw_assert_wrlock`), and registers its
  interrupt with `sdmmc_intr_establish`.

### acpi (`kernel::dev::acpi::acpivar::Acpi`, `AcpiAttachArgs`; N7.11a)

- **Probe**: `acpi_matchhids(aaa, &HIDS, "name")` for a namespace device, or the table's
  signature (`aaa.table`, the bytes of a table acpi0 loaded) for a table driver
  (`sys/kernel/dev/acpi/acpimcfg.rs`).
- **Registers**: `aaa.map::<R>(i)` maps `_CRS`'s range `i` (memory space; I/O ports are
  `ENXIO` on arm64). A table is read through `sysdefs::abi_pod!` layouts with
  `hal::user::pod_from_bytes`, in bounds.
- **Interrupts**: `acpi_intr_establish(aaa.irq[i], aaa.irq_flags[i], level,
  IntrHandler::Shared(f, arg), name)` (arm64's `kernel::dev::arm64::acpi_machdep`), `name`
  `&'static` as fdt's. `aaa.irq` is `_CRS`'s interrupts in order, `aaa.nirq` of them (at
  most 8).
- **The namespace**: under `acpi_lock()` (`aml_evalname`, `aml_evalinteger`,
  `aml_parse_resource` take the lock's witness); a child attaches with the lock released.
  The C's `sc_acpi` (the parent, acpi0) is `acpi_softc()`, `None` before acpi0 attached and
  in a host test.
- **Tasks**: a handler that must run on the acpi thread (it evaluates AML) is queued with
  `acpi_addtask(AcpiTask::Node(f, node, arg))` and the thread woken with `acpi_wakeup`, from
  an interrupt too: `f(&mut AmlLock, NodeId, i32)` gets the device's namespace node, which
  the C's handler reads from the softc it is given, and the C's integer (acpige(4),
  `sys/kernel/dev/acpi/acpige.rs`; N7.14c). The queue's item is the C's 32 bytes.
- **Tests**: a namespace of the test's own, under `dsdt::AML_TEST_LOCK` and with
  `aml_test_reset`, `aml_create_defaultobjects` and `acpi_parse_aml` over a hand-assembled
  block whose comment gives its ASL; the task pool made with `ACPIWQPOOL.init(IPL_BIO, 0,
  "acpiwqpl")`, a queued task run with `acpi_dotask`. acpige(4)'s `machine()` is the model
  (`sys/kernel/dev/acpi/acpige.rs`, `mod tests`). No controller is registered on the host:
  `acpi_intr_establish` answers `None`, so the refusal path is a host test and the
  establishment a smoke's.
- The IORT's children attach on `kernel::dev::arm64::acpiiort::AcpiiortBus`
  (`AcpiiortAttachArgs`: the table and the node's offset).

### root (`kernel::dev::device::Root`, `()`; N7.14b)

- A driver at the root of the tree, found by `config_rootfound(name, &Aux::Typed(&()))`
  (mainbus(4), `MainbusDriver`, from machdep's `cpu_configure`; softraid(4), from its
  `config_rootfound` at the root): its probe and attach get the empty arguments. Any other
  arguments are not the root's: the probe answers 0, and the C's "root device ... not
  configured" follows.

### wsdisplay, wskbd, wsmouse (`kernel::dev::wscons::{wsdisplay::WsEmulDisplayDev, wskbd::WsKbdDev, wsmouse::WsMouseDev}`; N7.14b)

- The interface attributes of `wsemuldisplaydev`, `wskbddev` and `wsmousedev`: the
  arguments the display, keyboard and mouse drivers offer (`WsDisplayArgs`, `WsKbdArgs`,
  `WsMouseArgs`), on which wsdisplay(4), wskbd(4) and wsmouse(4) attach. Those three drivers
  are generic over the glue; their `Typed` statics are `bsd`'s (section 8, rule 1).

A bus that is not in the table (i2c, ...) has no marker yet: its drivers wait for the bus
(section 9).

## 5. Detach and activate: counted handles in tasks and timeouts

ppb(4) is the example (`sys/kernel/dev/pci/ppb.rs`).

- A task or a timeout that reaches the softc is armed with `Task::set_shared(f, arg)` or
  `Timeout::set_shared(f, arg, kclock, flags)` on a counted handle (`dev.softc().clone()`, an
  `AnyArc`): the softc lives while the task can run, with no raw `void *`.
- An interrupt handler holds a counted handle too. If the controller keeps a handler's
  argument after `disestablish` (agintc and ampintc do), give the handler a small record of
  its own, not the softc, or every detached device's softc stays (ppb's `PpbSlot`).
- `detach` undoes the attach in the C's order, and stops each piece of work after what feeds
  it: disestablish the interrupt, `task_del` and `taskq_barrier`, `del_barrier` for the
  timeout, then `clear()` each task and timeout, which drops its handle and breaks the
  softc -> task -> softc cycle (`sys/kernel/dev/pci/ppb.rs:675`). Then
  `config_detach_children`.
- `activate` returns `Some(result)` for the acts the C handles and `None` for "no
  `ca_activate`" (`DVACT_SUSPEND`, `DVACT_RESUME`, `DVACT_DEACTIVATE`, ...).

## 6. What a driver never opens

A driver names, of `hal`, only the safe surfaces `cargo xtask drivers --check` allows:
`hal::dev::mmio` (registers), `hal::dev::dma` (DMA buffers and segments), `hal::sync`
(locks, `OnceStatic`), `hal::mem` (`MBox`, `MArc`, `AnyArc`, `malloc` types), `hal::ds`
(lists, trees, `pin`), `hal::cpu::intr` (IPLs, `InIrq`), `hal::cpu::start::barrier` and
`hal::random`. The user added three more on 2026-12-12 (N7.4) and a fourth on 2026-12-17 (N7.10c), each
named, nothing else of their modules:

- of `hal::user`, the six items an ioctl needs: `UserPtr` (`copyin`/`copyout` of an ioctl's
  user buffers: every driver with an ioctl copies to and from userland), `bytes_of`,
  `bytes_of_mut`, `zeroed`, `pod_from_bytes` and `pod_to_bytes` (an `AbiPod` value as its
  bytes and back, the C's casts of a structure to `u_int8_t *`);
- the root's adapter macros `hal::list_adapter!`, `hal::tree_adapter!` and
  `hal::pin_adapter!`: they are `hal::ds`'s, at the crate root only because `#[macro_export]`
  puts them there (`cargo xtask hal-check`'s D2 allows them in `sys/kernel/dev/` too);
- of `hal::cpu::softintr`, `SoftHandle` and `establish_shared`: a driver's soft interrupt, as
  the C's `softintr_establish` (usb(4));
- of `hal::cpu::trap`, `console_break` (the user's decision of 2026-12-17, N7.10b, F1): the
  debugger entered when `ddb.console` allows it, ukbd(4)'s CTL-ALT-ESC (`ukbd_db_enter`'s
  `db_enter()`), as `wskbd`'s default console `debugger` routine already calls it.;
- of `hal::user`, `XsKcopyToken` (the user's F1, 2026-12-17, N7.10c): the copy of a SCSI
  transfer's data that the kernel has only as an address (raw-device I/O, a dump), the C's
  `memcpy` to and from `xs->data`; one per kernel, held by the midlayer
  (`kernel::dev::scsi::scsiconf`), which every adapter reaches through `ScsiXfer::data_read`
  and `ScsiXfer::data_write`, never the token itself;
- four names, each one driver's C dependency (the user's F2, 2026-12-19, N7.14b): `hal::dev::fb`
  (the frame buffer `hal` maps for the console, simplefb(4) and viogpu(4)), `hal::cpu::ncpus`
  (vio(4)'s `ncpus > 1` before a queue per CPU, `if_vio.c:666`), `hal::cpu::trap::db_console`
  (wskbd(4)'s debugger key) and `hal::cpu::trap::db_resize` (wsdisplay(4)'s ddb screen size),
  safe `pub fn`s and a type, on `console_break`'s precedent.

The machine's own drivers implement `hal`'s hardware traits and name more of `hal::cpu`, each
file by a closed table of `tools/xtask/src/drivers.rs`, `MACHINE_ALLOWED` (the user's F1,
2026-12-19, N7.14b); no other file gains a name from it, and N10 adds amd64's rows:

| File | Also allowed |
|---|---|
| `arm64/agintc.rs`, `arm64/ampintc.rs` | `hal::cpu` (the CPU interface, the interrupt mask, the current CPU, `db_enter`) |
| `arm64/cpu.rs` | `hal::cpu` (identification, the AP start, the thread, the timer registers) |
| `arm64/agtimer.rs` | `hal::cpu::clock`, `hal::cpu::cpu_number`, `hal::cpu::timer` |
| `arm64/efi_machdep.rs` | `hal::cpu::efi` |
| `arm64/mainbus.rs` | `hal::cpu::hwid`, `hal::cpu::smccc::seal_psci_0_1` |
| `fdt/psci.rs` | `hal::cpu::smccc` |

A disk driver that copies a buffer's data with the CPU (rd(4), vnd(4)) adds nothing to this
list: it reaches the bytes through `BufRef::data_read` and `BufRef::data_write`, whatever gave
the buffer its data, and `hal::user::BufKcopyToken` is held by `kernel::fs::buf` alone (the
user's F1, 2026-12-19, N7.12b).

Never:

- `hal`'s internals (`hal::arch`, `hal::vm`, a pmap, a register block's raw address);
- `bsd` (the legacy tree) or a bridge of `bridges.toml`;
- `unsafe` or a `// SAFETY:` (the kernel crate forbids it at its root: it does not compile).

When the driver needs one of these (a register access `Mmio` cannot express, memory with
an attribute no `DmaMemory` gives, a bus still in `bsd`), stop and ask: the missing piece is
a `hal` primitive with its first user and its `docs/IDIOMS.md` row, or the move of the bus,
and either is a slice of its own, planned and reviewed. Never work around it with a cast, a
second mapping or a copy of `bsd`'s code.

## 7. Lineage

- A driver LZ ported is a `[[module]]` of `lineage.toml`: `rust` the new file, `lz` the LZ
  file, `status = "redesigned"`, `crate = "kernel"`, the `[[module.fn]]` rows of every item
  renamed, split, merged, moved or dropped; the file carries the LZ file's licence block
  whole after the author's, its `//! Upstream:` line, one `//! LZ: <path>@<12-hex>` line,
  `## Redesign` and `## Deviations` (`.claude/rules/lineage.md`). bsd's copy is deleted in
  the same series.
- A driver LZ never ported, written from the C, is an `[[extra]]` with `upstream`, the C
  files (paths under `reference/openbsd-src`): the author's block, then the C's licence
  blocks whole, one `//! Upstream: <path> @ <12-hex>` line per file, no `//! LZ:` line, and
  `## Deviations` for what differs from the C. LandingZone is told by a note in its
  checkout (decision 51), never by a commit.
- `cargo xtask lz check` validates both.

## 8. The checklist

`cargo xtask drivers` lists the drivers per architecture, bus and row (`native`: the row
names the kernel's attachment; `legacy`: the row is still `bsd`'s driver of that name).
`--check` fails on:

1. an `impl Driver` with no `static X: Typed<D>` under `sys/kernel/dev/` or with no row of
   its name in any table; a native row (`.native(&X)`) whose attachment is not a `Typed<D>`
   of a driver of the row's name, or that cannot be found. One form is scaffolding: a
   driver generic over the glue (`impl<G: ProcGlue> Driver for D<G>`, because `disk_attach`,
   `readdisklabel`, `physio` or `vdevgone` take the glue) is instantiated where its one glue
   is, so its `static X: Typed<D<BsdProcGlue>>` is `bsd`'s (sd(4), cd(4): `sys/bsd/scsi/`);
   the kernel cannot name `bsd` (section 6). The checker accepts such a static under
   `sys/bsd/` only for a generic `impl Driver` (`docs/SCAFFOLDING.md`, paid with the glue
   parameter at N8/N9). A pseudo-device the C attaches by hand with a fake `cfdata` (rd(4)'s
   `rdattach`, N7.12b) has no table row: its row is that `static Cfdata` in the glue file,
   `Cfdata::new(..).native(&X)` naming the file's own `Typed<D<BsdProcGlue>>`, which the
   checker reads as the driver's row and lists `by hand`;
2. any hand-written `impl DriverOps` (the ratchet's ceiling, 18 at N7.6, is 0 since N7.14,
   U92): a driver is a `Driver`;
3. a driver file outside the directory of its source's name (section 2);
4. a driver file that names `bsd`, or of `hal` anything outside section 6's list.

`--untested` prints the table's drivers that no smoke recipe's `--expect` names as a unit:
the list N7's close carries (decision 45 (4)).

Before the commit, beside the checklist: the attach line and the unit numbers are the C's on
the same QEMU machine (`cargo xtask diff-openbsd probe` shows OpenBSD's dmesg; `--acpi`
boots arm64's ACPI machine, smoke-acpi's, since N7.14c), the
`<TESTS>` zone drives the probe, the attach and each failure path, and `just build` and
`just cargo check -p kernel --tests` pass.

## 9. Where the guide stops today

The test of section 1, walked on N7.6's tree and run for real at N7.14c (below). It holds
for a driver on fdt, virtio, pci or acpi with no device node of its own. It fails, and the
driver waits, for:

| Case | What must be opened | Paid by |
|---|---|---|
| A device node (`cdevsw`/`bdevsw` entry: a tty, a disk, a character device) | `bsd`'s `conf.rs` switch tables | N8 (`Devsw`, the roles `CharDevice`, `BlockDevice`) |
| A bus not yet in the kernel (i2c, ...) | that bus's `bsd` module | the bus's N7 slice |
| A role beyond `NetDriver` (`BlockDevice`, `CharDevice`, `Console`) | the role traits | N8 |

A BAR is not a case: `pci_mapreg_map` (section 4) maps it in one call since N7.10a.

DMA behind an IOMMU was a case until N7.11b/c: an fdt node's `fa.dmat()` and a PCI
function's `pa.dmat` are mapped through smmu(4) by the kernel (section 4).

### The test, run (N7.14c)

Walked on `main` at d2430c85 (2026-12-19) with acpige(4) (`sys/dev/acpi/acpige.c`, 128
lines, the ACPI Generic Event Device, `ACPI0013`), a driver of arm64's `GENERIC` that LZ never
ported, written from this guide first and the C second by one agent who logged every fact
the guide did not give.

- Under `sys/`, the slice changed `sys/kernel/dev/acpi/acpige.rs` (new),
  `sys/kernel/dev/acpi/mod.rs` (its declaration), `sys/kernel/dev/acpi/acpi.rs` (one task
  variant, below), `sys/kernel/dev/acpi/acpivar.rs` (a doc sentence) and the registry row
  in `sys/bsd/arch/arm64/conf/ioconf.rs`. Nothing of `hal`, `abi`, `entry`, `sysdefs` or
  another `bsd` file; no `unsafe` or `// SAFETY:`; no bridge (35). Outside `sys/`: the
  records every slice carries (`lineage.toml`'s `[[extra]]`, smoke-acpi's expectation,
  these docs) and `tools/xtask` (below).
- `cargo xtask unsafe-report`: kernel 0, hal 273, bsd 3,397 before and after.
- The lines: smoke-acpi (GICv2) and smoke-gicv3's ACPI boot (GICv3) print `acpige0 at acpi0
  irq 41` where they printed `"ACPI0013" at acpi0 not configured`; OpenBSD 8.0 prints the
  same line on the same machine (`cargo xtask diff-openbsd --arch arm64 --acpi probe`).
  Every other line of both boots is as before.
- The interrupt never fired on QEMU. The attach is checked there (the probe and the two
  smokes); the handler, the task and `_EVT` (its event selector read through the kernel's
  `SystemMemory` handler, and its `Notify` with no handler registered) only by host tests.
  So an AML error line when `_EVT` runs, or a level-triggered interrupt storm, is
  unmeasured. The powerdown check (`system_powerdown` on QEMU's monitor) is decided: it
  moves to acpibtn(4)'s slice, where it expects the shutdown as OpenBSD's (the user's answer
  to N7.14c's F3, 2026-12-19); OpenBSD powers off on the key through acpibtn(4), so its
  `vmstat -i` row cannot be read, and smoke-acpi keeps the attach line only.
- Verdict: passed as the user reads the test (F2 of N7.14c, 2026-12-19: under `sys/`, only
  `sys/kernel/dev/` and the registry row); read strictly (the driver's own file and its
  `mod` line), it failed at the acpi thread's task and the midlayer change fixed it.

| Finding | Where the guide stopped | Now |
|---|---|---|
| An ACPI driver's task for the acpi thread | `AcpiTask` was a closed enum of acpi.c's own handlers: a driver could not queue its own | `AcpiTask::Node(f, node, arg)` in `acpi.rs`; section 4's acpi "Tasks" |
| The interrupt's name | `&'static`, not said; every driver carries its own copy of `ppb_intrname` (acpige's is the eighth) | Section 4 says it; one helper in `kernel::dev::device` for the eight is a `mechanical` follow-up at N7.14's close (U538) |
| acpi0 from a child (`sc_acpi`) | Not said | `acpi_softc()`, section 4 |
| An ACPI driver's host tests | No fixture named (the other buses have one) | Section 4's acpi "Tests", acpige's `machine()` |
| OpenBSD's line on the same machine (section 8) | `diff-openbsd probe` booted arm64 without ACPI only | `--acpi` (an `xtask:` commit of N7.14c) |
| The registry row of a new line | Its place and `NCFDATA` not said | Section 3 |
| Driver memory, `M_WAITOK`'s `None` | Where `M_DEVBUF` is, and what a driver does with `None` | Section 3 |
| The IOMMU row of this table | Stale since N7.11b/c (`fa.dmat()` maps through smmu(4)) | Removed; section 4's fdt "DMA memory" |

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
/* </LICENSES> */

/* <CODE> */
//! Host microbenchmark of the legacy USB transfer cycle (N7.10a.0, U119, brief N7.10a section
//! 7): the "before" of the kernel's `benches/dev.rs` row `usb.xfer-cycle`, over LZ's
//! `dev/usb/usbdi.rs`, `usb_subr.rs` and `usb_mem.rs` (`bsd`'s, until N7.10a's flip), on the
//! smallest host controller double that lets the core run on the host (bsd's USB core has
//! none of its own: every bus is a real controller's). Never part of a kernel image; it
//! measures and changes nothing. It dies with the flip, as `legacy_scsi.rs` with N7.4's.
//!
//! `cargo bench -p bsd --bench legacy_usb` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: the names of the benches to run (all by default), or `list`.
//!
//! The double (`FakeHc`, as the brief names the kernel's): a bus whose methods open a pipe by
//! giving it the double's pipe methods, hand out xfers from a free list of their own (the
//! C's `pool_get`/`pool_put` of a controller's `allocx`/`freex`; a recycled xfer is not
//! zeroed again, as `PR_ZERO` would), and poll by completing the pending xfer; a pipe whose
//! `transfer` queues the xfer (`usb_insert_transfer`) and starts it, and whose `start` only
//! records it as pending (`USBD_IN_PROGRESS`), as a controller that hands the TD to the
//! hardware does. The completion is the controller's interrupt: the pending xfer's data
//! written into its DMA buffer, `actlen` and `status` set, `usb_transfer_complete` at
//! `splusb()`. The host's `bus_dma` allocates nothing, so the DMA memory is one block of
//! leaked host memory (`USB_MEM_BLOCK` bytes, kept as cells so the double writes it in safe
//! code) put on `usb_mem`'s block free list beforehand (`usb_block_freemem`), from which
//! `usb_allocmem` cuts its 64-byte fragments as on a booted bus.
//!
//! The fixture: host memory (`legacy_pf.rs`'s bring-up), the timeouts (`usbd_alloc_xfer`
//! claims a timeout node per xfer), autoconf, the bus (`fakehc0`, its own driver, so
//! `config_found` finds no child under it) and one high-speed device made by
//! `usbd_new_device` on a root port, polled: its default pipe, the 8-byte and the full
//! device descriptor (the double answers `GET_DESCRIPTOR(DEVICE)` from a fixed descriptor
//! with no strings and no configuration), the address, the devinfo cache, and
//! `usbd_probe_and_attach`, which prints the device's `usbd_print` line and attaches nothing.
//!
//! What an op is:
//! - `usb.xfer-cycle`: `usbd_alloc_xfer` of the device (the bus's `allocx`, the timeout
//!   handle), `usbd_request_async` of a `GET_STATUS` (2 bytes, `USBD_NO_COPY`):
//!   `usbd_setup_default_xfer`, `usbd_transfer` (`usb_allocmem` of a fragment, the pipe's
//!   `transfer`: `usb_insert_transfer`, `start`), then the double's completion (`actlen` 2,
//!   `usb_transfer_complete`: the fragment freed, the queue's head removed, the stats, the
//!   pipe's `done`, the callback `usbd_request_async_cb`, which frees the xfer through
//!   `usbd_free_xfer` and the bus's `freex`, and `usbd_start_next` of the empty queue).

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::dev::usb::usb::{
    UDESC_DEVICE, UR_GET_DESCRIPTOR, UR_GET_STATUS, USB_MAX_DEVICES, USB_SPEED_HIGH,
    UT_READ_DEVICE, UsbDeviceRequest, UsbDeviceStats, UsbPortStatus, ugetw, usetw,
};
use bsd::dev::usb::usb_mem::{USB_MEM_BLOCK, USB_MEM_SMALL, UsbDmaBlock, usb_block_freemem};
use bsd::dev::usb::usb_subr::usbd_new_device;
use bsd::dev::usb::usbdi::{
    USBD_IN_PROGRESS, USBD_NORMAL_COMPLETION, UsbTask, UsbdStatus, splusb, usb_insert_transfer,
    usb_transfer_complete, usbd_alloc_xfer, usbd_request_async,
};
use bsd::dev::usb::usbdivar::{
    USBREV_2_0, UsbDma, UsbdBus, UsbdBusCounter, UsbdBusFlag, UsbdBusMethods, UsbdDevice, UsbdPipe,
    UsbdPipeMethods, UsbdPort, UsbdXfer,
};
use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::subr_autoconf::config_init;
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::bus::{BusDmaSegment, BusDmaTag, BusDmamap};
use bsd::machine::cons::consinit;
use bsd::machine::intr::splx;
use bsd::machine::pmap::Pmap;
use bsd::net::bpf::BpfTap;
use bsd::sys::device::{Cfattach, Cfdata, Cfdriver, DV_DULL, Device, FSTATE_STAR};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::queue::{ListEntry, SimpleqEntry};
use bsd::sys::systm::PHYSMEM;
use bsd::sys::timeout::{Timeout, timeout_startup};
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

/// The host memory the pools grow in.
const BLOCK_BYTES: usize = 32 << 20;

/// The device's descriptor: USB 2.0, class 0, a 64-byte ep0, vendor 0x1234, product 0x5678,
/// release 1.00, no strings, no configuration (so `usbd_probe_and_attach` sets none).
const DEVICE_DESCRIPTOR: [u8; 18] = [
    18,
    UDESC_DEVICE,
    0x00,
    0x02,
    0,
    0,
    0,
    64,
    0x34,
    0x12,
    0x78,
    0x56,
    0x00,
    0x01,
    0,
    0,
    0,
    0,
];

/// `GET_STATUS`'s answer: self powered.
const DEVICE_STATUS: [u8; 2] = [1, 0];

/// ns per op of `reps` repetitions of about `target` of wall time each: min, median, max.
fn measure(mut f: impl FnMut(), reps: usize, target: Duration) -> (f64, f64, f64) {
    let mut calls = 1usize;
    loop {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        let wall = t.elapsed();
        if wall >= target / 4 || calls >= 1 << 20 {
            let per = wall.as_secs_f64() / calls as f64;
            calls = ((target.as_secs_f64() / per.max(1e-9)) as usize).max(3);
            break;
        }
        calls *= 4;
    }
    let mut v = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        v.push(t.elapsed().as_nanos() as f64 / (calls * PRIM) as f64);
    }
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// Kernel memory over a leaked host block, as `legacy_pf.rs` sets it up.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
}

// The host controller double's state (the bench is one thread).
thread_local! {
    /// The xfer the controller was given and has not completed (one pipe, one at a time).
    static PENDING: Cell<Option<&'static UsbdXfer>> = const { Cell::new(None) };
    /// Every xfer `allocx` made, so `freex` names it by address.
    static ALL: RefCell<Vec<&'static UsbdXfer>> = const { RefCell::new(Vec::new()) };
    /// The xfers `freex` gave back.
    static FREE: RefCell<Vec<&'static UsbdXfer>> = const { RefCell::new(Vec::new()) };
    /// The DMA block's memory, as cells.
    static DMA: Cell<Option<(&'static UsbDmaBlock, &'static [Cell<u8>])>> =
        const { Cell::new(None) };
}

/// Transfers the double completed.
static COMPLETED: AtomicUsize = AtomicUsize::new(0);

/// Xfers given back to the double.
static FREED: AtomicUsize = AtomicUsize::new(0);

/// The pipe's `done` calls.
static DONE: AtomicUsize = AtomicUsize::new(0);

/// A zeroed xfer, as a controller's `pool_get(PR_ZERO)` gives one.
fn new_xfer() -> UsbdXfer {
    UsbdXfer {
        pipe: Cell::new(None),
        priv_: Cell::new(ptr::null_mut()),
        buffer: Cell::new(ptr::null_mut()),
        length: Cell::new(0),
        actlen: Cell::new(0),
        flags: Cell::new(0),
        timeout: Cell::new(0),
        status: Cell::new(USBD_NORMAL_COMPLETION),
        callback: Cell::new(None),
        done: Default::default(),
        request: Cell::new(UsbDeviceRequest::default()),
        frlengths: Cell::new(ptr::null_mut()),
        nframes: Cell::new(0),
        device: Cell::new(None),
        dmabuf: UsbDma {
            block: Cell::new(None),
            offs: Cell::new(0),
        },
        rqflags: Cell::new(0),
        next: SimpleqEntry::new(),
        hcpriv: Cell::new(ptr::null_mut()),
        abort_task: UsbTask::new(),
        timeout_handle: Timeout::zeroed(),
    }
}

/// The bus's `allocx`: a recycled xfer, or a new one.
fn fake_allocx(_bus: &'static UsbdBus) -> Option<&'static UsbdXfer> {
    if let Some(x) = FREE.with_borrow_mut(Vec::pop) {
        return Some(x);
    }
    let x: &'static UsbdXfer = Box::leak(Box::new(new_xfer()));
    ALL.with_borrow_mut(|a| a.push(x));
    Some(x)
}

/// The bus's `freex`: the xfer back on the free list (found by address among those
/// `allocx` made, so no pointer is dereferenced here).
fn fake_freex(_bus: &'static UsbdBus, xfer: NonNull<UsbdXfer>) {
    let Some(x) = ALL.with_borrow(|a| {
        a.iter()
            .copied()
            .find(|x| ptr::eq(*x, xfer.as_ptr().cast_const()))
    }) else {
        fail("freex of an xfer allocx did not make");
    };
    FREED.fetch_add(1, Ordering::Relaxed);
    FREE.with_borrow_mut(|f| f.push(x));
}

/// The bus's `open_pipe`: the double's pipe methods.
fn fake_open_pipe(pipe: &'static UsbdPipe) -> UsbdStatus {
    pipe.methods.set(Some(&FAKE_PIPE_METHODS));
    USBD_NORMAL_COMPLETION
}

fn fake_soft_intr(_bus: *mut c_void) {}

/// The bus's `do_poll`: the controller's interrupt, polled.
fn fake_do_poll(_bus: &'static UsbdBus) {
    fake_complete();
}

/// The pipe's `transfer`: queued, then started when the pipe was idle (its head is `xfer`).
fn fake_transfer(xfer: &'static UsbdXfer) -> UsbdStatus {
    let err = usb_insert_transfer(xfer);
    if err != USBD_NORMAL_COMPLETION {
        return err;
    }
    fake_start(xfer)
}

/// The pipe's `start`: handed to the "hardware", completed by [`fake_complete`].
fn fake_start(xfer: &'static UsbdXfer) -> UsbdStatus {
    if PENDING.get().is_some() {
        fail("start with a transfer pending");
    }
    PENDING.set(Some(xfer));
    USBD_IN_PROGRESS
}

fn fake_abort(_xfer: &'static UsbdXfer) {}

fn fake_close(_pipe: &'static UsbdPipe) {}

/// The pipe's `done`.
fn fake_done(_xfer: &'static UsbdXfer) {
    DONE.fetch_add(1, Ordering::Relaxed);
}

/// The controller's interrupt: the pending xfer's data stage written into its DMA buffer
/// (`GET_DESCRIPTOR(DEVICE)` and `GET_STATUS` answered, any other request with no data),
/// `actlen` and the status set, and `usb_transfer_complete` at `splusb()`.
fn fake_complete() {
    let Some(xfer) = PENDING.take() else {
        return;
    };
    let req = xfer.request.get();
    let data: &[u8] = match (req.bRequest, req.wValue[1]) {
        (UR_GET_DESCRIPTOR, UDESC_DEVICE) => &DEVICE_DESCRIPTOR,
        (UR_GET_STATUS, _) => &DEVICE_STATUS,
        _ => &[],
    };
    let n = data.len().min(xfer.length.get() as usize);
    if n > 0 {
        let Some((block, cells)) = DMA.get() else {
            fail("no DMA block");
        };
        if !xfer.dmabuf.block.get().is_some_and(|b| ptr::eq(b, block)) {
            fail("an xfer's buffer is not in the double's DMA block");
        }
        let offs = xfer.dmabuf.offs.get() as usize;
        for (c, b) in cells[offs..offs + n].iter().zip(data) {
            c.set(*b);
        }
    }
    xfer.actlen.set(n as u32);
    xfer.status.set(USBD_NORMAL_COMPLETION);
    COMPLETED.fetch_add(1, Ordering::Relaxed);
    let s = splusb();
    usb_transfer_complete(xfer);
    splx(s);
}

/// The double's bus methods (`dev_setaddr` none: the stack sets no address here, as on an
/// xHCI, whose `usbd_new_device` leaves it to the controller).
static FAKE_BUS_METHODS: UsbdBusMethods = UsbdBusMethods {
    open_pipe: fake_open_pipe,
    dev_setaddr: None,
    soft_intr: fake_soft_intr,
    do_poll: fake_do_poll,
    allocx: fake_allocx,
    freex: fake_freex,
};

/// The double's pipe methods.
static FAKE_PIPE_METHODS: UsbdPipeMethods = UsbdPipeMethods {
    transfer: fake_transfer,
    start: fake_start,
    abort: fake_abort,
    close: fake_close,
    cleartoggle: None,
    done: fake_done,
};

fn fakehc_attach(_parent: Option<&Device>, _self: &Device, _aux: *mut c_void) {}

/// The bus device's attachment (never attached: its cfdata only names its driver).
static FAKEHC_CA: Cfattach = Cfattach {
    ca_devsize: 0,
    ca_match: None,
    ca_attach: fakehc_attach,
    ca_detach: None,
    ca_activate: None,
};

/// The bus device's driver, which no configuration row names as a parent.
static FAKEHC_CD: Cfdriver = Cfdriver::new(b"fakehc", DV_DULL, 0);

/// The DMA block on `usb_mem`'s free list: `USB_MEM_BLOCK` bytes aligned to
/// `USB_MEM_SMALL`, of the bus's tag and flags, as `usb_block_allocmem` would have made.
fn dma_block() {
    let cells: &'static [Cell<u8>] = Box::leak(
        (0..USB_MEM_BLOCK + USB_MEM_SMALL)
            .map(|_| Cell::new(0u8))
            .collect::<Box<[Cell<u8>]>>(),
    );
    let skip = cells.as_ptr().align_offset(USB_MEM_SMALL);
    let cells = &cells[skip..skip + USB_MEM_BLOCK];
    let map: &'static BusDmamap = Box::leak(Box::new(BusDmamap {
        dm_mapsize: Cell::new(USB_MEM_BLOCK),
        dm_nsegs: Cell::new(1),
        segs: [Cell::new(BusDmaSegment {
            ds_addr: cells.as_ptr().addr(),
            ds_len: USB_MEM_BLOCK,
        })],
    }));
    let block: &'static UsbDmaBlock = Box::leak(Box::new(UsbDmaBlock {
        tag: BusDmaTag::default(),
        map,
        kaddr: NonNull::from(&cells[0]).cast::<u8>(),
        segs: [BusDmaSegment {
            ds_addr: cells.as_ptr().addr(),
            ds_len: USB_MEM_BLOCK,
        }],
        nsegs: 1,
        flags: 0,
        size: USB_MEM_BLOCK,
        align: USB_MEM_SMALL,
        frags: Cell::new(ptr::null_mut()),
        next: ListEntry::new(),
    }));
    DMA.set(Some((block, cells)));
    usb_block_freemem(block);
}

/// The bus `fakehc0`, polled while the device is made.
fn fixture_bus() -> &'static UsbdBus {
    let cf: &'static Cfdata = Box::leak(Box::new(Cfdata::new(
        &FAKEHC_CA,
        &FAKEHC_CD,
        0,
        FSTATE_STAR,
        &[-1],
        0,
        &[-1],
        0,
        0,
    )));
    let mut name = [0u8; 16];
    name[..7].copy_from_slice(b"fakehc0");
    Box::leak(Box::new(UsbdBus {
        bdev: Device {
            dv_class: Cell::new(DV_DULL),
            dv_cfdata: Cell::new(Some(cf)),
            dv_unit: Cell::new(0),
            dv_xname: Cell::new(name),
            dv_parent: Cell::new(None),
            dv_flags: Cell::new(0),
            dv_ref: AtomicI32::new(0),
        },
        methods: Cell::new(Some(&FAKE_BUS_METHODS)),
        bpfif: Cell::new(None),
        bpf: BpfTap::new(),
        pipe_size: Cell::new(size_of::<UsbdPipe>() as u32),
        pipe_type: Cell::new(None),
        xfer_type: Cell::new(None),
        root_hub: Cell::new(None),
        devices: std::array::from_fn::<_, USB_MAX_DEVICES, _>(|_| Cell::new(None)),
        use_polling: UsbdBusFlag::new(1),
        dying: UsbdBusFlag::new(0),
        flags: Cell::new(0),
        usbctl: Cell::new(None),
        stats: Cell::new(UsbDeviceStats::default()),
        intr_context: Cell::new(0),
        no_intrs: UsbdBusCounter::new(0),
        usbrev: Cell::new(USBREV_2_0),
        soft: Cell::new(None),
        dmatag: Cell::new(Some(BusDmaTag::default())),
        dmaflags: Cell::new(0),
    }))
}

/// One high-speed device on a root port of `bus`, made by `usbd_new_device`.
fn fixture_device(bus: &'static UsbdBus) -> Result<&'static UsbdDevice, String> {
    let port: &'static UsbdPort = Box::leak(Box::new(UsbdPort {
        status: Cell::new(UsbPortStatus::default()),
        power: Cell::new(0),
        portno: Cell::new(1),
        restartcnt: Cell::new(0),
        reattach: Cell::new(0),
        device: Cell::new(None),
        parent: Cell::new(None),
        tt: Cell::new(None),
    }));
    let err = usbd_new_device(&bus.bdev, bus, 0, i32::from(USB_SPEED_HIGH), 1, port);
    if err != USBD_NORMAL_COMPLETION {
        return Err(format!("usbd_new_device: {err:?}"));
    }
    let Some(dev) = port.device.get() else {
        return Err("usbd_new_device left no device on the port".into());
    };
    if ugetw(dev.ddesc.get().idProduct) != 0x5678 {
        return Err("the device descriptor was not read".into());
    }
    Ok(dev)
}

fn fail(what: &str) -> ! {
    eprintln!("legacy_usb: {what}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = ["usb.xfer-cycle"];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    timeout_startup();
    config_init();
    dma_block();
    let bus = fixture_bus();
    let dev = match fixture_device(bus) {
        Ok(d) => d,
        Err(e) => fail(&e),
    };
    // From here on the bus interrupts: the completion is the bench's own call.
    bus.use_polling.set(0);

    let mut req = UsbDeviceRequest {
        bmRequestType: UT_READ_DEVICE,
        bRequest: UR_GET_STATUS,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wLength, DEVICE_STATUS.len() as u16);

    let cycle = || {
        let Some(xfer) = usbd_alloc_xfer(black_box(dev)) else {
            fail("no xfer");
        };
        if usbd_request_async(xfer, &req, ptr::null_mut(), None) != USBD_NORMAL_COMPLETION {
            fail("the request was refused");
        }
        fake_complete();
    };

    // The op checked once before it is timed: completed, done, freed, the data in the
    // xfer's fragment, nothing left on the pipe.
    let (c, d, f) = (
        COMPLETED.load(Ordering::Relaxed),
        DONE.load(Ordering::Relaxed),
        FREED.load(Ordering::Relaxed),
    );
    cycle();
    if COMPLETED.load(Ordering::Relaxed) != c + 1
        || DONE.load(Ordering::Relaxed) != d + 1
        || FREED.load(Ordering::Relaxed) != f + 1
        || PENDING.get().is_some()
    {
        fail("the cycle did not complete, call done and free the xfer");
    }
    let Some(pipe) = dev.default_pipe.get() else {
        fail("no default pipe");
    };
    if pipe.queue.first().is_some() || pipe.running.get() != 0 {
        fail("the pipe kept a transfer");
    }
    let Some(last) = FREE.with_borrow(|f| f.last().copied()) else {
        fail("no xfer on the free list");
    };
    if last.status.get() != USBD_NORMAL_COMPLETION || last.actlen.get() != 2 {
        fail("the request did not end with its 2 bytes");
    }
    let made = ALL.with_borrow(Vec::len);

    let reps = 7;
    let target = Duration::from_millis(200);
    println!("# bench min median max ns/op, spread (max-min)/median, reps {reps}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) {
        let r = measure(cycle, reps, target);
        report(names[0], r);
    }
    if ALL.with_borrow(Vec::len) != made || FREE.with_borrow(Vec::len) != made {
        fail("an xfer was not given back");
    }
}
/* </CODE> */

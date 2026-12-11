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
//! Host microbenchmarks of the legacy SCSI midlayer and sd(4) (N7.4.0, decision 43, brief
//! N7.4 section 7): the "before" of the kernel's `benches/dev.rs` rows of the same names, over
//! LZ's `scsi/scsi_base.rs` and `scsi/sd.rs` (`bsd`'s, until N7.4's flip), on a fake adapter
//! whose `scsi_cmd` completes every command inline (`scsi_done` before it returns), as an
//! emulating adapter under `SCSI_POLL` does. Never part of a kernel image; it measures and
//! changes nothing. It dies with the flip, as `legacy_virtio.rs` does with N7.3d.
//!
//! `cargo bench -p bsd --bench legacy_scsi` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: the names of the benches to run (all by default), or `list`.
//!
//! The fixture: host memory, the buffer cache (`bufinit`) and the transfer pool (`scxspl`), a
//! bus on the fake adapter, one link (target 0, lun 0, SCSI-2 direct access, one opening) with
//! the default iopool, as `scsi_probe_link` makes one when the adapter has no pool (but without
//! `SDEV_OWN_IOPL`: only `scsi_detach_link` reads it, to free the pool, and nothing here
//! detaches), and `sd0` attached to it through `config_attach` (`sdattach`
//! runs its START STOP UNIT, TEST UNIT READY, READ CAPACITY and mode sense commands against
//! the fake adapter, which answers a 64 MiB disk of 512-byte sectors), then opened on its raw
//! partition (`sdopen`: the label read through `sdstrategy`, none found, the default label
//! made).
//!
//! What an op is:
//! - `sd.strategy-done`: `sdstrategy` of a one-sector read of the raw partition: the lookup,
//!   the label's bounds check, `bufq_queue`, `scsi_xsh_add`, which runs `sdstart` at once (the
//!   link's opening is free): `bufq_dequeue`, the READ (10) CDB, `disk_busy`, `scsi_xs_exec`,
//!   the adapter's `scsi_done`, `sd_buf_done` (`disk_unbusy`, `biodone`) and `scsi_xs_put`.
//! - `scsi.xs-cycle`: `scsi_xs_get` of the link, a TEST UNIT READY with a `done` that puts
//!   the transfer back, `scsi_xs_exec`: get, exec, done, put.
//! - `scsi.xs-sync`: `scsi_xs_get`, the same command through `scsi_xs_sync` (its done and
//!   wakeup, no sleep: the command is done before the wait), `scsi_xs_put`.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::cell::Cell;
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_lock::mtx_init;
use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::subr_autoconf::{config_attach, config_init};
use bsd::kern::subr_pool::pool_init;
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::cons::consinit;
use bsd::machine::intr::IPL_BIO;
use bsd::machine::pmap::Pmap;
use bsd::scsi::scsi_all::{ScsiInquiryData, ScsiTestUnitReady, T_DIRECT, TEST_UNIT_READY};
use bsd::scsi::scsi_base::{
    SCSI_XFER_POOL, scsi_copy_internal_data, scsi_default_get, scsi_default_put, scsi_done,
    scsi_xs_exec, scsi_xs_get, scsi_xs_put, scsi_xs_sync,
};
use bsd::scsi::scsi_disk::READ_CAPACITY;
use bsd::scsi::scsiconf::{
    ScsiAdapter, ScsiAttachArgs, ScsiIoGetFn, ScsiIoPutFn, ScsiIopool, ScsiLink, ScsiXfer,
    ScsibusSoftc,
};
use bsd::scsi::sd::{SD_CA, SD_CD, sdopen_noproc, sdstrategy};
use bsd::sys::buf::{B_DONE, B_ERROR, B_READ, Buf, BufLegacy, bufinit};
use bsd::sys::device::{CfMatch, Cfdata, DV_DULL, Device, FSTATE_STAR};
use bsd::sys::param::PAGE_MASK;
use bsd::sys::param::PAGE_SIZE;
use bsd::sys::queue::SlistHead;
use bsd::sys::systm::PHYSMEM;
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::dev::disklabel::{RAW_PART, makediskdev};
use sysdefs::file::fcntl::FREAD;
use sysdefs::file::stat::S_IFCHR;

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

/// The host memory the pools grow in.
const BLOCK_BYTES: usize = 32 << 20;

/// The fake disk: 64 MiB of 512-byte sectors.
const SECTORS: u32 = 131_072;

/// The sector size.
const SECSIZE: u32 = 512;

/// sd's block major on arm64 (`conf.rs`), for `sd0`'s device numbers (sd itself reads only
/// the unit and the partition).
const SD_MAJOR: u32 = 4;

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

/// The commands the fake adapter was given.
static COMMANDS: AtomicUsize = AtomicUsize::new(0);

/// The fake adapter's `scsi_cmd`: READ CAPACITY (10) answers the fake disk's size, every
/// other command ends with no data (a mode sense then finds nothing, as on a disk with no
/// mode pages, and a READ leaves its residual), then `scsi_done`, inline.
fn fake_cmd(xs: &'static ScsiXfer) {
    COMMANDS.fetch_add(1, Ordering::Relaxed);
    if xs.cmd.get().opcode == READ_CAPACITY {
        let mut d = [0u8; 8];
        d[0..4].copy_from_slice(&(SECTORS - 1).to_be_bytes());
        d[4..8].copy_from_slice(&SECSIZE.to_be_bytes());
        scsi_copy_internal_data(xs, &d);
    }
    scsi_done(xs);
}

/// The fake adapter.
static FAKE_ADAPTER: ScsiAdapter = ScsiAdapter {
    scsi_cmd: fake_cmd,
    dev_minphys: None,
    dev_probe: None,
    dev_free: None,
    ioctl: None,
};

/// A bus on the fake adapter and one link on it with the default iopool (the C's
/// `scsi_iopool_init(pool, link, scsi_default_get, scsi_default_put)`, written out: the
/// default allocator ignores its cookie).
fn fixture_link() -> &'static ScsiLink {
    let mut name = [0u8; 16];
    name[..8].copy_from_slice(b"scsibus0");
    let sb: &'static ScsibusSoftc = Box::leak(Box::new(ScsibusSoftc {
        sc_dev: Device {
            dv_class: Cell::new(DV_DULL),
            dv_cfdata: Cell::new(None),
            dv_unit: Cell::new(0),
            dv_xname: Cell::new(name),
            dv_parent: Cell::new(None),
            dv_flags: Cell::new(0),
            dv_ref: AtomicI32::new(0),
        },
        sc_link_list: SlistHead::new(),
        sb_adapter_softc: Cell::new(ptr::null_mut()),
        sb_adapter: Cell::new(Some(&FAKE_ADAPTER)),
        sb_pool: Cell::new(None),
        sb_quirks: Cell::new(0),
        sb_flags: Cell::new(0),
        sb_openings: Cell::new(1),
        sb_adapter_buswidth: Cell::new(1),
        sb_adapter_target: Cell::new(0xffff),
        sb_luns: Cell::new(1),
    }));

    let link: &'static ScsiLink = Box::leak(Box::new(ScsiLink::new()));
    let pool: &'static ScsiIopool = Box::leak(Box::new(ScsiIopool::new()));
    pool.iocookie.set(ptr::from_ref(link).cast_mut().cast());
    pool.io_get.set(Some(scsi_default_get as ScsiIoGetFn));
    pool.io_put.set(Some(scsi_default_put as ScsiIoPutFn));
    pool.queue.init();
    pool.running.set(0);
    mtx_init(&pool.mtx, IPL_BIO);

    link.pool.set(Some(pool));
    link.bus.set(Some(sb));
    link.openings.set(1);
    let mut inq: ScsiInquiryData = link.inqdata.get();
    inq.device = T_DIRECT;
    inq.version = 2;
    link.inqdata.set(inq);
    link
}

/// `sd0` attached to `link` through autoconf, then opened on its raw partition.
fn attach_sd(link: &'static ScsiLink) -> Result<(), String> {
    let cf: &'static Cfdata = Box::leak(Box::new(Cfdata::new(
        &SD_CA,
        &SD_CD,
        0,
        FSTATE_STAR,
        &[-1, -1],
        0,
        &[0],
        0,
        0,
    )));
    let mut sa = ScsiAttachArgs { sa_sc_link: link };
    config_attach(
        None,
        CfMatch::Cfdata(cf),
        ptr::from_mut(&mut sa).cast::<c_void>(),
        None,
    );
    if link.device_softc.get().is_none() {
        return Err("sdattach did not take the link".into());
    }
    sdopen_noproc(makediskdev(SD_MAJOR, 0, RAW_PART), FREAD, S_IFCHR as i32)
        .map_err(|e| format!("sdopen: {e:?}"))
}

/// A one-sector read of sd0's raw partition, backed by leaked host memory.
fn read_buf() -> &'static Buf {
    let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
    let data: &'static mut [u8] = std::vec![0u8; SECSIZE as usize].leak();
    bp.set_flags(B_READ);
    bp.set_dev(makediskdev(SD_MAJOR, 0, RAW_PART));
    bp.set_blkno(0);
    bp.set_bcount(i64::from(SECSIZE));
    bp.set_data_ptr(data.as_mut_ptr());
    bp
}

/// `scsi.xs-cycle`'s `done`: the transfer goes back to the pool.
fn put_back(xs: &'static ScsiXfer) {
    scsi_xs_put(xs);
}

/// A TEST UNIT READY in `xs`, as `scsi_test_unit_ready` fills it.
fn tur(xs: &'static ScsiXfer) {
    xs.cmdlen.set(size_of::<ScsiTestUnitReady>() as i32);
    xs.retries.set(0);
    xs.timeout.set(10000);
    xs.with_cmd(|cmd: &mut ScsiTestUnitReady| cmd.opcode = TEST_UNIT_READY);
}

fn fail(what: &str) -> ! {
    eprintln!("legacy_scsi: {what}");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = ["sd.strategy-done", "scsi.xs-cycle", "scsi.xs-sync"];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    // The cache `sdopen`'s label read takes its buffer from.
    bufinit();
    config_init();
    pool_init(
        &SCSI_XFER_POOL,
        size_of::<ScsiXfer>(),
        0,
        IPL_BIO,
        0,
        "scxspl",
        None,
    );
    let link = fixture_link();
    if let Err(e) = attach_sd(link) {
        fail(&e);
    }

    // Each op checked once before it is timed.
    let bp = read_buf();
    let before = COMMANDS.load(Ordering::Relaxed);
    sdstrategy(bp);
    if !bp.isset(B_DONE) || bp.isset(B_ERROR) || COMMANDS.load(Ordering::Relaxed) != before + 1 {
        fail("sdstrategy did not complete the read inline");
    }
    let Some(xs) = scsi_xs_get(link, 0) else {
        fail("no transfer");
    };
    tur(xs);
    if scsi_xs_sync(xs).is_err() {
        fail("TEST UNIT READY failed");
    }
    scsi_xs_put(xs);
    let nout = SCSI_XFER_POOL.pr_nout.get();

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
        let r = measure(
            || {
                bp.set_flags(B_READ);
                sdstrategy(black_box(bp));
            },
            reps,
            target,
        );
        report(names[0], r);
    }
    if wanted(names[1]) {
        let r = measure(
            || {
                let Some(xs) = scsi_xs_get(black_box(link), 0) else {
                    fail("no transfer");
                };
                tur(xs);
                xs.done.set(Some(put_back));
                scsi_xs_exec(xs);
            },
            reps,
            target,
        );
        report(names[1], r);
    }
    if wanted(names[2]) {
        let r = measure(
            || {
                let Some(xs) = scsi_xs_get(black_box(link), 0) else {
                    fail("no transfer");
                };
                tur(xs);
                black_box(scsi_xs_sync(xs).is_ok());
                scsi_xs_put(xs);
            },
            reps,
            target,
        );
        report(names[2], r);
    }
    if SCSI_XFER_POOL.pr_nout.get() != nout {
        fail("a transfer was not put back");
    }
}
/* </CODE> */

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
//! The memory of `bsd`'s host tests: a leaked block of the test's own loaded as the physical
//! segment, so that everything the allocators hand out is memory the test can touch.
//!
//! It was the fixture of `subr_pool.rs`'s tests, and outlives that file (N9.2) for the tests of
//! what is still here. The host double's "physical" pages are numbers and its direct map is the
//! identity: the page frames are the block's addresses.
//!
//! And the processes and threads those tests run as (since N9.8, `kern/proc_glue.rs` gone).

use core::sync::atomic::Ordering;
use std::sync::MutexGuard;
use std::vec;

use hal::ds::pin::pin_static;
use hal::mem::pool::PoolArc;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::proc::StaticOrPooled;
use kernel::vm::page::{uvm_page_test_reset, uvm_setpagesize};

use crate::kern::kern_malloc::kmeminit;
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use crate::sys::param::{PAGE_MASK, PAGE_SIZE};
use crate::sys::proc::{PgrpRef, Proc, Process, SessionRef};
use crate::sys::types::Pid;

/// The block each test loads.
const BLOCK_BYTES: usize = 32 << 20;

/// Loads a fresh block of host memory as the physical memory, brings the page system up and
/// `kmeminit`; holds the page system's lock for the test.
pub(crate) fn setup_real_memory() -> MutexGuard<'static, ()> {
    let guard = kernel::testutil::memory();
    uvm_page_test_reset();
    // hal::sync::smr's queues may name links in the memory replaced here: forgotten.
    hal::sync::smr::smr_test_reset();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    uvm_setpagesize();

    let block: &'static mut [u8] = vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    // physmem, as the machine's bootstrap records it: kmeminit_nkmempages sizes kmem_map
    // and, under KMEMSTATS, every type's ks_limit from it.
    crate::sys::systm::PHYSMEM.store(end - start, Ordering::Relaxed);

    let (mut s, mut e) = (
        crate::sys::types::Vaddr::new(0),
        crate::sys::types::Vaddr::new(0),
    );
    uvm_page_init(&mut s, &mut e);
    // The host pmap's bootstrap, which a machine's boot glue runs before uvm_init (never
    // run here): the kernel map's token for the kernel's km_alloc.
    crate::kern::vm_bsd::uvm_km_test_init();
    kmeminit();
    #[cfg(feature = "kmemstats")]
    crate::kern::kern_malloc::kmemstats_test_reset();
    // The same for the kernel's wscons tables (the mux table, grown with malloc(9) by the
    // tests that attach muxes; the displays, keyboards and mice), and the USB console
    // keyboard's slot and `hidkbd`'s console flag and bell hook.
    kernel::dev::wscons::wsmux::wsmux_test_reset();
    kernel::dev::wscons::wsdisplay::wsdisplay_test_reset();
    kernel::dev::wscons::wskbd::wskbd_test_reset();
    kernel::dev::usb::ukbd::ukbd_test_reset();
    kernel::dev::wscons::wsmouse::wsmouse_test_reset();
    // audio(4)'s volume keys' table: the handles of softcs `bsd`'s audio drivers' tests
    // attached in an earlier memory (`dev/audio.rs`).
    kernel::dev::audio::audio_test_reset();
    // bio(4)'s registry (the kernel's), whose entries hold devices' handles.
    kernel::dev::bio::bio_test_reset();
    // An attach a failed test left counted would make every later `config_detach` sleep.
    crate::kern::subr_autoconf::autoconf_test_reset();
    // And the sigio registrations (kernel::sig::sigio's chain), malloc(9)'d from the memory
    // just replaced.
    kernel::sig::sigio::sigio_test_reset();
    // And the log stash's messages and syslogf's file (kernel::base::log, in Kern's
    // tables), malloc(9)'d and pooled from the memory just replaced.
    kernel::base::log::log_test_reset::<BsdProcGlue>();
    // And sysctl's disk exports (kernel::base::sysctl's disknames and diskstats), malloc(9)'d
    // from the memory just replaced.
    kernel::base::sysctl::sysctl_test_reset();
    // And the buffer cache (kernel::fs::bio: bufhead, the queues, the kva arena) and the
    // disk queues' list, whose buffers and pages came from the memory just replaced.
    kernel::fs::bio::bio_test_reset();
    kernel::fs::bufq::bufq_test_reset();
    guard
}

/// `procinit()` for a test: its thread gets fresh process tables, then the hash tables and the
/// pools as `main` makes them.
pub(crate) fn procinit() {
    kernel::kern::proc_test_reset();
    kernel::proc::procinit::<BsdProcGlue>(
        kernel::proc::MAXTHREAD.load(Ordering::Relaxed),
        kernel::proc::MAXPROCESS.load(Ordering::Relaxed),
    );
}

/// A process of the host tests with pid `pid`, leaked (never freed: the tests' processes
/// live for the run).
pub(crate) fn test_process(pid: Pid) -> &'static Process {
    std::boxed::Box::leak(std::boxed::Box::new(Process::new(pid)))
}

/// A thread of the host tests of `pr`, leaked, on none of the process's lists.
pub(crate) fn test_thread(pr: &'static Process) -> &'static Proc {
    std::boxed::Box::leak(std::boxed::Box::new(Proc::new_static(pr)))
}

/// A process of the host tests with pid `pid` placed in `processpl`, as `process_new` places
/// one, so the walks that count it (`process_ref`) take it; leaked, never freed. Needs
/// `procinit`.
pub(crate) fn test_pooled_process(pid: Pid) -> &'static Process {
    match kernel::proc::process_alloc::<BsdProcGlue>(pid) {
        StaticOrPooled::Pooled(a) => PoolArc::leak(a),
        StaticOrPooled::Static(s) => s,
    }
}

/// A thread of a fresh test process with pid `pid` ([`test_pooled_process`]), its main one,
/// both holding `cr` (as `fork1` leaves them). Needs `procinit`.
pub(crate) fn test_proc(pid: Pid, cr: kernel::proc::cred::CredRef) -> &'static Proc {
    let pr = test_pooled_process(pid);
    let p = test_thread(pr);
    pr.set_main_static(pin_static(p));
    drop(p.set_cred(cr.clone()));
    drop(pr.set_ucred(cr));
    p
}

/// `setsid` for a test process: a new session `pr` leads and a new group of its own (pgid
/// its pid), as `enternewpgrp` makes them, under the kernel lock as `setsid(2)` runs. Needs
/// `procinit`.
pub(crate) fn test_setsid(pr: &'static Process) -> (PgrpRef, SessionRef) {
    let sess = kernel::proc::session_alloc::<BsdProcGlue>();
    let pgrp = kernel::proc::pgrp_alloc::<BsdProcGlue>();
    crate::sys::systm::kernel_lock();
    kernel::proc::enternewpgrp(
        &StaticOrPooled::Static(pr),
        pgrp.clone(),
        Some(sess.clone()),
    );
    crate::sys::systm::kernel_unlock();
    (pgrp, sess)
}
/* </CODE> */

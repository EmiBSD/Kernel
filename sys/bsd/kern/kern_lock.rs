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
 * Copyright (c) 2017 Visa Hankala
 * Copyright (c) 2014 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2004 Artur Grabowski <art@openbsd.org>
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
//! Kernel lock and mutexes: `kern/kern_lock.c`, `bsd`'s names over `hal`.
//!
//! Upstream: sys/kern/kern_lock.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_lock.rs@3c62ede68802
//!
//! The kernel lock (`kernel_lock`, the ticket lock `__mp_lock`) is `hal::sync::klock`'s, the
//! mutexes (`struct mutex` with its parking lots, `struct db_mutex`) `hal::sync::mutex`'s since
//! N4.5c; this module keeps the C's functions for `bsd` (`mtx_enter(&m)` in 128 files). The
//! producer/consumer generation lock (`pc_sprod_*`, `pc_cons_*`) is
//! `kernel::proc::resource`'s since N9.5. `mtx_print_parks` (a debugging printer of the parking
//! lots that nothing calls) is not here; `WITNESS` and `MP_LOCKDEBUG` are not configured.
//!
//! ## Deviations
//! - `KERNEL_LOCK()`/`KERNEL_UNLOCK()` are `sys::systm::kernel_lock()`/`kernel_unlock()`.
//! - On the host the kernel lock is `hal::sync::klock`'s per-thread double (every test thread is a
//!   CPU of its own there): `__mp_release_all`/`__mp_acquire_count` of `kernel_lock` reach
//!   it; `__mp_lock`/`__mp_unlock` of it (amd64's interrupt entry) take the machine's ticket
//!   lock.
//!
//! ## Redesign
//! - N4.5c: the kernel lock, the mutex and its parking lots, and the debugger's mutex moved
//!   into `hal` (`hal::sync::klock`, `hal::sync::mutex`), where they are written without `unsafe` (LZ: 8
//!   here, 2 in `<sys/mutex.h>`): the interrupt masking of the ticket lock and of the lots is
//!   `hal::cpu`'s guard, a parked waiter a pinned stack element of a list bound to its lot's
//!   lock. The functions below forward to their methods; the uniprocessor branches LZ kept
//!   unbuilt are gone (decision 40); the release checks of N4.2 are `hal::sync::klock`'s.

use crate::sys::mutex::{DbMutex, Mutex, mutex_ipl};

/// The name `kernel_lock` the C's `__mp_*(&kernel_lock)` calls pass: the lock itself is
/// `hal::sync::klock`'s, reached only through its functions (which refuse a release by a CPU that
/// does not hold it); this value only says which lock is meant.
pub struct KernelLockName;

/// `kernel_lock`.
pub static KERNEL_LOCK: KernelLockName = KernelLockName;

/// `_kernel_lock_init`: `KERNEL_LOCK_INIT()`, once, from `main`: the ticket lock reset and
/// the parking lots checked empty.
pub fn _kernel_lock_init() {
    hal::sync::klock::init();
    hal::sync::mutex::init_parking();
}

/// `_kernel_lock`: acquire the kernel lock. Intended for use in the scheduler and the lower
/// half of the kernel.
pub fn _kernel_lock() {
    hal::sync::klock::kernel_lock();
}

/// `_kernel_unlock`: release the kernel lock.
pub fn _kernel_unlock() {
    hal::sync::klock::kernel_unlock();
}

/// `_kernel_lock_held`: this CPU holds the kernel lock (always true after a panic or in ddb).
pub fn _kernel_lock_held() -> bool {
    hal::sync::klock::kernel_lock_held()
}

/// `__mp_lock(&kernel_lock)`: takes the kernel lock, recursively (an interrupt handler's
/// entry: no scheduler assertion).
pub fn __mp_lock(_mpl: &KernelLockName) {
    hal::sync::klock::mp_lock();
}

/// `__mp_unlock(&kernel_lock)`: drops one level of this CPU's hold (`panic(9)` unless it
/// holds the lock; the last level refuses a witness out).
pub fn __mp_unlock(_mpl: &KernelLockName) {
    hal::sync::klock::kernel_unlock();
}

/// `__mp_release_all(&kernel_lock)`: drops every level of this CPU's hold; returns how many
/// there were (0, releasing nothing, when it holds none).
pub fn __mp_release_all(_mpl: &KernelLockName) -> u32 {
    hal::sync::klock::release_all()
}

/// `__mp_acquire_count(&kernel_lock, count)`: takes it `count` times (what
/// `__mp_release_all` returned).
pub fn __mp_acquire_count(_mpl: &KernelLockName, count: u32) {
    hal::sync::klock::acquire_count(count);
}

/// `__mtx_init`: a free mutex raising to `wantipl`.
pub fn __mtx_init(mtx: &Mutex, wantipl: i32) {
    mtx.init(wantipl);
}

/// `_mtx_init(mtx, ipl)`: `__mtx_init` at `__MUTEX_IPL(ipl)`.
pub fn _mtx_init(mtx: &Mutex, ipl: i32) {
    __mtx_init(mtx, mutex_ipl(ipl));
}

/// `mtx_init_flags(m, ipl, name, flags)`: without `WITNESS`, `name` and `flags` are unused.
pub fn mtx_init_flags(mtx: &Mutex, ipl: i32, _name: Option<&'static str>, _flags: i32) {
    _mtx_init(mtx, ipl);
}

/// `mtx_init(m, ipl)`.
pub fn mtx_init(mtx: &Mutex, ipl: i32) {
    mtx_init_flags(mtx, ipl, None, 0);
}

/// `mtx_enter_try`: takes the mutex if it is free; `false` (at the old level) otherwise.
pub fn mtx_enter_try(mtx: &Mutex) -> bool {
    mtx.enter_try()
}

/// `mtx_enter`: takes the mutex, raising to its level; spins a little, then parks in the
/// mutex's lot until the owner hands it over.
pub fn mtx_enter(mtx: &Mutex) {
    mtx.enter();
}

/// `mtx_leave`: releases the mutex; if CPUs are parked on it, wakes the first one waiting
/// for this mutex, then restores the level it was entered at.
pub fn mtx_leave(mtx: &Mutex) {
    mtx.leave();
}

/// `db_mtx_enter`: takes the debugger's mutex with interrupts off, spinning with exponential
/// back-off while another CPU holds it. Unlike `mtx_enter` it works while `db_active`.
pub fn db_mtx_enter(mtx: &DbMutex) {
    mtx.enter();
}

/// `db_mtx_leave`: releases the debugger's mutex and restores this CPU's interrupt state.
pub fn db_mtx_leave(mtx: &DbMutex) {
    mtx.leave();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::intr::IPL_HIGH;
    use crate::sys::mutex::{mtx_curcpu, mtx_owner};

    #[test]
    fn enter_and_leave_track_the_owner() {
        static M: Mutex = Mutex::new(IPL_HIGH);
        assert_eq!(mtx_owner(&M), 0);
        mtx_enter(&M);
        assert_eq!(mtx_owner(&M), mtx_curcpu());
        mtx_leave(&M);
        assert_eq!(mtx_owner(&M), 0);
        assert!(mtx_enter_try(&M));
        mtx_leave(&M);
        assert_eq!(mtx_owner(&M), 0);
    }

    #[test]
    fn db_mutex_tracks_the_owner() {
        static M: DbMutex = DbMutex::new();
        db_mtx_enter(&M);
        assert_eq!(M.owner(), mtx_curcpu());
        db_mtx_leave(&M);
        assert_eq!(M.owner(), 0);
    }

    #[test]
    fn init_resets() {
        let m = Mutex::new(3);
        mtx_enter(&m);
        mtx_init(&m, 5);
        assert_eq!(mtx_owner(&m), 0);
        // `__MUTEX_IPL`: a level below `IPL_MPFLOOR` is raised to it.
        assert!(5 < crate::machine::intr::IPL_MPFLOOR);
        assert_eq!(m.wantipl(), crate::machine::intr::IPL_MPFLOOR);
    }

    /// The last `KERNEL_UNLOCK` with a witness out panics before the lock is released; the
    /// witness dropped, it releases (`hal::sync::klock`'s check, through `bsd`'s names).
    #[test]
    fn the_last_kernel_unlock_with_a_witness_out_panics() {
        std::thread::spawn(|| {
            _kernel_lock();
            _kernel_lock();
            let r = hal::sync::klock::reader();
            _kernel_unlock();
            assert_eq!(hal::sync::klock::depth(), 1);
            let got = std::panic::catch_unwind(_kernel_unlock);
            let msg = got
                .err()
                .and_then(|e| e.downcast_ref::<std::string::String>().cloned())
                .unwrap_or_default();
            assert!(
                msg.contains("KERNEL_UNLOCK: the kernel lock released with a witness out (1)"),
                "{msg}"
            );
            assert_eq!(hal::sync::klock::depth(), 1, "nothing was released");
            drop(r);
            _kernel_unlock();
            assert_eq!(hal::sync::klock::depth(), 0);
        })
        .join()
        .unwrap();
    }

    /// `__mp_release_all(&kernel_lock)` (the switch, the sleeps) refuses before it touches the
    /// lock.
    #[test]
    fn a_whole_release_with_a_witness_out_panics() {
        std::thread::spawn(|| {
            _kernel_lock();
            let w = hal::sync::klock::witness();
            let got = std::panic::catch_unwind(|| __mp_release_all(&KERNEL_LOCK));
            let msg = got
                .err()
                .and_then(|e| e.downcast_ref::<std::string::String>().cloned())
                .unwrap_or_default();
            assert!(
                msg.contains("__mp_release_all: the kernel lock released with a witness out"),
                "{msg}"
            );
            drop(w);
            assert_eq!(__mp_release_all(&KERNEL_LOCK), 1);
            __mp_acquire_count(&KERNEL_LOCK, 1);
            _kernel_unlock();
            assert_eq!(hal::sync::klock::depth(), 0);
        })
        .join()
        .unwrap();
    }
}
/* </TESTS> */

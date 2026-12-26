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
 * The author of this code is Angelos D. Keromytis (angelos@cis.upenn.edu)
 *
 * This code was written by Angelos D. Keromytis in Athens, Greece, in
 * February 2000. Network Security Technologies Inc. (NSTI) kindly
 * supported the development of this code.
 *
 * Copyright (c) 2000, 2001 Angelos D. Keromytis
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all source code copies of any software which is or includes a copy or
 * modification of this software.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! The kernel crypto framework (`crypto(9)`): the table of drivers, the choice of the driver
//! for a session ([`crypto_newsession`]), the dispatch of a request to the driver of its
//! session ([`crypto_invoke`]), and the pool of requests ([`crypto_getreq`]). The only driver
//! in this tree is the software one (`cryptosoft.rs`).
//!
//! Upstream: sys/crypto/crypto.c @ 3ce1f3f79392
//! LZ: sys/crypto/crypto.rs@e8249449d905
//!
//! ## Redesign
//! - `crypto_drivers` and `crypto_drivers_num` are one [`Guarded`] cell of the kernel lock
//!   holding the malloc(9) array (LZ: a `Vec` in a `StaticCell` that `with_drivers` opened
//!   with `unsafe`): the C's `[K]` is the cell's lock, and the table is charged to
//!   `M_CRYPTO_DATA` as in the C.
//! - Each entry the C guards with `KERNEL_ASSERT_LOCKED()` and `splvm()` takes one
//!   [`klock::witness`], which is both, checked in every kernel (LZ's assertion needed
//!   `diagnostic`). The calls the C nests (`crypto_invoke`'s `crypto_freesession`,
//!   `crypto_unregister` and `crypto_newsession`) are the private `_locked` forms over the
//!   same witness: one `splvm` a call, where the C takes a second one inside.
//! - A driver is called with that witness and no borrow of the table: the row's `&'static dyn
//!   CryptoDriver` is copied out first. `'static` is the C's fact: nothing unloads a driver.
//! - `crypto_getreq` hands out an item of the `cryptop` pool again (LZ: a value over a `Vec`),
//!   which goes back when its handle drops.
//! - A session is made again on another driver ("migrate") from a slice of the descriptors'
//!   algorithms and keys: two on the stack, more in an `M_CRYPTO_DATA` array (LZ: one stack
//!   frame a descriptor). The C chains the descriptors in place and ends the chain by writing
//!   one element past the array when it is full (`docs/OPENBSD_BUGS.md` row 491); a slice has
//!   its length.
//!
//! ## Deviations
//! - `crypto_newsession` returns the session id instead of filling `*sid`, and
//!   `crypto_get_driverid` `ENOMEM` (also for a full table) instead of -1.
//! - The search for a session's driver makes two passes, hardware then software; the C's loop
//!   makes a third over both kinds, which finds only what the first two did.
//! - An algorithm number outside the table, which the C reads past `cc_alg`, is an
//!   unsupported one. A negative number of descriptors gets no request; the C gives one that
//!   `crypto_invoke` refuses.
//! - `ERESTART` from a driver is `Err(Errno::ERESTART)`.

use hal::cpu::intr::IPL_VM;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::mem::pool::{BoxPool, PR_NOWAIT, PoolBox};
use hal::sync::klock::{self, KernelWitness};
use hal::sync::rwlock::Guarded;

use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::crypto::cryptodev::{
    CRP_SDESC, CRYPTO_ALGORITHM_MAX, CRYPTO_DRIVERS_INITIAL, CRYPTO_DRIVERS_MAX,
    CRYPTOCAP_F_CLEANUP, CRYPTOCAP_F_SOFTWARE, CrpData, CryptoDriver, Cryptocap, Cryptodesc,
    Cryptoini, Cryptop, M_CRYPTO_DATA,
};

/// `crypto_unregister`'s `alg` for all of a driver's algorithms.
const ALL_ALGORITHMS: usize = CRYPTO_ALGORITHM_MAX + 1;

/// `crypto_drivers`: the drivers' rows by driver id, `None` until the first driver asks for
/// one; its length is `crypto_drivers_num`.
static CRYPTO_DRIVERS: Guarded<Option<MArray<Cryptocap>>> = Guarded::new_kernel(None);

/// `cryptop_pool`: the requests.
static CRYPTOP_POOL: BoxPool<Cryptop> = BoxPool::new();

/// `crypto_newsession`: create a new session of the algorithms `cri`. The session id is the
/// driver's index in the high word and the driver's own session number in the low word. `hard`
/// asks for hardware drivers only. The caller holds the kernel lock.
pub fn crypto_newsession(cri: &[Cryptoini<'_>], hard: i32) -> Result<u64, Errno> {
    crypto_newsession_locked(&mut klock::witness(), cri, hard)
}

fn crypto_newsession_locked(
    w: &mut KernelWitness,
    cri: &[Cryptoini<'_>],
    hard: i32,
) -> Result<u64, Errno> {
    // Can't do everything in one session: one driver must know every algorithm.
    let (hid, drv) = {
        let drivers = CRYPTO_DRIVERS.get(w).as_ref().ok_or(Errno::EINVAL)?;
        choose_driver(drivers, cri, hard).ok_or(Errno::EINVAL)?
    };

    // Call the driver initialization routine. Pass the driver ID.
    let lid = drv.newsession(w, hid, cri)?;
    if let Some(cap) = capability(w, hid) {
        cap.cc_sessions = cap.cc_sessions.wrapping_add(1);
    }
    Ok((u64::from(hid) << 32) | u64::from(lid))
}

/// The driver of a new session: the one with the fewest sessions (the later one on a tie) of
/// those that support all of `cri`, the hardware ones before the software ones, so that a card
/// that attached after the software driver is still preferred.
fn choose_driver(
    drivers: &[Cryptocap],
    cri: &[Cryptoini<'_>],
    hard: i32,
) -> Option<(u32, &'static dyn CryptoDriver)> {
    let kinds: &[u8] = if hard == 0 {
        &[0, CRYPTOCAP_F_SOFTWARE]
    } else {
        &[0]
    };
    for &kind in kinds {
        let mut best: Option<(u32, u32, &'static dyn CryptoDriver)> = None;
        for (hid, cap) in (0u32..).zip(drivers) {
            // Not initialized, or with sessions of a driver that went away: skip.
            let Some(drv) = cap.cc_driver else { continue };
            if cap.cc_flags & CRYPTOCAP_F_CLEANUP != 0
                || cap.cc_flags & CRYPTOCAP_F_SOFTWARE != kind
                || !supports_all(cap, cri)
            {
                continue;
            }
            if best.is_none_or(|(_, sessions, _)| cap.cc_sessions <= sessions) {
                best = Some((hid, cap.cc_sessions, drv));
            }
        }
        if let Some((hid, _, drv)) = best {
            return Some((hid, drv));
        }
    }
    None
}

/// Whether `cap` supports every algorithm of `cri`.
fn supports_all(cap: &Cryptocap, cri: &[Cryptoini<'_>]) -> bool {
    cri.iter().all(|c| {
        usize::try_from(c.cri_alg)
            .ok()
            .and_then(|alg| cap.cc_alg.get(alg))
            .is_some_and(|&flag| flag != 0)
    })
}

/// The row of the driver `hid`, if the table has it.
fn capability(w: &mut KernelWitness, hid: u32) -> Option<&mut Cryptocap> {
    CRYPTO_DRIVERS
        .get_mut(w)
        .as_mut()?
        .get_mut(usize::try_from(hid).ok()?)
}

/// The driver index of a session id, its high word.
fn sid_hid(sid: u64) -> u32 {
    (sid >> 32) as u32
}

/// `crypto_freesession`: delete an existing session (or a reserved session on an unregistered
/// driver). The caller holds the kernel lock.
pub fn crypto_freesession(sid: u64) -> Result<(), Errno> {
    crypto_freesession_locked(&mut klock::witness(), sid)
}

fn crypto_freesession_locked(w: &mut KernelWitness, sid: u64) -> Result<(), Errno> {
    if CRYPTO_DRIVERS.get(w).is_none() {
        return Err(Errno::EINVAL);
    }
    let hid = sid_hid(sid);
    let cap = capability(w, hid).ok_or(Errno::ENOENT)?;
    cap.cc_sessions = cap.cc_sessions.saturating_sub(1);

    // Call the driver cleanup routine, if available.
    let r = match cap.cc_driver {
        Some(drv) => drv.freesession(w, sid),
        None => Ok(()),
    };

    // If this was the last session of a driver marked as invalid, make the entry available for
    // reuse.
    if let Some(cap) = capability(w, hid)
        && cap.cc_flags & CRYPTOCAP_F_CLEANUP != 0
        && cap.cc_sessions == 0
    {
        *cap = Cryptocap::EMPTY;
    }
    r
}

/// `crypto_get_driverid`: find an empty slot for a driver with `flags` (`CRYPTOCAP_F_*`), and
/// reserve it until `crypto_register`. The caller holds the kernel lock.
pub fn crypto_get_driverid(flags: u8) -> Result<u32, Errno> {
    let mut w = klock::witness();
    let table = CRYPTO_DRIVERS.get_mut(&mut w);
    let mark = |cap: &mut Cryptocap| {
        cap.cc_sessions = 1; // Mark
        cap.cc_flags = flags;
    };

    let drivers = match table {
        Some(drivers) => drivers,
        None => table.insert(
            MArray::new(M_CRYPTO_DATA, M_NOWAIT, CRYPTO_DRIVERS_INITIAL, |_| {
                Cryptocap::EMPTY
            })
            .ok_or(Errno::ENOMEM)?,
        ),
    };

    for (hid, cap) in (0u32..).zip(drivers.iter_mut()) {
        if cap.cc_driver.is_none()
            && cap.cc_flags & CRYPTOCAP_F_CLEANUP == 0
            && cap.cc_sessions == 0
        {
            mark(cap);
            return Ok(hid);
        }
    }

    // Out of entries, allocate some more.
    let num = drivers.len();
    if num >= CRYPTO_DRIVERS_MAX {
        return Err(Errno::ENOMEM);
    }
    let mut grown = MArray::new(M_CRYPTO_DATA, M_NOWAIT, 2 * num, |i| {
        drivers.get(i).copied().unwrap_or(Cryptocap::EMPTY)
    })
    .ok_or(Errno::ENOMEM)?;
    mark(&mut grown[num]);
    *drivers = grown;
    u32::try_from(num).map_err(|_| Errno::ENOMEM)
}

/// `crypto_register`: register the driver `drv` under the id `driverid` that
/// `crypto_get_driverid` gave, for the algorithms `alg` marks. The caller holds the kernel
/// lock.
pub fn crypto_register(
    driverid: u32,
    alg: &[i32; CRYPTO_ALGORITHM_MAX + 1],
    drv: &'static dyn CryptoDriver,
) -> Result<(), Errno> {
    // called from attach routines
    let mut w = klock::witness();
    let cap = capability(&mut w, driverid).ok_or(Errno::EINVAL)?;
    cap.cc_alg = *alg;
    cap.cc_driver = Some(drv);
    cap.cc_sessions = 0; // Unmark
    Ok(())
}

/// `crypto_unregister`: unregister a crypto driver. If there are pending sessions using it,
/// leave enough information around so that subsequent calls using those sessions will
/// correctly detect the driver being unregistered and reroute the request. `alg` is an
/// algorithm, or `CRYPTO_ALGORITHM_MAX + 1` for all of them. The caller holds the kernel lock.
pub fn crypto_unregister(driverid: u32, alg: i32) -> Result<(), Errno> {
    crypto_unregister_locked(&mut klock::witness(), driverid, alg)
}

fn crypto_unregister_locked(w: &mut KernelWitness, driverid: u32, alg: i32) -> Result<(), Errno> {
    let cap = capability(w, driverid).ok_or(Errno::EINVAL)?;

    let all = match usize::try_from(alg) {
        Ok(alg @ 1..=CRYPTO_ALGORITHM_MAX) => {
            if cap.cc_alg[alg] == 0 {
                return Err(Errno::EINVAL);
            }
            cap.cc_alg[alg] = 0;
            // Was this the last algorithm ?
            cap.cc_alg[1..].iter().all(|&flag| flag == 0)
        }
        Ok(ALL_ALGORITHMS) => true,
        _ => return Err(Errno::EINVAL),
    };

    if all {
        // If there are pending sessions, just mark as invalid.
        let sessions = cap.cc_sessions;
        *cap = Cryptocap::EMPTY;
        if sessions != 0 {
            cap.cc_flags = CRYPTOCAP_F_CLEANUP;
            cap.cc_sessions = sessions;
        }
    }
    Ok(())
}

/// `crypto_invoke`: dispatch the crypto request `crp` over `d` to the driver of its session.
/// `EAGAIN` means the session was made again on another driver (`crp_sid` is the new one) and
/// the request is to be invoked again. The caller holds the kernel lock.
pub fn crypto_invoke(crp: &mut Cryptop, d: &mut CrpData<'_>) -> Result<(), Errno> {
    let w = &mut klock::witness();

    // Sanity checks.
    if crp.crp_ndesc() < 1 || CRYPTO_DRIVERS.get(w).is_none() {
        return Err(Errno::EINVAL);
    }

    let hid = sid_hid(crp.crp_sid);
    if let Some(cap) = capability(w, hid) {
        if cap.cc_flags & CRYPTOCAP_F_CLEANUP != 0 {
            let _ = crypto_freesession_locked(w, crp.crp_sid);
        } else if let Some(drv) = cap.cc_driver {
            cap.cc_operations = cap.cc_operations.wrapping_add(1);
            cap.cc_bytes = cap.cc_bytes.wrapping_add_signed(i64::from(crp.crp_ilen));

            match drv.process(w, crp, d) {
                Err(Errno::ERESTART) => {
                    // Unregister driver and migrate session.
                    let _ = crypto_unregister_locked(w, hid, ALL_ALGORITHMS as i32);
                }
                r => return r,
            }
        }
    }

    // Migrate session.
    if let Ok(nid) = crypto_migrate(w, crp.desc(), &d.keys) {
        crp.crp_sid = nid;
    }
    Err(Errno::EAGAIN)
}

/// Makes a new session from the algorithms and keys of the request's own descriptors, in
/// their order.
fn crypto_migrate(
    w: &mut KernelWitness,
    descs: &[Cryptodesc],
    keys: &[&[u8]; 2],
) -> Result<u64, Errno> {
    match descs {
        [] => Err(Errno::EINVAL),
        [one] => crypto_newsession_locked(w, &[one.ini(keys)], 0),
        [one, two] => crypto_newsession_locked(w, &[one.ini(keys), two.ini(keys)], 0),
        _ => {
            let cri = MArray::new(M_CRYPTO_DATA, M_NOWAIT, descs.len(), |i| descs[i].ini(keys))
                .ok_or(Errno::ENOMEM)?;
            crypto_newsession_locked(w, &cri, 0)
        }
    }
}

/// `crypto_freereq`: release a set of crypto descriptors.
pub fn crypto_freereq(crp: Option<PoolBox<Cryptop>>) {
    drop(crp);
}

/// `crypto_getreq`: acquire a request of `num` zeroed crypto descriptors, two of which it
/// embeds; `None` when out of memory.
pub fn crypto_getreq(num: i32) -> Option<PoolBox<Cryptop>> {
    let num = usize::try_from(num).ok()?;
    // One get for each kind: the common request, all zeroes but for `num`, is then written
    // straight into the item, with no copy of it made on the stack first.
    if num <= CRP_SDESC {
        return CRYPTOP_POOL.get(PR_NOWAIT, || Cryptop::new(num));
    }
    let ldesc = MArray::new(M_CRYPTO_DATA, M_NOWAIT, num, |_| Cryptodesc::EMPTY)?;
    CRYPTOP_POOL.get(PR_NOWAIT, || Cryptop::new(0).with_ldesc(ldesc))
}

/// `crypto_init`: make the requests' pool. A pool made already stays (the host tests call this
/// once each).
pub fn crypto_init() {
    match CRYPTOP_POOL.init(IPL_VM, 0, "cryptop") {
        Ok(()) | Err(Errno::EBUSY) => {}
        Err(e) => kpanic(format_args!("crypto_init: cryptop: {e:?}")),
    }
}

/// The framework as a fresh boot has it, the requests' pool made: the drivers' table and the
/// software driver's sessions are forgotten, never freed (testing.md's reset rule: they may be
/// an earlier test's memory). The caller holds `testutil::crypto_serial`.
#[cfg(test)]
pub(crate) fn crypto_test_reset() {
    klock::kernel_lock();
    {
        let mut w = klock::witness();
        core::mem::forget(CRYPTO_DRIVERS.get_mut(&mut w).take());
        crate::crypto::cryptosoft::swcr_test_reset(&mut w);
    }
    klock::kernel_unlock();
    crypto_init();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of the crypto framework's driver table and dispatch with fake drivers: driver ids and
    // growth of the table, which driver a session lands on (hardware before software, `hard`),
    // the session id, the counters, a driver that goes away (`ERESTART`, `CRYPTOCAP_F_CLEANUP`)
    // and the migration of a session to another driver; and the pool and the malloc(9) type the
    // requests are charged to. The migrated request that the software driver then encrypts is
    // `cryptosoft.rs`'s.

    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::crypto::criov::Ciov;
    use crate::crypto::cryptodev::{
        CRYPTO_AES_CBC, CRYPTO_ALG_FLAG_SUPPORTED, CRYPTO_SHA1_HMAC, CrpKey, CryptoBuf,
    };
    use crate::testutil::{crypto_serial, install, malloc_out, malloc_requests};

    /// The crypto tests' turn, with the kernel lock held.
    struct Turn(#[allow(dead_code, reason = "held for its drop")] MutexGuard<'static, ()>);

    impl Drop for Turn {
        fn drop(&mut self) {
            klock::kernel_unlock();
        }
    }

    fn fresh() -> Turn {
        install();
        let g = crypto_serial();
        crypto_test_reset();
        MADE_WITH
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        klock::kernel_lock();
        Turn(g)
    }

    static NEWSESSIONS: AtomicU32 = AtomicU32::new(0);
    static FREED: AtomicUsize = AtomicUsize::new(0);
    static PROCESSED: AtomicUsize = AtomicUsize::new(0);
    /// What the last session was made with: algorithm, key length, key.
    static MADE_WITH: Mutex<Vec<(i32, i32, Vec<u8>)>> = Mutex::new(Vec::new());

    /// A driver whose session numbers start at 100 and count up.
    struct Fake {
        new: Result<(), Errno>,
        process: Result<(), Errno>,
    }

    impl CryptoDriver for Fake {
        fn newsession(
            &self,
            _w: &mut KernelWitness,
            _hid: u32,
            cri: &[Cryptoini<'_>],
        ) -> Result<u32, Errno> {
            self.new?;
            *MADE_WITH.lock().unwrap_or_else(PoisonError::into_inner) = cri
                .iter()
                .map(|c| (c.cri_alg, c.cri_klen, c.cri_key.to_vec()))
                .collect();
            Ok(100 + NEWSESSIONS.fetch_add(1, Ordering::Relaxed))
        }

        fn process(
            &self,
            _w: &mut KernelWitness,
            _crp: &mut Cryptop,
            _d: &mut CrpData<'_>,
        ) -> Result<(), Errno> {
            PROCESSED.fetch_add(1, Ordering::Relaxed);
            self.process
        }

        fn freesession(&self, _w: &mut KernelWitness, _sid: u64) -> Result<(), Errno> {
            FREED.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    static OK: Fake = Fake {
        new: Ok(()),
        process: Ok(()),
    };
    static NEW_FAILS: Fake = Fake {
        new: Err(Errno::ENOBUFS),
        process: Ok(()),
    };
    static RESTARTS: Fake = Fake {
        new: Ok(()),
        process: Err(Errno::ERESTART),
    };

    fn algs(list: &[i32]) -> [i32; CRYPTO_ALGORITHM_MAX + 1] {
        let mut a = [0; CRYPTO_ALGORITHM_MAX + 1];
        for alg in list {
            a[*alg as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
        }
        a
    }

    /// A new driver with `flags` for the algorithms `list`.
    fn driver(flags: u8, list: &[i32], drv: &'static Fake) -> u32 {
        let id = crypto_get_driverid(flags).unwrap();
        crypto_register(id, &algs(list), drv).unwrap();
        id
    }

    fn cri(alg: i32) -> Cryptoini<'static> {
        Cryptoini::new(alg, 128, &[0x42; 16])
    }

    fn drivers_num() -> usize {
        CRYPTO_DRIVERS
            .get(&klock::witness())
            .as_ref()
            .map_or(0, |d| d.len())
    }

    fn cap(hid: u32) -> Cryptocap {
        *capability(&mut klock::witness(), hid).unwrap()
    }

    /// `crypto_invoke` over a buffer of 32 bytes and two keys.
    fn invoke(crp: &mut Cryptop) -> Result<(), Errno> {
        let mut buf = [0u8; 32];
        crypto_invoke(
            crp,
            &mut CrpData {
                buf: CryptoBuf::Iov(Ciov::new(&mut [&mut buf])),
                mac: None,
                keys: [&[0x11; 16], &[0x22; 20]],
            },
        )
    }

    #[test]
    fn nothing_works_before_the_first_driver() {
        let _g = fresh();
        assert_eq!(drivers_num(), 0);
        assert_eq!(
            crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(crypto_freesession(5 << 32), Err(Errno::EINVAL));
        let mut crp = crypto_getreq(1).unwrap();
        assert_eq!(invoke(&mut crp), Err(Errno::EINVAL));
        assert_eq!(crypto_unregister(0, 1), Err(Errno::EINVAL));
        assert_eq!(crypto_register(0, &algs(&[]), &OK), Err(Errno::EINVAL));
    }

    #[test]
    fn driver_ids_and_growth_of_the_table() {
        let _g = fresh();
        let held = malloc_out(M_CRYPTO_DATA);
        let ids: Vec<u32> = (0..CRYPTO_DRIVERS_INITIAL)
            .map(|_| crypto_get_driverid(0).unwrap())
            .collect();
        assert_eq!(ids, [0, 1, 2, 3]);
        assert_eq!(drivers_num(), CRYPTO_DRIVERS_INITIAL);
        // The fifth makes the table double.
        assert_eq!(crypto_get_driverid(CRYPTOCAP_F_SOFTWARE), Ok(4));
        assert_eq!(drivers_num(), 2 * CRYPTO_DRIVERS_INITIAL);
        // The rows moved over, still marked.
        assert!((0..4).all(|hid| cap(hid).cc_sessions == 1));
        assert_eq!(
            (cap(4).cc_flags, cap(4).cc_sessions),
            (CRYPTOCAP_F_SOFTWARE, 1)
        );
        assert_eq!((cap(5).cc_flags, cap(5).cc_sessions), (0, 0));
        // Fill it up to the maximum, then refuse.
        for expect in 5..CRYPTO_DRIVERS_MAX as u32 {
            assert_eq!(crypto_get_driverid(0), Ok(expect));
        }
        assert_eq!(drivers_num(), CRYPTO_DRIVERS_MAX);
        assert_eq!(crypto_get_driverid(0), Err(Errno::ENOMEM));
        // Only the last table is held, charged to `crypto data`.
        assert_eq!(
            malloc_out(M_CRYPTO_DATA) - held,
            (CRYPTO_DRIVERS_MAX * size_of::<Cryptocap>()) as i64
        );
    }

    #[test]
    fn a_slot_is_reused_once_unregistered() {
        let _g = fresh();
        let a = driver(0, &[CRYPTO_AES_CBC], &OK);
        let _b = driver(0, &[CRYPTO_AES_CBC], &OK);
        crypto_unregister(a, ALL_ALGORITHMS as i32).unwrap();
        assert_eq!(crypto_get_driverid(0), Ok(a));
    }

    #[test]
    fn hardware_before_software_and_the_hard_flag() {
        let _g = fresh();
        let sw = driver(
            CRYPTOCAP_F_SOFTWARE,
            &[CRYPTO_AES_CBC, CRYPTO_SHA1_HMAC],
            &OK,
        );
        let hw = driver(0, &[CRYPTO_AES_CBC], &OK);
        NEWSESSIONS.store(0, Ordering::Relaxed);

        // AES-CBC: the hardware driver wins, though the software one supports it too.
        let sid = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        assert_eq!(sid >> 32, u64::from(hw));
        assert_eq!(sid & 0xffff_ffff, 100);
        assert_eq!(cap(hw).cc_sessions, 1);

        // HMAC-SHA1: only the software driver; `hard` asks for hardware only.
        let s = crypto_newsession(&[cri(CRYPTO_SHA1_HMAC)], 0).unwrap();
        assert_eq!(s >> 32, u64::from(sw));
        assert_eq!(
            crypto_newsession(&[cri(CRYPTO_SHA1_HMAC)], 1),
            Err(Errno::EINVAL)
        );
        // Two algorithms: the driver must support both.
        let both = [cri(CRYPTO_AES_CBC), cri(CRYPTO_SHA1_HMAC)];
        assert_eq!(crypto_newsession(&both, 0).unwrap() >> 32, u64::from(sw));
        // An algorithm number out of range is unsupported, not a crash.
        assert_eq!(crypto_newsession(&[cri(-1)], 0), Err(Errno::EINVAL));
        assert_eq!(crypto_newsession(&[cri(1000)], 0), Err(Errno::EINVAL));
    }

    #[test]
    fn the_least_loaded_driver_of_two_equal_ones_wins() {
        let _g = fresh();
        let a = driver(0, &[CRYPTO_AES_CBC], &OK);
        let b = driver(0, &[CRYPTO_AES_CBC], &OK);
        // `<=` prefers the later driver on a tie: b, then (a has fewer) a, then b again.
        let picks: Vec<u64> = (0..4)
            .map(|_| crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap() >> 32)
            .collect();
        assert_eq!(picks, [b, a, b, a].map(u64::from));
    }

    #[test]
    fn a_failing_driver_creates_no_session() {
        let _g = fresh();
        let d = driver(0, &[CRYPTO_AES_CBC], &NEW_FAILS);
        assert_eq!(
            crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0),
            Err(Errno::ENOBUFS)
        );
        assert_eq!(cap(d).cc_sessions, 0);
    }

    #[test]
    fn sessions_are_counted_and_freed() {
        let _g = fresh();
        let d = driver(0, &[CRYPTO_AES_CBC], &OK);
        FREED.store(0, Ordering::Relaxed);
        let s1 = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        let s2 = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        assert_eq!(cap(d).cc_sessions, 2);
        crypto_freesession(s1).unwrap();
        crypto_freesession(s2).unwrap();
        assert_eq!(FREED.load(Ordering::Relaxed), 2);
        assert_eq!(cap(d).cc_sessions, 0);
        // The count does not go below zero.
        crypto_freesession(s2).unwrap();
        assert_eq!(cap(d).cc_sessions, 0);
        // A driver that does not exist.
        assert_eq!(crypto_freesession(99 << 32), Err(Errno::ENOENT));
    }

    #[test]
    fn invoke_counts_operations_and_bytes() {
        let _g = fresh();
        let d = driver(0, &[CRYPTO_AES_CBC], &OK);
        let sid = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        PROCESSED.store(0, Ordering::Relaxed);
        let mut crp = crypto_getreq(2).unwrap();
        assert_eq!(
            (crp.crp_ndesc(), crp.crp_ndescalloc(), crp.desc().len()),
            (2, 2, 2)
        );
        crp.crp_sid = sid;
        crp.crp_ilen = 1400;
        invoke(&mut crp).unwrap();
        invoke(&mut crp).unwrap();
        assert_eq!(PROCESSED.load(Ordering::Relaxed), 2);
        assert_eq!((cap(d).cc_operations, cap(d).cc_bytes), (2, 2800));
        // No descriptors: refused.
        crp.set_ndesc(0);
        assert_eq!(invoke(&mut crp), Err(Errno::EINVAL));
    }

    #[test]
    fn getreq_makes_a_request_with_its_descriptors() {
        let _g = fresh();
        let crp = crypto_getreq(5).unwrap();
        assert_eq!(
            (crp.crp_ndesc(), crp.crp_ndescalloc(), crp.desc().len()),
            (5, 5, 5)
        );
        assert_eq!((crp.crp_sid, crp.crp_flags), (0, 0));
        crypto_freereq(Some(crp));
        crypto_freereq(None);
        assert!(crypto_getreq(-1).is_none());
        crypto_init();
    }

    /// A request of two descriptors is one item of the `cryptop` pool and no malloc(9); a third
    /// descriptor takes the array from `crypto data`, given back with the request.
    #[test]
    fn a_request_is_a_pool_item_and_a_long_one_an_array_too() {
        let _g = fresh();
        let (out, held) = (CRYPTOP_POOL.nout(), malloc_out(M_CRYPTO_DATA));
        let (reqs, _) = malloc_requests(M_CRYPTO_DATA);

        let two = crypto_getreq(2).unwrap();
        assert_eq!(CRYPTOP_POOL.nout(), out + 1);
        assert_eq!(malloc_requests(M_CRYPTO_DATA).0, reqs);

        let three = crypto_getreq(3).unwrap();
        assert_eq!(CRYPTOP_POOL.nout(), out + 2);
        let bytes = 3 * size_of::<Cryptodesc>();
        assert_eq!(malloc_requests(M_CRYPTO_DATA), (reqs + 1, bytes));

        crypto_freereq(Some(two));
        crypto_freereq(Some(three));
        assert_eq!(CRYPTOP_POOL.nout(), out);
        assert_eq!(malloc_out(M_CRYPTO_DATA), held);
        assert_eq!(CRYPTOP_POOL.item_size(), Some(size_of::<Cryptop>()));
    }

    /// A pool that is full gives no request, and the array of a long one goes back.
    #[test]
    fn a_full_pool_gives_no_request() {
        let _g = fresh();
        let held = malloc_out(M_CRYPTO_DATA);
        let one = crypto_getreq(1).unwrap();
        CRYPTOP_POOL
            .set_hardlimit(u32::try_from(CRYPTOP_POOL.nout()).unwrap())
            .unwrap();
        let (two, three) = (crypto_getreq(2), crypto_getreq(3));
        CRYPTOP_POOL.set_hardlimit(u32::MAX).unwrap();
        assert!(two.is_none() && three.is_none());
        assert_eq!(malloc_out(M_CRYPTO_DATA), held);
        drop(one);
    }

    #[test]
    fn unregistering_one_algorithm_at_a_time() {
        let _g = fresh();
        let d = driver(0, &[CRYPTO_AES_CBC, CRYPTO_SHA1_HMAC], &OK);
        assert_eq!(crypto_unregister(d, 0), Err(Errno::EINVAL));
        assert_eq!(crypto_unregister(d, -1), Err(Errno::EINVAL));
        assert_eq!(crypto_unregister(d + 1, CRYPTO_AES_CBC), Err(Errno::EINVAL));
        assert_eq!(
            crypto_unregister(d + 100, CRYPTO_AES_CBC),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            crypto_unregister(d, ALL_ALGORITHMS as i32 + 1),
            Err(Errno::EINVAL)
        );
        crypto_unregister(d, CRYPTO_AES_CBC).unwrap();
        assert_eq!(crypto_unregister(d, CRYPTO_AES_CBC), Err(Errno::EINVAL));
        assert_eq!(
            crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0),
            Err(Errno::EINVAL)
        );
        crypto_newsession(&[cri(CRYPTO_SHA1_HMAC)], 0).unwrap();
        // The last algorithm going leaves a driver with a session marked for cleanup.
        crypto_unregister(d, CRYPTO_SHA1_HMAC).unwrap();
        assert_eq!(
            (cap(d).cc_flags, cap(d).cc_sessions),
            (CRYPTOCAP_F_CLEANUP, 1)
        );
        // Its slot is not reused until the session is freed, and then it is clean.
        assert_ne!(crypto_get_driverid(0), Ok(d));
        crypto_freesession(u64::from(d) << 32).unwrap();
        assert_eq!(cap(d).cc_flags, 0);
    }

    #[test]
    fn a_driver_that_asks_to_restart_is_unregistered_and_the_session_migrates() {
        let _g = fresh();
        let sw = driver(CRYPTOCAP_F_SOFTWARE, &[CRYPTO_AES_CBC], &OK);
        let hw = driver(0, &[CRYPTO_AES_CBC], &RESTARTS);
        let sid = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        assert_eq!(sid >> 32, u64::from(hw));

        // The descriptor carries what is needed to make the session again.
        let mut crp = crypto_getreq(1).unwrap();
        crp.crp_sid = sid;
        crp.desc_mut()[0].crd_alg = CRYPTO_AES_CBC;
        crp.desc_mut()[0].crd_klen = 128;

        // The first invoke: the driver says ERESTART; it is unregistered; the session is made again
        // on the software driver, and the caller is told to try again.
        assert_eq!(invoke(&mut crp), Err(Errno::EAGAIN));
        assert_eq!(
            crp.crp_sid >> 32,
            u64::from(sw),
            "the new session is the software driver's"
        );
        assert_ne!(crp.crp_sid, sid);
        // (The old session still counts on the unregistered driver, marked for cleanup.)
        assert_eq!(
            (cap(hw).cc_flags, cap(hw).cc_sessions),
            (CRYPTOCAP_F_CLEANUP, 1)
        );
        // The second goes through the software driver.
        invoke(&mut crp).unwrap();
        assert_eq!(cap(sw).cc_operations, 1);
    }

    #[test]
    fn a_session_on_a_driver_marked_for_cleanup_migrates_too() {
        let _g = fresh();
        let sw = driver(CRYPTOCAP_F_SOFTWARE, &[CRYPTO_AES_CBC], &OK);
        let hw = driver(0, &[CRYPTO_AES_CBC], &OK);
        let sid = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0).unwrap();
        crypto_unregister(hw, ALL_ALGORITHMS as i32).unwrap();
        let mut crp = crypto_getreq(1).unwrap();
        crp.crp_sid = sid;
        crp.desc_mut()[0].crd_alg = CRYPTO_AES_CBC;
        assert_eq!(invoke(&mut crp), Err(Errno::EAGAIN));
        assert_eq!(crp.crp_sid >> 32, u64::from(sw));
        // The failed-over request freed the old session, which released the driver's slot.
        assert_eq!(cap(hw).cc_flags, 0);
    }

    /// `docs/OPENBSD_BUGS.md` row 491: a request whose descriptors fill their array (two
    /// embedded, more allocated) migrates with all of them, in order, each with the key it
    /// names; the third is not written past, and a session nobody can make leaves the request's
    /// alone.
    #[test]
    fn a_full_request_migrates_with_every_descriptor() {
        let _g = fresh();
        let sw = driver(
            CRYPTOCAP_F_SOFTWARE,
            &[CRYPTO_AES_CBC, CRYPTO_SHA1_HMAC],
            &OK,
        );
        let gone = 77u64 << 32;
        let aes = (CRYPTO_AES_CBC, 128, vec![0x11u8; 16]);
        let sha = (CRYPTO_SHA1_HMAC, 160, vec![0x22u8; 20]);
        for n in 2..=3 {
            let mut crp = crypto_getreq(n).unwrap();
            crp.crp_sid = gone;
            for (i, crd) in crp.desc_mut().iter_mut().enumerate() {
                if i % 2 == 0 {
                    (crd.crd_alg, crd.crd_klen) = (CRYPTO_AES_CBC, 128);
                } else {
                    (crd.crd_alg, crd.crd_klen) = (CRYPTO_SHA1_HMAC, 160);
                    crd.crd_key = CrpKey::Second;
                }
            }
            assert_eq!(invoke(&mut crp), Err(Errno::EAGAIN));
            assert_eq!(crp.crp_sid >> 32, u64::from(sw));
            let want = [aes.clone(), sha.clone(), aes.clone()];
            assert_eq!(
                *MADE_WITH.lock().unwrap_or_else(PoisonError::into_inner),
                want[..n as usize]
            );

            crp.crp_sid = gone;
            crp.desc_mut()[0].crd_alg = CRYPTO_ALGORITHM_MAX as i32;
            assert_eq!(invoke(&mut crp), Err(Errno::EAGAIN));
            assert_eq!(crp.crp_sid, gone);
        }
    }

    /// `KERNEL_ASSERT_LOCKED()`, in every kernel.
    #[test]
    #[should_panic(expected = "klock::witness: the kernel lock is not held")]
    fn a_session_needs_the_kernel_lock() {
        install();
        let _g = crypto_serial();
        let _ = crypto_newsession(&[cri(CRYPTO_AES_CBC)], 0);
    }

    #[test]
    #[should_panic(expected = "klock::witness: the kernel lock is not held")]
    fn a_request_needs_the_kernel_lock() {
        install();
        let _g = crypto_serial();
        crypto_test_reset();
        let mut crp = crypto_getreq(1).unwrap();
        let _ = invoke(&mut crp);
    }
}
/* </TESTS> */

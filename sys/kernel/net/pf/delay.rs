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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! The packets that pf holds back before they are sent (`set delay`, pf.conf(5)): `pf_delay_pkt`,
//! which `if_enqueue` calls for a packet whose header asks for it.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! None.
//!
//! ## Redesign
//! - `struct pf_pktdelay` is a counted item that its own timeout holds (`Timeout::set_shared`): no
//!   pointer to it is cast back, and its memory goes when the timeout has run. The handler clears the
//!   timeout, or the two would keep each other. That costs one more turn of the wheel's lock for a
//!   delayed packet, and a count pair, than the C's.
//! - The packet is owned by the item until the handler takes it: one that is never due (none is
//!   today) is freed with its item.

use hal::ds::pin::project;
use hal::mem::pool::{AnyArc, PR_NOWAIT, PoolArc, PoolHome, TypedPool};
use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;

use crate::net::if_::{IfRef, if_enqueue};
use crate::net::mbuf::MbufBox;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `struct pf_pktdelay`: a packet held back, and when it goes on.
pub(crate) struct PfPktdelay {
    home: PoolHome<PfPktdelay>,
    /// `to`.
    to: Timeout,
    /// `m`, until it is sent.
    m: LoanSlot<Option<MbufBox>>,
    /// `ifidx`: the interface it was given to.
    ifidx: u32,
}

hal::pool_home!(PfPktdelay, home);

/// `pf_pktdelay_pl` (`"pfpktdelay"`), whose items `set limit pktdelay-pkts` bounds.
pub(crate) static PF_PKTDELAY_PL: TypedPool<PfPktdelay> = TypedPool::new();

/// `pf_delay_pkt`: `m`, given to the interface `ifidx`, is sent in as many milliseconds as its
/// header says (`pf.delay`), and then asks for no more. `ENOBUFS`, the packet dropped, when no more
/// packets can be held.
pub(crate) fn pf_delay_pkt(m: MbufBox, ifidx: u32) -> Result<(), Errno> {
    let msecs = m.m_pkthdr().pf.delay.replace(0);
    let pdy = PF_PKTDELAY_PL
        .get_homed(PR_NOWAIT, || PfPktdelay {
            home: PoolHome::new(),
            to: Timeout::unset(),
            m: LoanSlot::new(Some(m)),
            ifidx,
        })
        .ok_or(Errno::ENOBUFS)?;
    let held = PoolArc::erase(pdy.clone());
    let to = project(pdy.as_pin(), |p| &p.to);
    to.set_shared(pf_pktenqueue_delayed, held, KCLOCK_NONE, 0);
    to.add_msec(u64::from(msecs));
    Ok(())
}

/// `pf_pktenqueue_delayed`: a held packet's time is over: it goes to its interface, if that is still
/// there.
fn pf_pktenqueue_delayed(arg: &AnyArc) {
    let Some(pdy) = arg.downcast_ref::<PfPktdelay>() else {
        return;
    };
    if let Some(m) = pdy.m.take()
        && let Some(ifp) = IfRef::get(pdy.ifidx)
    {
        // As the C: nobody is left to be told of an error.
        let _ = if_enqueue(ifp.ifp(), m);
    }
    pdy.to.clear();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::if_::tests::setup as if_setup;
    use crate::net::if_::{test_ifnet, test_packet};
    use crate::net::ifq::{ifq_dequeue, ifq_len};
    use crate::net::pf::pfvar::PF_POOL_LIMITS;
    use crate::net::pf::pfvar_priv::testpf;
    use crate::time::timeout;

    /// A packet waits as long as its header says, then goes to the interface it was given to, once,
    /// and its item goes back; one whose interface left is dropped.
    #[test]
    fn a_delayed_packet_goes_on_when_its_time_is_over() {
        let _wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _turn = testpf::setup();
        let _g = if_setup();
        timeout::startup(100, 10_000, 10_000_000);
        let (ifp, _) = test_ifnet(b"tst0");
        let nout = PF_PKTDELAY_PL.nout();
        let held = |len, ms, ifidx| {
            let m = test_packet(0, len);
            m.m_pkthdr().pf.delay.set(ms);
            pf_delay_pkt(m, ifidx).expect("held");
        };
        // 20 ms and 40 ms at 100 Hz, and an interface that there is not.
        held(60, 20, ifp.if_index.get());
        held(70, 40, ifp.if_index.get());
        held(80, 40, 9999);
        assert_eq!(PF_PKTDELAY_PL.nout(), nout + 3);
        // (ticks so far, packets sent, items): a timeout runs in the tick after its time.
        let mut sent = std::vec::Vec::new();
        for _ in 0..6 {
            timeout::tick_once();
            sent.push((ifq_len(ifp.if_snd()), PF_PKTDELAY_PL.nout() - nout));
        }
        assert_eq!(sent, [(0, 3), (0, 3), (1, 2), (1, 2), (2, 0), (2, 0)]);
        for len in [60, 70] {
            let m = ifq_dequeue(ifp.if_snd()).expect("sent");
            assert_eq!(m.m_pkthdr().len.get(), len);
            assert_eq!(m.m_pkthdr().pf.delay.get(), 0, "not held again");
        }
    }

    /// `set limit pktdelay-pkts`: the pool that `DIOCSETLIMIT` bounds; over it a packet is dropped.
    #[test]
    fn a_packet_over_the_limit_is_dropped() {
        let _wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _turn = testpf::setup();
        let _g = if_setup();
        timeout::startup(100, 10_000, 10_000_000);
        let pp = PF_POOL_LIMITS[sysdefs::net::pfvar::PF_LIMIT_PKTDELAY_PKTS]
            .pp
            .get()
            .expect("set by pf_pools_init");
        let nout = pp.nout() as u32;
        let give = || {
            let m = test_packet(0, 60);
            m.m_pkthdr().pf.delay.set(10);
            pf_delay_pkt(m, 9999)
        };
        pp.set_hardlimit(nout + 1).expect("limited");
        assert_eq!((give(), give()), (Ok(()), Err(Errno::ENOBUFS)));
        for _ in 0..3 {
            timeout::tick_once();
        }
        assert_eq!(give(), Ok(()), "room again");
        for _ in 0..3 {
            timeout::tick_once();
        }
        assert_eq!(pp.nout() as u32, nout);
        pp.set_hardlimit(sysdefs::net::pfvar::PF_PKTDELAY_MAXPKTS)
            .expect("as it was");
    }
}
/* </TESTS> */

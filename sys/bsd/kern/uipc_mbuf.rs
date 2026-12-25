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
 * Copyright (c) 1982, 1986, 1988, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)uipc_mbuf.c	8.2 (Berkeley) 1/4/94
 */

/*
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */
/* </LICENSES> */

/* <CODE> */
//! The mbuf allocator and the mbuf chain operations (`kern/uipc_mbuf.c`), for `bsd`'s legacy
//! code over the kernel's (`kernel::net::mbuf`, N6.1).
//!
//! Upstream: sys/kern/uipc_mbuf.c @ 3ce1f3f79392
//!
//! Every function keeps LZ's name and signature over `&'static Mbuf`, so its callers compile
//! unchanged, and forwards to the kernel's: an mbuf the kernel consumes is taken back from
//! `bsd` (`unpark`), one it returns is handed to `bsd` (`park`), one it changes in place is
//! lent mutably (`mut_of`); the boundary's protocol is `sys/sys/mbuf.rs`'s. `mbuf_list`
//! keeps LZ's shape over the kernel's list (`sys/sys/mbuf.rs`'s `MbufList`), an mbuf parked
//! when it leaves a list and unparked when it enters one; `mbuf_queue` is the kernel's alone.
//!
//! ## Deviations
//! - Each crossing costs a compare-and-swap of the mbuf's parked mark (`unpark` where the
//!   kernel consumes the head, `park` where it hands one back): legacy paths only; the
//!   kernel's own paths own their boxes.
//! - `m_pulldown` finds the mbuf the kernel names by its index in the chain: a second walk
//!   the C does not make (only the inherited `netinet/ip6.rs` names it).
//! - `mbuf_dma_64bit_enable` stays here (amd64's `autoconf` calls it; it walks `ifnetlist`).

use core::fmt;

use kernel::net::mbuf as k;

use crate::kern::subr_prf::printf;
use crate::machine::db_machdep::PrFn;
use crate::sys::errno::Errno;
use crate::sys::mbuf::{Mbuf, mut_of, park, unpark};

pub use kernel::net::mbuf::{
    M_TYPES, MAX_HDR, MAX_LINKHDR, MAX_PROTOHDR, MBS_NCOUNTERS, MBUF_MEM_ALLOC, MBUF_MEM_LIMIT,
    MBUFPL, MCLNAMES, MCLSIZES, MTAGPL, m_align, m_apply, m_calchdrlen, m_copydata, m_getptr,
    m_leadingspace, m_pool_noconstraints, m_pool_used, m_trailingspace, mbstat_read, mcl_nout,
    nmbclust_update,
};

/// `mbinit`: initialize the mbuf allocator, its cluster limit `nmbclust` (`conf/param.c`).
pub fn mbinit() {
    k::mbinit(&crate::conf::param::NMBCLUST);
}

/// `mbcpuinit`: the pool caches per CPU.
pub fn mbcpuinit() {
    k::mbcpuinit();
}

/// `m_get`: space allocation routines.
pub fn m_get(nowait: i32, type_: i32) -> Option<&'static Mbuf> {
    k::m_get(nowait, type_).map(park)
}

/// `m_gethdr`.
pub fn m_gethdr(nowait: i32, type_: i32) -> Option<&'static Mbuf> {
    k::m_gethdr(nowait, type_).map(park)
}

/// `m_free`: frees one mbuf and returns the next in its chain. What the mbuf's links held is
/// parked first (`bsd`'s callers read `m->m_nextpkt` before the free and keep it).
pub fn m_free<'a>(m: impl Into<Option<&'a Mbuf>>) -> Option<&'static Mbuf> {
    let m = m.into()?;
    let mut b = unpark(m);
    if let Some(p) = b.m_nextpkt.take() {
        let _ = park(p);
    }
    k::m_free(b).map(park)
}

/// `m_freem`: frees a chain and returns the next packet.
pub fn m_freem<'a>(m: impl Into<Option<&'a Mbuf>>) -> Option<&'static Mbuf> {
    let m = m.into()?;
    k::m_freem(unpark(m)).map(park)
}

/// `m_copym`: a copy of `len` bytes of the chain from `off` (`M_COPYALL`: to the end); the
/// source's clusters are shared with the copy.
pub fn m_copym(m0: &Mbuf, off: i32, len: i32, wait: i32) -> Option<&'static Mbuf> {
    k::m_copym(mut_of(m0), off, len, wait).map(park)
}

/// `m_copyback`: `data` copied into the chain at `off`, extending it if necessary.
pub fn m_copyback<'a>(
    m0: impl Into<Option<&'a Mbuf>>,
    off: i32,
    data: &[u8],
    wait: i32,
) -> Result<(), Errno> {
    let Some(m0) = m0.into() else {
        return Ok(());
    };
    k::m_copyback(mut_of(m0), off, data, wait)
}

/// `m_adj`: trims `req_len` bytes from the head of the chain, or `-req_len` bytes from the
/// tail when negative; nothing for no chain.
pub fn m_adj<'a>(mp: impl Into<Option<&'a Mbuf>>, req_len: i32) {
    if let Some(mp) = mp.into() {
        k::m_adj(mp, req_len);
    }
}

/// `m_pullup`: `len` bytes made contiguous at the head; the chain freed on failure.
pub fn m_pullup(m0: &'static Mbuf, len: i32) -> Option<&'static Mbuf> {
    k::m_pullup(unpark(m0), len).map(park)
}

/// `m_split`: the chain cut after `len0` bytes, the tail returned.
pub fn m_split(m0: &'static Mbuf, len0: i32, wait: i32) -> Option<&'static Mbuf> {
    k::m_split(mut_of(m0), len0, wait).map(park)
}

/// `m_dup_pkt`: a copy of the packet in one mbuf (or cluster), `adj` bytes in.
pub fn m_dup_pkt(m0: &Mbuf, adj: u32, wait: i32) -> Option<&'static Mbuf> {
    k::m_dup_pkt(m0, adj, wait).map(park)
}

/// `mbuf_dma_64bit_enable`: lifts the DMA constraint when every interface can reach all of
/// memory.
pub fn mbuf_dma_64bit_enable() {
    for ifp in crate::net::if_::IFNETLIST.0.iter() {
        if ifp.if_xflags.get() & crate::net::if_::IFXF_MBUF_64BIT == 0 {
            printf(format_args!(
                "{}: restrict all mbufs to low memory\n",
                crate::kern::subr_prf::Str(&ifp.if_xname.get())
            ));
            return;
        }
    }

    printf(format_args!("enable mbufs in high memory\n"));
    m_pool_noconstraints();
}

/// A `fmt::Write` over ddb's `pr` (the printers' output).
struct Pr(PrFn);

impl fmt::Write for Pr {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        (self.0)(format_args!("{s}"));
        Ok(())
    }
}

/// `m_print` (`DDB`): prints one mbuf.
pub fn m_print(m: &Mbuf, pr: PrFn) {
    let _ = k::m_print(m, &mut Pr(pr));
}

/// `m_print_chain` (`DDB`): one line per mbuf of a chain and a total.
pub fn m_print_chain(v: Option<&Mbuf>, deep: bool, pr: PrFn) {
    let _ = k::m_print_chain(v, deep, &mut Pr(pr));
}

/// `m_print_packet` (`DDB`): one line per packet of a list (or every chain, when `deep`).
pub fn m_print_packet(v: Option<&Mbuf>, deep: bool, pr: PrFn) {
    let _ = k::m_print_packet(v, deep, &mut Pr(pr));
}

// mbuf queues

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The mbuf's own tests are the kernel's (`kernel::net::mbuf`); these are the boundary's:
    // the set-up other files' tests share, and the crossings.

    use std::sync::MutexGuard;

    use super::*;
    use crate::kern::subr_pool::tests::setup_real_memory;

    /// Real memory, the console (so that a kernel panic in a test says why) and `mbinit`.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        let guard = setup_real_memory();
        crate::machine::cons::consinit();
        mbinit_again();
        guard
    }

    /// `mbinit` over memory a test has just reset (`setup_real_memory`), for the tests of other
    /// files that need mbufs: the kernel's pools are made once (their pages come from the
    /// page system of the test that asks).
    pub(crate) fn mbinit_again() {
        mbinit();
    }
}
/* </TESTS> */

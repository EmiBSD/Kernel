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
 * Copyright (c) 2012-2013 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)if.h	8.1 (Berkeley) 6/10/93
 */
/* </LICENSES> */

/* <CODE> */
//! `<net/if_var.h>` for `bsd`'s network code: the interface, its addresses, its groups and its
//! softnet stack are the kernel's (`kernel::net::if_var`, N6.3a), re-exported here under their
//! LZ paths; what stays `bsd`'s is `hal`'s token of the net lock ([`sa_token`]) and `ifnetlist` in LZ's
//! shape. The drivers' procedure handles (`LegacyNetDriver`) went at N9.0.5: every driver's are
//! the kernel's `NetDriver`. The cloners and the protocols' input queues are the kernel's.
//!
//! Upstream: sys/net/if_var.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - `struct netstack`'s `ns_route` is not kept here: the softnet's route cache needs a
//!   `bsd` `struct route` the kernel's netstack cannot hold, and a static of one would need a
//!   new `unsafe impl Sync`; the protocols look a received packet's route up as the C does
//!   without a netstack (`ip_input`'s local `iproute`) until `struct route` is the kernel's
//!   (N6.3b).

use hal::ds::link::SaToken;
use hal::sync::once::OnceStatic;

use crate::kern::subr_prf::panic;

pub use crate::net::if_::{IF_TMPLIST_LOCK, IFNETLIST};
pub use kernel::net::if_var::{
    AtomicCell, IF_CARP_DEFAULT_PRIORITY, IF_TXMIT_DEFAULT, IF_TXMIT_MIN,
    IF_WIRED_DEFAULT_PRIORITY, IF_WIRELESS_DEFAULT_PRIORITY, IF_WWAN_DEFAULT_PRIORITY, IFA_ROUTE,
    IFC_NCOUNTERS, IFNET_SLOWTIMO, IfCounterArray, IfCounters, IfTmplist, Ifaddr, IfaddrLinked,
    IfaddrRef, IfgGroup, IfgMembers, IfgRef, IfgSet, Ifmaddr, Ifnet, IfnetList, LinkedIfa,
    NetDriver, Netstack, counters_inc, counters_pkt, if_rxr_cwm, if_rxr_inuse, if_rxr_needrefill,
    if_rxr_put,
};
pub use kernel::net::ifq::{Ifiqueue, Ifqueue};

/// `hal`'s one `SaToken`, which lends `bsd`'s adapters the proof of the net lock they hold
/// C-style (`SaToken::lend_net`).
static SA_TOKEN: OnceStatic<&'static SaToken> = OnceStatic::new();

/// How long [`sa_token_take`] waits for a concurrent first taker's store before it calls the
/// token stolen.
const SA_TOKEN_TAKE_SPINS: u32 = 1 << 20;

/// Takes `hal`'s one `SaToken` for `bsd`. `hal_bridges_register` calls it in the boot, before
/// any code of the kernel or ABI crates runs; another call keeps what is held. `panic(9)` when
/// the token is gone and was not stored here: someone else took it.
pub fn sa_token_take() {
    if SA_TOKEN.get().is_some() {
        return;
    }
    if let Some(t) = SaToken::take() {
        let _ = SA_TOKEN.set(t);
        return;
    }
    // Taken already: by a first caller about to store it (two host test threads at once), or
    // by someone else.
    for _ in 0..SA_TOKEN_TAKE_SPINS {
        if SA_TOKEN.get().is_some() {
            return;
        }
        core::hint::spin_loop();
    }
    panic(format_args!(
        "SaToken: hal's token was taken outside bsd's boot"
    ));
}

/// The token [`sa_token_take`] stored at boot (the host tests, which have no boot, take it
/// here).
pub fn sa_token() -> &'static SaToken {
    if let Some(t) = SA_TOKEN.get() {
        return t;
    }
    sa_token_take();
    match SA_TOKEN.get() {
        Some(t) => t,
        None => panic(format_args!("SaToken: no token")),
    }
}

/// `ifnetlist` as LZ's callers name it (`IFNETLIST.0.iter()`): the kernel's list.
pub struct IfnetHead(pub &'static hal::ds::list::List<IfnetList>);

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reftest::{assert_complete, assert_defines};

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/net/if_var.h");
        let ours = assert_defines!(defs;
            IF_TXMIT_MIN, IF_TXMIT_DEFAULT, IF_WIRED_DEFAULT_PRIORITY,
            IF_WIRELESS_DEFAULT_PRIORITY, IF_WWAN_DEFAULT_PRIORITY, IF_CARP_DEFAULT_PRIORITY);
        assert_complete(&defs, "IF_", &ours);
        assert_defines!(defs; IFNET_SLOWTIMO, IFA_ROUTE);
        assert_eq!(IFC_NCOUNTERS, 12);
    }
}
/* </TESTS> */

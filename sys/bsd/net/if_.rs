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

/*
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 1980, 1986, 1993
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
 *	@(#)if.c	8.3 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! Network interfaces for `bsd`: `net/if.c` is the kernel's since N6.3a (`kernel::net::if_`,
//! with `<net/if.h>` in `sysdefs::net::if_`), re-exported here under LZ's paths; what stays is
//! what `main` starts, with the `Inet` leg that lends the proof of the net lock. The wrappers
//! that only `bsd`'s pf, IPsec and pseudo-interfaces called went with them (N8.7), and the raw
//! `ifioctl`, `ifaof_ifpforaddr` and `if_enqueue` with the self-tests (N9.13).
//!
//! Upstream: sys/net/if.h @ 3ce1f3f79392
//! Upstream: sys/net/if.c @ 3ce1f3f79392
//!
//! `if` is a Rust keyword, so the module is `if_` (`docs/C_TO_RUST.md`).
//!
//! ## Deviations
//! - The kernel's deviations (`kernel::net::if_`) are this module's for what it forwards.

use crate::net::if_var::IfnetHead;
use kernel::assert::kpanic;

pub use kernel::net::if_::{
    ETHER_ADDR_LEN as IF_ETHER_ADDR_LEN, IFQ_CONGESTION, NET_TASKQ, Softnet, if_addgroup,
    if_alloc_sadl, if_attach_iqueues, if_attach_queues, if_clone_create, if_clone_destroy,
    if_congested, if_congestion, if_counters_alloc, if_counters_free, if_creategroup,
    if_createrdomain, if_deactivate, if_delgroup, if_detach, if_downall, if_free_sadl, if_get,
    if_getdata, if_group_egress_build, if_isconnected, if_link_state_change, if_ref,
    if_rxhprio_l2_check, if_rxhprio_l3_check, if_rxr_get, if_rxr_info_ioctl, if_rxr_init,
    if_rxr_ioctl, if_rxr_livelocked, if_setlladdr, if_setrdomain, if_txhprio_l2_check,
    if_txhprio_l3_check, if_unit, ifa_add, ifa_del, ifg_head, ifnewlladdr, ifpromisc, ifsetlro,
    net_sn, net_tq, net_tq_barriers, softnet_count, softnet_init, softnet_percpu, unhandled_af,
};
pub use kernel::net::if_var::{counters_inc, counters_pkt};
pub use sysdefs::net::if_::*;

/// `ifnetlist`: all attached interfaces (the kernel's list), in LZ's tuple shape.
pub static IFNETLIST: IfnetHead = IfnetHead(&kernel::net::if_::IFNETLIST);

pub use kernel::net::if_::IF_TMPLIST_LOCK;

/// The legs of the subsystems `if.c` and `if_ethersubr.c` call that are still `bsd`'s: the
/// internet protocols (`Inet`), registered by [`ifinit`] (the link layers are the kernel's
/// since N6.3c2).
pub struct BsdNetLegs;

/// The one [`BsdNetLegs`].
pub static BSD_NET_LEGS: BsdNetLegs = BsdNetLegs;

impl kernel::net::if_::Inet for BsdNetLegs {
    fn with_net_held(&self, f: &mut dyn FnMut(&hal::sync::netlock::NetHeld<'_>)) {
        f(net_held("if_input_proto").net());
    }
}

/// `ifinit`: the kernel's interface layer made (its index map) and the legs of `bsd`'s
/// subsystems registered (a second call, a test's, keeps the first).
pub fn ifinit() {
    let _ = kernel::net::if_::register_inet(&BSD_NET_LEGS);
    kernel::net::if_::ifinit();
}

/// The proof that `bsd`'s caller holds the net lock, lent for the life of the guard returned
/// (its proof `NetLend::net`), for one call into the kernel: `hal`'s lend through the
/// `SaToken` (the C's `NET_ASSERT_LOCKED()`, made exact: the running process's write holding,
/// which cannot be let go while the guard lives, or a read share the guard joins);
/// `panic(9)` without the lock, where the C's splassert would only print.
pub(crate) fn net_held(what: &str) -> hal::sync::netlock::NetLend {
    match crate::net::if_var::sa_token().lend_net() {
        Some(lend) => lend,
        None => kpanic(format_args!("{what}: the net lock is not held")),
    }
}

pub use crate::net::if_var::{Ifaddr, IfaddrRef, Ifnet, Netstack};
pub use kernel::net::ifq::{Ifqueue, ifq_is_oactive};
/* </CODE> */

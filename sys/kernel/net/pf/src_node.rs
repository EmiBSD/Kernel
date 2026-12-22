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
//! pf's source nodes, the parts that need no interface (`pf.c`, N8.5e): the rate thresholds
//! and a state's source node of a kind.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A threshold's decay is computed in 64 bits. The C's `count * diff / seconds`
//!   (`pf.c:702`) is 32 bits: a rate over a long window (`max-src-conn-rate 100/86400`, whose
//!   count reaches 100,000) wraps the product after half a day and keeps events that should
//!   be gone, so a source is held over its limit (`docs/OPENBSD_BUGS.md`; `bsd`'s copy has
//!   the same 64 bits).
//!
//! ## Redesign
//! - A threshold's arithmetic is one function of its values ([`pf_threshold_count`]), since a
//!   source node's `conn_rate` (words written with no lock, [`PfThresholdCell`]) and a rule's
//!   `pktrate` (its configuration in the rule's wire image, its count under `PF_LOCK`) are
//!   kept apart here.

use sysdefs::net::pfvar::PF_THRESHOLD_MULT;

use crate::net::pf::pfvar::{PfSrcNodeRef, PfThresholdCell};
use crate::net::pf::pfvar_priv::PfState;
use crate::time::tc::getuptime;

/// `pf_init_threshold`: `t` a rate of `limit` events in `seconds`, none counted.
pub fn pf_init_threshold(t: &PfThresholdCell, limit: u32, seconds: u32) {
    t.limit.set(limit.wrapping_mul(PF_THRESHOLD_MULT));
    t.seconds.set(seconds);
    t.count.set(0);
    t.last.set(getuptime() as u32);
}

/// `pf_add_threshold`'s arithmetic: the count after one event more at `now`, the one of the
/// event before at `last` decayed by the time between over `seconds` (gone after them).
pub fn pf_threshold_count(seconds: u32, count: u32, last: u32, now: u32) -> u32 {
    let diff = now.wrapping_sub(last);
    let kept = if diff >= seconds {
        0
    } else {
        // Below `count`: it fits.
        count - (u64::from(count) * u64::from(diff) / u64::from(seconds)) as u32
    };
    kept.wrapping_add(PF_THRESHOLD_MULT)
}

/// `pf_add_threshold`: one event more, now.
pub fn pf_add_threshold(t: &PfThresholdCell) {
    let now = getuptime() as u32;
    t.count.set(pf_threshold_count(
        t.seconds.get(),
        t.count.get(),
        t.last.get(),
        now,
    ));
    t.last.set(now);
}

/// `pf_check_threshold`: whether `t` is over its limit.
pub fn pf_check_threshold(t: &PfThresholdCell) -> bool {
    t.count.get() > t.limit.get()
}

/// `pf_get_src_node`: the state's source node of kind `type_` (`PF_SN_*`).
pub fn pf_get_src_node(st: &PfState, type_: u8) -> Option<&PfSrcNodeRef> {
    st.src_nodes
        .iter()
        .map(|sni| &sni.sn)
        .find(|sn| sn.type_ == type_)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{PF_IN, PfAddr};
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pfvar::{PF_SN_ITEM_PL, PF_SRC_TREE_PL, PfSnItem, PfSrcNode, PfSrcNodeKey};
    use crate::net::pf::pfvar_priv::{PF_STATE_PL, PfStateConf, PfStateHandles, testpf};

    /// `threshold->count -= threshold->count * diff / threshold->seconds`, then one event of
    /// 1000.
    #[test]
    fn a_threshold_decays_over_its_window() {
        for (seconds, count, last, now, want) in [
            (10, 5000, 100, 100, 6000),
            (10, 5000, 100, 101, 5500),
            (10, 5000, 100, 109, 1500),
            (10, 5000, 100, 110, 1000),
            (10, 5000, 100, 500, 1000),
            // A clock step back is a long time.
            (10, 5000, 100, 99, 1000),
            // No window: nothing is kept, and nothing is divided by it.
            (0, 5000, 100, 100, 1000),
            // A product past 32 bits, which the C's wraps: half the day, half the count.
            (86_400, 100_000, 0, 43_200, 51_000),
        ] {
            assert_eq!(pf_threshold_count(seconds, count, last, now), want);
        }
    }

    #[test]
    fn a_rate_is_over_its_limit_by_the_event_after_it() {
        let _t = testpf::setup();
        let t = PfThresholdCell::default();
        pf_init_threshold(&t, 3, 1_000_000);
        assert_eq!((t.limit.get(), t.count.get()), (3000, 0));
        for n in 1..=4 {
            pf_add_threshold(&t);
            assert_eq!(pf_check_threshold(&t), n > 3, "event {n}");
        }
        // A limit past 32 bits wraps, as the C's: the ioctl refuses one (PF_THRESHOLD_MAX).
        pf_init_threshold(&t, u32::MAX, 1);
        assert_eq!(t.limit.get(), u32::MAX - 999);
    }

    #[test]
    fn a_state_s_source_node_is_found_by_its_kind() {
        let _t = testpf::setup();
        let kif = testpf::kif("em0");
        let rule = testpf::rule();
        let node = |type_| {
            PF_SRC_TREE_PL
                .get_homed(PR_NOWAIT, || {
                    PfSrcNode::new(PfSrcNodeKey {
                        addr: PfAddr::zeroed(),
                        rule: rule.clone(),
                        kif: None,
                        creation: 0,
                        af: AF_INET,
                        naf: AF_INET,
                        type_,
                    })
                })
                .unwrap()
        };
        let mut src_nodes = OwnedList::new();
        for t in [0, 3] {
            let sn = node(t);
            let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem {
                next: OwnedEntry::new(),
                sn,
            });
            src_nodes.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: PF_IN,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: None,
            kif,
            match_rules: OwnedList::new(),
            src_nodes,
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap();
        for t in 0..5 {
            let want = matches!(t, 0 | 3).then_some(t);
            assert_eq!(pf_get_src_node(&st, t).map(|sn| sn.type_), want);
        }
    }
}
/* </TESTS> */

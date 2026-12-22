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
//! pf's state and source limiters, the lookups (`pf.c`, N8.5e): a limiter by its id, a source
//! limiter's entry for an address, and that entry as a table address. Their accounting
//! (`pf_source_used`, `pf_source_rele`, `pf_source_purge`) comes with the state's removal.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! None.
//!
//! ## Redesign
//! - A lookup's key is the key alone (an id, a [`PfSourceKey`]) where the C fills the key
//!   members of a whole limiter or source on its stack; the entry is lent under `PF_LOCK`'s
//!   witness.

use core::cmp::Ordering;

use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{PfAddr, PfrAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};

use crate::net::if_::unhandled_af;
use crate::net::pf::pfvar::pf_addr_compare;
use crate::net::pf::pfvar_priv::{
    PF_SOURCELIM_ID_TREE_ACTIVE, PF_STATELIM_ID_TREE_ACTIVE, PfSource, PfSourcelim, PfStatelim,
    PfWrite,
};

/// `pf_statelim_find`: the active state limiter of `id`.
pub fn pf_statelim_find(pf: &PfWrite, id: u32) -> Option<&PfStatelim> {
    PF_STATELIM_ID_TREE_ACTIVE.find_by(&**pf, |e| id.cmp(&e.pfstlim_id))
}

/// `pf_sourcelim_find`: the active source limiter of `id`.
pub fn pf_sourcelim_find(pf: &PfWrite, id: u32) -> Option<&PfSourcelim> {
    PF_SOURCELIM_ID_TREE_ACTIVE.find_by(&**pf, |e| id.cmp(&e.pfsrlim_id))
}

/// `pf_source_pfr_addr`: the source's network as an address of its limiter's overload table.
pub fn pf_source_pfr_addr(pf: &PfWrite, sr: &PfSource) -> PfrAddr {
    let lim = sr.pfsr_parent.run.get(&**pf);
    let mut p = PfrAddr {
        pfra_af: sr.pfsr_af,
        ..PfrAddr::default()
    };
    // A prefix is at most 128: `DIOCADDSOURCELIM` checked it.
    match sr.pfsr_af {
        AF_INET => {
            p.pfra_net = lim.pfsrlim_ipv4_prefix.get() as u8;
            p.pfra_u.set_v4(sr.pfsr_addr.v4());
        }
        AF_INET6 => {
            p.pfra_net = lim.pfsrlim_ipv6_prefix.get() as u8;
            p.pfra_u = sr.pfsr_addr;
        }
        _ => {}
    }
    p
}

/// What `pf_source_key` fills: a source's place in its limiter's tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfSourceKey {
    /// `pfsr_af`.
    pub af: SaFamily,
    /// `pfsr_rdomain`.
    pub rdomain: u16,
    /// `pfsr_addr`: the network the limiter counts.
    pub addr: PfAddr,
}

impl PfSourceKey {
    /// `pf_source_cmp`'s order of this key against `e`.
    fn order(&self, e: &PfSource) -> Ordering {
        self.af
            .cmp(&e.pfsr_af)
            .then(self.rdomain.cmp(&e.pfsr_rdomain))
            .then_with(|| pf_addr_compare(&self.addr, &e.pfsr_addr, self.af))
    }
}

/// `pf_source_key`: the key of the entry of `srlim` that counts `addr` in `rdomain`: the
/// address under the limiter's mask of its family.
pub fn pf_source_key(
    pf: &PfWrite,
    srlim: &PfSourcelim,
    af: SaFamily,
    rdomain: u16,
    addr: &PfAddr,
) -> PfSourceKey {
    let lim = srlim.run.get(&**pf);
    let mut key = PfAddr::zeroed();
    match af {
        AF_INET => key.set_addr32(0, lim.pfsrlim_ipv4_mask.get().addr32(0) & addr.addr32(0)),
        AF_INET6 => {
            let mask = lim.pfsrlim_ipv6_mask.get();
            for i in 0..4 {
                key.set_addr32(i, mask.addr32(i) & addr.addr32(i));
            }
        }
        _ => unhandled_af(i32::from(af)),
    }
    PfSourceKey {
        af,
        rdomain,
        addr: key,
    }
}

/// `pf_source_find`: the entry of `srlim` for `key`.
pub fn pf_source_find<'a>(
    pf: &'a PfWrite,
    srlim: &'a PfSourcelim,
    key: &PfSourceKey,
) -> Option<&'a PfSource> {
    srlim.pfsrlim_sources.find_by(&**pf, |e| key.order(e))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::mem::pool::{PR_NOWAIT, PoolArc};

    use super::*;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pfvar_priv::{
        PF_SOURCE_PL, PF_SOURCELIM_PL, PF_STATELIM_PL, PfSourcelimRef, pf_lock, pf_source_cmp,
        testpf,
    };

    fn sourcelim(id: u32) -> PfSourcelimRef {
        PF_SOURCELIM_PL
            .get_homed(PR_NOWAIT, || PfSourcelim::new(id))
            .unwrap()
    }

    #[test]
    fn a_limiter_is_found_by_its_id() {
        let _t = testpf::setup();
        let ids = [7u32, 1, 255, 40];
        let st: Vec<_> = ids
            .iter()
            .map(|&i| {
                PF_STATELIM_PL
                    .get_homed(PR_NOWAIT, || PfStatelim::new(i))
                    .unwrap()
            })
            .collect();
        let src: Vec<_> = ids.iter().map(|&i| sourcelim(i)).collect();
        let mut pf = pf_lock();
        for (a, b) in st.iter().zip(&src) {
            assert!(
                PF_STATELIM_ID_TREE_ACTIVE
                    .insert(&mut *pf, a.as_pin())
                    .is_none()
            );
            assert!(
                PF_SOURCELIM_ID_TREE_ACTIVE
                    .insert(&mut *pf, b.as_pin())
                    .is_none()
            );
        }
        for (i, &id) in ids.iter().enumerate() {
            assert!(core::ptr::eq(pf_statelim_find(&pf, id).unwrap(), &*st[i]));
            assert!(core::ptr::eq(pf_sourcelim_find(&pf, id).unwrap(), &*src[i]));
        }
        assert!(pf_statelim_find(&pf, 2).is_none());
        assert!(pf_sourcelim_find(&pf, 0).is_none());
        for (a, b) in st.iter().zip(&src) {
            PF_STATELIM_ID_TREE_ACTIVE.remove(&mut *pf, a);
            PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut *pf, b);
        }
    }

    /// Seeded sources: an address finds the entry of its network, family and routing domain,
    /// in the order the tree's own comparator keeps.
    #[test]
    fn a_source_is_found_by_its_network() {
        let _t = testpf::setup();
        let lim = sourcelim(1);
        let mut pf = pf_lock();
        {
            let run = lim.run.get(&*pf);
            let mut m = PfAddr::zeroed();
            m.addr8[..3].fill(0xff);
            run.pfsrlim_ipv4_mask.set(m);
            run.pfsrlim_ipv4_prefix.set(24);
            m = PfAddr::zeroed();
            m.addr8[..6].fill(0xff);
            run.pfsrlim_ipv6_mask.set(m);
            run.pfsrlim_ipv6_prefix.set(48);
        }
        let mut r = Rng(3);
        let addr = |r: &mut Rng| {
            let mut a = PfAddr::zeroed();
            for b in &mut a.addr8 {
                *b = (r.next() % 3) as u8;
            }
            a
        };
        let mut sources: Vec<(PfSourceKey, PoolArc<PfSource>)> = Vec::new();
        for _ in 0..300 {
            let af = if r.below(2) == 0 { AF_INET } else { AF_INET6 };
            let (rd, a) = (r.below(2) as u16, addr(&mut r));
            let key = pf_source_key(&pf, &lim, af, rd, &a);
            let n = if af == AF_INET { 3 } else { 6 };
            assert_eq!(key.addr.addr8[..n], a.addr8[..n]);
            assert!(key.addr.addr8[n..].iter().all(|&b| b == 0));
            let want = sources.iter().find(|(k, _)| *k == key).map(|(_, s)| s);
            let got = pf_source_find(&pf, &lim, &key);
            assert_eq!(got.is_some(), want.is_some());
            if let (Some(g), Some(w)) = (got, want) {
                assert!(core::ptr::eq(g, &**w));
                continue;
            }
            let s = PF_SOURCE_PL
                .get_homed(PR_NOWAIT, || {
                    PfSource::new(lim.clone(), key.af, key.rdomain, key.addr)
                })
                .unwrap();
            for (k, o) in &sources {
                assert_eq!(k.order(&s), pf_source_cmp(o, &s));
            }
            assert!(lim.pfsrlim_sources.insert(&mut *pf, s.as_pin()).is_none());
            sources.push((key, s));
        }
        assert!(sources.len() > 50);
        for (k, s) in &sources {
            let p = pf_source_pfr_addr(&pf, s);
            let net = if k.af == AF_INET { 24 } else { 48 };
            assert_eq!((p.pfra_af, p.pfra_net, p.pfra_u), (k.af, net, k.addr));
            assert_eq!((p.pfra_not, p.pfra_weight, p.pfra_ifname[0]), (0, 0, 0));
            lim.pfsrlim_sources.remove(&mut *pf, s);
        }
        drop(sources);
        assert_eq!(PoolArc::count(&lim), 1);
    }

    #[test]
    #[should_panic(expected = "unhandled af")]
    fn a_source_of_another_family_is_a_panic() {
        let _t = testpf::setup();
        let pf = pf_lock();
        pf_source_key(&pf, &sourcelim(1), 7, 0, &PfAddr::zeroed());
    }
}
/* </TESTS> */

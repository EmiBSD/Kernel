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
 * Copyright (c) 2002 - 2018 Henning Brauer <henning@openbsd.org>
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
//! pf's tag and queue-id tables (`pf_ioctl.c`'s `tagname2tag`, `tag2tagname`, `tag_unref` and
//! their `pf_tag*`/`pf_q*` wrappers): a name a rule gives a packet (`tag`, `tagged`) or a queue
//! (`queue`) is a 16-bit id an mbuf, a rule, a state and an IPsec SA carry.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! The table is a list sorted by id; a new name takes the first free id from 1, at most
//! `TAGID_MAX`, so ids are reused after their last reference; the list is walked whole, O(n)
//! a lookup, as the C walks it.
//!
//! ## Deviations
//! - Each table is behind its own mutex ([`PF_TAGS`], [`PF_QIDS`], `IPL_SOFTNET`; decision
//!   59, 5a-D5): the C takes no lock in these functions while its callers hold different ones
//!   (`pfioctl`'s, `pf_free_state`'s, `tdb_free` at `ip_ipsp.c:1133`, PF_KEY at
//!   `pfkeyv2_convert.c:907`), so two of them can race on the list and on `ref`
//!   (docs/OPENBSD_BUGS.md, row 484). One mutex pair per call: at a rule's load and at its
//!   end, and on the packet path only for the first packet of a flow that a `tag` rule takes
//!   (its state takes a reference), never per packet of a state.
//! - A name is the bytes of its array up to the first NUL, or the whole array without one
//!   (the C's `strcmp` would read past an unterminated array); the stored name is `strlcpy`'s
//!   cut, so an unterminated 64-byte name never matches the 63 bytes stored for it, and a
//!   second call takes a second id, as the C's comparison against the cut does.
//!
//! ## Redesign
//! - One table for both copies while two exist (N8.7): `bsd`'s pf, IPsec and PF_KEY call these
//!   functions, so an SA's tag and a rule's are the same id whichever copy made it.
//! - LZ's lists are `queue.h` TAILQs of pool pointers walked under no lock; here each table is
//!   an `OwnedList` of `pf_tag_pl` boxes inside the mutex, sorted by id: the C's
//!   `TAILQ_INSERT_BEFORE` of the first gap and `TAILQ_REMOVE` of the last reference. An
//!   element found by the walk cannot be named across the list's `&mut`, so the insertion
//!   before it and the removal of one that is not first go through a `SecondaryRef` (one
//!   count pair, off the packet path); the first element is popped without one.
//! - The functions take the name as `&[u8; PF_TAG_NAME_SIZE]` and give it back into one: the
//!   C's `char *` of that size.

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::owned::{OwnedEntry, OwnedList, SecondaryRef};
use hal::mem::pool::{BoxPool, PR_NOWAIT};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfvar::PF_TAG_NAME_SIZE;

use crate::net::if_var::AtomicCell;
use crate::net::pf::pfvar::cstr;

/// `TAGID_MAX`: the highest id a table hands out.
pub const TAGID_MAX: u16 = 50000;

/// `struct pf_tagname`: one name of a table, its id and its references.
pub struct PfTagname {
    /// `entries`.
    entries: OwnedEntry<PfTagname>,
    /// `name`, NUL-terminated (`strlcpy`'s cut).
    name: [u8; PF_TAG_NAME_SIZE],
    /// `tag`.
    tag: u16,
    /// `ref`, written under the table's mutex (a relaxed word: the adapter needs `Sync`; its
    /// loads and stores are plain ones).
    refs: AtomicCell<i32>,
}

hal::owned_adapter!(
    /// `entries`: a table's list, sorted by id.
    pub PfTagLink: PfTagname,
    entries,
    |a, b| a.tag.cmp(&b.tag)
);

/// `struct pf_tags`: one table.
pub struct PfTagTable {
    list: OwnedList<PfTagLink>,
}

impl PfTagTable {
    /// `TAILQ_HEAD_INITIALIZER`.
    pub const fn new() -> Self {
        Self {
            list: OwnedList::new(),
        }
    }

    /// `tagname2tag`: the id of `name`, one more reference to it; when it is not there and
    /// `create`, a new entry with the first free id. 0 when it is not there and not `create`,
    /// when every id up to `TAGID_MAX` is taken, or when no item is left.
    pub fn tagname2tag(&mut self, name: &[u8; PF_TAG_NAME_SIZE], create: bool) -> u16 {
        let wanted = cstr(name);
        if let Some(t) = self.list.iter().find(|t| cstr(&t.name) == wanted) {
            t.refs.set(t.refs.get() + 1);
            return t.tag;
        }
        if !create {
            return 0;
        }
        // The first gap in the ids from 1, and the entry it sits before.
        let mut new_tagid: u16 = 1;
        let mut before = SecondaryRef::<PfTagLink>::new();
        for p in self.list.iter() {
            if p.tag != new_tagid {
                before.set(Some(p));
                break;
            }
            new_tagid = p.tag.wrapping_add(1);
        }
        if new_tagid > TAGID_MAX {
            return 0;
        }
        let mut stored = [0u8; PF_TAG_NAME_SIZE];
        strlcpy(&mut stored, name);
        let Some(item) = PF_TAG_PL.get(PR_NOWAIT, || PfTagname {
            entries: OwnedEntry::new(),
            name: stored,
            tag: new_tagid,
            refs: AtomicCell::new(),
        }) else {
            return 0;
        };
        item.refs.set(1);
        match before.get() {
            Some(p) => self.list.insert_before(p, item),
            None => self.list.push(item),
        }
        new_tagid
    }

    /// `tag2tagname`: `tagid`'s name into `p`; `p` untouched when the id is not there.
    pub fn tag2tagname(&self, tagid: u16, p: &mut [u8; PF_TAG_NAME_SIZE]) {
        if let Some(t) = self.list.iter().find(|t| t.tag == tagid) {
            strlcpy(p, &t.name);
        }
    }

    /// `pf_tag_ref`'s walk: one more reference to `tag`, nothing when it is not there.
    pub fn tag_ref(&self, tag: u16) {
        if let Some(t) = self.list.iter().find(|t| t.tag == tag) {
            t.refs.set(t.refs.get() + 1);
        }
    }

    /// `tag_unref`: one reference less to `tag` (0 is no tag), the entry gone at the last.
    pub fn tag_unref(&mut self, tag: u16) {
        if tag == 0 {
            return;
        }
        let first = match self.list.first() {
            Some(f) => f.tag == tag,
            None => return,
        };
        let mut found = SecondaryRef::<PfTagLink>::new();
        for p in self.list.iter() {
            if p.tag == tag {
                p.refs.set(p.refs.get() - 1);
                if p.refs.get() == 0 && !first {
                    found.set(Some(p));
                }
                if p.refs.get() == 0 && first {
                    // Popped below, with no counted reference.
                    drop(self.list.pop());
                }
                break;
            }
        }
        if found.is_some() {
            drop(self.list.take(found));
        }
    }

    /// Entries of ids `1..=n` appended in order, one reference each, named `q<id>`: a full
    /// table in O(n), where `n` calls of `tagname2tag` would walk it O(n^2) (the tests').
    #[cfg(test)]
    fn fill(&mut self, n: u16) {
        for tag in 1..=n {
            let mut name = [0u8; PF_TAG_NAME_SIZE];
            let s = std::format!("q{tag}");
            name[..s.len()].copy_from_slice(s.as_bytes());
            let Some(item) = PF_TAG_PL.get(PR_NOWAIT, || PfTagname {
                entries: OwnedEntry::new(),
                name,
                tag,
                refs: AtomicCell::new(),
            }) else {
                return;
            };
            item.refs.set(1);
            self.list.push(item);
        }
    }

    /// The entries as `(id, references)`, in the list's order (the tests').
    #[cfg(test)]
    fn ids(&self) -> std::vec::Vec<(u16, i32)> {
        self.list.iter().map(|t| (t.tag, t.refs.get())).collect()
    }
}

impl Default for PfTagTable {
    fn default() -> Self {
        Self::new()
    }
}

/// `pf_tag_pl`: the tables' entries (`"pftag"`, `IPL_SOFTNET`).
static PF_TAG_PL: BoxPool<PfTagname> = BoxPool::new();

/// `pf_tags`: the packet tags (D5: behind its own mutex).
pub static PF_TAGS: Mutexed<PfTagTable> = Mutexed::new(IPL_SOFTNET, PfTagTable::new());

/// `pf_qids`: the queue ids (D5: behind its own mutex).
pub static PF_QIDS: Mutexed<PfTagTable> = Mutexed::new(IPL_SOFTNET, PfTagTable::new());

/// `pfattach`'s `pool_init(&pf_tag_pl, ..., IPL_SOFTNET, 0, "pftag", NULL)`. A second call
/// (a test's) leaves the pool as it is.
pub fn pf_tag_init() -> Result<(), Errno> {
    match PF_TAG_PL.init(IPL_SOFTNET, 0, "pftag") {
        Ok(()) | Err(Errno::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

fn tags() -> MutexedGuard<'static, PfTagTable> {
    PF_TAGS.lock()
}

fn qids() -> MutexedGuard<'static, PfTagTable> {
    PF_QIDS.lock()
}

/// `pf_tagname2tag`.
pub fn pf_tagname2tag(tagname: &[u8; PF_TAG_NAME_SIZE], create: bool) -> u16 {
    tags().tagname2tag(tagname, create)
}

/// `pf_tag2tagname`.
pub fn pf_tag2tagname(tagid: u16, p: &mut [u8; PF_TAG_NAME_SIZE]) {
    tags().tag2tagname(tagid, p);
}

/// `pf_tag_ref`.
pub fn pf_tag_ref(tag: u16) {
    tags().tag_ref(tag);
}

/// `pf_tag_unref`.
pub fn pf_tag_unref(tag: u16) {
    tags().tag_unref(tag);
}

/// `pf_qname2qid`.
pub fn pf_qname2qid(qname: &[u8; PF_TAG_NAME_SIZE], create: bool) -> u16 {
    qids().tagname2tag(qname, create)
}

/// `pf_qid2qname`.
pub fn pf_qid2qname(qid: u16, p: &mut [u8; PF_TAG_NAME_SIZE]) {
    qids().tag2tagname(qid, p);
}

/// `pf_qid_unref`.
pub fn pf_qid_unref(qid: u16) {
    qids().tag_unref(qid);
}

/// The two tables forgotten, their entries never given back (testing.md's reset rule: a
/// later test must not free into, or find, an earlier test's items).
#[cfg(any(test, feature = "doubles"))]
pub fn pf_tag_test_reset() {
    for t in [&PF_TAGS, &PF_QIDS] {
        let mut g = t.lock();
        core::mem::forget(core::mem::take(&mut g.list));
    }
}

/// The tag tests' fixture, for every test that makes tags (an SA's too): the pool made, the
/// tables empty, under the tests' turn. Every test that takes more than one of the tests' locks
/// takes them in one order: the clock's, the wheel's, the tags', pf's, the memory's, IPsec's.
#[cfg(test)]
pub(crate) fn pf_tag_test_setup() -> std::sync::MutexGuard<'static, ()> {
    /// The tables are process globals: the tests take turns.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    crate::testutil::install();
    pf_tag_init().unwrap();
    pf_tag_test_reset();
    turn
}

/// The references of the tag `tagid`, for the tests of what takes and gives them back.
#[cfg(test)]
pub(crate) fn pf_tag_refs(tagid: u16) -> i32 {
    let ids = tags().ids();
    ids.iter().find(|t| t.0 == tagid).map_or(0, |t| t.1)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::pf_tag_test_setup as setup;
    use super::*;

    fn name(s: &str) -> [u8; PF_TAG_NAME_SIZE] {
        let mut n = [0u8; PF_TAG_NAME_SIZE];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    #[test]
    fn the_first_free_slot_is_reused() {
        let _g = setup();
        assert_eq!(pf_tagname2tag(&name("a"), true), 1);
        assert_eq!(pf_tagname2tag(&name("b"), true), 2);
        assert_eq!(pf_tagname2tag(&name("c"), true), 3);
        pf_tag_unref(2);
        assert_eq!(tags().ids(), vec![(1, 1), (3, 1)]);
        // The gap at 2 is taken before the tail, and the list stays sorted.
        assert_eq!(pf_tagname2tag(&name("d"), true), 2);
        assert_eq!(tags().ids(), vec![(1, 1), (2, 1), (3, 1)]);
        // The first entry gone, its id is the next one handed out.
        pf_tag_unref(1);
        assert_eq!(pf_tagname2tag(&name("e"), true), 1);
        let mut out = name("");
        pf_tag2tagname(1, &mut out);
        assert_eq!(out, name("e"));
    }

    #[test]
    fn a_name_found_takes_a_reference_and_unref_to_zero_frees() {
        let _g = setup();
        assert_eq!(
            pf_tagname2tag(&name("web"), false),
            0,
            "not there, not created"
        );
        assert_eq!(pf_tagname2tag(&name("web"), true), 1);
        assert_eq!(pf_tagname2tag(&name("web"), false), 1);
        pf_tag_ref(1);
        assert_eq!(tags().ids(), vec![(1, 3)]);
        pf_tag_ref(7); // not there: nothing
        pf_tag_unref(0); // no tag: nothing
        pf_tag_unref(1);
        pf_tag_unref(1);
        assert_eq!(tags().ids(), vec![(1, 1)]);
        let before = PF_TAG_PL.nout();
        pf_tag_unref(1);
        assert_eq!(tags().ids(), vec![]);
        assert_eq!(
            PF_TAG_PL.nout(),
            before - 1,
            "the item went back to its pool"
        );
        let mut out = name("untouched");
        pf_tag2tagname(1, &mut out);
        assert_eq!(out, name("untouched"));
    }

    #[test]
    fn the_ids_stop_at_tagid_max() {
        let _g = setup();
        // All but the last id, in O(n); the boundary through the public functions.
        qids().fill(TAGID_MAX - 1);
        assert_eq!(qids().ids().len(), usize::from(TAGID_MAX - 1));
        assert_eq!(pf_qname2qid(&name("q7"), false), 7);
        assert_eq!(pf_qname2qid(&name("last"), true), TAGID_MAX);
        assert_eq!(pf_qname2qid(&name("one-too-many"), true), 0);
        assert_eq!(pf_qname2qid(&name("one-too-many"), false), 0);
        pf_qid_unref(TAGID_MAX);
        assert_eq!(pf_qname2qid(&name("fits"), true), TAGID_MAX);
        // The packet tags are another table.
        assert_eq!(pf_tagname2tag(&name("q1"), true), 1);
        let mut out = name("");
        pf_qid2qname(TAGID_MAX, &mut out);
        assert_eq!(out, name("fits"));
        pf_tag_test_reset();
    }

    #[test]
    fn a_name_is_cut_as_strlcpy_cuts_it() {
        let _g = setup();
        let long = [b'x'; PF_TAG_NAME_SIZE];
        assert_eq!(pf_tagname2tag(&long, true), 1);
        let mut out = name("");
        pf_tag2tagname(1, &mut out);
        assert_eq!(&out[..PF_TAG_NAME_SIZE - 1], &long[..PF_TAG_NAME_SIZE - 1]);
        assert_eq!(out[PF_TAG_NAME_SIZE - 1], 0);
        // The full 64 bytes never equal the 63 stored: a second id, as the C's strcmp.
        assert_eq!(pf_tagname2tag(&long, true), 2);
        // The cut name itself finds the first.
        assert_eq!(pf_tagname2tag(&out, false), 1);
    }

    #[test]
    fn two_threads() {
        let _g = setup();
        let names: Vec<[u8; PF_TAG_NAME_SIZE]> =
            (0..8).map(|i| name(&std::format!("t{i}"))).collect();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    for _ in 0..200 {
                        for n in &names {
                            let id = pf_tagname2tag(n, true);
                            assert_ne!(id, 0);
                            pf_tag_unref(id);
                        }
                    }
                });
            }
        });
        assert_eq!(tags().ids(), vec![], "every reference given back");
    }
}
/* </TESTS> */

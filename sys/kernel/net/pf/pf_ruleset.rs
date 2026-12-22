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
 * Copyright (c) 2002,2003 Henning Brauer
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
//! pf's anchors: the tree of named rulesets `pf(4)` evaluates (`anchor "a/b"`), for the
//! kernel's pf.
//!
//! Upstream: sys/net/pf_ruleset.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ruleset.rs@e8249449d905
//!
//! An anchor is a counted item of `PF_ANCHOR_PL`, on the global tree `PF_ANCHORS` by path and
//! on its parent's `children`, all under `PF_LOCK`. Its ruleset is a member of it, so a
//! ruleset is named by its anchor's handle, [`PfAnchorRef`]; the main ruleset is the ruleset
//! of `PF_MAIN_ANCHOR`, which is on no tree. An anchor stays on the trees while anchor rules
//! call it (`refcnt`), its ruleset has tables, rules or an open transaction, or it has
//! children; [`pf_remove_if_empty_ruleset`] takes off what became empty, climbing to the
//! parents. Whoever holds a handle keeps the memory (the C's `pf_anchor_take` and
//! `pf_anchor_rele` are the handle's clone and drop).
//!
//! Names and paths are C strings: a function takes bytes and reads them to their first NUL, or
//! to their end when there is none.
//!
//! `pf_anchor_setup` and `pf_anchor_copyout` are N8.5c's and `pf_remove_anchor` is N8.5e's,
//! which add them here; until N8.7 `bsd`'s run.
//!
//! ## Redesign
//! - The two trees share one parked reference, the one the C's `refcnt_init` counts for them.
//! - `pf_init_ruleset(ruleset)`: an anchor's own ruleset is made with it (`PfRuleset::new`);
//!   what is left is `pfattach`'s call for the main ruleset, [`pf_init_ruleset`], which makes
//!   `PF_MAIN_ANCHOR`.
//! - `pf_find_ruleset`, `pf_get_leaf_ruleset` and `pf_find_or_create_ruleset` answer a handle
//!   where the C answers a pointer into the anchor: one count pair, on ioctl paths only. A
//!   lent anchor could not be used across the `&mut PfWrite` its caller changes it with.
//!   [`pf_find_anchor`] lends.
//! - `pf_find_anchor` compares the path itself; the C copies it into a `malloc`ed key and
//!   answers "not found" when that allocation fails.
//! - `pf_get_leaf_ruleset` cuts the path by slices; the C writes NULs over its slashes and puts
//!   them back. `pf_find_or_create_ruleset` therefore needs no copy of its path, and has no
//!   allocation of its own to fail.
//! - `pf_create_anchor`'s parent is `None` for the main ruleset, as the C's
//!   `ruleset->anchor` is NULL there.
//! - An anchor holds its parent's handle while it is on the trees, and
//!   `pf_remove_if_empty_ruleset` takes it out with the anchor: one kept past its removal (a
//!   transaction's, a rule's) names no parent, where the C's pointer dangles once the parent
//!   is freed, and its last handle frees it alone. The C reads `parent` of anchors on the
//!   trees only (pf_ruleset.c:301, pf_ioctl.c:3147, :3179).
//!
//! ## Deviations
//! - `PF_MAIN_ANCHOR` is an item of `PF_ANCHOR_PL` where the C's is a static: the pool's
//!   `nout`, which `DIOCGETLIMIT`'s caller and `vmstat -m` see, counts one more than the C's,
//!   and the hard limit of `PF_LIMIT_ANCHORS` leaves one anchor less. N8.5h, which wires the
//!   limits, answers for it before N8.7's flip.
//! - `pf_find_or_create_ruleset` keeps the anchors it made before the component that failed,
//!   as the C does (`docs/OPENBSD_BUGS.md`).

use core::fmt;

use hal::mem::pool::{PR_LIMITFAIL, PR_WAITOK, PoolArc};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslimits::PATH_MAX;
use sysdefs::net::pfvar::{PF_ANCHOR_MAXPATH, PF_ANCHOR_NAME_SIZE};

use crate::base::log::LOG_NOTICE;
use crate::base::prf::Str;
use crate::net::pf::pfvar::{
    PF_ANCHOR_PL, PF_ANCHORS, PF_MAIN_ANCHOR, PF_STATUS, PfAnchor, PfAnchorRef, cstr,
};
use crate::net::pf::pfvar_priv::PfWrite;

/// `DPFPRINTF(n, ...)`: one line of `log(9)` at level `n` when `pf_status.debug` asks for it.
pub(super) fn dpfprintf(n: i32, args: fmt::Arguments<'_>) {
    if i64::from(PF_STATUS.debug.get()) >= i64::from(n) {
        hal::prf::log(n, format_args!("pf: {args}\n"));
    }
}

/// `pf_main_ruleset`: the anchor whose ruleset is the main one; `None` before `pfattach`.
pub fn pf_main_ruleset() -> Option<&'static PfAnchorRef> {
    PF_MAIN_ANCHOR.get()
}

/// Whether `a` is the main ruleset's anchor.
fn is_main(a: &PfAnchorRef) -> bool {
    pf_main_ruleset().is_some_and(|m| PoolArc::ptr_eq(m, a))
}

/// `path` after its leading slashes.
fn skip_slashes(path: &[u8]) -> &[u8] {
    let n = path.iter().take_while(|&&b| b == b'/').count();
    &path[n..]
}

/// What `strlcpy` into a `MAXPATHLEN` buffer keeps of `path`.
fn cut(path: &[u8]) -> &[u8] {
    let path = cstr(path);
    &path[..path.len().min(PATH_MAX - 1)]
}

/// `pfattach`'s `pf_init_ruleset(&pf_main_ruleset)`: the main anchor, of empty name and path,
/// with its empty ruleset, once. May sleep; `ENOMEM` only when the pool was never made.
pub fn pf_init_ruleset() -> Result<(), Errno> {
    if PF_MAIN_ANCHOR.get().is_some() {
        return Ok(());
    }
    let main = PF_ANCHOR_PL
        .get_homed(PR_WAITOK, || {
            PfAnchor::new(None, [0; PF_ANCHOR_NAME_SIZE], [0; PATH_MAX])
        })
        .ok_or(Errno::ENOMEM)?;
    // One caller, at boot: a value set since is another's main anchor, and ours goes.
    drop(PF_MAIN_ANCHOR.set(main));
    Ok(())
}

/// `pf_find_anchor`: the anchor at `path`, lent under `PF_LOCK`.
pub fn pf_find_anchor<'a>(w: &'a PfWrite, path: &[u8]) -> Option<&'a PfAnchor> {
    let path = cut(path);
    PF_ANCHORS.find_by(&**w, |a| path.cmp(cstr(&a.path)))
}

/// `pf_find_ruleset`: the anchor whose ruleset `path` names, leading slashes skipped; the main
/// one for an empty path.
pub fn pf_find_ruleset(w: &PfWrite, path: &[u8]) -> Option<PfAnchorRef> {
    let path = skip_slashes(cstr(path));
    if path.is_empty() {
        return pf_main_ruleset().cloned();
    }
    // Every anchor of the tree is an item of `PF_ANCHOR_PL`, which is recorded.
    PoolArc::from_ref(pf_find_anchor(w, path)?)
}

/// `pf_get_leaf_ruleset`: the ruleset of the longest prefix of `path` that exists, and the
/// rest of the path, which starts at the slash after that prefix. When no component exists it
/// is the main ruleset and `path` whole, its leading slashes too; when the path exists whole,
/// its ruleset and the path without them. `None` only before `pfattach`.
pub fn pf_get_leaf_ruleset<'p>(w: &PfWrite, path: &'p [u8]) -> Option<(PfAnchorRef, &'p [u8])> {
    let path = cstr(path);
    let p = skip_slashes(path);
    if let Some(rs) = pf_find_ruleset(w, p) {
        return Some((rs, p));
    }
    let mut end = p.len();
    while let Some(slash) = p[..end].iter().rposition(|&b| b == b'/') {
        end = slash;
        if let Some(rs) = pf_find_ruleset(w, &p[..end]) {
            return Some((rs, &p[end..]));
        }
    }
    Some((pf_main_ruleset()?.clone(), path))
}

/// `pf_create_anchor`: a new anchor `aname` under `parent` (`None`: at the top), its ruleset
/// empty, on both trees. `None` for an empty name, a name of `PF_ANCHOR_NAME_SIZE` bytes or
/// more, a parent whose path leaves no room, no item, or an anchor of that path already
/// there. May sleep with `PF_LOCK` held, as the C.
pub fn pf_create_anchor(
    w: &mut PfWrite,
    parent: Option<&PfAnchorRef>,
    aname: &[u8],
) -> Option<PfAnchorRef> {
    let aname = cstr(aname);
    let above = parent.map_or(&[][..], |p| cstr(&p.path));
    if aname.is_empty() || aname.len() >= PF_ANCHOR_NAME_SIZE || above.len() >= PF_ANCHOR_MAXPATH {
        return None;
    }
    let anchor = PF_ANCHOR_PL.get_homed(PR_WAITOK | PR_LIMITFAIL, || {
        let mut name = [0; PF_ANCHOR_NAME_SIZE];
        name[..aname.len()].copy_from_slice(aname);
        // The parent's path, a slash and the name fit with a NUL: the two tests above
        // (`PF_ANCHOR_MAXPATH` is `MAXPATHLEN - PF_ANCHOR_NAME_SIZE - 1`).
        let mut path = [0; PATH_MAX];
        let mut at = 0;
        if parent.is_some() {
            path[..above.len()].copy_from_slice(above);
            path[above.len()] = b'/';
            at = above.len() + 1;
        }
        path[at..at + aname.len()].copy_from_slice(aname);
        PfAnchor::new(parent.cloned(), name, path)
    })?;

    if let Some((_, dup)) = PF_ANCHORS.insert(&mut **w, anchor.as_pin()) {
        collides("global", &anchor, dup);
        return None;
    }
    if let Some(parent) = parent {
        let dup = parent.children.insert(&mut **w, anchor.as_pin());
        if let Some((_, dup)) = dup {
            collides("parent", &anchor, dup);
            PF_ANCHORS.remove(&mut **w, &anchor);
            return None;
        }
    }
    // The trees' reference; the caller's is its own.
    PoolArc::park(&anchor);
    Some(anchor)
}

/// The line `pf_create_anchor` logs when `tree` has an anchor of `new`'s path.
fn collides(tree: &str, new: &PfAnchor, dup: &PfAnchor) {
    dpfprintf(
        LOG_NOTICE,
        format_args!(
            "pf_create_anchor: RB_INSERT to {tree} '{}' '{}' collides with '{}' '{}'",
            Str(&new.path),
            Str(&new.name),
            Str(&dup.path),
            Str(&dup.name),
        ),
    );
}

/// `pf_find_or_create_ruleset`: the ruleset at `path`, with every anchor of the path that did
/// not exist made, from the top down; the main one for an empty path. `None` when a component
/// cannot be made ([`pf_create_anchor`]): the anchors made before it stay, as in the C.
pub fn pf_find_or_create_ruleset(w: &mut PfWrite, path: &[u8]) -> Option<PfAnchorRef> {
    let path = cut(skip_slashes(cstr(path)));
    if let Some(rs) = pf_find_ruleset(w, path) {
        return Some(rs);
    }
    let (leaf, rest) = pf_get_leaf_ruleset(w, path)?;
    let mut parent = (!is_main(&leaf)).then_some(leaf);
    let mut rest = skip_slashes(rest);
    while !rest.is_empty() {
        let mut parts = rest.splitn(2, |&b| b == b'/');
        let name = parts.next().unwrap_or_default();
        parent = Some(pf_create_anchor(w, parent.as_ref(), name)?);
        // Nothing after the last component, nor after a slash that ends the path.
        rest = parts.next().unwrap_or_default();
    }
    parent
}

/// `pf_remove_if_empty_ruleset`: takes the anchor off the trees when nothing uses its
/// ruleset, then its parent when that left it unused, and so on up. The main ruleset stays.
pub fn pf_remove_if_empty_ruleset(w: &mut PfWrite, mut rs: PfAnchorRef) {
    while !is_main(&rs) && !pf_anchor_in_use(w, &rs) {
        PF_ANCHORS.remove(&mut **w, &rs);
        // The trees' reference: never the last, `rs` is held.
        drop(PoolArc::drop_parked(&*rs));
        let Some(parent) = rs.parent.get_mut(&mut **w).take() else {
            return;
        };
        parent.children.remove(&mut **w, &rs);
        rs = parent;
    }
}

/// Whether something keeps `rs` on the trees: its children, the rules that call it, its
/// tables, an open transaction, or its rules.
fn pf_anchor_in_use(w: &PfWrite, rs: &PfAnchor) -> bool {
    let w = &**w;
    let rules = rs.ruleset.rules.get(w);
    !rs.children.is_empty(w)
        || rs.run.get(w).refcnt.get() > 0
        || rules.tables.get() > 0
        || rules.topen.get() != 0
        || rs.ruleset.queues.iter().any(|q| !q.is_empty(w))
        || rules.inactive.open.get() != 0
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_ruleset.rs (`find_or_create_builds_the_chain`,
    // `leaf_ruleset_of_a_partial_path`, `remove_if_empty_climbs_to_the_root`,
    // `transaction_reference_outlives_removal`), and the bounds, the collision's line and the
    // climb's stack. `anchor_setup_and_copyout` is N8.5c's, with its functions.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::*;
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf;

    /// The pf tests' turn, the main anchor made; every test leaves the trees empty.
    fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        pf_init_ruleset().unwrap();
        assert!(PF_ANCHORS.is_empty(&*pf_lock()), "an earlier test's");
        turn
    }

    fn main() -> &'static PfAnchorRef {
        pf_main_ruleset().unwrap()
    }

    /// Every anchor off the trees, the leaves first.
    fn clear(w: &mut PfWrite) {
        loop {
            let leaf = PF_ANCHORS
                .iter(&**w)
                .find(|a| a.children.is_empty(&**w))
                .and_then(PoolArc::from_ref);
            let Some(leaf) = leaf else { break };
            pf_remove_if_empty_ruleset(w, leaf);
        }
        assert!(PF_ANCHORS.is_empty(&**w));
    }

    /// The parent of `a`.
    fn parent(w: &PfWrite, a: &PfAnchor) -> Option<PfAnchorRef> {
        a.parent.get(&**w).clone()
    }

    fn paths(w: &PfWrite) -> Vec<Vec<u8>> {
        PF_ANCHORS
            .iter(&**w)
            .map(|a| cstr(&a.path).to_vec())
            .collect()
    }

    #[test]
    fn find_or_create_builds_the_chain() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;

        let rs = pf_find_or_create_ruleset(w, b"").unwrap();
        assert!(PoolArc::ptr_eq(&rs, main()));
        assert!(PoolArc::ptr_eq(
            &pf_find_ruleset(w, b"///").unwrap(),
            main()
        ));

        let c = pf_find_or_create_ruleset(w, b"a/b/c\0junk").unwrap();
        assert_eq!((cstr(&c.path), cstr(&c.name)), (&b"a/b/c"[..], &b"c"[..]));
        let held_b = parent(w, &c).unwrap();
        let b = &held_b;
        assert_eq!((cstr(&b.path), cstr(&b.name)), (&b"a/b"[..], &b"b"[..]));
        let held_a = parent(w, b).unwrap();
        let a = &held_a;
        assert_eq!(cstr(&a.path), b"a");
        assert!(parent(w, a).is_none(), "the main ruleset is no parent");
        assert_eq!(PoolArc::count(&c), 2, "the trees' and the test's");

        // Found again, with or without leading slashes; the intermediate ones exist too.
        for p in [&b"a/b/c"[..], b"//a/b/c", b"/a/b/c\0"] {
            assert!(PoolArc::ptr_eq(&pf_find_ruleset(w, p).unwrap(), &c));
            assert!(PoolArc::ptr_eq(
                &pf_find_or_create_ruleset(w, p).unwrap(),
                &c
            ));
        }
        assert!(PoolArc::ptr_eq(&pf_find_ruleset(w, b"a/b").unwrap(), b));
        assert!(core::ptr::eq(pf_find_anchor(w, b"a").unwrap(), &**a));
        assert!(pf_find_ruleset(w, b"a/x").is_none());
        assert!(pf_find_anchor(w, b"b").is_none());
        assert_eq!(paths(w), [&b"a"[..], b"a/b", b"a/b/c"]);
        assert!(core::ptr::eq(a.children.min(&**w).unwrap(), &**b));
        assert!(core::ptr::eq(b.children.min(&**w).unwrap(), &*c));

        // A sibling shares the existing prefix; the slashes before what is made are skipped,
        // and one that ends the path adds nothing.
        let d = pf_find_or_create_ruleset(w, b"a/d").unwrap();
        assert!(PoolArc::ptr_eq(&parent(w, &d).unwrap(), a));
        let e = pf_find_or_create_ruleset(w, b"a//e/").unwrap();
        assert_eq!(cstr(&e.path), b"a/e");
        assert!(PoolArc::ptr_eq(
            &pf_find_or_create_ruleset(w, b"a/").unwrap(),
            a
        ));
        assert_eq!(PF_ANCHOR_PL.nout(), nout + 5);
        drop((c, d, e, held_b, held_a));
        clear(w);
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }

    /// The names and paths the C refuses, and what a refusal leaves behind.
    #[test]
    fn names_and_paths_are_bounded() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        assert!(pf_create_anchor(w, None, b"").is_none());
        assert!(pf_create_anchor(w, None, b"\0x").is_none());
        assert!(pf_create_anchor(w, None, &[b'n'; PF_ANCHOR_NAME_SIZE]).is_none());
        assert!(PF_ANCHORS.is_empty(&**w));
        let longest = pf_create_anchor(w, None, &[b'n'; PF_ANCHOR_NAME_SIZE - 1]).unwrap();
        assert_eq!(cstr(&longest.name).len(), PF_ANCHOR_NAME_SIZE - 1);
        pf_remove_if_empty_ruleset(w, longest);

        // An empty component is refused; the one made before it stays, as in the C.
        assert!(pf_find_or_create_ruleset(w, b"x//y").is_none());
        assert_eq!(paths(w), [b"x"]);
        clear(w);

        // The parent's path must stay under PF_ANCHOR_MAXPATH: 959 bytes of "x/x/.../x" are
        // the longest here, and one more level is refused with its parents left.
        let mut path = b"x/".repeat(480);
        path.extend_from_slice(b"end");
        assert!(pf_find_or_create_ruleset(w, &path).is_none());
        assert_eq!(PF_ANCHORS.iter(&**w).count(), 480);
        let leaf = PF_ANCHORS
            .iter(&**w)
            .map(|a| cstr(&a.path).len())
            .max()
            .unwrap();
        assert_eq!(leaf, PF_ANCHOR_MAXPATH);
        clear(w);

        // A path longer than MAXPATHLEN is cut, with or without a NUL, and never read past.
        let long = [b'l'; 2 * PATH_MAX];
        assert!(pf_find_anchor(w, &long).is_none());
        assert!(pf_find_or_create_ruleset(w, &long).is_none());
        assert!(PF_ANCHORS.is_empty(&**w));
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }

    #[test]
    fn a_second_anchor_of_a_path_collides() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        let mut w = pf_lock();
        let w = &mut w;
        let ab = pf_find_or_create_ruleset(w, b"col/b").unwrap();
        let col = parent(w, &ab);
        assert!(pf_create_anchor(w, col.as_ref(), b"b").is_none());
        drop(col);
        PF_STATUS.debug.set(debug);
        let line = "<5>pf: pf_create_anchor: RB_INSERT to global 'col/b' 'b' collides with \
                    'col/b' 'b'\n";
        assert_eq!(crate::testutil::printf_count_here(line), 1, "{line}");
        assert_eq!(paths(w), [&b"col"[..], b"col/b"]);
        assert_eq!(PF_ANCHOR_PL.nout(), nout + 2);
        pf_remove_if_empty_ruleset(w, ab);
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }

    #[test]
    fn leaf_ruleset_of_a_partial_path() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let ab = pf_find_or_create_ruleset(w, b"a/b").unwrap();
        let a = parent(w, &ab).unwrap();
        for (path, rs, rest) in [
            (&b"a/b/x/y"[..], &ab, &b"/x/y"[..]),
            (b"a/b/x/y\0/z", &ab, b"/x/y"),
            (b"//a/b/", &ab, b"/"),
            (b"a/b//x", &ab, b"//x"),
            (b"//a/b", &ab, b"a/b"),
            (b"a/q", &a, b"/q"),
            (b"q/r", main(), b"q/r"),
            (b"//q/r", main(), b"//q/r"),
            (b"//", main(), b""),
        ] {
            let (got, left) = pf_get_leaf_ruleset(w, path).unwrap();
            let shown = std::string::String::from_utf8_lossy(path);
            assert!(PoolArc::ptr_eq(&got, rs), "{shown}");
            assert_eq!(left, rest, "{shown}");
        }
        pf_remove_if_empty_ruleset(w, ab);
        assert!(PF_ANCHORS.is_empty(&**w));
    }

    /// Everything that keeps an anchor on the trees, one at a time, then the climb.
    #[test]
    fn remove_if_empty_climbs_to_the_root() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        let c = pf_find_or_create_ruleset(w, b"a/b/c").unwrap();
        let b = parent(w, &c).unwrap();

        // Its child keeps b; then the rules that call it, once c is gone.
        pf_remove_if_empty_ruleset(w, b.clone());
        assert_eq!(paths(w).len(), 3);
        b.run.get_mut(&mut **w).refcnt.set(1);
        pf_remove_if_empty_ruleset(w, c);
        assert_eq!(paths(w), [&b"a"[..], b"a/b"]);
        assert!(b.children.is_empty(&**w));
        b.run.get_mut(&mut **w).refcnt.set(0);

        type Hold = fn(&crate::net::pf::pfvar::PfRulesetRules, i32);
        let holds: [Hold; 3] = [
            |r, v| r.tables.set(v),
            |r, v| r.topen.set(v),
            |r, v| r.inactive.open.set(v),
        ];
        for hold in holds {
            hold(b.ruleset.rules.get(&**w), 1);
            pf_remove_if_empty_ruleset(w, b.clone());
            assert!(pf_find_anchor(w, b"a/b").is_some());
            hold(b.ruleset.rules.get(&**w), 0);
        }
        for q in &b.ruleset.queues {
            let r = testpf::rule();
            crate::net::pf::pfvar::pf_rule_link(w, q, &r);
            pf_remove_if_empty_ruleset(w, b.clone());
            assert!(pf_find_anchor(w, b"a/b").is_some());
            drop(crate::net::pf::pfvar::pf_rule_unlink(w, q, &r));
        }

        pf_remove_if_empty_ruleset(w, b);
        assert!(PF_ANCHORS.is_empty(&**w));
        assert_eq!(PF_ANCHOR_PL.nout(), nout);

        // The main ruleset is never removed.
        let held = PoolArc::count(main());
        pf_remove_if_empty_ruleset(w, main().clone());
        assert_eq!(PoolArc::count(main()), held);
        assert!(pf_find_ruleset(w, b"/").is_some());
    }

    #[test]
    fn a_held_anchor_outlives_its_removal() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        let t = pf_find_or_create_ruleset(w, b"p/t").unwrap();
        // A transaction holds the anchor (`pf_anchor_take`): removal takes it off the trees,
        // the last handle frees it.
        pf_remove_if_empty_ruleset(w, t.clone());
        assert!(pf_find_anchor(w, b"p/t").is_none());
        // Its parent is gone too, and it names none.
        assert_eq!((PoolArc::count(&t), PF_ANCHOR_PL.nout()), (1, nout + 1));
        assert!(parent(w, &t).is_none());
        // An anchor of the same path is another one.
        let again = pf_find_or_create_ruleset(w, b"p/t").unwrap();
        assert!(!PoolArc::ptr_eq(&t, &again));
        drop(t);
        pf_remove_if_empty_ruleset(w, again);
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }

    /// The deepest path pf accepts goes on a stack of the kernel's size, with a handle of its
    /// leaf dropped after the climb, as `pf_rm_rule` drops its rule's: an anchor off the trees
    /// holds no parent. Were the parents kept, that drop would free 480 anchors nested, some
    /// 23 KB of frames, and end this test's process.
    #[test]
    fn the_deepest_chain_is_removed_without_recursion() {
        /// What is above the calls on the stack: `std` gives 28 KB for the 16 asked.
        const ABOVE: usize = 10 * 1024;
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let leaf = {
            let mut w = pf_lock();
            pf_find_or_create_ruleset(&mut w, &b"x/".repeat(480)).unwrap()
        };
        assert_eq!(PF_ANCHOR_PL.nout(), nout + 480);
        std::thread::Builder::new()
            .stack_size(16 * 1024)
            .spawn(move || {
                let above = core::hint::black_box([0u8; ABOVE]);
                pf_remove_if_empty_ruleset(&mut pf_lock(), leaf.clone());
                assert_eq!(PF_ANCHOR_PL.nout(), nout + 1);
                drop(leaf);
                core::hint::black_box(&above);
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }
}
/* </TESTS> */

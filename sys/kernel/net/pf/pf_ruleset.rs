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
//! A rule calls an anchor by name, absolute (`/a/b`), or relative to its own ruleset (`b`,
//! `../c`), all the anchors under it when the name ends in `/*`: [`pf_anchor_setup`] finds or
//! makes the anchor and counts the call, [`pf_anchor_copyout`] gives the name back, and
//! [`pf_remove_anchor`] is the call's end.
//!
//! Each call ends exactly once. A rule that took one gives it up in `pf_rm_rule` alone (N8.5e's
//! run 2), when it is off its queue and its last state and source node are gone, as the C's
//! (`pf_ioctl.c:384-410`). A rule lives here to its last handle, and dropping a handle, the
//! last one too, ends no call: a rule dropped without its `pf_rm_rule` leaves `refcnt` raised,
//! and the anchor on the trees for ever. A call no rule has taken yet (`DIOCADDRULE` or
//! `DIOCCHANGERULE` failing before the rule is made) is ended by whoever holds the
//! [`PfAnchorCall`]. The rule keeps its handle of the anchor after the end, so the anchor's
//! item can outlive the call, off the trees; ending the call twice would take another rule's.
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
//! - `pf_anchor_setup` answers a [`PfAnchorCall`], the three members the C writes into its
//!   rule: a kernel rule is made whole, with its anchor in it. It cuts the name and the
//!   ruleset's path by slices, and allocates only the join of a relative name with a path; the
//!   C copies every name into a `MAXPATHLEN` buffer.
//! - `pf_anchor_copyout` appends where it left off, on slices of the two paths, where the C
//!   copies one of them and measures its result again at every `../`; it has no allocation to
//!   fail.
//! - `pf_remove_anchor` lends the rule's handle and leaves it in the rule, whose drop gives it
//!   back: its one caller frees the rule next (`pf_ioctl.c:410`).
//!
//! ## Deviations
//! - `pf_remove_anchor` of a rule without an anchor does nothing in the C; here the caller has
//!   one or does not call.
//! - `anchor_relative` is 8 bits and wraps, as the C's: a name with 255 or more `../` is given
//!   back as another, or not at all (`docs/OPENBSD_BUGS.md`).
//! - `PF_MAIN_ANCHOR` is an item of `PF_ANCHOR_PL` where the C's is a static. The limit of
//!   `PF_LIMIT_ANCHORS` (`pfctl -s memory`, `set limit anchors`) leaves it out, so it lets as
//!   many anchors be as the C's; `vmstat -m`'s `pfanchor` shows it: one more item in use, and
//!   a hard limit one higher.
//! - `pf_remove_if_empty_ruleset` of an anchor that is off the trees does nothing. The end of a
//!   rule's call of an anchor under the rule's own ruleset can take that ruleset away while
//!   `DIOCCHANGERULE` still holds it, and it goes on to call this; the C has freed it by then
//!   (`docs/OPENBSD_BUGS.md` 657).
//! - `pf_find_or_create_ruleset` keeps the anchors it made before the component that failed,
//!   as the C does (`docs/OPENBSD_BUGS.md`).

use core::fmt;

use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArray};
use hal::mem::pool::{PR_LIMITFAIL, PR_WAITOK, PoolArc};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslimits::PATH_MAX;
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::net::pfvar::{PF_ANCHOR_MAXPATH, PF_ANCHOR_NAME_SIZE};

use crate::base::prf::Str;
use crate::net::pf::pfvar::{
    M_PF, PF_ANCHOR_PL, PF_ANCHORS, PF_MAIN_ANCHOR, PF_STATUS, PfAnchor, PfAnchorRef, PfRule, cstr,
};
use crate::net::pf::pfvar_priv::PfWrite;

/// How a rule calls an anchor: what [`pf_anchor_setup`] puts in a rule.
#[must_use = "the call is counted: a rule takes it, or `pf_remove_anchor` ends it"]
pub struct PfAnchorCall {
    /// `anchor`: `None` for a rule that calls none.
    pub anchor: Option<PfAnchorRef>,
    /// `anchor_relative`: 0 for an absolute name, or 1 and one more for each `../` of it.
    pub relative: u8,
    /// `anchor_wildcard`: 1 for a name that ends in `/*`.
    pub wildcard: u8,
}

/// `DPFPRINTF(n, ...)`: one line of `log(9)` at level `n` when `pf_status.debug` asks for it.
pub(crate) fn dpfprintf(n: i32, args: fmt::Arguments<'_>) {
    if i64::from(PF_STATUS.debug.get()) >= i64::from(n) {
        hal::prf::log(n, format_args!("pf: {args}\n"));
    }
}

/// `pf_main_ruleset`: the anchor whose ruleset is the main one; `None` before `pfattach`.
pub fn pf_main_ruleset() -> Option<&'static PfAnchorRef> {
    PF_MAIN_ANCHOR.get()
}

/// Whether `a` is the main ruleset's anchor.
pub(super) fn is_main(a: &PfAnchorRef) -> bool {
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
pub(crate) fn pf_find_anchor<'a>(w: &'a PfWrite, path: &[u8]) -> Option<&'a PfAnchor> {
    let path = cut(path);
    PF_ANCHORS.find_by(&**w, |a| path.cmp(cstr(&a.path)))
}

/// `pf_find_ruleset`: the anchor whose ruleset `path` names, leading slashes skipped; the main
/// one for an empty path.
pub(crate) fn pf_find_ruleset(w: &PfWrite, path: &[u8]) -> Option<PfAnchorRef> {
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
fn pf_get_leaf_ruleset<'p>(w: &PfWrite, path: &'p [u8]) -> Option<(PfAnchorRef, &'p [u8])> {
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
fn pf_create_anchor(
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
/// ruleset, then its parent when that left it unused, and so on up. The main ruleset stays, and
/// one that is off the trees already is left as it is (Deviations).
pub(crate) fn pf_remove_if_empty_ruleset(w: &mut PfWrite, mut rs: PfAnchorRef) {
    while !is_main(&rs) && rs.entry_global.is_linked() && !pf_anchor_in_use(w, &rs) {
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

/// `path` without its last component and the slash before it; empty for one component.
fn dirname(path: &[u8]) -> &[u8] {
    &path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0)]
}

/// `pf_anchor_setup`: the call of the anchor `name` by a rule of the ruleset `s`, the anchor
/// made when it did not exist, and counted in its `refcnt`. An empty name calls none.
/// `EINVAL`, the errno the C's callers give its 1, for a `../` above the root, for the main
/// ruleset, for a path that cannot be made and for no memory. May sleep with `PF_LOCK` held.
pub fn pf_anchor_setup(
    w: &mut PfWrite,
    s: &PfAnchorRef,
    name: &[u8],
) -> Result<PfAnchorCall, Errno> {
    let name = cstr(name);
    if name.is_empty() {
        return Ok(PfAnchorCall {
            anchor: None,
            relative: 0,
            wildcard: 0,
        });
    }

    let joined;
    let (path, relative) = if let Some(path) = name.strip_prefix(b"/") {
        (cut(path), 0)
    } else {
        let (mut base, mut name, mut relative) = (cstr(&s.path), name, 1u8);
        while let Some(rest) = name.strip_prefix(b"../") {
            if base.is_empty() {
                dpfprintf(LOG_NOTICE, format_args!("pf_anchor_setup: .. beyond root"));
                return Err(Errno::EINVAL);
            }
            base = dirname(base);
            relative = relative.wrapping_add(1);
            name = rest;
        }
        if base.is_empty() {
            (cut(name), relative)
        } else {
            joined = join(base, name).ok_or(Errno::EINVAL)?;
            (&joined[..], relative)
        }
    };
    let (path, wildcard) = match path.strip_suffix(b"/*") {
        Some(path) => (path, 1),
        None => (path, 0),
    };

    let anchor = pf_find_or_create_ruleset(w, path).filter(|rs| !is_main(rs));
    let Some(anchor) = anchor else {
        dpfprintf(LOG_NOTICE, format_args!("pf_anchor_setup: ruleset"));
        return Err(Errno::EINVAL);
    };
    let refcnt = &anchor.run.get(&**w).refcnt;
    refcnt.set(refcnt.get() + 1);
    Ok(PfAnchorCall {
        anchor: Some(anchor),
        relative,
        wildcard,
    })
}

/// `base/name`, cut as `strlcat` cuts it in a `MAXPATHLEN` buffer. `None` for no memory.
fn join(base: &[u8], name: &[u8]) -> Option<MArray<u8>> {
    let n = (base.len() + 1 + name.len()).min(PATH_MAX - 1);
    let mut bytes = base.iter().chain(b"/").chain(name);
    MArray::new(M_PF, M_WAITOK | M_CANFAIL, n, |_| {
        bytes.next().copied().unwrap_or_default()
    })
}

/// `pf_anchor_copyout`: the name by which the rule `r` of the ruleset `rs` calls its anchor,
/// into `call`, as [`pf_anchor_setup`] was given it; empty when it calls none. `EBUSY`, the
/// errno the C's caller gives its 1, when the anchor is not where the rule's `../` say.
pub(crate) fn pf_anchor_copyout(
    rs: &PfAnchor,
    r: &PfRule,
    call: &mut [u8; PATH_MAX],
) -> Result<(), Errno> {
    let mut len = 0;
    let mut put = |part: &[u8]| {
        let n = part.len().min(PATH_MAX - 1 - len);
        call[len..len + n].copy_from_slice(&part[..n]);
        len += n;
        call[len] = 0;
        len
    };
    put(b"");
    let Some(anchor) = &r.anchor else {
        return Ok(());
    };
    let path = cstr(&anchor.path);
    if r.wire.anchor_relative == 0 {
        put(b"/");
        put(path);
    } else {
        let mut base = cstr(&rs.path);
        for _ in 1..r.wire.anchor_relative {
            base = dirname(base);
            put(b"../");
        }
        let Some(below) = path.strip_prefix(base) else {
            dpfprintf(
                LOG_NOTICE,
                format_args!("pf_anchor_copyout: '{}' '{}'", Str(base), Str(path)),
            );
            return Err(Errno::EBUSY);
        };
        // Without the slash after a base that is not the root.
        let slash = usize::from(!base.is_empty()).min(below.len());
        put(&below[slash..]);
    }
    if r.wire.anchor_wildcard != 0 {
        let named = put(b"") != 0;
        put(if named { b"/*" } else { b"*" });
    }
    Ok(())
}

/// `pf_remove_anchor`: ends a rule's call of `anchor`, and takes the anchor off the trees when
/// that left it empty. A count that is not there is logged and changes nothing. Once for a
/// call, by `pf_rm_rule`, or by the maker of a call no rule took (the module's documentation).
pub(crate) fn pf_remove_anchor(w: &mut PfWrite, anchor: &PfAnchorRef) {
    let refcnt = &anchor.run.get(&**w).refcnt;
    if refcnt.get() <= 0 {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pf_remove_anchor: broken refcount"),
        );
        return;
    }
    refcnt.set(refcnt.get() - 1);
    if refcnt.get() == 0 {
        pf_remove_if_empty_ruleset(w, anchor.clone());
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_ruleset.rs (`find_or_create_builds_the_chain`,
    // `leaf_ruleset_of_a_partial_path`, `remove_if_empty_climbs_to_the_root`,
    // `transaction_reference_outlives_removal`), and the bounds, the collision's line and the
    // climb's stack; `anchor_setup_and_copyout` in a table, with the bounds and oddities of
    // the names.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use sysdefs::net::pfvar::{PF_LIMIT_ANCHORS, PfRuleWire};

    use super::*;
    use crate::net::pf::pfvar::{PF_POOL_LIMITS, PfRuleRef};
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

    /// A rule with the call `call` in it.
    fn calling(call: PfAnchorCall) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        wire.anchor_relative = call.relative;
        wire.anchor_wildcard = call.wildcard;
        testpf::rule_of(wire, |h| h.anchor = call.anchor)
    }

    /// `pf_anchor_copyout` into a buffer that held something else.
    fn copyout(rs: &PfAnchorRef, r: &PfRule) -> Result<Vec<u8>, Errno> {
        let mut call = [b'#'; PATH_MAX];
        pf_anchor_copyout(rs, r, &mut call).map(|()| cstr(&call).to_vec())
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

    /// The anchors' limit counts what the C's counts, the main ruleset's anchor left out.
    #[test]
    fn the_main_anchor_is_none_of_the_limit_s() {
        let _turn = setup();
        let limit = PF_POOL_LIMITS[PF_LIMIT_ANCHORS].pp.get().unwrap();
        let out = u32::try_from(limit.nout()).unwrap();
        assert_eq!(u64::from(out) + 1, PF_ANCHOR_PL.nout());
        limit.set_hardlimit(out + 2).unwrap();
        let mut w = pf_lock();
        let made = pf_find_or_create_ruleset(&mut w, b"a/b").is_some();
        let over = pf_find_or_create_ruleset(&mut w, b"c").is_some();
        let under = limit.set_hardlimit(out + 1);
        clear(&mut w);
        limit.set_hardlimit(u32::MAX).unwrap();
        assert_eq!((made, over, under), (true, false, Err(Errno::EINVAL)));
        assert_eq!(limit.nout(), u64::from(out));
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

    /// Every form of a call, from the main ruleset and from `a/b/c`: the anchor it names, how,
    /// and the name given back.
    #[test]
    fn calls_are_set_up_and_copied_out() {
        let _turn = setup();
        let nout = PF_ANCHOR_PL.nout();
        let mut w = pf_lock();
        let w = &mut w;
        let abc = pf_find_or_create_ruleset(w, b"a/b/c").unwrap();
        abc.run.get(&**w).refcnt.set(1);
        for (from, name, path, relative, wildcard, back) in [
            (main(), &b"x"[..], &b"x"[..], 1, 0, &b"x"[..]),
            (main(), b"x/y/z", b"x/y/z", 1, 0, b"x/y/z"),
            (main(), b"/x", b"x", 0, 0, b"/x"),
            (main(), b"x/*", b"x", 1, 1, b"x/*"),
            (main(), b"/x/y/*", b"x/y", 0, 1, b"/x/y/*"),
            (main(), b"x\0/*", b"x", 1, 0, b"x"),
            (&abc, b"d", b"a/b/c/d", 1, 0, b"d"),
            (&abc, b"d/e/*", b"a/b/c/d/e", 1, 1, b"d/e/*"),
            (&abc, b"../d", b"a/b/d", 2, 0, b"../d"),
            (&abc, b"../../d/e", b"a/d/e", 3, 0, b"../../d/e"),
            (&abc, b"../../../d", b"d", 4, 0, b"../../../d"),
            (&abc, b"../../../d/*", b"d", 4, 1, b"../../../d/*"),
            (&abc, b"/d", b"d", 0, 0, b"/d"),
            // The anchors under the caller, and under the one above it: the name has no
            // anchor of its own.
            (&abc, b"*", b"a/b/c", 1, 1, b"*"),
            // As in the C, the name given back has the slash of `/*` twice after `../`.
            (&abc, b"../*", b"a/b", 2, 1, b"..//*"),
            // A slash that ends the name adds nothing; without one before it, `*` is a name.
            (&abc, b"../d/", b"a/b/d", 2, 0, b"../d"),
            (main(), b"*", b"*", 1, 0, b"*"),
            (main(), b"/*", b"*", 0, 0, b"/*"),
            (main(), b"x*", b"x*", 1, 0, b"x*"),
            (main(), b"..", b"..", 1, 0, b".."),
        ] {
            let shown = std::string::String::from_utf8_lossy(name);
            let call = pf_anchor_setup(w, from, name).unwrap();
            assert_eq!(
                (call.relative, call.wildcard),
                (relative, wildcard),
                "{shown}"
            );
            let r = calling(call);
            let anchor = r.anchor.as_ref().unwrap();
            assert_eq!(cstr(&anchor.path), path, "{shown}");
            assert_eq!(copyout(from, &r).unwrap(), back, "{shown}");
            // Counted once, and taken off the trees with the call unless it was there.
            let held = i32::from(PoolArc::ptr_eq(anchor, &abc));
            assert_eq!(anchor.run.get(&**w).refcnt.get(), 1 + held, "{shown}");
            pf_remove_anchor(w, anchor);
            assert_eq!(anchor.run.get(&**w).refcnt.get(), held, "{shown}");
            assert_eq!(paths(w), [&b"a"[..], b"a/b", b"a/b/c"], "{shown}");
        }

        // No name, no call.
        for name in [&b""[..], b"\0x"] {
            let call = pf_anchor_setup(w, &abc, name).unwrap();
            assert!(call.anchor.is_none() && call.relative == 0 && call.wildcard == 0);
            assert_eq!(copyout(&abc, &calling(call)).unwrap(), b"");
        }
        pf_remove_anchor(w, &abc);
        drop(abc);
        assert!(PF_ANCHORS.is_empty(&**w));
        assert_eq!(PF_ANCHOR_PL.nout(), nout);
    }

    /// What cannot be called: above the root, the main ruleset, a component that cannot be.
    #[test]
    fn calls_of_no_anchor_are_refused() {
        let _turn = setup();
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        let mut w = pf_lock();
        let w = &mut w;
        let ab = pf_find_or_create_ruleset(w, b"a/b").unwrap();
        let long = [b'l'; PF_ANCHOR_NAME_SIZE];
        for (from, name, beyond) in [
            (main(), &b"../x"[..], true),
            (&ab, b"../../../x", true),
            (&ab, b"../../../", true),
            (main(), b"/", false),
            (main(), b"//*", false),
            (&ab, b"../../", false),
            (&ab, b"../..//*", false),
            (&ab, b"../../*/*/..//x", false),
            (&ab, &long, false),
        ] {
            let shown = std::string::String::from_utf8_lossy(name);
            let line = if beyond { ".. beyond root" } else { "ruleset" };
            let line = std::format!("<5>pf: pf_anchor_setup: {line}\n");
            let before = crate::testutil::printf_count_here(&line);
            let e = pf_anchor_setup(w, from, name).err();
            assert_eq!(e, Some(Errno::EINVAL), "{shown}");
            let after = crate::testutil::printf_count_here(&line);
            assert_eq!(after, before + 1, "{shown}");
        }
        PF_STATUS.debug.set(debug);
        assert_eq!(ab.run.get(&**w).refcnt.get(), 0);
        drop(ab);
        clear(w);
    }

    /// Several rules call one anchor: it stays until the last call ends, and a call that was
    /// not counted is logged.
    #[test]
    fn an_anchor_stays_while_rules_call_it() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let calls = [&b"p/q"[..], b"/p/q", b"p/q/*"]
            .map(|name| pf_anchor_setup(w, main(), name).unwrap().anchor.unwrap());
        assert_eq!(calls[0].run.get(&**w).refcnt.get(), 3);
        for (i, a) in calls.iter().enumerate() {
            assert!(PoolArc::ptr_eq(a, &calls[0]));
            assert_eq!(paths(w), [&b"p"[..], b"p/q"], "{i}");
            pf_remove_anchor(w, a);
        }
        assert!(PF_ANCHORS.is_empty(&**w));

        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        pf_remove_anchor(w, &calls[0]);
        PF_STATUS.debug.set(debug);
        assert_eq!(calls[0].run.get(&**w).refcnt.get(), 0);
        let line = "<5>pf: pf_remove_anchor: broken refcount\n";
        assert_eq!(crate::testutil::printf_count_here(line), 1);
    }

    /// A rule read through another ruleset than its own: its anchor is not where the name
    /// says, or by the bytes of the paths seems to be.
    #[test]
    fn a_call_from_elsewhere_is_not_copied_out() {
        let _turn = setup();
        let debug = PF_STATUS.debug.get();
        let mut w = pf_lock();
        let w = &mut w;
        let el = pf_find_or_create_ruleset(w, b"else/where").unwrap();
        let ab = pf_find_or_create_ruleset(w, b"a/b").unwrap();
        let r = calling(pf_anchor_setup(w, &ab, b"c").unwrap());
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        assert_eq!(copyout(&el, &r), Err(Errno::EBUSY));
        PF_STATUS.debug.set(debug);
        let line = "<5>pf: pf_anchor_copyout: 'else/where' 'a/b/c'\n";
        assert_eq!(crate::testutil::printf_count_here(line), 1);
        pf_remove_anchor(w, r.anchor.as_ref().unwrap());
        // `strncmp` over the base's length: `a/b` begins `a/bc`, and one byte is skipped.
        let r = calling(pf_anchor_setup(w, main(), b"a/bcd").unwrap());
        assert_eq!(copyout(&ab, &r).unwrap(), b"d");
        pf_remove_anchor(w, r.anchor.as_ref().unwrap());
        drop((el, ab));
        clear(w);
    }

    /// `anchor_relative` counts in 8 bits: 254 `../` are given back, 255 make an absolute
    /// name of the same anchor, and 256 one that is not found (`docs/OPENBSD_BUGS.md`).
    #[test]
    fn steps_up_are_counted_in_eight_bits() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let deep = pf_find_or_create_ruleset(w, &b"d/".repeat(300)).unwrap();
        for (up, relative) in [(254, 255), (255, 0), (256, 1)] {
            let mut name = b"../".repeat(up);
            name.extend_from_slice(b"x");
            let mut path = b"d/".repeat(300 - up);
            path.extend_from_slice(b"x");
            let r = calling(pf_anchor_setup(w, &deep, &name).unwrap());
            assert_eq!(r.wire.anchor_relative, relative);
            assert_eq!(cstr(&r.anchor.as_ref().unwrap().path), path);
            match relative {
                0 => assert_eq!(copyout(&deep, &r).unwrap(), [b"/", &path[..]].concat()),
                1 => assert_eq!(copyout(&deep, &r), Err(Errno::EBUSY)),
                _ => assert_eq!(copyout(&deep, &r).unwrap(), name),
            }
            pf_remove_anchor(w, r.anchor.as_ref().unwrap());
        }
        drop(deep);
        clear(w);
    }

    /// The names are cut at `MAXPATHLEN`, with the wildcard of what is left, and the name
    /// given back too.
    #[test]
    fn long_calls_are_cut() {
        let _turn = setup();
        let mut w = pf_lock();
        let w = &mut w;
        let abc = pf_find_or_create_ruleset(w, b"a/b/c").unwrap();
        // The join is cut in its last component, which is then too long or just fits.
        let deep = b"n/".repeat((PF_ANCHOR_MAXPATH - 7) / 2);
        for (tail, fits) in [
            (PF_ANCHOR_NAME_SIZE - 1, true),
            (PF_ANCHOR_NAME_SIZE, false),
        ] {
            let name = [&deep[..], &std::vec![b't'; tail]].concat();
            let call = pf_anchor_setup(w, &abc, &name);
            assert_eq!(call.is_ok(), fits, "{tail}");
            if let Ok(call) = call {
                let r = calling(call);
                assert_eq!(copyout(&abc, &r).unwrap(), name);
                pf_remove_anchor(w, r.anchor.as_ref().unwrap());
            }
        }
        assert_eq!(join(b"ab", b"cd").unwrap()[..], *b"ab/cd");
        let cut = join(&[b'b'; 1000], &[b'n'; 1000]).unwrap();
        assert_eq!(
            (cut.len(), cut[1000], cut[1022]),
            (PATH_MAX - 1, b'/', b'n')
        );

        // A name given back never leaves its buffer, nor its NUL.
        let r = calling(PfAnchorCall {
            anchor: Some(abc.clone()),
            relative: u8::MAX,
            wildcard: 1,
        });
        let root = copyout(main(), &r).unwrap();
        assert_eq!(root.len(), 254 * 3 + 7);
        drop((r, abc));
        clear(w);
    }
}
/* </TESTS> */

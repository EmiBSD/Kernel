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
 * Copyright (c) 2017-2019 Bob Beck <beck@openbsd.org>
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
/* </LICENSES> */

/* <CODE> */
//! `unveil(2)`'s table and checks: which directories and names a process has unveiled, and
//! what `namei` asks of them at the start of a relative path, at each component and at the
//! end. The system call itself is `fs::syscalls::sys_unveil`.
//!
//! Upstream: sys/kern/kern_unveil.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_unveil.rs@e8249449d905
//!
//! A process's table (`ps_uvpaths`) has [`UNVEIL_MAX_VNODES`] slots, the first `ps_uvvcount`
//! of them in use. A slot is a directory's vnode with a use count and a `v_uvcount`, the
//! directory's own flags (0 while only names in it are unveiled), the names, and its cover:
//! the slot of the nearest unveiled directory above it. A slot is taken once and stays the
//! process's; an unmount empties it in place ([`unveil_removevnode`]), so an index names the
//! same slot until [`unveil_destroy`].
//!
//! Locking: the kernel lock guards every word of the table (`[K]`), as in the C, and the
//! names have a lock of their own per slot, held across the allocations. The words are relaxed
//! atomics: that is what makes them shareable, not what orders them.
//!
//! ## Deviations
//! - `DEBUG_UNVEIL` is not defined in the C: its `DPRINTF`s are not carried over.
//! - `malloc(M_WAITOK)` can return NULL in one corner here (`KMEMSTATS` over `ks_limit`, which
//!   cannot sleep yet, LZ's): `panic(9)`, rather than a process with fewer unveils than it
//!   asked for or than its parent has.
//! - `unveil_find_cover` ends at the root of a file system mounted on nothing that is not the
//!   process's root (a `chroot(2)`ed process with a directory outside its root), where the C's
//!   inner loop never ends (docs/OPENBSD_BUGS.md 720; LZ's).
//! - A slot an unmount emptied gets no cover when the covers are worked out again, where the C
//!   follows its NULL vnode (721; LZ's).
//! - [`unveil_check_final`] goes over at most as many slots as the process has: the covers can
//!   form a ring once directories have been renamed between two `unveil(2)`s, and the C goes
//!   round it for ever with the kernel lock held (722).
//!
//! ## Redesign
//! - LZ's `ps_uvpaths` was a raw pointer to an array from `mallocarray`, borrowed on the claim
//!   that it is freed only single-threaded. The table is an owned array ([`MArray`]) that the
//!   process sets once and keeps ([`OnceStatic`]): a borrow of the process lends it, and
//!   [`unveil_destroy`] empties it in place. `ps_uvactive` is the C's `ps_uvpaths != NULL`. A
//!   process that never unveils allocates nothing; one that did keeps the empty array until it
//!   exits.
//! - The match of a lookup (`struct unveil *ni_unveil_match`) and the covers are the index of a
//!   slot ([`UvIdx`]), looked up in the table of the process that uses it: it cannot name a
//!   freed slot or another process's.
//! - The names were a red-black tree of nodes, each with its text apart, through raw pointers.
//!   They are a sorted array of owned names, replaced whole when a name is added: the lookup
//!   stays a binary search, and only `unveil(2)` pays for the insertion (at most 128 moves).
//!   `unveil_namelookup` returns the flags, not a node that outlives the lock.
//! - `unveil_add_name` adds a name or replaces the flags of the one there, under one hold of
//!   the names' lock; the C looks the name up under the lock, writes its flags with no lock,
//!   and takes the lock again to add.
//! - `unveil_removevnode` walks `allprocess` once under one reader of the kernel lock: its own
//!   reference makes every `vrele` of the walk a decrement that cannot sleep. LZ's walk started
//!   over after each process.

use core::cmp::Ordering;
use core::ptr;

use hal::ds::link::SyncLink;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock;
use hal::sync::rwlock::Rwlocked;
use sysdefs::base::errno::Errno;
use sysdefs::proc::pledge::PLEDGE_UNVEIL;

use super::init::rootvnode;
use super::namei::{
    BYPASSUNVEIL, Componentname, HASBUF, ISDOTDOT, Nameidata, PDIRUNLOCK, UNVEIL_CREATE,
    UNVEIL_EXEC, UNVEIL_MASK, UNVEIL_READ, UNVEIL_USERSET, UNVEIL_WRITE,
};
use super::subr::{vget, vput, vref, vrele};
use super::vnode::{LK_EXCLUSIVE, LK_RETRY, VDIR, VROOT, Vnode};
use super::vops::{Cred, vop_lookup};
use crate::assert::{kassert, kpanic};
use crate::proc::acct::AUNVEIL;
use crate::proc::{I16Word, M_PROC, ProcGlue, Process, Thread, U8Word};

/// `UNVEIL_MAX_VNODES`: the slots of a process's table.
pub const UNVEIL_MAX_VNODES: usize = 128;
/// `UNVEIL_MAX_NAMES`: the names a process may unveil, in all its directories together.
pub const UNVEIL_MAX_NAMES: usize = 128;

/// A slot of a process's table by its index, `None` for none (the C's `struct unveil *` of
/// `ni_unveil_match`, and its `ssize_t` covers with -1). It means nothing without the process:
/// whoever uses it looks it up in that process's table, which answers `None` for an index past
/// its slots.
pub type UvIdx = Option<u8>;

/// `struct unvname`: a name unveiled in a directory, with its own flags.
#[derive(Default)]
struct Unvname {
    /// `un_name`, `un_namesize`: its bytes, without the C's NUL. `None` only for the name an
    /// insertion has moved to the next array.
    name: Option<MArray<u8>>,
    /// `un_flags`: `UNVEIL_*`.
    flags: u8,
}

impl Unvname {
    /// `unvname_new(name, size, flags)`: a name of its own memory.
    fn new(name: &[u8], flags: u8) -> Self {
        let Some(copy) = MArray::new(M_PROC, M_WAITOK, name.len(), |i| name[i]) else {
            no_memory();
        };
        Self {
            name: Some(copy),
            flags,
        }
    }

    /// The name's bytes.
    fn name(&self) -> &[u8] {
        self.name.as_deref().unwrap_or(&[])
    }
}

/// `unvname_compare(n1, n2)`: by size, then by the bytes.
fn unvname_compare(n1: &[u8], n2: &[u8]) -> Ordering {
    n1.len().cmp(&n2.len()).then_with(|| n1.cmp(n2))
}

/// The names of one slot (`struct unvname_rbt uv_names`): sorted by [`unvname_compare`], no two
/// equal, `None` for none.
type Names = Option<MArray<Unvname>>;

/// Where `name` is among `names` (`Ok`), or where it would go (`Err`).
fn name_position(names: &Names, name: &[u8]) -> Result<usize, usize> {
    names.as_deref().map_or(Err(0), |names| {
        names.binary_search_by(|n| unvname_compare(n.name(), name))
    })
}

/// `struct unveil`: a slot of a process's table.
pub struct Unveil<G: ProcGlue> {
    /// \[K\] `uv_vp`: the directory, on which the slot holds a use count and a `v_uvcount`;
    /// none once an unmount took it.
    uv_vp: SyncLink<Vnode<G>>,
    /// \[K\] `uv_cover`: the slot of the nearest unveiled directory above, -1 for none.
    uv_cover: I16Word,
    /// \[K\] `uv_flags`: `UNVEIL_*` of the directory itself, 0 while only names in it are.
    uv_flags: U8Word,
    /// `uv_names`, `uv_lock`: the names unveiled in the directory.
    uv_names: Rwlocked<Names>,
}

impl<G: ProcGlue> Unveil<G> {
    /// A slot nothing uses.
    const fn new() -> Self {
        Self {
            uv_vp: SyncLink::new(),
            uv_cover: I16Word::new(-1),
            uv_flags: U8Word::new(0),
            uv_names: Rwlocked::new("unveil", None),
        }
    }

    /// `uv_cover`, `None` for -1.
    fn cover(&self) -> UvIdx {
        u8::try_from(self.uv_cover.get()).ok()
    }

    /// `uv_cover = cover`.
    fn set_cover(&self, cover: UvIdx) {
        self.uv_cover.set(cover.map_or(-1, i16::from));
    }

    /// `uv_vp == vp`.
    fn is_of(&self, vp: Option<&Vnode<G>>) -> bool {
        vp.map_or_else(|| self.uv_vp.is_none(), |vp| self.uv_vp.points_to(vp))
    }
}

/// `malloc(M_WAITOK)` found no memory (the module's deviations).
#[cold]
#[inline(never)]
fn no_memory() -> ! {
    kpanic(format_args!("unveil: out of memory (M_WAITOK)"))
}

/// The slots `pr` uses: the first `ps_uvvcount` of its table, none without one.
fn slots<G: ProcGlue>(pr: &Process<G>) -> &[Unveil<G>] {
    pr.ps_uvpaths
        .get()
        .map_or(&[], |t| &t[..pr.ps_uvvcount.get() as usize])
}

/// Slot `i` of `pr`, `None` for none.
fn slot<G: ProcGlue>(pr: &Process<G>, i: UvIdx) -> Option<&Unveil<G>> {
    slots(pr).get(usize::from(i?))
}

/// `pr->ps_uvpaths`, made on its first use
/// (`mallocarray(UNVEIL_MAX_VNODES, sizeof(struct unveil), M_PROC, M_WAITOK|M_ZERO)`).
fn table<G: ProcGlue>(pr: &Process<G>) -> &[Unveil<G>] {
    if !pr.ps_uvpaths.is_set() {
        let Some(t) = MArray::new(M_PROC, M_WAITOK, UNVEIL_MAX_VNODES, |_| Unveil::new()) else {
            no_memory();
        };
        // Another thread of the process may have set one meanwhile, had it not been stopped
        // (`sys_unveil`'s single_thread_set): then that one stays and this one goes.
        let _ = pr.ps_uvpaths.set(t);
    }
    pr.ps_uvactive.set(true);
    pr.ps_uvpaths.get().map_or(&[], |t| &t[..])
}

/// The root the walks up stop at: the process's `chroot(2)` directory, else the system's.
fn proc_root<G: ProcGlue>(p: &Thread<G>) -> Option<&'static Vnode<G>> {
    p.fd().rdir().or_else(rootvnode::<G>)
}

/// `unveil_delete_names(uv)`: the slot's names dropped; how many there were.
fn unveil_delete_names<G: ProcGlue>(uv: &Unveil<G>) -> u32 {
    let mut names = uv.uv_names.write();
    names.take().map_or(0, |names| names.len() as u32)
}

/// `unveil_add_name(uv, name, flags)`: `name` unveiled in the slot's directory with `flags`,
/// which replace those of a name already there; true when it was added.
fn unveil_add_name<G: ProcGlue>(uv: &Unveil<G>, name: &[u8], flags: u8) -> bool {
    let mut names = uv.uv_names.write();
    let at = match name_position(&names, name) {
        Ok(at) => {
            if let Some(names) = names.as_deref_mut() {
                names[at].flags = flags;
            }
            return false;
        }
        Err(at) => at,
    };
    let mut new = Unvname::new(name, flags);
    let n = names.as_deref().map_or(0, <[_]>::len);
    let grown = MArray::new(M_PROC, M_WAITOK, n + 1, |i| {
        if i == at {
            return core::mem::take(&mut new);
        }
        let from = if i < at { i } else { i - 1 };
        names
            .as_deref_mut()
            .map_or_else(Unvname::default, |names| core::mem::take(&mut names[from]))
    });
    if grown.is_none() {
        no_memory();
    }
    *names = grown;
    true
}

/// `unveil_namelookup(uv, name)`: the flags of `name` in the slot's directory, `None` when it
/// is not unveiled by name.
fn unveil_namelookup<G: ProcGlue>(uv: &Unveil<G>, name: &[u8]) -> Option<u8> {
    let names = uv.uv_names.read();
    kassert!(!uv.uv_vp.is_none());
    let at = name_position(&names, name).ok()?;
    names.as_deref().map(|names| names[at].flags)
}

/// `unveil_destroy(ps)`: every unveil of the process gone, with its counts on the vnodes and
/// its names; the process sees everything again (`exec`), or is done (`exit1`), or has given
/// up its paths (`pledge(2)`). The caller has the process single-threaded.
pub fn unveil_destroy<G: ProcGlue>(ps: &Process<G>) {
    for uv in slots(ps) {
        // An unmount may have taken the vnode already. Taken out of the slot first: `vrele` of
        // the last reference sleeps.
        if let Some(vp) = uv.uv_vp.replace(None) {
            vp.set_uvcount(vp.uvcount() - 1);
            vrele(vp);
        }
        ps.ps_uvncount
            .set(ps.ps_uvncount.get() - unveil_delete_names(uv));
        uv.uv_flags.set(0);
    }

    kassert!(ps.ps_uvncount.get() == 0);
    ps.ps_uvvcount.set(0);
    ps.ps_uvactive.set(false);
}

/// `unveil_copy(parent, child)`: the new process gets its parent's unveils (`fork1`).
pub fn unveil_copy<G: ProcGlue>(parent: &Process<G>, child: &Process<G>) {
    child.ps_uvdone.set(parent.ps_uvdone.get());
    let from = slots(parent);
    if from.is_empty() {
        return;
    }

    for (from, to) in from.iter().zip(table(child)) {
        if let Some(vp) = from.uv_vp.get() {
            vref(vp);
            vp.set_uvcount(vp.uvcount() + 1);
            to.uv_vp.set(Some(vp));
        }
        let copied = copy_names(from, to);
        child.ps_uvncount.set(child.ps_uvncount.get() + copied);
        to.uv_flags.set(from.uv_flags.get());
        to.set_cover(from.cover());
    }
    child.ps_uvvcount.set(parent.ps_uvvcount.get());
}

/// The names of `from` copied into the empty slot `to`: how many. The parent's lock is held
/// across the allocations, as in the C.
fn copy_names<G: ProcGlue>(from: &Unveil<G>, to: &Unveil<G>) -> u32 {
    let from = from.uv_names.read();
    let Some(names) = from.as_deref() else {
        return 0;
    };
    let copy = MArray::new(M_PROC, M_WAITOK, names.len(), |i| {
        Unvname::new(names[i].name(), names[i].flags)
    });
    if copy.is_none() {
        no_memory();
    }
    *to.uv_names.write() = copy;
    names.len() as u32
}

/// Walks up from the directory `dp` to the nearest one `p`'s process has unveiled: its slot,
/// `None` when there is none up to the root or when `dp` is the root. `dp` itself does not
/// count. It sleeps.
fn unveil_find_cover<G: ProcGlue>(dp: &'static Vnode<G>, p: &Thread<G>) -> UvIdx {
    let root = proc_root(p);
    let is_root = |vp: &Vnode<G>| root.is_some_and(|r| ptr::eq(r, vp));
    let mut vp = dp;

    while !is_root(vp) {
        // The `..` of the root of a mounted file system is that of the directory it covers.
        while !is_root(vp) && vp.flag() & VROOT != 0 {
            match vp.mount()?.vnodecovered() {
                Some(covered) => vp = covered,
                // Mounted on nothing: its `..` is itself, which ends the walk below.
                None => break,
            }
        }

        vget(vp, LK_EXCLUSIVE | LK_RETRY).ok()?;
        let mut cn = Componentname::dotdot(p, Cred::real(p.ucred()));
        let mut parent = None;
        if vop_lookup(vp, &mut parent, &mut cn).is_err() {
            if cn.cn_flags & PDIRUNLOCK == 0 {
                vput(vp);
            } else {
                // Without LOCKPARENT this is not expected of a file system.
                vrele(vp);
            }
            return None;
        }
        let Some(parent) = parent else {
            kpanic(format_args!("unveil_find_cover: no parent"));
        };
        // The lookup left `vp` unlocked, still referenced, and the parent locked.
        vrele(vp);
        let cover = unveil_lookup(parent, p.process());
        vput(parent);

        if cover.is_some() {
            return cover;
        }
        if ptr::eq(vp, parent) {
            return None;
        }
        vp = parent;
    }
    None
}

/// `unveil_lookup(vp, pr, position)`: the slot of the directory `vp` in `pr`'s table. Most
/// vnodes are in nobody's (`v_uvcount`), which costs one load to know.
fn unveil_lookup<G: ProcGlue>(vp: &Vnode<G>, pr: &Process<G>) -> UvIdx {
    if vp.uvcount() == 0 {
        return None;
    }
    let i = slots(pr).iter().position(|uv| uv.uv_vp.points_to(vp))?;
    kassert!(vp.usecount() > 0);
    // At most UNVEIL_MAX_VNODES slots.
    u8::try_from(i).ok()
}

/// `unveil_parsepermissions(permissions, perms)`: the flags of a permission string (`r`, `w`,
/// `x`, `c`; it ends at its first NUL or with the slice), with `UNVEIL_USERSET`; `EINVAL` for
/// any other character.
fn unveil_parsepermissions(permissions: &[u8]) -> Result<u8, Errno> {
    permissions
        .iter()
        .take_while(|&&c| c != 0)
        .try_fold(UNVEIL_USERSET, |perms, c| {
            Ok(perms
                | match c {
                    b'r' => UNVEIL_READ,
                    b'w' => UNVEIL_WRITE,
                    b'x' => UNVEIL_EXEC,
                    b'c' => UNVEIL_CREATE,
                    _ => return Err(Errno::EINVAL),
                })
        })
}

/// `unveil_add_vnode(p, vp)`: the next slot of the table for the directory `vp`, whose counts
/// the caller took for it: with no flags and no names, its cover, and the covers of the slots
/// it may have come in between.
fn unveil_add_vnode<'a, G: ProcGlue>(p: &'a Thread<G>, vp: &'static Vnode<G>) -> &'a Unveil<G> {
    let pr = p.process();
    let table = table(pr);
    let n = pr.ps_uvvcount.get();
    kassert!((n as usize) < UNVEIL_MAX_VNODES);

    let uv = &table[n as usize];
    uv.uv_flags.set(0);
    uv.uv_vp.set(Some(vp));
    pr.ps_uvvcount.set(n + 1);

    // find out what we are covered by
    uv.set_cover(unveil_find_cover(vp, p));

    // Whoever has the same cover may be covered by the new slot now.
    for other in &table[..n as usize] {
        if other.cover() == uv.cover() {
            // No vnode: an unmount emptied the slot (the module's deviations).
            other.set_cover(
                other
                    .uv_vp
                    .get()
                    .and_then(|other| unveil_find_cover(other, p)),
            );
        }
    }

    uv
}

/// `unveil_add(p, ndp, permissions)`: unveils what `ndp` found (a `SAVENAME` lookup by
/// `sys_unveil`), a directory or a name in one, with the flags `permissions` spell. `EINVAL`
/// for a bad letter, before anything changes; `E2BIG` with every slot or every name used, even
/// for a path that is unveiled already.
pub fn unveil_add<G: ProcGlue>(
    p: &Thread<G>,
    ndp: &Nameidata<'_, G>,
    permissions: &[u8],
) -> Result<(), Errno> {
    let pr = p.process();

    kassert!(ndp.ni_cnd.cn_flags & HASBUF != 0); // must have SAVENAME

    let flags = unveil_parsepermissions(permissions)?;

    // From here on the process has unveiled, even if nothing is added.
    let table = table(pr);

    if pr.ps_uvvcount.get() as usize >= UNVEIL_MAX_VNODES
        || pr.ps_uvncount.get() as usize >= UNVEIL_MAX_NAMES
    {
        return Err(Errno::E2BIG);
    }

    // Are we a directory? or something else
    let directory = ndp.ni_vp.filter(|vp| vp.vtype() == VDIR);
    let Some(vp) = directory.or(ndp.ni_dvp) else {
        kpanic(format_args!("unveil_add: no directory"));
    };
    kassert!(vp.vtype() == VDIR);

    let uv = if let Some(i) = unveil_lookup(vp, pr) {
        &table[usize::from(i)]
    } else {
        vref(vp);
        vp.set_uvcount(vp.uvcount() + 1);
        unveil_add_vnode(p, vp)
    };

    if directory.is_some() {
        // The directory itself: unrestricted, if only names in it were unveiled.
        uv.uv_flags.set(flags);
    } else if unveil_add_name(uv, ndp.ni_cnd.name_rest(), flags) {
        pr.ps_uvncount.set(pr.ps_uvncount.get() + 1);
    }
    Ok(())
}

/// `unveil_flagmatch(ni, flags)`: whether `flags` allow every access the lookup asks for in
/// `ni_unveil`. Flags of 0 allow nothing, not even a lookup that asks for nothing.
fn unveil_flagmatch<G: ProcGlue>(ni: &Nameidata<'_, G>, flags: u8) -> bool {
    const ASKED: u8 = UNVEIL_READ | UNVEIL_WRITE | UNVEIL_EXEC | UNVEIL_CREATE;
    flags != 0 && ni.ni_unveil & ASKED & !flags == 0
}

/// `unveil_covered(uv, dvp, p)`: the match of a lookup that leaves the directory `dvp` upwards:
/// the cover of `at` when `at` is `dvp`'s slot, but at the process's root, which has no parent;
/// `at` itself otherwise.
fn unveil_covered<G: ProcGlue>(at: UvIdx, dvp: Option<&Vnode<G>>, p: &Thread<G>) -> UvIdx {
    let uv = slot(p.process(), at)?;
    if !uv.is_of(dvp) {
        return at;
    }
    // if at the root, chrooted or not, return the current uv
    if dvp.is_some_and(|dvp| proc_root(p).is_some_and(|r| ptr::eq(r, dvp))) {
        return at;
    }
    let cover = uv.cover();
    kassert!(cover.is_none_or(|c| u32::from(c) < p.process().ps_uvvcount.get()));
    cover
}

/// `unveil_start_relative(p, ni, dp)`: a relative lookup starts in the directory `dp`: its
/// match is `dp`'s slot, or that of the nearest unveiled directory above it, looked for the
/// hard way. The flags are checked at the end.
pub fn unveil_start_relative<G: ProcGlue>(
    p: &Thread<G>,
    ni: &mut Nameidata<'_, G>,
    dp: &'static Vnode<G>,
) {
    let pr = p.process();

    if !pr.ps_uvactive.get() {
        return;
    }

    let uv = unveil_lookup(dp, pr).or_else(|| unveil_find_cover(dp, p));
    if uv.is_some() {
        ni.ni_uv = uv;
    }
}

/// `unveil_check_component(p, ni, dp)`: a lookup looks for a component in the directory `dp`:
/// an unveiled `dp` becomes its match; for `..`, the match goes up with it.
pub fn unveil_check_component<G: ProcGlue>(
    p: &Thread<G>,
    ni: &mut Nameidata<'_, G>,
    dp: &'static Vnode<G>,
) {
    let pr = p.process();

    if ni.ni_pledge == PLEDGE_UNVEIL || !pr.ps_uvactive.get() {
        return;
    }
    if ni.ni_cnd.cn_flags & BYPASSUNVEIL != 0 {
        return;
    }

    let uv = if ni.ni_cnd.cn_flags & ISDOTDOT != 0 {
        let up = unveil_covered(ni.ni_uv, Some(dp), p);
        // clear the match when we DOTDOT above it
        if slot(pr, ni.ni_uv).is_some_and(|uv| uv.uv_vp.points_to(dp)) {
            ni.ni_uv = None;
        }
        up
    } else {
        unveil_lookup(dp, pr)
    };

    if uv.is_some() {
        ni.ni_uv = uv;
    }
}

/// A violation (`AUNVEIL` for `acct(5)`) of an unveil the user set with `flags`: `EACCES` when
/// they allow something else, `ENOENT` when they hide the path (`unveil(path, "")`).
fn unveil_refuse<G: ProcGlue>(pr: &Process<G>, flags: u8) -> Errno {
    pr.ps_acflag.set(pr.ps_acflag.get() | AUNVEIL);
    if flags & UNVEIL_MASK != 0 {
        Errno::EACCES
    } else {
        Errno::ENOENT
    }
}

/// `unveil_check_final(p, ni)`: the lookup found its last component (or, for a name to be
/// created, that there is none): whether the process has it unveiled for what `ni_unveil` asks.
/// `EACCES` for a path whose own unveil allows less, `ENOENT` for one it cannot see.
pub fn unveil_check_final<G: ProcGlue>(
    p: &Thread<G>,
    ni: &mut Nameidata<'_, G>,
) -> Result<(), Errno> {
    let pr = p.process();

    if ni.ni_pledge == PLEDGE_UNVEIL || !pr.ps_uvactive.get() {
        return Ok(());
    }
    if ni.ni_cnd.cn_flags & BYPASSUNVEIL != 0 {
        return Ok(());
    }

    if let Some(vp) = ni.ni_vp.filter(|vp| vp.vtype() == VDIR) {
        // We are matching a directory terminal component
        let at = unveil_lookup(vp, pr);
        if let Some(uv) = slot(pr, at) {
            let flags = uv.uv_flags.get();
            if flags & UNVEIL_USERSET != 0 {
                return if unveil_flagmatch(ni, flags) {
                    Ok(())
                } else {
                    Err(unveil_refuse(pr, flags))
                };
            }
            // Only names in it are unveiled: what covers it decides.
            ni.ni_uv = at;
        }
    } else {
        // Otherwise, we are matching a name in a directory
        let at = ni.ni_dvp.and_then(|dvp| unveil_lookup(dvp, pr));
        if let Some(uv) = slot(pr, at) {
            if let Some(flags) = unveil_namelookup(uv, ni.ni_cnd.name_rest()) {
                if unveil_flagmatch(ni, flags) {
                    return Ok(());
                }
                // An unveiled name is known to be there, whatever its flags.
                pr.ps_acflag.set(pr.ps_acflag.get() | AUNVEIL);
                return Err(Errno::EACCES);
            }
            // no specific name, so check unveil directory flags
            let flags = uv.uv_flags.get();
            if unveil_flagmatch(ni, flags) {
                return Ok(());
            }
            if flags & UNVEIL_USERSET != 0 {
                return Err(unveil_refuse(pr, flags));
            }
            // start backtrack from this node
            ni.ni_uv = at;
        }
    }

    // The last component has no unveil that decides: the nearest one above that does. No chain
    // of covers is longer than the table, and a ring of them ends there too (the module's
    // deviations): nothing in it decides.
    let mut at = ni.ni_uv;
    for _ in 0..pr.ps_uvvcount.get() {
        let Some(uv) = slot(pr, at) else {
            break;
        };
        let flags = uv.uv_flags.get();
        if unveil_flagmatch(ni, flags) {
            return Ok(());
        }
        // if node has any flags set then this is an access violation
        if flags & UNVEIL_USERSET != 0 {
            return Err(unveil_refuse(pr, flags));
        }
        let up = unveil_covered(at, uv.uv_vp.get(), p);
        if up == at {
            break;
        }
        at = up;
    }
    pr.ps_acflag.set(pr.ps_acflag.get() | AUNVEIL);
    Err(Errno::ENOENT)
}

/// `unveil_removevnode(vp)`: the file system of `vp` is about to be unmounted: every process
/// that has `vp` unveiled loses that slot's vnode and flags. The names stay, under a directory
/// nothing finds any more, so what was unveiled there stays hidden.
pub fn unveil_removevnode<G: ProcGlue>(vp: &'static Vnode<G>) {
    if vp.uvcount() == 0 {
        return;
    }

    // Held till we are done: no `vrele` below is the last one, so none sleeps.
    vref(vp);

    {
        let r = klock::reader();
        for pr in G::tables().allprocess.iter(&r) {
            let Some(uv) = slot(pr, unveil_lookup(vp, pr)) else {
                continue;
            };
            uv.uv_vp.set(None);
            uv.uv_flags.set(0);

            if vp.uvcount() == 0 {
                kpanic(format_args!("vp {vp:p}, v_uvcount of 0 with an unveil"));
            }
            vrele(vp);
            vp.set_uvcount(vp.uvcount() - 1);
        }
    }
    kassert!(vp.uvcount() == 0);

    vrele(vp); // release our ref
}

/// A slot as the tests compare it: its vnode's address (0 for none), its cover (-1 for none),
/// its flags, and its names with theirs, in their order.
#[cfg(any(test, feature = "doubles"))]
pub type UnveilRow = (usize, i16, u8, std::vec::Vec<(std::vec::Vec<u8>, u8)>);

/// The slots in use of `pr`'s table, for the tests.
#[cfg(any(test, feature = "doubles"))]
pub fn unveil_rows<G: ProcGlue>(pr: &Process<G>) -> std::vec::Vec<UnveilRow> {
    slots(pr)
        .iter()
        .map(|uv| {
            let names = uv.uv_names.read();
            let names = names.as_deref().unwrap_or(&[]);
            (
                uv.uv_vp.addr(),
                uv.uv_cover.get(),
                uv.uv_flags.get(),
                names.iter().map(|n| (n.name().to_vec(), n.flags)).collect(),
            )
        })
        .collect()
}
/* </CODE> */
/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of unveil(2)'s table: the permission strings, what each lets a lookup do, and
    // the names' order.

    use std::vec::Vec;

    use super::*;
    use crate::fs::lookup::ndinit;
    use crate::fs::namei::{LOOKUP, NiDirp};
    use crate::fs::testfs::{TestGlue, test_thread};

    type G = TestGlue;

    #[test]
    fn parsepermissions_takes_rwxc_and_nothing_else() {
        assert_eq!(unveil_parsepermissions(b""), Ok(UNVEIL_USERSET));
        assert_eq!(
            unveil_parsepermissions(b"r"),
            Ok(UNVEIL_USERSET | UNVEIL_READ)
        );
        assert_eq!(
            unveil_parsepermissions(b"cxwr"),
            Ok(UNVEIL_USERSET | UNVEIL_READ | UNVEIL_WRITE | UNVEIL_EXEC | UNVEIL_CREATE)
        );
        assert_eq!(
            unveil_parsepermissions(b"rr"),
            Ok(UNVEIL_USERSET | UNVEIL_READ)
        );
        // The string ends at its NUL, as copyinstr leaves it.
        assert_eq!(
            unveil_parsepermissions(b"w\0x"),
            Ok(UNVEIL_USERSET | UNVEIL_WRITE)
        );
        for bad in [&b"rz"[..], b"R", b" ", b"rwxc-"] {
            assert_eq!(unveil_parsepermissions(bad), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn flagmatch_requires_every_requested_bit() {
        let (_g, p) = test_thread();
        let mut ni = ndinit(LOOKUP, 0, NiDirp::Sys(b"x"), p);
        let all = UNVEIL_READ | UNVEIL_WRITE | UNVEIL_EXEC | UNVEIL_CREATE;
        for want in 0..=all {
            ni.ni_unveil = want;
            // Flags 0 forbid everything, even a lookup that asks for nothing.
            assert!(!unveil_flagmatch(&ni, 0));
            for have in 0..=all {
                assert_eq!(
                    unveil_flagmatch(&ni, have | UNVEIL_USERSET),
                    want & !have == 0,
                    "want {want:#x} have {have:#x}"
                );
            }
        }
    }

    #[test]
    fn the_names_are_ordered_by_size_then_bytes() {
        let (_g, _p) = test_thread();
        let uv = Unveil::<G>::new();
        // unveil_namelookup asserts a vnode under DIAGNOSTIC; any directory will do here.
        uv.uv_vp.set(rootvnode());
        for name in [&b"zz"[..], b"b", b"a", b"abc", b"ab"] {
            assert!(unveil_add_name(&uv, name, UNVEIL_READ));
        }
        let names = |uv: &Unveil<G>| -> Vec<(Vec<u8>, u8)> {
            let names = uv.uv_names.read();
            let names = names.as_deref().unwrap_or(&[]);
            names.iter().map(|n| (n.name().to_vec(), n.flags)).collect()
        };
        let want: Vec<(Vec<u8>, u8)> = [&b"a"[..], b"b", b"ab", b"zz", b"abc"]
            .iter()
            .map(|n| (n.to_vec(), UNVEIL_READ))
            .collect();
        assert_eq!(names(&uv), want);

        // Already there: not added again, and its flags alone replaced.
        assert!(!unveil_add_name(&uv, b"ab", UNVEIL_WRITE));
        assert_eq!(unveil_namelookup(&uv, b"ab"), Some(UNVEIL_WRITE));
        assert_eq!(names(&uv).len(), 5);
        assert_eq!(unveil_namelookup(&uv, b"zz"), Some(UNVEIL_READ));
        assert_eq!(unveil_namelookup(&uv, b"abd"), None);
        assert_eq!(unveil_namelookup(&uv, b""), None);

        assert_eq!(unveil_delete_names(&uv), 5);
        assert_eq!(unveil_namelookup(&uv, b"a"), None);
        assert_eq!(unveil_delete_names(&uv), 0);
    }
}
/* </TESTS> */

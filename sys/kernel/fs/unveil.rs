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
//! - A new process gets its slots' vnodes in the hold of the kernel lock that lists it, where
//!   the C gives them to it and then sleeps (the descriptors, the address space) before
//!   `allprocess` has it: an unmount in between does not find it (649).
//! - Whether the unveils are locked (`ps_uvdone`) is read for a new process with those vnodes,
//!   once its memory is made; the C reads it first. `unveil(NULL, NULL)`, unlike a call that
//!   adds a path, does not wait for the other threads, so one in between left a child with the
//!   memory of a process whose unveils are locked and its own open (1021).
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
//! - `unveil_copy` is two functions: the names, which allocate, and the vnodes, which do not
//!   ([`unveil_copy_names`], [`unveil_copy_vnodes`]; the deviation above).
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
use sysdefs::fs::namei::{
    UNVEIL_CREATE, UNVEIL_EXEC, UNVEIL_MASK, UNVEIL_READ, UNVEIL_USERSET, UNVEIL_WRITE,
};
use sysdefs::proc::acct::AUNVEIL;
use sysdefs::proc::pledge::PLEDGE_UNVEIL;

use super::init::rootvnode;
use super::namei::{BYPASSUNVEIL, Componentname, HASBUF, ISDOTDOT, Nameidata, PDIRUNLOCK};
use super::subr::{vget, vput, vref, vrele};
use super::vnode::{LK_EXCLUSIVE, LK_RETRY, VDIR, VROOT, Vnode};
use super::vops::{Cred, vop_lookup};
use crate::assert::{kassert, kpanic};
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
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct unveil's uv_* names so the C can be grepped"
)]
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

/// `unveil_copy(parent, child)`, first half (`fork1`): the child's table, and its parent's
/// names in it. It sleeps in the allocations; the child's slots are none until
/// [`unveil_copy_vnodes`].
pub fn unveil_copy_names<G: ProcGlue>(parent: &Process<G>, child: &Process<G>) {
    let from = slots(parent);
    if from.is_empty() {
        return;
    }

    for (from, to) in from.iter().zip(table(child)) {
        let copied = copy_names(from, to);
        child.ps_uvncount.set(child.ps_uvncount.get() + copied);
    }
}

/// `unveil_copy(parent, child)`, second half: whether the parent's unveils are locked, and the
/// child's slots, with a use count and a `v_uvcount` of its own on each directory its parent
/// still has unveiled. `_w` is the witness the child is put on `allprocess` with: nothing
/// sleeps in between, so an unmount finds the child there or came before and took the
/// directories from its parent. The child has its memory by now, so a lock that was set before
/// anything in it was written is the child's too.
pub fn unveil_copy_vnodes<G: ProcGlue>(
    _w: &klock::KernelWitness,
    parent: &Process<G>,
    child: &Process<G>,
) {
    child.ps_uvdone.set(parent.ps_uvdone.get());
    let from = slots(parent);
    let Some(to) = child.ps_uvpaths.get() else {
        return;
    };

    for (from, to) in from.iter().zip(to.iter()) {
        if let Some(vp) = from.uv_vp.get() {
            vref(vp);
            vp.set_uvcount(vp.uvcount() + 1);
            to.uv_vp.set(Some(vp));
        }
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
/// count, but for the system's root in a process with a root of its own (`chroot(2)`): its `..`
/// is itself, so a slot for it covers itself, and the walk of [`unveil_check_final`] ends
/// there. It sleeps.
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
    // A slot nothing uses has no names: a new table's, or one `unveil_destroy` emptied.
    kassert!(uv.uv_names.read().is_none());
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
        ni.ni_unveil_match = uv;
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
        let up = unveil_covered(ni.ni_unveil_match, Some(dp), p);
        // clear the match when we DOTDOT above it
        if slot(pr, ni.ni_unveil_match).is_some_and(|uv| uv.uv_vp.points_to(dp)) {
            ni.ni_unveil_match = None;
        }
        up
    } else {
        unveil_lookup(dp, pr)
    };

    if uv.is_some() {
        ni.ni_unveil_match = uv;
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
            ni.ni_unveil_match = at;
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
            ni.ni_unveil_match = at;
        }
    }

    // The last component has no unveil that decides: the nearest one above that does. No chain
    // of covers is longer than the table, and a ring of them ends there too (the module's
    // deviations): nothing in it decides.
    let mut at = ni.ni_unveil_match;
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
                kpanic(format_args!(
                    "vp {vp:p}, v_uvcount of {} should be 0",
                    vp.uvcount()
                ));
            }
            vrele(vp);
            vp.set_uvcount(vp.uvcount() - 1);
        }
    }
    kassert!(vp.uvcount() == 0);

    vrele(vp); // release our ref
}
/* </CODE> */
/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of unveil(2) over the kernel's test file system: the permission strings and
    // the names' order; the system call and the lookups, which allow, refuse (`EACCES`) or
    // hide (`ENOENT`) what lies under an unveil, through covers, `..`, symbolic links and
    // relative paths; the tables of OpenBSD's regress (`access`, `syscalls`,
    // `unveil-unmount`); random unveils and lookups against a model of the manual page;
    // fork's copy, exec's and exit's destroy and unmount's `unveil_removevnode`, which give
    // back every reference they took; an unmount in the middle of a fork; and the three loops
    // the C can run for ever or into a NULL vnode (docs/OPENBSD_BUGS.md 649, 720 to 722).

    use std::collections::{BTreeMap, VecDeque};
    use std::vec::Vec;

    use super::*;
    use crate::fs::lookup::{namei, ndinit};
    use crate::fs::namei::{CREATE, FOLLOW, KERNELPATH, LOCKLEAF, LOCKPARENT, LOOKUP, NiDirp};
    use crate::fs::subr::vput;
    use crate::fs::syscalls::{
        sys_access, sys_chdir, sys_chroot, sys_rename, sys_unlink, sys_unmount, sys_unveil,
    };
    use crate::fs::testfs::{
        self, A, B, C, D, DEV, Kind, LONG, N, ROOT, TestGlue, another_thread, any_locked, mount_on,
        test_thread, tree_add, up, usecounts, vnode_in, vnode_of,
    };
    use crate::proc::{ProcessRef, process_alloc};
    use hal::user::UserPtr;

    type G = TestGlue;
    type T = Thread<G>;

    const R: u8 = UNVEIL_READ;
    const W: u8 = UNVEIL_WRITE;
    const X: u8 = UNVEIL_EXEC;
    const CR: u8 = UNVEIL_CREATE;

    /// [`test_thread`], its process of one thread (what `single_thread_set` counts).
    fn setup() -> (std::sync::MutexGuard<'static, ()>, &'static T) {
        let (g, p) = test_thread();
        p.process().ps_threadcnt.set(1);
        (g, p)
    }

    /// `unveil(path, permissions)`.
    fn unveil(p: &T, path: &[u8], permissions: &[u8]) -> Result<(), Errno> {
        sys_unveil(p, up(0, path), up(1, permissions))
    }

    /// Both halves of `unveil_copy`, as `fork1` runs them.
    fn unveil_copy(parent: &Process<G>, child: &Process<G>) {
        unveil_copy_names(parent, child);
        unveil_copy_vnodes(&klock::witness(), parent, child);
    }

    /// `unveil(NULL, NULL)`.
    fn unveil_lock(p: &T) -> Result<(), Errno> {
        sys_unveil(p, UserPtr::new(0), UserPtr::new(0))
    }

    /// A lookup of `path` that asks for `want` (`ni_unveil`), what it returns given back.
    fn access(p: &'static T, path: &[u8], want: u8) -> Result<(), Errno> {
        look(p, path, LOOKUP, FOLLOW, want).map(|_| ())
    }

    /// `namei(op, flags)` of `path` for `want`: the node found, everything given back.
    fn look(
        p: &'static T,
        path: &[u8],
        op: u64,
        flags: u64,
        want: u8,
    ) -> Result<Option<usize>, Errno> {
        let mut nd = ndinit(op, flags, NiDirp::Sys(path), p);
        nd.ni_unveil = want;
        namei(&mut nd)?;
        let (vp, dvp) = (nd.ni_vp, nd.ni_dvp);
        let node = vp.map(|vp| testfs::node_of(vp).unwrap().idx);
        if flags & LOCKPARENT == 0 {
            vrele(vp.unwrap());
        } else {
            let dvp = dvp.unwrap();
            if vp.is_some_and(|vp| ptr::eq(vp, dvp)) {
                vrele(dvp);
            } else {
                vput(dvp);
            }
            if let Some(vp) = vp {
                vput(vp);
            }
        }
        assert!(!any_locked());
        Ok(node)
    }

    /// Every node's `v_uvcount` in the root's mount.
    fn uvcounts() -> [u32; N] {
        let root = rootvnode::<G>().and_then(Vnode::mount).unwrap();
        core::array::from_fn(|i| vnode_in(root, i).map_or(0, Vnode::uvcount))
    }

    /// The slot of node `i` of the root's mount in the process's table.
    fn slot_of(pr: &Process<G>, i: usize) -> Option<&Unveil<G>> {
        let mp = rootvnode::<G>()?.mount()?;
        slot(pr, unveil_lookup(vnode_in(mp, i)?, pr))
    }

    /// Whether the process's accounting has a violation of unveil, which it then forgets.
    fn violated(pr: &Process<G>) -> bool {
        let flags = pr.ps_acflag.get();
        pr.ps_acflag.set(flags & !AUNVEIL);
        flags & AUNVEIL != 0
    }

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

    /// The system call and the lookups: the first unveil hides everything else, a directory's
    /// covers what is in it, and exec's or exit's destroy gives everything back.
    #[test]
    fn an_unveiled_directory_hides_the_rest() {
        let (_g, p) = setup();
        let pr = p.process();
        let before = usecounts();

        // Nothing unveiled: everything is visible, and nothing was allocated for it.
        assert_eq!(access(p, b"/a/b", R | W), Ok(()));
        assert!(!pr.ps_uvactive.get());
        assert!(!pr.ps_uvpaths.is_set());

        assert_eq!(unveil(p, b"/a/c", b"r"), Ok(()));
        assert!(pr.ps_uvactive.get());
        assert_eq!(pr.ps_uvvcount.get(), 1);
        assert_eq!(uvcounts()[C], 1);

        assert_eq!(access(p, b"/a/c", R), Ok(()));
        assert_eq!(access(p, b"/a/c/.", R), Ok(()));
        assert_eq!(access(p, b"/a/c/d", R), Ok(()));
        assert!(!violated(pr));
        // Unveiled read-only: EACCES for more.
        assert_eq!(access(p, b"/a/c", W), Err(Errno::EACCES));
        assert!(violated(pr));
        // Everything else is gone.
        for path in [
            &b"/a/b"[..],
            b"/",
            b"/a",
            b"/a/c/..",
            b"/a/c/../b",
            b"/..",
            b"/a/c/d/../..",
        ] {
            assert_eq!(access(p, path, R), Err(Errno::ENOENT), "{path:?}");
            assert!(violated(pr), "{path:?}");
        }
        // A lookup that asks for nothing is still refused outside.
        assert_eq!(access(p, b"/a/b", 0), Err(Errno::ENOENT));
        // The kernel's own lookups see everything.
        assert_eq!(
            look(p, b"/a/b", LOOKUP, FOLLOW | KERNELPATH, R | W),
            Ok(Some(B))
        );

        // Exec (no execpromises) and exit empty the table and drop every reference; it stays
        // the process's, for the next unveil.
        unveil_destroy(pr);
        assert!(!pr.ps_uvactive.get());
        assert!(pr.ps_uvpaths.is_set());
        assert_eq!(pr.ps_uvvcount.get(), 0);
        assert_eq!(uvcounts(), [0; N]);
        assert_eq!(usecounts(), before);
        assert_eq!(access(p, b"/a/b", R), Ok(()));
        assert_eq!(unveil(p, b"/a/b", b"r"), Ok(()));
        assert_eq!(access(p, b"/a/c", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"/a/b", R), Ok(()));
        unveil_destroy(pr);
        assert_eq!(usecounts(), before);
    }

    #[test]
    fn names_beneath_a_directory_and_covers() {
        let (_g, p) = setup();
        let pr = p.process();
        let before = usecounts();
        let long = [&b"/a/"[..], testfs::NAMES[LONG].0].concat();

        // A file: its directory gets a slot with flags 0, the name its own flags.
        assert_eq!(unveil(p, b"/a/b", b"rw"), Ok(()));
        assert_eq!((pr.ps_uvvcount.get(), pr.ps_uvncount.get()), (1, 1));
        assert_eq!(slot_of(pr, A).map(|uv| uv.uv_flags.get()), Some(0));
        assert_eq!(uvcounts()[A], 1);
        assert_eq!(access(p, b"/a/b", R | W), Ok(()));
        assert_eq!(access(p, b"/a/b", X), Err(Errno::EACCES));
        // A sibling name was not unveiled, and nothing covers /a.
        assert_eq!(access(p, &long, R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"/a", R), Err(Errno::ENOENT));

        // Re-unveiling the name replaces its flags; no new name.
        assert_eq!(unveil(p, b"/a/b", b"x"), Ok(()));
        assert_eq!(pr.ps_uvncount.get(), 1);
        assert_eq!(access(p, b"/a/b", X), Ok(()));
        assert_eq!(access(p, b"/a/b", R), Err(Errno::EACCES));

        // A name that does not exist yet can be unveiled for creation, also where it cannot
        // be created.
        assert_eq!(unveil(p, b"/a/new", b"c"), Ok(()));
        assert_eq!(unveil(p, b"/a/c/d/new", b"c"), Ok(()));
        assert_eq!((pr.ps_uvvcount.get(), pr.ps_uvncount.get()), (2, 3));
        assert_eq!(uvcounts()[A], 1);
        assert_eq!(
            look(p, b"/a/new", CREATE, LOCKPARENT | LOCKLEAF, CR),
            Ok(None)
        );
        assert_eq!(
            look(p, b"/a/new2", CREATE, LOCKPARENT | LOCKLEAF, CR),
            Err(Errno::ENOENT)
        );

        // Unveiling the root read-only covers /a: its other names become readable, not
        // writable.
        assert_eq!(unveil(p, b"/", b"r"), Ok(()));
        assert_eq!(pr.ps_uvvcount.get(), 3);
        assert_eq!(uvcounts()[ROOT], 1);
        assert_eq!(access(p, &long, R), Ok(()));
        assert_eq!(access(p, &long, W), Err(Errno::EACCES));
        assert_eq!(access(p, b"/a/c", R), Ok(()));
        assert_eq!(access(p, b"/a/c/..", R), Ok(()));
        // The name keeps its own flags.
        assert_eq!(access(p, b"/a/b", R), Err(Errno::EACCES));

        // Unveiling /a itself (a directory already in the table) sets its flags in place.
        assert_eq!(unveil(p, b"/a", b"rwc"), Ok(()));
        assert_eq!(pr.ps_uvvcount.get(), 3);
        assert_eq!(uvcounts()[A], 1);
        assert_eq!(access(p, &long, W), Ok(()));
        // ... and "" hides it: ENOENT, not EACCES; its names stay visible.
        assert_eq!(unveil(p, b"/a", b""), Ok(()));
        assert_eq!(access(p, b"/a", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"/a/b", X), Ok(()));

        unveil_destroy(pr);
        assert_eq!(pr.ps_uvncount.get(), 0);
        assert_eq!(uvcounts(), [0; N]);
        assert_eq!(usecounts(), before);
    }

    #[test]
    fn relative_lookups_start_from_the_cover_of_the_directory() {
        let (_g, p) = setup();
        let pr = p.process();
        crate::testutil::set_copy_kernel(true);

        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        // chdir /a/c, which is not itself unveiled: covered by /a.
        assert_eq!(sys_chdir(p, up(0, b"/a/c")), Ok(()));
        assert_eq!(access(p, b".", R), Ok(()));
        assert_eq!(access(p, b"d", R), Ok(()));
        assert_eq!(access(p, b"../b", R), Ok(()));
        assert_eq!(access(p, b"../b", W), Err(Errno::EACCES));
        // Above the cover nothing is visible, but what leads back into it.
        assert_eq!(access(p, b"../..", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"../../f", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"../../a/b", R), Ok(()));
        assert_eq!(access(p, b"../../lnk", R), Ok(())); // lnk -> a/c
        // chdir(2) itself is a lookup.
        assert_eq!(sys_chdir(p, up(0, b"/dev")), Err(Errno::ENOENT));
        assert_eq!(sys_chdir(p, up(0, b"..")), Ok(()));
        assert_eq!(sys_chdir(p, up(0, b"..")), Err(Errno::ENOENT));
        crate::testutil::set_copy_kernel(false);
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
    }

    /// A mount point between a directory and what is unveiled above it: the walk for a cover
    /// and a lookup's `..` go from the root of the mounted file system to the directory above
    /// the one it covers.
    #[test]
    fn covers_and_dotdot_cross_a_mount_point() {
        let (_g, p) = setup();
        let pr = p.process();
        let root = rootvnode::<G>().unwrap();
        let dev = testfs::vget_node(root.mount().unwrap(), DEV).unwrap();
        let _ = crate::fs::vops::vop_unlock(dev);
        let mp = mount_on(dev);
        let slot_in = |i| unveil_lookup(vnode_in(mp, i).unwrap(), pr);

        assert_eq!(unveil(p, b"/", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/dev/a/c", b"rw"), Ok(()));
        assert!(slots(pr)[0].is_of(Some(root)));
        assert_eq!(slot_in(C), Some(1));
        // The slot is the mounted file system's directory, not /a/c.
        assert_eq!(access(p, b"/a/c", R), Ok(()));
        assert!(vnode_in(root.mount().unwrap(), C).is_some());
        assert!(slot_of(pr, C).is_none());
        assert_eq!(slots(pr)[1].cover(), Some(0));

        // From inside, and from a directory only the cover shows.
        let table: [(&[u8], &[u8], Result<(), Errno>); 12] = [
            (b"/dev/a/c", b".", Ok(())),
            (b"/dev/a/c", b"d", Ok(())),
            (b"/dev/a/c", b"..", Err(Errno::EACCES)),
            (b"/dev/a/c", b"../c/d", Ok(())),
            (b"/dev/a/c", b"../../..", Err(Errno::EACCES)),
            (b"/dev/a/c", b"../../../f", Err(Errno::EACCES)),
            (b"/dev/a/c", b"../../../dev/a/c/d", Ok(())),
            (b"/dev/a", b".", Err(Errno::EACCES)),
            (b"/dev/a", b"c/d", Ok(())),
            (b"/dev/a", b"../..", Err(Errno::EACCES)),
            (b"/dev", b"..", Err(Errno::EACCES)),
            (b"/", b"dev/..", Err(Errno::EACCES)),
        ];
        for (cwd, path, write) in table {
            assert_eq!(sys_chdir(p, up(0, cwd)), Ok(()));
            let at = std::string::String::from_utf8_lossy(path);
            assert_eq!(access(p, path, R), Ok(()), "{at} from {cwd:?}");
            assert_eq!(access(p, path, W), write, "{at} from {cwd:?}");
        }
        assert_eq!(look(p, b"/dev/..", LOOKUP, FOLLOW, R), Ok(Some(ROOT)));
        assert_eq!(access(p, b"/dev/..", W), Err(Errno::EACCES));
        assert_eq!(sys_chdir(p, up(0, b"/")), Ok(()));
        unveil_destroy(pr);

        // The mounted root alone: what is above it, and the way back into it.
        assert_eq!(unveil(p, b"/dev", b"r"), Ok(()));
        assert_eq!(slot_in(ROOT), Some(0));
        assert_eq!(slots(pr)[0].cover(), None);
        assert_eq!(access(p, b"/dev/a/b", R), Ok(()));
        for hidden in [&b"/a"[..], b"/a/b", b"/", b"/dev/..", b"/dev/../a", b"."] {
            assert_eq!(access(p, hidden, R), Err(Errno::ENOENT), "{hidden:?}");
        }
        assert_eq!(sys_chdir(p, up(0, b"/dev/a")), Ok(()));
        assert_eq!(access(p, b"b", R), Ok(()));
        assert_eq!(access(p, b"..", R), Ok(()));
        for hidden in [&b"../.."[..], b"../../a", b"../../a/b"] {
            assert_eq!(access(p, hidden, R), Err(Errno::ENOENT), "{hidden:?}");
        }
        assert_eq!(access(p, b"../../dev/a/b", R), Ok(()));
        unveil_destroy(pr);

        assert_eq!(sys_chdir(p, up(0, b"/")), Ok(()));
        assert_eq!(sys_unmount(another_thread(2), up(2, b"/dev"), 0), Ok(()));
        assert_eq!(uvcounts(), [0; N]);
    }

    /// What a symbolic link does to the match: an absolute target starts over at the root,
    /// so that the unveil the link itself was under does not cover the target; a relative
    /// one goes on from the link's directory with the match it had.
    #[test]
    fn a_link_is_followed_under_the_unveils_of_where_it_leads() {
        let (_g, p) = setup();
        let pr = p.process();
        crate::testutil::set_copy_kernel(true);
        tree_add(b"rel", C, Kind::Lnk(b"d"), None);

        // /a/abs -> /f: covered as a link, not where it leads.
        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        assert_eq!(look(p, b"/a/abs", LOOKUP, 0, R), Ok(Some(testfs::ABS)));
        assert_eq!(access(p, b"/a/abs", R), Err(Errno::ENOENT));
        // The target's own unveil decides.
        assert_eq!(unveil(p, b"/f", b"r"), Ok(()));
        assert_eq!(access(p, b"/a/abs", R), Ok(()));
        assert_eq!(access(p, b"/a/abs", W), Err(Errno::EACCES));
        // /a/c/rel -> d: the match of /a goes on past the link.
        assert_eq!(look(p, b"/a/c/rel", LOOKUP, FOLLOW, R), Ok(Some(D)));
        unveil_destroy(pr);

        // The root itself is asked again at the restart.
        assert_eq!(unveil(p, b"/", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/a", b"w"), Ok(()));
        assert_eq!(access(p, b"/a/abs", R), Ok(()));
        assert_eq!(access(p, b"/a/abs", W), Err(Errno::EACCES));
        // unveil(2) follows links too: the target is what is unveiled.
        assert_eq!(unveil(p, b"/lnk", b"x"), Ok(()));
        assert_eq!(access(p, b"/a/c/d", X), Ok(()));
        crate::testutil::set_copy_kernel(false);
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
    }

    #[test]
    fn the_system_call_checks_its_arguments_and_locks() {
        let (_g, p) = setup();
        let pr = p.process();

        assert_eq!(unveil(p, b"/a", b"rq"), Err(Errno::EINVAL));
        assert_eq!(unveil(p, b"", b"r"), Err(Errno::EINVAL));
        assert_eq!(unveil(p, b"/", b"rwxcr"), Err(Errno::ENAMETOOLONG));
        assert_eq!(unveil(p, b"/nope/x", b"r"), Err(Errno::ENOENT));
        assert_eq!(unveil(p, b"/f/x", b"r"), Err(Errno::ENOTDIR));
        assert_eq!(
            sys_unveil(p, UserPtr::new(0), up(1, b"r")),
            Err(Errno::EFAULT)
        );
        // No error of these makes the process an unveiled one.
        assert!(!pr.ps_uvactive.get());
        assert!(!pr.ps_uvpaths.is_set());
        assert!(pr.ps_single.get().is_null());

        // unveil(NULL, NULL) locks the table; what is unveiled stays.
        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        assert_eq!(unveil_lock(p), Ok(()));
        assert!(pr.ps_uvdone.get());
        assert_eq!(unveil(p, b"/", b"r"), Err(Errno::EPERM));
        assert_eq!(unveil_lock(p), Ok(()));
        assert_eq!(access(p, b"/a/b", R), Ok(()));
        assert_eq!(access(p, b"/f", R), Err(Errno::ENOENT));
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
    }

    /// `E2BIG` past `UNVEIL_MAX_VNODES` directories and past `UNVEIL_MAX_NAMES` names, even
    /// for a path that is unveiled already; the last one of each still counts.
    #[test]
    fn a_process_unveils_at_most_128_directories_and_128_names() {
        let (_g, p) = setup();
        let pr = p.process();
        let dirs: Vec<(Vec<u8>, usize)> = (0..=UNVEIL_MAX_VNODES)
            .map(|i| {
                let name = std::format!("dir{i}").into_bytes();
                let node = tree_add(&name, C, Kind::Dir, None);
                ([b"/a/c/", &name[..]].concat(), node)
            })
            .collect();
        for (path, _) in &dirs[..UNVEIL_MAX_VNODES] {
            assert_eq!(unveil(p, path, b"r"), Ok(()));
        }
        assert_eq!(pr.ps_uvvcount.get() as usize, UNVEIL_MAX_VNODES);
        assert_eq!(unveil(p, &dirs[128].0, b"r"), Err(Errno::E2BIG));
        assert_eq!(unveil(p, &dirs[0].0, b"rw"), Err(Errno::E2BIG));
        // A bad letter is told first.
        assert_eq!(unveil(p, &dirs[0].0, b"z"), Err(Errno::EINVAL));
        assert_eq!(access(p, &dirs[127].0, R), Ok(()));
        assert_eq!(access(p, &dirs[128].0, R), Err(Errno::ENOENT));
        unveil_destroy(pr);
        assert!(
            dirs.iter()
                .all(|(_, i)| vnode_of(*i).is_none_or(|vp| vp.uvcount() == 0))
        );

        for i in 0..UNVEIL_MAX_NAMES {
            let path = std::format!("/a/name{i}").into_bytes();
            assert_eq!(unveil(p, &path, b"c"), Ok(()));
        }
        assert_eq!(pr.ps_uvncount.get() as usize, UNVEIL_MAX_NAMES);
        assert_eq!(pr.ps_uvvcount.get(), 1);
        assert_eq!(unveil(p, b"/a/name128", b"c"), Err(Errno::E2BIG));
        assert_eq!(unveil(p, b"/a/name0", b"rc"), Err(Errno::E2BIG));
        assert_eq!(unveil(p, b"/a", b"r"), Err(Errno::E2BIG));
        // Every one of them is found, whatever its place among the others.
        for i in 0..UNVEIL_MAX_NAMES {
            let path = std::format!("/a/name{i}").into_bytes();
            let create = LOCKPARENT | LOCKLEAF;
            assert_eq!(look(p, &path, CREATE, create, CR), Ok(None));
        }
        unveil_destroy(pr);
        assert_eq!(pr.ps_uvncount.get(), 0);
        assert_eq!(uvcounts(), [0; N]);
    }

    #[test]
    fn fork_copies_and_unmount_empties() {
        let (_g, p) = setup();
        let pr = p.process();
        let before = usecounts();

        assert_eq!(unveil(p, b"/a/c", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/a/b", b"w"), Ok(()));
        assert_eq!(unveil_lock(p), Ok(()));

        let child: ProcessRef<G> = process_alloc(2);
        unveil_copy(pr, &child);
        assert!(child.ps_uvdone.get());
        assert!(child.ps_uvactive.get());
        assert_eq!((child.ps_uvvcount.get(), child.ps_uvncount.get()), (2, 1));
        assert_eq!((uvcounts()[C], uvcounts()[A]), (2, 2));
        let slot = slot_of(&child, A).unwrap();
        assert_eq!(unveil_namelookup(slot, b"b"), Some(UNVEIL_USERSET | W));
        // The copies are the child's own: another flag in the parent is not the child's.
        assert!(!unveil_add_name(
            slot_of(pr, A).unwrap(),
            b"b",
            UNVEIL_USERSET | R
        ));
        assert_eq!(unveil_namelookup(slot, b"b"), Some(UNVEIL_USERSET | W));

        // A process with nothing unveiled copies nothing but the lock.
        let empty: ProcessRef<G> = process_alloc(3);
        let grandchild: ProcessRef<G> = process_alloc(4);
        empty.ps_uvdone.set(true);
        unveil_copy(&empty, &grandchild);
        assert!(grandchild.ps_uvdone.get());
        assert!(!grandchild.ps_uvactive.get());
        assert!(!grandchild.ps_uvpaths.is_set());

        // Both processes on allprocess: unmount drops their unveils of /a/c.
        let all = &TestGlue::tables().allprocess;
        {
            let mut w = klock::witness();
            all.insert_head(&mut w, p.process_ref().as_pin());
            all.insert_head(&mut w, child.as_pin());
        }
        let cvp = vnode_of(C).unwrap();
        unveil_removevnode(cvp);
        assert_eq!(cvp.uvcount(), 0);
        for pr in [pr, &child] {
            assert_eq!(unveil_lookup(cvp, pr), None);
            assert_eq!(pr.ps_uvvcount.get(), 2, "the slot stays, empty");
        }
        // A vnode nobody unveiled: nothing to do.
        unveil_removevnode(vnode_of(ROOT).unwrap());
        {
            let mut w = klock::witness();
            all.remove(&mut w, &child);
            all.remove(&mut w, pr);
        }

        unveil_destroy(&child);
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
        assert_eq!(usecounts(), before);
    }

    /// A file system unmounted while `fork1` sleeps between the two halves of the copy
    /// (docs/OPENBSD_BUGS.md 649: the C's child has the vnodes by then, and the unmount, which
    /// does not find it on `allprocess`, leaves them to it): the unmount succeeds, and the child
    /// gets what its parent still has.
    #[test]
    fn an_unmount_during_a_fork_reaches_the_new_process() {
        let (_g, p) = setup();
        let pr = p.process();
        let umount = another_thread(2);
        let all = &TestGlue::tables().allprocess;
        all.insert_head(&mut klock::witness(), p.process_ref().as_pin());
        let before = usecounts();
        let dev = testfs::vget_node(rootvnode::<G>().and_then(Vnode::mount).unwrap(), DEV).unwrap();
        let _ = crate::fs::vops::vop_unlock(dev);
        let mp = mount_on(dev);
        assert_eq!(unveil(p, b"/a/c", b"rw"), Ok(()));
        assert_eq!(unveil(p, b"/dev/a", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/dev/a/b", b"w"), Ok(()));
        assert_eq!(unveil(p, b"/a/b", b"x"), Ok(()));
        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        assert_eq!(slots(pr).len(), 3);

        let child: ProcessRef<G> = process_alloc(3);
        unveil_copy_names(pr, &child);
        assert_eq!(sys_unmount(umount, up(2, b"/dev"), 0), Ok(()));
        assert!(!mp.is_listed());
        // A sibling ends the unveils in that sleep too (1021): the child's end with them.
        assert_eq!(unveil_lock(p), Ok(()));
        {
            let mut w = klock::witness();
            unveil_copy_vnodes(&w, pr, &child);
            all.insert_head(&mut w, child.as_pin());
        }

        assert!(child.ps_uvdone.get());
        // Every slot as the parent's, the one the unmount emptied among them.
        assert_eq!(slots(&child).len(), 3);
        assert_eq!(child.ps_uvncount.get(), pr.ps_uvncount.get());
        for (of, to) in slots(pr).iter().zip(slots(&child)) {
            assert!(to.is_of(of.uv_vp.get()));
            assert_eq!(to.uv_flags.get(), of.uv_flags.get());
            assert_eq!(to.cover(), of.cover());
            let names = |uv: &Unveil<G>| -> Vec<(Vec<u8>, u8)> {
                let names = uv.uv_names.read();
                let names = names.as_deref().unwrap_or(&[]);
                names.iter().map(|n| (n.name().to_vec(), n.flags)).collect()
            };
            assert_eq!(names(to), names(of));
        }
        assert!(slots(&child)[1].uv_vp.is_none());
        assert_eq!((uvcounts()[C], uvcounts()[A]), (2, 2));

        // From here on an unmount finds it.
        unveil_removevnode(vnode_of(C).unwrap());
        assert!(slots(&child)[0].uv_vp.is_none());
        {
            let mut w = klock::witness();
            all.remove(&mut w, &child);
            all.remove(&mut w, pr);
        }
        unveil_destroy(&child);
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
        assert_eq!(usecounts(), before);
    }

    #[test]
    fn find_cover_walks_up_to_the_nearest_unveil() {
        let (_g, p) = setup();
        let pr = p.process();
        assert_eq!(unveil(p, b"/", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/a/c", b"rw"), Ok(()));
        let cvp = vnode_of(C).unwrap();
        // The root has no cover; /a/c is covered by the root's slot (0).
        assert_eq!(unveil_find_cover(vnode_of(ROOT).unwrap(), p), None);
        assert_eq!(unveil_find_cover(cvp, p), Some(0));
        assert_eq!(slot_of(pr, C).unwrap().cover(), Some(0));
        // Interposing /a re-checks /a/c's cover: slot 2.
        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        assert_eq!(slot_of(pr, C).unwrap().cover(), Some(2));
        assert_eq!(unveil_find_cover(vnode_of(A).unwrap(), p), Some(0));
        assert_eq!(slot_of(pr, ROOT).unwrap().cover(), None);
        assert!(!any_locked());
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
    }

    /// The regress's `access`: the answers of access(2) for `R_OK`, `W_OK`, `X_OK` and `F_OK`
    /// on a file unveiled with each set of permissions, "/" unveiled "rwxc". access(2) asks
    /// unveil for `r`, and for `w` besides when it asks to write.
    #[test]
    fn the_regress_s_access_table() {
        const TABLE: &[(&[u8], &[u8; 4])] = &[
            (b"", b"----"),
            (b"r", b"R-XF"),
            (b"w", b"----"),
            (b"x", b"----"),
            (b"c", b"----"),
            (b"rw", b"RWXF"),
            (b"rx", b"R-XF"),
            (b"rc", b"R-XF"),
            (b"wx", b"----"),
            (b"wc", b"----"),
            (b"xc", b"----"),
            (b"rwx", b"RWXF"),
            (b"rwc", b"RWXF"),
            (b"rxc", b"R-XF"),
            (b"wxc", b"----"),
            (b"rwxc", b"RWXF"),
        ];
        let (_g, p) = setup();
        for &(permissions, want) in TABLE {
            assert_eq!(unveil(p, b"/", b"rwxc"), Ok(()));
            assert_eq!(unveil(p, b"/a/b", permissions), Ok(()));
            // A directory's flags refuse as a name's do, but for "", which hides it.
            assert_eq!(unveil(p, b"/a/c", permissions), Ok(()));
            for (i, amode) in [4, 2, 1, 0].into_iter().enumerate() {
                let refused = |e| if want[i] == b'-' { Err(e) } else { Ok(()) };
                let hidden = if permissions.is_empty() {
                    Errno::ENOENT
                } else {
                    Errno::EACCES
                };
                let at = std::format!("{permissions:?} {amode}");
                assert_eq!(
                    sys_access(p, up(0, b"/a/b"), amode),
                    refused(Errno::EACCES),
                    "{at}"
                );
                assert_eq!(
                    sys_access(p, up(0, b"/a/c"), amode),
                    refused(hidden),
                    "{at}"
                );
            }
            unveil_destroy(p.process());
        }
    }

    /// Cases of the regress's `syscalls.c`: the unveils, then lookups with their answers.
    #[test]
    fn the_regress_s_system_calls() {
        const NO: Result<(), Errno> = Err(Errno::ENOENT);
        const DENIED: Result<(), Errno> = Err(Errno::EACCES);
        type Unveils = &'static [(&'static [u8], &'static [u8])];
        type Lookups = &'static [(&'static [u8], u8, Result<(), Errno>)];
        const CASES: &[(&str, Unveils, Lookups)] = &[
            (
                "test_opendir",
                &[(b"/a", b"rwxc")],
                &[
                    (b"/a", R, Ok(())),
                    (b"/dev", R, NO),
                    (b"//a/.", R, Ok(())),
                    (b"//a/..", R, NO),
                    (b"//a/c", R, Ok(())),
                    (b"//a/c/../c", R, Ok(())),
                    (b"//a/../../a/c", R, Ok(())),
                    (b"//dev/console", R, NO),
                    (b"/a/../../dev/console", R, NO),
                ],
            ),
            (
                "test_r",
                &[(b"/a/b", b"r"), (b"/", b"")],
                &[(b"/a/b", R, Ok(())), (b"/a/b", R | W, DENIED)],
            ),
            (
                "test_rw",
                &[(b"/a/b", b"rw"), (b"/", b"")],
                &[(b"/a/b", R | W, Ok(())), (b"/a/b", R, Ok(()))],
            ),
            (
                "test_x",
                &[(b"/a/b", b"x"), (b"/", b"")],
                &[(b"/a/b", R, DENIED), (b"/f", R | W, NO)],
            ),
            (
                "test_noflags",
                &[(b"/a/b", b"rwxc"), (b"/a", b"rwxc"), (b"/a", b"")],
                &[(b"/a/c", R, NO), (b"/a/b", R | W, Ok(()))],
            ),
            (
                "test_parent_dir",
                &[(b"/a", b"rwxc"), (b"/a/c/d", b"")],
                &[
                    (b"/a/c/d", R, NO),
                    (b"/a/c/d/..", R, Ok(())),
                    (b"/a/c/d/../../b", R, Ok(())),
                    (b"/a/c/d/../../../f", R, NO),
                ],
            ),
            (
                "test_slash",
                &[(b"/bin", b"x"), (b"/", b"")],
                &[(b"/", R, NO), (b"/f", R, NO)],
            ),
            (
                "test_dotdotup",
                &[(b"/a/c/d/hello", b"rwxc")],
                &[(b"/a/c/d/../../../../f", R, NO), (b"/a/c/d", R, NO)],
            ),
            (
                "test_intermediate_node",
                &[(b"/", b"rx"), (b"/a/c", b"rwx")],
                &[
                    (b"/a", R, Ok(())),
                    (b"/a", W, DENIED),
                    (b"/a/c/d", W, Ok(())),
                    (b"/a/c/..", W, DENIED),
                    (b"/a/c/../b", R, Ok(())),
                ],
            ),
            (
                "test_noaccess_node",
                &[(b"/", b"r"), (b"/a", b"rwc"), (b"/a/c", b"")],
                &[
                    (b"/a/b", W, Ok(())),
                    (b"/a/c", R, NO),
                    (b"/a/c/d", R, NO),
                    (b"/a/c/../b", W, Ok(())),
                    (b"/f", R, Ok(())),
                    (b"/f", W, DENIED),
                ],
            ),
        ];
        let (_g, p) = setup();
        for (name, unveils, lookups) in CASES {
            for (path, permissions) in *unveils {
                assert_eq!(unveil(p, path, permissions), Ok(()), "{name} {path:?}");
            }
            for (path, want, answer) in *lookups {
                assert_eq!(access(p, path, *want), *answer, "{name} {path:?} {want:#x}");
                assert_eq!(violated(p.process()), answer.is_err(), "{name} {path:?}");
            }
            unveil_destroy(p.process());
        }
        assert_eq!(uvcounts(), [0; N]);
    }

    /// The regress's `unveil-unmount`: a file system in which a process unveiled something is
    /// unmounted once the process is gone, and while it is still there; what it had unveiled
    /// there stays hidden.
    #[test]
    fn an_unveil_does_not_keep_a_file_system_mounted() {
        let (_g, p) = setup();
        let pr = p.process();
        let umount = another_thread(2);
        let root = rootvnode::<G>().unwrap();
        TestGlue::tables()
            .allprocess
            .insert_head(&mut klock::witness(), p.process_ref().as_pin());
        /// One program of the regress: what it does before it exits.
        type Program = fn(&'static T);
        let programs: [(&str, Program); 6] = [
            ("unveil-chdir", |p| {
                assert_eq!(sys_chdir(p, up(0, b"/")), Ok(()));
                assert_eq!(unveil(p, b"dev", b""), Ok(()));
                assert_eq!(access(p, b"dev/f", R), Err(Errno::ENOENT));
            }),
            ("unveil-chroot", |p| {
                assert_eq!(sys_chroot(p, up(0, b"/dev")), Ok(()));
                assert_eq!(unveil(p, b"/", b""), Ok(()));
                assert_eq!(access(p, b"/f", R), Err(Errno::ENOENT));
                // The regress's process exits: its root goes with it.
                vrele(p.fd().rdir().unwrap());
                p.fd().set_rdir(None);
            }),
            ("unveil-perm", |p| {
                assert_eq!(unveil(p, b"/dev/a", b""), Ok(()));
                assert_eq!(access(p, b"/dev/a/b", R), Err(Errno::ENOENT));
            }),
            ("unveil-perm file", |p| {
                assert_eq!(unveil(p, b"/dev/a/b", b"w"), Ok(()));
                assert_eq!(access(p, b"/dev/a/b", R), Err(Errno::EACCES));
                assert_eq!(unveil(p, b"/dev/nonexistent", b"r"), Ok(()));
            }),
            ("unveil-unlink", |p| {
                assert_eq!(unveil(p, b"/dev/a", b"r"), Ok(()));
                assert_eq!(unveil_lock(p), Ok(()));
                assert_eq!(sys_unlink(p, up(0, b"/dev/a/b")), Err(Errno::EACCES));
            }),
            ("nested covers", |p| {
                assert_eq!(unveil(p, b"/dev", b"r"), Ok(()));
                assert_eq!(unveil(p, b"/dev/a/c", b"rw"), Ok(()));
                assert_eq!(unveil(p, b"/dev/a/b", b"x"), Ok(()));
                assert_eq!(unveil(p, b"/", b""), Ok(()));
            }),
        ];
        for (name, program) in programs {
            for exits in [true, false] {
                let dev = testfs::vget_node(root.mount().unwrap(), DEV).unwrap();
                let _ = crate::fs::vops::vop_unlock(dev);
                let mp = mount_on(dev);
                let in_use = pr.ps_uvncount.get();
                assert_eq!(in_use, 0);
                program(p);
                if exits {
                    unveil_destroy(pr);
                }
                assert_eq!(sys_unmount(umount, up(2, b"/dev"), 0), Ok(()), "{name}");
                assert!(!mp.is_listed());
                if !exits {
                    // Its slots and names stay, under no directory: nothing of it is seen.
                    assert!(pr.ps_uvvcount.get() > 0);
                    assert_eq!(access(p, b"/a/b", R), Err(Errno::ENOENT), "{name}");
                    assert_eq!(access(p, b"/dev/console", R), Err(Errno::ENOENT));
                }
                unveil_destroy(pr);
                pr.ps_uvdone.set(false);
                assert_eq!((pr.ps_uvvcount.get(), pr.ps_uvncount.get()), (0, 0));
                assert_eq!(uvcounts(), [0; N], "{name}");
            }
        }
        TestGlue::tables()
            .allprocess
            .remove(&mut klock::witness(), pr);
    }

    /// An `unveil(2)` that works the covers out again after an unmount emptied a slot
    /// (docs/OPENBSD_BUGS.md 721: the C hands the slot's NULL vnode to `unveil_find_cover`,
    /// which reads its flags).
    #[test]
    fn an_emptied_slot_has_no_cover_to_look_for() {
        let (_g, p) = setup();
        let pr = p.process();
        let umount = another_thread(2);
        let all = &TestGlue::tables().allprocess;
        all.insert_head(&mut klock::witness(), p.process_ref().as_pin());
        let dev = testfs::vget_node(rootvnode::<G>().and_then(Vnode::mount).unwrap(), DEV).unwrap();
        let _ = crate::fs::vops::vop_unlock(dev);
        let _ = mount_on(dev);

        assert_eq!(unveil(p, b"/dev/a", b"r"), Ok(()));
        assert_eq!(slots(pr)[0].cover(), None);
        assert_eq!(sys_unmount(umount, up(2, b"/dev"), 0), Ok(()));
        assert!(slots(pr)[0].uv_vp.is_none());
        // Covered by nothing either: the emptied slot is one to re-check.
        assert_eq!(unveil(p, b"/a", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/", b"x"), Ok(()));
        let covers: Vec<UvIdx> = slots(pr).iter().map(Unveil::cover).collect();
        assert_eq!(covers, [None, Some(2), None]);
        assert_eq!(access(p, b"/a/b", R), Ok(()));
        assert_eq!(access(p, b"/dev/console", X), Ok(()));
        all.remove(&mut klock::witness(), pr);
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
    }

    /// A `chroot(2)`ed process whose current directory is outside its root
    /// (docs/OPENBSD_BUGS.md 720): the walk for a cover ends at the system's root, where the
    /// C's goes round for ever.
    #[test]
    fn a_directory_outside_the_root_has_no_cover() {
        let (_g, p) = setup();
        let pr = p.process();
        assert_eq!(sys_chdir(p, up(0, b"/a/c")), Ok(()));
        assert_eq!(sys_chroot(p, up(0, b"/dev")), Ok(()));
        assert_eq!(unveil(p, b".", b"r"), Ok(()));
        assert_eq!(slots(pr)[0].cover(), None);
        assert_eq!(access(p, b"d", R), Ok(()));
        assert_eq!(access(p, b"d", W), Err(Errno::EACCES));
        assert_eq!(access(p, b"../b", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"/console", R), Err(Errno::ENOENT));
        // The new root, unveiled, covers what is beneath it and nothing outside.
        assert_eq!(unveil(p, b"/", b"r"), Ok(()));
        assert_eq!(slots(pr)[0].cover(), None);
        assert_eq!(access(p, b"/console", R), Ok(()));
        assert_eq!(access(p, b"/../console", R), Ok(()));
        assert_eq!(access(p, b"../b", R), Err(Errno::ENOENT));
        unveil_destroy(pr);

        // A name in the system's root: its directory's `..` is itself, so the slot covers
        // itself, and the walk over the covers ends there.
        assert_eq!(unveil(p, b"../../f", b"r"), Ok(()));
        assert_eq!(slots(pr)[0].cover(), Some(0));
        assert_eq!(access(p, b"../../f", R), Ok(()));
        assert_eq!(access(p, b"../../a", R), Err(Errno::ENOENT));
        assert_eq!(access(p, b"d", R), Err(Errno::ENOENT));
        unveil_destroy(pr);
        assert_eq!(uvcounts(), [0; N]);
        vrele(p.fd().rdir().unwrap());
        p.fd().set_rdir(None);
    }

    /// Two directories that change places between two `unveil(2)`s cover each other
    /// (docs/OPENBSD_BUGS.md 722): a lookup under either ends, and sees nothing; the C goes
    /// from one to the other for ever.
    #[test]
    fn a_ring_of_covers_ends() {
        let (_g, p) = setup();
        let pr = p.process();
        let other = another_thread(2);
        let outer = tree_add(b"outer", ROOT, Kind::Dir, None);
        let inner = tree_add(b"inner", outer, Kind::Dir, None);
        tree_add(b"file", outer, Kind::Reg, None);

        assert_eq!(unveil(p, b"/outer/x", b"r"), Ok(()));
        assert_eq!(unveil(p, b"/outer/inner/y", b"r"), Ok(()));
        let covers =
            |pr: &Process<G>| -> Vec<UvIdx> { slots(pr).iter().map(Unveil::cover).collect() };
        assert_eq!(covers(pr), [None, Some(0)]);
        // Another process turns /outer/inner into /inner/outer.
        let rename = |from: &[u8], to: &[u8]| sys_rename(other, up(2, from), up(3, to));
        assert_eq!(rename(b"/outer/inner", b"/inner"), Ok(()));
        assert_eq!(rename(b"/outer", b"/inner/outer"), Ok(()));
        for i in [outer, inner] {
            crate::fs::cache::cache_purge(vnode_of(i).unwrap());
        }
        // The next slot has no cover, as slot 0, which is worked out again; slot 1 is not.
        assert_eq!(unveil(p, b"/a/w", b"r"), Ok(()));
        assert_eq!(covers(pr), [Some(1), Some(0), None]);

        assert_eq!(access(p, b"/inner/outer/file", R), Err(Errno::ENOENT));
        assert!(violated(pr));
        assert_eq!(access(p, b"/inner", R), Err(Errno::ENOENT));
        // A slot of the ring that says something still decides.
        assert_eq!(unveil(p, b"/inner", b"r"), Ok(()));
        assert_eq!(access(p, b"/inner/outer/file", R), Ok(()));
        assert_eq!(access(p, b"/inner/outer/file", W), Err(Errno::EACCES));
        unveil_destroy(pr);
        assert_eq!(vnode_of(outer).map(Vnode::uvcount), Some(0));
        assert_eq!(uvcounts(), [0; N]);
    }

    /// Marsaglia's xorshift64.
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick<V: Copy>(&mut self, from: &[V]) -> V {
            from[self.below(from.len())]
        }
    }

    /// unveil(2) as its manual page tells it, over the test file system's tree and with no
    /// table, no covers and no match: an unveiled name decides for itself; anything else is
    /// the nearest unveiled directory's at or above it.
    #[derive(Clone, Default)]
    struct Model {
        /// The directories in the table, with their flags once they are unveiled themselves.
        dirs: BTreeMap<usize, Option<u8>>,
        /// The names, by directory.
        names: BTreeMap<(usize, Vec<u8>), u8>,
    }

    /// What a path leads to: the directory, the last component's name, the node if there is
    /// one.
    type Found = (usize, Vec<u8>, Option<usize>);

    impl Model {
        /// Follows `path` from the directory `cwd`; a missing last component is found with no
        /// node.
        fn resolve(cwd: usize, path: &[u8]) -> Result<Found, Errno> {
            let split = |path: &[u8]| -> VecDeque<Vec<u8>> {
                path.split(|&c| c == b'/')
                    .filter(|c| !c.is_empty())
                    .map(<[u8]>::to_vec)
                    .collect()
            };
            let mut at = if path[0] == b'/' { ROOT } else { cwd };
            let mut todo = split(path);
            let mut found = (at, b"/".to_vec(), Some(at));
            while let Some(name) = todo.pop_front() {
                let dir = testfs::tree_node(at).unwrap();
                if !matches!(dir.kind, Kind::Dir) {
                    return Err(Errno::ENOTDIR);
                }
                let node = match &name[..] {
                    b"." => Some(at),
                    b".." => Some(dir.parent),
                    name => testfs::tree_find(at, name),
                };
                match node.map(|i| (i, testfs::tree_node(i).unwrap().kind)) {
                    None if todo.is_empty() => return Ok((at, name, None)),
                    None => return Err(Errno::ENOENT),
                    Some((_, Kind::Lnk(target))) => {
                        if target[0] == b'/' {
                            at = ROOT;
                        }
                        let mut path = split(target);
                        path.append(&mut todo);
                        todo = path;
                    }
                    Some((i, _)) => {
                        found = (at, name, Some(i));
                        at = i;
                    }
                }
            }
            Ok(found)
        }

        /// What `unveil(path, permissions)` does.
        fn unveil(&mut self, found: Result<Found, Errno>, permissions: &[u8]) -> Result<(), Errno> {
            let (dir, name, node) = found?;
            let mut flags = UNVEIL_USERSET;
            for c in permissions {
                flags |= match c {
                    b'r' => R,
                    b'w' => W,
                    b'x' => X,
                    b'c' => CR,
                    _ => return Err(Errno::EINVAL),
                };
            }
            match node.filter(|&i| Self::is_dir(i)) {
                Some(i) => {
                    self.dirs.insert(i, Some(flags));
                }
                None => {
                    self.dirs.entry(dir).or_insert(None);
                    self.names.insert((dir, name), flags);
                }
            }
            Ok(())
        }

        fn is_dir(i: usize) -> bool {
            matches!(testfs::tree_node(i).unwrap().kind, Kind::Dir)
        }

        /// Whether a lookup that found `found` may have `want`.
        fn allows(&self, found: &Found, want: u8) -> Result<(), Errno> {
            if self.dirs.is_empty() {
                return Ok(());
            }
            let (dir, name, node) = found;
            let mut at = match *node {
                Some(i) if Self::is_dir(i) => i,
                _ => {
                    if let Some(flags) = self.names.get(&(*dir, name.clone())) {
                        return if want & !flags == 0 {
                            Ok(())
                        } else {
                            Err(Errno::EACCES)
                        };
                    }
                    *dir
                }
            };
            loop {
                if let Some(Some(flags)) = self.dirs.get(&at) {
                    return if want & !flags == 0 {
                        Ok(())
                    } else if flags & UNVEIL_MASK != 0 {
                        Err(Errno::EACCES)
                    } else {
                        Err(Errno::ENOENT)
                    };
                }
                if at == ROOT {
                    return Err(Errno::ENOENT);
                }
                at = testfs::tree_node(at).unwrap().parent;
            }
        }

        /// The process's table is what the model says: the slots, their flags, their names
        /// and their covers.
        fn is_table_of(&self, pr: &Process<G>) {
            assert_eq!(pr.ps_uvactive.get(), !self.dirs.is_empty());
            assert_eq!(slots(pr).len(), self.dirs.len());
            assert_eq!(pr.ps_uvncount.get() as usize, self.names.len());
            for (&dir, &flags) in &self.dirs {
                let uv = slot_of(pr, dir).unwrap();
                assert_eq!(uv.uv_flags.get(), flags.unwrap_or(0));
                let mut at = dir;
                let mut cover = None;
                while at != ROOT && cover.is_none() {
                    at = testfs::tree_node(at).unwrap().parent;
                    cover = self.dirs.contains_key(&at).then_some(at);
                }
                let of = slot(pr, uv.cover()).and_then(|uv| uv.uv_vp.get());
                let of = of.map(|vp| testfs::node_of(vp).unwrap().idx);
                assert_eq!(of, cover, "the cover of {dir}");
            }
            for ((dir, name), &flags) in &self.names {
                let uv = slot_of(pr, *dir).unwrap();
                assert_eq!(unveil_namelookup(uv, name), Some(flags));
            }
        }
    }

    /// Random unveils, lookups, creations, changes of directory and forks: every answer and
    /// every table is the model's.
    #[test]
    fn random_unveils_answer_as_the_manual_page() {
        const COMPONENTS: &[&[u8]] = &[
            b"a", b"a", b"b", b"c", b"c", b"d", b"f", b"dev", b"console", b"lnk", b"abs", b"new",
            b".", b"..", b"..",
        ];
        const PERMISSIONS: &[&[u8]] = &[
            b"", b"r", b"r", b"w", b"x", b"c", b"rw", b"rx", b"wc", b"rwx", b"rwxc", b"q",
        ];
        const DIRS: &[usize] = &[ROOT, A, C, D, DEV];
        let (_g, p) = setup();
        crate::testutil::set_copy_kernel(true);
        let pr = p.process();
        let root = rootvnode::<G>().and_then(Vnode::mount).unwrap();
        let mut rng = Rng(0x9a_5eed);
        let mut answers = BTreeMap::new();
        let mut cwd = ROOT;
        for round in 0..300 {
            let mut model = Model::default();
            let mut children: Vec<(ProcessRef<G>, Model)> = Vec::new();
            for _ in 0..40 {
                let mut path = Vec::new();
                for i in 0..1 + rng.below(5) {
                    if i > 0 || rng.below(3) > 0 {
                        path.push(b'/');
                    }
                    path.extend_from_slice(rng.pick(COMPONENTS));
                }
                let found = Model::resolve(cwd, &path);
                let at = std::format!(
                    "round {round}: {} from {cwd}",
                    std::string::String::from_utf8_lossy(&path)
                );
                match rng.below(16) {
                    0..=4 => {
                        let permissions = rng.pick(PERMISSIONS);
                        let want = model.unveil(found, permissions);
                        assert_eq!(unveil(p, &path, permissions), want, "unveil {at}");
                        model.is_table_of(pr);
                    }
                    5 => {
                        cwd = rng.pick(DIRS);
                        let vp = testfs::vget_node(root, cwd).unwrap();
                        let _ = crate::fs::vops::vop_unlock(vp);
                        vrele(p.fd().replace_cdir(Some(vp)).unwrap());
                    }
                    6 if children.len() < 2 => {
                        let child: ProcessRef<G> = process_alloc(100);
                        unveil_copy(pr, &child);
                        children.push((child, model.clone()));
                    }
                    7 | 8 if !path.ends_with(b".") => {
                        // As open(2) with O_CREAT looks its path up.
                        let want = found.and_then(|found| {
                            if found.0 == D && found.2.is_none() {
                                return Err(Errno::EACCES);
                            }
                            model.allows(&found, CR | W).map(|()| found.2)
                        });
                        let flags = FOLLOW | LOCKPARENT | LOCKLEAF;
                        assert_eq!(look(p, &path, CREATE, flags, CR | W), want, "create {at}");
                    }
                    _ => {
                        let flags = rng.below(16) as u8;
                        let want = found.and_then(|found| match found.2 {
                            None => Err(Errno::ENOENT),
                            node => model.allows(&found, flags).map(|()| node),
                        });
                        let got = look(p, &path, LOOKUP, FOLLOW, flags);
                        assert_eq!(got, want, "{flags:#x} {at}");
                        *answers.entry(got.err().map(|e| e as i32)).or_insert(0) += 1;
                    }
                }
            }
            model.is_table_of(pr);
            unveil_destroy(pr);
            for (child, model) in children {
                model.is_table_of(&child);
                unveil_destroy(&child);
            }
            assert_eq!(uvcounts(), [0; N]);
        }
        // Every kind of answer came up often enough to mean something.
        for e in [None, Some(Errno::EACCES), Some(Errno::ENOENT)] {
            let n = answers.get(&e.map(|e| e as i32)).copied().unwrap_or(0);
            assert!(n > 100, "{answers:?}");
        }
        crate::testutil::set_copy_kernel(false);
    }
}
/* </TESTS> */

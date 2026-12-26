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
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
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
 *	@(#)ufs_ihash.c	8.4 (Berkeley) 12/30/93
 */
/* </LICENSES> */

/* <CODE> */
//! The inode hash: the in-core inodes of every UFS mount, found by device and inode number
//! (`ufs_ihashget`), so that a file has one vnode however it is reached.
//!
//! Upstream: sys/ufs/ufs/ufs_ihash.c @ 3ce1f3f79392
//! LZ: sys/ufs/ufs/ufs_ihash.rs@3c62ede68802
//!
//! The chains are picked by a SipHash of the pair under a random key, so that an attacker
//! cannot predict which inodes collide.
//!
//! ## Deviations
//! - `ihashtbl`, `ihash` (the table's size - 1) and `ihashkey` are one [`Ihash`] in the glue's
//!   VFS tables (`UfsTables`), made by `ufs_ihashinit` (from `ufs_init`, before any mount).
//! - `ufs_ihashrem`'s `i_hash.le_prev == NULL` test (an inode that was never hashed) is the
//!   `IN_HASHED` test that follows it: the flag is set exactly when the inode is linked. The
//!   `DIAGNOSTIC` clearing of the links is the list's own (an unlinked entry holds none).
//! - The `EXT2FS` branch of `ufs_ihashget` (`IS_EXT2_VNODE`: an ext2fs inode's link count is
//!   `i_e2fs_nlink`, an unsigned 16 bits, so `<= 0` is `== 0`) reads the count from the
//!   inode's `Dinode::Ext2` (N5.6c3; before, from the glue's `FileGlue::inode_e2fs_nlink`).
//! - `ufs_ihashget` also gives back and looks again for an inode without a dinode, which
//!   the C's validity test (ufs_ihash.c:104-113) reads through its NULL `i_din1`/`i_e2din`:
//!   `ffs_vget` (ffs_vfsops.c:1249-1260) and `ext2fs_vget` (ext2fs_vfsops.c:885-897) `vput`
//!   the hashed inode of a failed `bread`,
//!   and a caller that slept in `vget` on it meanwhile wakes with that inode (the kernel
//!   would panic in [`Inode::din`]). The `vput` recycles it as `ufs_inactive` and
//!   `ext2fs_inactive` do for a NULL dinode (docs/OPENBSD_BUGS.md, row 66).
//! - `ufs_ihashget` answers `ENOENT` for an inode that has no name left but whose number is not
//!   free yet, since another thread has it open or as its current directory. The C (:104-125)
//!   gives it back and looks again until that thread lets it go, which may be never: a lookup of
//!   `..` in a directory removed with its parent meanwhile, and an NFS request for a file
//!   removed while open on the server, spin in the kernel (docs/OPENBSD_BUGS.md, row 1032).
//!   Only an inode that was freed is waited for, as there: the number may be a new file's by
//!   then. And only while those who have it wait for its lock, to find it freed and give it
//!   back: one that holds it otherwise got it by a damaged directory's entry for a free inode,
//!   and may be the caller, as rename(2) is, whom the C lets spin for ever
//!   (docs/OPENBSD_BUGS.md, row 1078). `ufs_fhtovp` and `ext2fs_fhtovp` make it `ESTALE`.
//! - The C has no [`ufs_ihash_in_use`], which the allocators of inodes ask (row 1070).
//! - `arc4random_buf(&ihashkey, ..)` is four `arc4random()` words of the same generator (the
//!   kernel reaches `rnd.c` a word at a time, `hal::random`): `fs::subr::siphash_key`, shared
//!   with msdosfs's denode hash since N5.7c2.
//! - A chain is a `PinList`, 40 bytes (its head and the kernel lock's key) where the C's
//!   `LIST_HEAD` is 8, so the table `hashinit` makes in `M_UFSMNT` is about five times the C's
//!   and `vmstat -m`'s "UFS mount" MemUse grows by that much. No `diff-openbsd` scenario
//!   prints it; recorded here, not changed (a pool's or a malloc type's size follows its type,
//!   the standing rule).
//! - `hashinit` is the kernel's shared `fs::subr::hashinit` over the chains' adapter (N5.7c2,
//!   msdosfs's denode hash its other user), the C's kern_subr.c one; kernel::proc's and
//!   kernel::vm::aobj's private ones (other buckets) stay N12's list.
//!
//! ## Redesign
//! - LZ's chains of `sys/queue.rs` `ListHead`s in a `StaticCell`, linked and unlinked in
//!   `unsafe` blocks whose argument was the kernel lock (sys/ufs/ufs/ufs_ihash.rs:48-60,
//!   :205-226) -> `hal::ds::pinlist::PinList`s of the pinned inodes (pool items, unlinked by
//!   `ufs_reclaim` before the last handle drops them), bound to the kernel lock: a walk takes
//!   `klock::reader()` (a per-CPU count, no interrupt level), an insertion or a removal
//!   `klock::witness()` (the C's `XXXLOCKING` made the kernel lock's witness). The witness
//!   raises the interrupt level for its section: one spl pair per `ufs_ihashins` and per
//!   `ufs_ihashrem` of a hashed inode (once in an inode's life each), where the C has none:
//!   docs/ROADMAP.md N12's row (D-N5.3-2's witness without the IPL raise removes it).
//! - The table in a `ReadMostly` cell (`UfsTables::ihash`), read by every operation (two
//!   atomics), so the host tests can start each test's file systems afresh (`ufs_test_reset`
//!   forgets it) where the C makes it once.
//! - `ufs_ihash(dev, inum)` (`INOHASH`) is [`Ihash::chain`], the table's own.
//! - `ufs_ihashget` finds the inode's vnode under the reader and drops it before `vget`
//!   (which may sleep), as the C's `XXXLOCKING unlock hash list?` places the unlock: nothing
//!   can change between the walk and `vget`'s first test without a sleep, which the kernel
//!   lock's holder has not made.

use core::pin::Pin;

use hal::ds::pinlist::PinList;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock;
use libkern::hash::siphash::{SipHash24Ctx, SiphashKey};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Dev;

use super::dinode::Ufsino;
use super::inode::{IN_HASHED, Inode};
use super::ufsmount::M_UFSMNT;
use crate::assert::kpanic;
use crate::file::FileGlue;
use crate::fs::subr::{hashinit, siphash_key, vfs, vget, vput};
#[cfg(feature = "ext2fs")]
use crate::fs::ufs::ext2fs::ext2fs_extern::is_ext2_vnode;
use crate::fs::vnode::{LK_EXCLUSIVE, Vnode};
use crate::fs::vops::{vop_lock, vop_unlock};
use crate::proc::ProcGlue;

/// The inode hash's adapter of the glue `G` (`i_hash`, `ufs_glue_links!`).
type Chain<G> = PinList<<<G as ProcGlue>::FileGlue as FileGlue>::InodeHash>;

/// `ihashtbl`, `ihash` and `ihashkey`: the hash chains, the table's size - 1, the key.
pub struct Ihash<G: ProcGlue> {
    tbl: MArray<Chain<G>>,
    mask: u64,
    key: SiphashKey,
}

impl<G: ProcGlue> Ihash<G> {
    /// `ufs_ihash(dev, inum)` (`INOHASH`): the chain of the pair.
    fn chain(&self, dev: Dev, inum: Ufsino) -> &Chain<G> {
        let mut ctx = SipHash24Ctx::new(&self.key);
        ctx.update(&dev.to_ne_bytes());
        ctx.update(&inum.to_ne_bytes());
        &self.tbl[(ctx.end() & self.mask) as usize]
    }
}

/// The table, when `ufs_ihashinit` has made it: `panic(9)` before.
fn with_ihash<G: ProcGlue, R>(f: impl FnOnce(&Ihash<G>) -> R) -> R {
    let t = vfs::<G>().ufs.ihash.read();
    match t.as_ref() {
        Some(ih) => f(ih),
        None => kpanic(format_args!("ufs_ihash: no table")),
    }
}

/// `ufs_ihashinit`: initialize inode hash table: `hashinit(initialvnodes, M_UFSMNT,
/// M_WAITOK, &ihash)` and a random key.
pub fn ufs_ihashinit<G: ProcGlue>(initialvnodes: i32) {
    let Some((tbl, mask)) = hashinit(initialvnodes, M_UFSMNT, M_WAITOK) else {
        kpanic(format_args!("ufs_ihashinit: no memory"));
    };
    let ih = Ihash {
        tbl,
        mask,
        key: siphash_key(),
    };
    let old = vfs::<G>().ufs.ihash.replace(Some(ih));
    if old.is_some() {
        kpanic(format_args!("ufs_ihashinit: twice"));
    }
}

/// `ufs_ihashget(dev, inum)`: use the device/inum pair to find the incore inode, and return
/// its vnode, referenced and locked. If it is in core, but locked, wait for it. `ENOENT` when
/// its last name is gone, or it is free and held: another thread may keep it open for ever, and
/// the caller itself may hold it (the module's `## Deviations`).
pub fn ufs_ihashget<G: ProcGlue>(
    dev: Dev,
    inum: Ufsino,
) -> Result<Option<&'static Vnode<G>>, Errno> {
    'retry: loop {
        // XXXLOCKING lock hash list
        let found = with_ihash::<G, _>(|ih| {
            let r = klock::reader();
            ih.chain(dev, inum)
                .iter(&r)
                .find(|ip| ip.i_number == inum && ip.i_dev == dev)
                .map(Inode::itov)
        });
        // XXXLOCKING unlock hash list?
        let Some(vp) = found else {
            return Ok(None);
        };
        if vget(vp, LK_EXCLUSIVE).is_err() {
            continue 'retry;
        }
        // Check if the inode is valid.
        let ip = super::inode::vtoi(vp);
        if inode_invalid(vp, &ip) {
            let unlinked = !(ip.din_is_null() || inode_freed(vp, &ip));
            // Whether another holds it that does not wait for its lock here, to give it back
            // too: that may be the caller, or for ever.
            let held = i64::from(vp.usecount()) > 1 + i64::from(vp.lockcount());
            drop(ip);
            vput(vp);
            if unlinked || held {
                return Err(Errno::ENOENT);
            }
            // This should recycle the inode immediately, unless there are other threads
            // that try to access it. Pause to give the threads a chance to finish with the
            // inode.
            crate::sched::r#yield::<G>();
            continue 'retry;
        }

        return Ok(Some(vp));
    }
}

/// `ufs_ihashget`'s test of the inode `vget` gave it: one to give back (its `vput` recycles
/// it, `ufs_inactive`'s and `ext2fs_inactive`'s NULL test) and look for again. The C's
/// unlinked inode on a writable mount, and (not in the C: docs/OPENBSD_BUGS.md, row 66) an
/// inode without a dinode: `ffs_vget` and `ext2fs_vget` `vput` the inode of a failed `bread`
/// while it is hashed, so a caller that slept in `vget` meanwhile gets it with its dinode
/// still NULL, which the C's test then reads.
fn inode_invalid<G: ProcGlue>(vp: &Vnode<G>, ip: &Inode<G>) -> bool {
    ip.din_is_null() || unlinked_and_writable(vp, ip)
}

/// Whether the last reference to an unlinked inode is gone, so that its number is free for a
/// new file while its vnode is recycled: `ufs_inactive`'s mark (no mode) and
/// `ext2fs_inactive`'s (a deletion time).
fn inode_freed<G: ProcGlue>(vp: &Vnode<G>, ip: &Inode<G>) -> bool {
    #[cfg(feature = "ext2fs")]
    if is_ext2_vnode(vp) {
        let d = ip.i_e2din();
        return d.i_e2fs_mode() == 0 || d.i_e2fs_dtime() != 0;
    }
    #[cfg(not(feature = "ext2fs"))]
    let _ = vp;
    ip.dip_mode() == 0
}

/// `ufs_ihashget`'s test of a found inode: unlinked on a writable mount, so that the caller
/// gives it back (its `vput` recycles it) and looks again. The condition has been adapted from
/// `ufs_inactive()`.
fn unlinked_and_writable<G: ProcGlue>(vp: &Vnode<G>, ip: &Inode<G>) -> bool {
    let rdonly = vp.mount().is_some_and(|mp| !mp.takes_updates());
    // XXX DIP does not cover ext2fs so hack around this for now since this is using
    // ufs_ihashget as well.
    #[cfg(feature = "ext2fs")]
    let unlinked = if is_ext2_vnode(vp) {
        // An unsigned 16 bits: `<= 0` is `== 0`.
        ip.i_e2din().i_e2fs_nlink() == 0
    } else {
        ip.dip_nlink() <= 0
    };
    #[cfg(not(feature = "ext2fs"))]
    let unlinked = ip.dip_nlink() <= 0;
    unlinked && !rdonly
}

/// Whether the inode `inum` of the device `dev` is in core and a file, or one that is being
/// deleted: a map that says it is free contradicts it. Without the vnode's lock, which whoever
/// has it may keep until the caller lets go of the directory that it has (row 1070).
pub fn ufs_ihash_in_use<G: ProcGlue>(dev: Dev, inum: Ufsino) -> bool {
    with_ihash::<G, _>(|ih| {
        let r = klock::reader();
        ih.chain(dev, inum)
            .iter(&r)
            .find(|ip| ip.i_number == inum && ip.i_dev == dev)
            .is_some_and(|ip| !ip.din_is_null() && in_use(ip))
    })
}

/// [`ufs_ihash_in_use`]'s test. An ext2fs inode keeps its mode and has a deletion time once it
/// is freed; one that has names is a file, whatever its deletion time is.
fn in_use<G: ProcGlue>(ip: &Inode<G>) -> bool {
    #[cfg(feature = "ext2fs")]
    if is_ext2_vnode(ip.itov()) {
        let d = ip.i_e2din();
        return d.i_e2fs_mode() != 0 && (d.i_e2fs_nlink() != 0 || d.i_e2fs_dtime() == 0);
    }
    !inode_freed(ip.itov(), ip)
}

/// `ufs_ihashins(ip)`: insert the inode into the hash table, and return it locked. `EEXIST`
/// (with the inode unlocked) when the pair is hashed already.
pub fn ufs_ihashins<G: ProcGlue>(ip: Pin<&Inode<G>>) -> Result<(), Errno> {
    let dev = ip.i_dev;
    let inum = ip.i_number;

    // lock the inode, then put it on the appropriate hash list
    let _ = vop_lock(ip.itov(), LK_EXCLUSIVE);

    // XXXLOCKING lock hash list
    let hashed = with_ihash::<G, _>(|ih| {
        let mut w = klock::witness();
        let chain = ih.chain(dev, inum);
        if chain
            .iter(&w)
            .any(|curip| inum == curip.i_number && dev == curip.i_dev)
        {
            // XXXLOCKING unlock hash list?
            return false;
        }
        ip.set_flag(IN_HASHED);
        chain.insert_head(&mut w, ip);
        // XXXLOCKING unlock hash list?
        true
    });
    if !hashed {
        let _ = vop_unlock(ip.itov());
        return Err(Errno::EEXIST);
    }
    Ok(())
}

/// `ufs_ihashrem(ip)`: remove the inode from the hash table.
pub fn ufs_ihashrem<G: ProcGlue>(ip: &Inode<G>) {
    // XXXLOCKING lock hash list
    if ip.i_flag.get() & IN_HASHED != 0 {
        with_ihash::<G, _>(|ih| {
            let mut w = klock::witness();
            ih.chain(ip.i_dev, ip.i_number).remove(&mut w, ip);
        });
        ip.clr_flag(IN_HASHED);
    }
    // XXXLOCKING unlock hash list?
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::cpu::intr::IPL_NONE;
    use hal::mem::pool::{BoxPool, PR_WAITOK, PoolArc, TypedPool};

    use sysdefs::fs::mount::MNT_RDONLY;

    use super::*;
    use crate::fs::subr::vput;
    use crate::fs::testfs::{B, TestGlue, setup, setup_root, vget_node};
    use crate::fs::ufs::ufs::dinode::Ufs1Dinode;
    use crate::fs::ufs::ufs::inode::{Dinode, InodeInit, InodeRef, Ufs1Din, vtoi};
    use crate::fs::ufs::ufs::ufsmount::UM_UFS1;
    use crate::fs::vnode::VREG;
    use crate::testutil::test_vnode;

    /// The tests' `ffs_ino_pool` and `ffs_dinode1_pool`.
    static INODES: TypedPool<Inode<TestGlue>> = TypedPool::new();
    static DINO1: BoxPool<Ufs1Din> = BoxPool::new();

    /// The test thread's VFS tables afresh, the pools (made once per process), the hash.
    fn hash_setup() -> std::sync::MutexGuard<'static, ()> {
        let g = setup();
        let _ = INODES.init_recorded(IPL_NONE, PR_WAITOK, "ffsino");
        let _ = DINO1.init(IPL_NONE, PR_WAITOK, "dino1pl");
        ufs_ihashinit::<TestGlue>(64);
        g
    }

    /// A vnode holding a new inode `(dev, ino)` with a UFS1 dinode of `nlink` links, as
    /// `ffs_vget` makes them (the vnode's node is one handle, the one returned another).
    fn inode(dev: Dev, ino: Ufsino, nlink: i16) -> (&'static Vnode<TestGlue>, InodeRef<TestGlue>) {
        let vp = test_vnode::<TestGlue>(VREG, 0);
        let ip = INODES
            .get_homed(PR_WAITOK, || {
                Inode::new(InodeInit {
                    vnode: Some(vp),
                    dev,
                    number: ino,
                    fstype: UM_UFS1,
                    ..InodeInit::default()
                })
            })
            .unwrap();
        let d = Ufs1Dinode {
            di_mode: 0o100644,
            di_nlink: nlink,
            ..Ufs1Dinode::default()
        };
        ip.set_din(Dinode::Ufs1(
            DINO1.get(PR_WAITOK, || Ufs1Din::new(&d)).unwrap(),
        ));
        vp.set_node(PoolArc::erase(ip.clone()));
        (vp, ip)
    }

    #[test]
    fn the_hash_finds_each_inode_by_device_and_number() {
        let _g = hash_setup();
        // 200 inodes on 64 chains: chains of several, walked to the right one.
        let made: Vec<_> = (0..200u32)
            .map(|i| inode(5 + (i % 3) as Dev, 100 + i, 1))
            .collect();
        for (_, ip) in &made {
            ufs_ihashins(ip.as_pin()).unwrap();
            assert_ne!(ip.i_flag.get() & IN_HASHED, 0);
        }
        for (i, (vp, _)) in made.iter().enumerate() {
            let dev = 5 + (i % 3) as Dev;
            let ino = 100 + i as Ufsino;
            let got = ufs_ihashget::<TestGlue>(dev, ino);
            assert!(
                got.unwrap().is_some_and(|v| core::ptr::eq(v, *vp)),
                "inode {i}"
            );
            assert_eq!(vp.usecount(), 2, "vget took a reference");
            vput(*vp);
            // The same number on another device is another file.
            assert!(ufs_ihashget::<TestGlue>(dev + 3, ino).unwrap().is_none());
        }
        assert!(ufs_ihashget::<TestGlue>(5, 99).unwrap().is_none());
        for (_, ip) in &made {
            ufs_ihashrem(ip);
        }
    }

    #[test]
    fn a_second_inode_of_a_pair_is_refused_and_a_removed_one_is_gone() {
        let _g = hash_setup();
        let (vp, ip) = inode(7, 2, 1);
        ufs_ihashins(ip.as_pin()).unwrap();
        // ffs_vget's race: another inode of the same pair is refused, and stays unhashed.
        let (_vp2, ip2) = inode(7, 2, 1);
        assert_eq!(ufs_ihashins(ip2.as_pin()), Err(Errno::EEXIST));
        assert_eq!(ip2.i_flag.get() & IN_HASHED, 0);
        // Never hashed: nothing to do (the C's `le_prev == NULL`).
        ufs_ihashrem(&ip2);
        let got = ufs_ihashget::<TestGlue>(7, 2).unwrap();
        assert!(got.is_some_and(|v| core::ptr::eq(v, vp)));
        vput(vp);
        // ufs_reclaim's removal: the pair is no longer found, the flag is clear, and the
        // inode can go once its handles do.
        ufs_ihashrem(&ip);
        assert_eq!(ip.i_flag.get() & IN_HASHED, 0);
        assert!(ufs_ihashget::<TestGlue>(7, 2).unwrap().is_none());
        assert!(!ip.i_hash.is_linked());
        drop(vp.take_node());
        assert_eq!(PoolArc::count(&ip), 1, "the test's handle alone");
    }

    /// An inode with no name left that someone has open is not waited for: `ENOENT`, with
    /// the other's reference alone (row 1032).
    #[test]
    fn an_unlinked_inode_in_use_is_no_inode() {
        let _g = hash_setup();
        let (vp, ip) = inode(7, 2, 0);
        ufs_ihashins(ip.as_pin()).unwrap();
        assert_eq!(vp.usecount(), 1);
        assert_eq!(ufs_ihashget::<TestGlue>(7, 2).err(), Some(Errno::ENOENT));
        assert_eq!(vp.usecount(), 1, "the reference taken is given back");
        assert!(!inode_freed(vp, &ip));
        ufs_ihashrem(&ip);
    }

    /// A free inode that someone holds by a damaged directory's entry is not waited for: the
    /// holder may be the caller (row 1078).
    #[test]
    fn a_free_inode_that_is_held_is_no_inode() {
        let _g = hash_setup();
        let (vp, ip) = inode(7, 2, 0);
        ufs_ihashins(ip.as_pin()).unwrap();
        ip.dip_set_mode(0);
        assert!(inode_freed(vp, &ip));
        assert_eq!(ufs_ihashget::<TestGlue>(7, 2).err(), Some(Errno::ENOENT));
        assert_eq!(vp.usecount(), 1, "the reference taken is given back");
        ufs_ihashrem(&ip);
    }

    /// One whose other holders wait for its lock is: they give it back, and its number may be
    /// a new file's. Here the one that waits never goes on.
    #[test]
    #[should_panic(expected = "this test waits for ever")]
    fn a_free_inode_that_others_wait_for_is_waited_for() {
        let _g = hash_setup();
        let (vp, ip) = inode(7, 2, 0);
        ufs_ihashins(ip.as_pin()).unwrap();
        ip.dip_set_mode(0);
        vp.vlock
            .get_mut(&mut crate::fs::vnode::VNODE_MTX.lock())
            .lockcount += 1;
        let _ = ufs_ihashget::<TestGlue>(7, 2);
    }

    #[test]
    fn vtoi_counts_a_handle_out_of_the_node() {
        let _g = hash_setup();
        let (vp, ip) = inode(9, 3, 1);
        assert_eq!(PoolArc::count(&ip), 2);
        let ip2 = vtoi(vp);
        assert!(PoolArc::ptr_eq(&ip, &ip2));
        assert_eq!(PoolArc::count(&ip), 3);
        drop(ip2);
        assert_eq!(PoolArc::count(&ip), 2);
        assert!(core::ptr::eq(ip.itov(), vp));
        drop(vp.take_node());
        assert_eq!(PoolArc::count(&ip), 1);
    }

    #[test]
    #[should_panic(expected = "has no inode")]
    fn vtoi_of_a_vnode_without_an_inode_panics() {
        let _g = hash_setup();
        let vp = test_vnode::<TestGlue>(VREG, 0);
        let _ = vtoi(vp);
    }

    #[test]
    #[should_panic(expected = "has no inode")]
    fn vtoi_of_another_file_systems_node_panics() {
        static OTHER: TypedPool<u64> = TypedPool::new();
        let _g = hash_setup();
        let _ = OTHER.init(IPL_NONE, PR_WAITOK, "othernode");
        let vp = test_vnode::<TestGlue>(VREG, 0);
        vp.set_node(PoolArc::erase(OTHER.get_shared(PR_WAITOK, || 7).unwrap()));
        let _ = vtoi(vp);
    }

    /// Inode `(dev, B)` of `links` links on a file of the root mount, hashed, its vnode
    /// unreferenced (on the free list) and unlocked, as an inode no one holds.
    fn hashed_file(
        dev: Dev,
        links: i16,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        &'static crate::fs::mount::Mount<TestGlue>,
        &'static Vnode<TestGlue>,
        InodeRef<TestGlue>,
    ) {
        let (g, mp) = setup_root();
        let _ = INODES.init_recorded(IPL_NONE, PR_WAITOK, "ffsino");
        let _ = DINO1.init(IPL_NONE, PR_WAITOK, "dino1pl");
        ufs_ihashinit::<TestGlue>(64);
        let vp = vget_node(mp, B).unwrap();
        let ip = INODES
            .get_homed(PR_WAITOK, || {
                Inode::new(InodeInit {
                    vnode: Some(vp),
                    mount: Some(mp),
                    dev,
                    number: B as Ufsino,
                    fstype: UM_UFS1,
                    ..InodeInit::default()
                })
            })
            .unwrap();
        let d = Ufs1Dinode {
            di_mode: 0o100644,
            di_nlink: links,
            ..Ufs1Dinode::default()
        };
        ip.set_din(Dinode::Ufs1(
            DINO1.get(PR_WAITOK, || Ufs1Din::new(&d)).unwrap(),
        ));
        vp.set_node(PoolArc::erase(ip.clone()));
        ufs_ihashins(ip.as_pin()).unwrap();
        vput(vp);
        assert_eq!(vp.usecount(), 0);
        (g, mp, vp, ip)
    }

    #[test]
    fn only_an_unlinked_inode_of_a_writable_mount_is_given_back() {
        // ufs_ihashget's test, the condition of ufs_inactive: the walk gives such an inode
        // back (vput, whose inactive recycles it, then a pause and the walk again).
        let (_g, mp, vp, ip) = hashed_file(11, 0);
        assert!(unlinked_and_writable(vp, &ip), "unlinked, writable");
        mp.set_flag(mp.flag() | MNT_RDONLY);
        assert!(!unlinked_and_writable(vp, &ip), "unlinked, read-only");
        mp.set_flag(mp.flag() & !MNT_RDONLY);
        ip.dip_set_nlink(1);
        assert!(!unlinked_and_writable(vp, &ip), "linked");
        ip.dip_set_nlink(-1);
        assert!(
            unlinked_and_writable(vp, &ip),
            "a negative count is unlinked too"
        );
        ufs_ihashrem(&ip);
        drop(vp.take_node());
    }

    #[test]
    fn an_inode_without_a_dinode_is_given_back() {
        // Row 66 (not in the C): the inode of a failed `bread`, which `ffs_vget` and
        // `ext2fs_vget` put while it is hashed, is not handed to a caller that waited in
        // `vget`: no dinode to read the link count from (the C reads NULL), on a writable
        // mount or a read-only one.
        let (_g, mp, vp, ip) = hashed_file(13, 1);
        assert!(!inode_invalid(vp, &ip), "linked, with its dinode");
        let vp2 = test_vnode::<TestGlue>(VREG, 0);
        let bare = INODES
            .get_homed(PR_WAITOK, || {
                Inode::new(InodeInit {
                    vnode: Some(vp2),
                    mount: Some(mp),
                    dev: 13,
                    number: 99,
                    fstype: UM_UFS1,
                    ..InodeInit::default()
                })
            })
            .unwrap();
        assert!(bare.din_is_null());
        assert!(inode_invalid(vp2, &bare), "writable");
        mp.set_flag(mp.flag() | MNT_RDONLY);
        assert!(inode_invalid(vp2, &bare), "read-only");
        assert!(!inode_invalid(vp, &ip), "the linked one still valid");
        mp.set_flag(mp.flag() & !MNT_RDONLY);
        ufs_ihashrem(&ip);
        drop(vp.take_node());
    }

    #[test]
    fn an_unlinked_inode_of_a_read_only_mount_is_returned() {
        let (_g, mp, vp, ip) = hashed_file(12, 0);
        mp.set_flag(mp.flag() | MNT_RDONLY);
        // ufs_inactive does not recycle there: the C hands the vnode over.
        let got = ufs_ihashget::<TestGlue>(12, B as Ufsino);
        assert!(got.unwrap().is_some_and(|v| core::ptr::eq(v, vp)));
        assert_eq!(vp.usecount(), 1);
        vput(vp);
        mp.set_flag(mp.flag() & !MNT_RDONLY);
        ufs_ihashrem(&ip);
        drop(vp.take_node());
    }
}
/* </TESTS> */

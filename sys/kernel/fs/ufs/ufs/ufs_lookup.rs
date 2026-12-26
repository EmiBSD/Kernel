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
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)ufs_lookup.c	8.9 (Berkeley) 8/11/94
 */
/* </LICENSES> */

/* <CODE> */
//! Directory operations: `ufs_lookup` (convert a component of a pathname into a locked
//! vnode, and find where a new entry would go), and the routines that check, add, remove and
//! rewrite directory entries (`ufs_direnter`, `ufs_dirremove`, `ufs_dirrewrite`), test a
//! directory for emptiness and walk `..` to keep renames from making loops.
//!
//! Upstream: sys/ufs/ufs/ufs_lookup.c @ 3ce1f3f79392
//! LZ: sys/ufs/ufs/ufs_lookup.rs@3c62ede68802
//!
//! ## Deviations
//! - `#ifdef UFS_DIRHASH` is feature `ufs_dirhash` (default, as GENERIC has the option).
//!   The dirhash's `goto foundentry`/`goto notfound` into the linear search are a `hashed`
//!   flag that skips the search, with `found` set by the dirhash path; `ufsdirhash_build`'s
//!   0 is `true`, `ufsdirhash_findfree`'s and `ufsdirhash_enduseful`'s -1 is `None`.
//! - A `struct direct *` into a directory block is an offset into the buffer's bytes, its
//!   members read and written by `dir.rs`'s accessors; `memmove` of an entry is
//!   `copy_within`.
//! - `dirchk` is the atomic [`DIRCHK`].
//! - `ufs_dirbadentry` returns `bool` (`true` for the C's 1, a bad entry) and takes the block
//!   and the entry's offset; `ufs_dirempty` returns `bool`.
//! - A damaged directory of a file system mounted read-write is an `EIO` of the lookup, and the
//!   file system takes no more changes, where the C's [`ufs_dirbad`] panics ("bad dir"); the
//!   next ones there are errors too, and no size is corrected; one of a file system mounted
//!   read-only is passed over with the C's line, as there. [`ufs_direnter`] looks at
//!   the entries of the slot that the lookup found before it moves the first: when they do not
//!   leave the room (the C's "compact1" and "compact2", or a write past the block, since the
//!   lookup checks them only with `dirchk`) it answers the same and changes nothing
//!   (`ufs_contradiction`, docs/OPENBSD_BUGS.md, row 1070). A directory that could not be written
//!   or shortened as asked loses its hash.
//! - [`ufs_direnter`] answers success once the entry is written, also when the directory cannot be
//!   shortened to its last one then: the C answers that error, and its callers take back the inode
//!   or the link of a name that is there (docs/OPENBSD_BUGS.md, row 1285).
//! - [`ufs_checkpath`] of a target in a cycle of `..` entries (a damaged or a crafted disk) is
//!   `EINVAL` with a line on the console; the C walks for ever, with the kernel lock held
//!   (docs/OPENBSD_BUGS.md, row 1019).
//! - A path whose last component is `..`, to be removed or renamed, gets the parent with the
//!   directory unlocked ([`lookup_parent`]), as every other lookup of `..` does; the C locks
//!   the parent with the directory held, against the order of every other lookup
//!   (docs/OPENBSD_BUGS.md, row 1032). When the caller wants both locked, whatever it will do
//!   with the name, neither is waited for with the other held
//!   ([`lookup_relock`](crate::fs::lookup::lookup_relock)); the C waits for the directory with
//!   the parent held, and a rename may have put the first above the second (row 1059).
//! - A lookup of `..` whose directory is moved or removed by another thread while it waits for the
//!   parent is made again ([`lookup_settled`]); the C goes on with the parent it read (row 1060).
//!   A directory with no name left that could not be emptied has no parent (`ENOENT`).
//! - [`ufs_dirremove`] and [`ufs_dirrewrite`] take the link count of the inode whose entry goes
//!   down once the directory's write has succeeded; the C before it, and it stays down when the
//!   write fails and the name is still on the disk (docs/OPENBSD_BUGS.md, row 1068). The
//!   dirhash, which has lost the entry by then, is freed.
//!
//! ## Redesign
//! - LZ's `ufs_lookup(&mut VopLookupArgs)` over `bsd`'s vnode and `VOP_*` adapters -> the
//!   kernel's `Vnops::lookup` shape (`dvp`, `vpp`, `cnp`) over the kernel's vnode, name cache
//!   and `vop_*` functions, generic over the glue, so the kernel's [`UfsVnops`] table calls
//!   it in one step and a test glue runs it over a double file system.
//! - A directory block is the busy buffer's token ([`BufRef`]) that the inode's
//!   `InodeOps::bufatoff` returns ([`bufatoff`]): its bytes are read and written through the
//!   token, so LZ's four `unsafe { bp.data() }` blocks are gone, and no block is lent to
//!   `bsd` and taken back on the way (each a section of the cache's lock). `UFS_BUF_ALLOC`
//!   the same ([`buf_alloc`]).
//! - The inode is an `InodeRef` (`vtoi`), held for the call; the credential's ids are read
//!   through `Cred::ucred` ([`ucred`]).
//! - `ufs_direnter`'s `newdirbp` (the soft dependency code's, unused in C and in LZ) is gone:
//!   its one caller, `ufs_mkdir`, has given the buffer's token to `VOP_BWRITE` before the
//!   call, and nothing reads it.
//! - N5.6c2: `vmount` is the crate's (`pub(crate)`), for ext2fs's lookup and vnode
//!   operations, which need the same helper (one helper, not a copy).
//!
//! [`UfsVnops`]: super::ufs_vnops::UfsVnops
//! [`ucred`]: super::ufs_vnops::ucred

use core::sync::atomic::{AtomicI32, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::types::Off;
use sysdefs::file::dirent::MAXNAMLEN;
use sysdefs::file::uio::UioRw;
use sysdefs::fs::mount::MNT_RDONLY;

use super::dinode::{IFDIR, IFMT, ISVTX, ROOTINO, Ufsino};
use super::dir::{
    DIR_ROUNDUP, DIRBLKSIZ, Direct, Dirtemplate, Doff, d_ino, d_name, d_namlen, d_reclen, dirsiz,
    set_d_ino, set_d_reclen, set_d_type,
};
use super::inode::{IN_CHANGE, IN_UPDATE, Inode, doingasync, vtoi};
#[cfg(feature = "ufs_dirhash")]
use super::ufs_dirhash::{
    ufsdirhash_add, ufsdirhash_build, ufsdirhash_checkblock, ufsdirhash_dirtrunc,
    ufsdirhash_enduseful, ufsdirhash_findfree, ufsdirhash_free, ufsdirhash_lookup, ufsdirhash_move,
    ufsdirhash_newblk, ufsdirhash_remove,
};
use super::ufs_vnops::ucred;
use super::ufsmount::{ufs_contradiction, ufs_has_links};
use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::fs::bio::{bdwrite, brelse, bwrite};
use crate::fs::buf::BufRef;
use crate::fs::cache::{cache_enter, cache_lookup};
use crate::fs::lookup::{DotdotGuard, lookup_parent, lookup_settled, rename_is_written};
use crate::fs::mount::Mount;
use crate::fs::namei::{
    CREATE, Componentname, DELETE, ISDOTDOT, ISLASTCN, LOCKPARENT, LOOKUP, MAKEENTRY, PDIRUNLOCK,
    RENAME, SAVENAME, WANTPARENT,
};
use crate::fs::subr::{vfs, vnoperm, vput, vref, vrele};
use crate::fs::vnode::{
    IO_NODELOCKED, IO_SYNC, LK_EXCLUSIVE, LK_RETRY, VDIR, VEXEC, VWRITE, Vnode, vn_lock,
};
use crate::fs::vnops::{RdwrBuf, vn_rdwr};
use crate::fs::vops::{Cred, IoBuf, VFS_VGET, vop_access, vop_bwrite, vop_unlock};
use crate::proc::ProcGlue;
use crate::vm::vnode::uvm_vnp_setsize;

/// `dirchk`: full validation of directory entries during lookups (1 with `DIAGNOSTIC`).
pub static DIRCHK: AtomicI32 = AtomicI32::new(if cfg!(feature = "diagnostic") { 1 } else { 0 });

/// The slot search state of `ufs_lookup`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slotstatus {
    /// Still looking for a slot.
    None,
    /// Enough free space found that compaction would make room.
    Compact,
    /// A slot found (or none wanted).
    Found,
}

/// The vnode's mount, which a UFS vnode always has.
pub(crate) fn vmount<G: ProcGlue>(vp: &Vnode<G>) -> &'static Mount<G> {
    match vp.mount() {
        Some(mp) => mp,
        None => kpanic(format_args!("ufs: vnode {vp:p} without a mount")),
    }
}

/// `UFS_BUFATOFF(ip, offset, res, bpp)`: the busy buffer's token holding the directory block
/// at `offset`, and the offset of `res` in its data.
pub(super) fn bufatoff<G: ProcGlue>(ip: &Inode<G>, offset: Off) -> Result<(BufRef, usize), Errno> {
    let (bp, off) = ip.vtbl().bufatoff(ip, offset)?;
    Ok((token(bp, "UFS_BUFATOFF"), off))
}

/// `UFS_BUF_ALLOC(ip, startoffset, size, cred, flags, bpp)`: the busy buffer's token.
pub(in crate::fs::ufs) fn buf_alloc<G: ProcGlue>(
    ip: &Inode<G>,
    startoffset: Off,
    size: i32,
    cred: Cred<'_>,
    flags: i32,
) -> Result<BufRef, Errno> {
    let bp = ip.vtbl().buf_alloc(ip, startoffset, size, cred, flags)?;
    Ok(token(bp, "UFS_BUF_ALLOC"))
}

/// Whether the directory `dp` is "sticky" and keeps `cred` from deleting `ip`'s name: then user
/// must own the directory, or the file in it, else she may not delete it (unless she's root).
/// This implements append-only directories.
pub(super) fn ufs_sticky<G: ProcGlue>(dp: &Inode<G>, ip: &Inode<G>, cred: Cred<'_>) -> bool {
    let uid = ucred(cred).cr_uid.get();
    dp.dip_mode() & ISVTX != 0
        && uid != 0
        && uid != dp.dip_uid()
        && !vnoperm(dp.itov())
        && ip.dip_uid() != uid
}

/// The token of a busy buffer an `InodeOps` method returned (the file systems return their
/// tokens; a lent buffer gives its parked one back).
fn token(bp: IoBuf, what: &str) -> BufRef {
    match bp.into_token() {
        Some(t) => t,
        None => kpanic(format_args!("{what}: a buffer without its token")),
    }
}

/// `ufs_lookup` (`vop_lookup`): convert a component of a pathname into a pointer to a
/// locked inode. This is a very central and rather complicated routine. If the file system
/// is not maintained in a strict tree hierarchy, this can result in a deadlock situation (see
/// comments in code below).
///
/// The `cnp->cn_nameiop` argument is `LOOKUP`, `CREATE`, `RENAME`, or `DELETE` depending on
/// whether the name is to be looked up, created, renamed, or deleted. When `CREATE`, `RENAME`,
/// or `DELETE` is specified, information usable in creating, renaming, or deleting a
/// directory entry may be calculated. If flag has `LOCKPARENT` or'ed into it and the target
/// of the pathname exists, lookup returns both the target and its parent directory locked.
/// When creating or renaming and `LOCKPARENT` is specified, the target may not be ".". When
/// deleting and `LOCKPARENT` is specified, the target may be ".", but the caller must check
/// to ensure it does an `vrele` and `vput` instead of two `vput`s.
///
/// Overall outline of `ufs_lookup`:
///
/// - check accessibility of directory
/// - look for name in cache, if found, then if at end of path and deleting or creating,
///   drop it, else return name
/// - search for name in directory, to found or notfound
/// - notfound: if creating, return locked directory, leaving info on available slots, else
///   return error
/// - found: if at end of path and deleting, return information to allow delete; if at end
///   of path and rewriting (`RENAME` and `LOCKPARENT`), lock target inode and return info to
///   allow rewrite; if not at end, add name to cache; if at end and neither creating nor
///   deleting, add name to cache
pub fn ufs_lookup<G: ProcGlue>(
    vdp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Componentname<'_, G>,
) -> Result<(), Errno> {
    lookup_settled(cnp, |cnp| lookup_round(vdp, vpp, cnp))
}

/// One round of [`ufs_lookup`]: `ERESTART` when the directory was moved or removed while
/// the round waited for the parent.
fn lookup_round<G: ProcGlue>(
    vdp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Componentname<'_, G>,
) -> Result<(), Errno> {
    let cred = cnp.cn_cred;
    let nameiop = cnp.cn_nameiop;
    let p = cnp.proc();

    cnp.cn_flags &= !PDIRUNLOCK;
    let flags = cnp.cn_flags;

    let mut bp: Option<BufRef> = None;
    let mut slotoffset: Doff = -1;
    *vpp = None;
    let dp = vtoi(vdp);
    let lockparent = flags & LOCKPARENT != 0;
    let wantparent = flags & (LOCKPARENT | WANTPARENT) != 0;

    // Check accessibility of directory.
    if dp.dip_mode() & IFMT != IFDIR {
        return Err(Errno::ENOTDIR);
    }
    vop_access(vdp, VEXEC, cred, p)?;

    if flags & ISLASTCN != 0
        && vmount(vdp).flag() & MNT_RDONLY != 0
        && (nameiop == DELETE || nameiop == RENAME)
        && !rename_is_written(vdp, cnp)
    {
        return Err(Errno::EROFS);
    }

    // We now have a segment name to search for, and a directory to search.
    //
    // Before tediously performing a linear scan of the directory, check the name cache to
    // see if the directory/name pair we are looking for is known already.
    if let Some(vp) = cache_lookup(vdp, cnp)? {
        *vpp = Some(vp);
        return Ok(());
    }

    // Suppress search for slots unless creating file and at end of pathname, in which case
    // we watch for a place to put the new file in case it doesn't already exist.
    let mut slotstatus = Slotstatus::Found;
    let mut slotfreespace: i32 = 0;
    let mut slotsize: i32 = 0;
    let mut slotneeded: i32 = 0;
    if (nameiop == CREATE || nameiop == RENAME) && flags & ISLASTCN != 0 {
        slotstatus = Slotstatus::None;
        slotneeded = ((size_of::<Direct>() - MAXNAMLEN) as i32 + cnp.namelen() as i32 + 3) & !3;
    }

    // If there is cached information on a previous search of this directory, pick up where
    // we last left off. We cache only lookups as these are the most common and have the
    // greatest payoff. Caching CREATE has little benefit as it usually must search the entire
    // directory to determine that the entry does not exist. Caching the location of the last
    // DELETE or RENAME has not reduced profiling time and hence has been removed in the
    // interest of simplicity.
    let bmask = vmount(vdp).iosize() as i32 - 1;

    // The entry found: its DIRSIZ.
    let mut found: Option<usize> = None;
    let mut numdirpasses = 1;
    let mut prevoff: Doff = 0;
    let mut enduseful: Doff = 0;

    // Use dirhash for fast operations on large directories. The logic to determine whether
    // to hash the directory is contained within ufsdirhash_build(); a true return means that
    // it decided to hash this directory and it successfully built up the hash table.
    // `hashed`: the dirhash answered, found (`goto foundentry`) or not (`goto notfound`).
    #[cfg(not(feature = "ufs_dirhash"))]
    let hashed = false;
    #[cfg(feature = "ufs_dirhash")]
    let hashed = ufsdirhash_build(&dp) && {
        // Look for a free slot if needed.
        enduseful = dp.dip_size() as Doff;
        if slotstatus != Slotstatus::Found {
            slotoffset = -1;
            if let Some((off, size)) = ufsdirhash_findfree(&dp, slotneeded) {
                slotoffset = off;
                slotsize = size;
                slotstatus = Slotstatus::Compact;
                enduseful = ufsdirhash_enduseful(&dp).unwrap_or(dp.dip_size() as Doff);
            }
        }
        // Look up the component.
        let prevoffp = if nameiop == DELETE {
            Some(&mut prevoff)
        } else {
            None
        };
        match ufsdirhash_lookup(&dp, cnp.name(), prevoffp) {
            Ok((offset, t)) => {
                dp.i_offset.set(offset);
                let data = t.bytes();
                let ep = (offset & bmask) as usize;
                // foundentry: save directory entry's inode number and reclen in ndp->ni_ufs
                // area, and release directory buffer (the `found:` code below reads nothing
                // more of it).
                dp.i_ino.set(d_ino(data, ep));
                dp.i_reclen.set(u32::from(d_reclen(data, ep)));
                found = Some(dirsiz(d_namlen(data, ep)));
                brelse(t);
                true
            }
            Err(Errno::ENOENT) => {
                // notfound:
                dp.i_offset
                    .set((dp.dip_size() as usize).next_multiple_of(DIRBLKSIZ) as Doff);
                true
            }
            // Something failed; just do a linear search.
            Err(_) => false,
        }
    };

    let mut entryoffsetinblock: i32 = 0;
    let mut endsearch: Doff = 0;
    if !hashed {
        if nameiop != LOOKUP || dp.i_diroff.get() == 0 || dp.i_diroff.get() as u64 >= dp.dip_size()
        {
            entryoffsetinblock = 0;
            dp.i_offset.set(0);
            numdirpasses = 1;
        } else {
            dp.i_offset.set(dp.i_diroff.get());
            entryoffsetinblock = dp.i_offset.get() & bmask;
            if entryoffsetinblock != 0 {
                let (b, _) = bufatoff(&dp, Off::from(dp.i_offset.get()))?;
                bp = Some(b);
            }
            numdirpasses = 2;
            vfs::<G>()
                .nchstats
                .ncs_2passes
                .fetch_add(1, Ordering::Relaxed);
        }
        prevoff = dp.i_offset.get();
        endsearch = (dp.dip_size() as usize).next_multiple_of(DIRBLKSIZ) as Doff;
        enduseful = 0;
    }

    'searchloop: loop {
        while !hashed && dp.i_offset.get() < endsearch {
            // If necessary, get the next directory block.
            if dp.i_offset.get() & bmask == 0 {
                if let Some(b) = bp.take() {
                    brelse(b);
                }
                let (b, _) = bufatoff(&dp, Off::from(dp.i_offset.get()))?;
                bp = Some(b);
                entryoffsetinblock = 0;
            }
            // If still looking for a slot, and at a DIRBLKSIZE boundary, have to start
            // looking for free space again.
            if slotstatus == Slotstatus::None && entryoffsetinblock & (DIRBLKSIZ as i32 - 1) == 0 {
                slotoffset = -1;
                slotfreespace = 0;
            }
            let Some(b) = bp.as_ref() else {
                kpanic(format_args!("ufs_lookup: no directory block"));
            };
            let data = b.bytes();
            let ep = entryoffsetinblock as usize;

            // Get pointer to next entry. Full validation checks are slow, so we only check
            // enough to insure forward progress through the directory. Complete checks can
            // be run by patching "dirchk" to be true.
            let reclen = d_reclen(data, ep);
            if reclen == 0 || (DIRCHK.load(Ordering::Relaxed) != 0 && ufs_dirbadentry(data, ep)) {
                if let Err(e) = ufs_dirbad(&dp, dp.i_offset.get(), "mangled entry") {
                    if let Some(b) = bp.take() {
                        brelse(b);
                    }
                    return Err(e);
                }
                let i = DIRBLKSIZ as i32 - (entryoffsetinblock & (DIRBLKSIZ as i32 - 1));
                dp.i_offset.set(dp.i_offset.get() + i);
                entryoffsetinblock += i;
                continue;
            }

            // If an appropriate sized slot has not yet been found, check to see if one is
            // available. Also accumulate space in the current block so that we can determine
            // if compaction is viable.
            if slotstatus != Slotstatus::Found {
                let mut size = i32::from(reclen);

                if d_ino(data, ep) != 0 {
                    size -= dirsiz(d_namlen(data, ep)) as i32;
                }
                if size > 0 {
                    if size >= slotneeded {
                        slotstatus = Slotstatus::Found;
                        slotoffset = dp.i_offset.get();
                        slotsize = i32::from(reclen);
                    } else if slotstatus == Slotstatus::None {
                        slotfreespace += size;
                        if slotoffset == -1 {
                            slotoffset = dp.i_offset.get();
                        }
                        if slotfreespace >= slotneeded {
                            slotstatus = Slotstatus::Compact;
                            slotsize = dp.i_offset.get() + i32::from(reclen) - slotoffset;
                        }
                    }
                }
            }

            // Check for a name match.
            if d_ino(data, ep) != 0 {
                let namlen = usize::from(d_namlen(data, ep));
                if namlen as i64 == cnp.namelen() && d_name(data, ep, namlen) == cnp.name() {
                    // Save directory entry's inode number and reclen in ndp->ni_ufs area, and
                    // release directory buffer.
                    dp.i_ino.set(d_ino(data, ep));
                    dp.i_reclen.set(u32::from(reclen));
                    found = Some(dirsiz(d_namlen(data, ep)));
                    break 'searchloop;
                }
            }
            prevoff = dp.i_offset.get();
            dp.i_offset.set(dp.i_offset.get() + i32::from(reclen));
            entryoffsetinblock += i32::from(reclen);
            if d_ino(data, ep) != 0 {
                enduseful = dp.i_offset.get();
            }
        }
        // notfound:
        // If we started in the middle of the directory and failed to find our target, we
        // must check the beginning as well.
        if numdirpasses == 2 {
            numdirpasses -= 1;
            dp.i_offset.set(0);
            endsearch = dp.i_diroff.get();
            continue 'searchloop;
        }
        break;
    }

    let Some(ep_dirsiz) = found else {
        if let Some(b) = bp {
            brelse(b);
        }
        // If creating, and at end of pathname and current directory has not been removed,
        // then can consider allowing file to be created.
        if (nameiop == CREATE || nameiop == RENAME)
            && flags & ISLASTCN != 0
            && dp.i_effnlink.get() != 0
        {
            // Access for write is interpreted as allowing creation of files in the
            // directory.
            vop_access(vdp, VWRITE, cred, p)?;
            // Return an indication of where the new directory entry should be put. If we
            // didn't find a slot, then set dp->i_count to 0 indicating that the new slot
            // belongs at the end of the directory. If we found a slot, then the new entry can
            // be put in the range from dp->i_offset to dp->i_offset + dp->i_count.
            if slotstatus == Slotstatus::None {
                dp.i_offset
                    .set((dp.dip_size() as usize).next_multiple_of(DIRBLKSIZ) as Doff);
                dp.i_count.set(0);
                enduseful = dp.i_offset.get();
            } else if nameiop == DELETE {
                dp.i_offset.set(slotoffset);
                if dp.i_offset.get() & (DIRBLKSIZ as i32 - 1) == 0 {
                    dp.i_count.set(0);
                } else {
                    dp.i_count.set(dp.i_offset.get() - prevoff);
                }
            } else {
                dp.i_offset.set(slotoffset);
                dp.i_count.set(slotsize);
                if enduseful < slotoffset + slotsize {
                    enduseful = slotoffset + slotsize;
                }
            }
            dp.i_endoff
                .set((enduseful as usize).next_multiple_of(DIRBLKSIZ) as Doff);
            // We return with the directory locked, so that the parameters we set up above
            // will still be valid if we actually decide to do a direnter(). We return ni_vp
            // == NULL to indicate that the entry does not currently exist; we leave a
            // pointer to the (locked) directory inode in ndp->ni_dvp. The pathname buffer is
            // saved so that the name can be obtained later.
            //
            // NB - if the directory is unlocked, then this information cannot be used.
            cnp.cn_flags |= SAVENAME;
            if !lockparent {
                let _ = vop_unlock(vdp);
                cnp.cn_flags |= PDIRUNLOCK;
            }
            return Err(Errno::EJUSTRETURN);
        }
        // Insert name into cache (as non-existent) if appropriate.
        if cnp.cn_flags & MAKEENTRY != 0 && nameiop != CREATE {
            cache_enter(vdp, *vpp, cnp.name());
        }
        return Err(Errno::ENOENT);
    };

    // found:
    if numdirpasses == 2 {
        vfs::<G>()
            .nchstats
            .ncs_pass2
            .fetch_add(1, Ordering::Relaxed);
    }
    // Check that directory length properly reflects presence of this entry.
    if dp.i_offset.get() as u64 + ep_dirsiz as u64 > dp.dip_size() {
        if let Err(e) = ufs_dirbad(&dp, dp.i_offset.get(), "i_ffs_size too small") {
            if let Some(b) = bp {
                brelse(b);
            }
            return Err(e);
        }
        dp.dip_set_size(dp.i_offset.get() as u64 + ep_dirsiz as u64);
        dp.set_flag(IN_CHANGE | IN_UPDATE);
    }
    if let Some(b) = bp {
        brelse(b);
    }
    // A directory with no name left has no parent, though it could not be emptied.
    if flags & ISDOTDOT != 0 && dp.i_effnlink.get() == 0 {
        return Err(Errno::ENOENT);
    }

    // Found component in pathname. If the final component of path name, save information in
    // the cache as to where the entry was found.
    if flags & ISLASTCN != 0 && nameiop == LOOKUP {
        dp.i_diroff.set(dp.i_offset.get() & !(DIRBLKSIZ as i32 - 1));
    }

    // If deleting, and at end of pathname, return parameters which can be used to remove
    // file. If the wantparent flag isn't set, we return only the directory (in
    // ndp->ni_dvp), otherwise we go on and lock the inode, being careful with ".".
    if nameiop == DELETE && flags & ISLASTCN != 0 {
        // Write access to directory required to delete files.
        if !rename_is_written(vdp, cnp) {
            vop_access(vdp, VWRITE, cred, p)?;
        }
        // Return pointer to current entry in dp->i_offset, and distance past previous entry
        // (if there is a previous entry in this block) in dp->i_count. Save directory inode
        // pointer in ndp->ni_dvp for dirremove().
        if dp.i_offset.get() & (DIRBLKSIZ as i32 - 1) == 0 {
            dp.i_count.set(0);
        } else {
            dp.i_count.set(dp.i_offset.get() - prevoff);
        }
        if dp.i_number == dp.i_ino.get() {
            vref(vdp);
            *vpp = Some(vdp);
            return Ok(());
        }
        let ino = u64::from(dp.i_ino.get());
        let tdp = if flags & ISDOTDOT != 0 {
            lookup_parent(vdp, cnp, true, || VFS_VGET(vmount(vdp), ino))?
        } else {
            VFS_VGET(vmount(vdp), ino)?
        };
        if ufs_sticky(&dp, &vtoi(tdp), cred) {
            vput(tdp);
            return Err(Errno::EPERM);
        }
        *vpp = Some(tdp);
        if !lockparent {
            let _ = vop_unlock(vdp);
            cnp.cn_flags |= PDIRUNLOCK;
        }
        return Ok(());
    }

    // If rewriting (RENAME), return the inode and the information required to rewrite the
    // present directory. Must get inode of directory entry to verify it's a regular file, or
    // empty directory.
    if nameiop == RENAME && wantparent && flags & ISLASTCN != 0 {
        vop_access(vdp, VWRITE, cred, p)?;
        // Careful about locking second inode. This can only occur if the target is ".".
        if dp.i_number == dp.i_ino.get() {
            return Err(Errno::EISDIR);
        }
        let ino = u64::from(dp.i_ino.get());
        let tdp = if flags & ISDOTDOT != 0 {
            lookup_parent(vdp, cnp, true, || VFS_VGET(vmount(vdp), ino))?
        } else {
            VFS_VGET(vmount(vdp), ino)?
        };
        *vpp = Some(tdp);
        cnp.cn_flags |= SAVENAME;
        if !lockparent {
            let _ = vop_unlock(vdp);
            cnp.cn_flags |= PDIRUNLOCK;
        }
        return Ok(());
    }

    // Step through the translation in the name. We do not `vput' the directory because we
    // may need it again if a symbolic link is relative to the current directory. Instead we
    // save it unlocked as "pdp". We must get the target inode before unlocking the directory
    // to insure that the inode will not be removed before we get it. We prevent deadlock by
    // always fetching inodes from the root, moving down the directory tree. Thus when
    // following backward pointers ".." we must unlock the parent directory before getting
    // the requested directory. There is a potential race condition here if both the current
    // and parent directories are removed before the VFS_VGET for the inode associated with
    // ".." returns. We hope that this occurs infrequently since we cannot avoid this race
    // condition without implementing a sophisticated deadlock detection algorithm. Note also
    // that this simple deadlock detection scheme will not work if the file system has any
    // hard links other than ".." that point backwards in the directory structure.
    let pdp = vdp;
    if flags & ISDOTDOT != 0 {
        let ino = u64::from(dp.i_ino.get());
        let both = lockparent && flags & ISLASTCN != 0;
        // race to get the inode
        let tdp = lookup_parent(vdp, cnp, both, || VFS_VGET(vmount(vdp), ino))?;
        *vpp = Some(tdp);
    } else if dp.i_number == dp.i_ino.get() {
        vref(vdp); // we want ourself, ie "."
        *vpp = Some(vdp);
    } else {
        let tdp = VFS_VGET(vmount(vdp), u64::from(dp.i_ino.get()))?;
        if !lockparent || flags & ISLASTCN == 0 {
            let _ = vop_unlock(pdp);
            cnp.cn_flags |= PDIRUNLOCK;
        }
        *vpp = Some(tdp);
    }

    // Insert name into cache if appropriate.
    if cnp.cn_flags & MAKEENTRY != 0 {
        cache_enter(vdp, *vpp, cnp.name());
    }
    Ok(())
}

/// `ufs_dirbad`: report a bad directory entry: an error on a read-write file system, whose
/// contents contradict each other, or on one that was found so ([`Mount::is_damaged`]), where
/// nothing is corrected any more; on a read-only one the caller goes on past it.
#[cold]
pub fn ufs_dirbad<G: ProcGlue>(ip: &Inode<G>, offset: Doff, how: &str) -> Result<(), Errno> {
    let mp = vmount(ip.itov());
    if mp.flag() & MNT_RDONLY == 0 || mp.is_damaged() {
        return Err(ufs_contradiction(
            ip,
            format_args!("bad dir ino {} at offset {offset}: {how}", ip.i_number),
        ));
    }

    let (name, len) = mp.mntonname();
    let name = core::str::from_utf8(&name[..len]).unwrap_or("?");
    printf(format_args!(
        "{}: bad dir ino {} at offset {}: {}\n",
        name, ip.i_number, offset, how
    ));
    Ok(())
}

/// Whether the entries of the slot that a lookup found for a new entry, `count` bytes with
/// `left` to the end of their directory block, follow each other through it and leave `need`
/// bytes free (row 1070). `entry` is the length of the record at an offset of the slot, and how
/// much of it its entry takes: nothing when it is of no file.
pub(in crate::fs::ufs) fn ufs_slot_is_sound(
    count: usize,
    left: usize,
    need: usize,
    entry: impl Fn(usize) -> (usize, usize),
) -> bool {
    if count > left {
        return false;
    }
    let (mut at, mut free) = (0, 0);
    while at < count {
        let (reclen, used) = entry(at);
        if reclen == 0 || !reclen.is_multiple_of(DIR_ROUNDUP) || reclen < used {
            return false;
        }
        at += reclen;
        free += reclen - used;
    }
    at == count && free >= need
}

/// `ufs_dirbadentry`: do consistency checking on the directory entry at `off` in `b`:
/// record length must be multiple of 4; entry must fit in rest of its `DIRBLKSIZ` block;
/// record must be large enough to contain entry; name is not longer than `MAXNAMLEN`; name
/// must be as long as advertised, and null terminated. `true` for a bad entry.
pub fn ufs_dirbadentry(b: &[u8], off: usize) -> bool {
    let reclen = usize::from(d_reclen(b, off));
    let namlen = usize::from(d_namlen(b, off));
    if reclen & 0x3 != 0
        || reclen > DIRBLKSIZ - (off & (DIRBLKSIZ - 1))
        || reclen < dirsiz(d_namlen(b, off))
        || namlen > MAXNAMLEN
    {
        printf(format_args!("First bad\n"));
        return true;
    }
    if d_ino(b, off) == 0 {
        return false;
    }
    let name = d_name(b, off, namlen + 1);
    if name[..namlen.min(name.len())].contains(&0) {
        printf(format_args!("Second bad\n"));
        return true;
    }
    name.get(namlen).copied().unwrap_or(1) != 0
}

/// `ufs_makedirentry`: construct a new directory entry after a call to namei, using the
/// parameters that it left in the componentname argument `cnp`. The argument `ip` is the
/// inode to which the new directory entry will refer.
pub fn ufs_makedirentry<G: ProcGlue>(
    ip: &Inode<G>,
    cnp: &Componentname<'_, G>,
    newdirp: &mut Direct,
) {
    #[cfg(feature = "diagnostic")]
    if cnp.cn_flags & SAVENAME == 0 {
        kpanic(format_args!("ufs_makedirentry: missing name"));
    }
    let namelen = cnp.namelen() as usize;
    newdirp.d_ino = ip.i_number;
    newdirp.d_namlen = namelen as u8;
    let pad = namelen & !(DIR_ROUNDUP - 1);
    newdirp.d_name[pad..pad + DIR_ROUNDUP].fill(0);
    newdirp.d_name[..namelen].copy_from_slice(cnp.name());
    newdirp.d_type = sysdefs::file::dirent::iftodt(ip.dip_mode());
}

/// `ufs_direnter`: write a directory entry after a call to namei, using the parameters that
/// it left in the directory inode. `dirp` is the new directory entry contents. `dvp` is the
/// directory to be written, which was left locked by namei. Remaining parameters
/// (`dp->i_offset`, `dp->i_count`) indicate how the space for the new entry is to be
/// obtained.
pub fn ufs_direnter<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    tvp: Option<&'static Vnode<G>>,
    dirp: &mut Direct,
    cnp: &Componentname<'_, G>,
) -> Result<(), Errno> {
    let cr = cnp.cn_cred;
    let dp = vtoi(dvp);
    let newentrysize = dirsiz(dirp.d_namlen);

    if dp.i_count.get() == 0 {
        // If dp->i_count is 0, then namei could find no space in the directory. Here,
        // dp->i_offset will be on a directory block boundary and we will write the new entry
        // into a fresh block.
        if dp.i_offset.get() & (DIRBLKSIZ as i32 - 1) != 0 {
            kpanic(format_args!("ufs_direnter: newblk"));
        }
        let flags = crate::fs::buf::B_CLRBUF | crate::fs::buf::B_SYNC;
        let mut bp = buf_alloc(
            &dp,
            Off::from(dp.i_offset.get()),
            DIRBLKSIZ as i32,
            cr,
            flags,
        )?;
        dp.dip_set_size(dp.i_offset.get() as u64 + DIRBLKSIZ as u64);
        dp.set_flag(IN_CHANGE | IN_UPDATE);
        uvm_vnp_setsize(dvp, dp.dip_size() as i64);
        dirp.d_reclen = DIRBLKSIZ as u16;
        let blkoff = dp.i_offset.get() as usize & (vmount(dvp).iosize() as usize - 1);
        let data = bp.data();
        dirp.write_to(data, blkoff);

        #[cfg(feature = "ufs_dirhash")]
        if dp.i_dirhash.read().is_some() {
            ufsdirhash_newblk(&dp, dp.i_offset.get());
            ufsdirhash_add(
                &dp,
                &dirp.d_name[..usize::from(dirp.d_namlen)],
                dp.i_offset.get(),
            );
            ufsdirhash_checkblock(&dp, &data[blkoff..blkoff + DIRBLKSIZ], dp.i_offset.get());
        }

        let error = vop_bwrite::<G>(IoBuf::Token(bp));
        #[cfg(feature = "ufs_dirhash")]
        if error.is_err() {
            ufsdirhash_free(&dp);
        }
        let ret = dp.vtbl().update(&dp, 1);
        error?;
        return ret;
    }

    // If dp->i_count is non-zero, then namei found space for the new entry in the range
    // dp->i_offset to dp->i_offset + dp->i_count in the directory. To use this space, we may
    // have to compact the entries located there, by copying them together towards the
    // beginning of the block, leaving the free space in one usable chunk at the end.

    // Increase size of directory if entry eats into new space. This should never push the
    // size past a new multiple of DIRBLKSIZE.
    //
    // N.B. - THIS IS AN ARTIFACT OF 4.2 AND SHOULD NEVER HAPPEN.
    let osize = dp.dip_size();
    if (dp.i_offset.get() + dp.i_count.get()) as u64 > dp.dip_size() {
        dp.dip_set_size((dp.i_offset.get() + dp.i_count.get()) as u64);
    }
    // Get the block containing the space for the new directory entry.
    let (mut bp, off) = bufatoff(&dp, Off::from(dp.i_offset.get()))?;
    let sound = {
        let data = bp.bytes();
        let left = (DIRBLKSIZ - off % DIRBLKSIZ).min(data.len().saturating_sub(off));
        ufs_slot_is_sound(dp.i_count.get() as usize, left, newentrysize, |at| {
            let used = if d_ino(data, off + at) != 0 {
                dirsiz(d_namlen(data, off + at))
            } else {
                0
            };
            (usize::from(d_reclen(data, off + at)), used)
        })
    };
    if !sound {
        brelse(bp);
        dp.dip_set_size(osize);
        return Err(ufs_contradiction(
            &dp,
            format_args!(
                "bad dir ino {} at offset {}: no room for an entry",
                dp.i_number,
                dp.i_offset.get()
            ),
        ));
    }
    {
        let data = bp.data();
        let dirbuf = &mut data[off..];
        // Find space for the new entry. In the simple case, the entry at offset base will
        // have the space. If it does not, then namei arranged that compacting the region
        // dp->i_offset to dp->i_offset + dp->i_count would yield the space.
        let mut ep = 0usize;
        let mut dsize = if d_ino(dirbuf, ep) != 0 {
            dirsiz(d_namlen(dirbuf, ep))
        } else {
            0
        };
        let mut spacefree = usize::from(d_reclen(dirbuf, ep)) - dsize;
        let mut loc = usize::from(d_reclen(dirbuf, ep));
        while loc < dp.i_count.get() as usize {
            let nep = loc;

            // Trim the existing slot (NB: dsize may be zero).
            set_d_reclen(dirbuf, ep, dsize as u16);
            ep += dsize;

            // Read nep->d_reclen now as the memmove() may clobber it.
            let nep_reclen = usize::from(d_reclen(dirbuf, nep));
            loc += nep_reclen;
            if d_ino(dirbuf, nep) == 0 {
                // A mid-block unused entry. Such entries are never created by the kernel,
                // but fsck_ffs can create them (and it doesn't fix them).
                //
                // Add up the free space, and initialise the relocated entry since we don't
                // memmove it.
                spacefree += nep_reclen;
                set_d_ino(dirbuf, ep, 0);
                dsize = 0;
                continue;
            }
            dsize = dirsiz(d_namlen(dirbuf, nep));
            spacefree += nep_reclen - dsize;
            #[cfg(feature = "ufs_dirhash")]
            if dp.i_dirhash.read().is_some() {
                let namlen = usize::from(d_namlen(dirbuf, nep));
                ufsdirhash_move(
                    &dp,
                    d_name(dirbuf, nep, namlen),
                    dp.i_offset.get() + nep as Doff,
                    dp.i_offset.get() + ep as Doff,
                );
            }
            dirbuf.copy_within(nep..nep + dsize, ep);
        }
        // Here, `ep' points to a directory entry containing `dsize' in-use bytes followed by
        // `spacefree' unused bytes. If ep->d_ino == 0, then the entry is completely unused
        // (dsize == 0). The value of ep->d_reclen is always indeterminate.
        //
        // Update the pointer fields in the previous entry (if any), copy in the new entry,
        // and write out the block.
        if d_ino(dirbuf, ep) == 0 {
            if spacefree + dsize < newentrysize {
                kpanic(format_args!("ufs_direnter: compact1"));
            }
            dirp.d_reclen = (spacefree + dsize) as u16;
        } else {
            if spacefree < newentrysize {
                kpanic(format_args!("ufs_direnter: compact2"));
            }
            dirp.d_reclen = spacefree as u16;
            set_d_reclen(dirbuf, ep, dsize as u16);
            ep += dsize;
        }

        #[cfg(feature = "ufs_dirhash")]
        if dp.i_dirhash.read().is_some()
            && (d_ino(dirbuf, ep) == 0 || usize::from(dirp.d_reclen) == spacefree)
        {
            ufsdirhash_add(
                &dp,
                &dirp.d_name[..usize::from(dirp.d_namlen)],
                dp.i_offset.get() + ep as Doff,
            );
        }
        dirp.write_to(dirbuf, ep);
        #[cfg(feature = "ufs_dirhash")]
        if dp.i_dirhash.read().is_some() {
            let blk = off - (dp.i_offset.get() as usize & (DIRBLKSIZ - 1));
            ufsdirhash_checkblock(
                &dp,
                &data[blk..blk + DIRBLKSIZ],
                dp.i_offset.get() & !(DIRBLKSIZ as i32 - 1),
            );
        }
    }

    let error = vop_bwrite::<G>(IoBuf::Token(bp));
    dp.set_flag(IN_CHANGE | IN_UPDATE);
    // The hash has what the disk has not: it is made again.
    #[cfg(feature = "ufs_dirhash")]
    if error.is_err() {
        ufsdirhash_free(&dp);
    }

    // If all went well, and the directory can be shortened, proceed with the truncation.
    // Note that we have to unlock the inode for the entry that we just entered, as the
    // truncation may need to lock other inodes which can lead to deadlock if we also hold a
    // lock on the newly entered node.
    //
    // The name is there, whatever the truncation answers: a directory that is longer than it
    // needs to be is no error of the call (docs/OPENBSD_BUGS.md, row 1285).
    if error.is_ok() && dp.i_endoff.get() != 0 && (dp.i_endoff.get() as u64) < dp.dip_size() {
        if let Some(tvp) = tvp {
            let _ = vop_unlock(tvp);
        }
        let cut = dp
            .vtbl()
            .truncate(&dp, Off::from(dp.i_endoff.get()), IO_SYNC, cr);
        #[cfg(not(feature = "ufs_dirhash"))]
        let _ = cut;
        #[cfg(feature = "ufs_dirhash")]
        match cut {
            Ok(()) if dp.i_dirhash.read().is_some() => {
                ufsdirhash_dirtrunc(&dp, dp.i_endoff.get());
            }
            Ok(()) => {}
            // As short or as long as it was: the hash does not know.
            Err(_) => ufsdirhash_free(&dp),
        }
        if let Some(tvp) = tvp {
            let _ = vn_lock(tvp, LK_EXCLUSIVE | LK_RETRY);
        }
    }
    error
}

/// `ufs_dirremove`: remove a directory entry after a call to namei, using the parameters
/// which it left in the directory inode. The entry `dp->i_offset` contains the offset into
/// the directory of the entry to be eliminated. The `dp->i_count` field contains the size
/// of the previous record in the directory. If this is 0, the first entry is being deleted,
/// so we need only zero the inode number to mark the entry as free. If the entry is not the
/// first in the directory, we must reclaim the space of the now empty record by adding the
/// record size to the size of the previous entry.
pub fn ufs_dirremove<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    ip: Option<&Inode<G>>,
    _flags: u64,
    _isrmdir: i32,
) -> Result<(), Errno> {
    let dp = vtoi(dvp);
    if let Some(ip) = ip {
        ufs_has_links(ip)?;
    }

    let (mut bp, off) = bufatoff(&dp, Off::from(dp.i_offset.get() - dp.i_count.get()))?;
    {
        let data = bp.data();
        // Remove the dirhash entry. This is complicated by the fact that `ep' is the previous
        // entry when dp->i_count != 0.
        #[cfg(feature = "ufs_dirhash")]
        if dp.i_dirhash.read().is_some() {
            let rp = if dp.i_count.get() == 0 {
                off
            } else {
                off + usize::from(d_reclen(data, off))
            };
            let namlen = usize::from(d_namlen(data, rp));
            ufsdirhash_remove(&dp, d_name(data, rp, namlen), dp.i_offset.get());
        }

        if dp.i_count.get() == 0 {
            // First entry in block: set d_ino to zero.
            set_d_ino(data, off, 0);
        } else {
            // Collapse new free space into previous entry.
            let r = u32::from(d_reclen(data, off)) + dp.i_reclen.get();
            set_d_reclen(data, off, r as u16);
        }
        #[cfg(feature = "ufs_dirhash")]
        if dp.i_dirhash.read().is_some() {
            let blk = off - ((dp.i_offset.get() - dp.i_count.get()) as usize & (DIRBLKSIZ - 1));
            ufsdirhash_checkblock(
                &dp,
                &data[blk..blk + DIRBLKSIZ],
                dp.i_offset.get() & !(DIRBLKSIZ as i32 - 1),
            );
        }
    }
    let error = if doingasync(dvp) && dp.i_count.get() != 0 {
        bdwrite(bp);
        Ok(())
    } else {
        bwrite(bp)
    };
    match ip {
        Some(ip) if error.is_ok() => entry_gone(ip),
        // The entry is still there: the hash, which has forgotten it, is made again.
        #[cfg(feature = "ufs_dirhash")]
        _ if error.is_err() => ufsdirhash_free(&dp),
        _ => {}
    }

    dp.set_flag(IN_CHANGE | IN_UPDATE);
    error
}

/// One name less for `ip`, its entry off the disk or in a delayed write.
fn entry_gone<G: ProcGlue>(ip: &Inode<G>) {
    ip.i_effnlink.set(ip.i_effnlink.get() - 1);
    ip.dip_set_nlink(ip.dip_nlink() - 1);
    ip.set_flag(IN_CHANGE);
}

/// `ufs_dirrewrite`: rewrite an existing directory entry to point at the inode supplied.
/// The parameters describing the directory entry are set up by a call to namei.
pub fn ufs_dirrewrite<G: ProcGlue>(
    dp: &Inode<G>,
    oip: &Inode<G>,
    newinum: Ufsino,
    newtype: u8,
    _isrmdir: i32,
) -> Result<(), Errno> {
    let vdp = dp.itov();
    ufs_has_links(oip)?;

    let (mut bp, off) = bufatoff(dp, Off::from(dp.i_offset.get()))?;
    {
        let data = bp.data();
        set_d_ino(data, off, newinum);
        set_d_type(data, off, newtype);
    }
    let error = if doingasync(vdp) {
        bdwrite(bp);
        Ok(())
    } else {
        vop_bwrite::<G>(IoBuf::Token(bp))
    };
    if error.is_ok() {
        entry_gone(oip);
    }
    dp.set_flag(IN_CHANGE | IN_UPDATE);
    error
}

/// `MINDIRSIZ`: the first half of a `struct dirtemplate`, enough for a `struct direct`
/// whose name is at most 3 bytes.
const MINDIRSIZ: usize = Dirtemplate::SIZE / 2;

/// `ufs_dirempty`: check if a directory is empty or not (only `.` and `..`, the latter
/// naming `parentino`). Inode supplied must be locked.
///
/// Using a struct dirtemplate here is not precisely what we want, but better than using a
/// struct direct.
///
/// NB: does not handle corrupted directories.
pub fn ufs_dirempty<G: ProcGlue>(ip: &Inode<G>, parentino: Ufsino, cred: Cred<'_>) -> bool {
    let m = ip.dip_size() as Off;
    let mut dbuf = [0u8; Dirtemplate::SIZE];
    let mut off: Off = 0;
    while off < m {
        let mut count = 0usize;
        let error = G::with_curproc(|p| {
            vn_rdwr(
                UioRw::UIO_READ,
                ip.itov(),
                RdwrBuf::Kernel(&mut dbuf[..MINDIRSIZ]),
                off,
                IO_NODELOCKED,
                cred,
                Some(&mut count),
                p,
            )
        });
        // Since we read MINDIRSIZ, residual must be 0 unless we're at end of file.
        if error.is_err() || count != 0 {
            return false;
        }
        let reclen = d_reclen(&dbuf, 0);
        // avoid infinite loops
        if reclen == 0 {
            return false;
        }
        off += Off::from(reclen);
        let ino = d_ino(&dbuf, 0);
        // skip empty entries
        if ino == 0 {
            continue;
        }
        // accept only "." and ".."
        let namlen = d_namlen(&dbuf, 0);
        if namlen > 2 {
            return false;
        }
        let name = d_name(&dbuf, 0, 2);
        if name[0] != b'.' {
            return false;
        }
        // At this point namlen must be 1 or 2. 1 implies ".", 2 implies ".." if second char
        // is also "."
        if namlen == 1 && ino == ip.i_number {
            continue;
        }
        if name[1] == b'.' && ino == parentino {
            continue;
        }
        return false;
    }
    true
}

/// `ufs_checkpath`: check if source directory is in the path of the target directory.
/// Target is supplied locked, source is unlocked. The target is always vput before
/// returning.
pub fn ufs_checkpath<G: ProcGlue>(
    source: &Inode<G>,
    target: &Inode<G>,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    let mut vp = Some(target.itov());
    let rootino = ROOTINO;
    let mut guard = DotdotGuard::new(target.i_number);
    let error: Result<(), Errno> = 'out: {
        if target.i_number == source.i_number {
            break 'out Err(Errno::EEXIST);
        }
        if target.i_number == rootino {
            break 'out Ok(());
        }

        loop {
            let Some(cur) = vp else {
                break 'out Ok(());
            };
            if cur.vtype() != VDIR {
                break 'out Err(Errno::ENOTDIR);
            }
            let mut dirbuf = [0u8; Dirtemplate::SIZE];
            if let Err(e) = G::with_curproc(|p| {
                vn_rdwr(
                    UioRw::UIO_READ,
                    cur,
                    RdwrBuf::Kernel(&mut dirbuf),
                    0,
                    IO_NODELOCKED,
                    cred,
                    None,
                    p,
                )
            }) {
                break 'out Err(e);
            }
            let t = Dirtemplate::from_bytes(&dirbuf);
            if t.dotdot_namlen != 2 || t.dotdot_name[0] != b'.' || t.dotdot_name[1] != b'.' {
                break 'out Err(Errno::ENOTDIR);
            }
            if t.dotdot_ino == source.i_number {
                break 'out Err(Errno::EINVAL);
            }
            if t.dotdot_ino == rootino {
                break 'out Ok(());
            }
            if let Err(e) = guard.step(t.dotdot_ino) {
                break 'out Err(e);
            }
            let _ = vop_unlock(cur);
            let next = VFS_VGET(vmount(cur), u64::from(t.dotdot_ino));
            vrele(cur);
            match next {
                Ok(nextvp) => vp = Some(nextvp),
                Err(e) => {
                    vp = None;
                    break 'out Err(e);
                }
            }
        }
    };

    if error == Err(Errno::ENOTDIR) {
        printf(format_args!("checkpath: .. not a directory\n"));
    }
    if let Some(vp) = vp {
        vput(vp);
    }
    error
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::ufs::ufs::dir::set_d_reclen;

    /// A directory block holding one entry at `off`: `ino`, `reclen`, `name`, the name's
    /// terminator at `name.len()`.
    fn block(off: usize, ino: u32, reclen: u16, name: &[u8]) -> [u8; DIRBLKSIZ] {
        let mut b = [0u8; DIRBLKSIZ];
        let mut d = Direct::new();
        d.d_ino = ino;
        d.d_reclen = reclen;
        d.d_namlen = name.len() as u8;
        d.d_name[..name.len()].copy_from_slice(name);
        d.write_to(&mut b, off);
        b
    }

    #[test]
    fn dirbadentry_checks_the_c_terms_in_order() {
        // A good entry: reclen a multiple of 4, inside the block, at least DIRSIZ, a name of
        // its length ended by a NUL.
        assert!(!ufs_dirbadentry(&block(0, 5, 12, b"a"), 0));
        // First bad: reclen not a multiple of 4.
        assert!(ufs_dirbadentry(&block(0, 5, 14, b"a"), 0));
        // First bad: past the end of its DIRBLKSIZ block.
        assert!(ufs_dirbadentry(&block(500, 5, 16, b"a"), 500));
        // First bad: smaller than DIRSIZ.
        assert!(ufs_dirbadentry(&block(0, 5, 8, b"abcdefgh"), 0));
        // A free entry (ino 0) is not checked past the sizes.
        let mut b = block(0, 0, 12, b"a");
        assert!(!ufs_dirbadentry(&b, 0));
        // Second bad: a NUL inside the advertised name.
        b = block(0, 5, 16, b"ab\0d");
        assert!(ufs_dirbadentry(&b, 0));
        // No terminator after the name.
        b = block(0, 5, 12, b"abc");
        b[8 + 3] = b'x';
        assert!(ufs_dirbadentry(&b, 0));
        // A zero reclen is caught by the size terms (DIRSIZ).
        set_d_reclen(&mut b, 0, 0);
        assert!(ufs_dirbadentry(&b, 0));
    }

    #[test]
    fn dirchk_follows_the_diagnostic_option() {
        // The sweeps of crafted disks change it, under the clock's lock.
        let _clock = crate::time::tc::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            DIRCHK.load(Ordering::Relaxed),
            i32::from(cfg!(feature = "diagnostic"))
        );
    }
}
/* </TESTS> */

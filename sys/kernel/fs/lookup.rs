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
 *	@(#)vfs_lookup.c	8.6 (Berkeley) 11/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! Pathname translation: `namei` (copy the path in, pick the starting directory, call
//! `vfs_lookup`, expand symbolic links), `vfs_lookup` (walk the components, crossing mount
//! points and `..`), `vfs_relookup`, the realpath helpers `component_push`/`component_pop`
//! and `ndinitat`.
//!
//! Upstream: sys/kern/vfs_lookup.c @ 3ce1f3f79392
//! LZ: sys/kern/vfs_lookup.rs@3c62ede68802
//!
//! ## Deviations
//! - `NDINITAT`/`NDINIT` are [`ndinitat`]/[`ndinit`], returning the `nameidata`; the path's
//!   segment is the [`NiDirp`] variant (LZ's).
//! - `vfs_lookup`'s `goto bad`/`goto bad2` exits are the two error variants of an inner
//!   function (LZ's).
//! - No root file system yet: when there is no `rootvnode` (or no current directory for a
//!   relative path) `namei` fails with `ENOENT`, where the C cannot get there (`main`
//!   panics first when it cannot mount root) (LZ's).
//! - `KTRACE` is not ported; `NAMEI_DIAGNOSTIC` is not configured (LZ's).
//! - [`lookup_dotdot`] and [`lookup_relock`] are not in the C, whose file systems lock the
//!   parent with the directory held when a path that ends in `..` is to be removed or renamed,
//!   and which wait for the directory with the parent held after any other lookup of `..` that
//!   wants both (docs/OPENBSD_BUGS.md, rows 1032 and 1059).
//! - [`lookup_parent`] and [`lookup_settled`] are not in the C, whose file systems use the parent
//!   they read in a directory, and enter it in the name cache, though the directory was moved or
//!   removed while they waited for that parent (row 1060). A directory moved in each of
//!   [`LOOKUP_ROUNDS`] waits of one lookup answers `ENOENT`.
//! - [`vfs_rename_source`], [`vfs_rename_target`] and [`vfs_rename_target_with`] are not in the
//!   C: its file systems' renames call `vfs_relookup` themselves and use what `namei` found
//!   before they slept, or panic when it is no longer there (docs/OPENBSD_BUGS.md, rows 1016,
//!   1017 and 1030).
//! - [`rename_is_written`] is not in the C, where nothing makes a file system read-only in the
//!   middle of a rename but a mount(2) (rows 1070 and 1285).
//!
//! ## Redesign
//! - The pathname buffer is the componentname's own ([`super::namei::PathBuf`]): the walk is
//!   by index into it, `cn_nameptr` and `ni_next` are offsets, and the symbolic link's
//!   `memcpy(cp + linklen, ni_next, ni_pathlen)` is a copy between two owned buffers, the old
//!   one going back to its pool when it is replaced. LZ's eight `unsafe` (the buffer slices
//!   made from raw pointers, the thread detached from `ndp`, the link's copy) go.
//! - LZ's "`namei_pool` cannot sleep" deviation closes: `pool_get(PR_WAITOK)` sleeps.
//! - Every check of the C stays at its point, in its order: the pathname copy and
//!   `ENAMETOOLONG`, `ENOENT` for the empty path, `STRIPSLASHES`, the root (`fd_rdir`, or
//!   `rootvnode` for `KERNELPATH`), `BYPASSUNVEIL` only for `KERNELPATH` and otherwise
//!   `pledge_namei`, `unveil_start_relative` and `unveil_check_component` for a relative
//!   start, `unveil_check_component` for every component and every `..` step and at a link
//!   to an absolute path, `unveil_check_final`, `EJUSTRETURN` for `PLEDGE_UNVEIL` alone,
//!   `SYMLOOP_MAX`, and `BPU_LOCALTIME`/`BPU_ZONEINFO`'s three refusals. unveil's hooks are
//!   [`super::unveil`]'s, pledge's [`crate::proc::pledge`]'s, called directly.
//!   `pledge_namei` reads the pathname while it gets
//!   the `nameidata` mutably, so the buffer is lent to it out of the componentname (a move
//!   of the box, put back after). The C's `!cn_cred || !cn_proc` panic is a type: `cn_proc`
//!   is a reference and `namei` sets `cn_cred` from it.
//! - The two relookups of a rename are functions of their own that leave the caller's
//!   references as they were on every exit, where each file system's C pairs `vfs_relookup`'s
//!   (`SAVESTART`'s extra one, the one its error exit releases) by hand.

use core::ptr;

use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::base::syslimits::{NAME_MAX, SYMLOOP_MAX};
use sysdefs::file::fcntl::AT_FDCWD;
use sysdefs::file::uio::{Iovec, UioSeg};
use sysdefs::fs::mount::{VB_READ, VB_WAIT};
use sysdefs::proc::pledge::PLEDGE_UNVEIL;

use super::init::rootvnode;
use super::mount::{Mount, vfs_busy, vfs_unbusy};
use super::namei::{
    BPU_LOCALTIME, BPU_ZONEINFO, BYPASSUNVEIL, CREATE, Componentname, DELETE, EXECPATH, FOLLOW,
    HASBUF, ISDOTDOT, ISLASTCN, ISSYMLINK, KERNELPATH, LOCKLEAF, LOCKPARENT, MAKEENTRY, MODMASK,
    NO_PATHBUF, NOCACHE, NOCROSSMOUNT, Nameidata, NiDirp, PDIRUNLOCK, PathBuf, RDONLY, REALPATH,
    RENAME, RENAMED, REQUIREDIR, SAVENAME, SAVESTART, STRIPSLASHES, WANTPARENT, pathbuf_get,
};
use super::subr::{vput, vrecycle, vref, vrele};
use super::unveil::{unveil_check_component, unveil_check_final, unveil_start_relative};
use super::vnode::{
    LK_EXCLUSIVE, LK_NOWAIT, LK_RETRY, VBAD, VDIR, VLNK, VREG, VROOT, Vnode, vn_lock,
};
use super::vops::{Cred, VFS_ROOT, vop_lookup, vop_readlink, vop_unlock};
use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::file::descrip::fd_getfile;
use crate::file::uio::Uio;
use crate::file::{DTYPE_VNODE, FileGlue};
use crate::proc::pledge::{checkzoneinfopath, pledge_namei};
use crate::proc::{ProcGlue, Thread};

/// Tells a walk up the `..` entries of a file system that they form a cycle, which a damaged or
/// a crafted disk may hold and which would never reach the root: the directory the walk was
/// at after 1, 2, 4, 8, ... steps is remembered, and a cycle of any length brings the walk back
/// to the last one remembered (Brent's algorithm). Two words, one comparison a step.
pub(crate) struct DotdotGuard {
    /// The directory remembered.
    mark: u32,
    /// The steps until the next one is.
    left: u32,
    /// The steps from the last one to the next.
    span: u32,
}

impl DotdotGuard {
    /// A walk that starts at the directory `start` (its inode number, its first cluster: what
    /// a `..` entry names it by).
    pub(crate) const fn new(start: u32) -> Self {
        Self {
            mark: start,
            left: 1,
            span: 1,
        }
    }

    /// The walk goes up to `parent`: `EINVAL` when it has come back to where it was.
    pub(crate) fn step(&mut self, parent: u32) -> Result<(), Errno> {
        if parent == self.mark {
            printf(format_args!("checkpath: .. cycle at {parent}\n"));
            return Err(Errno::EINVAL);
        }
        self.left -= 1;
        if self.left == 0 {
            self.span = self.span.saturating_mul(2);
            self.left = self.span;
            self.mark = parent;
        }
        Ok(())
    }
}

/// The pathname buffer of a componentname being walked (`namei` gave it one): `panic(9)`
/// without one.
fn pnbuf_of(b: Option<&PathBuf>) -> &[u8; MAXPATHLEN] {
    match b {
        Some(b) => b,
        None => kpanic(format_args!("namei: no cn_pnbuf")),
    }
}

/// The pathname buffer, to write.
fn pnbuf_of_mut(b: &mut Option<PathBuf>) -> &mut [u8; MAXPATHLEN] {
    match b.as_deref_mut() {
        Some(b) => b,
        None => kpanic(format_args!("namei: no cn_pnbuf")),
    }
}

/// The realpath buffer of a `REALPATH`/`EXECPATH` lookup: `panic(9)` without one (the
/// caller gives it, `sys___realpath`, exec).
fn rpbuf_of(b: &mut Option<PathBuf>) -> &mut [u8; MAXPATHLEN] {
    match b.as_deref_mut() {
        Some(b) => b,
        None => kpanic(format_args!("namei: REALPATH without cn_rpbuf")),
    }
}

/// `component_push` over the realpath buffer `rp` and its index.
fn push_into(rp: &mut [u8; MAXPATHLEN], rpi: &mut usize, component: &[u8]) -> bool {
    let len = component.len();
    if *rpi + len + 1 >= MAXPATHLEN {
        return false;
    }
    if *rpi > 1 {
        rp[*rpi] = b'/';
        *rpi += 1;
    }
    rp[*rpi..*rpi + len].copy_from_slice(component);
    *rpi += len;
    rp[*rpi] = 0;
    true
}

/// `component_pop` over the realpath buffer `rp` and its index.
fn pop_from(rp: &mut [u8; MAXPATHLEN], rpi: &mut usize) {
    while *rpi != 0 && rp[*rpi] != b'/' {
        *rpi -= 1;
    }
    if *rpi == 0 && rp[0] == b'/' {
        *rpi += 1;
    }
    rp[*rpi] = 0;
}

/// `component_push(cnp, component, len)`: appends `/component` to the realpath buffer;
/// `false` when it would not fit.
pub fn component_push<G: ProcGlue>(cnp: &mut Componentname<'_, G>, component: &[u8]) -> bool {
    push_into(rpbuf_of(&mut cnp.cn_rpbuf), &mut cnp.cn_rpi, component)
}

/// `component_pop(cnp)`: drops the last component of the realpath buffer.
pub fn component_pop<G: ProcGlue>(cnp: &mut Componentname<'_, G>) {
    pop_from(rpbuf_of(&mut cnp.cn_rpbuf), &mut cnp.cn_rpi);
}

/// The realpath buffer set to `"/"` (`cn_rpbuf[0] = '/'; cn_rpbuf[1] = '\0'; cn_rpi = 1`).
fn rp_root<G: ProcGlue>(cnp: &mut Componentname<'_, G>) {
    let rp = rpbuf_of(&mut cnp.cn_rpbuf);
    rp[0] = b'/';
    rp[1] = 0;
    cnp.cn_rpi = 1;
}

/// `ndinitat(ndp, op, flags, segflg, dirfd, namep, p)`: a `nameidata` for a lookup relative
/// to `dirfd`.
pub fn ndinitat<'a, G: ProcGlue>(
    op: u64,
    flags: u64,
    dirfd: i32,
    namep: NiDirp<'a>,
    p: &'a Thread<G>,
) -> Nameidata<'a, G> {
    Nameidata {
        ni_dirp: namep,
        ni_dirfd: dirfd,
        ni_segflg: match namep {
            NiDirp::User(_) => UioSeg::UIO_USERSPACE,
            NiDirp::Sys(_) => UioSeg::UIO_SYSSPACE,
        },
        ni_startdir: None,
        ni_rootdir: None,
        ni_pledge: 0,
        ni_unveil: 0,
        ni_vp: None,
        ni_dvp: None,
        ni_pathlen: 0,
        ni_next: 0,
        ni_loopcnt: 0,
        ni_unveil_match: None,
        // memset(0): no credentials until namei sets them.
        ni_cnd: Componentname::new(op, flags, p, Cred::NULL),
    }
}

/// `NDINIT(ndp, op, flags, segflg, namep, p)`: `ndinitat` relative to the current directory.
pub fn ndinit<'a, G: ProcGlue>(
    op: u64,
    flags: u64,
    namep: NiDirp<'a>,
    p: &'a Thread<G>,
) -> Nameidata<'a, G> {
    ndinitat(op, flags, AT_FDCWD, namep, p)
}

/// Gives the pathname buffer back and fails the lookup (`fail:` in C).
fn namei_fail<G: ProcGlue>(ndp: &mut Nameidata<'_, G>, error: Errno) -> Result<(), Errno> {
    drop(ndp.ni_cnd.take_pnbuf());
    ndp.ni_vp = None;
    Err(error)
}

/// The pathname up to its NUL.
fn pn_str(buf: &[u8]) -> &[u8] {
    &buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())]
}

/// `pledge_namei(p, ndp, cnp->cn_pnbuf)`: the check, lent the pathname out of the componentname
/// for the call.
fn pledge_namei_of<G: ProcGlue>(p: &Thread<G>, ndp: &mut Nameidata<'_, G>) -> Result<(), Errno> {
    let buf = ndp.ni_cnd.take_pnbuf();
    let path = buf.as_deref().map_or(&[][..], |b| pn_str(b));
    let error = pledge_namei(p, ndp, path);
    ndp.ni_cnd.cn_pnbuf = buf;
    error
}

/// Convert a pathname into a pointer to a vnode.
///
/// The `FOLLOW` flag is set when symbolic links are to be followed when they occur at the end
/// of the name translation process. Symbolic links are always followed for all other
/// pathname components other than the last.
///
/// If the `LOCKLEAF` flag is set, a locked vnode is returned.
///
/// The segflg defines whether the name is to be copied from user space or kernel space.
///
/// Overall outline of namei:
///
/// ```text
///     copy in name
///     get starting directory
///     while (!done && !error) {
///             call lookup to search path.
///             if symbolic link, massage name in buffer and continue
///     }
/// ```
pub fn namei<G: ProcGlue>(ndp: &mut Nameidata<'_, G>) -> Result<(), Errno> {
    let p = ndp.ni_cnd.cn_proc;
    ndp.ni_cnd.cn_cred = Cred::real(p.ucred());
    #[cfg(feature = "diagnostic")]
    {
        if ndp.ni_cnd.cn_nameiop & !super::namei::OPMASK != 0 {
            kpanic(format_args!("namei: nameiop contaminated with flags"));
        }
        if ndp.ni_cnd.cn_flags & super::namei::OPMASK != 0 {
            kpanic(format_args!("namei: flags contaminated with nameiops"));
        }
    }
    let fdp = p.fd();

    // Get a buffer for the name to be translated, and copy the name into the buffer.
    if ndp.ni_cnd.cn_flags & HASBUF == 0 {
        let Some(b) = pathbuf_get::<G>() else {
            ndp.ni_vp = None;
            return Err(NO_PATHBUF);
        };
        ndp.ni_cnd.cn_pnbuf = Some(b);
    }
    let copied = {
        let pn = pnbuf_of_mut(&mut ndp.ni_cnd.cn_pnbuf);
        match ndp.ni_dirp {
            NiDirp::Sys(path) => {
                // strlcpy(cn_pnbuf, ni_dirp, MAXPATHLEN)
                let path = pn_str(path);
                if path.len() >= MAXPATHLEN {
                    Err(Errno::ENAMETOOLONG)
                } else {
                    pn[..path.len()].copy_from_slice(path);
                    pn[path.len()] = 0;
                    Ok(path.len() + 1) // ni_pathlen includes NUL
                }
            }
            NiDirp::User(uaddr) => UserPtr::<u8>::new(uaddr).copyinstr(pn),
        }
    };
    ndp.ni_pathlen = match copied {
        // Fail on null pathnames
        Ok(1) => return namei_fail(ndp, Errno::ENOENT),
        Ok(len) => len,
        Err(e) => return namei_fail(ndp, e),
    };

    // KTRACE: not ported.

    // Strip trailing slashes, as requested
    if ndp.ni_cnd.cn_flags & STRIPSLASHES != 0 {
        let pn = pnbuf_of_mut(&mut ndp.ni_cnd.cn_pnbuf);
        let end = ndp.ni_pathlen as isize - 2;
        let mut cp = end;
        while cp >= 0 && pn[cp as usize] == b'/' {
            cp -= 1;
        }

        // Still some remaining characters in the buffer
        if cp >= 0 {
            ndp.ni_pathlen -= (end - cp) as usize;
            pn[(cp + 1) as usize] = 0;
        }
    }

    ndp.ni_loopcnt = 0;

    // Get starting point for the translation.
    ndp.ni_rootdir = fdp.rdir();
    if ndp.ni_rootdir.is_none() || ndp.ni_cnd.cn_flags & KERNELPATH != 0 {
        ndp.ni_rootdir = rootvnode::<G>();
    }
    let Some(rootdir) = ndp.ni_rootdir else {
        // No root file system (see the module's deviations).
        return namei_fail(ndp, Errno::ENOENT);
    };

    if ndp.ni_cnd.cn_flags & KERNELPATH != 0 {
        ndp.ni_cnd.cn_flags |= BYPASSUNVEIL;
    } else if let Err(e) = pledge_namei_of(p, ndp) {
        return namei_fail(ndp, e);
    }

    // Check if starting from root directory or current directory.
    let mut dp: &'static Vnode<G>;
    if pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[0] == b'/' {
        dp = rootdir;
        vref(dp);
        if ndp.ni_cnd.cn_flags & (REALPATH | EXECPATH) != 0 && ndp.ni_cnd.cn_rpi == 0 {
            rp_root(&mut ndp.ni_cnd);
        }
    } else if ndp.ni_dirfd == AT_FDCWD {
        let Some(cdir) = fdp.cdir() else {
            // No current directory before a root is mounted (see the module's deviations).
            return namei_fail(ndp, Errno::ENOENT);
        };
        dp = cdir;
        vref(dp);
        unveil_start_relative(p, ndp, dp);
        unveil_check_component(p, ndp, dp);
    } else {
        let Some(fp) = fd_getfile(fdp, ndp.ni_dirfd) else {
            return namei_fail(ndp, Errno::EBADF);
        };
        let dir = fp
            .data()
            .and_then(<G::FileGlue as FileGlue>::vnode_of)
            .filter(|vp| fp.f_type() == DTYPE_VNODE && vp.vtype() == VDIR);
        let Some(dir) = dir else {
            let _ = fp.frele(Some(p));
            return namei_fail(ndp, Errno::ENOTDIR);
        };
        dp = dir;
        vref(dp);
        unveil_start_relative(p, ndp, dp);
        unveil_check_component(p, ndp, dp);
        let _ = fp.frele(Some(p));
    }

    let error = loop {
        if dp.mount().is_none() {
            // Give up if the directory is no longer mounted
            vrele(dp);
            return namei_fail(ndp, Errno::ENOENT);
        }

        ndp.ni_cnd.set_name_at(0, 0);
        ndp.ni_startdir = Some(dp);
        if let Err(e) = vfs_lookup(ndp) {
            return namei_fail(ndp, e);
        }

        // If not a symbolic link, return search result.
        if ndp.ni_cnd.cn_flags & ISSYMLINK == 0 {
            if let Err(e) = unveil_check_final(p, ndp) {
                let cn_flags = ndp.ni_cnd.cn_flags;
                if cn_flags & LOCKPARENT != 0
                    && cn_flags & ISLASTCN != 0
                    && !opt_eq(ndp.ni_vp, ndp.ni_dvp)
                    && let Some(dvp) = ndp.ni_dvp
                {
                    vput(dvp);
                }
                if let Some(vp) = ndp.ni_vp {
                    if cn_flags & LOCKLEAF != 0 {
                        vput(vp);
                    } else {
                        vrele(vp);
                    }
                }
                return namei_fail(ndp, e);
            }
            if ndp.ni_cnd.cn_flags & (SAVENAME | SAVESTART) == 0 {
                drop(ndp.ni_cnd.take_pnbuf());
            } else {
                ndp.ni_cnd.cn_flags |= HASBUF;
            }
            return Ok(());
        }
        let (Some(vp), Some(dvp)) = (ndp.ni_vp, ndp.ni_dvp) else {
            kpanic(format_args!("namei: symlink without vnodes"));
        };
        if ndp.ni_cnd.cn_flags & LOCKPARENT != 0 && ndp.ni_cnd.cn_flags & ISLASTCN != 0 {
            let _ = vop_unlock(dvp);
        }
        let loopcnt = ndp.ni_loopcnt;
        ndp.ni_loopcnt += 1;
        if loopcnt >= SYMLOOP_MAX as u64 {
            break Errno::ELOOP;
        }
        // The link is read into a fresh buffer when the path goes on after it, into the
        // pathname buffer itself otherwise.
        let mut fresh: Option<PathBuf> = None;
        if ndp.ni_pathlen > 1 {
            match pathbuf_get::<G>() {
                Some(b) => fresh = Some(b),
                None => break NO_PATHBUF,
            }
        }
        let cred = ndp.ni_cnd.cn_cred;
        let resid = {
            let cp: &mut [u8] = match fresh.as_deref_mut() {
                Some(b) => b,
                None => pnbuf_of_mut(&mut ndp.ni_cnd.cn_pnbuf),
            };
            let mut aiov = [Iovec::new()];
            let mut auio = Uio::kernel_read(&mut aiov, &mut cp[..MAXPATHLEN], Some(p));
            if let Err(e) = vop_readlink(vp, &mut auio, cred) {
                // badlink: the fresh buffer goes back with its drop.
                break e;
            }
            auio.uio_resid
        };
        let linklen = MAXPATHLEN - resid;
        if linklen == 0 {
            break Errno::ENOENT;
        }
        if linklen + ndp.ni_pathlen >= MAXPATHLEN {
            break Errno::ENAMETOOLONG;
        }
        match fresh {
            Some(mut cp) => {
                let (next, len) = (ndp.ni_next, ndp.ni_pathlen);
                cp[linklen..linklen + len]
                    .copy_from_slice(&pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[next..next + len]);
                // The old buffer goes back to its pool.
                ndp.ni_cnd.cn_pnbuf = Some(cp);
            }
            None => pnbuf_of_mut(&mut ndp.ni_cnd.cn_pnbuf)[linklen] = 0,
        }
        ndp.ni_pathlen += linklen;
        if ndp.ni_cnd.cn_flags & BPU_LOCALTIME != 0 {
            // /etc/localtime can be a symbolic link but must point into /usr/share/zoneinfo/
            // without ..
            if !checkzoneinfopath(pn_str(pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref()))) {
                break Errno::EACCES;
            }
            ndp.ni_cnd.cn_flags &= !BPU_LOCALTIME;
            ndp.ni_cnd.cn_flags |= BPU_ZONEINFO;
        }
        vput(vp);
        dp = dvp;
        // Check if root directory should replace current directory.
        if pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[0] == b'/' {
            vrele(dp);
            dp = rootdir;
            vref(dp);
            ndp.ni_unveil_match = None;
            unveil_check_component(p, ndp, dp);
            if ndp.ni_cnd.cn_flags & (REALPATH | EXECPATH) != 0 {
                rp_root(&mut ndp.ni_cnd);
            }
        } else if ndp.ni_cnd.cn_flags & (REALPATH | EXECPATH) != 0 {
            component_pop(&mut ndp.ni_cnd);
        }
    };
    if let Some(dvp) = ndp.ni_dvp {
        vrele(dvp);
    }
    if let Some(vp) = ndp.ni_vp {
        vput(vp);
    }
    namei_fail(ndp, error)
}

/// `a == b` for two pointers that may be NULL (vnodes here; `fuse_vnops`'s rename compares
/// mounts too).
pub(crate) fn opt_eq<T>(a: Option<&T>, b: Option<&T>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => ptr::eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// The directory `vfs_lookup` is searching, and whether it is already unlocked.
struct Walk<G: ProcGlue> {
    dp: &'static Vnode<G>,
    dpunlocked: bool,
}

/// The two error exits of `vfs_lookup`.
enum LookupError {
    /// `goto bad`: release the directory being searched.
    Bad(Errno),
    /// `goto bad2`: release the parent first.
    Bad2(Errno),
}

/// Search a pathname. This is a very central and rather complicated routine.
///
/// The pathname is pointed to by `ni_cnd.cn_nameptr` and is of length `ni_pathlen`. The
/// starting directory is taken from `ni_startdir`. The pathname is descended until done, or a
/// symbolic link is encountered. If the path is completed the flag `ISLASTCN` is set in
/// `ni_cnd.cn_flags`. If a symbolic link need interpretation is encountered, the flag
/// `ISSYMLINK` is set in `ni_cnd.cn_flags`.
///
/// The flag argument is `LOOKUP`, `CREATE`, `RENAME`, or `DELETE` depending on whether the
/// name is to be looked up, created, renamed, or deleted. When `CREATE`, `RENAME`, or
/// `DELETE` is specified, information usable in creating, renaming, or deleting a directory
/// entry may be calculated. If flag has `LOCKPARENT` or'ed into it, the parent directory is
/// returned locked. If flag has `WANTPARENT` or'ed into it, the parent directory is returned
/// unlocked. Otherwise the parent directory is not returned. If the target of the pathname
/// exists and `LOCKLEAF` is or'ed into the flag the target is returned locked, otherwise it
/// is returned unlocked. When creating or renaming and `LOCKPARENT` is specified, the target
/// may not be ".". When deleting and `LOCKPARENT` is specified, the target may be ".".
///
/// Overall outline of lookup:
///
/// ```text
/// dirloop:
///     identify next component of name at ndp->ni_ptr
///     handle degenerate case where name is null string
///     if .. and crossing mount points and on mounted filesys, find parent
///     call VOP_LOOKUP routine for next component name
///         directory vnode returned in ni_dvp, unlocked unless LOCKPARENT set
///         component vnode returned in ni_vp (if it exists), locked.
///     if result vnode is mounted on and crossing mount points,
///         find mounted on vnode
///     if more components of name, do next level at dirloop
///     return the answer in ni_vp, locked if LOCKLEAF set
///         if LOCKPARENT set, return locked parent in ni_dvp
///         if WANTPARENT set, return unlocked parent in ni_dvp
/// ```
pub fn vfs_lookup<G: ProcGlue>(ndp: &mut Nameidata<'_, G>) -> Result<(), Errno> {
    // Setup: break out flag bits into variables.
    let wantparent = ndp.ni_cnd.cn_flags & (LOCKPARENT | WANTPARENT) != 0;
    let mut docache = (ndp.ni_cnd.cn_flags & NOCACHE) ^ NOCACHE != 0;
    if ndp.ni_cnd.cn_nameiop == DELETE || (wantparent && ndp.ni_cnd.cn_nameiop != CREATE) {
        docache = false;
    }
    let rdonly = ndp.ni_cnd.cn_flags & RDONLY != 0;
    ndp.ni_dvp = None;
    ndp.ni_cnd.cn_flags &= !ISSYMLINK;
    let Some(dp) = ndp.ni_startdir.take() else {
        kpanic(format_args!("vfs_lookup: no ni_startdir"));
    };
    let _ = vn_lock(dp, LK_EXCLUSIVE | LK_RETRY);

    let mut st = Walk {
        dp,
        dpunlocked: false,
    };
    match lookup_walk(ndp, &mut st, wantparent, docache, rdonly) {
        Ok(()) => Ok(()),
        Err(err) => {
            let error = match err {
                LookupError::Bad2(error) => {
                    let flags = ndp.ni_cnd.cn_flags;
                    if let Some(dvp) = ndp.ni_dvp {
                        if flags & LOCKPARENT != 0
                            && flags & ISLASTCN != 0
                            && flags & PDIRUNLOCK == 0
                        {
                            let _ = vop_unlock(dvp);
                        }
                        vrele(dvp);
                    }
                    error
                }
                LookupError::Bad(error) => error,
            };
            if st.dpunlocked {
                vrele(st.dp);
            } else {
                vput(st.dp);
            }
            ndp.ni_vp = None;
            Err(error)
        }
    }
}

/// The body of `vfs_lookup`, from the leading slashes to `terminal:`.
#[allow(
    clippy::too_many_lines,
    reason = "the C's vfs_lookup, one function between its labels"
)]
fn lookup_walk<G: ProcGlue>(
    ndp: &mut Nameidata<'_, G>,
    st: &mut Walk<G>,
    wantparent: bool,
    docache: bool,
    rdonly: bool,
) -> Result<(), LookupError> {
    use LookupError::{Bad, Bad2};

    let p = ndp.ni_cnd.cn_proc;
    let mut name = ndp.ni_cnd.name_off().unwrap_or(0);

    // If we have a leading string of slashes, remove them, and just make sure the current
    // node is a directory.
    let mut terminal = false;
    if pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[name] == b'/' {
        let pn = pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref());
        let mut cp = name;
        while pn[cp] == b'/' {
            cp += 1;
        }
        ndp.ni_pathlen -= cp - name;
        name = cp;
        ndp.ni_cnd.set_name_at(name, 0);

        if st.dp.vtype() != VDIR {
            return Err(Bad(Errno::ENOTDIR));
        }

        // If we've exhausted the path name, then just return the current node. If the caller
        // requested the parent node (i.e. it's a CREATE, DELETE, or RENAME), and we don't have
        // one (because this is the root directory), then we must fail.
        if pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[name] == 0 {
            if ndp.ni_dvp.is_none() && wantparent {
                return Err(Bad(Errno::EISDIR));
            }
            ndp.ni_vp = Some(st.dp);
            ndp.ni_cnd.cn_flags |= ISLASTCN;
            terminal = true;
        }
    }

    if !terminal {
        // dirloop: Search a new directory.
        //
        // The last component of the filename is left accessible via cnp->cn_nameptr for
        // callers that need the name. Callers needing the name set the SAVENAME flag. When
        // done, they assume responsibility for freeing the pathname buffer.
        loop {
            ndp.ni_cnd.cn_consume = 0;

            // XXX: Figure out the length of the last component.
            let mut cp = name;
            {
                let pn = pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref());
                while pn[cp] != 0 && pn[cp] != b'/' {
                    cp += 1;
                }
            }
            let namelen = cp - name;
            ndp.ni_cnd.set_name_at(name, namelen);
            if namelen > NAME_MAX {
                return Err(Bad(Errno::ENAMETOOLONG));
            }

            if ndp.ni_cnd.cn_flags & (REALPATH | EXECPATH) != 0 {
                let cn = &mut ndp.ni_cnd;
                let pn = pnbuf_of(cn.cn_pnbuf.as_ref());
                let component = &pn[name..cp];
                if component == b".." {
                    pop_from(rpbuf_of(&mut cn.cn_rpbuf), &mut cn.cn_rpi);
                } else if component != b"."
                    && !push_into(rpbuf_of(&mut cn.cn_rpbuf), &mut cn.cn_rpi, component)
                {
                    if cn.cn_flags & REALPATH != 0 {
                        return Err(Bad(Errno::ENAMETOOLONG));
                    }
                    // EXECPATH: give up building path
                    cn.cn_rpi = 0;
                    cn.cn_flags &= !EXECPATH;
                }
            }

            ndp.ni_pathlen -= namelen;
            let mut next = cp;
            // If this component is followed by a slash, then move the pointer to the next
            // component forward, and remember that this component must be a directory.
            let slashes;
            let at_end;
            {
                let pn = pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref());
                if pn[cp] == b'/' {
                    while pn[cp] == b'/' {
                        cp += 1;
                    }
                    slashes = cp - next;
                    ndp.ni_pathlen -= slashes;
                    next = cp;
                    ndp.ni_cnd.cn_flags |= REQUIREDIR;
                } else {
                    slashes = 0;
                    ndp.ni_cnd.cn_flags &= !REQUIREDIR;
                }
                at_end = pn[cp] == 0;
            }
            ndp.ni_next = next;
            // We do special processing on the last component, whether or not it's a
            // directory. Cache all intervening lookups, but not the final one.
            if at_end {
                if docache {
                    ndp.ni_cnd.cn_flags |= MAKEENTRY;
                } else {
                    ndp.ni_cnd.cn_flags &= !MAKEENTRY;
                }
                ndp.ni_cnd.cn_flags |= ISLASTCN;
            } else {
                ndp.ni_cnd.cn_flags |= MAKEENTRY;
                ndp.ni_cnd.cn_flags &= !ISLASTCN;
            }
            if ndp.ni_cnd.name() == b".." {
                ndp.ni_cnd.cn_flags |= ISDOTDOT;
            } else {
                ndp.ni_cnd.cn_flags &= !ISDOTDOT;
            }

            'nextname: {
                // Handle "..": two special cases.
                // 1. If at root directory (e.g. after chroot) or at absolute root directory
                //    then ignore it so can't get out.
                // 2. If this vnode is the root of a mounted filesystem, then replace it with
                //    the vnode which was mounted on so we take the .. in the other file
                //    system.
                if ndp.ni_cnd.cn_flags & ISDOTDOT != 0 {
                    loop {
                        unveil_check_component(p, ndp, st.dp);
                        if opt_eq(Some(st.dp), ndp.ni_rootdir)
                            || opt_eq(Some(st.dp), rootvnode::<G>())
                        {
                            ndp.ni_dvp = Some(st.dp);
                            ndp.ni_vp = Some(st.dp);
                            vref(st.dp);
                            ndp.ni_unveil_match = None;
                            break 'nextname;
                        }
                        if st.dp.flag() & VROOT == 0 || ndp.ni_cnd.cn_flags & NOCROSSMOUNT != 0 {
                            break;
                        }
                        let tdp = st.dp;
                        let Some(covered) = st.dp.mount().and_then(Mount::vnodecovered) else {
                            break;
                        };
                        st.dp = covered;
                        vput(tdp);
                        vref(st.dp);
                        unveil_check_component(p, ndp, st.dp);
                        let _ = vn_lock(st.dp, LK_EXCLUSIVE | LK_RETRY);
                    }
                }

                // We now have a segment name to search for, and a directory to search.
                ndp.ni_dvp = Some(st.dp);
                ndp.ni_vp = None;
                ndp.ni_cnd.cn_flags &= !PDIRUNLOCK;
                unveil_check_component(p, ndp, st.dp);

                if let Err(lookup_error) = vop_lookup(st.dp, &mut ndp.ni_vp, &mut ndp.ni_cnd) {
                    #[cfg(feature = "diagnostic")]
                    if ndp.ni_vp.is_some() {
                        kpanic(format_args!("leaf should be empty"));
                    }
                    let mut error = lookup_error;
                    // Allow for unveiling a file in a directory which we cannot create
                    // ourselves.
                    if ndp.ni_pledge == PLEDGE_UNVEIL
                        && matches!(error, Errno::EPERM | Errno::EACCES | Errno::EROFS)
                    {
                        error = Errno::EJUSTRETURN;
                    }

                    if error != Errno::EJUSTRETURN {
                        return Err(Bad(error));
                    }
                    // If this was not the last component, or there were trailing slashes,
                    // then the name must exist.
                    if ndp.ni_cnd.cn_flags & REQUIREDIR != 0 {
                        return Err(Bad(Errno::ENOENT));
                    }
                    // If creating and at end of pathname, then can consider allowing file to
                    // be created. Check for a read only filesystem and disallow this unless
                    // we are unveil'ing
                    if ndp.ni_pledge != PLEDGE_UNVEIL && (rdonly || mnt_rdonly(ndp.ni_dvp)) {
                        return Err(Bad(Errno::EROFS));
                    }
                    // We return with ni_vp NULL to indicate that the entry doesn't currently
                    // exist, leaving a pointer to the (possibly locked) directory vnode in
                    // ndp->ni_dvp.
                    if ndp.ni_cnd.cn_flags & SAVESTART != 0 {
                        ndp.ni_startdir = ndp.ni_dvp;
                        if let Some(sd) = ndp.ni_startdir {
                            vref(sd);
                        }
                    }
                    return Ok(());
                }

                // Take into account any additional components consumed by the underlying
                // filesystem. This will include any trailing slashes after the last
                // component consumed.
                if ndp.ni_cnd.cn_consume > 0 {
                    let consume = ndp.ni_cnd.cn_consume as usize;
                    if consume >= slashes {
                        ndp.ni_cnd.cn_flags &= !REQUIREDIR;
                    }

                    ndp.ni_pathlen = ndp.ni_pathlen + slashes - consume;
                    next = next + consume - slashes;
                    ndp.ni_next = next;
                    ndp.ni_cnd.cn_consume = 0;
                    if pnbuf_of(ndp.ni_cnd.cn_pnbuf.as_ref())[next] == 0 {
                        ndp.ni_cnd.cn_flags |= ISLASTCN;
                    }
                }

                let Some(found) = ndp.ni_vp else {
                    kpanic(format_args!("vfs_lookup: no vnode found"));
                };
                st.dp = found;
                // Check to see if the vnode has been mounted on; if so find the root of the
                // mounted file system.
                while st.dp.vtype() == VDIR
                    && let Some(mp) = st.dp.mountedhere()
                    && ndp.ni_cnd.cn_flags & NOCROSSMOUNT == 0
                {
                    if vfs_busy(mp, VB_READ | VB_WAIT).is_err() {
                        continue;
                    }
                    let _ = vop_unlock(st.dp);
                    let root = VFS_ROOT(mp);
                    vfs_unbusy(mp);
                    match root {
                        Err(error) => {
                            st.dpunlocked = true;
                            return Err(Bad2(error));
                        }
                        Ok(tdp) => {
                            vrele(st.dp);
                            st.dp = tdp;
                            ndp.ni_vp = Some(tdp);
                        }
                    }
                }

                // Check for symbolic link. Back up over any slashes that we skipped, as we
                // will need them again.
                if st.dp.vtype() == VLNK && ndp.ni_cnd.cn_flags & (FOLLOW | REQUIREDIR) != 0 {
                    ndp.ni_pathlen += slashes;
                    ndp.ni_next = next - slashes;
                    ndp.ni_cnd.cn_flags |= ISSYMLINK;
                    if ndp.ni_cnd.cn_flags & BPU_ZONEINFO != 0 {
                        // /usr/share/zoneinfo prohibits symbolic links
                        return Err(Bad2(Errno::ELOOP));
                    }
                    return Ok(());
                }

                // Check for directory, if the component was followed by a series of slashes.
                if st.dp.vtype() != VDIR && ndp.ni_cnd.cn_flags & REQUIREDIR != 0 {
                    return Err(Bad2(Errno::ENOTDIR));
                }
            }

            // nextname: Not a symbolic link. If this was not the last component, then
            // continue at the next component, else return.
            if ndp.ni_cnd.cn_flags & ISLASTCN == 0 {
                name = ndp.ni_next;
                ndp.ni_cnd.set_name_at(name, 0);
                if let Some(dvp) = ndp.ni_dvp {
                    vrele(dvp);
                }
                continue;
            }
            break;
        }
    }

    // terminal:
    // __pledge_open() only opens regular files in /usr/share/zoneinfo
    if ndp.ni_cnd.cn_flags & BPU_ZONEINFO != 0 && st.dp.vtype() != VREG {
        return Err(Bad2(Errno::EACCES));
    }
    // Check for read-only file systems.
    if ndp.ni_cnd.cn_nameiop == DELETE || ndp.ni_cnd.cn_nameiop == RENAME {
        // Disallow directory write attempts on read-only file systems.
        if rdonly || mnt_rdonly(Some(st.dp)) || (wantparent && mnt_rdonly(ndp.ni_dvp)) {
            return Err(Bad2(Errno::EROFS));
        }
    }
    if let Some(dvp) = ndp.ni_dvp {
        if ndp.ni_cnd.cn_flags & SAVESTART != 0 {
            ndp.ni_startdir = Some(dvp);
            vref(dvp);
        }
        if !wantparent {
            vrele(dvp);
        }
    }
    if ndp.ni_cnd.cn_flags & LOCKLEAF == 0 {
        let _ = vop_unlock(st.dp);
    }
    Ok(())
}

/// Whether the vnode's file system is mounted read-only.
fn mnt_rdonly<G: ProcGlue>(vp: Option<&'static Vnode<G>>) -> bool {
    vp.and_then(Vnode::mount)
        .is_some_and(|mp| mp.flag() & sysdefs::fs::mount::MNT_RDONLY != 0)
}

/// Whether the lookup of `cnp` in the locked `dvp` is the last step of a rename (`RENAMED`) on a
/// file system that was found damaged since that rename wrote its new name
/// (docs/OPENBSD_BUGS.md, rows 1070 and 1285). The old name goes, or the file has one more than
/// its links say: the rename asked before it wrote whether it may, and kept `dvp` locked.
pub(crate) fn rename_is_written<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    cnp: &Componentname<'_, G>,
) -> bool {
    cnp.cn_flags & RENAMED != 0 && dvp.mount().is_some_and(super::mount::Mount::is_damaged)
}

/// Reacquire a path name component.
pub fn vfs_relookup<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Componentname<'_, G>,
) -> Result<(), Errno> {
    // Setup: break out flag bits into variables.
    let wantparent = cnp.cn_flags & (LOCKPARENT | WANTPARENT) != 0;
    let rdonly = cnp.cn_flags & RDONLY != 0;
    cnp.cn_flags &= !ISSYMLINK;
    let dp = dvp;
    let _ = vn_lock(dp, LK_EXCLUSIVE | LK_RETRY);

    // dirloop: Search a new directory.
    //
    // The last component of the filename is left accessible via cnp->cn_nameptr for callers
    // that need the name. Callers needing the name set the SAVENAME flag. When done, they
    // assume responsibility for freeing the pathname buffer.

    // NAMEI_DIAGNOSTIC: not configured.

    // Check for degenerate name (e.g. / or "") which is a way of talking about a directory,
    // e.g. like "/." or ".".
    if cnp.name().first().is_none_or(|&c| c == 0) {
        kpanic(format_args!("relookup: null name"));
    }

    if cnp.cn_flags & ISDOTDOT != 0 {
        kpanic(format_args!("relookup: lookup on dot-dot"));
    }

    // We now have a segment name to search for, and a directory to search.
    if let Err(error) = vop_lookup(dp, vpp, cnp) {
        #[cfg(feature = "diagnostic")]
        if vpp.is_some() {
            kpanic(format_args!("leaf should be empty"));
        }
        if error != Errno::EJUSTRETURN {
            vput(dp);
            *vpp = None;
            return Err(error);
        }
        // If creating and at end of pathname, then can consider allowing file to be created.
        if rdonly || mnt_rdonly(Some(dvp)) {
            vput(dp);
            *vpp = None;
            return Err(Errno::EROFS);
        }
        // ASSERT(dvp == ndp->ni_startdir)
        if cnp.cn_flags & SAVESTART != 0 {
            vref(dvp);
        }
        // We return with ni_vp NULL to indicate that the entry doesn't currently exist,
        // leaving a pointer to the (possibly locked) directory vnode in ndp->ni_dvp.
        return Ok(());
    }
    let Some(dp) = *vpp else {
        kpanic(format_args!("relookup: no vnode found"));
    };

    #[cfg(feature = "diagnostic")]
    if dp.vtype() == VLNK && cnp.cn_flags & FOLLOW != 0 {
        kpanic(format_args!("relookup: symlink found."));
    }

    // Check for read-only file systems.
    if (cnp.cn_nameiop == DELETE || cnp.cn_nameiop == RENAME)
        && (rdonly || mnt_rdonly(Some(dp)) || (wantparent && mnt_rdonly(Some(dvp))))
        && !rename_is_written(dvp, cnp)
    {
        // Disallow directory write attempts on read-only file systems.
        if cnp.cn_flags & LOCKPARENT != 0 && cnp.cn_flags & ISLASTCN != 0 {
            let _ = vop_unlock(dvp);
        }
        vrele(dvp);
        vput(dp);
        *vpp = None;
        return Err(Errno::EROFS);
    }
    // ASSERT(dvp == ndp->ni_startdir)
    if cnp.cn_flags & SAVESTART != 0 {
        vref(dvp);
    }
    if !wantparent {
        vrele(dvp);
    }
    if cnp.cn_flags & LOCKLEAF == 0 {
        let _ = vop_unlock(dp);
    }
    Ok(())
}

/// `get`s, locked, the parent that `..` names in `dvp`, which is locked too on return with
/// `both`. A directory above is never waited for with one below it held, so `dvp`, which is
/// locked, is let go meanwhile; it may be gone or elsewhere when it is locked again, even above
/// its parent, and what the file system read in it is stale ([`lookup_parent`] asks). An error
/// leaves `dvp` locked; `PDIRUNLOCK` says when it is not.
pub(crate) fn lookup_dotdot<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    cnp: &mut Componentname<'_, G>,
    both: bool,
    get: impl FnOnce() -> Result<&'static Vnode<G>, Errno>,
) -> Result<&'static Vnode<G>, Errno> {
    let _ = vop_unlock(dvp);
    cnp.cn_flags |= PDIRUNLOCK;
    let got = get();
    let locked = match got {
        Ok(_) if !both => return got,
        Ok(vp) => lookup_relock(dvp, vp),
        Err(_) => vn_lock(dvp, LK_EXCLUSIVE | LK_RETRY),
    };
    if locked.is_ok() {
        cnp.cn_flags &= !PDIRUNLOCK;
    }
    locked.and(got)
}

/// [`lookup_dotdot`] of a file system that knows the parent by a number read in `dvp`, for a
/// lookup that [`lookup_settled`] makes: `ERESTART`, with `dvp` alone locked, when another
/// thread moved or removed `dvp` since the number was read. The number may be another file's by
/// then, and the name cache would keep the old parent, whose entries that thread purged.
///
/// Whoever takes a directory from its parent purges it (`cache_purge`, a new `v_id`) with both
/// locked. So with the parent locked, and the `v_id` that `dvp` had when the number was read
/// while it was locked, `dvp` is the parent's still, until the parent is let go.
pub(crate) fn lookup_parent<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    cnp: &mut Componentname<'_, G>,
    both: bool,
    get: impl FnOnce() -> Result<&'static Vnode<G>, Errno>,
) -> Result<&'static Vnode<G>, Errno> {
    let id = dvp.id();
    let got = lookup_dotdot(dvp, cnp, both, get);
    if dvp.id() == id || dvp.vtype() == VBAD {
        return got;
    }
    if let Ok(vp) = got {
        // It may be no file's: msdosfs makes a directory of free clusters, and would take the
        // next one there for it.
        vput(vp);
        let _ = vrecycle(vp, Some(cnp.proc()));
    }
    if cnp.cn_flags & PDIRUNLOCK != 0 {
        // A forced unmount may have reclaimed it meanwhile: the next round has nothing to read.
        vfs_rename_lock(dvp)?;
        cnp.cn_flags &= !PDIRUNLOCK;
    }
    Err(Errno::ERESTART)
}

/// The most rounds of [`lookup_settled`].
pub(crate) const LOOKUP_ROUNDS: u32 = 100;

/// `look`, one lookup in a directory that is locked, made again for as long as
/// [`lookup_parent`] finds that another thread moved or removed the directory, or a directory
/// in it, during one. A round that does not sleep, the parent being in memory and unlocked, is
/// the last, and so is the one after the directory's removal: it has no `..` then. Processes
/// that move the directory in every sleep do not hold the caller here for ever either: after
/// [`LOOKUP_ROUNDS`] of them the answer is `ENOENT`, as if the directory had gone. It is not
/// `ERESTART`, which the callers of `namei` do not all pass on: sendto(2) of a datagram answers
/// success then, with nothing sent.
pub(crate) fn lookup_settled<'p, G: ProcGlue>(
    cnp: &mut Componentname<'p, G>,
    mut look: impl FnMut(&mut Componentname<'p, G>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    for _ in 0..LOOKUP_ROUNDS {
        match look(cnp) {
            Err(Errno::ERESTART) => {}
            done => return done,
        }
    }
    Err(Errno::ENOENT)
}

/// Locks `dvp`, the directory of a lookup that let go of it to wait for `vp`, which it found
/// there and has locked: both are locked on return. An error gives `vp` back, unlocked, and
/// leaves `dvp` unlocked too: `ENOENT` when a forced unmount reclaimed one of them.
///
/// Another thread may have moved either while this one waited, so their order is not known and
/// neither is waited for with the other held: when `dvp` is in use `vp` is let go, each is waited
/// for alone, and `dvp` is tried again. One that nobody else has locked is had at the first try.
pub(crate) fn lookup_relock<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vp: &'static Vnode<G>,
) -> Result<(), Errno> {
    while vn_lock(dvp, LK_EXCLUSIVE | LK_NOWAIT).is_err() {
        let _ = vop_unlock(vp);
        let waited = vn_lock(dvp, LK_EXCLUSIVE).and_then(|()| {
            let _ = vop_unlock(dvp);
            vn_lock(vp, LK_EXCLUSIVE)
        });
        if let Err(e) = waited {
            vrele(vp);
            return Err(e);
        }
    }
    if dvp.vtype() == VBAD || vp.vtype() == VBAD {
        let _ = vop_unlock(dvp);
        vput(vp);
        return Err(Errno::ENOENT);
    }
    Ok(())
}

/// [`vfs_relookup`] of one name of a rename, `dvp` and its child left locked: the child has a
/// reference of its own, `dvp`'s are what they were, with an error too.
fn rename_relookup<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    op: u64,
    cnp: &mut Componentname<'_, G>,
) -> Result<Option<&'static Vnode<G>>, Errno> {
    cnp.cn_nameiop = op;
    cnp.cn_flags &= !MODMASK;
    cnp.cn_flags |= LOCKPARENT | LOCKLEAF;
    if cnp.cn_flags & SAVESTART == 0 {
        kpanic(format_args!("rename: lost startdir"));
    }
    // vfs_relookup gives a reference to the directory back when it fails, and takes one
    // (SAVESTART's) when it does not.
    let mut vp = None;
    vref(dvp);
    vfs_relookup(dvp, &mut vp, cnp)?;
    vrele(dvp);
    vrele(dvp);
    Ok(vp)
}

/// Looks up again the name a rename moves away (`fcnp` in `fdvp`), which `namei` found as
/// `fvp` before the caller slept with nothing locked. `Ok`: `fdvp` and `fvp` are locked and
/// the name is `fvp`'s. Any error leaves both unlocked: the lookup's own (`ENOENT` when the
/// name is gone), or `ERESTART` when the name is another vnode's by now, which runs the
/// system call again from its start (nfsd runs its body again).
///
/// The caller holds references to both, `fcnp`'s starting directory's among them
/// (`SAVESTART`), and no vnode lock but `fdvp`'s or both's, which it keeps (`Ok` locks them once
/// more); its references are the same on every exit. `fvp` is of `fdvp`'s mount: the lookup does
/// not cross mounts, and a mount point would never match. `EINVAL` for `..`, which cannot be
/// looked up again.
pub(crate) fn vfs_rename_source<G: ProcGlue>(
    fdvp: &'static Vnode<G>,
    fvp: &'static Vnode<G>,
    fcnp: &mut Componentname<'_, G>,
) -> Result<(), Errno> {
    if fcnp.cn_flags & ISDOTDOT != 0 {
        return Err(Errno::EINVAL);
    }
    let vp = rename_relookup(fdvp, DELETE, fcnp)?;
    rename_match(fdvp, vp, Some(fvp))
}

/// [`vfs_rename_source`] for the name a rename gives (`tcnp` in `tdvp`), which `namei` found
/// as `hint` (`None`: no such name). `Ok`: `tdvp` is locked, and `hint` too when there is
/// one, and the name is still `hint`'s. `EINVAL` for `..` as well.
pub(crate) fn vfs_rename_target<G: ProcGlue>(
    tdvp: &'static Vnode<G>,
    hint: Option<&'static Vnode<G>>,
    tcnp: &mut Componentname<'_, G>,
) -> Result<(), Errno> {
    if tcnp.cn_flags & ISDOTDOT != 0 {
        return Err(Errno::EINVAL);
    }
    let vp = rename_relookup(tdvp, RENAME, tcnp)?;
    rename_match(tdvp, vp, hint)
}

/// [`vfs_rename_target`], and the locks of `also` with it: what the caller must find unchanged
/// when the target's name is written, the source's directory above all. `Ok`: `tdvp`, `hint` and
/// each of `also` are locked, once more if one of them is another. Any error leaves nothing
/// locked: the lookup's, or `ENOENT` when a forced unmount reclaimed one of `also`.
///
/// The order of a lookup says nothing of the source's directory against the target's, so none of
/// `also` is waited for with a lock held: when one is in use every lock is let go, that one is
/// waited for alone, and the target is looked up again. A vnode that nobody else has locked is
/// had at the first try, so a round is repeated only when another thread was in the way.
pub(crate) fn vfs_rename_target_with<G: ProcGlue>(
    tdvp: &'static Vnode<G>,
    hint: Option<&'static Vnode<G>>,
    tcnp: &mut Componentname<'_, G>,
    also: &[&'static Vnode<G>],
) -> Result<(), Errno> {
    loop {
        vfs_rename_target(tdvp, hint, tcnp)?;
        let mut had = 0;
        let mut busy = None;
        let mut gone = false;
        for &vp in also {
            if vn_lock(vp, LK_EXCLUSIVE | LK_NOWAIT).is_err() {
                busy = Some(vp);
                break;
            }
            had += 1;
            gone |= vp.vtype() == VBAD;
        }
        if busy.is_none() && !gone {
            return Ok(());
        }
        for vp in also.iter().take(had).copied().chain(hint).chain([tdvp]) {
            let _ = vop_unlock(vp);
        }
        let Some(vp) = busy else {
            return Err(Errno::ENOENT);
        };
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        let _ = vop_unlock(vp);
    }
}

/// Locks a vnode a rename holds a reference to but let go of: `ENOENT` when a forced unmount
/// reclaimed it meanwhile, since it has no node of its file system any more.
pub(crate) fn vfs_rename_lock<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    vn_lock(vp, LK_EXCLUSIVE)?;
    if vp.vtype() == VBAD {
        let _ = vop_unlock(vp);
        return Err(Errno::ENOENT);
    }
    Ok(())
}

/// What a relookup found under a name of `dvp` against what the caller holds a reference to:
/// both stay locked when they are the same vnode (or both none), else nothing does and the
/// call runs again.
fn rename_match<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    found: Option<&'static Vnode<G>>,
    held: Option<&'static Vnode<G>>,
) -> Result<(), Errno> {
    if opt_eq(found, held) {
        if let Some(vp) = found {
            vrele(vp);
        }
        return Ok(());
    }
    let _ = vop_unlock(dvp);
    if let Some(vp) = found {
        vput(vp);
    }
    Err(Errno::ERESTART)
}
/* </CODE> */
/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `namei`/`vfs_lookup` over the kernel's test file system: the splitting
    // of a path into components (leading, repeated and trailing slashes, `.` and `..`, the
    // root as a barrier, `..` across a mount), the locking and reference protocol of
    // `LOCKLEAF`/`LOCKPARENT`/`WANTPARENT`, `CREATE` of a missing last component, `REALPATH`,
    // the errors, the pledge and unveil hooks at the C's points (and `PLEDGE_UNVEIL`'s
    // `EJUSTRETURN`), and that every lookup leaves the use counts as it found them. A test of
    // the symbolic links copies the link's bytes with `testutil::set_copy_kernel`.

    use sysdefs::proc::pledge::{PLEDGE_DNS, PLEDGE_GETPW, PLEDGE_RPATH, PLEDGE_STDIO};

    use super::*;
    use crate::fs::cache::cache_purge;
    use crate::fs::namei::{CREATE, LOOKUP, Nameidata, SAVENAME};
    use crate::fs::testfs::{
        self, A, B, C, D, F, Kind, LONG, N, NAMES, ROOT, TestGlue, any_locked, node_of,
        test_thread, tree_add, usecounts,
    };
    use crate::fs::unveil::unveil_destroy;
    use crate::fs::vops::{vop_abortop, vop_islocked};
    use crate::testutil::{set_copy_kernel, with_pledge};
    use sysdefs::base::param::MAXPATHLEN;
    use sysdefs::fs::namei::{UNVEIL_PLEDGEOPEN, UNVEIL_READ};

    type G = TestGlue;

    /// `namei` of a kernel path.
    fn lookup(
        p: &'static Thread<G>,
        path: &[u8],
        op: u64,
        flags: u64,
    ) -> Result<Nameidata<'static, G>, Errno> {
        let path: &'static [u8] = std::boxed::Box::leak(path.to_vec().into_boxed_slice());
        let mut nd = ndinit(op, flags, NiDirp::Sys(path), p);
        namei(&mut nd).map(|()| nd)
    }

    /// The node a vnode stands for.
    fn idx(vp: &Vnode<G>) -> usize {
        node_of(vp).map_or(usize::MAX, |n| n.idx)
    }

    /// Looks `path` up with `LOOKUP` and `flags`, checks it found node `want`, releases it and
    /// checks nothing leaked.
    fn finds(p: &'static Thread<G>, path: &[u8], flags: u64, want: usize) {
        let before = usecounts();
        let nd = lookup(p, path, LOOKUP, flags).unwrap_or_else(|e| {
            panic!("{:?}: error {e:?}", core::str::from_utf8(path));
        });
        let vp = nd.ni_vp.unwrap();
        assert_eq!(idx(vp), want, "{:?}", core::str::from_utf8(path));
        if flags & LOCKLEAF != 0 {
            assert_ne!(vop_islocked(vp), 0);
            vput(vp);
        } else {
            assert!(
                !any_locked(),
                "{:?} left a lock",
                core::str::from_utf8(path)
            );
            vrele(vp);
        }
        assert!(!any_locked());
        assert!(nd.ni_cnd.pnbuf().is_none(), "the buffer went back");
        // Nodes looked up for the first time now have a vnode on the free list (count 0).
        let after = usecounts();
        for i in 0..N {
            assert_eq!(after[i], before[i], "use count of node {i} after {path:?}");
        }
    }

    #[test]
    fn absolute_and_relative_paths() {
        let (_g, p) = test_thread();
        finds(p, b"/", FOLLOW, ROOT);
        finds(p, b"/a", FOLLOW, A);
        finds(p, b"/a/b", FOLLOW, B);
        finds(p, b"/a/b", FOLLOW | LOCKLEAF, B);
        finds(p, b"a/c", FOLLOW, C);
        finds(p, b"./a/./c/.", FOLLOW, C);
        finds(p, b"/a/c/d", FOLLOW | LOCKLEAF, D);
    }

    #[test]
    fn slashes_split_components() {
        let (_g, p) = test_thread();
        finds(p, b"//a///c", FOLLOW, C);
        finds(p, b"/a/c/", FOLLOW, C);
        finds(p, b"/a/c//", FOLLOW | LOCKLEAF, C);
        // A trailing slash requires a directory.
        assert_eq!(
            lookup(p, b"/a/b/", LOOKUP, FOLLOW).err(),
            Some(Errno::ENOTDIR)
        );
        // A component under a file.
        assert_eq!(
            lookup(p, b"/a/b/x", LOOKUP, FOLLOW).err(),
            Some(Errno::ENOTDIR)
        );
        assert!(!any_locked());
    }

    #[test]
    fn dot_dot_climbs_and_stops_at_the_root() {
        let (_g, p) = test_thread();
        finds(p, b"/a/c/..", FOLLOW, A);
        finds(p, b"/a/../a/b", FOLLOW, B);
        finds(p, b"/..", FOLLOW, ROOT);
        finds(p, b"../../a", FOLLOW, A);
        finds(p, b"/a/c/../../a/c", FOLLOW | LOCKLEAF, C);
    }

    #[test]
    fn dot_dot_crosses_back_over_a_mount() {
        let (_g, p) = test_thread();
        let mp = crate::fs::init::rootvnode::<G>()
            .and_then(Vnode::mount)
            .unwrap();
        let cvp = testfs::vget_node(mp, C).unwrap();
        let _ = vop_unlock(cvp);
        let mp2 = testfs::mount_on(cvp);
        // /a/c is the second mount's root: its d is that file system's /a/c/d, absent.
        let nd = lookup(p, b"/a/c/a/b", LOOKUP, FOLLOW).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert!(vp.mount().is_some_and(|m| ptr::eq(m, mp2)) && idx(vp) == B);
        vrele(vp);
        // `..` of the mounted root is taken in the covered vnode's file system: /a.
        let nd = lookup(p, b"/a/c/..", LOOKUP, FOLLOW).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert!(vp.mount().is_some_and(|m| ptr::eq(m, mp)) && idx(vp) == A);
        vrele(vp);
        // NOCROSSMOUNT stays on the covered vnode.
        let nd = lookup(p, b"/a/c", LOOKUP, FOLLOW | NOCROSSMOUNT).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert!(ptr::eq(vp, cvp));
        vrele(vp);
        assert!(!any_locked());
        vrele(cvp);
    }

    #[test]
    fn errors() {
        let (_g, p) = test_thread();
        let before = usecounts();
        assert_eq!(lookup(p, b"", LOOKUP, FOLLOW).err(), Some(Errno::ENOENT));
        assert_eq!(
            lookup(p, b"/nope", LOOKUP, FOLLOW).err(),
            Some(Errno::ENOENT)
        );
        assert_eq!(
            lookup(p, b"/a/nope/b", LOOKUP, FOLLOW).err(),
            Some(Errno::ENOENT)
        );
        let long = [b'y'; 300];
        assert_eq!(
            lookup(p, &long, LOOKUP, FOLLOW).err(),
            Some(Errno::ENAMETOOLONG)
        );
        let toolong = [b'z'; MAXPATHLEN + 10];
        assert_eq!(
            lookup(p, &toolong, LOOKUP, FOLLOW).err(),
            Some(Errno::ENAMETOOLONG)
        );
        // A name longer than NAMECACHE_MAXLEN is looked up, not cached.
        finds(p, &[b"/a/", NAMES[LONG].0].concat(), FOLLOW, LONG);
        // A user path at an address that is not mapped.
        let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::User(0x10), p);
        assert_eq!(namei(&mut nd), Err(Errno::EFAULT));
        assert!(!any_locked());
        assert_eq!(usecounts()[ROOT], before[ROOT]);
    }

    #[test]
    fn lockparent_returns_both_vnodes_locked() {
        let (_g, p) = test_thread();
        let before = usecounts();
        let nd = lookup(p, b"/a/b", LOOKUP, LOCKPARENT | LOCKLEAF).unwrap();
        let (vp, dvp) = (nd.ni_vp.unwrap(), nd.ni_dvp.unwrap());
        assert_eq!((idx(dvp), idx(vp)), (A, B));
        assert!(vop_islocked(dvp) != 0 && vop_islocked(vp) != 0);
        vput(vp);
        vput(dvp);
        assert!(!any_locked());
        assert_eq!(usecounts()[ROOT], before[ROOT]);

        // WANTPARENT: the parent comes back referenced but unlocked.
        let nd = lookup(p, b"/a/c", LOOKUP, WANTPARENT).unwrap();
        let (vp, dvp) = (nd.ni_vp.unwrap(), nd.ni_dvp.unwrap());
        assert_eq!((idx(dvp), idx(vp)), (A, C));
        assert!(!any_locked());
        vrele(vp);
        vrele(dvp);
    }

    #[test]
    fn create_of_a_missing_name_returns_the_locked_parent() {
        let (_g, p) = test_thread();
        let before = usecounts();
        let mut nd = lookup(p, b"/a/new", CREATE, LOCKPARENT | SAVENAME).unwrap();
        assert!(nd.ni_vp.is_none());
        let dvp = nd.ni_dvp.unwrap();
        assert_eq!(idx(dvp), A);
        assert_ne!(vop_islocked(dvp), 0);
        // SAVENAME keeps the pathname buffer and the last component for the caller.
        assert!(nd.ni_cnd.cn_flags & HASBUF != 0);
        assert_eq!(nd.ni_cnd.name(), b"new");
        assert_eq!(nd.ni_cnd.name_off(), Some(3));
        let _ = vop_abortop(dvp, &mut nd.ni_cnd);
        assert!(nd.ni_cnd.pnbuf().is_none(), "abortop gives the buffer back");
        vput(dvp);
        assert!(!any_locked());
        assert_eq!(usecounts()[A], before[A]);

        // A missing intermediate directory is an error, not a creation.
        assert_eq!(
            lookup(p, b"/nope/new", CREATE, LOCKPARENT).err(),
            Some(Errno::ENOENT)
        );
        // Neither is a trailing slash on a missing name.
        assert_eq!(
            lookup(p, b"/a/new/", CREATE, LOCKPARENT).err(),
            Some(Errno::ENOENT)
        );
        // The root has no parent to create in.
        assert_eq!(
            lookup(p, b"/", CREATE, LOCKPARENT).err(),
            Some(Errno::EISDIR)
        );
        // A directory that refuses the creation (EACCES): an error for a lookup...
        assert_eq!(
            lookup(p, b"/a/c/d/new", CREATE, LOCKPARENT).err(),
            Some(Errno::EACCES)
        );
        // ...that unveil(2) turns into "not there yet" (EJUSTRETURN), and only unveil.
        let path: &'static [u8] = b"/a/c/d/new";
        let mut nd = ndinit(CREATE, LOCKPARENT, NiDirp::Sys(path), p);
        nd.ni_pledge = PLEDGE_UNVEIL;
        namei(&mut nd).unwrap();
        assert!(nd.ni_vp.is_none());
        let dvp = nd.ni_dvp.unwrap();
        assert_eq!(idx(dvp), D);
        vput(dvp);
        assert!(!any_locked());
    }

    /// A chain of `..` that ends is walked to its end; one that comes back is refused, whatever
    /// the length of the way into the cycle and of the cycle, within a few turns of it.
    #[test]
    fn a_walk_up_a_dotdot_cycle_ends() {
        let mut g = DotdotGuard::new(1000);
        for i in 0..1000 {
            assert_eq!(g.step(999 - i), Ok(()), "step {i}");
        }
        for tail in 0..20u32 {
            for cycle in 1..20u32 {
                // Directories 0..tail lead into tail..tail+cycle, the last one's parent the first.
                let up = |at: u32| if at + 1 == tail + cycle { tail } else { at + 1 };
                let (mut g, mut at, mut steps) = (DotdotGuard::new(0), 0, 0);
                loop {
                    at = up(at);
                    steps += 1;
                    if let Err(e) = g.step(at) {
                        assert_eq!(e, Errno::EINVAL);
                        break;
                    }
                    assert!(steps < 4 * (tail + cycle) + 4, "tail {tail}, cycle {cycle}");
                }
            }
        }
    }

    /// The two lookups `rename(2)` makes of `from` and `to`, and everything unlocked, as a file
    /// system's rename leaves it before it looks them up again.
    fn rename_names(
        p: &'static Thread<G>,
        from: &[u8],
        to: &[u8],
    ) -> (Nameidata<'static, G>, Nameidata<'static, G>) {
        let f = lookup(p, from, DELETE, WANTPARENT | SAVESTART).unwrap();
        let flags = LOCKPARENT | LOCKLEAF | NOCACHE | SAVESTART;
        let t = lookup(p, to, RENAME, flags).unwrap();
        for vp in [t.ni_dvp, t.ni_vp].into_iter().flatten() {
            let _ = vop_unlock(vp);
        }
        (f, t)
    }

    /// Gives back what [`rename_names`] took, all of it unlocked.
    fn rename_done(names: (Nameidata<'static, G>, Nameidata<'static, G>)) {
        for nd in [names.0, names.1] {
            for vp in [nd.ni_vp, nd.ni_dvp, nd.ni_startdir].into_iter().flatten() {
                vrele(vp);
            }
        }
    }

    /// A directory that another thread moves while its parent is waited for: the parent found is
    /// given back and the lookup made again with the directory locked as at first, as often as
    /// that happens and [`LOOKUP_ROUNDS`] times at most.
    #[test]
    fn dot_dot_of_a_directory_that_moved_is_looked_up_again() {
        let (_g, p) = test_thread();
        let mp = crate::fs::init::rootvnode::<G>()
            .and_then(Vnode::mount)
            .unwrap();
        let dvp = testfs::vget_node(mp, C).unwrap();
        let before = usecounts();
        for both in [false, true] {
            // Moved in the first `moves` rounds.
            for moves in [0, 1, 3, LOOKUP_ROUNDS - 1, LOOKUP_ROUNDS, u32::MAX] {
                let flags = ISDOTDOT | ISLASTCN | if both { LOCKPARENT } else { 0 };
                let mut cnp = Componentname::new(LOOKUP, flags, p, Cred::real(p.ucred()));
                let (mut rounds, mut found) = (0, None);
                let done = lookup_settled(&mut cnp, |cnp| {
                    assert_ne!(vop_islocked(dvp), 0, "a round begins with it locked");
                    assert_eq!(cnp.cn_flags & PDIRUNLOCK, 0);
                    assert_eq!(
                        usecounts(),
                        before,
                        "what the last round found is given back"
                    );
                    rounds += 1;
                    found = Some(lookup_parent(dvp, cnp, both, || {
                        assert_eq!(vop_islocked(dvp), 0);
                        if rounds <= moves {
                            crate::fs::cache::cache_purge(dvp);
                        }
                        testfs::vget_node(mp, A)
                    })?);
                    Ok(())
                });
                assert_eq!(rounds, moves.saturating_add(1).min(LOOKUP_ROUNDS));
                if moves >= LOOKUP_ROUNDS {
                    assert_eq!((done, found.is_none()), (Err(Errno::ENOENT), true));
                    continue;
                }
                done.unwrap();
                let vp = found.unwrap();
                assert_eq!(idx(vp), A);
                assert_ne!(vop_islocked(vp), 0);
                assert_eq!(cnp.cn_flags & PDIRUNLOCK == 0, both);
                assert_eq!(vop_islocked(dvp) != 0, both);
                vput(vp);
                if !both {
                    vn_lock(dvp, LK_EXCLUSIVE).unwrap();
                }
            }
            // An error of the parent's is no answer either when the number was an old one.
            let mut cnp = Componentname::new(LOOKUP, ISDOTDOT, p, Cred::real(p.ucred()));
            for (moved, answer) in [(false, Errno::EIO), (true, Errno::ERESTART)] {
                let got = lookup_parent(dvp, &mut cnp, both, || {
                    if moved {
                        crate::fs::cache::cache_purge(dvp);
                    }
                    Err(Errno::EIO)
                });
                assert_eq!(got.err(), Some(answer));
                assert_ne!(vop_islocked(dvp), 0);
                assert_eq!(cnp.cn_flags & PDIRUNLOCK, 0);
            }
            assert_eq!(usecounts(), before);
        }
        vput(dvp);
        assert!(!any_locked());
    }

    /// A forced unmount that reclaims the directory while a stale parent is given back ends the
    /// lookup with `ENOENT`: a dead vnode has no node that another round could read.
    #[test]
    fn dot_dot_of_a_directory_reclaimed_meanwhile_is_not_looked_up_again() {
        std::thread_local! {
            static DYING: core::cell::Cell<Option<&'static Vnode<G>>> =
                const { core::cell::Cell::new(None) };
        }
        let (_g, p) = test_thread();
        let mp = crate::fs::init::rootvnode::<G>()
            .and_then(Vnode::mount)
            .unwrap();
        let dvp = testfs::vget_node(mp, C).unwrap();
        let mut cnp = Componentname::new(LOOKUP, ISDOTDOT, p, Cred::real(p.ucred()));
        let got = lookup_parent(dvp, &mut cnp, false, || {
            crate::fs::cache::cache_purge(dvp);
            DYING.with(|d| d.set(Some(dvp)));
            testfs::set_inactive_probe(Some(|_| {
                if let Some(vp) = DYING.with(core::cell::Cell::take) {
                    crate::fs::subr::vgone(vp);
                }
            }));
            testfs::vget_node(mp, A)
        });
        testfs::set_inactive_probe(None);
        assert_eq!(dvp.vtype(), VBAD, "it was reclaimed");
        assert_eq!(got.err(), Some(Errno::ENOENT));
        assert_ne!(cnp.cn_flags & PDIRUNLOCK, 0);
        assert!(!any_locked());
        vrele(dvp);
    }

    /// The names a rename looks up again are the ones it holds: both vnodes of each side
    /// locked, one directory at a time, and no reference gained or lost.
    #[test]
    fn a_rename_s_names_are_locked_when_they_are_still_the_same() {
        let (_g, p) = test_thread();
        let before = usecounts();
        let (mut f, mut t) = rename_names(p, b"/a/b", b"/f");
        let held = usecounts();
        let (fdvp, fvp) = (f.ni_dvp.unwrap(), f.ni_vp.unwrap());
        testfs::watch_locks(&[]);
        vfs_rename_source(fdvp, fvp, &mut f.ni_cnd).unwrap();
        assert!(vop_islocked(fdvp) != 0 && vop_islocked(fvp) != 0);
        assert_eq!(usecounts(), held);
        let _ = vop_unlock(fdvp);
        let _ = vop_unlock(fvp);
        let (tdvp, tvp) = (t.ni_dvp.unwrap(), t.ni_vp.unwrap());
        vfs_rename_target(tdvp, Some(tvp), &mut t.ni_cnd).unwrap();
        assert!(vop_islocked(tdvp) != 0 && vop_islocked(tvp) != 0);
        assert_eq!(usecounts(), held);
        let _ = vop_unlock(tdvp);
        let _ = vop_unlock(tvp);
        // Each lock waited for with another held was a child's under its directory.
        assert_eq!(
            testfs::lock_pairs(),
            [(fdvp.addr(), fvp.addr()), (tdvp.addr(), tvp.addr())]
        );
        assert!(!any_locked());
        rename_done((f, t));

        // A target that is not there, twice.
        let (f, mut t) = rename_names(p, b"/a/b", b"/new");
        assert!(t.ni_vp.is_none());
        let tdvp = t.ni_dvp.unwrap();
        vfs_rename_target(tdvp, None, &mut t.ni_cnd).unwrap();
        assert_ne!(vop_islocked(tdvp), 0);
        let _ = vop_unlock(tdvp);
        rename_done((f, t));
        assert!(!any_locked());
        assert_eq!(usecounts()[ROOT], before[ROOT]);
    }

    /// A name that changed while the rename held nothing: `ENOENT` for a source that is gone,
    /// `ERESTART` for any name that is another vnode's, was made or is gone; nothing locked
    /// and no reference gained or lost.
    #[test]
    fn a_rename_s_name_that_changed_runs_the_call_again() {
        let (_g, p) = test_thread();
        let before = usecounts();
        let (mut f, mut t) = rename_names(p, b"/a/b", b"/f");
        let (fdvp, fvp) = (f.ni_dvp.unwrap(), f.ni_vp.unwrap());
        let (tdvp, tvp) = (t.ni_dvp.unwrap(), t.ni_vp.unwrap());
        let held = usecounts();
        let gone = |vp: &'static Vnode<G>| {
            testfs::tree_unlink(idx(vp));
            crate::fs::cache::cache_purge(vp);
        };
        // The source removed.
        gone(fvp);
        assert_eq!(
            vfs_rename_source(fdvp, fvp, &mut f.ni_cnd),
            Err(Errno::ENOENT)
        );
        assert!(!any_locked());
        assert_eq!(usecounts(), held);
        // And made again: the name is not the vnode's that was looked up.
        testfs::tree_add(b"b", A, testfs::Kind::Reg, None);
        assert_eq!(
            vfs_rename_source(fdvp, fvp, &mut f.ni_cnd),
            Err(Errno::ERESTART)
        );
        assert!(!any_locked());
        assert_eq!(usecounts(), held);
        // The target removed, then replaced.
        gone(tvp);
        assert_eq!(
            vfs_rename_target(tdvp, Some(tvp), &mut t.ni_cnd),
            Err(Errno::ERESTART)
        );
        assert!(!any_locked());
        testfs::tree_add(b"f", ROOT, testfs::Kind::Reg, None);
        assert_eq!(
            vfs_rename_target(tdvp, Some(tvp), &mut t.ni_cnd),
            Err(Errno::ERESTART)
        );
        assert!(!any_locked());
        // Made where there was none.
        assert_eq!(
            vfs_rename_target(tdvp, None, &mut t.ni_cnd),
            Err(Errno::ERESTART)
        );
        assert!(!any_locked());
        assert_eq!(usecounts(), held);
        rename_done((f, t));
        assert_eq!(usecounts()[ROOT], before[ROOT]);

        // `..` cannot be looked up again (vfs_relookup is a panic(9) for it).
        let (f, mut t) = rename_names(p, b"/a/abs", b"/new");
        t.ni_cnd.cn_flags |= ISDOTDOT;
        assert_eq!(
            vfs_rename_target(t.ni_dvp.unwrap(), None, &mut t.ni_cnd),
            Err(Errno::EINVAL)
        );
        assert!(!any_locked());

        // A vnode that a forced unmount reclaimed is not locked.
        let fvp = f.ni_vp.unwrap();
        vfs_rename_lock(fvp).unwrap();
        assert_ne!(vop_islocked(fvp), 0);
        let _ = vop_unlock(fvp);
        // With the target's lookup, each of the others is locked once more than it was.
        let (fdvp, tdvp) = (f.ni_dvp.unwrap(), t.ni_dvp.unwrap());
        t.ni_cnd.cn_flags &= !ISDOTDOT;
        vfs_rename_target_with(tdvp, None, &mut t.ni_cnd, &[fdvp, tdvp]).unwrap();
        for vp in [fdvp, tdvp, tdvp] {
            assert_ne!(vop_islocked(vp), 0);
            let _ = vop_unlock(vp);
        }
        assert!(!any_locked());
        crate::fs::subr::vgone(fvp);
        assert_eq!(vfs_rename_lock(fvp), Err(Errno::ENOENT));
        let held = usecounts();
        assert_eq!(
            vfs_rename_target_with(tdvp, None, &mut t.ni_cnd, &[fdvp, fvp]),
            Err(Errno::ENOENT)
        );
        assert!(!any_locked());
        assert_eq!(usecounts(), held);
        rename_done((f, t));
    }

    #[test]
    fn realpath_builds_the_canonical_name() {
        let (_g, p) = test_thread();
        let path: &'static [u8] = b"/a/./c/../c/d/..";
        let mut nd = ndinit(LOOKUP, FOLLOW | SAVENAME | REALPATH, NiDirp::Sys(path), p);
        nd.ni_cnd.cn_rpbuf = Some(pathbuf_get::<G>().unwrap());
        nd.ni_cnd.cn_rpi = 0;
        namei(&mut nd).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert_eq!(idx(vp), C);
        let rp = nd.ni_cnd.rpbuf().unwrap();
        let len = rp.iter().position(|&c| c == 0).unwrap();
        assert_eq!(&rp[..len], b"/a/c");
        assert_eq!(nd.ni_cnd.cn_rpi, 4);
        vrele(vp);
    }

    #[test]
    fn stripslashes_drops_the_trailing_slashes_first() {
        let (_g, p) = test_thread();
        let nd = lookup(p, b"/a/b///", LOOKUP, FOLLOW | STRIPSLASHES).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert_eq!(idx(vp), B);
        vrele(vp);
    }

    #[test]
    fn no_root_file_system_is_enoent() {
        let (_g, p) = test_thread();
        let root = crate::fs::init::rootvnode::<G>();
        crate::fs::init::set_rootvnode::<G>(None);
        let cdir = p.fd().replace_cdir(None);
        assert_eq!(lookup(p, b"/a", LOOKUP, FOLLOW).err(), Some(Errno::ENOENT));
        assert_eq!(lookup(p, b"a", LOOKUP, FOLLOW).err(), Some(Errno::ENOENT));
        crate::fs::init::set_rootvnode::<G>(root);
        p.fd().set_cdir(cdir);
    }

    #[test]
    fn component_push_and_pop() {
        let (_g, p) = test_thread();
        let mut cn = Componentname::new(LOOKUP, 0, p, Cred::NULL);
        cn.cn_rpbuf = Some(pathbuf_get::<G>().unwrap());
        cn.cn_rpbuf.as_deref_mut().unwrap()[0] = b'/';
        cn.cn_rpi = 1;
        assert!(component_push(&mut cn, b"usr"));
        assert!(component_push(&mut cn, b"share"));
        assert_eq!(&cn.rpbuf().unwrap()[..cn.cn_rpi + 1], b"/usr/share\0");
        component_pop(&mut cn);
        assert_eq!(&cn.rpbuf().unwrap()[..cn.cn_rpi + 1], b"/usr\0");
        component_pop(&mut cn);
        assert_eq!(&cn.rpbuf().unwrap()[..cn.cn_rpi + 1], b"/\0");
        // A component that would not fit is refused.
        cn.cn_rpi = MAXPATHLEN - 3;
        assert!(!component_push(&mut cn, b"xy"));
    }

    /// `__pledge_open(2)`'s lookup of `path`, to read it, by a process with these `promises`:
    /// the node it opens.
    fn pledge_opens(p: &'static Thread<G>, promises: u64, path: &[u8]) -> Result<usize, Errno> {
        let path: &'static [u8] = std::boxed::Box::leak(path.to_vec().into_boxed_slice());
        let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(path), p);
        nd.ni_pledge = PLEDGE_RPATH;
        nd.ni_unveil = UNVEIL_READ | UNVEIL_PLEDGEOPEN;
        let r = with_pledge(p, promises, || namei(&mut nd)).map(|()| {
            let vp = nd.ni_vp.unwrap();
            vrele(vp);
            idx(vp)
        });
        assert!(!any_locked());
        r
    }

    /// pledge is asked for the path as it was given and before anything of it is looked up;
    /// unveil at the start of a relative path, at every component and at the end (what they
    /// answer is `proc::pledge`'s and `fs::unveil`'s tests').
    #[test]
    fn the_pledge_and_unveil_checks_run_at_the_cs_points() {
        let (_g, p) = test_thread();
        with_pledge(p, 0, || {
            assert_eq!(lookup(p, b"/no/x", LOOKUP, 0).err(), Some(Errno::ENOSYS));
        });
        let etc = tree_add(b"etc", ROOT, Kind::Dir, None);
        let group = tree_add(b"group", etc, Kind::Reg, None);
        let opens = |path| pledge_opens(p, PLEDGE_GETPW, path);
        assert_eq!(opens(b"/etc/group"), Ok(group));
        assert_eq!(opens(b"/etc//group"), Err(Errno::ENOSYS));
        assert_eq!(opens(b"etc/group"), Err(Errno::ENOSYS));
        assert_eq!(opens(b"/etc/pwd.db"), Err(Errno::ENOENT));

        // Only /a/c: found through the component's check of `d`'s directory, through the
        // final one of the directory itself, and from inside it through the start's.
        testfs::unveil(p, b"/a/c", b"r");
        let read = |path: &[u8]| {
            let path: &'static [u8] = std::boxed::Box::leak(path.to_vec().into_boxed_slice());
            let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(path), p);
            nd.ni_unveil = UNVEIL_READ;
            namei(&mut nd).map(|()| {
                let vp = nd.ni_vp.unwrap();
                vrele(vp);
                idx(vp)
            })
        };
        assert_eq!(read(b"/a/c/d"), Ok(D));
        assert_eq!(read(b"/a/c"), Ok(C));
        assert_eq!(read(b"/a/c/.."), Err(Errno::ENOENT));
        assert_eq!(read(b"a/b"), Err(Errno::ENOENT));
        for (cwd, dot) in [(C, Ok(C)), (D, Ok(D)), (A, Err(Errno::ENOENT))] {
            let mp = rootvnode::<G>().and_then(Vnode::mount).unwrap();
            let vp = testfs::vget_node(mp, cwd).unwrap();
            let _ = vop_unlock(vp);
            vrele(p.fd().replace_cdir(Some(vp)).unwrap());
            assert_eq!(read(b"."), dot, "from {cwd}");
        }

        // KERNELPATH: no pledge check, BYPASSUNVEIL set for unveil's.
        let path: &'static [u8] = b"/a";
        let mut nd = ndinit(LOOKUP, FOLLOW | KERNELPATH, NiDirp::Sys(path), p);
        nd.ni_unveil = UNVEIL_READ;
        with_pledge(p, 0, || namei(&mut nd)).unwrap();
        assert!(nd.ni_cnd.cn_flags & BYPASSUNVEIL != 0);
        vrele(nd.ni_vp.unwrap());
        unveil_destroy(p.process());
    }

    /// A symbolic link (vfs_lookup.c:279-345): an absolute target restarts the walk at the
    /// root, a relative one goes on in the link's directory, and neither asks pledge again;
    /// REALPATH's buffer starts over at the root for an absolute target. The test glue copies
    /// the link's bytes (`set_copy_kernel`); what a link does to the unveil match is
    /// `fs::unveil`'s tests'.
    #[test]
    fn a_symbolic_link_restarts_at_the_root_or_goes_on() {
        let (_g, p) = test_thread();
        set_copy_kernel(true);
        // /a/abs -> /f, /lnk -> a/c.
        finds(p, b"/a/abs", FOLLOW, F);
        finds(p, b"/lnk", FOLLOW, C);
        // Only the first path is on pledge's list.
        let etc = tree_add(b"etc", ROOT, Kind::Dir, None);
        tree_add(b"group", etc, Kind::Lnk(b"/f"), None);
        tree_add(b"hosts", etc, Kind::Lnk(b"../a/b"), None);
        let promises = PLEDGE_GETPW | PLEDGE_DNS;
        assert_eq!(pledge_opens(p, promises, b"/etc/group"), Ok(F));
        assert_eq!(pledge_opens(p, promises, b"/etc/hosts"), Ok(B));
        assert_eq!(pledge_opens(p, promises, b"/f"), Err(Errno::ENOSYS));
        // Without FOLLOW the last component is the link itself.
        finds(p, b"/a/abs", 0, testfs::ABS);
        // REALPATH: an absolute target's name starts over at the root.
        let path: &'static [u8] = b"/a/abs";
        let mut nd = ndinit(LOOKUP, FOLLOW | SAVENAME | REALPATH, NiDirp::Sys(path), p);
        nd.ni_cnd.cn_rpbuf = Some(pathbuf_get::<G>().unwrap());
        nd.ni_cnd.cn_rpi = 0;
        namei(&mut nd).unwrap();
        let vp = nd.ni_vp.unwrap();
        assert_eq!(idx(vp), F);
        let rp = nd.ni_cnd.rpbuf().unwrap();
        let len = rp.iter().position(|&c| c == 0).unwrap();
        assert_eq!(&rp[..len], b"/f");
        vrele(vp);
        set_copy_kernel(false);
        assert!(!any_locked());
    }

    /// The last component's link is followed with `FOLLOW` or before a slash, any other
    /// component's always (vfs_lookup.c:659-673); `..` after a link is its target's parent;
    /// and the walk gives up at `SYMLOOP_MAX` links (vfs_lookup.c:287-290), so a link to
    /// itself, or two to each other, are `ELOOP` and not a walk for ever.
    #[test]
    fn a_link_is_followed_but_at_the_end_and_not_for_ever() {
        let (_g, p) = test_thread();
        set_copy_kernel(true);
        let before = usecounts();
        for (path, flags, want) in [
            (&b"/lnk"[..], FOLLOW, C),
            (b"/lnk", 0, testfs::LNK),
            (b"/lnk/", 0, C),
            (b"/lnk/d", 0, D),
            (b"/lnk/..", FOLLOW, A),
            (b"lnk/..", 0, A),
            (b"/a/abs", FOLLOW | LOCKLEAF, F),
        ] {
            finds(p, path, flags, want);
        }
        // A file is no directory, through a link neither.
        assert_eq!(lookup(p, b"/a/abs/", LOOKUP, 0).err(), Some(Errno::ENOTDIR));

        let own = tree_add(b"loop", ROOT, Kind::Lnk(b"loop"), None);
        tree_add(b"ping", ROOT, Kind::Lnk(b"/a/pong"), None);
        tree_add(b"pong", A, Kind::Lnk(b"../ping"), None);
        for path in [&b"/loop"[..], b"/loop/x", b"/ping", b"/a/pong"] {
            assert_eq!(
                lookup(p, path, LOOKUP, FOLLOW).err(),
                Some(Errno::ELOOP),
                "{:?}",
                core::str::from_utf8(path)
            );
            assert!(!any_locked(), "{:?}", core::str::from_utf8(path));
        }
        finds(p, b"/loop", 0, own);

        // SYMLOOP_MAX links are followed, one more is refused.
        let names: std::vec::Vec<&'static [u8]> = (0..=SYMLOOP_MAX)
            .map(|i| &*std::format!("hop{i}").into_bytes().leak())
            .collect();
        tree_add(names[0], ROOT, Kind::Lnk(b"f"), None);
        for pair in names.windows(2) {
            tree_add(pair[1], ROOT, Kind::Lnk(pair[0]), None);
        }
        let hops = |n: usize| [b"/", names[n - 1]].concat();
        finds(p, &hops(SYMLOOP_MAX), FOLLOW, F);
        assert_eq!(
            lookup(p, &hops(SYMLOOP_MAX + 1), LOOKUP, FOLLOW).err(),
            Some(Errno::ELOOP)
        );
        assert!(!any_locked());
        let after = usecounts();
        assert_eq!(after[..N], before[..N]);
        set_copy_kernel(false);
    }

    /// What `__pledge_open(2)` may open for tzset(3), whatever was promised
    /// (vfs_lookup.c:318-330, :681-685, :710-714): `/etc/localtime`, a file or a link into
    /// `/usr/share/zoneinfo` without `..`, and there regular files alone, by no other link.
    #[test]
    fn the_time_zone_files_are_reached_by_one_link_at_most() {
        let (_g, p) = test_thread();
        set_copy_kernel(true);
        let etc = tree_add(b"etc", ROOT, Kind::Dir, None);
        let usr = tree_add(b"usr", ROOT, Kind::Dir, None);
        let share = tree_add(b"share", usr, Kind::Dir, None);
        let zoneinfo = tree_add(b"zoneinfo", share, Kind::Dir, None);
        let utc = tree_add(b"UTC", zoneinfo, Kind::Reg, None);
        let europe = tree_add(b"Europe", zoneinfo, Kind::Dir, None);
        let madrid = tree_add(b"Madrid", europe, Kind::Reg, None);
        tree_add(b"Zulu", zoneinfo, Kind::Lnk(b"UTC"), None);
        tree_add(b"Iberia", zoneinfo, Kind::Lnk(b"Europe"), None);

        let opens = |path: &[u8]| pledge_opens(p, PLEDGE_STDIO, path);
        for (path, found) in [
            (&b"/usr/share/zoneinfo/UTC"[..], Ok(utc)),
            (b"/usr/share/zoneinfo/Europe/Madrid", Ok(madrid)),
            (b"/usr/share/zoneinfo/Mars", Err(Errno::ENOENT)),
            (b"/usr/share/zoneinfo/Europe", Err(Errno::EACCES)),
            (b"/usr/share/zoneinfo/Zulu", Err(Errno::ELOOP)),
            (b"/usr/share/zoneinfo/Iberia/Madrid", Err(Errno::ELOOP)),
            // Not a time zone's path at all.
            (b"/usr/share/zoneinfo/../../../f", Err(Errno::ENOSYS)),
        ] {
            assert_eq!(opens(path), found, "{:?}", core::str::from_utf8(path));
        }

        for (target, found) in [
            (&b"/usr/share/zoneinfo/UTC"[..], Ok(utc)),
            (b"/usr/share/zoneinfo/Europe/Madrid", Ok(madrid)),
            (b"/usr/share/zoneinfo/Europe", Err(Errno::EACCES)),
            (b"/usr/share/zoneinfo/Zulu", Err(Errno::ELOOP)),
            (b"/usr/share/zoneinfo/../../../f", Err(Errno::EACCES)),
            (b"../usr/share/zoneinfo/UTC", Err(Errno::EACCES)),
            (b"/f", Err(Errno::EACCES)),
        ] {
            let link = tree_add(b"localtime", etc, Kind::Lnk(target), None);
            assert_eq!(
                opens(b"/etc/localtime"),
                found,
                "-> {:?}",
                core::str::from_utf8(target)
            );
            testfs::tree_unlink(link);
            cache_purge(testfs::vnode_of(etc).unwrap());
        }
        // A copy of the file instead of a link is as good.
        let copy = tree_add(b"localtime", etc, Kind::Reg, None);
        assert_eq!(opens(b"/etc/localtime"), Ok(copy));
        set_copy_kernel(false);
    }

    #[test]
    fn a_refusal_fails_the_lookup_and_releases_everything() {
        let (_g, p) = test_thread();
        let before = usecounts();
        with_pledge(p, 0, || {
            assert_eq!(
                lookup(p, b"/a/b", LOOKUP, FOLLOW).err(),
                Some(Errno::ENOSYS)
            );
        });
        testfs::unveil(p, b"/dev", b"r");
        for (path, op, flags) in [
            (&b"/a/b"[..], LOOKUP, LOCKPARENT | LOCKLEAF),
            (b"/a/c", LOOKUP, FOLLOW),
            (b"/a/c/..", LOOKUP, LOCKPARENT | LOCKLEAF),
            (b"/a/new", CREATE, LOCKPARENT),
            (b"/", LOOKUP, LOCKLEAF),
        ] {
            let error = lookup(p, path, op, flags).err();
            assert_eq!(error, Some(Errno::ENOENT), "{path:?}");
            assert!(!any_locked(), "{path:?}");
        }
        unveil_destroy(p.process());
        let after = usecounts();
        for i in 0..N {
            assert_eq!(after[i], before[i], "use count of node {i}");
        }
    }

    /// Row 1063: the directory a lookup goes back to is being recycled (`umount -f`). The
    /// lookup asks for it once, lets its child go, and only then waits: the recycling, which
    /// may want that child, ends, and so does the lookup.
    #[test]
    fn a_lookup_does_not_hold_up_the_recycling_of_its_directory() {
        use crate::fs::subr::vgone;
        use crate::fs::vnode::{VNODE_MTX, VXLOCK, VnodeKind};
        let (_g, _p) = test_thread();
        let mp = crate::fs::init::rootvnode::<G>()
            .and_then(Vnode::mount)
            .unwrap();
        let dvp = testfs::vget_node(mp, A).unwrap();
        let _ = vop_unlock(dvp);
        let vp = testfs::vget_node(mp, C).unwrap();
        vref(vp);
        let recycled = move |flag: u32| dvp.vlock.get_mut(&mut VNODE_MTX.lock()).lflag = flag;
        recycled(VXLOCK);
        crate::testutil::forbid_sleep(true);
        testfs::set_unlock_probe(std::boxed::Box::new(move || {
            crate::testutil::forbid_sleep(false);
            assert!(!any_locked(), "the child is locked");
            recycled(0);
            vgone(dvp);
        }));
        assert_eq!(lookup_relock(dvp, vp), Err(Errno::ENOENT));
        assert_eq!(dvp.kind(), VnodeKind::Dead);
        assert!(!any_locked());
        assert_eq!(vp.usecount(), 1);
        vrele(vp);
        vrele(dvp);
    }

    #[test]
    fn a_lookup_relative_to_a_descriptor() {
        let (_g, p) = test_thread();
        let mp = crate::fs::init::rootvnode::<G>()
            .and_then(Vnode::mount)
            .unwrap();
        let avp = testfs::vget_node(mp, A).unwrap();
        let _ = vop_unlock(avp);
        let bvp = testfs::vget_node(mp, B).unwrap();
        let _ = vop_unlock(bvp);
        let mut g = crate::file::descrip::fdplock(p.fd());
        let (fp, fd) = crate::file::descrip::falloc(p, &mut g).unwrap();
        fp.install(
            crate::file::DTYPE_VNODE,
            &crate::fs::vnops::VNOPS,
            crate::testutil::TestFileData {
                kvnode: Some(avp),
                ..Default::default()
            },
        );
        crate::file::descrip::fdinsert(&mut g, fd, 0, &fp);
        drop(g);
        let (fp2, fd2) = {
            let mut g = crate::file::descrip::fdplock(p.fd());
            let (fp2, fd2) = crate::file::descrip::falloc(p, &mut g).unwrap();
            fp2.install(
                crate::file::DTYPE_VNODE,
                &crate::fs::vnops::VNOPS,
                crate::testutil::TestFileData {
                    kvnode: Some(bvp),
                    ..Default::default()
                },
            );
            crate::file::descrip::fdinsert(&mut g, fd2, 0, &fp2);
            (fp2, fd2)
        };
        let path: &'static [u8] = b"c";
        let mut nd = ndinitat(LOOKUP, FOLLOW, fd, NiDirp::Sys(path), p);
        namei(&mut nd).unwrap();
        assert_eq!(idx(nd.ni_vp.unwrap()), C);
        vrele(nd.ni_vp.unwrap());
        // The start's unveil checks are of the descriptor's directory: /a is unveiled.
        testfs::unveil(p, b"/a", b"r");
        let mut nd = ndinitat(LOOKUP, FOLLOW, fd, NiDirp::Sys(b"c/d"), p);
        nd.ni_unveil = UNVEIL_READ;
        namei(&mut nd).unwrap();
        vrele(nd.ni_vp.unwrap());
        let mut nd = ndinitat(LOOKUP, FOLLOW, fd, NiDirp::Sys(b"../f"), p);
        assert_eq!(namei(&mut nd), Err(Errno::ENOENT));
        unveil_destroy(p.process());
        // A descriptor of a file, and one that is not open.
        let mut nd = ndinitat(LOOKUP, FOLLOW, fd2, NiDirp::Sys(path), p);
        assert_eq!(namei(&mut nd), Err(Errno::ENOTDIR));
        let mut nd = ndinitat(LOOKUP, FOLLOW, 99, NiDirp::Sys(path), p);
        assert_eq!(namei(&mut nd), Err(Errno::EBADF));
        drop((fp, fp2));
        assert!(!any_locked());
    }
}
/* </TESTS> */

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
 *	@(#)vnode.h	8.11 (Berkeley) 11/21/94
 */

/*
 * Copyright (c) 1989, 1991, 1993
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
 *	@(#)mount.h	8.15 (Berkeley) 7/14/94
 */

/*
 * Copyright (c) 2010 Thordur I. Bjornsson <thib@openbsd.org>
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
 *
 * Copyright (c) 1992, 1993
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
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS AS IS'' AND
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
 */
/* </LICENSES> */

/* <CODE> */
//! The operations a file system provides: `struct vops` ([`Vnops`], `<sys/vnode.h>`) and
//! `struct vfsops` ([`Vfs`], `<sys/mount.h>`); and the `VOP_*` wrappers (`vfs_vops.c`) and
//! the `VFS_*` macros, as functions that check what the C checks and call the vnode's (or the
//! mount's) table.
//!
//! Upstream: sys/sys/vnode.h @ 3ce1f3f79392
//! Upstream: sys/sys/mount.h @ 3ce1f3f79392
//! Upstream: sys/kern/vfs_vops.c @ 3ce1f3f79392
//! LZ: sys/sys/vnode.rs@3c62ede68802
//! LZ: sys/sys/mount.rs@3c62ede68802
//! LZ: sys/kern/vfs_vops.rs@3c62ede68802
//!
//! ## Deviations
//! - `ASSERT_VP_ISLOCKED` is compiled only with `VFSLCKDEBUG`, which is not configured (LZ's
//!   deviation, kept); the `KASSERT(p == curproc)`s are `kassert!`s.
//! - `VOP_PRINT` calls the table under feature `diagnostic` or `debug` (the C's `DEBUG ||
//!   DIAGNOSTIC`); without them it answers `Ok`.
//!
//! ## Redesign
//! - LZ's `struct Vops` of `Option<fn(&mut VopXxxArgs)>` slots, one argument structure per
//!   operation (sys/sys/vnode.rs:640-1170) -> the trait [`Vnops<G>`]: one method per slot
//!   with the C's arguments (out-parameters stay `&mut`), each defaulting to the wrapper's
//!   answer to a NULL slot (`EOPNOTSUPP`), so a table states only what it fills, as a C table
//!   does. `bsd`'s file systems keep their `static` tables of the old shape: `bsd` implements
//!   the trait on its `Vops` (packing the argument structures), so every
//!   `getnewvnode(tag, mp, &FOO_VOPS)` keeps its spelling. `struct vfsops` the same, as
//!   [`Vfs<G>`] (the C's 13 members; `vfs_checkexp`, the NFS server's, is [`Vfs::checkexp`]
//!   since N6.7b0, the client's export rights by value, D-6).
//! - `struct ucred *a_cred` with its `NOCRED`/`FSCRED` sentinels is [`Cred`], an enum of the
//!   three sentinels and a borrowed real credential (N5.5a2c; LZ's `cred_ref`, the one
//!   `unsafe` deref of `sys/sys/vnode.rs`, is its safe [`Cred::ucred`]): `bsd`'s `struct
//!   vop_*_args`, its `VOP_*` adapters and their callers pass it as it came, and a file
//!   system that reads a credential's ids reads them through the borrow, so no `a_cred` is
//!   ever a pointer trusted by an `unsafe` block. `==` compares the sentinels and the
//!   credentials' addresses, as the C compares its pointers.
//! - `struct buf *` of `VOP_STRATEGY`/`VOP_BWRITE` is [`IoBuf`]: the owner's token (the
//!   kernel's buffer cache, N5.1), or a buffer `bsd` lent with its token parked in it, passed
//!   on as it came so that no lock section parks or takes a token on the way (each is an spl
//!   pair, N5.1's lesson).

use crate::file::LockOwner;
use core::ptr;

use sysdefs::base::errno::Errno;
use sysdefs::base::syslimits::{PATH_MAX, PIPE_BUF};
use sysdefs::base::types::{Daddr, Ino, Register, Uid};
use sysdefs::file::fcntl::Flock;
use sysdefs::fs::mount::{Fid, Statfs};
use sysdefs::proc::unistd::{_PC_ASYNC_IO, _PC_PATH_MAX, _PC_PIPE_BUF, _PC_PRIO_IO, _PC_SYNC_IO};

use super::buf::{Buf, BufRef};
use super::export::ExportGrant;
use super::mount::{Mount, Vfsconf};
use super::vnode::{VBIOERROR, VDIR, VNODE_MTX, Vattr, Vnode};
use crate::assert::{kassert, kpanic};
use crate::file::event::Knote;
use crate::file::uio::Uio;
use crate::net::mbuf::Mbuf;
use crate::proc::cred::Ucred;
use crate::proc::{ProcGlue, Thread};

/// `struct componentname` of the glue `G` (`bsd`'s until N5.3's switch, the kernel's
/// `fs::namei::Componentname` for the test glues).
pub type Cn<'a, G> = super::namei::Componentname<'a, G>;
/// `struct nameidata` of the glue `G` (`bsd`'s until N5.3).
pub type Nd<'a, G> = super::namei::Nameidata<'a, G>;

/// `struct ucred *` as a vnode operation receives it: a real credential, NULL or one of the
/// sentinels `NOCRED` and `FSCRED`. A real one is a borrow of a credential its holder keeps
/// alive for `'a` (a thread's own copy, a file's `f_cred`, a holder's `CredRef`, nfsd's
/// request), so reading it ([`Cred::ucred`]) needs no trust in a pointer.
#[derive(Clone, Copy)]
pub enum Cred<'a> {
    /// NULL (a caller with no credential, the C's `NULL` `a_cred`).
    Null,
    /// `NOCRED`: no credential available.
    NoCred,
    /// `FSCRED`: filesystem credential.
    FsCred,
    /// A real credential.
    Real(&'a Ucred),
}

impl<'a> Cred<'a> {
    /// `NOCRED`: no credential available.
    pub const NOCRED: Cred<'static> = Cred::NoCred;
    /// `FSCRED`: filesystem credential.
    pub const FSCRED: Cred<'static> = Cred::FsCred;
    /// NULL.
    pub const NULL: Cred<'static> = Cred::Null;

    /// A real credential.
    #[inline]
    pub const fn real(c: &'a Ucred) -> Self {
        Cred::Real(c)
    }

    /// The credential when it is a real one (`cred->cr_uid` & co.), `None` for NULL,
    /// `NOCRED` and `FSCRED`.
    #[inline]
    pub const fn ucred(self) -> Option<&'a Ucred> {
        match self {
            Cred::Real(c) => Some(c),
            Cred::Null | Cred::NoCred | Cred::FsCred => None,
        }
    }

    /// `cred == FSCRED`.
    #[inline]
    pub const fn is_fscred(self) -> bool {
        matches!(self, Cred::FsCred)
    }

    /// `cred == NOCRED`.
    #[inline]
    pub const fn is_nocred(self) -> bool {
        matches!(self, Cred::NoCred)
    }
}

/// `cred1 == cred2` as the C compares the pointers: the same sentinel, or the same
/// credential (by address, never by contents).
impl PartialEq for Cred<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Cred::Real(a), Cred::Real(b)) => ptr::eq(a, b),
            (Cred::Null, Cred::Null)
            | (Cred::NoCred, Cred::NoCred)
            | (Cred::FsCred, Cred::FsCred) => true,
            _ => false,
        }
    }
}

impl Eq for Cred<'_> {}

impl core::fmt::Debug for Cred<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Cred::Null => f.write_str("NULL"),
            Cred::NoCred => f.write_str("NOCRED"),
            Cred::FsCred => f.write_str("FSCRED"),
            Cred::Real(c) => write!(f, "{:p}", *c),
        }
    }
}

/// The buffer of `VOP_STRATEGY` and `VOP_BWRITE` (`struct buf *`): its owner's token, or a
/// buffer `bsd` lent (its token parked in it, N5.1's `lend`), passed on as it came.
pub enum IoBuf {
    /// The busy buffer's token.
    Token(BufRef),
    /// A busy buffer lent to `bsd`, its token parked in it.
    Lent(&'static Buf),
}

impl IoBuf {
    /// The buffer.
    pub fn buf(&self) -> &Buf {
        match self {
            IoBuf::Token(t) => t.buf(),
            IoBuf::Lent(bp) => bp,
        }
    }

    /// The token: the one the caller passed, or the one parked in a lent buffer (one section
    /// of the cache's lock), `None` when none is parked there.
    pub fn into_token(self) -> Option<BufRef> {
        match self {
            IoBuf::Token(t) => Some(t),
            IoBuf::Lent(bp) => bp.take_parked(),
        }
    }

    /// The token, for a driver's strategy, which owns the buffer until its `biodone`: the one
    /// the caller passed, the one parked in a lent buffer, or, for a buffer its owner
    /// embeds and lends with none parked, a new one ([`BufRef::foreign`], which refuses a
    /// busy buffer).
    pub fn into_owned(self) -> BufRef {
        match self {
            IoBuf::Token(t) => t,
            IoBuf::Lent(bp) => match bp.take_parked() {
                Some(t) => t,
                None => BufRef::foreign(bp),
            },
        }
    }
}

/// `struct vops`: the operations of a vnode's file system. Each method is a slot of the C's
/// table with its `struct vop_*_args` as arguments; its default is the answer of the
/// `VOP_*` wrapper to a NULL slot, `EOPNOTSUPP`.
#[allow(
    unused_variables,
    reason = "the defaults are the NULL slot's, which reads nothing"
)]
pub trait Vnops<G: ProcGlue>: Sync + 'static {
    /// `vop_lock`: lock the vnode (`flags` are `LK_*`).
    fn lock(&self, vp: &'static Vnode<G>, flags: i32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_unlock`.
    fn unlock(&self, vp: &'static Vnode<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_islocked`: the lock status (`LK_EXCLUSIVE`, `LK_SHARED`, `LK_EXCLOTHER` or 0), or
    /// `EOPNOTSUPP` as an `int` for a NULL slot, as the C answers.
    fn islocked(&self, vp: &'static Vnode<G>) -> i32 {
        Errno::EOPNOTSUPP as i32
    }
    /// `vop_lookup`: the vnode `cnp` names in `dvp`, into `vpp`.
    fn lookup(
        &self,
        dvp: &'static Vnode<G>,
        vpp: &mut Option<&'static Vnode<G>>,
        cnp: &mut Cn<'_, G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_create`.
    fn create(
        &self,
        dvp: &'static Vnode<G>,
        vpp: &mut Option<&'static Vnode<G>>,
        cnp: &mut Cn<'_, G>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_mknod`.
    fn mknod(
        &self,
        dvp: &'static Vnode<G>,
        vpp: &mut Option<&'static Vnode<G>>,
        cnp: &mut Cn<'_, G>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_open`.
    fn open(
        &self,
        vp: &'static Vnode<G>,
        mode: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_close`: `p` is `None` when no thread closes.
    fn close(
        &self,
        vp: &'static Vnode<G>,
        fflag: i32,
        cred: Cred<'_>,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_access`.
    fn access(
        &self,
        vp: &'static Vnode<G>,
        mode: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_getattr`.
    fn getattr(
        &self,
        vp: &'static Vnode<G>,
        vap: &mut Vattr,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_setattr`.
    fn setattr(
        &self,
        vp: &'static Vnode<G>,
        vap: &mut Vattr,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_read`.
    fn read(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        ioflag: i32,
        cred: Cred<'_>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_write`.
    fn write(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        ioflag: i32,
        cred: Cred<'_>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_ioctl`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the C's six arguments and the table"
    )]
    fn ioctl(
        &self,
        vp: &'static Vnode<G>,
        command: u64,
        data: &mut [u8],
        fflag: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_kqfilter`.
    fn kqfilter(&self, vp: &'static Vnode<G>, fflag: i32, kn: &Knote<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_revoke`.
    fn revoke(&self, vp: &'static Vnode<G>, flags: i32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_fsync`.
    fn fsync(
        &self,
        vp: &'static Vnode<G>,
        cred: Cred<'_>,
        waitfor: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_remove`.
    fn remove(
        &self,
        dvp: &'static Vnode<G>,
        vp: &'static Vnode<G>,
        cnp: &mut Cn<'_, G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_link`.
    fn link(
        &self,
        dvp: &'static Vnode<G>,
        vp: &'static Vnode<G>,
        cnp: &mut Cn<'_, G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_rename`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the C's six arguments and the table"
    )]
    fn rename(
        &self,
        fdvp: &'static Vnode<G>,
        fvp: &'static Vnode<G>,
        fcnp: &mut Cn<'_, G>,
        tdvp: &'static Vnode<G>,
        tvp: Option<&'static Vnode<G>>,
        tcnp: &mut Cn<'_, G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_mkdir`.
    fn mkdir(
        &self,
        dvp: &'static Vnode<G>,
        vpp: &mut Option<&'static Vnode<G>>,
        cnp: &mut Cn<'_, G>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_rmdir`.
    fn rmdir(
        &self,
        dvp: &'static Vnode<G>,
        vp: &'static Vnode<G>,
        cnp: &mut Cn<'_, G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_symlink`.
    fn symlink(
        &self,
        dvp: &'static Vnode<G>,
        vpp: &mut Option<&'static Vnode<G>>,
        cnp: &mut Cn<'_, G>,
        vap: &mut Vattr,
        target: &[u8],
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_readdir`.
    fn readdir(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        cred: Cred<'_>,
        eofflag: &mut i32,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_readlink`.
    fn readlink(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        cred: Cred<'_>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_abortop`.
    fn abortop(&self, dvp: &'static Vnode<G>, cnp: &mut Cn<'_, G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_inactive`: unlocks the vnode, as the C's.
    fn inactive(&self, vp: &'static Vnode<G>, p: Option<&Thread<G>>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_reclaim`.
    fn reclaim(&self, vp: &'static Vnode<G>, p: Option<&Thread<G>>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_bmap`: the out-parameters the caller wants are the `Some`s.
    fn bmap(
        &self,
        vp: &'static Vnode<G>,
        bn: Daddr,
        vpp: Option<&mut Option<&'static Vnode<G>>>,
        bnp: Option<&mut Daddr>,
        runp: Option<&mut i32>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_print`.
    fn print(&self, vp: &'static Vnode<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_pathconf`.
    fn pathconf(
        &self,
        vp: &'static Vnode<G>,
        name: i32,
        retval: &mut Register,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_advlock`: `id` is the lock's owner (a descriptor table or a file, compared and
    /// never followed, D-N5.3-11).
    fn advlock(
        &self,
        vp: &'static Vnode<G>,
        id: LockOwner,
        op: i32,
        fl: &mut Flock,
        flags: i32,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_strategy`: starts the buffer's I/O (its token passes on to the driver, whose
    /// `biodone` gives it back). A NULL slot leaves the buffer to its caller, as the C's
    /// `EOPNOTSUPP` does.
    fn strategy(&self, vp: &'static Vnode<G>, bp: IoBuf) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vop_bwrite`.
    fn bwrite(&self, bp: IoBuf) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// The table as `bsd` knows it (its `Vops`), for `bsd`'s adapters; the kernel's own
    /// tables answer `None`.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        None
    }
}

/// `struct vfsops`: the operations a file system type supports on its mounts (the type's
/// name, number, flags and argument size are its [`Vfsconf`]'s).
#[allow(unused_variables, reason = "the defaults read nothing")]
pub trait Vfs<G: ProcGlue>: Sync + 'static {
    /// `vfs_mount(mp, path, data, ndp, p)`: `data` is the kernel copy of the user's
    /// arguments (`vfc_datasize` bytes).
    fn mount(
        &self,
        mp: &'static Mount<G>,
        path: &[u8],
        data: &mut [u8],
        ndp: &mut Nd<'_, G>,
        p: &Thread<G>,
    ) -> Result<(), Errno>;
    /// `vfs_start(mp, flags, p)`.
    fn start(&self, mp: &'static Mount<G>, flags: i32, p: &Thread<G>) -> Result<(), Errno>;
    /// `vfs_unmount(mp, mntflags, p)`.
    fn unmount(&self, mp: &'static Mount<G>, mntflags: i32, p: &Thread<G>) -> Result<(), Errno>;
    /// `vfs_root(mp, vpp)`: the root vnode, locked.
    fn root(&self, mp: &'static Mount<G>) -> Result<&'static Vnode<G>, Errno>;
    /// `vfs_quotactl(mp, cmds, uid, arg, p)`: `arg` is a user address.
    fn quotactl(
        &self,
        mp: &'static Mount<G>,
        cmds: i32,
        uid: Uid,
        arg: usize,
        p: &Thread<G>,
    ) -> Result<(), Errno>;
    /// `vfs_statfs(mp, sbp, p)`.
    fn statfs(&self, mp: &'static Mount<G>, sbp: &mut Statfs, p: &Thread<G>) -> Result<(), Errno>;
    /// `vfs_sync(mp, waitfor, stall, cred, p)`.
    fn sync(
        &self,
        mp: &'static Mount<G>,
        waitfor: i32,
        stall: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno>;
    /// `vfs_vget(mp, ino, vpp)`: the vnode of the inode, locked.
    fn vget(&self, mp: &'static Mount<G>, ino: Ino) -> Result<&'static Vnode<G>, Errno>;
    /// `vfs_fhtovp(mp, fhp, vpp)`.
    fn fhtovp(&self, mp: &'static Mount<G>, fid: &Fid) -> Result<&'static Vnode<G>, Errno>;
    /// `vfs_vptofh(vp, fhp)`.
    fn vptofh(&self, vp: &'static Vnode<G>, fid: &mut Fid) -> Result<(), Errno>;
    /// `vfs_init(vfsconf)`: the type's initialisation (`vfsinit`); NULL in the C is `Ok`.
    fn init(&self, vfc: &'static Vfsconf<G>) -> Result<(), Errno> {
        Ok(())
    }
    /// `vfs_sysctl(name, namelen, oldp, oldlenp, newp, newlen, p)`: the type's `vfs.<type>`
    /// node; NULL in the C is `EOPNOTSUPP`.
    fn sysctl(
        &self,
        name: &[i32],
        oldp: usize,
        oldlenp: &mut usize,
        newp: usize,
        newlen: usize,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `vfs_checkexp(mp, nam, ...)`: the export rights of the NFS client at `nam` (its
    /// `struct sockaddr` mbuf) on `mp`, by value ([`ExportGrant`], D-6: the C's export flags
    /// and anonymous credentials, which it hands out as a pointer into the export entry).
    fn checkexp(&self, mp: &'static Mount<G>, nam: &Mbuf) -> Result<ExportGrant, Errno>;
}

/// `KASSERT(p == curproc)`.
fn assert_curproc<G: ProcGlue>(p: &Thread<G>) {
    #[cfg(feature = "diagnostic")]
    G::with_curproc(|cur| {
        kassert!(cur.is_some_and(|c| ptr::eq(c, p)));
    });
    let _ = p;
}

/// `KASSERT(p == curproc)` of an operation whose thread may be none (`curproc` NULL then).
fn assert_curproc_opt<G: ProcGlue>(p: Option<&Thread<G>>) {
    #[cfg(feature = "diagnostic")]
    G::with_curproc(|cur| {
        kassert!(match (p, cur) {
            (Some(p), Some(c)) => ptr::eq(p, c),
            (None, None) => true,
            _ => false,
        });
    });
    let _ = p;
}

/// `VOP_ISLOCKED(vp)`: the lock status, or `EOPNOTSUPP` as an `int`, as in C.
pub fn vop_islocked<G: ProcGlue>(vp: &'static Vnode<G>) -> i32 {
    vp.ops().islocked(vp)
}

/// `VOP_LOOKUP(dvp, vpp, cnp)`.
pub fn vop_lookup<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Cn<'_, G>,
) -> Result<(), Errno> {
    dvp.ops().lookup(dvp, vpp, cnp)
}

/// `VOP_CREATE(dvp, vpp, cnp, vap)`.
pub fn vop_create<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Cn<'_, G>,
    vap: &mut Vattr,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp): VFSLCKDEBUG.
    dvp.ops().create(dvp, vpp, cnp, vap)
}

/// `VOP_MKNOD(dvp, vpp, cnp, vap)`.
pub fn vop_mknod<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Cn<'_, G>,
    vap: &mut Vattr,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp): VFSLCKDEBUG.
    dvp.ops().mknod(dvp, vpp, cnp, vap)
}

/// `VOP_OPEN(vp, mode, cred, p)`.
pub fn vop_open<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mode: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    vp.ops().open(vp, mode, cred, p)
}

/// `VOP_CLOSE(vp, fflag, cred, p)`: `p` is `None` when no thread closes.
pub fn vop_close<G: ProcGlue>(
    vp: &'static Vnode<G>,
    fflag: i32,
    cred: Cred<'_>,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    if let Some(p) = p {
        assert_curproc(p);
    }
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().close(vp, fflag, cred, p)
}

/// `VOP_ACCESS(vp, mode, cred, p)`.
pub fn vop_access<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mode: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().access(vp, mode, cred, p)
}

/// `VOP_GETATTR(vp, vap, cred, p)`.
pub fn vop_getattr<G: ProcGlue>(
    vp: &'static Vnode<G>,
    vap: &mut Vattr,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    vp.ops().getattr(vp, vap, cred, p)
}

/// `VOP_SETATTR(vp, vap, cred, p)`.
pub fn vop_setattr<G: ProcGlue>(
    vp: &'static Vnode<G>,
    vap: &mut Vattr,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().setattr(vp, vap, cred, p)
}

/// `VOP_READ(vp, uio, ioflag, cred)`.
pub fn vop_read<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    ioflag: i32,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().read(vp, uio, ioflag, cred)
}

/// `VOP_WRITE(vp, uio, ioflag, cred)`.
pub fn vop_write<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    ioflag: i32,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().write(vp, uio, ioflag, cred)
}

/// `VOP_IOCTL(vp, command, data, fflag, cred, p)`.
pub fn vop_ioctl<G: ProcGlue>(
    vp: &'static Vnode<G>,
    command: u64,
    data: &mut [u8],
    fflag: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    vp.ops().ioctl(vp, command, data, fflag, cred, p)
}

/// `VOP_KQFILTER(vp, fflag, kn)`.
pub fn vop_kqfilter<G: ProcGlue>(
    vp: &'static Vnode<G>,
    fflag: i32,
    kn: &Knote<G>,
) -> Result<(), Errno> {
    vp.ops().kqfilter(vp, fflag, kn)
}

/// `VOP_REVOKE(vp, flags)`.
pub fn vop_revoke<G: ProcGlue>(vp: &'static Vnode<G>, flags: i32) -> Result<(), Errno> {
    vp.ops().revoke(vp, flags)
}

/// `VOP_FSYNC(vp, cred, waitfor, p)`: a write that failed since (`VBIOERROR`) makes a
/// successful sync `EIO`.
pub fn vop_fsync<G: ProcGlue>(
    vp: &'static Vnode<G>,
    cred: Cred<'_>,
    waitfor: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    assert_curproc(p);
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    let r = vp.ops().fsync(vp, cred, waitfor, p);
    // The C reads v_bioflag at splbio; it is an atomic interrupts update.
    if r.is_ok() && vp.bufs.bioflag() & VBIOERROR != 0 {
        return Err(Errno::EIO);
    }
    r
}

/// `VOP_REMOVE(dvp, vp, cnp)`: the vnodes are released whatever the answer (`vrele` of `vp`
/// when it is `dvp`, `vput` otherwise, then `vput(dvp)`).
pub fn vop_remove<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vp: &'static Vnode<G>,
    cnp: &mut Cn<'_, G>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp), ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    let error = dvp.ops().remove(dvp, vp, cnp);

    if ptr::eq(dvp, vp) {
        let _ = super::subr::vrele(vp);
    } else {
        super::subr::vput(vp);
    }
    super::subr::vput(dvp);

    error
}

/// `VOP_LINK(dvp, vp, cnp)`.
pub fn vop_link<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vp: &'static Vnode<G>,
    cnp: &mut Cn<'_, G>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp): VFSLCKDEBUG.
    dvp.ops().link(dvp, vp, cnp)
}

/// `VOP_RENAME(fdvp, fvp, fcnp, tdvp, tvp, tcnp)`.
pub fn vop_rename<G: ProcGlue>(
    fdvp: &'static Vnode<G>,
    fvp: &'static Vnode<G>,
    fcnp: &mut Cn<'_, G>,
    tdvp: &'static Vnode<G>,
    tvp: Option<&'static Vnode<G>>,
    tcnp: &mut Cn<'_, G>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(tdvp): VFSLCKDEBUG.
    fdvp.ops().rename(fdvp, fvp, fcnp, tdvp, tvp, tcnp)
}

/// `VOP_MKDIR(dvp, vpp, cnp, vap)`.
pub fn vop_mkdir<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Cn<'_, G>,
    vap: &mut Vattr,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp): VFSLCKDEBUG.
    dvp.ops().mkdir(dvp, vpp, cnp, vap)
}

/// `VOP_RMDIR(dvp, vp, cnp)`.
pub fn vop_rmdir<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vp: &'static Vnode<G>,
    cnp: &mut Cn<'_, G>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp), ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    kassert!(!ptr::eq(dvp, vp));
    dvp.ops().rmdir(dvp, vp, cnp)
}

/// `VOP_SYMLINK(dvp, vpp, cnp, vap, target)`.
pub fn vop_symlink<G: ProcGlue>(
    dvp: &'static Vnode<G>,
    vpp: &mut Option<&'static Vnode<G>>,
    cnp: &mut Cn<'_, G>,
    vap: &mut Vattr,
    target: &[u8],
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(dvp): VFSLCKDEBUG.
    dvp.ops().symlink(dvp, vpp, cnp, vap, target)
}

/// `VOP_READDIR(vp, uio, cred, eofflag)`: `ENOTDIR` but for a directory.
pub fn vop_readdir<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    cred: Cred<'_>,
    eofflag: &mut i32,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    if vp.vtype() != VDIR {
        return Err(Errno::ENOTDIR);
    }
    vp.ops().readdir(vp, uio, cred, eofflag)
}

/// `VOP_READLINK(vp, uio, cred)`.
pub fn vop_readlink<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().readlink(vp, uio, cred)
}

/// `VOP_ABORTOP(dvp, cnp)`.
pub fn vop_abortop<G: ProcGlue>(dvp: &'static Vnode<G>, cnp: &mut Cn<'_, G>) -> Result<(), Errno> {
    dvp.ops().abortop(dvp, cnp)
}

/// `VOP_INACTIVE(vp, p)`.
pub fn vop_inactive<G: ProcGlue>(
    vp: &'static Vnode<G>,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    assert_curproc_opt(p);
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().inactive(vp, p)
}

/// `VOP_RECLAIM(vp, p)`.
pub fn vop_reclaim<G: ProcGlue>(vp: &'static Vnode<G>, p: Option<&Thread<G>>) -> Result<(), Errno> {
    assert_curproc_opt(p);
    vp.ops().reclaim(vp, p)
}

/// `VOP_LOCK(vp, flags)`: never with `vnode_mtx` held (`MUTEX_ASSERT_UNLOCKED`).
pub fn vop_lock<G: ProcGlue>(vp: &'static Vnode<G>, flags: i32) -> Result<(), Errno> {
    if VNODE_MTX.owned() {
        kpanic(format_args!("mutex {:p} held in VOP_LOCK", &VNODE_MTX));
    }
    #[cfg(test)]
    super::testfs::lock_wanted(vp.addr(), flags);
    vp.ops().lock(vp, flags)?;
    #[cfg(test)]
    super::testfs::lock_had(vp.addr());
    Ok(())
}

/// `VOP_UNLOCK(vp)`.
pub fn vop_unlock<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    #[cfg(test)]
    super::testfs::lock_left(vp.addr());
    vp.ops().unlock(vp)
}

/// `VOP_BMAP(vp, bn, vpp, bnp, runp)`.
pub fn vop_bmap<G: ProcGlue>(
    vp: &'static Vnode<G>,
    bn: Daddr,
    vpp: Option<&mut Option<&'static Vnode<G>>>,
    bnp: Option<&mut Daddr>,
    runp: Option<&mut i32>,
) -> Result<(), Errno> {
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().bmap(vp, bn, vpp, bnp, runp)
}

/// `VOP_PRINT(vp)` (`DEBUG || DIAGNOSTIC`).
pub fn vop_print<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    if cfg!(any(feature = "debug", feature = "diagnostic")) {
        vp.ops().print(vp)
    } else {
        Ok(())
    }
}

/// `VOP_PATHCONF(vp, name, retval)`: the names constant across file systems answered here.
pub fn vop_pathconf<G: ProcGlue>(
    vp: &'static Vnode<G>,
    name: i32,
    retval: &mut Register,
) -> Result<(), Errno> {
    // Handle names that are constant across filesystem
    match name {
        _PC_PATH_MAX => {
            *retval = PATH_MAX as Register;
            return Ok(());
        }
        _PC_PIPE_BUF => {
            *retval = PIPE_BUF as Register;
            return Ok(());
        }
        _PC_ASYNC_IO | _PC_PRIO_IO | _PC_SYNC_IO => {
            *retval = 0;
            return Ok(());
        }
        _ => {}
    }
    // ASSERT_VP_ISLOCKED(vp): VFSLCKDEBUG.
    vp.ops().pathconf(vp, name, retval)
}

/// `VOP_ADVLOCK(vp, id, op, fl, flags)`.
pub fn vop_advlock<G: ProcGlue>(
    vp: &'static Vnode<G>,
    id: LockOwner,
    op: i32,
    fl: &mut Flock,
    flags: i32,
) -> Result<(), Errno> {
    vp.ops().advlock(vp, id, op, fl, flags)
}

/// `VOP_STRATEGY(vp, bp)`.
pub fn vop_strategy<G: ProcGlue>(vp: &'static Vnode<G>, bp: IoBuf) -> Result<(), Errno> {
    vp.ops().strategy(vp, bp)
}

/// `VOP_BWRITE(bp)`: the operation of the buffer's vnode (`bp->b_vp`); a buffer without
/// one is `panic(9)`, where the C would follow NULL.
pub fn vop_bwrite<G: ProcGlue>(bp: IoBuf) -> Result<(), Errno> {
    let vp = bp
        .buf()
        .vnode_bufs()
        .and_then(|vb| vb.owner().as_any().downcast_ref::<Vnode<G>>());
    let Some(vp) = vp else {
        kpanic(format_args!(
            "VOP_BWRITE: buffer {:p} without a vnode",
            bp.buf()
        ));
    };
    vp.ops().bwrite(bp)
}

/// `VFS_MOUNT(MP, PATH, DATA, NDP, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_MOUNT<G: ProcGlue>(
    mp: &'static Mount<G>,
    path: &[u8],
    data: &mut [u8],
    ndp: &mut Nd<'_, G>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().mount(mp, path, data, ndp, p)
}

/// `VFS_START(MP, FLAGS, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_START<G: ProcGlue>(
    mp: &'static Mount<G>,
    flags: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().start(mp, flags, p)
}

/// `VFS_UNMOUNT(MP, FORCE, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_UNMOUNT<G: ProcGlue>(
    mp: &'static Mount<G>,
    force: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().unmount(mp, force, p)
}

/// `VFS_ROOT(MP, VPP)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_ROOT<G: ProcGlue>(mp: &'static Mount<G>) -> Result<&'static Vnode<G>, Errno> {
    mp.op().root(mp)
}

/// `VFS_QUOTACTL(MP, C, U, A, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_QUOTACTL<G: ProcGlue>(
    mp: &'static Mount<G>,
    c: i32,
    u: Uid,
    a: usize,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().quotactl(mp, c, u, a, p)
}

/// `VFS_STATFS(MP, SBP, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_STATFS<G: ProcGlue>(
    mp: &'static Mount<G>,
    sbp: &mut Statfs,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().statfs(mp, sbp, p)
}

/// `VFS_SYNC(MP, W, S, C, P)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_SYNC<G: ProcGlue>(
    mp: &'static Mount<G>,
    w: i32,
    s: i32,
    c: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    mp.op().sync(mp, w, s, c, p)
}

/// `VFS_VGET(MP, INO, VPP)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_VGET<G: ProcGlue>(mp: &'static Mount<G>, ino: Ino) -> Result<&'static Vnode<G>, Errno> {
    mp.op().vget(mp, ino)
}

/// `VFS_FHTOVP(MP, FIDP, VPP)`.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_FHTOVP<G: ProcGlue>(
    mp: &'static Mount<G>,
    fidp: &Fid,
) -> Result<&'static Vnode<G>, Errno> {
    mp.op().fhtovp(mp, fidp)
}

/// `VFS_VPTOFH(VP, FIDP)`: the operation of the vnode's mount; a vnode without one is
/// `panic(9)`, where the C would follow NULL.
#[allow(non_snake_case)] // the C macro's name
pub fn VFS_VPTOFH<G: ProcGlue>(vp: &'static Vnode<G>, fidp: &mut Fid) -> Result<(), Errno> {
    let Some(mp) = vp.mount() else {
        kpanic(format_args!("VFS_VPTOFH: vnode {vp:p} has no mount"));
    };
    mp.op().vptofh(vp, fidp)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::file::event::{
        fd_kqlist_insert, kqueue_alloc, kqueue_init, kqueue_purge, kqueue_terminate, test_knote,
        test_knote_drop,
    };
    use crate::fs::lookup::ndinit;
    use crate::fs::mount::{vfs_mount_alloc, vfs_unbusy};
    use crate::fs::namei::{Componentname, NiDirp};
    use crate::fs::subr::{getnewvnode, insmntque, vref, vrele};
    use crate::fs::testfs::{TestGlue, test_thread};
    use crate::fs::vnode::{VREG, VT_NON};
    use sysdefs::file::uio::{Iovec, UioRw, UioSeg};
    use sysdefs::proc::unistd::_PC_LINK_MAX;

    #[test]
    fn the_credential_sentinels_are_told_apart() {
        assert!(Cred::FSCRED.is_fscred());
        assert!(!Cred::FSCRED.is_nocred());
        assert!(Cred::NOCRED.is_nocred());
        assert!(!Cred::NULL.is_nocred() && !Cred::NULL.is_fscred());
    }

    #[test]
    fn a_real_credential_is_read_and_compared_by_address() {
        let a = Ucred::new();
        let b = Ucred::new();
        let (ca, cb) = (Cred::real(&a), Cred::real(&b));
        assert!(ca.ucred().is_some_and(|c| ptr::eq(c, &a)));
        // Equal contents, different credentials: the C compares the pointers.
        assert_eq!(ca, Cred::real(&a));
        assert_ne!(ca, cb);
        for s in [Cred::NULL, Cred::NOCRED, Cred::FSCRED] {
            assert!(s.ucred().is_none());
            assert_ne!(s, ca);
            assert_eq!(s, s);
        }
        assert_ne!(Cred::NOCRED, Cred::FSCRED);
        assert_ne!(Cred::NULL, Cred::NOCRED);
        assert!(!ca.is_nocred() && !ca.is_fscred());
    }

    type V = &'static Vnode<TestGlue>;
    type T = Thread<TestGlue>;

    std::thread_local! {
        /// The operations [`Recorder`] was asked for on this thread, with their arguments.
        static CALLS: RefCell<Vec<(&'static str, Vec<usize>)>> = const { RefCell::new(Vec::new()) };
    }

    fn hit(op: &'static str, args: &[usize]) {
        CALLS.with(|c| c.borrow_mut().push((op, args.to_vec())));
    }

    fn calls() -> Vec<(&'static str, Vec<usize>)> {
        CALLS.with(RefCell::take)
    }

    /// Where `x` is: what tells one argument of a type from another.
    fn at<X: ?Sized>(x: &X) -> usize {
        ptr::from_ref(x).addr()
    }

    /// Where a credential is: 1 to 3 for the C's sentinels.
    fn who(cred: Cred<'_>) -> usize {
        match cred {
            Cred::Null => 1,
            Cred::NoCred => 2,
            Cred::FsCred => 3,
            Cred::Real(c) => at(c),
        }
    }

    /// Operations of a file system, and of its mounts, that record what they are given.
    struct Recorder;

    static RECORDER: Recorder = Recorder;

    impl Vnops<TestGlue> for Recorder {
        fn lock(&self, vp: V, flags: i32) -> Result<(), Errno> {
            hit("lock", &[at(vp), flags as usize]);
            Ok(())
        }
        fn unlock(&self, vp: V) -> Result<(), Errno> {
            hit("unlock", &[at(vp)]);
            Ok(())
        }
        fn islocked(&self, vp: V) -> i32 {
            hit("islocked", &[at(vp)]);
            5
        }
        fn lookup(
            &self,
            dvp: V,
            vpp: &mut Option<V>,
            cnp: &mut Cn<'_, TestGlue>,
        ) -> Result<(), Errno> {
            hit("lookup", &[at(dvp), at(vpp), at(cnp)]);
            Ok(())
        }
        fn create(
            &self,
            dvp: V,
            vpp: &mut Option<V>,
            cnp: &mut Cn<'_, TestGlue>,
            vap: &mut Vattr,
        ) -> Result<(), Errno> {
            hit("create", &[at(dvp), at(vpp), at(cnp), at(vap)]);
            Ok(())
        }
        fn mknod(
            &self,
            dvp: V,
            vpp: &mut Option<V>,
            cnp: &mut Cn<'_, TestGlue>,
            vap: &mut Vattr,
        ) -> Result<(), Errno> {
            hit("mknod", &[at(dvp), at(vpp), at(cnp), at(vap)]);
            Ok(())
        }
        fn open(&self, vp: V, mode: i32, cred: Cred<'_>, p: &T) -> Result<(), Errno> {
            hit("open", &[at(vp), mode as usize, who(cred), at(p)]);
            Ok(())
        }
        fn close(&self, vp: V, fflag: i32, cred: Cred<'_>, p: Option<&T>) -> Result<(), Errno> {
            hit(
                "close",
                &[at(vp), fflag as usize, who(cred), p.map_or(0, at)],
            );
            Ok(())
        }
        fn access(&self, vp: V, mode: i32, cred: Cred<'_>, p: &T) -> Result<(), Errno> {
            hit("access", &[at(vp), mode as usize, who(cred), at(p)]);
            Ok(())
        }
        fn getattr(&self, vp: V, vap: &mut Vattr, cred: Cred<'_>, p: &T) -> Result<(), Errno> {
            hit("getattr", &[at(vp), at(vap), who(cred), at(p)]);
            Ok(())
        }
        fn setattr(&self, vp: V, vap: &mut Vattr, cred: Cred<'_>, p: &T) -> Result<(), Errno> {
            hit("setattr", &[at(vp), at(vap), who(cred), at(p)]);
            Ok(())
        }
        fn read(
            &self,
            vp: V,
            uio: &mut Uio<'_, TestGlue>,
            ioflag: i32,
            cred: Cred<'_>,
        ) -> Result<(), Errno> {
            hit("read", &[at(vp), at(uio), ioflag as usize, who(cred)]);
            Ok(())
        }
        fn write(
            &self,
            vp: V,
            uio: &mut Uio<'_, TestGlue>,
            ioflag: i32,
            cred: Cred<'_>,
        ) -> Result<(), Errno> {
            hit("write", &[at(vp), at(uio), ioflag as usize, who(cred)]);
            Ok(())
        }
        fn ioctl(
            &self,
            vp: V,
            command: u64,
            data: &mut [u8],
            fflag: i32,
            cred: Cred<'_>,
            p: &T,
        ) -> Result<(), Errno> {
            let (cmd, fflag) = (command as usize, fflag as usize);
            hit(
                "ioctl",
                &[
                    at(vp),
                    cmd,
                    data.as_ptr().addr(),
                    data.len(),
                    fflag,
                    who(cred),
                    at(p),
                ],
            );
            Ok(())
        }
        fn kqfilter(&self, vp: V, fflag: i32, kn: &Knote<TestGlue>) -> Result<(), Errno> {
            hit("kqfilter", &[at(vp), fflag as usize, at(kn)]);
            Ok(())
        }
        fn revoke(&self, vp: V, flags: i32) -> Result<(), Errno> {
            hit("revoke", &[at(vp), flags as usize]);
            Ok(())
        }
        fn fsync(&self, vp: V, cred: Cred<'_>, waitfor: i32, p: &T) -> Result<(), Errno> {
            hit("fsync", &[at(vp), who(cred), waitfor as usize, at(p)]);
            Ok(())
        }
        fn remove(&self, dvp: V, vp: V, cnp: &mut Cn<'_, TestGlue>) -> Result<(), Errno> {
            hit("remove", &[at(dvp), at(vp), at(cnp)]);
            Ok(())
        }
        fn link(&self, dvp: V, vp: V, cnp: &mut Cn<'_, TestGlue>) -> Result<(), Errno> {
            hit("link", &[at(dvp), at(vp), at(cnp)]);
            Ok(())
        }
        fn rename(
            &self,
            fdvp: V,
            fvp: V,
            fcnp: &mut Cn<'_, TestGlue>,
            tdvp: V,
            tvp: Option<V>,
            tcnp: &mut Cn<'_, TestGlue>,
        ) -> Result<(), Errno> {
            hit(
                "rename",
                &[
                    at(fdvp),
                    at(fvp),
                    at(fcnp),
                    at(tdvp),
                    tvp.map_or(0, at),
                    at(tcnp),
                ],
            );
            Ok(())
        }
        fn mkdir(
            &self,
            dvp: V,
            vpp: &mut Option<V>,
            cnp: &mut Cn<'_, TestGlue>,
            vap: &mut Vattr,
        ) -> Result<(), Errno> {
            hit("mkdir", &[at(dvp), at(vpp), at(cnp), at(vap)]);
            Ok(())
        }
        fn rmdir(&self, dvp: V, vp: V, cnp: &mut Cn<'_, TestGlue>) -> Result<(), Errno> {
            hit("rmdir", &[at(dvp), at(vp), at(cnp)]);
            Ok(())
        }
        fn symlink(
            &self,
            dvp: V,
            vpp: &mut Option<V>,
            cnp: &mut Cn<'_, TestGlue>,
            vap: &mut Vattr,
            target: &[u8],
        ) -> Result<(), Errno> {
            assert_eq!(target, b"t");
            hit("symlink", &[at(dvp), at(vpp), at(cnp), at(vap)]);
            Ok(())
        }
        fn readdir(
            &self,
            vp: V,
            uio: &mut Uio<'_, TestGlue>,
            cred: Cred<'_>,
            eofflag: &mut i32,
        ) -> Result<(), Errno> {
            hit("readdir", &[at(vp), at(uio), who(cred), at(eofflag)]);
            Ok(())
        }
        fn readlink(
            &self,
            vp: V,
            uio: &mut Uio<'_, TestGlue>,
            cred: Cred<'_>,
        ) -> Result<(), Errno> {
            hit("readlink", &[at(vp), at(uio), who(cred)]);
            Ok(())
        }
        fn abortop(&self, dvp: V, cnp: &mut Cn<'_, TestGlue>) -> Result<(), Errno> {
            hit("abortop", &[at(dvp), at(cnp)]);
            Ok(())
        }
        fn inactive(&self, vp: V, p: Option<&T>) -> Result<(), Errno> {
            hit("inactive", &[at(vp), p.map_or(0, at)]);
            Ok(())
        }
        fn reclaim(&self, vp: V, p: Option<&T>) -> Result<(), Errno> {
            hit("reclaim", &[at(vp), p.map_or(0, at)]);
            Ok(())
        }
        fn bmap(
            &self,
            vp: V,
            bn: Daddr,
            vpp: Option<&mut Option<V>>,
            bnp: Option<&mut Daddr>,
            runp: Option<&mut i32>,
        ) -> Result<(), Errno> {
            let (vpp, bnp) = (vpp.map_or(0, |x| at(x)), bnp.map_or(0, |x| at(x)));
            let runp = runp.map_or(0, |x| at(x));
            hit("bmap", &[at(vp), bn as usize, vpp, bnp, runp]);
            Ok(())
        }
        fn print(&self, vp: V) -> Result<(), Errno> {
            hit("print", &[at(vp)]);
            Ok(())
        }
        fn pathconf(&self, vp: V, name: i32, retval: &mut Register) -> Result<(), Errno> {
            hit("pathconf", &[at(vp), name as usize, at(retval)]);
            Ok(())
        }
        fn advlock(
            &self,
            vp: V,
            id: LockOwner,
            op: i32,
            fl: &mut Flock,
            flags: i32,
        ) -> Result<(), Errno> {
            assert!(id == LockOwner::Table(9));
            hit("advlock", &[at(vp), op as usize, at(fl), flags as usize]);
            Ok(())
        }
        fn strategy(&self, vp: V, bp: IoBuf) -> Result<(), Errno> {
            assert!(matches!(bp, IoBuf::Lent(_)), "as it came");
            hit("strategy", &[at(vp), at(bp.buf())]);
            Ok(())
        }
        fn bwrite(&self, bp: IoBuf) -> Result<(), Errno> {
            assert!(matches!(bp, IoBuf::Lent(_)), "as it came");
            hit("bwrite", &[at(bp.buf())]);
            Ok(())
        }
    }

    /// Operations of which a file system fills none: a table of NULL slots.
    struct Nothing;

    static NOTHING: Nothing = Nothing;

    impl Vnops<TestGlue> for Nothing {}

    /// A `UIO_SYSSPACE` uio of nothing over `iov`.
    fn no_bytes<'a>(iov: &'a mut [Iovec; 1], rw: UioRw, p: &'a T) -> Uio<'a, TestGlue> {
        Uio {
            uio_iov: iov,
            uio_offset: 0,
            uio_resid: 0,
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: rw,
            uio_procp: Some(p),
        }
    }

    /// Every `VOP_*` calls its own operation of the vnode's table (of the first vnode's, for
    /// those of two), once, with its arguments in their places.
    #[test]
    fn every_vop_reaches_its_operation_with_its_arguments() {
        let (_g, p) = test_thread();
        let new = || getnewvnode(VT_NON, None, &RECORDER).unwrap();
        // The second vnode's table is empty: an operation asked of it would say so.
        let (vp, other) = (new(), getnewvnode(VT_NON, None, &NOTHING).unwrap());
        vp.set_vtype(VDIR);
        let cr = Ucred::new();
        let cred = Cred::real(&cr);
        let mut va = Vattr::new();
        let mut cn = Componentname::new(0, 0, p, Cred::NULL);
        let mut cn2 = Componentname::new(0, 0, p, Cred::NULL);
        let mut vpp = None;
        let mut iov = [Iovec::new()];
        let mut fl = Flock::default();
        let (v, o, t, c) = (at(vp), at(other), at(p), who(cred));
        let (a, n, n2, out, l) = (at(&va), at(&cn), at(&cn2), at(&vpp), at(&fl));
        let _ = calls();

        assert_eq!(vop_lock(vp, 3), Ok(()));
        assert_eq!(vop_unlock(vp), Ok(()));
        assert_eq!(vop_islocked(vp), 5);
        assert_eq!(vop_lookup(vp, &mut vpp, &mut cn), Ok(()));
        assert_eq!(vop_create(vp, &mut vpp, &mut cn, &mut va), Ok(()));
        assert_eq!(vop_mknod(vp, &mut vpp, &mut cn, &mut va), Ok(()));
        assert_eq!(vop_open(vp, 4, cred, p), Ok(()));
        assert_eq!(vop_close(vp, 5, cred, Some(p)), Ok(()));
        assert_eq!(vop_close(vp, 6, Cred::NOCRED, None), Ok(()));
        assert_eq!(vop_access(vp, 7, cred, p), Ok(()));
        assert_eq!(vop_getattr(vp, &mut va, cred, p), Ok(()));
        assert_eq!(vop_setattr(vp, &mut va, cred, p), Ok(()));
        assert_eq!(
            calls(),
            [
                ("lock", vec![v, 3]),
                ("unlock", vec![v]),
                ("islocked", vec![v]),
                ("lookup", vec![v, out, n]),
                ("create", vec![v, out, n, a]),
                ("mknod", vec![v, out, n, a]),
                ("open", vec![v, 4, c, t]),
                ("close", vec![v, 5, c, t]),
                ("close", vec![v, 6, 2, 0]),
                ("access", vec![v, 7, c, t]),
                ("getattr", vec![v, a, c, t]),
                ("setattr", vec![v, a, c, t]),
            ]
        );

        let mut data = [0u8; 8];
        let d = data.as_ptr().addr();
        let mut eof = 0;
        let e = at(&eof);
        let mut uio = no_bytes(&mut iov, UioRw::UIO_READ, p);
        let u = at(&uio);
        assert_eq!(vop_read(vp, &mut uio, 1, cred), Ok(()));
        assert_eq!(vop_readdir(vp, &mut uio, cred, &mut eof), Ok(()));
        assert_eq!(vop_readlink(vp, &mut uio, cred), Ok(()));
        uio.uio_rw = UioRw::UIO_WRITE;
        assert_eq!(vop_write(vp, &mut uio, 2, cred), Ok(()));
        assert_eq!(vop_ioctl(vp, 11, &mut data, 12, cred, p), Ok(()));
        assert_eq!(vop_revoke(vp, 13), Ok(()));
        assert_eq!(vop_fsync(vp, cred, 14, p), Ok(()));
        assert_eq!(
            vop_advlock(vp, LockOwner::Table(9), 15, &mut fl, 16),
            Ok(())
        );
        assert_eq!(vop_abortop(vp, &mut cn), Ok(()));
        assert_eq!(vop_inactive(vp, Some(p)), Ok(()));
        assert_eq!(vop_reclaim(vp, Some(p)), Ok(()));
        assert_eq!(
            calls(),
            [
                ("read", vec![v, u, 1, c]),
                ("readdir", vec![v, u, c, e]),
                ("readlink", vec![v, u, c]),
                ("write", vec![v, u, 2, c]),
                ("ioctl", vec![v, 11, d, 8, 12, c, t]),
                ("revoke", vec![v, 13]),
                ("fsync", vec![v, c, 14, t]),
                ("advlock", vec![v, 15, l, 16]),
                ("abortop", vec![v, n]),
                ("inactive", vec![v, t]),
                ("reclaim", vec![v, t]),
            ]
        );

        assert_eq!(vop_link(vp, other, &mut cn), Ok(()));
        assert_eq!(vop_rmdir(vp, other, &mut cn), Ok(()));
        for tvp in [Some(other), None] {
            assert_eq!(vop_rename(vp, other, &mut cn, other, tvp, &mut cn2), Ok(()));
        }
        assert_eq!(vop_mkdir(vp, &mut vpp, &mut cn, &mut va), Ok(()));
        assert_eq!(vop_symlink(vp, &mut vpp, &mut cn, &mut va, b"t"), Ok(()));
        let (mut bn, mut run) = (0, 0);
        let (b, r) = (at(&bn), at(&run));
        assert_eq!(
            vop_bmap(vp, 21, Some(&mut vpp), Some(&mut bn), Some(&mut run)),
            Ok(())
        );
        assert_eq!(vop_bmap(vp, 22, None, None, None), Ok(()));
        let mut rv: Register = 0;
        let w = at(&rv);
        assert_eq!(vop_pathconf(vp, _PC_LINK_MAX, &mut rv), Ok(()));
        assert_eq!(
            calls(),
            [
                ("link", vec![v, o, n]),
                ("rmdir", vec![v, o, n]),
                ("rename", vec![v, o, n, o, o, n2]),
                ("rename", vec![v, o, n, o, 0, n2]),
                ("mkdir", vec![v, out, n, a]),
                ("symlink", vec![v, out, n, a]),
                ("bmap", vec![v, 21, out, b, r]),
                ("bmap", vec![v, 22, 0, 0, 0]),
                ("pathconf", vec![v, _PC_LINK_MAX as usize, w]),
            ]
        );

        // VOP_PRINT is the C's of `DEBUG || DIAGNOSTIC`.
        assert_eq!(vop_print(vp), Ok(()));
        let printed = cfg!(any(feature = "debug", feature = "diagnostic"));
        assert_eq!(calls().len(), usize::from(printed));

        // A knote as its kqueue owns it, and a buffer lent, passed as they came.
        let _ = kqueue_init::<TestGlue>();
        let kq = kqueue_alloc::<TestGlue>(p.process().fd_ref()).unwrap();
        fd_kqlist_insert(&kq);
        let h = test_knote(&kq, 1);
        assert_eq!(vop_kqfilter(vp, 17, h.kn()), Ok(()));
        assert_eq!(calls(), [("kqfilter", vec![v, 17, at(h.kn())])]);
        test_knote_drop(&kq, h);
        kqueue_purge(Some(p), &kq);
        kqueue_terminate(Some(p), &kq);
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        assert_eq!(vop_strategy(vp, IoBuf::Lent(bp)), Ok(()));
        bp.set_vp_unheld(Some(&vp.bufs));
        assert_eq!(vop_bwrite::<TestGlue>(IoBuf::Lent(bp)), Ok(()));
        bp.set_vp_unheld(None);
        assert_eq!(
            calls(),
            [("strategy", vec![v, at(bp)]), ("bwrite", vec![at(bp)])]
        );

        // VOP_REMOVE releases what the call was given once the operation answered: the
        // directory twice when it is the file too (a vrele, then the vput).
        vref(vp);
        vref(other);
        assert_eq!(vop_remove(vp, other, &mut cn), Ok(()));
        assert_eq!((vp.usecount(), other.usecount()), (1, 1));
        vref(vp);
        vref(vp);
        assert_eq!(vop_remove(vp, vp, &mut cn), Ok(()));
        assert_eq!(vp.usecount(), 1);
        assert_eq!(
            calls(),
            [
                ("remove", vec![v, o, n]),
                ("unlock", vec![v]),
                ("remove", vec![v, v, n]),
                ("unlock", vec![v]),
            ]
        );
        let _ = vrele(vp);
        let _ = vrele(other);
        let _ = calls();
    }

    /// The answers the wrappers give themselves: of a NULL slot `EOPNOTSUPP` (`VOP_REMOVE`
    /// releases its vnodes all the same), `ENOTDIR` for the entries of anything but a
    /// directory, the names `pathconf(2)` has for every file system.
    #[test]
    fn an_operation_that_is_not_there_is_not_supported() {
        let (_g, p) = test_thread();
        let vp = getnewvnode(VT_NON, None, &NOTHING).unwrap();
        vp.set_vtype(VDIR);
        let mut va = Vattr::new();
        let mut cn = Componentname::new(0, 0, p, Cred::NULL);
        let mut vpp = None;
        let mut iov = [Iovec::new()];
        let mut uio = no_bytes(&mut iov, UioRw::UIO_READ, p);
        let none = Err(Errno::EOPNOTSUPP);

        assert_eq!(vop_islocked(vp), Errno::EOPNOTSUPP as i32);
        assert_eq!(vop_lock(vp, 0), none);
        assert_eq!(vop_open(vp, 0, Cred::NOCRED, p), none);
        assert_eq!(vop_getattr(vp, &mut va, Cred::NOCRED, p), none);
        assert_eq!(vop_lookup(vp, &mut vpp, &mut cn), none);
        assert_eq!(vop_read(vp, &mut uio, 0, Cred::NOCRED), none);
        assert_eq!(vop_fsync(vp, Cred::NOCRED, 0, p), none);
        assert_eq!(vop_bmap(vp, 0, None, None, None), none);
        let mut rv: Register = 0;
        for (name, value) in [
            (_PC_PATH_MAX, PATH_MAX as Register),
            (_PC_PIPE_BUF, PIPE_BUF as Register),
            (_PC_ASYNC_IO, 0),
            (_PC_PRIO_IO, 0),
            (_PC_SYNC_IO, 0),
        ] {
            rv = 77;
            assert_eq!(vop_pathconf(vp, name, &mut rv), Ok(()));
            assert_eq!(rv, value, "{name}");
        }
        assert_eq!(vop_pathconf(vp, _PC_LINK_MAX, &mut rv), none);

        let mut eof = 0;
        assert_eq!(vop_readdir(vp, &mut uio, Cred::NOCRED, &mut eof), none);
        vp.set_vtype(VREG);
        assert_eq!(
            vop_readdir(vp, &mut uio, Cred::NOCRED, &mut eof),
            Err(Errno::ENOTDIR)
        );
        vref(vp);
        vref(vp);
        assert_eq!(vop_remove(vp, vp, &mut cn), none);
        assert_eq!(vp.usecount(), 1);
        let _ = vrele(vp);
    }

    impl Vfs<TestGlue> for Recorder {
        fn mount(
            &self,
            mp: &'static Mount<TestGlue>,
            path: &[u8],
            data: &mut [u8],
            ndp: &mut Nd<'_, TestGlue>,
            p: &T,
        ) -> Result<(), Errno> {
            assert_eq!((path, &*data), (&b"/"[..], &[1u8, 2][..]));
            hit("mount", &[at(mp), at(ndp), at(p)]);
            Ok(())
        }
        fn start(&self, mp: &'static Mount<TestGlue>, flags: i32, p: &T) -> Result<(), Errno> {
            hit("start", &[at(mp), flags as usize, at(p)]);
            Ok(())
        }
        fn unmount(&self, mp: &'static Mount<TestGlue>, flags: i32, p: &T) -> Result<(), Errno> {
            hit("unmount", &[at(mp), flags as usize, at(p)]);
            Ok(())
        }
        fn root(&self, mp: &'static Mount<TestGlue>) -> Result<V, Errno> {
            hit("root", &[at(mp)]);
            Err(Errno::ENOENT)
        }
        fn quotactl(
            &self,
            mp: &'static Mount<TestGlue>,
            cmds: i32,
            uid: Uid,
            arg: usize,
            p: &T,
        ) -> Result<(), Errno> {
            hit(
                "quotactl",
                &[at(mp), cmds as usize, uid as usize, arg, at(p)],
            );
            Ok(())
        }
        fn statfs(
            &self,
            mp: &'static Mount<TestGlue>,
            sbp: &mut Statfs,
            p: &T,
        ) -> Result<(), Errno> {
            hit("statfs", &[at(mp), at(sbp), at(p)]);
            Ok(())
        }
        fn sync(
            &self,
            mp: &'static Mount<TestGlue>,
            waitfor: i32,
            stall: i32,
            cred: Cred<'_>,
            p: &T,
        ) -> Result<(), Errno> {
            let (waitfor, stall) = (waitfor as usize, stall as usize);
            hit("sync", &[at(mp), waitfor, stall, who(cred), at(p)]);
            Ok(())
        }
        fn vget(&self, mp: &'static Mount<TestGlue>, ino: Ino) -> Result<V, Errno> {
            hit("vget", &[at(mp), ino as usize]);
            Err(Errno::ENOENT)
        }
        fn fhtovp(&self, mp: &'static Mount<TestGlue>, fid: &Fid) -> Result<V, Errno> {
            hit("fhtovp", &[at(mp), at(fid)]);
            Err(Errno::ESTALE)
        }
        fn vptofh(&self, vp: V, fid: &mut Fid) -> Result<(), Errno> {
            hit("vptofh", &[at(vp), at(fid)]);
            Ok(())
        }
        fn checkexp(
            &self,
            _mp: &'static Mount<TestGlue>,
            _nam: &Mbuf,
        ) -> Result<ExportGrant, Errno> {
            Err(Errno::EOPNOTSUPP)
        }
    }

    static CONF: Vfsconf<TestGlue> = Vfsconf::new(&RECORDER, b"record", 97, 0, 0);

    /// Every `VFS_*` calls its own operation of the mount's file system with its arguments in
    /// their places; one that has no `vfs_init` is ready, one with no `vfs_sysctl` has no node.
    #[test]
    fn every_vfs_call_reaches_its_operation_with_its_arguments() {
        let (_g, p) = test_thread();
        let mp = vfs_mount_alloc(None, &CONF);
        vfs_unbusy(mp);
        let (m, t) = (at(mp), at(p));
        let cr = Ucred::new();
        let cred = Cred::real(&cr);
        let mut st = mp.stat();
        let mut fid = Fid {
            fid_len: 0,
            fid_reserved: 0,
            fid_data: [0; sysdefs::fs::mount::MAXFIDSZ],
        };
        let vp = getnewvnode(VT_NON, None, &NOTHING).unwrap();
        insmntque(vp, Some(mp));
        let mut nd = ndinit(0, 0, NiDirp::Sys(b"/"), p);
        let (s, f, n) = (at(&st), at(&fid), at(&nd));
        let _ = calls();

        assert_eq!(VFS_MOUNT(mp, b"/", &mut [1, 2], &mut nd, p), Ok(()));
        assert_eq!(VFS_START(mp, 1, p), Ok(()));
        assert_eq!(VFS_UNMOUNT(mp, 2, p), Ok(()));
        assert_eq!(VFS_ROOT(mp).err(), Some(Errno::ENOENT));
        assert_eq!(VFS_QUOTACTL(mp, 3, 4, 5, p), Ok(()));
        assert_eq!(VFS_STATFS(mp, &mut st, p), Ok(()));
        assert_eq!(VFS_SYNC(mp, 6, 7, cred, p), Ok(()));
        assert_eq!(VFS_VGET(mp, 8).err(), Some(Errno::ENOENT));
        assert_eq!(VFS_FHTOVP(mp, &fid).err(), Some(Errno::ESTALE));
        assert_eq!(VFS_VPTOFH(vp, &mut fid), Ok(()));
        assert_eq!(
            calls(),
            [
                ("mount", vec![m, n, t]),
                ("start", vec![m, 1, t]),
                ("unmount", vec![m, 2, t]),
                ("root", vec![m]),
                ("quotactl", vec![m, 3, 4, 5, t]),
                ("statfs", vec![m, s, t]),
                ("sync", vec![m, 6, 7, who(cred), t]),
                ("vget", vec![m, 8]),
                ("fhtovp", vec![m, f]),
                ("vptofh", vec![at(vp), f]),
            ]
        );
        assert_eq!(mp.op().init(&CONF), Ok(()));
        let mut len = 0;
        assert_eq!(
            mp.op().sysctl(&[1], 0, &mut len, 0, 0, p),
            Err(Errno::EOPNOTSUPP)
        );
        insmntque(vp, None);
        let _ = vrele(vp);
    }
}
/* </TESTS> */

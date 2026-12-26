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
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Robert Elz at The University of Melbourne.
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
 *	@(#)quota.h	8.3 (Berkeley) 8/19/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<ufs/ufs/quota.h>`, the kernel's part: definitions for disk quotas imposed on the average user (big brother
//! finally hits UNIX): the quota file format (`struct dqblk`), the `quotactl(2)` commands, and
//! the interface the UFS code calls on every allocation and ownership change.
//!
//! Upstream: sys/ufs/ufs/quota.h @ 3ce1f3f79392
//! LZ: sys/ufs/ufs/quota.rs@3c62ede68802
//!
//! ## Deviations
//! - `option QUOTA` is the `quota` feature (forwarded from `bsd`'s, default as in GENERIC).
//!   With it, the functions this header declares are `ufs_quota.rs`'s, re-exported here.
//!   Without it, OpenBSD links `ufs_quota_stub.c`, whose functions answer as a kernel without
//!   quotas must: nothing to look up or charge, nothing to sync, and `EOPNOTSUPP` for
//!   `quotactl(2)`. That file carries no licence block; the `#[cfg(not(feature = "quota"))]`
//!   functions below are those answers, written from this header and `quotactl(2)`.
//! - `struct dquot` is defined by `ufs_quota.c` at this pin, so it is `ufs_quota.rs`'s.
//! - The `ufs_quota_{alloc,free}_{blocks,inode}` macros are functions with those names.
//! - A charge's credential is the VOP's [`Cred`]; the limit checks read its ids only when it
//!   is a real one (`Cred::ucred`), so the kernel's (`NOCRED`, `FSCRED`, NULL) is charged
//!   without a check (`ufs_quota.rs`'s deviations); a release's, which the C ignores, is
//!   passed the same way.
//!
//! ## Redesign
//! - N9.0.10a: the interface to userland (`struct dqblk`, the `quotactl(2)` commands, the file
//!   names, the grace times) is `sysdefs::fs::quota`'s (decision 54).
//! - LZ's `unsafe impl AbiPod for Dqblk` (the machine's copy trait) -> `sysdefs::abi_pod!`, which
//!   proves the 32 bytes tile with no padding at compile time.

use sysdefs::base::errno::Errno;
use sysdefs::base::types::Daddr;

use super::inode::Inode;
use crate::fs::vops::Cred;
use crate::proc::ProcGlue;
#[cfg(not(feature = "quota"))]
use {crate::fs::mount::Mount, crate::proc::Thread, sysdefs::base::types::Uid};

#[cfg(feature = "quota")]
pub use super::ufs_quota::{
    getinoquota, qsync, quotaoff, ufs_quota_alloc_blocks2, ufs_quota_alloc_inode2,
    ufs_quota_delete, ufs_quota_free_blocks2, ufs_quota_free_inode2, ufs_quota_init, ufs_quotactl,
};

/// `enum ufs_quota_flags`: flags to `ufs_quota_{alloc,free}_{blocks,inode}2`.
pub type UfsQuotaFlags = i32;
/// `UFS_QUOTA_NOUID`: don't change UID quota.
pub const UFS_QUOTA_NOUID: UfsQuotaFlags = 0x1;
/// `UFS_QUOTA_NOGID`: don't change GID quota.
pub const UFS_QUOTA_NOGID: UfsQuotaFlags = 0x2;
/// `UFS_QUOTA_FORCE`: don't check limits - just change it.
pub const UFS_QUOTA_FORCE: UfsQuotaFlags = 0x1000;

/// `ufs_quota_alloc_blocks(i, c, cr)`.
pub fn ufs_quota_alloc_blocks<G: ProcGlue>(
    ip: &Inode<G>,
    change: Daddr,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    ufs_quota_alloc_blocks2(ip, change, cred, 0)
}

/// `ufs_quota_free_blocks(i, c, cr)`.
pub fn ufs_quota_free_blocks<G: ProcGlue>(
    ip: &Inode<G>,
    change: Daddr,
    cred: Cred<'_>,
) -> Result<(), Errno> {
    ufs_quota_free_blocks2(ip, change, cred, 0)
}

/// `ufs_quota_alloc_inode(i, cr)`.
pub fn ufs_quota_alloc_inode<G: ProcGlue>(ip: &Inode<G>, cred: Cred<'_>) -> Result<(), Errno> {
    ufs_quota_alloc_inode2(ip, cred, 0)
}

/// `ufs_quota_free_inode(i, cr)`.
pub fn ufs_quota_free_inode<G: ProcGlue>(ip: &Inode<G>, cred: Cred<'_>) -> Result<(), Errno> {
    ufs_quota_free_inode2(ip, cred, 0)
}

/// `ufs_quota_alloc_blocks2`: charge `change` disk blocks; without `QUOTA` there is no limit.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_alloc_blocks2<G: ProcGlue>(
    _ip: &Inode<G>,
    _change: Daddr,
    _cred: Cred<'_>,
    _flags: UfsQuotaFlags,
) -> Result<(), Errno> {
    Ok(())
}

/// `ufs_quota_free_blocks2`: give back `change` disk blocks; nothing is charged without
/// `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_free_blocks2<G: ProcGlue>(
    _ip: &Inode<G>,
    _change: Daddr,
    _cred: Cred<'_>,
    _flags: UfsQuotaFlags,
) -> Result<(), Errno> {
    Ok(())
}

/// `ufs_quota_alloc_inode2`: charge an inode; without `QUOTA` there is no limit.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_alloc_inode2<G: ProcGlue>(
    _ip: &Inode<G>,
    _cred: Cred<'_>,
    _flags: UfsQuotaFlags,
) -> Result<(), Errno> {
    Ok(())
}

/// `ufs_quota_free_inode2`: give back an inode; nothing is charged without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_free_inode2<G: ProcGlue>(
    _ip: &Inode<G>,
    _cred: Cred<'_>,
    _flags: UfsQuotaFlags,
) -> Result<(), Errno> {
    Ok(())
}

/// `ufs_quota_delete`: drop the inode's dquot references; there are none without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_delete<G: ProcGlue>(_ip: &Inode<G>) -> Result<(), Errno> {
    Ok(())
}

/// `getinoquota`: set up the quotas for an inode; there are none without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn getinoquota<G: ProcGlue>(_ip: &Inode<G>) -> Result<(), Errno> {
    Ok(())
}

/// `quotaoff`: turn off a quota type on a file system; nothing is on without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn quotaoff<G: ProcGlue>(
    _p: &Thread<G>,
    _mp: &'static Mount<G>,
    _type: usize,
) -> Result<(), Errno> {
    Ok(())
}

/// `qsync`: write the file system's quota changes to disk; nothing to write without
/// `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn qsync<G: ProcGlue>(_mp: &'static Mount<G>) -> Result<(), Errno> {
    Ok(())
}

/// `ufs_quotactl` (`vfs_quotactl`): `quotactl(2)` is not supported without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn ufs_quotactl<G: ProcGlue>(
    _mp: &'static Mount<G>,
    _cmds: i32,
    _uid: Uid,
    _arg: usize,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    Err(Errno::EOPNOTSUPP)
}

/// `ufs_quota_init`: nothing to initialise without `QUOTA`.
#[cfg(not(feature = "quota"))]
pub fn ufs_quota_init<G: ProcGlue>(_initialvnodes: i32) {}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use sysdefs::fs::quota::Dqblk;

    #[test]
    fn the_quota_file_record_is_the_c_bytes() {
        // quotactl(2) and the quota file see `struct dqblk` as eight u_int32_t, in order.
        assert_eq!(size_of::<Dqblk>(), 32);
        let b = Dqblk {
            dqb_bhardlimit: 1,
            dqb_bsoftlimit: 2,
            dqb_curblocks: 3,
            dqb_ihardlimit: 4,
            dqb_isoftlimit: 5,
            dqb_curinodes: 6,
            dqb_btime: 7,
            dqb_itime: 8,
        };
        let bytes = hal::user::bytes_of(core::slice::from_ref(&b));
        for (i, w) in bytes.chunks_exact(4).enumerate() {
            assert_eq!(u32::from_ne_bytes([w[0], w[1], w[2], w[3]]), i as u32 + 1);
        }
        assert_eq!(hal::user::pod_from_bytes::<Dqblk>(bytes), Some(b));
    }
}
/* </TESTS> */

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
//! `<ufs/ufs/quota.h>`'s interface to userland: the quota file format (`struct dqblk`), the
//! `quotactl(2)` commands, the default names of the quota files and the grace times. What the
//! UFS code calls on every allocation is `kernel::fs::ufs::ufs::quota`'s (`_KERNEL` in C).
//!
//! Upstream: sys/ufs/ufs/quota.h @ 3ce1f3f79392
//! LZ: sys/ufs/ufs/quota.rs@3c62ede68802
//!
//! ## Deviations
//! - `c_abi!` leaves `INITQFNAMES` unchecked: it is a table of strings, which the compiler
//!   is not asked about; a reference-backed test compares its names.
//!
//! ## Redesign
//! - N9.0.10a: moved from `kernel::fs::ufs::ufs::quota` into `sysdefs` (decision 54);
//!   `c_abi!` binds every public item and `crate::check` holds it to the header's.

crate::c_abi! {
    after "sys/types.h";
    struct dqblk = Dqblk;
    unchecked INITQFNAMES "a table of names; a test-ref test compares it";
}

/// `MAX_IQ_TIME`: seconds in 1 week (the grace before inode soft limits become hard).
pub const MAX_IQ_TIME: i64 = 7 * 24 * 60 * 60;

/// `MAX_DQ_TIME`: seconds in 1 week (the grace before block soft limits become hard).
pub const MAX_DQ_TIME: i64 = 7 * 24 * 60 * 60;

/// `MAXQUOTAS`: the number of quota types (the quota file array in `ufsmount` and the dquot
/// array in the inode).
pub const MAXQUOTAS: usize = 2;

/// `USRQUOTA`: element used for user quotas.
pub const USRQUOTA: usize = 0;

/// `GRPQUOTA`: element used for group quotas.
pub const GRPQUOTA: usize = 1;

/// `INITQFNAMES`: the default names of the quota files.
pub const INITQFNAMES: [&str; 3] = ["user", "group", "undefined"];

/// `QUOTAFILENAME`.
pub const QUOTAFILENAME: &str = "quota";

/// `QUOTAGROUP`.
pub const QUOTAGROUP: &str = "operator";

/// `SUBCMDMASK`: the quota type part of a `quotactl` command.
pub const SUBCMDMASK: i32 = 0x00ff;

/// `SUBCMDSHIFT`.
pub const SUBCMDSHIFT: i32 = 8;

/// `QCMD(cmd, type)`.
pub const fn qcmd(cmd: i32, type_: i32) -> i32 {
    (cmd << SUBCMDSHIFT) | (type_ & SUBCMDMASK)
}

/// `Q_QUOTAON`: enable quotas.
pub const Q_QUOTAON: i32 = 0x0100;

/// `Q_QUOTAOFF`: disable quotas.
pub const Q_QUOTAOFF: i32 = 0x0200;

/// `Q_GETQUOTA`: get limits and usage.
pub const Q_GETQUOTA: i32 = 0x0300;

/// `Q_SETQUOTA`: set limits and usage.
pub const Q_SETQUOTA: i32 = 0x0400;

/// `Q_SETUSE`: set usage.
pub const Q_SETUSE: i32 = 0x0500;

/// `Q_SYNC`: sync disk copy of a filesystems quotas.
pub const Q_SYNC: i32 = 0x0600;

/// `struct dqblk`: the format of the disk quota file, an array of these structures indexed
/// by user or group number; `quotactl(2)` copies it in and out.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dqblk {
    /// `dqb_bhardlimit`: absolute limit on disk blks alloc.
    pub dqb_bhardlimit: u32,
    /// `dqb_bsoftlimit`: preferred limit on disk blks.
    pub dqb_bsoftlimit: u32,
    /// `dqb_curblocks`: current block count.
    pub dqb_curblocks: u32,
    /// `dqb_ihardlimit`: maximum # allocated inodes + 1.
    pub dqb_ihardlimit: u32,
    /// `dqb_isoftlimit`: preferred inode limit.
    pub dqb_isoftlimit: u32,
    /// `dqb_curinodes`: current # allocated inodes.
    pub dqb_curinodes: u32,
    /// `dqb_btime`: time limit for excessive disk use.
    pub dqb_btime: u32,
    /// `dqb_itime`: time limit for excessive files.
    pub dqb_itime: u32,
}

crate::abi_pod!(Dqblk {
    dqb_bhardlimit: u32,
    dqb_bsoftlimit: u32,
    dqb_curblocks: u32,
    dqb_ihardlimit: u32,
    dqb_isoftlimit: u32,
    dqb_curinodes: u32,
    dqb_btime: u32,
    dqb_itime: u32,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/ufs/ufs/quota.h");
        for (name, value) in [
            ("MAXQUOTAS", MAXQUOTAS as i64),
            ("USRQUOTA", USRQUOTA as i64),
            ("GRPQUOTA", GRPQUOTA as i64),
            ("SUBCMDMASK", i64::from(SUBCMDMASK)),
            ("SUBCMDSHIFT", i64::from(SUBCMDSHIFT)),
            ("Q_QUOTAON", i64::from(Q_QUOTAON)),
            ("Q_QUOTAOFF", i64::from(Q_QUOTAOFF)),
            ("Q_GETQUOTA", i64::from(Q_GETQUOTA)),
            ("Q_SETQUOTA", i64::from(Q_SETQUOTA)),
            ("Q_SETUSE", i64::from(Q_SETUSE)),
            ("Q_SYNC", i64::from(Q_SYNC)),
            ("MAX_DQ_TIME", MAX_DQ_TIME),
            ("MAX_IQ_TIME", MAX_IQ_TIME),
        ] {
            assert_eq!(crate::reftest::int(&defs, name), Some(value), "{name}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn quota_file_names_match_the_c_header() {
        let path = crate::reftest::openbsd_src().join("sys/ufs/ufs/quota.h");
        let text = std::fs::read_to_string(path).unwrap();
        let start = text.find("#define INITQFNAMES").unwrap();
        let body = &text[start..];
        let body = &body[body.find('{').unwrap() + 1..body.find('}').unwrap()];
        let names: std::vec::Vec<&str> = body.split('"').skip(1).step_by(2).collect();
        assert_eq!(names, INITQFNAMES);
    }

    #[test]
    fn a_command_packs_its_type() {
        assert_eq!(qcmd(Q_GETQUOTA, GRPQUOTA as i32), 0x30001);
        assert_eq!(qcmd(Q_SYNC, 0x1ff) >> SUBCMDSHIFT, Q_SYNC);
    }
}
/* </TESTS> */

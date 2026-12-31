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
 * Copyright (c) 1993, 1994 Christopher G. Demetriou
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1994 Christopher G. Demetriou
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `exec_script.c`: the exec format of interpreted scripts (`#!`).
//!
//! Upstream: sys/kern/exec_script.c @ 3ce1f3f79392
//! Upstream: sys/sys/exec_script.h @ 3ce1f3f79392
//! LZ: sys/kern/exec_script.rs@e8249449d905
//! LZ: sys/sys/exec_script.rs@e8249449d905
//!
//! A file whose header starts with `#!` names its interpreter on the first line. The format's
//! check parses that line ([`exec_script_parse`]), looks the interpreter up and checks it with
//! a second, recursive [`check_exec`] (marked `EXEC_INDIR`, so a script cannot name a script),
//! and leaves the package describing the interpreter, with fake arguments ([`FakeArgs`]) that
//! `sys_execve` puts in front of the user's arguments minus `argv[0]`: the interpreter, its
//! one optional argument, and the script's path. A script the process may not read, or a
//! set\[ug\]id one, is handed over as an open descriptor and named `/dev/fd/N` instead.
//!
//! ## Deviations
//! - None in behaviour. The interpreter is looked up through a nameidata of its own, with the
//!   caller's pledge, unveil and realpath buffer, where the C points the caller's at the
//!   header's bytes; on success its results move into the caller's nameidata, which leaves it
//!   where the C's reuse does, but for `ni_dirp`, which keeps the script's path and which
//!   nothing reads after the lookup.
//!
//! ## Redesign
//! - The script's vnode is one value, the package's [`OpenVnode`], taken out of it here: it
//!   goes into the descriptor's file ([`OpenVnode::into_file`]) or is closed by its drop,
//!   never both and never neither; the C and LZ chose by a flag on two paths.
//! - The descriptor is a [`ScriptFd`] in the package, released by its drop (`fdrelease`) on
//!   every path but the exec's commit. `EXEC_HASFD`, `EXEC_HASARGL` and `EXEC_SKIPARG` are
//!   gone: they are `ep_fd` and `ep_fa` being there.
//! - The fake arguments are the header line's bytes, copied (the recursive check reads the
//!   interpreter's header over them), with the script's name read where it already is
//!   (`ep_name`, or the descriptor's number): the C allocates four blocks, LZ four `Vec`s.
//! - `fail:` is the drops above and the two lines of [`Script`]'s check that mark the header
//!   clobbered and kill the vmcmds; the fake arguments and the pathname buffer go with their
//!   owners.

use core::sync::atomic::Ordering;

use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXINTERP;
use sysdefs::file::fcntl::{AT_FDCWD, FREAD};
use sysdefs::proc::exec::{EXEC_DESTR, EXEC_INDIR};

use crate::file::FileRef;
use crate::file::descrip::{falloc, fdinsert, fdplock, fdpunlock, fdrelease};
use crate::fs::lookup::ndinitat;
use crate::fs::namei::{LOOKUP, Nameidata, NiDirp};
use crate::fs::vnode::{LK_EXCLUSIVE, LK_RETRY, VREAD, VSGID, VSUID, vn_lock};
use crate::fs::vops::{Cred, vop_access, vop_unlock};
use crate::proc::exec::{ExecFormat, ExecPackage, OpenVnode, check_exec};
use crate::proc::{ProcGlue, Thread};

/// `EXEC_SCRIPT_MAGIC`: what a script starts with.
pub const EXEC_SCRIPT_MAGIC: &[u8; EXEC_SCRIPT_MAGICLEN] = b"#!";
/// `EXEC_SCRIPT_MAGICLEN`: the length of the magic.
pub const EXEC_SCRIPT_MAGICLEN: usize = 2;
/// `EXEC_SCRIPT_HDRSZ`: the header the exec switch reads for a script: the magic, a space,
/// the interpreter line (`MAXINTERP`) and its newline.
pub const EXEC_SCRIPT_HDRSZ: usize = EXEC_SCRIPT_MAGICLEN + 1 + MAXINTERP + 1;

/// The longest `/dev/fd/N`: the prefix and the digits of an `i32`.
const FDNAME_MAX: usize = FDNAME_PREFIX.len() + 10;
/// The directory of fd(4) names.
const FDNAME_PREFIX: &[u8] = b"/dev/fd/";

/// The exec switch's first row: interpreted scripts.
pub struct Script;

/// The first line of a script: the interpreter and the one argument that may follow it.
#[derive(Debug, PartialEq, Eq)]
pub struct ScriptLine<'h> {
    /// The interpreter's path (`shellname`); empty for a bare `#!`.
    pub shellname: &'h [u8],
    /// Everything after the interpreter and the blanks behind it (`shellarg`), as one
    /// argument, trailing blanks included; `None` when nothing follows.
    pub shellarg: Option<&'h [u8]>,
}

/// `ep_fa` (`shellargp`): the arguments a script's exec puts before the user's: the shell and
/// its argument, then the script's own name (`ep_name`, or its descriptor's [`FdName`]).
#[derive(Clone, Copy)]
pub struct FakeArgs {
    /// The shell's name, then its argument, without their NULs.
    line: [u8; MAXINTERP],
    /// The length of the shell's name (`shellnamelen`).
    shell: usize,
    /// The length of the argument (`shellarglen`), `None` when there is none.
    arg: Option<usize>,
}

impl FakeArgs {
    /// The arguments `line` names, copied out of the header.
    fn new(line: &ScriptLine<'_>) -> Self {
        let mut fa = FakeArgs {
            line: [0; MAXINTERP],
            shell: line.shellname.len(),
            arg: line.shellarg.map(<[u8]>::len),
        };
        let (shell, arg) = fa.line.split_at_mut(fa.shell);
        shell.copy_from_slice(line.shellname);
        if let Some(a) = line.shellarg {
            arg[..a.len()].copy_from_slice(a);
        }
        fa
    }

    /// The interpreter's path.
    pub fn shell(&self) -> &[u8] {
        &self.line[..self.shell]
    }

    /// The interpreter's argument.
    pub fn arg(&self) -> Option<&[u8]> {
        self.arg.map(|n| &self.line[self.shell..self.shell + n])
    }
}

/// `ep_fd` under `EXEC_HASFD`: the descriptor a script was opened on for its interpreter,
/// released by the drop unless the exec commits ([`ScriptFd::keep`]).
pub struct ScriptFd<'a, P: ProcGlue> {
    p: &'a Thread<P>,
    fd: i32,
}

impl<P: ProcGlue> ScriptFd<'_, P> {
    /// The descriptor's number.
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// The exec committed: the descriptor stays open for the interpreter to read.
    pub fn keep(self) -> i32 {
        let fd = self.fd;
        core::mem::forget(self);
        fd
    }
}

impl<P: ProcGlue> Drop for ScriptFd<'_, P> {
    fn drop(&mut self) {
        // fdrelease() unlocks p->p_fd.
        let _ = fdrelease(self.p, fdplock(self.p.fd()), self.fd);
    }
}

/// `/dev/fd/N`, the script's name for an interpreter that reads it through its descriptor.
pub struct FdName {
    buf: [u8; FDNAME_MAX],
    len: usize,
}

impl FdName {
    /// The name of descriptor `fd`.
    pub fn new(fd: i32) -> Self {
        let mut digits = [0u8; 10];
        let mut at = digits.len();
        let mut n = fd.unsigned_abs();
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let mut name = FdName {
            buf: [0; FDNAME_MAX],
            len: FDNAME_PREFIX.len() + digits.len() - at,
        };
        let (prefix, num) = name.buf[..name.len].split_at_mut(FDNAME_PREFIX.len());
        prefix.copy_from_slice(FDNAME_PREFIX);
        num.copy_from_slice(&digits[at..]);
        name
    }

    /// The name's bytes, without a NUL.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The header half of `exec_script_makecmds`: checks the magic and that the interpreter
/// line ends in a newline within the first `MAXINTERP` bytes of the valid header `hdr`, and
/// splits the line at the first blanks (spaces or tabs) after the interpreter's name.
/// `ENOEXEC` when the file is not a script this handler takes.
pub fn exec_script_parse(hdr: &[u8]) -> Result<ScriptLine<'_>, Errno> {
    let line = hdr.strip_prefix(EXEC_SCRIPT_MAGIC).ok_or(Errno::ENOEXEC)?;

    // The shell spec must be terminated by a newline and not be too large.
    let line = &line[..line.len().min(MAXINTERP - EXEC_SCRIPT_MAGICLEN)];
    let nl = line.iter().position(|&c| c == b'\n');
    let line = &line[..nl.ok_or(Errno::ENOEXEC)?];
    // The C scans the line as a string: a NUL ends it early.
    let line = &line[..line.iter().position(|&c| c == 0).unwrap_or(line.len())];

    // strip spaces before the shell name, collect it, and skip spaces before any argument;
    // everything after the shell name is passed as ONE argument, the correct (historical)
    // behaviour.
    let rest = skip_blanks(line);
    let (shellname, after) =
        rest.split_at(rest.iter().position(|&c| blank(c)).unwrap_or(rest.len()));
    let arg = skip_blanks(after);
    Ok(ScriptLine {
        shellname,
        shellarg: (!arg.is_empty()).then_some(arg),
    })
}

/// A space or a tab.
fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// `s` from its first byte that is not blank.
fn skip_blanks(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|&c| !blank(c)).unwrap_or(s.len())..]
}

impl ExecFormat for Script {
    const HDRSZ: usize = EXEC_SCRIPT_HDRSZ;

    /// `exec_script_makecmds`: check if it's an executable shell script. If it is, set things
    /// up so that the script can be run: the package then describes the shell that will run
    /// the script (its vmcmds come from the recursive [`check_exec`]) and carries the shell's
    /// arguments. `ndp` is the nameidata the script was found with. A failure after the magic
    /// matched is destructive (`EXEC_DESTR`): the script is closed.
    fn check<'a, P: ProcGlue>(
        p: &'a Thread<P>,
        epp: &mut ExecPackage<'a, P>,
        ndp: &mut Nameidata<'_, P>,
    ) -> Result<(), Errno> {
        // if the magic isn't that of a shell script, or we've already done shell script
        // processing for this exec, punt on it.
        if epp.ep_flags & EXEC_INDIR != 0 {
            return Err(Errno::ENOEXEC);
        }
        let fa = FakeArgs::new(&exec_script_parse(epp.hdr())?);
        // check_exec opened it before it asked the formats: there is always one
        let script = epp.ep_vp.take().ok_or(Errno::ENOEXEC)?;

        let error = run_shell(p, epp, ndp, script, fa);
        // note that we've clobbered the header
        epp.ep_flags |= EXEC_DESTR;
        if error.is_err() {
            // kill the opened file descriptor (the script is closed already if it has none),
            // free any vmspace-creation commands, and release their references
            epp.ep_fd = None;
            epp.ep_vmcmds.kill();
        }
        error
    }
}

/// [`Script`]'s check once the header is a script's: opens `script` on a descriptor if the
/// interpreter could not read it by name, and checks the interpreter `fa` names in its place.
/// The script is closed on return unless a descriptor took it.
fn run_shell<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    epp: &mut ExecPackage<'a, P>,
    ndp: &mut Nameidata<'_, P>,
    script: OpenVnode<'a, P>,
    fa: FakeArgs,
) -> Result<(), Errno> {
    // MNT_NOSUID and STRC are already taken care of by check_exec, so we don't need to
    // worry about them now or later.
    let script_sbits = epp.ep_vap.va_mode & (VSUID | VSGID);
    let (script_uid, script_gid) = (epp.ep_vap.va_uid, epp.ep_vap.va_gid);

    // If the script isn't readable, or it's set-id, then we've gotta supply a "/dev/fd/..."
    // for the shell to read. Note that stupid shells (csh) do the wrong thing, and close
    // all open fd's when they start. That kills this method of implementing "safe" set-id
    // and x-only scripts.
    let vp = script.vp();
    let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
    let access = vop_access(vp, VREAD, Cred::real(p.ucred()), p);
    let _ = vop_unlock(vp);
    let script = if access == Err(Errno::EACCES) || script_sbits != 0 {
        epp.ep_fd = Some(script_fd(script)?);
        None
    } else {
        Some(script)
    };

    // mark the header we have as invalid; check_exec will read the header from the new
    // executable
    epp.ep_hdrvalid = 0;

    // set up the parameters for the recursive check_exec() call
    let mut shnd = ndinitat(LOOKUP, 0, AT_FDCWD, NiDirp::Sys(fa.shell()), p);
    shnd.ni_pledge = ndp.ni_pledge;
    shnd.ni_unveil = ndp.ni_unveil;
    // The realpath buffer is the shell's lookup's while it runs (the C's one nameidata).
    shnd.ni_cnd.cn_rpbuf = ndp.ni_cnd.cn_rpbuf.take();
    epp.ep_flags |= EXEC_INDIR;
    if let Err(error) = check_exec(p, epp, &mut shnd) {
        ndp.ni_cnd.cn_rpbuf = shnd.ni_cnd.cn_rpbuf.take();
        return Err(error);
    }

    // It succeeded. Close the script if we aren't using it any more.
    drop(script);

    // The caller's nameidata now describes the shell's lookup; the script's pathname buffer
    // goes with shnd.
    ndp.ni_dirfd = AT_FDCWD;
    ndp.ni_vp = shnd.ni_vp;
    ndp.ni_dvp = shnd.ni_dvp;
    ndp.ni_pathlen = shnd.ni_pathlen;
    ndp.ni_next = shnd.ni_next;
    ndp.ni_loopcnt = shnd.ni_loopcnt;
    ndp.ni_unveil_match = shnd.ni_unveil_match;
    ndp.ni_cnd.swap_lookup(&mut shnd.ni_cnd);

    // set things up so that the fake args will be used.
    epp.ep_fa = Some(fa);

    // set things up so that set-id scripts will be handled appropriately
    epp.ep_vap.va_mode |= script_sbits;
    if script_sbits & VSUID != 0 {
        epp.ep_vap.va_uid = script_uid;
    }
    if script_sbits & VSGID != 0 {
        epp.ep_vap.va_gid = script_gid;
    }
    Ok(())
}

/// A descriptor of the running process open on `script` for reading, which takes it over
/// (`EXEC_HASFD`). On an error the script is closed.
fn script_fd<P: ProcGlue>(script: OpenVnode<'_, P>) -> Result<ScriptFd<'_, P>, Errno> {
    let p = script.thread();
    let mut g = fdplock(p.fd());
    let (fp, fd): (FileRef<P::FileGlue>, i32) = falloc(p, &mut g)?;
    fp.f_flag.store(FREAD.cast_unsigned(), Ordering::SeqCst);
    script.into_file(&fp);
    fdinsert(&mut g, fd, 0, &fp);
    fdpunlock(g);
    let _ = fp.frele(Some(p));
    Ok(ScriptFd { p, fd })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The header line's parser with the C's vectors and against a model of the C's loops,
    // the fake arguments and the descriptor's name, and the format's check over the kernel's
    // test file system: which vnode the package keeps, what is closed and released.

    use std::string::ToString;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::fs::testfs::{self, B, F, set_attr, set_contents, set_deny_mode, tree_add};
    use crate::fs::vnode::VEXEC;
    use crate::net::pfkeyv2_parsemessage::testmsg::Rng;
    use crate::proc::exec::exec_header;
    use crate::proc::exec::testexec::{Fx, nid};
    use crate::proc::exec_elf::testelf;
    use sysdefs::proc::resource::RLIMIT_DATA;

    fn parse(hdr: &[u8]) -> Result<(&[u8], Option<&[u8]>), Errno> {
        exec_script_parse(hdr).map(|l| (l.shellname, l.shellarg))
    }

    #[test]
    fn plain_interpreter() {
        assert_eq!(parse(b"#!/bin/sh\necho hi\n"), Ok((&b"/bin/sh"[..], None)));
    }

    #[test]
    fn blanks_around_the_name_are_skipped() {
        assert_eq!(parse(b"#! \t/bin/sh \t\n"), Ok((&b"/bin/sh"[..], None)));
    }

    #[test]
    fn everything_after_the_name_is_one_argument() {
        assert_eq!(
            parse(b"#!/usr/bin/env  perl -w \nprint 1;\n"),
            Ok((&b"/usr/bin/env"[..], Some(&b"perl -w "[..])))
        );
        assert_eq!(
            parse(b"#!/bin/ksh\t-e\n"),
            Ok((&b"/bin/ksh"[..], Some(&b"-e"[..])))
        );
    }

    #[test]
    fn bare_magic_names_an_empty_interpreter() {
        assert_eq!(parse(b"#!\n"), Ok((&b""[..], None)));
        assert_eq!(parse(b"#!   \n"), Ok((&b""[..], None)));
    }

    #[test]
    fn a_nul_ends_the_line() {
        assert_eq!(parse(b"#!/bin/sh\0 -x\n"), Ok((&b"/bin/sh"[..], None)));
        assert_eq!(
            parse(b"#!/bin/sh -x\0y\n"),
            Ok((&b"/bin/sh"[..], Some(&b"-x"[..])))
        );
    }

    #[test]
    fn not_a_script() {
        assert_eq!(parse(b""), Err(Errno::ENOEXEC));
        assert_eq!(parse(b"#"), Err(Errno::ENOEXEC));
        assert_eq!(parse(b"\x7fELF\x02\x01\x01"), Err(Errno::ENOEXEC));
        assert_eq!(parse(b"# !/bin/sh\n"), Err(Errno::ENOEXEC));
    }

    #[test]
    fn the_newline_must_come_within_maxinterp_bytes() {
        // No newline in the valid header.
        assert_eq!(parse(b"#!/bin/sh"), Err(Errno::ENOEXEC));
        // The newline as the last byte the C looks at (index MAXINTERP - 1) ...
        let mut hdr = vec![b'a'; MAXINTERP + 4];
        hdr[..3].copy_from_slice(b"#!/");
        hdr[MAXINTERP - 1] = b'\n';
        let (name, arg) = parse(&hdr).unwrap();
        assert_eq!(name.len(), MAXINTERP - 1 - EXEC_SCRIPT_MAGICLEN);
        assert_eq!(arg, None);
        // ... and one byte later: too long.
        hdr[MAXINTERP - 1] = b'a';
        hdr[MAXINTERP] = b'\n';
        assert_eq!(parse(&hdr), Err(Errno::ENOEXEC));
    }

    #[test]
    fn a_carriage_return_is_part_of_the_name() {
        assert_eq!(parse(b"#!/bin/sh\r\n"), Ok((&b"/bin/sh\r"[..], None)));
    }

    #[test]
    fn only_the_valid_part_of_the_header_counts() {
        // ep_hdrvalid bytes: a newline beyond them is not seen.
        let mut hdr = vec![b'a'; EXEC_SCRIPT_HDRSZ];
        hdr[..3].copy_from_slice(b"#!/");
        hdr[20] = b'\n';
        assert_eq!(parse(&hdr[..20]), Err(Errno::ENOEXEC));
        assert!(parse(&hdr[..21]).is_ok());
        // A newline at the very end of the header is past MAXINTERP.
        hdr[20] = b'a';
        let last = hdr.len() - 1;
        hdr[last] = b'\n';
        assert_eq!(parse(&hdr), Err(Errno::ENOEXEC));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let mut defs = crate::reftest::defines("sys/sys/exec_script.h");
        // EXEC_SCRIPT_HDRSZ is written with <sys/param.h>'s MAXINTERP.
        defs.extend(crate::reftest::defines("sys/sys/param.h"));
        let int = |name| crate::reftest::int(&defs, name);
        assert_eq!(
            int("EXEC_SCRIPT_MAGICLEN"),
            Some(EXEC_SCRIPT_MAGICLEN as i64)
        );
        assert_eq!(int("EXEC_SCRIPT_HDRSZ"), Some(EXEC_SCRIPT_HDRSZ as i64));
        assert_eq!(int("MAXINTERP"), Some(MAXINTERP as i64));
        assert_eq!(
            defs.get("EXEC_SCRIPT_MAGIC")
                .map(std::string::String::as_str),
            Some("\"#!\"")
        );
    }

    /// The C's header half as it walks the buffer: the newline looked for and made a NUL,
    /// then one cursor over the string.
    fn model(hdr: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        if hdr.len() < 2 || hdr[0] != b'#' || hdr[1] != b'!' {
            return None;
        }
        let mut s = hdr.to_vec();
        let end = s.len().min(128);
        let mut cp = 2;
        while cp < end && s[cp] != b'\n' {
            cp += 1;
        }
        if cp >= end {
            return None;
        }
        s[cp] = 0;
        cp = 2;
        while s[cp] == b' ' || s[cp] == b'\t' {
            cp += 1;
        }
        let mut name = Vec::new();
        while s[cp] != 0 && s[cp] != b' ' && s[cp] != b'\t' {
            name.push(s[cp]);
            cp += 1;
        }
        while s[cp] == b' ' || s[cp] == b'\t' {
            cp += 1;
        }
        let mut arg = Vec::new();
        while s[cp] != 0 {
            arg.push(s[cp]);
            cp += 1;
        }
        Some((name, (!arg.is_empty()).then_some(arg)))
    }

    /// 50,000 random headers over the bytes the parser tells apart: the same answer as the
    /// C's loops, and the fake arguments hold what it named.
    #[test]
    fn the_parser_is_the_c_s_loops() {
        const BYTES: &[u8] = b"  \t\t\n\0#!/abcdefgh-";
        let mut rng = Rng(0x5c71);
        let mut scripts = 0;
        for i in 0..50_000 {
            let len = rng.below(EXEC_SCRIPT_HDRSZ as u64 + 1) as usize;
            let dense = rng.one_in(2);
            let mut hdr: Vec<u8> = (0..len)
                .map(|_| match dense {
                    true => BYTES[rng.below(BYTES.len() as u64) as usize],
                    false => b"ab "[rng.below(3) as usize],
                })
                .collect();
            for (at, c) in [(0, b'#'), (1, b'!')] {
                if let Some(b) = hdr.get_mut(at).filter(|_| i % 16 != 0) {
                    *b = c;
                }
            }
            if len > 2 && rng.one_in(2) {
                let at = 2 + rng.below(len as u64 - 2) as usize;
                hdr[at] = b'\n';
            }
            let got = exec_script_parse(&hdr);
            let want = model(&hdr);
            match (&got, &want) {
                (Ok(line), Some((name, arg))) => {
                    assert_eq!(line.shellname, &name[..], "{hdr:?}");
                    assert_eq!(line.shellarg, arg.as_deref(), "{hdr:?}");
                    let fa = FakeArgs::new(line);
                    assert_eq!((fa.shell(), fa.arg()), (line.shellname, line.shellarg));
                    scripts += 1;
                }
                (Err(Errno::ENOEXEC), None) => {}
                _ => std::panic!("{hdr:?}: {got:?}, the C {want:?}"),
            }
        }
        assert!(scripts > 10_000, "{scripts} scripts among the headers");
    }

    /// `/dev/fd/%d`.
    #[test]
    fn the_descriptor_s_name() {
        for fd in [0, 7, 10, 255, 1009, i32::MAX] {
            let want = std::format!("/dev/fd/{}", fd.to_string());
            assert_eq!(FdName::new(fd).as_bytes(), want.as_bytes());
        }
    }

    /// `/a/b`, a script of `line`, and `/f`, a static program: the script checked.
    fn script(fx: &Fx, line: &[u8]) {
        set_contents(B, line);
        set_contents(F, &testelf::static_pie().bytes());
        let _ = fx;
        let _ = testfs::take_ops();
    }

    #[test]
    fn a_script_becomes_its_interpreter() {
        let fx = Fx::new();
        script(&fx, b"#!/f  -x y\necho\n");
        let before = testfs::usecounts();
        {
            let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/a/b");
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            // the package runs the interpreter, whose vnode it holds; the script is closed
            let vp = pack.ep_vp.as_ref().map(OpenVnode::vp).unwrap();
            assert!(core::ptr::eq(vp, testfs::vnode_of(F).unwrap()));
            assert_eq!(testfs::usecounts()[B], before[B]);
            assert_eq!(testfs::usecounts()[F], before[F] + 1 + mapped(&pack));
            assert!(!testfs::any_locked());
            assert!(pack.ep_fd.is_none());
            let fa = pack.ep_fa.as_ref().unwrap();
            assert_eq!(fa.shell(), b"/f");
            assert_eq!(fa.arg(), Some(&b"-x y"[..]));
            assert_eq!(
                pack.ep_flags & (EXEC_INDIR | EXEC_DESTR),
                EXEC_INDIR | EXEC_DESTR
            );
            // p_comm is the interpreter's name
            assert_eq!(nd.ni_cnd.name_rest(), b"f");
        }
        assert_eq!(testfs::usecounts(), before);
        assert_eq!(testfs::last_close(), Some((false, true)));
    }

    /// The references the package's vmcmds hold on their file.
    fn mapped<P: ProcGlue>(pack: &ExecPackage<'_, P>) -> u32 {
        use crate::proc::exec_subr::Vmcmd;
        let files = |c: &&crate::proc::exec_subr::ExecVmcmd<P>| {
            matches!(c.ev_proc, Vmcmd::MapPagedvn(_) | Vmcmd::MapReadvn(_))
        };
        pack.ep_vmcmds.iter().filter(files).count() as u32
    }

    /// A script the process may not read, and a set-id one, goes to its interpreter as an
    /// open descriptor, which the package gives back unless the exec commits.
    #[test]
    fn a_script_nobody_may_read_is_a_descriptor() {
        let fx = Fx::new();
        for (deny, mode, sbits) in [(VREAD, 0o711, 0), (0, 0o6755, VSUID | VSGID)] {
            script(&fx, b"#!/f\n");
            set_deny_mode(deny);
            set_attr(mode, 42);
            let before = testfs::usecounts();
            let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/a/b");
            assert_eq!(
                check_exec(fx.p, &mut pack, &mut nd),
                Ok(()),
                "mode {mode:o}"
            );
            let fd = pack.ep_fd.as_ref().map(ScriptFd::fd).unwrap();
            assert_eq!(testfs::usecounts()[B], before[B] + 1);
            {
                let fp = crate::file::descrip::fd_getfile(fx.p.fd(), fd).unwrap();
                assert_eq!(fp.f_flag.load(Ordering::SeqCst), FREAD.cast_unsigned());
                let _ = fp.frele(Some(fx.p));
            }
            // the script's owner and set-id bits are the exec's
            assert_eq!(pack.ep_vap.va_mode & (VSUID | VSGID), sbits);
            assert_eq!(pack.ep_vap.va_uid, 42);
            drop(pack);
            assert!(crate::file::descrip::fd_getfile(fx.p.fd(), fd).is_none());
            assert_eq!(testfs::usecounts(), before);
        }
    }

    /// The failures after the magic matched: each is the exec's (`EXEC_DESTR`: ELF is not
    /// asked), and everything the check held is given back.
    #[test]
    fn a_script_without_an_interpreter_leaves_nothing() {
        let fx = Fx::new();
        let nested = tree_add(b"n", testfs::ROOT, testfs::Kind::Reg, None);
        set_contents(nested, b"#!/f\n");
        for (line, deny, error) in [
            (&b"#!/nosuch\n"[..], 0, Errno::ENOENT),
            (b"#!\n", 0, Errno::ENOENT),
            (b"#!/a\n", 0, Errno::EACCES),
            (b"#!/n\n", 0, Errno::ENOEXEC), // a script's interpreter is not a script
            (b"#!/n\n", VREAD, Errno::ENOEXEC),
        ] {
            script(&fx, line);
            set_deny_mode(deny);
            let before = testfs::usecounts();
            let files = fx.nfiles();
            let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/a/b");
            assert_eq!(
                check_exec(fx.p, &mut pack, &mut nd),
                Err(error),
                "{:?}",
                std::string::String::from_utf8_lossy(line)
            );
            assert!(pack.ep_flags & EXEC_DESTR != 0);
            assert!(pack.ep_fd.is_none() && pack.ep_fa.is_none() && pack.ep_vp.is_none());
            assert!(pack.ep_vmcmds.is_empty());
            // the realpath buffer is the caller's again
            assert!(nd.ni_cnd.cn_rpbuf.is_some());
            drop(nd);
            assert_eq!(testfs::usecounts(), before);
            assert_eq!(fx.nfiles(), files);
            assert!(!testfs::any_locked());
        }
        // execute permission is the interpreter's too
        script(&fx, b"#!/f\n");
        set_deny_mode(VEXEC);
        let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
        let mut nd = nid(fx.p, b"/a/b");
        assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Err(Errno::EACCES));
        assert_eq!(pack.ep_flags & EXEC_DESTR, 0, "refused before the format");
    }

    /// `execsw`'s order (exec_conf.c), scripts and then ELF. No file has both magics, so the
    /// order shows only in what is left on the package: nothing of a script's on an ELF file's,
    /// and ELF never asked about what a script's failure leaves.
    #[test]
    fn scripts_come_before_elf_in_the_exec_switch() {
        const SCRIPT: u32 = EXEC_INDIR | EXEC_DESTR;
        /// What `check_exec` makes of `/a/b`: the answer, a script's flags and arguments, and
        /// the number of commands.
        fn checked(fx: &Fx) -> (Result<(), Errno>, u32, bool, usize) {
            let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/a/b");
            let answer = check_exec(fx.p, &mut pack, &mut nd);
            let commands = pack.ep_vmcmds.iter().count();
            (
                answer,
                pack.ep_flags & SCRIPT,
                pack.ep_fa.is_some(),
                commands,
            )
        }

        let fx = Fx::new();
        let before = testfs::usecounts();
        script(&fx, &testelf::static_pie().bytes());
        let (answer, flags, args, commands) = checked(&fx);
        assert_eq!((answer, flags, args), (Ok(()), 0, false));
        assert!(commands > 0);
        // a script of that program: its commands, with the script's flags and arguments
        script(&fx, b"#!/f\n");
        assert_eq!(checked(&fx), (Ok(()), SCRIPT, true, commands));
        // a file of neither format
        script(&fx, b"echo\n");
        assert_eq!(checked(&fx), (Err(Errno::ENOEXEC), 0, false, 0));
        // a script whose interpreter is refused once its commands are made: the header left on
        // the package is a good ELF file's, and the script's error is the exec's
        script(&fx, b"#!/f\n");
        fx.limit(RLIMIT_DATA, 0);
        assert_eq!(checked(&fx), (Err(Errno::ENOMEM), SCRIPT, false, 0));
        assert_eq!(testfs::usecounts(), before);
    }
}
/* </TESTS> */

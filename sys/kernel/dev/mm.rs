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
 * Copyright (c) 1988 University of Utah.
 * Copyright (c) 1982, 1986, 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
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
 *	@(#)mem.c	8.3 (Berkeley) 1/12/94
 */

/*
 * Copyright (c) 1982, 1986, 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 */

/*
 * Copyright (c) 1988 University of Utah.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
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
 */
/* </LICENSES> */

/* <CODE> */
//! mm(4), the memory special file: what `/dev/mem`, `/dev/kmem`, `/dev/null` and `/dev/zero` are
//! on every machine. Each machine's `mem.c` (`kernel::dev::{amd64,arm64}::mem`) has its row of the
//! device switch, the checks on what may be mapped and on which of the kernel's addresses may be
//! read, and its own minors.
//!
//! Upstream: sys/arch/amd64/amd64/mem.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/mem.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/mem.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/mem.rs@e8249449d905
//!
//! ## Redesign
//! - The C has a whole file for each machine, and the two differ in a few lines. N10.4.4 took
//!   arm64's common half here, for amd64 to use: [`mmrw`] is the loop over the uio, which asks the
//!   machine for `/dev/kmem` alone, and [`memory_opens`] the check of the two memory minors.
//! - The copy of physical memory is `hal`'s [`PhysKcopyToken`]'s, which this module alone
//!   holds and never lends: it takes a physical address and maps it itself, so this file names
//!   no kernel address.
//!
//! ## Deviations
//! - `/dev/mem` (minor 0) copies through a small buffer, up to the end of a page at a time, so an
//!   address with nothing behind it, or past the direct map, fails with `EFAULT`.
//! - `/dev/zero` reads come from a zeroed buffer on the stack, `MEM_CHUNK` bytes per step,
//!   instead of the shared `malloc`ed `zeropage` (a slice of it per reader would alias).

use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::once::OnceStatic;
use hal::user::PhysKcopyToken;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::{Dev, Paddr, minor};
use sysdefs::file::uio::UioRw;

use crate::assert::kpanic;
use crate::file::uio::{Uio, uiomove};
use crate::proc::ProcGlue;

/// The bytes `/dev/mem` and `/dev/zero` move per step.
pub(super) const MEM_CHUNK: usize = 512;

/// The minor of `/dev/mem`: physical memory.
pub(super) const MEM: u32 = 0;
/// The minor of `/dev/kmem`: the kernel's virtual memory.
pub(super) const KMEM: u32 = 1;
/// The minor of `/dev/null`.
pub(super) const NULL: u32 = 2;
/// The minor of `/dev/zero`.
pub(super) const ZERO: u32 = 12;

/// The one token for physical memory, `/dev/mem`'s alone.
static PHYS_KCOPY: OnceStatic<&'static PhysKcopyToken> = OnceStatic::new();

/// Takes `/dev/mem`'s token at boot, before any user process runs; another call keeps it.
/// `panic(9)` if somebody else took it.
pub fn mem_kcopy_take() {
    if PHYS_KCOPY.get().is_some() {
        return;
    }
    match PhysKcopyToken::take() {
        Some(t) => {
            let _ = PHYS_KCOPY.set(t);
        }
        None => kpanic(format_args!("/dev/mem: its token was taken")),
    }
}

/// `mmopen`'s check of [`MEM`] and [`KMEM`]: physical and kernel memory only below securelevel 1,
/// or with `kern.allowkmem` (the two words of [`crate::base::sysctl`]; a host test gives its own,
/// as `ufs_setattr`'s).
pub(super) fn memory_opens(securelevel: &AtomicI32, allowkmem: &AtomicI32) -> Result<(), Errno> {
    if securelevel.load(Ordering::Relaxed) <= 0 || allowkmem.load(Ordering::Relaxed) != 0 {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// `/dev/mem`: moves up to the end of the page at `uio_offset` (and at most `MEM_CHUNK`
/// bytes) between physical memory and the uio.
fn mm_physrw<G: ProcGlue>(uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    let mut buf = [0u8; MEM_CHUNK];
    let o = uio.uio_offset as usize & (PAGE_SIZE - 1);
    let c = uio.uio_resid.min(PAGE_SIZE - o).min(MEM_CHUNK);
    let pa = Paddr::new(uio.uio_offset as usize);
    let Some(phys) = PHYS_KCOPY.get() else {
        kpanic(format_args!("/dev/mem before its token was taken"));
    };

    // The physical side is the C's `uiomove((caddr_t)vmmap + o, c, uio)`'s kernel buffer (a
    // fault there is `EFAULT`).
    if uio.uio_rw == UioRw::UIO_READ {
        phys.phys_in(pa, &mut buf[..c])?;
        uiomove(&mut buf[..c], uio)
    } else {
        uiomove(&mut buf[..c], uio)?;
        phys.phys_out(&buf[..c], pa)
    }
}

/// `mmrw` (also `mmread` and `mmwrite`). `kmem` is the machine's step for `/dev/kmem`, given the
/// uio and the length of its first buffer.
pub(super) fn mmrw<G: ProcGlue>(
    dev: Dev,
    uio: &mut Uio<'_, G>,
    kmem: impl Fn(&mut Uio<'_, G>, usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    while uio.uio_resid > 0 {
        let Some(iov) = uio.uio_iov.first() else {
            kpanic(format_args!("mmrw"));
        };
        let iov_len = iov.iov_len;
        if iov_len == 0 {
            uio.next_iov();
            continue;
        }
        match minor(dev) {
            MEM => mm_physrw(uio)?,

            KMEM => kmem(uio, iov_len)?,

            NULL => {
                if uio.uio_rw == UioRw::UIO_WRITE {
                    uio.uio_resid = 0;
                }
                return Ok(());
            }

            ZERO => {
                if uio.uio_rw == UioRw::UIO_WRITE {
                    uio.uio_resid = 0;
                    return Ok(());
                }
                let mut zeros = [0u8; MEM_CHUNK];
                uiomove(&mut zeros[..iov_len.min(MEM_CHUNK)], uio)?;
            }

            _ => return Err(Errno::ENXIO),
        }
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The minors' table: `kern.securelevel`, `kern.allowkmem` and the answer.
    #[test]
    fn memory_opens_below_securelevel_1_or_with_allowkmem() {
        let eperm = Err(Errno::EPERM);
        for (level, allow, want) in [
            (-1, 0, Ok(())),
            (0, 0, Ok(())),
            (1, 0, eperm),
            (2, 0, eperm),
            (1, 1, Ok(())),
            (2, 1, Ok(())),
            (0, 1, Ok(())),
        ] {
            let got = memory_opens(&AtomicI32::new(level), &AtomicI32::new(allow));
            assert_eq!(got, want, "level {level}, allowkmem {allow}");
        }
    }
}
/* </TESTS> */

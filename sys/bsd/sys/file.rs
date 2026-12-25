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
 *	@(#)file.h	8.2 (Berkeley) 8/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/file.h>` for `bsd`: the kernel's open file (`kernel::file`) bound to `bsd`'s glue.
//!
//! Upstream: sys/sys/file.h @ 3ce1f3f79392
//! LZ: sys/sys/file.rs@3c62ede68802
//!
//! ## Redesign
//! - N4.3: `struct file` moved into `kernel::file` (a counted pool item, its object installed
//!   once); this module names its one instance (`File`, `FileRef` over `BsdFileGlue`,
//!   `sys/kern/kern_descrip.rs`) and re-exports the `DTYPE_*`, `FIF_*` and `FO_POSITION`
//!   constants. `FRELE` is [`frele`] over the handle.
//! - N9.7: `struct fileops` is `kernel::file::FileOps`, a file's operations a `dyn` of it, and
//!   its object `kernel::file::FileData`, whose accessors took the place of `FileExt`.

pub use kernel::file::{
    DTYPE_DMABUF, DTYPE_KQUEUE, DTYPE_PIPE, DTYPE_SOCKET, DTYPE_SYNC, DTYPE_VMM, DTYPE_VNODE,
    FDUP_MAX_COUNT, FIF_HASLOCK, FIF_INSERTED, FO_POSITION, FileStats,
};

use crate::kern::kern_descrip::BsdFileGlue;
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;

/// `struct file` of `bsd`'s descriptors.
pub type File = kernel::file::File<BsdFileGlue>;

/// A counted reference to a `struct file` (`f_count`).
pub type FileRef = kernel::file::FileRef<BsdFileGlue>;

/// `FRELE(fp, p)`: gives a reference back; the last one closes the file (`fdrop`).
pub fn frele<'a>(fp: FileRef, p: impl Into<Option<&'a Proc>>) -> Result<(), Errno> {
    fp.frele(p.into())
}

/* </CODE> */

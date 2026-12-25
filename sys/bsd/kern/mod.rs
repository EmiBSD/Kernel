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
/* </LICENSES> */

/* <CODE> */
//! What boots the kernel: `main()` (`init_main`), the registrations it makes first
//! (`hal_bridges`), the image's identity (`kern_sysctl`) and the visible stubs of the parts of
//! `main()` not ported (`unported`, an `[[extra]]`).

pub mod hal_bridges;
pub mod init_main;
pub mod kern_sysctl;
/// The kernel's glue of its processes and files, under the path and the name `hal_bridges` has
/// for it (docs/SCAFFOLDING.md; it goes with that file, N9.14).
pub mod proc_glue {
    pub use kernel::Kern as BsdProcGlue;
}
pub mod unported;
/* </CODE> */

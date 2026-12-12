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
//! The paravirtual devices in the kernel: OpenBSD's `sys/dev/pv/`. The virtio core (the
//! virtqueue and what a child asks of its transport, N7.3a) and its children as they move:
//! viornd(4) and viomb(4) (N7.3a), vio(4) (N7.3b), viogpu(4) (N7.9ac4), vioblk(4) and
//! vioscsi(4) with their registers (N7.4c).

pub mod if_vio;
pub mod vioblk;
pub mod vioblkreg;
pub mod viogpu;
pub mod viomb;
pub mod viornd;
pub mod vioscsi;
pub mod vioscsireg;
pub mod virtio;
pub mod virtioreg;
/* </CODE> */

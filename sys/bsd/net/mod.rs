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
//! Network interfaces, routing and the link layer: OpenBSD `sys/net/`.
//!
//! Headers become modules as in `sys/sys` (`if_types.h` → `if_types.rs`), and a `.c` file
//! is the module of its name (`route.c` → `route.rs`, with `route.h`). `if.h` and `if.c` are
//! `if_.rs` because `if` is a Rust keyword (`docs/C_TO_RUST.md`).
//!
//! The modules the kernel's `kernel::net` absorbed keep their LZ paths here as re-exports,
//! for `bsd`'s importers (docs/SCAFFOLDING.md): `toeplitz` (N6.6a1). pf(4), pflog(4), pflow(4), pfsync(4)
//! and the send queues' conditioners are the kernel's alone since N8.7.

pub use kernel::net::toeplitz;

#[forbid(unsafe_code)]
pub mod bpf;
#[forbid(unsafe_code)]
pub mod ethertypes;
pub mod if_;
#[forbid(unsafe_code)]
pub mod if_arp;
pub mod if_dl;
pub mod if_enc;
pub mod if_ethersubr;
pub mod if_loop;
pub mod if_media;
#[forbid(unsafe_code)]
pub mod if_types;
pub mod if_var;
pub mod pfkeyv2;
pub mod pfkeyv2_convert;
pub mod pfkeyv2_parsemessage;
pub mod route;
pub mod rtable;
pub mod rtsock;
/* </CODE> */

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
//! The network stack (N6): the mbuf and its tags (N6.1), then the sockets, the interfaces,
//! the routing and the protocols as they move from `bsd`.

pub mod art;
pub mod bpf;
pub mod bpf_filter;
pub mod domain;
pub mod file;
pub mod fq_codel;
pub mod hfsc;
pub mod if_;
pub mod if_enc;
pub mod if_ethersubr;
pub mod if_loop;
pub mod if_media;
pub mod if_pflog;
pub mod if_pflow;
pub mod if_pfsync;
pub mod if_pfsync_input;
pub mod if_var;
pub mod if_vlan;
pub mod if_wg;
pub mod ifq;
pub mod ipsec_hooks;
pub mod mbuf;
pub mod mbuf2;
pub mod netisr;
pub mod pf;
pub mod pf_hooks;
pub mod pfkeyv2;
pub mod pfkeyv2_convert;
pub mod pfkeyv2_parsemessage;
pub mod pfkeyv2_sa;
pub mod pfkeyv2_spd;
pub mod proto;
pub mod radix;
pub mod route;
pub mod rtable;
pub mod rtsock;
pub mod sockbuf;
pub mod socket;
pub mod syscalls;
pub mod toeplitz;
pub mod unix;
pub mod wg_cookie;
pub mod wg_noise;
/* </CODE> */

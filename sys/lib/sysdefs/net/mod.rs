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
//! Group `net` of `sysdefs`: the network core: sockets, interfaces, routing, mbufs, bpf.

#[forbid(unsafe_code)]
pub mod bpf;
#[forbid(unsafe_code)]
pub mod ethertypes;
#[forbid(unsafe_code)]
pub mod fq_codel;
#[forbid(unsafe_code)]
pub mod hfsc;
#[forbid(unsafe_code)]
pub mod if_;
#[forbid(unsafe_code)]
pub mod if_arp;
#[forbid(unsafe_code)]
pub mod if_enc;
#[forbid(unsafe_code)]
pub mod if_media;
#[forbid(unsafe_code)]
pub mod if_pflog;
#[forbid(unsafe_code)]
pub mod if_pflow;
#[forbid(unsafe_code)]
pub mod if_pfsync;
#[forbid(unsafe_code)]
pub mod if_vlan_var;
#[forbid(unsafe_code)]
pub mod if_wg;
#[forbid(unsafe_code)]
pub mod mbuf;
#[forbid(unsafe_code)]
pub mod pfkeyv2;
#[forbid(unsafe_code)]
pub mod pfvar;
#[forbid(unsafe_code)]
pub mod route;
#[forbid(unsafe_code)]
pub mod socket;
#[forbid(unsafe_code)]
pub mod sockio;
#[forbid(unsafe_code)]
pub mod un;
/* </CODE> */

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
//! pf, the packet filter, as the kernel's own (N8.5): its data model first (N8.5a), the anchors,
//! the interface records and the address tables (N8.5b), the OS fingerprints (N8.5c), the packet
//! descriptor, translation, rules, limiters, source nodes, the states and their purge (N8.5e),
//! the normalizer (N8.5f), the packet path and its links to the sockets (N8.5g2). The stack calls
//! it directly (N8.7): `pf_test` at the head of input, forwarding and output, and the legs of
//! `mbuf.rs`, `if_.rs` and `in_pcb.rs`.

pub mod cksum;
pub mod delay;
pub mod divert;
pub mod export;
pub mod hdr;
pub mod ioctl_limit;
pub mod ioctl_queue;
pub mod ioctl_rule;
pub mod ioctl_state;
pub mod limiter;
pub mod link;
pub mod pd;
pub mod pf_if;
pub mod pf_ioctl;
pub mod pf_lb;
pub mod pf_norm;
pub mod pf_osfp;
pub mod pf_ruleset;
pub mod pf_syncookies;
pub mod pf_table;
pub mod pf_table_ioctl;
pub mod pf_test;
pub mod pfvar;
pub mod pfvar_priv;
pub mod purge;
pub mod route;
pub mod rule;
pub mod rule_aux;
pub mod rule_eval;
pub mod src_node;
pub mod state;
pub mod tag;
pub mod track;
pub mod track_icmp;
pub mod translate;
/* </CODE> */

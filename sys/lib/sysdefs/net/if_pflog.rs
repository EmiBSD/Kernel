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
 * Copyright 2001 Niels Provos <provos@citi.umich.edu>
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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * This code was written by John Ioannidis for BSD/OS in Athens, Greece,
 * in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Copyright (C) 1995, 1996, 1997, 1998 by John Ioannidis, Angelos D. Keromytis
 * and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis, Niels Provos.
 * Copyright (c) 2002 - 2010 Henning Brauer
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<net/if_pflog.h>`: `struct pfloghdr`, what precedes a packet pf logs to the `bpf(4)`
//! listeners of a `pflog(4)` interface (`DLT_PFLOG`). `pflogd(8)` writes it to its log files
//! and `tcpdump(8)` reads it back, so it keeps the C layout to the byte.
//!
//! Upstream: sys/net/if_pflog.c @ 3ce1f3f79392, sys/net/if_pflog.h @ 3ce1f3f79392
//! LZ: sys/net/if_pflog.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: `struct pfloghdr`, `PFLOG_RULESET_NAME_SIZE`, `PFLOG_HDRLEN`, `PFLOG_REAL_HDRLEN`
//!   and `PFLOG_OLD_HDRLEN` moved here from `bsd`'s `sys/bsd/net/if_pflog.rs`, which
//!   re-exports them under LZ's path, so that the kernel's pflog(4) (N8.5) and `bsd`'s speak
//!   one format. Nothing was renamed and no size or offset changed.
//! - [`Pfloghdr`] is `abi_pod!` (LZ had no `AbiPod` impl; `pflog_packet` views its bytes
//!   through `unsafe`), with compile-time checks of its size, alignment and every field
//!   offset, the literals of the C header on LP64 (checked against it with clang).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::types::{Pid, SaFamily, Uid};
use crate::net::if_::IFNAMSIZ;
use crate::net::pfvar::PfAddr;

crate::c_abi! {
    after "stddef.h", "sys/types.h", "sys/ioctl.h", "sys/socket.h", "net/if.h", "netinet/tcp_fsm.h";
    kernel after "sys/param.h", "sys/mbuf.h", "sys/socket.h", "sys/queue.h", "sys/timeout.h",
        "sys/refcnt.h", "net/if.h", "net/if_var.h", "sys/ioctl.h", "netinet/tcp_fsm.h";
    struct pfloghdr = Pfloghdr;
}

/// `PFLOG_RULESET_NAME_SIZE`.
pub const PFLOG_RULESET_NAME_SIZE: usize = 16;

/// `struct pfloghdr`: what precedes a logged packet for `bpf(4)` (`DLT_PFLOG`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Pfloghdr {
    /// `length`: `PFLOG_REAL_HDRLEN`.
    pub length: u8,
    /// `af`.
    pub af: SaFamily,
    /// `action`: `PF_PASS`, `PF_DROP`, ...
    pub action: u8,
    /// `reason`: `PFRES_*`.
    pub reason: u8,
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `ruleset`: the anchor of the rule.
    pub ruleset: [u8; PFLOG_RULESET_NAME_SIZE],
    /// `rulenr`: network order.
    pub rulenr: u32,
    /// `subrulenr`: network order, -1 when not in an anchor.
    pub subrulenr: u32,
    /// `uid`.
    pub uid: Uid,
    /// `pid`.
    pub pid: Pid,
    /// `rule_uid`.
    pub rule_uid: Uid,
    /// `rule_pid`.
    pub rule_pid: Pid,
    /// `dir`.
    pub dir: u8,
    /// `rewritten`.
    pub rewritten: u8,
    /// `naf`.
    pub naf: SaFamily,
    /// `pad[1]`.
    pub pad: [u8; 1],
    /// `saddr`.
    pub saddr: PfAddr,
    /// `daddr`.
    pub daddr: PfAddr,
    /// `sport`.
    pub sport: u16,
    /// `dport`.
    pub dport: u16,
}

crate::abi_pod!(Pfloghdr {
    length: u8,
    af: SaFamily,
    action: u8,
    reason: u8,
    ifname: [u8; IFNAMSIZ],
    ruleset: [u8; PFLOG_RULESET_NAME_SIZE],
    rulenr: u32,
    subrulenr: u32,
    uid: Uid,
    pid: Pid,
    rule_uid: Uid,
    rule_pid: Pid,
    dir: u8,
    rewritten: u8,
    naf: SaFamily,
    pad: [u8; 1],
    saddr: PfAddr,
    daddr: PfAddr,
    sport: u16,
    dport: u16,
});

/// `PFLOG_HDRLEN`.
pub const PFLOG_HDRLEN: usize = size_of::<Pfloghdr>();
/// `PFLOG_REAL_HDRLEN`: used to be minus pad, also used as a signature.
pub const PFLOG_REAL_HDRLEN: usize = PFLOG_HDRLEN;
/// `PFLOG_OLD_HDRLEN`.
pub const PFLOG_OLD_HDRLEN: usize = core::mem::offset_of!(Pfloghdr, pad);

// The layout of `struct pfloghdr` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Pfloghdr>() == 100 && align_of::<Pfloghdr>() == 4);
    assert!(offset_of!(Pfloghdr, length) == 0);
    assert!(offset_of!(Pfloghdr, af) == 1);
    assert!(offset_of!(Pfloghdr, action) == 2);
    assert!(offset_of!(Pfloghdr, reason) == 3);
    assert!(offset_of!(Pfloghdr, ifname) == 4);
    assert!(offset_of!(Pfloghdr, ruleset) == 20);
    assert!(offset_of!(Pfloghdr, rulenr) == 36);
    assert!(offset_of!(Pfloghdr, subrulenr) == 40);
    assert!(offset_of!(Pfloghdr, uid) == 44);
    assert!(offset_of!(Pfloghdr, pid) == 48);
    assert!(offset_of!(Pfloghdr, rule_uid) == 52);
    assert!(offset_of!(Pfloghdr, rule_pid) == 56);
    assert!(offset_of!(Pfloghdr, dir) == 60);
    assert!(offset_of!(Pfloghdr, rewritten) == 61);
    assert!(offset_of!(Pfloghdr, naf) == 62);
    assert!(offset_of!(Pfloghdr, pad) == 63);
    assert!(offset_of!(Pfloghdr, saddr) == 64);
    assert!(offset_of!(Pfloghdr, daddr) == 80);
    assert!(offset_of!(Pfloghdr, sport) == 96);
    assert!(offset_of!(Pfloghdr, dport) == 98);

    assert!(PFLOG_HDRLEN == 100 && PFLOG_OLD_HDRLEN == 63);
};
/* </CODE> */

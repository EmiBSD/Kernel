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
 * The author of this code is Angelos D. Keromytis (angelos@keromytis.org)
 *
 * Part of this code is based on code written by Craig Metz (cmetz@inner.net)
 * for NRL. Those licenses follow this one.
 *
 * Copyright (c) 2001 Angelos D. Keromytis.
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

/*
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */

/*
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 Craig Metz. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the author nor the names of any contributors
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
//! `PF_KEY`'s conversions between the kernel's objects and the extensions of a message
//! (`net/pfkeyv2_convert.c`), and what they write into: one export sequence described against
//! an [`ExtSink`], run once by [`ExtSizer`] (the reply's size) and once by [`ExtWriter`] (its
//! bytes, bounded by the buffer), in a [`PfkeyBuf`] that wipes itself when it is freed.
//!
//! Upstream: sys/net/pfkeyv2_convert.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2_convert.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6a): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`). N8.6a holds the writer, the buffer and the address and
//! flow conversions; the conversions bound to an SA (`import_sa`, `export_sa`, the
//! lifetimes, keys, identities, `import_tag`/`export_tag` and the rest) are N8.6b's, with
//! the TDB they read and write.
//!
//! ## Deviations
//! - The C's `export_*` advance `*p` with no bound: a reply whose size list (`pfkeyv2.c`'s
//!   first pass) and fill disagree overflows its buffer. Here the fill is [`ExtWriter`], which
//!   answers `ENOBUFS` where its buffer ends and writes nothing past it; the size is the same
//!   sequence run through [`ExtSizer`], so for a well-formed reply the bytes are the C's.
//!
//! - `import_flow` (`pfkeyv2_convert.c:421-513`) reads `ddst`, `ssrcmask` and `ddstmask`
//!   whenever `ssrc` is there, and `ftype` for `AF_INET` and `AF_INET6`, with no `NULL` test:
//!   its callers see to it. `SADB_UPDATE` and `SADB_ADD` answer `EINVAL` first unless all or
//!   none of the six flow extensions are there (`pfkeyv2.c:1246-1261`, `:1421-1436`), and the
//!   parser requires the addresses and the flow type of `SADB_X_ADDFLOW` and `SADB_X_DELFLOW`.
//!   Here a missing piece answers `EINVAL` in the function too: no message's answer changes,
//!   and it makes the function total over any parsed message. It does not replace the callers'
//!   check, which also refuses a message with, say, only a flow type (`docs/OPENBSD_BUGS.md`
//!   row 489, withdrawn).
//! - `import_address` (`:644-674`) copies `sa_len` bytes, up to 255 for a family-0 address of a
//!   `SADB_X_SATYPE_TCPSIGNATURE` message, into a `union sockaddr_union` of 28: a heap overflow
//!   of the TDB, which `export_address` (`:679-690`) then copies back out to the process, the
//!   fields after the union included (`docs/OPENBSD_BUGS.md` row 490 has the layout and what
//!   leaks). Here the parser refuses such an address with `EINVAL` (the user's decision 60;
//!   `Refusal::FamilyZeroSaLen`), so no address longer than the union reaches these two. Both
//!   are bounded by the union all the same, as slices of its 28 bytes: every address the
//!   parser accepts is imported and exported as the C does.
//! - `export_address` of an `sa_len` of 0 writes no byte past its 8-byte header, where the
//!   C's `sa_family` store lands one byte into whatever follows (the next extension's length,
//!   written over by it, or past the buffer in `pfkeyv2_expire`, whose last extension is an
//!   address: `docs/OPENBSD_BUGS.md` row 495). Such an address is one never imported
//!   (a family-0 address of `sa_len` 0 leaves the TDB's zeroed union as it was), so the C
//!   stores a 0 there and the reply's bytes are the same. The parser refuses an `sa_len`
//!   from 1 to 8, but the C's store for an `sa_len` of 1 is kept all the same.
//! - `in6_embedscope`'s answer is ignored by `import_flow`, as the C's (`ENXIO` for a scope id
//!   naming no interface leaves the address as the process sent it).
//!
//! ## Redesign
//! - LZ's `export_*` took `&mut *mut u8` and wrote through `unsafe` (`put_adv`, `sadb_put`),
//!   each caller sizing the buffer by a separate list. Here an export is a call on an
//!   [`ExtSink`]: `ext(t, fixed, tail)` takes the fixed header's bytes and the pieces after it,
//!   writes `sadb_ext_len` and `sadb_ext_type` itself, pads with zeros to 8 bytes, and refuses
//!   a type written twice or outside `1..=SADB_EXT_MAX`. [`ExtSizer`] adds the lengths;
//!   [`ExtWriter`] writes them and records each extension as the parser does, so
//!   [`ExtWriter::finish`] answers the reply's [`Headers`]. `put_adv` is `ExtWriter`'s `ext`.
//! - The C wipes its `PF_KEY` buffers by hand before each `free` (`pfkeyv2.c`'s
//!   `explicit_bzero` then `free(.., M_PFKEY, ..)`, eight sites). Here the buffer is a type:
//!   [`PfkeyBuf`], a zeroed `M_PFKEY` block whose `Drop` wipes it through
//!   `hal::mem::explicit_bzero` before `free`; [`ExtWriter`] borrows only a `PfkeyBuf`.
//! - The conversions are values in, values out. [`import_flow`] reads its six extensions
//!   from the message's [`Headers`] (every caller in `pfkeyv2.c` passes the same six
//!   `headers[]` slots) and answers the flow and its mask with the masked source and
//!   destination: the C masks them in place in the message (`rt_maskedcopy` and
//!   `in6_embedscope` over `src`, `dst`), and `pfkeyv2_sendmessage` echoes them, so N8.6d
//!   writes the answered ones into the echo; the message itself stays borrowed shared.
//!   [`import_address`] reads an [`AddressExt`]; [`export_address`], [`export_flow`] and
//!   `export_encap` write through an [`ExtSink`].

use core::ops::{Deref, DerefMut};

use hal::mem::explicit_bzero;
use hal::mem::malloc::MArray;
use hal::mem::pod;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::net::pfkeyv2::{
    SADB_EXT_MAX, SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK, SADB_X_EXT_FLOW_TYPE,
    SADB_X_EXT_PROTOCOL, SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK, SADB_X_FLOW_TYPE_ACQUIRE,
    SADB_X_FLOW_TYPE_BYPASS, SADB_X_FLOW_TYPE_DENY, SADB_X_FLOW_TYPE_DONTACQ,
    SADB_X_FLOW_TYPE_REQUIRE, SADB_X_FLOW_TYPE_USE, SadbAddress, SadbExt, SadbMsg, SadbProtocol,
};
use sysdefs::net::socket::{AF_INET, AF_INET6, PF_KEY};
use sysdefs::netinet::in_::SockaddrIn;
use sysdefs::netinet::ip_ipsp::{
    IPSP_DENY, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ, IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE,
    IPSP_PERMIT, SENT_IP4, SENT_IP6, SENT_LEN, SIZEOF_SOCKADDR_IN6, SockaddrEncap, SockaddrUnion,
};
use sysdefs::netinet6::in6::SockaddrIn6;

use super::pfkeyv2_parsemessage::{
    AddrSlot, AddressExt, ExtSpan, Headers, PFKEYV2_MSG_MAXBYTES, ProtocolSlot, padup,
};
use super::route::rt_maskedcopy;
use crate::netinet6::in6_src::in6_embedscope;

/// `M_PFKEY`: the malloc type of `PF_KEY`'s buffers (`sys/malloc.h`).
const M_PFKEY: i32 = 74;

/// The bit of extension type `t` in a seen bitmap.
const fn bit(t: u16) -> u64 {
    1 << t
}

/// The checks both sinks make before an extension: a type in `1..=SADB_EXT_MAX` not written
/// yet, and a fixed header that holds at least the `struct sadb_ext` the sink writes into.
fn ext_check(seen: u64, t: u16, fixed: &[u8]) -> Result<(), Errno> {
    if t == 0
        || usize::from(t) > SADB_EXT_MAX
        || seen & bit(t) != 0
        || fixed.len() < size_of::<SadbExt>()
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// The padded length of an extension of `fixed` and the pieces of `tail`.
fn ext_bytes(fixed: &[u8], tail: &[&[u8]]) -> usize {
    padup(fixed.len() + tail.iter().map(|p| p.len()).sum::<usize>())
}

/// The first pass of a reply: the padded total of its extensions, the message header
/// included (the C's size list, `pfkeyv2.c:769-850` and its siblings).
#[derive(Clone, Copy, Debug)]
pub struct ExtSizer {
    len: usize,
    seen: u64,
}

impl ExtSizer {
    /// A reply of a message header and no extension yet.
    pub const fn new() -> ExtSizer {
        ExtSizer {
            len: size_of::<SadbMsg>(),
            seen: 1,
        }
    }

    /// The reply's length in bytes so far: the size of the buffer [`ExtWriter`] needs.
    pub const fn total(&self) -> usize {
        self.len
    }
}

impl Default for ExtSizer {
    fn default() -> ExtSizer {
        ExtSizer::new()
    }
}

/// The second pass of a reply: the extensions written into a [`PfkeyBuf`] after a message
/// header it writes last ([`ExtWriter::finish`]), each recorded where it lies.
pub struct ExtWriter<'b> {
    buf: &'b mut [u8],
    off: usize,
    ext: [ExtSpan; SADB_EXT_MAX + 1],
    seen: u64,
}

impl<'b> ExtWriter<'b> {
    /// A writer over `buf` (at most its first [`PFKEYV2_MSG_MAXBYTES`]), the message header's
    /// bytes reserved; `ENOBUFS` when `buf` cannot hold the header.
    pub fn new(buf: &'b mut PfkeyBuf) -> Result<ExtWriter<'b>, Errno> {
        let all: &'b mut [u8] = buf;
        let n = all.len().min(PFKEYV2_MSG_MAXBYTES);
        let (buf, _) = all.split_at_mut(n);
        if buf.len() < size_of::<SadbMsg>() {
            return Err(Errno::ENOBUFS);
        }
        let mut ext = [ExtSpan::NONE; SADB_EXT_MAX + 1];
        ext[0] = ExtSpan::new(0, size_of::<SadbMsg>());
        Ok(ExtWriter {
            buf,
            off: size_of::<SadbMsg>(),
            ext,
            seen: 1,
        })
    }

    /// The bytes written so far, the header's included.
    pub const fn written(&self) -> usize {
        self.off
    }

    /// The reply: `msg` written as its header with `sadb_msg_len` set to the bytes written,
    /// and the table of its extensions (the C's `pfkeyv2_sendmessage` header and
    /// `headers[]`).
    pub fn finish(self, msg: &SadbMsg) -> Headers<'b> {
        let ExtWriter {
            buf,
            off,
            ext,
            seen,
        } = self;
        let mut m = *msg;
        // `off` is at most `PFKEYV2_MSG_MAXBYTES`, a multiple of 8 (`new`, `ext`), so the
        // count of 8-byte units fits.
        m.sadb_msg_len = (off / size_of::<u64>()) as u16;
        let (msg, _) = buf.split_at_mut(off);
        // `msg` holds the header: `new` refused a buffer shorter than it.
        let _ = pod::put(msg, 0, &m);
        let msg: &'b [u8] = msg;
        Headers::from_parts(msg, ext, seen)
    }
}

/// A `PF_KEY` message buffer: a zeroed `M_PFKEY` block whose drop wipes it before it is
/// freed (the C's `explicit_bzero(buf, len); free(buf, M_PFKEY, len)`, made a type).
pub struct PfkeyBuf(MArray<u8>);

impl PfkeyBuf {
    /// `malloc(len, M_PFKEY, flags | M_ZERO)`: `ENOMEM` when `malloc` answers `NULL`
    /// (`M_NOWAIT`), as the C's callers.
    pub fn new(len: usize, flags: i32) -> Result<PfkeyBuf, Errno> {
        MArray::new(M_PFKEY, flags, len, |_| 0u8)
            .map(PfkeyBuf)
            .ok_or(Errno::ENOMEM)
    }

    /// `explicit_bzero(buf, len)`: every byte zero, a write the compiler keeps.
    pub fn wipe(&mut self) {
        explicit_bzero(&mut self.0);
    }
}

/// A flow imported from a message ([`import_flow`]): the `sockaddr_encap` pair the C writes
/// into `tdb_filter` and `tdb_filtermask` (or `encapdst` and `encapnetmask`), and the source
/// and destination flows as the C leaves them in the message, masked (and, for `AF_INET6`,
/// with their scope embedded).
///
/// `src` and `dst` are what N8.6d writes back into the echo, and only within the C's
/// bounds: the C changes them in place only for `AF_INET` and `AF_INET6`, and only over the
/// address's `sa_len` bytes, so the echo writes them back for those two families alone and
/// `sa_len` bytes of each, never the whole union. A flow of family 0 (a TCP signature's) is
/// left as sent, and its sockaddr can be shorter than the union (16 bytes in a 24-byte
/// extension): its unused bytes here are zeros, not the message's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    /// The flow (`tdb_filter`, `encapdst`).
    pub flow: SockaddrEncap,
    /// Its mask (`tdb_filtermask`, `encapnetmask`).
    pub flowmask: SockaddrEncap,
    /// `SADB_X_EXT_SRC_FLOW`'s address after the C's in-place masking.
    pub src: SockaddrUnion,
    /// `SADB_X_EXT_DST_FLOW`'s address after the C's in-place masking.
    pub dst: SockaddrUnion,
}

/// What an export writes into: one extension at a time, in the order the reply carries them.
pub trait ExtSink {
    /// Extension `t`: `fixed`, its fixed header (whose `sadb_ext_len` and `sadb_ext_type`, its
    /// first four bytes, the sink writes), then the pieces of `tail` in order, padded with
    /// zeros to 8 bytes. `EINVAL` for a type outside `1..=SADB_EXT_MAX` or written twice and
    /// for a fixed header shorter than a `struct sadb_ext`; `ENOBUFS` past the reply's end.
    fn ext(&mut self, t: u16, fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno>;
}

impl ExtSink for ExtSizer {
    /// The extension's padded length added; `ENOBUFS` past [`PFKEYV2_MSG_MAXBYTES`] (no
    /// `sadb_msg_len` can say more).
    fn ext(&mut self, t: u16, fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno> {
        ext_check(self.seen, t, fixed)?;
        let len = self.len + ext_bytes(fixed, tail);
        if len > PFKEYV2_MSG_MAXBYTES {
            return Err(Errno::ENOBUFS);
        }
        self.len = len;
        self.seen |= bit(t);
        Ok(())
    }
}

impl ExtSink for ExtWriter<'_> {
    /// LZ's `put_adv`, bounded: the extension written after the last one, or `ENOBUFS` and
    /// nothing written when it does not fit the buffer.
    fn ext(&mut self, t: u16, fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno> {
        ext_check(self.seen, t, fixed)?;
        let n = ext_bytes(fixed, tail);
        let Some(dst) = self.buf.get_mut(self.off..self.off + n) else {
            return Err(Errno::ENOBUFS);
        };
        let (head, mut rest) = dst.split_at_mut(fixed.len());
        head.copy_from_slice(fixed);
        for piece in tail {
            let (d, r) = core::mem::take(&mut rest).split_at_mut(piece.len());
            d.copy_from_slice(piece);
            rest = r;
        }
        rest.fill(0);
        // `n` is at most the buffer, itself at most `PFKEYV2_MSG_MAXBYTES`: its 8-byte units
        // fit `sadb_ext_len`.
        let e = SadbExt {
            sadb_ext_len: (n / size_of::<u64>()) as u16,
            sadb_ext_type: t,
        };
        let _ = pod::put(dst, 0, &e);
        self.ext[usize::from(t)] = ExtSpan::new(self.off, n);
        self.seen |= bit(t);
        self.off += n;
        Ok(())
    }
}

impl Deref for PfkeyBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for PfkeyBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for PfkeyBuf {
    /// Wiped, then freed by the block's own drop.
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The socket address of an address extension as a `union sockaddr_union` (the C's
/// `(union sockaddr_union *)(sadb_address + 1)`): its first bytes, at most the union's.
fn sunion_of(a: &AddressExt<'_>) -> SockaddrUnion {
    let mut u = SockaddrUnion::new();
    let src = a.sockaddr();
    let n = src.len().min(SIZEOF_SOCKADDR_IN6);
    u.as_bytes_mut()[..n].copy_from_slice(&src[..n]);
    u
}

/// `rt_maskedcopy(&sa->sa, &sa->sa, &mask->sa)`: `sa` masked in place.
fn mask_in_place(sa: &mut SockaddrUnion, mask: &SockaddrUnion) {
    let copy = *sa;
    rt_maskedcopy(copy.as_bytes(), sa.as_bytes_mut(), mask.as_bytes());
}

/// `in6_embedscope(&sin6->sin6_addr, sin6, NULL, NULL)` on the `sockaddr_in6` of `sa`, its
/// answer ignored as the C's.
fn embed_scope(sa: &mut SockaddrUnion) {
    let mut sin6 = sa.sin6();
    let mut addr = sin6.sin6_addr;
    let _ = in6_embedscope(&mut addr, &sin6, 0, 0);
    sin6.sin6_addr = addr;
    sa.set_sin6(&sin6);
}

/// `import_flow(flow, flowmask, ssrc, ssrcmask, ddst, ddstmask, sab, ftype)` over the six
/// extensions of `h`: `Ok(None)` without `SADB_X_EXT_SRC_FLOW` (the C's "no information",
/// its outputs untouched), `EINVAL` when the four addresses' families differ, and (where
/// the C relies on its callers) when one of the other three addresses is missing, or the flow
/// type for `AF_INET` and `AF_INET6`.
pub fn import_flow(h: &Headers<'_>) -> Result<Option<Flow>, Errno> {
    let Some(ssrc) = h.address(AddrSlot::SrcFlow) else {
        return Ok(None);
    };
    let (Some(ddst), Some(ssrcmask), Some(ddstmask)) = (
        h.address(AddrSlot::DstFlow),
        h.address(AddrSlot::SrcMask),
        h.address(AddrSlot::DstMask),
    ) else {
        return Err(Errno::EINVAL);
    };
    let mut src = sunion_of(&ssrc);
    let mut dst = sunion_of(&ddst);
    let srcmask = sunion_of(&ssrcmask);
    let dstmask = sunion_of(&ddstmask);
    let transproto = h
        .protocol(ProtocolSlot::Protocol)
        .map_or(0, |p| p.sadb_protocol_proto);

    // The parser checked each family; here they must agree.
    let family = src.sa_family();
    if family != dst.sa_family() || family != srcmask.sa_family() || family != dstmask.sa_family() {
        return Err(Errno::EINVAL);
    }

    // `sen_family` and `sen_len` say the pair is initialised.
    let mut flow = SockaddrEncap::new();
    let mut flowmask = SockaddrEncap::new();
    for e in [&mut flow, &mut flowmask] {
        e.set_sen_family(PF_KEY);
        e.set_sen_len(SENT_LEN as u8);
    }

    match family {
        AF_INET | AF_INET6 => {
            let ftype = h.protocol(ProtocolSlot::FlowType).ok_or(Errno::EINVAL)?;
            if family == AF_INET6 {
                embed_scope(&mut src);
                embed_scope(&mut dst);
            }
            mask_in_place(&mut src, &srcmask);
            mask_in_place(&mut dst, &dstmask);
            if family == AF_INET {
                let (s, d, sm, dm) = (src.sin(), dst.sin(), srcmask.sin(), dstmask.sin());
                flow.set_sen_type(SENT_IP4);
                flow.set_sen_direction(ftype.sadb_protocol_direction);
                flow.set_sen_ip_src(s.sin_addr);
                flow.set_sen_ip_dst(d.sin_addr);
                flow.set_sen_proto(transproto);
                flow.set_sen_sport(s.sin_port);
                flow.set_sen_dport(d.sin_port);

                flowmask.set_sen_type(SENT_IP4);
                flowmask.set_sen_direction(0xff);
                flowmask.set_sen_ip_src(sm.sin_addr);
                flowmask.set_sen_ip_dst(dm.sin_addr);
                flowmask.set_sen_sport(sm.sin_port);
                flowmask.set_sen_dport(dm.sin_port);
                if transproto != 0 {
                    flowmask.set_sen_proto(0xff);
                }
            } else {
                let (s, d, sm, dm) = (src.sin6(), dst.sin6(), srcmask.sin6(), dstmask.sin6());
                flow.set_sen_type(SENT_IP6);
                flow.set_sen_ip6_direction(ftype.sadb_protocol_direction);
                flow.set_sen_ip6_src(s.sin6_addr);
                flow.set_sen_ip6_dst(d.sin6_addr);
                flow.set_sen_ip6_proto(transproto);
                flow.set_sen_ip6_sport(s.sin6_port);
                flow.set_sen_ip6_dport(d.sin6_port);

                flowmask.set_sen_type(SENT_IP6);
                flowmask.set_sen_ip6_direction(0xff);
                flowmask.set_sen_ip6_src(sm.sin6_addr);
                flowmask.set_sen_ip6_dst(dm.sin6_addr);
                flowmask.set_sen_ip6_sport(sm.sin6_port);
                flowmask.set_sen_ip6_dport(dm.sin6_port);
                if transproto != 0 {
                    flowmask.set_sen_ip6_proto(0xff);
                }
            }
        }
        // Family 0 (a TCP signature's): the pair stays typeless, as the C's switch leaves it.
        _ => {}
    }

    Ok(Some(Flow {
        flow,
        flowmask,
        src,
        dst,
    }))
}

/// `export_encap(p, encap, type)`: address extension `t` from the source half (for
/// `SADB_X_EXT_SRC_FLOW` and `SADB_X_EXT_SRC_MASK`) or the destination half of `encap`;
/// `EINVAL` for a `sen_type` neither `SENT_IP4` nor `SENT_IP6`, which the C's size list
/// refuses before (`pfkeyv2.c:800-814`).
fn export_encap<S: ExtSink>(s: &mut S, encap: &SockaddrEncap, t: u16) -> Result<(), Errno> {
    let src_half = t == SADB_X_EXT_SRC_FLOW || t == SADB_X_EXT_SRC_MASK;
    let hdr = SadbAddress::default();
    match encap.sen_type() {
        SENT_IP4 => {
            let mut sin = SockaddrIn {
                sin_len: size_of::<SockaddrIn>() as u8,
                sin_family: AF_INET,
                ..SockaddrIn::default()
            };
            if src_half {
                sin.sin_addr = encap.sen_ip_src();
                sin.sin_port = encap.sen_sport();
            } else {
                sin.sin_addr = encap.sen_ip_dst();
                sin.sin_port = encap.sen_dport();
            }
            put(s, t, &hdr, &[bytes_of(core::slice::from_ref(&sin))])
        }
        SENT_IP6 => {
            let mut sin6 = SockaddrIn6 {
                sin6_len: size_of::<SockaddrIn6>() as u8,
                sin6_family: AF_INET6,
                ..SockaddrIn6::default()
            };
            if src_half {
                sin6.sin6_addr = encap.sen_ip6_src();
                sin6.sin6_port = encap.sen_ip6_sport();
            } else {
                sin6.sin6_addr = encap.sen_ip6_dst();
                sin6.sin6_port = encap.sen_ip6_dport();
            }
            put(s, t, &hdr, &[bytes_of(core::slice::from_ref(&sin6))])
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `export_flow(p, ftype, flow, flowmask, headers)`: the flow type (`ftype`, an `IPSP_*`
/// policy type, as its `SADB_X_FLOW_TYPE_*`), the transport protocol and the four flow
/// addresses, in the C's order.
pub fn export_flow<S: ExtSink>(
    s: &mut S,
    ftype: u8,
    flow: &SockaddrEncap,
    flowmask: &SockaddrEncap,
) -> Result<(), Errno> {
    let proto = match ftype {
        IPSP_IPSEC_USE => SADB_X_FLOW_TYPE_USE,
        IPSP_IPSEC_ACQUIRE => SADB_X_FLOW_TYPE_ACQUIRE,
        IPSP_IPSEC_REQUIRE => SADB_X_FLOW_TYPE_REQUIRE,
        IPSP_DENY => SADB_X_FLOW_TYPE_DENY,
        IPSP_PERMIT => SADB_X_FLOW_TYPE_BYPASS,
        IPSP_IPSEC_DONTACQ => SADB_X_FLOW_TYPE_DONTACQ,
        _ => 0,
    };
    let (direction, transproto) = match flow.sen_type() {
        SENT_IP4 => (flow.sen_direction(), flow.sen_proto()),
        SENT_IP6 => (flow.sen_ip6_direction(), flow.sen_ip6_proto()),
        _ => (0, 0),
    };
    let ft = SadbProtocol {
        sadb_protocol_proto: proto,
        sadb_protocol_direction: direction,
        ..SadbProtocol::default()
    };
    put(s, SADB_X_EXT_FLOW_TYPE, &ft, &[])?;
    let p = SadbProtocol {
        sadb_protocol_proto: transproto,
        ..SadbProtocol::default()
    };
    put(s, SADB_X_EXT_PROTOCOL, &p, &[])?;
    export_encap(s, flow, SADB_X_EXT_SRC_FLOW)?;
    export_encap(s, flowmask, SADB_X_EXT_SRC_MASK)?;
    export_encap(s, flow, SADB_X_EXT_DST_FLOW)?;
    export_encap(s, flowmask, SADB_X_EXT_DST_MASK)
}

/// `import_address(sa, sadb_address)`: the extension's socket address copied over `sa`,
/// `sa_len` bytes (or, for an `sa_len` of 0, the family's size), and `sa_len` set to that
/// count; `sa` untouched for an `sa_len` of 0 and another family. The parser accepts no
/// `sa_len` above the union's 28 bytes (`Refusal::FamilyZeroSaLen`, the deviations); the
/// count is held to them here too, so the union's `sa_len` never says more than it holds.
pub fn import_address(sa: &mut SockaddrUnion, addr: &AddressExt<'_>) {
    let salen = match (addr.sa_len(), addr.sa_family()) {
        (0, AF_INET) => size_of::<SockaddrIn>() as u8,
        (0, AF_INET6) => size_of::<SockaddrIn6>() as u8,
        (0, _) => return,
        (len, _) => len.min(SIZEOF_SOCKADDR_IN6 as u8),
    };
    let src = addr.sockaddr();
    let n = usize::from(salen).min(src.len());
    sa.as_bytes_mut()[..n].copy_from_slice(&src[..n]);
    sa.set_sa_len(salen);
}

/// `export_address(p, sa)`: address extension `t` holding `sa`'s `sa_len` bytes, padded, and
/// never a byte past the union ([`SockaddrUnion::sa_bytes`]).
pub fn export_address<S: ExtSink>(s: &mut S, t: u16, sa: &SockaddrUnion) -> Result<(), Errno> {
    // The C stores `sa_family` after the copy: for an `sa_len` of 1 it lands in the padding.
    let bytes = if sa.sa_len() == 1 {
        &sa.as_bytes()[..2]
    } else {
        sa.sa_bytes()
    };
    put(s, t, &SadbAddress::default(), &[bytes])
}

/// `hdr` as extension `t`'s fixed header and `tail` after it: what each `export_*` writes.
pub fn put<S: ExtSink, T: AbiPod>(s: &mut S, t: u16, hdr: &T, tail: &[&[u8]]) -> Result<(), Errno> {
    s.ext(t, bytes_of(core::slice::from_ref(hdr)), tail)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use hal::mem::malloc::M_WAITOK;
    use sysdefs::base::types::Pid;
    use sysdefs::net::pfkeyv2::{
        SADB_EXT_KEY_AUTH, SADB_EXT_SA, SADB_EXT_SPIRANGE, SADB_X_EXT_TAG, SadbSa, SadbSpirange,
        SadbXTag,
    };

    use sysdefs::net::pfkeyv2::{
        PF_KEY_V2, SADB_ADD, SADB_DELETE, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_FLUSH,
        SADB_SASTATE_MATURE, SADB_SATYPE_ESP, SADB_UPDATE, SADB_X_ADDFLOW,
        SADB_X_SATYPE_TCPSIGNATURE,
    };
    use sysdefs::netinet::ip_ipsp::{IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT};

    use super::super::pfkeyv2_parsemessage::testmsg::{Builder, Rng, layout, pod_bytes, valid};
    use super::super::pfkeyv2_parsemessage::{Refusal, pfkeyv2_check};
    use super::*;
    use crate::testutil;

    const PID: Pid = 4242;

    /// A zeroed buffer of `len` bytes (the malloc double registered).
    fn buf(len: usize) -> PfkeyBuf {
        testutil::install();
        PfkeyBuf::new(len, M_WAITOK).unwrap()
    }

    /// One extension written: the fixed header, then the tail's pieces, the padding zero, its
    /// length and type written by the writer over whatever the header said.
    #[test]
    fn writer_lays_out_an_extension() {
        let mut b = buf(64);
        b.fill(0xaa);
        let mut w = ExtWriter::new(&mut b).unwrap();
        let tag = SadbXTag {
            sadb_x_tag_len: 99,
            sadb_x_tag_exttype: 7,
            sadb_x_tag_taglen: 5,
            ..SadbXTag::default()
        };
        put(&mut w, SADB_X_EXT_TAG, &tag, &[b"ab", b"cde"]).unwrap();
        assert_eq!(w.written(), 32);
        let msg = SadbMsg {
            sadb_msg_type: 1,
            ..SadbMsg::default()
        };
        let h = w.finish(&msg);
        let m = h.bytes();
        assert_eq!(m.len(), 32);
        assert_eq!(h.msg().sadb_msg_len, 4);
        assert_eq!(h.msg().sadb_msg_type, 1);
        assert_eq!(&m[16..20], &[2, 0, SADB_X_EXT_TAG as u8, 0]);
        assert_eq!(&m[24..32], b"abcde\0\0\0");
        assert_eq!(h.tag(), Some(&b"abcde\0\0\0"[..]));
        assert_eq!(h.seen(), 1 | 1 << SADB_X_EXT_TAG);
    }

    /// Both sinks refuse what the C's reply never holds: type 0 or above the maximum, a type
    /// twice, a fixed header shorter than `struct sadb_ext`.
    #[test]
    fn sinks_refuse_bad_extensions() {
        let mut b = buf(256);
        let mut w = ExtWriter::new(&mut b).unwrap();
        let mut s = ExtSizer::new();
        for sink in [&mut w as &mut dyn ExtSink, &mut s] {
            assert_eq!(sink.ext(0, &[0; 8], &[]), Err(Errno::EINVAL));
            assert_eq!(
                sink.ext(SADB_EXT_MAX as u16 + 1, &[0; 8], &[]),
                Err(Errno::EINVAL)
            );
            assert_eq!(sink.ext(SADB_EXT_SA, &[0; 3], &[]), Err(Errno::EINVAL));
            assert_eq!(sink.ext(SADB_EXT_SA, &[0; 16], &[]), Ok(()));
            assert_eq!(sink.ext(SADB_EXT_SA, &[0; 16], &[]), Err(Errno::EINVAL));
        }
        assert_eq!(s.total(), 32);
        assert_eq!(w.written(), 32);
        // A buffer that cannot hold the header.
        let mut small = buf(8);
        assert!(ExtWriter::new(&mut small).is_err());
        // The sizer stops where no `sadb_msg_len` can count.
        let big = alloc::vec![0u8; PFKEYV2_MSG_MAXBYTES];
        let mut s = ExtSizer::default();
        assert_eq!(
            s.ext(SADB_EXT_KEY_AUTH, &big[..8], &[&big]),
            Err(Errno::ENOBUFS)
        );
        assert_eq!(s.total(), 16);
    }

    /// A random reply: up to ten extensions of distinct types, each a fixed header of 4 to 80
    /// bytes and up to three tail pieces.
    fn reply(r: &mut Rng) -> Vec<(u16, Vec<u8>, Vec<Vec<u8>>)> {
        let mut types: Vec<u16> = (1..=SADB_EXT_MAX as u16).collect();
        for i in (1..types.len()).rev() {
            types.swap(i, r.below(i as u64 + 1) as usize);
        }
        types.truncate(r.below(11) as usize);
        types
            .into_iter()
            .map(|t| {
                let n = 4 + r.below(77) as usize;
                let fixed = r.bytes(n);
                let tail = (0..r.below(4))
                    .map(|_| {
                        let n = r.below(70) as usize;
                        r.bytes(n)
                    })
                    .collect();
                (t, fixed, tail)
            })
            .collect()
    }

    /// Runs `rep` through `sink`.
    fn export(sink: &mut dyn ExtSink, rep: &[(u16, Vec<u8>, Vec<Vec<u8>>)]) -> Result<(), Errno> {
        for (t, fixed, tail) in rep {
            let pieces: Vec<&[u8]> = tail.iter().map(Vec::as_slice).collect();
            sink.ext(*t, fixed, &pieces)?;
        }
        Ok(())
    }

    /// P4: the sizer's total is what the writer writes; one byte short, the writer answers
    /// `ENOBUFS` and nothing past the buffer changes.
    #[test]
    fn p4_sizer_and_writer_agree() {
        for seed in [3, 0xc0ffee, 20_261_221] {
            let mut r = Rng(seed);
            for n in 0..500 {
                let rep = reply(&mut r);
                let mut s = ExtSizer::new();
                export(&mut s, &rep).unwrap();
                let total = s.total();

                let mut b = buf(total);
                let mut w = ExtWriter::new(&mut b).unwrap();
                export(&mut w, &rep).unwrap();
                assert_eq!(w.written(), total, "seed {seed} reply {n}");
                let h = w.finish(&SadbMsg::default());
                assert_eq!(h.bytes().len(), total);
                assert_eq!(usize::from(h.msg().sadb_msg_len) * 8, total);

                if rep.is_empty() {
                    continue;
                }
                // One byte short, inside a larger buffer whose last byte watches.
                let mut b = buf(total);
                let last = total - 1;
                b[last] = 0x5a;
                let (short, _) = b.split_at_mut(last);
                let mut w = writer_over(short);
                assert_eq!(
                    export(&mut w, &rep),
                    Err(Errno::ENOBUFS),
                    "seed {seed} reply {n}"
                );
                assert_eq!(b[last], 0x5a);
            }
        }
    }

    /// An [`ExtWriter`] over a plain slice, for P4's short buffer (a `PfkeyBuf` cannot be cut
    /// shorter than it was made): `ExtWriter::new`'s fields, its `ext` the same code.
    fn writer_over(buf: &mut [u8]) -> ExtWriter<'_> {
        let mut ext = [ExtSpan::NONE; SADB_EXT_MAX + 1];
        ext[0] = ExtSpan::new(0, size_of::<SadbMsg>());
        ExtWriter {
            buf,
            off: size_of::<SadbMsg>(),
            ext,
            seen: 1,
        }
    }

    /// P5: a parsed message written again extension by extension parses to the same table,
    /// each extension's bytes equal.
    #[test]
    fn p5_written_reply_parses_to_the_same_table() {
        for seed in [5, 0xbead, 20_261_221] {
            let mut r = Rng(seed);
            for n in 0..1_000 {
                let m = valid(&mut r, PID);
                let h = pfkeyv2_check(&m, PID).unwrap();
                let mut s = ExtSizer::new();
                let mut b = buf(m.len());
                let mut w = ExtWriter::new(&mut b).unwrap();
                for (t, raw) in h.iter() {
                    s.ext(t, &raw[..4], &[&raw[4..]]).unwrap();
                    w.ext(t, &raw[..4], &[&raw[4..]]).unwrap();
                }
                assert_eq!(s.total(), m.len());
                let written = w.finish(&h.msg());
                let again = pfkeyv2_check(written.bytes(), PID);
                assert!(again.is_ok(), "seed {seed} message {n}: {:?}", again.err());
                let again = again.unwrap();
                assert_eq!(layout(&again), layout(&written), "seed {seed} message {n}");
                assert_eq!(again.seen(), h.seen());
                for t in 1..=SADB_EXT_MAX as u16 {
                    assert_eq!(written.raw(t), h.raw(t), "seed {seed} message {n} type {t}");
                }
            }
        }
    }

    /// Writing the same message's fixed headers through `put` answers what the parser reads.
    #[test]
    fn put_writes_what_the_getters_read() {
        let sa = SadbSa {
            sadb_sa_spi: 0x1234_5678,
            sadb_sa_state: 1,
            sadb_sa_replay: 32,
            ..SadbSa::default()
        };
        let spi = SadbSpirange {
            sadb_spirange_min: 1,
            sadb_spirange_max: 2,
            ..SadbSpirange::default()
        };
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        put(&mut w, SADB_EXT_SA, &sa, &[]).unwrap();
        put(&mut w, SADB_EXT_SPIRANGE, &spi, &[]).unwrap();
        let h = w.finish(&SadbMsg::default());
        let got = h
            .sa(super::super::pfkeyv2_parsemessage::SaSlot::Sa)
            .unwrap();
        assert_eq!(got.sadb_sa_spi, 0x1234_5678);
        assert_eq!(got.sadb_sa_len, 2);
        assert_eq!(got.sadb_sa_exttype, SADB_EXT_SA);
        assert_eq!(h.spirange().unwrap().sadb_spirange_max, 2);
    }

    /// A `sockaddr_in` of `addr` (host order here, stored as network order) and `port`.
    fn sin4(addr: u32, port: u16) -> Vec<u8> {
        let mut sin = SockaddrIn {
            sin_len: 16,
            sin_family: AF_INET,
            sin_port: port.to_be(),
            ..SockaddrIn::default()
        };
        sin.sin_addr.s_addr = addr.to_be();
        pod_bytes(&sin)
    }

    /// A global `sockaddr_in6` of `addr` and `port`.
    fn sin6(addr: [u8; 16], port: u16) -> Vec<u8> {
        let mut sin6 = SockaddrIn6 {
            sin6_len: 28,
            sin6_family: AF_INET6,
            sin6_port: port.to_be(),
            ..SockaddrIn6::default()
        };
        sin6.sin6_addr.s6_addr = addr;
        pod_bytes(&sin6)
    }

    /// A message of type `ty` and SA type `satype` with the four flow addresses
    /// `[src, srcmask, dst, dstmask]`, the protocol and the flow type when given.
    fn flows(
        ty: u8,
        satype: u8,
        addrs: [&[u8]; 4],
        proto: Option<u8>,
        ftype: Option<u8>,
    ) -> Vec<u8> {
        let a = SadbAddress::default();
        let mut b = Builder::new(ty, satype, PID)
            .ext(SADB_X_EXT_SRC_FLOW, &a, addrs[0])
            .ext(SADB_X_EXT_SRC_MASK, &a, addrs[1])
            .ext(SADB_X_EXT_DST_FLOW, &a, addrs[2])
            .ext(SADB_X_EXT_DST_MASK, &a, addrs[3]);
        if let Some(p) = proto {
            let p = SadbProtocol {
                sadb_protocol_proto: p,
                ..SadbProtocol::default()
            };
            b = b.ext(SADB_X_EXT_PROTOCOL, &p, &[]);
        }
        if let Some(d) = ftype {
            let f = SadbProtocol {
                sadb_protocol_proto: SADB_X_FLOW_TYPE_REQUIRE,
                sadb_protocol_direction: d,
                ..SadbProtocol::default()
            };
            b = b.ext(SADB_X_EXT_FLOW_TYPE, &f, &[]);
        }
        b.build()
    }

    /// An `AF_INET` flow: the pair as the C fills it, the source and destination masked.
    #[test]
    fn import_flow_inet() {
        let m = flows(
            SADB_X_ADDFLOW,
            SADB_SATYPE_ESP,
            [
                &sin4(0x0a01_02ff, 500),
                &sin4(0xffff_ff00, 0xffff),
                &sin4(0xc0a8_0105, 0),
                &sin4(0xffff_0000, 0),
            ],
            Some(17),
            Some(IPSP_DIRECTION_OUT),
        );
        let h = pfkeyv2_check(&m, PID).unwrap();
        let f = import_flow(&h).unwrap().unwrap();
        let (flow, mask) = (f.flow, f.flowmask);
        assert_eq!((flow.sen_family(), flow.sen_len()), (PF_KEY, 48));
        assert_eq!((mask.sen_family(), mask.sen_len()), (PF_KEY, 48));
        assert_eq!(flow.sen_type(), SENT_IP4);
        assert_eq!(flow.sen_direction(), IPSP_DIRECTION_OUT);
        assert_eq!(flow.sen_ip_src().s_addr, 0x0a01_0200u32.to_be());
        assert_eq!(flow.sen_ip_dst().s_addr, 0xc0a8_0000u32.to_be());
        assert_eq!(flow.sen_proto(), 17);
        assert_eq!(flow.sen_sport(), 500u16.to_be());
        assert_eq!(flow.sen_dport(), 0);
        assert_eq!(mask.sen_type(), SENT_IP4);
        assert_eq!(mask.sen_direction(), 0xff);
        assert_eq!(mask.sen_ip_src().s_addr, 0xffff_ff00u32.to_be());
        assert_eq!(mask.sen_ip_dst().s_addr, 0xffff_0000u32.to_be());
        assert_eq!(mask.sen_sport(), 0xffff);
        assert_eq!(mask.sen_proto(), 0xff);
        // The message's source as the C leaves it: masked, the port kept by the mask's.
        assert_eq!(f.src.sin_addr().s_addr, 0x0a01_0200u32.to_be());
        assert_eq!(f.src.sin().sin_port, 500u16.to_be());
        assert_eq!(f.dst.sin_addr().s_addr, 0xc0a8_0000u32.to_be());
    }

    /// An `AF_INET6` flow without a protocol: the mask's protocol stays 0.
    #[test]
    fn import_flow_inet6() {
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[15] = 0x77;
        let mut mask = [0xffu8; 16];
        mask[8..].fill(0);
        let m = flows(
            SADB_X_ADDFLOW,
            SADB_SATYPE_ESP,
            [
                &sin6(addr, 0),
                &sin6(mask, 0),
                &sin6(addr, 0),
                &sin6([0xff; 16], 0),
            ],
            None,
            Some(IPSP_DIRECTION_IN),
        );
        let h = pfkeyv2_check(&m, PID).unwrap();
        let f = import_flow(&h).unwrap().unwrap();
        assert_eq!(f.flow.sen_type(), SENT_IP6);
        assert_eq!(f.flow.sen_ip6_direction(), IPSP_DIRECTION_IN);
        let mut masked = addr;
        masked[15] = 0;
        assert_eq!(f.flow.sen_ip6_src().s6_addr, masked);
        assert_eq!(f.flow.sen_ip6_dst().s6_addr, addr);
        assert_eq!(f.flowmask.sen_ip6_src().s6_addr, mask);
        assert_eq!(f.flowmask.sen_ip6_direction(), 0xff);
        assert_eq!(f.flowmask.sen_ip6_proto(), 0);
        assert_eq!(f.src.sin6_addr().s6_addr, masked);
    }

    /// The C's refusals and its "no information" answer.
    #[test]
    fn import_flow_refusals() {
        // No source flow: nothing to import.
        let m = Builder::new(SADB_FLUSH, 0, PID).build();
        assert_eq!(import_flow(&pfkeyv2_check(&m, PID).unwrap()), Ok(None));
        // The families differ.
        let v6 = sin6([0x20; 16], 0);
        let v4 = sin4(1, 0);
        let m = flows(
            SADB_X_ADDFLOW,
            SADB_SATYPE_ESP,
            [&v4, &v4, &v6, &v4],
            None,
            Some(1),
        );
        assert_eq!(
            import_flow(&pfkeyv2_check(&m, PID).unwrap()),
            Err(Errno::EINVAL)
        );
    }

    /// Total over any message the parser accepts: a source flow without the other three
    /// addresses, or an `AF_INET` flow without a flow type, answers `EINVAL`, though the C's
    /// callers refuse such a message before this call (OPENBSD_BUGS row 489, withdrawn); a
    /// family-0 flow needs no flow type here.
    #[test]
    fn import_flow_missing_pieces() {
        let a = SadbAddress::default();
        let sa = SadbSa {
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        let m = Builder::new(SADB_ADD, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, &sa, &[])
            .ext(SADB_EXT_ADDRESS_DST, &a, &sin4(1, 0))
            .ext(SADB_X_EXT_SRC_FLOW, &a, &sin4(2, 0))
            .build();
        let h = pfkeyv2_check(&m, PID).unwrap();
        assert_eq!(import_flow(&h), Err(Errno::EINVAL));

        let v4 = sin4(3, 0);
        let b = Builder::new(SADB_UPDATE, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, &sa, &[])
            .ext(SADB_EXT_ADDRESS_SRC, &a, &v4)
            .ext(SADB_EXT_ADDRESS_DST, &a, &v4);
        let m = b
            .ext(SADB_X_EXT_SRC_FLOW, &a, &v4)
            .ext(SADB_X_EXT_SRC_MASK, &a, &v4)
            .ext(SADB_X_EXT_DST_FLOW, &a, &v4)
            .ext(SADB_X_EXT_DST_MASK, &a, &v4)
            .build();
        let h = pfkeyv2_check(&m, PID).unwrap();
        assert_eq!(import_flow(&h), Err(Errno::EINVAL));

        // Family 0, a TCP signature's: no flow type needed, the pair typeless.
        let mut z = alloc::vec![0u8; 16];
        z[0] = 16;
        let tcp = |ty| {
            let b = Builder::new(ty, SADB_X_SATYPE_TCPSIGNATURE, PID)
                .ext(SADB_EXT_SA, &sa, &[])
                .ext(SADB_EXT_ADDRESS_SRC, &a, &z)
                .ext(SADB_EXT_ADDRESS_DST, &a, &z);
            b.ext(SADB_X_EXT_SRC_FLOW, &a, &z)
                .ext(SADB_X_EXT_SRC_MASK, &a, &z)
                .ext(SADB_X_EXT_DST_FLOW, &a, &z)
                .ext(SADB_X_EXT_DST_MASK, &a, &z)
                .build()
        };
        let m = tcp(SADB_UPDATE);
        let f = import_flow(&pfkeyv2_check(&m, PID).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(f.flow.sen_type(), 0);
        assert_eq!((f.flow.sen_family(), f.flow.sen_len()), (PF_KEY, 48));
        assert_eq!(f.src.as_bytes()[..16], z[..]);
    }

    /// `export_flow`'s flow type per policy type, the C's switch.
    #[test]
    fn export_flow_types() {
        let mut flow = SockaddrEncap::new();
        flow.set_sen_type(SENT_IP4);
        flow.set_sen_direction(IPSP_DIRECTION_IN);
        flow.set_sen_proto(6);
        let table = [
            (IPSP_IPSEC_USE, SADB_X_FLOW_TYPE_USE),
            (IPSP_IPSEC_ACQUIRE, SADB_X_FLOW_TYPE_ACQUIRE),
            (IPSP_IPSEC_REQUIRE, SADB_X_FLOW_TYPE_REQUIRE),
            (IPSP_DENY, SADB_X_FLOW_TYPE_DENY),
            (IPSP_PERMIT, SADB_X_FLOW_TYPE_BYPASS),
            (IPSP_IPSEC_DONTACQ, SADB_X_FLOW_TYPE_DONTACQ),
            (99, 0),
        ];
        for (ftype, want) in table {
            let mut b = buf(256);
            let mut w = ExtWriter::new(&mut b).unwrap();
            export_flow(&mut w, ftype, &flow, &flow).unwrap();
            let h = w.finish(&SadbMsg::default());
            let ft = h.protocol(ProtocolSlot::FlowType).unwrap();
            assert_eq!(ft.sadb_protocol_proto, want);
            assert_eq!(ft.sadb_protocol_direction, IPSP_DIRECTION_IN);
            assert_eq!(
                h.protocol(ProtocolSlot::Protocol)
                    .unwrap()
                    .sadb_protocol_proto,
                6
            );
        }
        // An untyped pair: refused by both sinks, as the C's size list refuses it.
        let none = SockaddrEncap::new();
        let mut s = ExtSizer::new();
        assert_eq!(
            export_flow(&mut s, IPSP_IPSEC_USE, &none, &none),
            Err(Errno::EINVAL)
        );
    }

    /// A flow written by `export_flow` and parsed as `SADB_X_ADDFLOW` imports to the same pair.
    #[test]
    fn export_flow_round_trip() {
        let m = flows(
            SADB_X_ADDFLOW,
            SADB_SATYPE_ESP,
            [
                &sin4(0x0a00_0000, 0),
                &sin4(0xff00_0000, 0),
                &sin4(0x0b00_0000, 80),
                &sin4(0xff00_0000, 0xffff),
            ],
            Some(6),
            Some(IPSP_DIRECTION_OUT),
        );
        let f = import_flow(&pfkeyv2_check(&m, PID).unwrap())
            .unwrap()
            .unwrap();
        let mut s = ExtSizer::new();
        export_flow(&mut s, IPSP_IPSEC_REQUIRE, &f.flow, &f.flowmask).unwrap();
        let mut b = buf(s.total());
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_flow(&mut w, IPSP_IPSEC_REQUIRE, &f.flow, &f.flowmask).unwrap();
        assert_eq!(w.written(), s.total());
        let msg = SadbMsg {
            sadb_msg_version: PF_KEY_V2,
            sadb_msg_type: SADB_X_ADDFLOW,
            sadb_msg_pid: PID.cast_unsigned(),
            ..SadbMsg::default()
        };
        let h = w.finish(&msg);
        let again = pfkeyv2_check(h.bytes(), PID).unwrap();
        let g = import_flow(&again).unwrap().unwrap();
        assert_eq!(g.flow, f.flow);
        assert_eq!(g.flowmask, f.flowmask);
        assert_eq!((g.src, g.dst), (f.src, f.dst));
    }

    /// `import_address`: the copy, the family fallback for `sa_len` 0 and its no-op, the
    /// longest family-0 address and the refusal of a longer one (OPENBSD_BUGS row 490);
    /// `export_address` writes it back.
    #[test]
    fn address_import_and_export() {
        let a = SadbAddress::default();
        let tcpsig = |tail: &[u8]| {
            let sa = SadbSa {
                sadb_sa_state: SADB_SASTATE_MATURE,
                ..SadbSa::default()
            };
            Builder::new(SADB_DELETE, SADB_X_SATYPE_TCPSIGNATURE, PID)
                .ext(SADB_EXT_SA, &sa, &[])
                .ext(SADB_EXT_ADDRESS_DST, &a, tail)
                .build()
        };
        let dst = |m: &[u8]| {
            let h = pfkeyv2_check(m, PID).unwrap();
            let mut u = SockaddrUnion::new();
            u.as_bytes_mut().fill(0xee);
            import_address(&mut u, &h.address(AddrSlot::Dst).unwrap());
            u
        };

        let v4 = sin4(0x7f00_0001, 0);
        let u = dst(&tcpsig(&v4));
        assert_eq!(u.as_bytes()[..16], v4[..]);
        assert_eq!(u.as_bytes()[16], 0xee);

        // Family 0, sa_len 0: untouched.
        let u = dst(&tcpsig(&[0u8; 16]));
        assert!(u.as_bytes().iter().all(|&b| b == 0xee));

        // Family 0, the whole union: its 28 bytes and no padding byte after them.
        let zero = |sa_len: u8, n: usize| {
            let mut a: Vec<u8> = (0..n).map(|i| 0x40 + i as u8).collect();
            a[0] = sa_len;
            a[1] = 0;
            a
        };
        let whole = zero(28, 32);
        let u = dst(&tcpsig(&whole));
        assert_eq!(u.as_bytes()[..], whole[..28]);

        // Exported: the 28 bytes, then zeros to the extension's end.
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_address(&mut w, SADB_EXT_ADDRESS_DST, &u).unwrap();
        let h = w.finish(&SadbMsg::default());
        let raw = h.raw(SADB_EXT_ADDRESS_DST).unwrap();
        assert_eq!(raw.len(), 8 + 32);
        assert_eq!(raw[8..36], u.as_bytes()[..]);
        assert_eq!(raw[36..], [0; 4]);

        // One byte more never reaches the conversion.
        assert_eq!(
            pfkeyv2_check(&tcpsig(&zero(29, 32)), PID).err(),
            Some(Refusal::FamilyZeroSaLen)
        );

        // A union whose sa_len lies is still exported within its 28 bytes.
        let mut lies = u;
        lies.set_sa_len(200);
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_address(&mut w, SADB_EXT_ADDRESS_DST, &lies).unwrap();
        let h = w.finish(&SadbMsg::default());
        let raw = h.raw(SADB_EXT_ADDRESS_DST).unwrap();
        assert_eq!(raw.len(), 8 + 32);
        assert_eq!(raw[8..36], lies.as_bytes()[..]);

        // sa_len 1: the family lands in the padding, as the C's store.
        let mut one = SockaddrUnion::new();
        one.set_sa_len(1);
        one.set_sa_family(AF_INET);
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_address(&mut w, SADB_EXT_ADDRESS_SRC, &one).unwrap();
        let h = w.finish(&SadbMsg::default());
        let raw = h.raw(SADB_EXT_ADDRESS_SRC).unwrap();
        assert_eq!(raw.len(), 16);
        assert_eq!(raw[8..], [1, AF_INET, 0, 0, 0, 0, 0, 0]);

        // An AF_INET6 union exported parses back to the same bytes.
        let v6 = sin6([0x20; 16], 0);
        let mut u = SockaddrUnion::new();
        u.as_bytes_mut().copy_from_slice(&v6);
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_address(&mut w, SADB_EXT_ADDRESS_SRC, &u).unwrap();
        let h = w.finish(&SadbMsg::default());
        assert_eq!(h.raw(SADB_EXT_ADDRESS_SRC).unwrap()[8..36], v6[..]);
    }

    /// The buffer is zeroed when made and `wipe` zeroes it again (its drop calls `wipe`; freed
    /// bytes cannot be read back here).
    #[test]
    fn pfkeybuf_is_zeroed_and_wipes() {
        let mut b = buf(100);
        assert!(b.iter().all(|&x| x == 0));
        b.fill(0x77);
        b.wipe();
        assert_eq!(b.len(), 100);
        assert!(b.iter().all(|&x| x == 0));
    }
}
/* </TESTS> */

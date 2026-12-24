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
//! N8.6a wrote the writer, the buffer and the address and flow
//! conversions; N8.6b3 the ones bound to an SA (a [`Tdb`]: its algorithms and flags,
//! lifetimes, identities, keys, tag, interfaces and counters).
//!
//! What an import may take for granted is what the parser checked, and each says where: the
//! [`Headers`] it reads are made by the parser alone (and by [`ExtWriter`], of what it wrote),
//! its getters copy the fixed header out or lend the bytes the extension has, and no import
//! computes an offset. What the parser does not check (the values, a name's NUL) each import
//! says too.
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
//! - `import_tag` (`:899-909`) hands `pf_tagname2tag` the name where it lies in the message.
//!   The parser accepts a name of 0 to 64 bytes with no NUL (`pfkeyv2_parsemessage.c:868-878`),
//!   so its `strcmp` and `strlcpy` read on into the next extension or, after the last one,
//!   past the message's block, and what they find there becomes the end of the tag's name,
//!   which `SADB_GET` shows (`docs/OPENBSD_BUGS.md` row 631). Here the extension's bytes are
//!   copied over a zeroed name: the same messages are accepted, a name with a NUL is the C's,
//!   one without it ends with its extension, and so can be the name a pf rule's `tagged`
//!   says, which the C's longer one is not.
//! - `import_iface` (`:945-953`) sets `TDBF_IFACE` in `tdb_flags`, which `tdb_mtx` guards,
//!   without that mutex: against pfsync(4), which clears its own flag under it from a softnet
//!   task, one of the two changes can be lost (`docs/OPENBSD_BUGS.md` row 630). Here the flags
//!   are only written through a `TdbGuard`, so it takes the mutex: one pair more than the C,
//!   in an SA's `SADB_ADD` and `SADB_UPDATE` alone.
//! - `import_tag` of an SA that has a tag gives that one's reference back ([`tdb_set_tag`]);
//!   the C's `SADB_UPDATE` forgets it (`docs/OPENBSD_BUGS.md` row 632).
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
//! - The conversions bound to an SA read their extension from the [`Headers`] too (LZ: an
//!   `Option` copy, or a raw pointer where bytes follow the header), and which one is a slot's
//!   type: `PFKEYV2_LIFETIME_*` and `PFKEYV2_*_KEY` are [`LifetimeSlot`] and [`KeySlot`], so
//!   the kind of a lifetime and the type of its extension cannot disagree.
//! - Who may call is a witness: an import takes the exclusive net lock's ([`NetWriter`], the
//!   lock of the members it writes), an export either holding's; the flags, the counters and
//!   the replay counter have their own rules in the [`Tdb`]. `import_sa` and `import_lifetime`
//!   take `tdb_mtx` once, as the C.
//! - A reply runs its exports twice, to size it and to write it, so that the two cannot
//!   disagree (the C sizes it from a list of its own, `pfkeyv2.c:769-850`, that reads neither
//!   the replay counter nor the tag's name). For each SA, then, [`export_replay`] takes
//!   `tdb_mtx` twice, the C once; and [`export_tag`], of an SA with a tag, walks pf's list of
//!   tags twice, under pf's tag mutex (row 484), the C once and with no mutex. That is
//!   `SADB_GET`'s cost and the dumps', control paths both.
//! - A key is never copied into a value of this module: [`import_key`] lends the message's
//!   bytes to the [`IpsecInit`] (a pointer and a length in the C), and [`export_key`] lends the
//!   SA's `SaKey` to the sink, which writes it once, into the [`PfkeyBuf`]. The sizing pass
//!   reads its length alone.
//! - [`import_identities`] answers the counted reference its caller stores (the C writes
//!   `*ids` and frees by hand what the table did not take: here the values that do so).

use core::ops::{Deref, DerefMut};
use core::sync::atomic::Ordering;

use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pod;
use hal::sync::netlock::NetWriter;
use hal::sync::rwlock::Witness;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::net::pfkeyv2::{
    SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_EALG_3DESCBC, SADB_EALG_NULL, SADB_EXT_MAX,
    SADB_IDENTTYPE_ASN1_DN, SADB_IDENTTYPE_FQDN, SADB_IDENTTYPE_PREFIX, SADB_IDENTTYPE_USERFQDN,
    SADB_SAFLAGS_PFS, SADB_SASTATE_LARVAL, SADB_SASTATE_MATURE, SADB_X_AALG_AES128GMAC,
    SADB_X_AALG_AES192GMAC, SADB_X_AALG_AES256GMAC, SADB_X_AALG_CHACHA20POLY1305,
    SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_256, SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512,
    SADB_X_CALG_DEFLATE, SADB_X_EALG_AES, SADB_X_EALG_AESCTR, SADB_X_EALG_AESGCM16,
    SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF, SADB_X_EALG_CAST, SADB_X_EALG_CHACHA20POLY1305,
    SADB_X_EXT_COUNTER, SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK, SADB_X_EXT_FLOW_TYPE,
    SADB_X_EXT_IFACE, SADB_X_EXT_MTU, SADB_X_EXT_PROTOCOL, SADB_X_EXT_RDOMAIN, SADB_X_EXT_REPLAY,
    SADB_X_EXT_SATYPE2, SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK, SADB_X_EXT_TAG, SADB_X_EXT_TAP,
    SADB_X_EXT_UDPENCAP, SADB_X_FLOW_TYPE_ACQUIRE, SADB_X_FLOW_TYPE_BYPASS, SADB_X_FLOW_TYPE_DENY,
    SADB_X_FLOW_TYPE_DONTACQ, SADB_X_FLOW_TYPE_REQUIRE, SADB_X_FLOW_TYPE_USE, SADB_X_SAFLAGS_ESN,
    SADB_X_SAFLAGS_TUNNEL, SADB_X_SAFLAGS_UDPENCAP, SadbAddress, SadbExt, SadbIdent, SadbKey,
    SadbLifetime, SadbMsg, SadbProtocol, SadbSa, SadbXCounter, SadbXIface, SadbXMtu, SadbXRdomain,
    SadbXReplay, SadbXTag, SadbXTap, SadbXUdpencap,
};
use sysdefs::net::pfvar::PF_TAG_NAME_SIZE;
use sysdefs::net::socket::{AF_INET, AF_INET6, PF_KEY};
use sysdefs::netinet::in_::{IPPROTO_IPCOMP, SockaddrIn};
use sysdefs::netinet::ip_ipsp::{
    IPSP_DENY, IPSP_IDENTITY_ASN1_DN, IPSP_IDENTITY_FQDN, IPSP_IDENTITY_PREFIX,
    IPSP_IDENTITY_USERFQDN, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ, IPSP_IPSEC_REQUIRE,
    IPSP_IPSEC_USE, IPSP_PERMIT, SENT_IP4, SENT_IP6, SENT_LEN, SIZEOF_SOCKADDR_IN6, SockaddrEncap,
    SockaddrUnion, TDBF_ALLOCATIONS, TDBF_BYTES, TDBF_ESN, TDBF_FIRSTUSE, TDBF_IFACE, TDBF_INVALID,
    TDBF_PFS, TDBF_SOFT_ALLOCATIONS, TDBF_SOFT_BYTES, TDBF_SOFT_FIRSTUSE, TDBF_SOFT_TIMER,
    TDBF_TIMER, TDBF_TUNNELING, TDBF_UDPENCAP, TdbCounters,
};
use sysdefs::netinet6::in6::SockaddrIn6;

use super::pf::pfvar::cstr;
use super::pf::tag::{pf_tag2tagname, pf_tagname2tag};
use super::pfkeyv2_parsemessage::{
    AddrSlot, AddressExt, ExtSpan, Headers, IdentSlot, KeySlot, LifetimeSlot, PFKEYV2_MSG_MAXBYTES,
    ProtocolSlot, SaSlot, padup,
};
use super::route::rt_maskedcopy;
use crate::crypto::cryptodev::{
    CRYPTO_3DES_CBC, CRYPTO_AES_128_GMAC, CRYPTO_AES_192_GMAC, CRYPTO_AES_256_GMAC, CRYPTO_AES_CBC,
    CRYPTO_AES_CTR, CRYPTO_AES_GCM_16, CRYPTO_AES_GMAC, CRYPTO_BLF_CBC, CRYPTO_CAST_CBC,
    CRYPTO_CHACHA20_POLY1305, CRYPTO_CHACHA20_POLY1305_MAC, CRYPTO_DEFLATE_COMP, CRYPTO_MD5_HMAC,
    CRYPTO_NULL, CRYPTO_RIPEMD160_HMAC, CRYPTO_SHA1_HMAC, CRYPTO_SHA2_256_HMAC,
    CRYPTO_SHA2_384_HMAC, CRYPTO_SHA2_512_HMAC,
};
use crate::netinet::ip_ipsp::{
    IdsRef, IpsecId, IpsecIds, IpsecIdsNew, IpsecInit, Tdb, ipsp_ids_insert, tdb_set_tag,
};
use crate::netinet6::in6_src::in6_embedscope;

/// `M_PFKEY`: the malloc type of `PF_KEY`'s buffers (`sys/malloc.h`).
const M_PFKEY: i32 = 74;

/// The flags of a `struct sadb_sa` and the SA's own for each: [`import_sa`]'s and
/// [`export_sa`]'s one table.
const SA_FLAGS: [(u32, u32); 4] = [
    (SADB_SAFLAGS_PFS, TDBF_PFS),
    (SADB_X_SAFLAGS_TUNNEL, TDBF_TUNNELING),
    (SADB_X_SAFLAGS_UDPENCAP, TDBF_UDPENCAP),
    (SADB_X_SAFLAGS_ESN, TDBF_ESN),
];

/// The hard lifetime's flags.
const HARD: LifetimeFlags = LifetimeFlags {
    allocations: TDBF_ALLOCATIONS,
    bytes: TDBF_BYTES,
    addtime: TDBF_TIMER,
    usetime: TDBF_FIRSTUSE,
};

/// The soft lifetime's flags.
const SOFT: LifetimeFlags = LifetimeFlags {
    allocations: TDBF_SOFT_ALLOCATIONS,
    bytes: TDBF_SOFT_BYTES,
    addtime: TDBF_SOFT_TIMER,
    usetime: TDBF_SOFT_FIRSTUSE,
};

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

/// The `TDBF_*` flag that says an SA checks each bound of a lifetime.
#[derive(Clone, Copy)]
struct LifetimeFlags {
    allocations: u32,
    bytes: u32,
    addtime: u32,
    usetime: u32,
}

/// The first pass of a reply: the padded total of its extensions, the message header
/// included (the C's size list, `pfkeyv2.c:769-850` and its siblings).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExtSizer {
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
pub(crate) struct ExtWriter<'b> {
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
    #[cfg(test)]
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
pub(crate) struct PfkeyBuf(MArray<u8>);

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
#[allow(
    clippy::struct_field_names,
    reason = "a flow and its mask, named as import_flow's arguments in the C"
)]
pub(crate) struct Flow {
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
pub(super) fn sunion_of(a: &AddressExt<'_>) -> SockaddrUnion {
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

/// `import_sa(tdb, sadb_sa, ii)`: the message's `SADB_EXT_SA` into (part of) `tdb`; the other
/// imports and `tdb_init` do the rest. With `ii`, a new SA: the algorithms go there, for the
/// transform's `init`, and the SPI, the replay window and the flags to `tdb`. Without it, the
/// update of an SA in use, only the state counts. A state other than mature marks the SA
/// invalid; a mature one clears nothing.
///
/// Parsed: the exact length, a state no later than dying (mature in `SADB_UPDATE` and
/// `SADB_ADD`), algorithms no greater than the last ones, a window of at most 64
/// (`pfkeyv2_parsemessage.c:376-424`).
pub(crate) fn import_sa(
    net: &mut NetWriter<'_>,
    tdb: &Tdb,
    h: &Headers<'_>,
    ii: Option<&mut IpsecInit<'_>>,
) {
    let Some(sa) = h.sa(SaSlot::Sa) else {
        return;
    };
    let mut g = tdb.lock();
    if let Some(ii) = ii {
        ii.ii_encalg = sa.sadb_sa_encrypt;
        ii.ii_authalg = sa.sadb_sa_auth;
        // IPComp's algorithm travels as the cipher.
        ii.ii_compalg = sa.sadb_sa_encrypt;

        let n = tdb.n.get_mut(net);
        n.tdb_spi = sa.sadb_sa_spi;
        n.tdb_wnd = sa.sadb_sa_replay;
        for (saflag, tdbf) in SA_FLAGS {
            if sa.sadb_sa_flags & saflag != 0 {
                g.set_flags(tdbf);
            }
        }
    }
    if sa.sadb_sa_state != SADB_SASTATE_MATURE {
        g.set_flags(TDBF_INVALID);
    }
}

/// The `PF_KEY` authentication algorithm of a transform of type `CRYPTO_*`, if it has one.
fn sadb_aalg(crypto: i32) -> Option<u8> {
    Some(match crypto {
        CRYPTO_MD5_HMAC => SADB_AALG_MD5HMAC,
        CRYPTO_SHA1_HMAC => SADB_AALG_SHA1HMAC,
        CRYPTO_RIPEMD160_HMAC => SADB_X_AALG_RIPEMD160HMAC,
        CRYPTO_SHA2_256_HMAC => SADB_X_AALG_SHA2_256,
        CRYPTO_SHA2_384_HMAC => SADB_X_AALG_SHA2_384,
        CRYPTO_SHA2_512_HMAC => SADB_X_AALG_SHA2_512,
        CRYPTO_AES_128_GMAC => SADB_X_AALG_AES128GMAC,
        CRYPTO_AES_192_GMAC => SADB_X_AALG_AES192GMAC,
        CRYPTO_AES_256_GMAC => SADB_X_AALG_AES256GMAC,
        CRYPTO_CHACHA20_POLY1305_MAC => SADB_X_AALG_CHACHA20POLY1305,
        _ => return None,
    })
}

/// The `PF_KEY` cipher of a transform of type `CRYPTO_*`, if it has one.
fn sadb_ealg(crypto: i32) -> Option<u8> {
    Some(match crypto {
        CRYPTO_NULL => SADB_EALG_NULL,
        CRYPTO_3DES_CBC => SADB_EALG_3DESCBC,
        CRYPTO_AES_CBC => SADB_X_EALG_AES,
        CRYPTO_AES_CTR => SADB_X_EALG_AESCTR,
        CRYPTO_AES_GCM_16 => SADB_X_EALG_AESGCM16,
        CRYPTO_AES_GMAC => SADB_X_EALG_AESGMAC,
        CRYPTO_CAST_CBC => SADB_X_EALG_CAST,
        CRYPTO_BLF_CBC => SADB_X_EALG_BLF,
        CRYPTO_CHACHA20_POLY1305 => SADB_X_EALG_CHACHA20POLY1305,
        _ => return None,
    })
}

/// `export_sa(p, tdb)`: what a `struct sadb_sa` says of `tdb`, as `which`
/// ([`SaSlot::Sa2`] for the SA bundled with the one a reply is about). IPComp's algorithm
/// goes where the cipher's does; a cipher, if the SA has one, wins.
pub(crate) fn export_sa<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
    which: SaSlot,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    let flags = tdb.tdb_flags();
    let comp = n
        .tdb_compalgxform
        .filter(|c| i32::from(n.tdb_sproto) == IPPROTO_IPCOMP && c.type_ == CRYPTO_DEFLATE_COMP)
        .map(|_| SADB_X_CALG_DEFLATE);
    let sa = SadbSa {
        sadb_sa_spi: n.tdb_spi,
        sadb_sa_replay: n.tdb_wnd,
        sadb_sa_state: if flags & TDBF_INVALID != 0 {
            SADB_SASTATE_LARVAL
        } else {
            SADB_SASTATE_MATURE
        },
        sadb_sa_auth: n
            .tdb_authalgxform
            .and_then(|a| sadb_aalg(a.type_))
            .unwrap_or(0),
        sadb_sa_encrypt: n
            .tdb_encalgxform
            .and_then(|e| sadb_ealg(e.type_))
            .or(comp)
            .unwrap_or(0),
        sadb_sa_flags: SA_FLAGS
            .iter()
            .filter(|(_, tdbf)| flags & tdbf != 0)
            .fold(0, |f, (saflag, _)| f | saflag),
        ..SadbSa::default()
    };
    put(s, which as u16, &sa, &[])
}

/// `import_lifetime(tdb, sadb_lifetime, type)`: the message's lifetime `which` into `tdb`. A
/// bound of a hard or a soft lifetime is checked from now on if it is not 0, and no longer if
/// it is; the current lifetime is the SA's counters and times, taken as they are. The C has no
/// case for the last use, and no caller passes it.
///
/// Parsed: the exact length (`pfkeyv2_parsemessage.c:444-454`). The values are the process's:
/// a time longer than a timeout holds is the timeouts' to clamp (`docs/OPENBSD_BUGS.md` row
/// 583).
pub(crate) fn import_lifetime(
    net: &mut NetWriter<'_>,
    tdb: &Tdb,
    h: &Headers<'_>,
    which: LifetimeSlot,
) {
    let Some(lt) = h.lifetime(which) else {
        return;
    };
    let n = tdb.n.get_mut(net);
    let mut g = tdb.lock();
    let mut check = |flags: LifetimeFlags| {
        for (flag, bounded) in [
            (flags.allocations, lt.sadb_lifetime_allocations != 0),
            (flags.bytes, lt.sadb_lifetime_bytes != 0),
            (flags.addtime, lt.sadb_lifetime_addtime != 0),
            (flags.usetime, lt.sadb_lifetime_usetime != 0),
        ] {
            if bounded {
                g.set_flags(flag);
            } else {
                g.clr_flags(flag);
            }
        }
    };
    match which {
        LifetimeSlot::Hard => {
            n.tdb_exp_allocations = lt.sadb_lifetime_allocations;
            n.tdb_exp_bytes = lt.sadb_lifetime_bytes;
            n.tdb_exp_timeout = lt.sadb_lifetime_addtime;
            n.tdb_exp_first_use = lt.sadb_lifetime_usetime;
            check(HARD);
        }
        LifetimeSlot::Soft => {
            n.tdb_soft_allocations = lt.sadb_lifetime_allocations;
            n.tdb_soft_bytes = lt.sadb_lifetime_bytes;
            n.tdb_soft_timeout = lt.sadb_lifetime_addtime;
            n.tdb_soft_first_use = lt.sadb_lifetime_usetime;
            check(SOFT);
        }
        LifetimeSlot::Current => {
            tdb.tdb_cur_allocations
                .store(lt.sadb_lifetime_allocations, Ordering::Relaxed);
            tdb.tdb_cur_bytes
                .store(lt.sadb_lifetime_bytes, Ordering::Relaxed);
            n.tdb_established = lt.sadb_lifetime_addtime.cast_signed();
            tdb.tdb_first_use
                .store(lt.sadb_lifetime_usetime.cast_signed(), Ordering::Relaxed);
        }
        LifetimeSlot::LastUse => {}
    }
}

/// `export_lifetime(p, tdb, type)`: lifetime `which` of `tdb`: a hard or a soft one with the
/// bounds the SA checks and 0 for the others, the current one with its counters and times,
/// the last use with that time alone.
pub(crate) fn export_lifetime<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
    which: LifetimeSlot,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    let flags = tdb.tdb_flags();
    let mut lt = SadbLifetime::default();
    // Each bound with its flag.
    let bounds = match which {
        LifetimeSlot::Hard => Some((
            HARD,
            n.tdb_exp_allocations,
            [n.tdb_exp_bytes, n.tdb_exp_timeout, n.tdb_exp_first_use],
        )),
        LifetimeSlot::Soft => Some((
            SOFT,
            n.tdb_soft_allocations,
            [n.tdb_soft_bytes, n.tdb_soft_timeout, n.tdb_soft_first_use],
        )),
        LifetimeSlot::Current => {
            lt.sadb_lifetime_allocations = tdb.tdb_cur_allocations.load(Ordering::Relaxed);
            lt.sadb_lifetime_bytes = tdb.tdb_cur_bytes.load(Ordering::Relaxed);
            lt.sadb_lifetime_addtime = n.tdb_established.cast_unsigned();
            lt.sadb_lifetime_usetime = tdb.tdb_first_use.load(Ordering::Relaxed).cast_unsigned();
            None
        }
        LifetimeSlot::LastUse => {
            lt.sadb_lifetime_usetime = tdb.tdb_last_used.load(Ordering::Relaxed).cast_unsigned();
            None
        }
    };
    if let Some((f, allocations, [bytes, addtime, usetime])) = bounds {
        if flags & f.allocations != 0 {
            lt.sadb_lifetime_allocations = allocations;
        }
        if flags & f.bytes != 0 {
            lt.sadb_lifetime_bytes = bytes;
        }
        if flags & f.addtime != 0 {
            lt.sadb_lifetime_addtime = addtime;
        }
        if flags & f.usetime != 0 {
            lt.sadb_lifetime_usetime = usetime;
        }
    }
    put(s, which as u16, &lt, &[])
}

/// `import_flow(flow, flowmask, ssrc, ssrcmask, ddst, ddstmask, sab, ftype)` over the six
/// extensions of `h`: `Ok(None)` without `SADB_X_EXT_SRC_FLOW` (the C's "no information",
/// its outputs untouched), `EINVAL` when the four addresses' families differ, and (where
/// the C relies on its callers) when one of the other three addresses is missing, or the flow
/// type for `AF_INET` and `AF_INET6`.
pub(crate) fn import_flow(h: &Headers<'_>) -> Result<Option<Flow>, Errno> {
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

/// `export_encap(p, encap, type)`: address extension `t` from the source half of `encap`
/// (`src_half`) or its destination half: `export_flow` tells each half as what it is, the
/// answer to a `SADB_X_ASKPOLICY` about a flow in the other way round;
/// `EINVAL` for a `sen_type` neither `SENT_IP4` nor `SENT_IP6`, which the C's size list
/// refuses before (`pfkeyv2.c:800-814`).
pub(super) fn export_encap<S: ExtSink>(
    s: &mut S,
    encap: &SockaddrEncap,
    t: u16,
    src_half: bool,
) -> Result<(), Errno> {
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
pub(crate) fn export_flow<S: ExtSink>(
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
    export_encap(s, flow, SADB_X_EXT_SRC_FLOW, true)?;
    export_encap(s, flowmask, SADB_X_EXT_SRC_MASK, true)?;
    export_encap(s, flow, SADB_X_EXT_DST_FLOW, false)?;
    export_encap(s, flowmask, SADB_X_EXT_DST_MASK, false)
}

/// `import_address(sa, sadb_address)`: the extension's socket address copied over `sa`,
/// `sa_len` bytes (or, for an `sa_len` of 0, the family's size), and `sa_len` set to that
/// count; `sa` untouched for an `sa_len` of 0 and another family. The parser accepts no
/// `sa_len` above the union's 28 bytes (`Refusal::FamilyZeroSaLen`, the deviations); the
/// count is held to them here too, so the union's `sa_len` never says more than it holds.
pub(crate) fn import_address(sa: &mut SockaddrUnion, addr: &AddressExt<'_>) {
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
pub(crate) fn export_address<S: ExtSink>(
    s: &mut S,
    t: u16,
    sa: &SockaddrUnion,
) -> Result<(), Errno> {
    // The C stores `sa_family` after the copy: for an `sa_len` of 1 it lands in the padding.
    let bytes = if sa.sa_len() == 1 {
        &sa.as_bytes()[..2]
    } else {
        sa.sa_bytes()
    };
    put(s, t, &SadbAddress::default(), &[bytes])
}

/// `import_identity(id, sadb_ident, id_sz)`: identity `which` of the message, its bytes copied;
/// `None` without one, or for a type that names no kind of identity (0 is the one the parser
/// lets through).
fn import_identity(h: &Headers<'_>, which: IdentSlot) -> Option<IpsecId> {
    let ident = h.ident(which)?;
    let id_type = match ident.ident_type() {
        SADB_IDENTTYPE_PREFIX => IPSP_IDENTITY_PREFIX,
        SADB_IDENTTYPE_FQDN => IPSP_IDENTITY_FQDN,
        SADB_IDENTTYPE_USERFQDN => IPSP_IDENTITY_USERFQDN,
        SADB_IDENTTYPE_ASN1_DN => IPSP_IDENTITY_ASN1_DN,
        _ => return None,
    };
    IpsecId::new(id_type, ident.payload(), M_WAITOK)
}

/// `import_identities(ids, swapped, srcid, dstid)`: a reference to the pair of identities of
/// the message, the source's the local one (the destination's with `swapped`: an SA of the
/// other direction). `None` unless both are there and of a known kind, or when no flow number
/// is left ([`ipsp_ids_insert`]). The caller stores the reference, and in an SA whether it is
/// swapped (`tdb_ids_swapped`).
///
/// Parsed, for each: a type of at most `SADB_IDENTTYPE_MAX`, and after the header nothing or
/// one string whose NUL and padding fill the extension (`pfkeyv2_parsemessage.c:636-687`). The
/// payload is copied whole, padding included, as the C does: it is what a later message's
/// identity is compared with.
pub(crate) fn import_identities(h: &Headers<'_>, swapped: bool) -> Option<IdsRef> {
    let (local, remote) = if swapped {
        (IdentSlot::Dst, IdentSlot::Src)
    } else {
        (IdentSlot::Src, IdentSlot::Dst)
    };
    let ids = IpsecIdsNew {
        id_local: import_identity(h, local)?,
        id_remote: import_identity(h, remote)?,
    };
    ipsp_ids_insert(ids, M_WAITOK)
}

/// `export_identity(p, id)`: `id` as identity `which`.
fn export_identity<S: ExtSink>(s: &mut S, which: IdentSlot, id: &IpsecId) -> Result<(), Errno> {
    let ident = SadbIdent {
        sadb_ident_type: match id.id_type() {
            IPSP_IDENTITY_PREFIX => SADB_IDENTTYPE_PREFIX,
            IPSP_IDENTITY_FQDN => SADB_IDENTTYPE_FQDN,
            IPSP_IDENTITY_USERFQDN => SADB_IDENTTYPE_USERFQDN,
            IPSP_IDENTITY_ASN1_DN => SADB_IDENTTYPE_ASN1_DN,
            _ => 0,
        },
        ..SadbIdent::default()
    };
    put(s, which as u16, &ident, &[id.data()])
}

/// `export_identities(p, ids, swapped, headers)`: the local identity as the source's and the
/// remote one as the destination's, the other way round with `swapped`.
pub(crate) fn export_identities<S: ExtSink>(
    s: &mut S,
    ids: &IpsecIds,
    swapped: bool,
) -> Result<(), Errno> {
    let (src, dst) = if swapped {
        (ids.id_remote(), ids.id_local())
    } else {
        (ids.id_local(), ids.id_remote())
    };
    export_identity(s, IdentSlot::Src, src)?;
    export_identity(s, IdentSlot::Dst, dst)
}

/// `import_key(ii, sadb_key, type)`: `ii` lent the key of the message's extension `which`; its
/// bytes stay in the message.
///
/// Parsed: a count of bits, not 0, whose bytes rounded up to 8 are what follows the header
/// (`pfkeyv2_parsemessage.c:602-634`), so all the `bits / 8` bytes of the key are there.
pub(crate) fn import_key<'m>(ii: &mut IpsecInit<'m>, h: &Headers<'m>, which: KeySlot) {
    let Some(k) = h.key(which) else {
        return;
    };
    let bytes = k.bytes();
    let key = &bytes[..usize::from(k.bits() / 8).min(bytes.len())];
    match which {
        KeySlot::Encrypt => ii.ii_enckey = key,
        KeySlot::Auth => ii.ii_authkey = key,
    }
}

/// `export_key(p, tdb, type)`: key `which` of `tdb`, from the SA's own
/// [`SaKey`](crate::netinet::ip_ipsp::SaKey) straight into the reply, whose buffer wipes itself
/// ([`PfkeyBuf`]). An SA without that key gives one of 0 bits, as the C would: the caller asks
/// first (`pfkeyv2.c:898-907`).
pub(crate) fn export_key<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
    which: KeySlot,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    let key = match which {
        KeySlot::Encrypt => &n.tdb_emxkey,
        KeySlot::Auth => &n.tdb_amxkey,
    };
    let key = key.as_deref().unwrap_or_default();
    let hdr = SadbKey {
        // The key came in a message, whose own count of bits is 16 bits wide.
        sadb_key_bits: (key.len() * 8) as u16,
        ..SadbKey::default()
    };
    put(s, which as u16, &hdr, &[key])
}

/// `import_udpencap(tdb, sadb_udpencap)`: the remote port of the UDP encapsulation. Parsed: the
/// exact length (`pfkeyv2_parsemessage.c:842-847`).
pub(crate) fn import_udpencap(net: &mut NetWriter<'_>, tdb: &Tdb, h: &Headers<'_>) {
    if let Some(u) = h.udpencap() {
        tdb.n.get_mut(net).tdb_udpencap_port = u.sadb_x_udpencap_port;
    }
}

/// `export_udpencap(p, tdb)`: the remote port of the UDP encapsulation.
pub(crate) fn export_udpencap<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let u = SadbXUdpencap {
        sadb_x_udpencap_port: tdb.n.get(net).tdb_udpencap_port,
        ..SadbXUdpencap::default()
    };
    put(s, SADB_X_EXT_UDPENCAP, &u, &[])
}

/// `export_replay(p, tdb)`: the replay counter's last sequence number.
pub(crate) fn export_replay<S: ExtSink>(s: &mut S, tdb: &Tdb) -> Result<(), Errno> {
    let count = tdb.lock().tdb_rpl;
    let r = SadbXReplay {
        sadb_x_replay_count: count,
        ..SadbXReplay::default()
    };
    put(s, SADB_X_EXT_REPLAY, &r, &[])
}

/// `export_mtu(p, tdb)`: the path MTU the SA learned.
pub(crate) fn export_mtu<S: ExtSink>(s: &mut S, tdb: &Tdb) -> Result<(), Errno> {
    let m = SadbXMtu {
        sadb_x_mtu_mtu: tdb.tdb_mtu.load(Ordering::Relaxed),
        ..SadbXMtu::default()
    };
    put(s, SADB_X_EXT_MTU, &m, &[])
}

/// `import_rdomain(tdb, srdomain)`: the routing domain the SA's packets go on in. Parsed: the
/// exact length (`pfkeyv2_parsemessage.c:848-853`); that the domain exists is the caller's
/// check (`pfkeyv2.c:1185-1193`), before it touches any SA.
pub(crate) fn import_rdomain(net: &mut NetWriter<'_>, tdb: &Tdb, h: &Headers<'_>) {
    if let Some(r) = h.rdomain() {
        tdb.n.get_mut(net).tdb_rdomain_post = u32::from(r.sadb_x_rdomain_dom2);
    }
}

/// `export_rdomain(p, tdb)`: the SA's routing domain and the one its packets go on in.
pub(crate) fn export_rdomain<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let r = SadbXRdomain {
        // Routing domains are at most `RT_TABLEID_MAX`, 255.
        sadb_x_rdomain_dom1: tdb.tdb_rdomain as u16,
        sadb_x_rdomain_dom2: tdb.n.get(net).tdb_rdomain_post as u16,
        ..SadbXRdomain::default()
    };
    put(s, SADB_X_EXT_RDOMAIN, &r, &[])
}

/// `import_tag(tdb, stag)`: the pf tag of the message's name, made if it is new. The SA takes
/// its reference and gives back the one of the tag it had ([`tdb_set_tag`]).
///
/// Parsed: at most `PF_TAG_NAME_SIZE` bytes after the header, maybe none, and nothing about a
/// NUL (`pfkeyv2_parsemessage.c:868-878`). So they are copied over a zeroed name first: a name
/// without a NUL ends where its extension does, where the C reads on (the deviations).
pub(crate) fn import_tag(net: &mut NetWriter<'_>, tdb: &Tdb, h: &Headers<'_>) {
    if let Some(tag) = h.tag() {
        let mut name = [0; PF_TAG_NAME_SIZE];
        let n = tag.len().min(PF_TAG_NAME_SIZE);
        name[..n].copy_from_slice(&tag[..n]);
        tdb_set_tag(net, tdb, pf_tagname2tag(&name, true));
    }
}

/// `export_tag(p, tdb)`: the name of the SA's pf tag, its NUL included; an empty one for a tag
/// that is not on pf's list.
pub(crate) fn export_tag<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let mut name = [0; PF_TAG_NAME_SIZE];
    pf_tag2tagname(tdb.n.get(net).tdb_tag(), &mut name);
    // Every name on the list has its NUL within `PF_TAG_NAME_SIZE`.
    let len = (cstr(&name).len() + 1).min(PF_TAG_NAME_SIZE);
    let tag = SadbXTag {
        sadb_x_tag_taglen: len as u32,
        ..SadbXTag::default()
    };
    put(s, SADB_X_EXT_TAG, &tag, &[&name[..len]])
}

/// `import_tap(tdb, stap)`: the `enc(4)` unit the SA's packets are seen on. Parsed: the exact
/// length (`pfkeyv2_parsemessage.c:879-888`).
pub(crate) fn import_tap(net: &mut NetWriter<'_>, tdb: &Tdb, h: &Headers<'_>) {
    if let Some(t) = h.tap() {
        tdb.n.get_mut(net).tdb_tap = t.sadb_x_tap_unit;
    }
}

/// `export_tap(p, tdb)`: the `enc(4)` unit the SA's packets are seen on.
pub(crate) fn export_tap<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let t = SadbXTap {
        sadb_x_tap_unit: tdb.n.get(net).tdb_tap,
        ..SadbXTap::default()
    };
    put(s, SADB_X_EXT_TAP, &t, &[])
}

/// `import_iface(tdb, siface)`: the `sec(4)` interface the SA belongs to and its direction on
/// it. Parsed: the exact length (`pfkeyv2_parsemessage.c:890-895`); the direction is any byte,
/// as in the C.
pub(crate) fn import_iface(net: &mut NetWriter<'_>, tdb: &Tdb, h: &Headers<'_>) {
    if let Some(i) = h.iface() {
        tdb.lock().set_flags(TDBF_IFACE);
        let n = tdb.n.get_mut(net);
        n.tdb_iface = i.sadb_x_iface_unit;
        n.tdb_iface_dir = i.sadb_x_iface_direction;
    }
}

/// `export_iface(p, tdb)`: the `sec(4)` interface and the direction; the caller asks for
/// `TDBF_IFACE` first (`pfkeyv2.c:958-961`).
pub(crate) fn export_iface<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let n = tdb.n.get(net);
    let i = SadbXIface {
        sadb_x_iface_unit: n.tdb_iface,
        sadb_x_iface_direction: n.tdb_iface_dir,
        ..SadbXIface::default()
    };
    put(s, SADB_X_EXT_IFACE, &i, &[])
}

/// `export_satype(p, tdb)`: the type of an SA bundled with the one a reply is about, as
/// `SADB_X_EXT_SATYPE2`.
pub(crate) fn export_satype<S: ExtSink, W: Witness + ?Sized>(
    s: &mut S,
    net: &W,
    tdb: &Tdb,
) -> Result<(), Errno> {
    let p = SadbProtocol {
        sadb_protocol_proto: tdb.n.get(net).tdb_satype,
        ..SadbProtocol::default()
    };
    put(s, SADB_X_EXT_SATYPE2, &p, &[])
}

/// `export_counter(p, tdb)`: the SA's counters.
pub(crate) fn export_counter<S: ExtSink>(s: &mut S, tdb: &Tdb) -> Result<(), Errno> {
    let c = SadbXCounter {
        sadb_x_counter_ipackets: tdb.counter(TdbCounters::TdbIpackets),
        sadb_x_counter_opackets: tdb.counter(TdbCounters::TdbOpackets),
        sadb_x_counter_ibytes: tdb.counter(TdbCounters::TdbIbytes),
        sadb_x_counter_obytes: tdb.counter(TdbCounters::TdbObytes),
        sadb_x_counter_idrops: tdb.counter(TdbCounters::TdbIdrops),
        sadb_x_counter_odrops: tdb.counter(TdbCounters::TdbOdrops),
        sadb_x_counter_idecompbytes: tdb.counter(TdbCounters::TdbIdecompbytes),
        sadb_x_counter_ouncompbytes: tdb.counter(TdbCounters::TdbOuncompbytes),
        ..SadbXCounter::default()
    };
    put(s, SADB_X_EXT_COUNTER, &c, &[])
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

    use hal::sync::netlock::{NETLOCK, NetHeld};
    use sysdefs::base::types::Pid;
    use sysdefs::net::pfkeyv2::{
        SADB_EXT_KEY_AUTH, SADB_EXT_SA, SADB_EXT_SPIRANGE, SADB_X_EXT_DST2,
        SADB_X_EXT_LIFETIME_LASTUSE, SADB_X_EXT_SA2, SadbSpirange,
    };

    use sysdefs::net::pfkeyv2::{
        PF_KEY_V2, SADB_ADD, SADB_DELETE, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_FLUSH,
        SADB_SATYPE_ESP, SADB_UPDATE, SADB_X_ADDFLOW, SADB_X_SATYPE_TCPSIGNATURE,
    };
    use sysdefs::netinet::in_::IPPROTO_ESP;
    use sysdefs::netinet::ip_ipsp::{IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT};

    use super::super::pfkeyv2_parsemessage::testmsg::{
        Builder, Rng, family_zero_table, layout, message, pod_bytes, repid, valid,
    };
    use super::super::pfkeyv2_parsemessage::{Refusal, pfkeyv2_check};
    use super::*;
    use crate::crypto::xform::{
        auth_hash_chacha20_poly1305, auth_hash_gmac_aes_128, auth_hash_gmac_aes_192,
        auth_hash_gmac_aes_256, auth_hash_hmac_md5_96, auth_hash_hmac_ripemd_160_96,
        auth_hash_hmac_sha1_96, auth_hash_hmac_sha2_256_128, auth_hash_hmac_sha2_384_192,
        auth_hash_hmac_sha2_512_256, comp_algo_deflate, enc_xform_3des, enc_xform_aes,
        enc_xform_aes_ctr, enc_xform_aes_gcm, enc_xform_aes_gmac, enc_xform_aes_xts, enc_xform_blf,
        enc_xform_cast5, enc_xform_chacha20_poly1305, enc_xform_null,
    };
    use crate::net::pf::tag::{pf_tag_test_setup, pf_tag_unref};
    use crate::netinet::ip_ipsp::testipsec::{clock, sa, setup, su};
    use crate::netinet::ip_ipsp::{
        SaKey, TDB_POOL, ipsp_ids_match, tdb_alloc, tdb_test_reset, tdbstat_add,
    };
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

    /// The protocol 0 of an extension is any, as without the extension.
    #[test]
    fn import_flow_of_any_protocol() {
        let (net, mask) = (sin4(0x0a01_0200, 0), sin4(0xffff_ff00, 0));
        let mut mask6 = [0xff; 16];
        mask6[8..].fill(0);
        let (net6, mask6) = (sin6([0x20; 16], 0), sin6(mask6, 0));
        for proto in [None, Some(0)] {
            for (net, mask) in [(&net, &mask), (&net6, &mask6)] {
                let m = flows(
                    SADB_X_ADDFLOW,
                    SADB_SATYPE_ESP,
                    [net, mask, net, mask],
                    proto,
                    Some(IPSP_DIRECTION_OUT),
                );
                let h = pfkeyv2_check(&m, PID).unwrap();
                let f = import_flow(&h).unwrap().unwrap();
                let protos = [f.flow, f.flowmask].map(|e| match e.sen_type() {
                    SENT_IP4 => e.sen_proto(),
                    _ => e.sen_ip6_proto(),
                });
                assert_eq!(protos, [0, 0], "{proto:?}");
            }
        }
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

    /// `f` with the exclusive net lock's writer, as `PF_KEY` runs a conversion.
    fn net<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        let w = NETLOCK.write();
        let held = NetHeld::of(&w).unwrap();
        let r = f(&mut held.writer());
        drop(held);
        r
    }

    /// The two passes of a reply at once: every export must answer both alike.
    struct Both<'b> {
        size: ExtSizer,
        w: ExtWriter<'b>,
    }

    impl ExtSink for Both<'_> {
        fn ext(&mut self, t: u16, fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno> {
            let r = self.w.ext(t, fixed, tail);
            assert_eq!(self.size.ext(t, fixed, tail), r);
            r
        }
    }

    /// The extensions `f` exports, over a buffer that is not zeroed: a byte nobody wrote is
    /// 0xaa, and none is written past the size the sizer said.
    fn written(f: impl FnOnce(&mut Both<'_>)) -> Vec<u8> {
        let mut b = buf(2048);
        b.fill(0xaa);
        let mut both = Both {
            size: ExtSizer::new(),
            w: ExtWriter::new(&mut b).unwrap(),
        };
        f(&mut both);
        let n = both.w.written();
        assert_eq!(both.size.total(), n);
        assert!(b[n..].iter().all(|&x| x == 0xaa), "past the reply's end");
        b[size_of::<SadbMsg>()..n].to_vec()
    }

    /// An extension as the C lays it out: its length in 8-byte units, its type, then `parts`
    /// as they lie in the C's structure, reserved fields and padding included.
    fn c_ext(t: u16, parts: &[&[u8]]) -> Vec<u8> {
        let n = 4 + parts.iter().map(|p| p.len()).sum::<usize>();
        assert_eq!(n % 8, 0, "the C's extensions are whole 8-byte units");
        let mut v = ((n / 8) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&t.to_ne_bytes());
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    }

    /// A `SADB_ADD` message of an ESP SA `sa` with what `f` adds after its destination.
    fn add(sa: &SadbSa, f: impl FnOnce(Builder) -> Builder) -> Vec<u8> {
        let b = Builder::new(SADB_ADD, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, sa, &[])
            .ext(
                SADB_EXT_ADDRESS_DST,
                &SadbAddress::default(),
                &sin4(0x0a00_0002, 0),
            );
        f(b).build()
    }

    /// The SA of a `SADB_ADD` that says nothing.
    fn mature() -> SadbSa {
        SadbSa {
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        }
    }

    /// `f` with a new SA under the net lock; the SA goes back to its pool.
    fn with_sa(f: impl FnOnce(&mut NetWriter<'_>, &Tdb)) {
        let nout = TDB_POOL.nout();
        net(|net| {
            let tdb = sa(net, 0x1234, su(0x0a00_0001), su(0x0a00_0002), IPPROTO_ESP);
            f(net, &tdb);
        });
        assert_eq!(TDB_POOL.nout(), nout, "a test left its SA");
    }

    /// `export_sa`: every transform's algorithm, the state and each flag, against the C's
    /// `struct sadb_sa`.
    #[test]
    fn an_sa_is_exported_as_the_c_lays_it_out() {
        /// `struct sadb_sa` after its header, of an SA of SPI 0x1234 and window 64.
        fn c_sa(t: u16, state: u8, auth: u8, encrypt: u8, flags: u32) -> Vec<u8> {
            c_ext(
                t,
                &[
                    &0x1234u32.to_be_bytes(),
                    &[64, state, auth, encrypt],
                    &flags.to_ne_bytes(),
                ],
            )
        }
        let _t = setup();
        with_sa(|net, tdb| {
            tdb.n.get_mut(net).tdb_wnd = 64;
            let got =
                |net: &NetWriter<'_>, which| written(|s| export_sa(s, net, tdb, which).unwrap());
            // No transform at all, in both slots.
            assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, 0, 0));
            assert_eq!(got(net, SaSlot::Sa2), c_sa(SADB_X_EXT_SA2, 1, 0, 0, 0));

            for (auth, id) in [
                (&auth_hash_hmac_md5_96, 2),
                (&auth_hash_hmac_sha1_96, 3),
                (&auth_hash_hmac_ripemd_160_96, SADB_X_AALG_RIPEMD160HMAC),
                (&auth_hash_hmac_sha2_256_128, SADB_X_AALG_SHA2_256),
                (&auth_hash_hmac_sha2_384_192, SADB_X_AALG_SHA2_384),
                (&auth_hash_hmac_sha2_512_256, SADB_X_AALG_SHA2_512),
                (&auth_hash_gmac_aes_128, SADB_X_AALG_AES128GMAC),
                (&auth_hash_gmac_aes_192, SADB_X_AALG_AES192GMAC),
                (&auth_hash_gmac_aes_256, SADB_X_AALG_AES256GMAC),
                (&auth_hash_chacha20_poly1305, SADB_X_AALG_CHACHA20POLY1305),
            ] {
                tdb.n.get_mut(net).tdb_authalgxform = Some(auth);
                assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, id, 0, 0), "{}", auth.name);
            }
            tdb.n.get_mut(net).tdb_authalgxform = None;

            let ciphers = [
                (&enc_xform_null, 11),
                (&enc_xform_3des, 3),
                (&enc_xform_aes, SADB_X_EALG_AES),
                (&enc_xform_aes_ctr, SADB_X_EALG_AESCTR),
                (&enc_xform_aes_gcm, SADB_X_EALG_AESGCM16),
                (&enc_xform_aes_gmac, SADB_X_EALG_AESGMAC),
                (&enc_xform_cast5, SADB_X_EALG_CAST),
                (&enc_xform_blf, SADB_X_EALG_BLF),
                (&enc_xform_chacha20_poly1305, SADB_X_EALG_CHACHA20POLY1305),
                // softraid's: no PF_KEY number.
                (&enc_xform_aes_xts, 0),
            ];
            for (enc, id) in ciphers {
                tdb.n.get_mut(net).tdb_encalgxform = Some(enc);
                assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, id, 0), "{}", enc.name);
            }

            // IPComp's algorithm: only in an IPComp SA, and a cipher PF_KEY knows wins.
            tdb.n.get_mut(net).tdb_compalgxform = Some(&comp_algo_deflate);
            assert_eq!(
                got(net, SaSlot::Sa),
                c_sa(1, 1, 0, 0, 0),
                "not an IPComp SA"
            );
            tdb.n.get_mut(net).tdb_sproto = IPPROTO_IPCOMP as u8;
            assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, 2, 0), "xts has none");
            tdb.n.get_mut(net).tdb_encalgxform = None;
            assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, 2, 0));
            tdb.n.get_mut(net).tdb_encalgxform = Some(&enc_xform_aes);
            assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, SADB_X_EALG_AES, 0));
            tdb.n.get_mut(net).tdb_encalgxform = None;
            tdb.n.get_mut(net).tdb_compalgxform = None;

            // Each flag alone; the SA's other flags say nothing to a process.
            for (tdbf, saflag) in [
                (TDBF_PFS, 0x001),
                (TDBF_TUNNELING, 0x004),
                (TDBF_UDPENCAP, 0x200),
                (TDBF_ESN, 0x400),
                (
                    !(TDBF_PFS | TDBF_TUNNELING | TDBF_UDPENCAP | TDBF_ESN | TDBF_INVALID),
                    0,
                ),
            ] {
                tdb.lock().set_flags(tdbf);
                assert_eq!(got(net, SaSlot::Sa), c_sa(1, 1, 0, 0, saflag), "{tdbf:#x}");
                tdb.lock().clr_flags(tdbf);
            }
            tdb.lock().set_flags(TDBF_INVALID);
            assert_eq!(got(net, SaSlot::Sa), c_sa(1, 0, 0, 0, 0), "larval");
        });
    }

    /// `import_sa` of a new SA and of an update, and that a mature state clears nothing.
    #[test]
    fn an_sa_is_imported_whole_or_as_an_update() {
        let _t = setup();
        with_sa(|net, tdb| {
            let sa = SadbSa {
                sadb_sa_spi: 0x0102_0304u32.to_be(),
                sadb_sa_replay: 32,
                sadb_sa_state: SADB_SASTATE_MATURE,
                sadb_sa_auth: SADB_X_AALG_SHA2_256,
                sadb_sa_encrypt: SADB_X_EALG_AES,
                // Every bit but tunnel's.
                sadb_sa_flags: !SADB_X_SAFLAGS_TUNNEL,
                ..SadbSa::default()
            };
            let m = add(&sa, |b| b);
            let h = pfkeyv2_check(&m, PID).unwrap();

            // An update: nothing but the state, which is mature.
            import_sa(net, tdb, &h, None);
            assert_eq!(tdb.tdb_flags(), 0);
            assert_eq!(tdb.n.get(net).tdb_spi, 0x1234u32.to_be());
            assert_eq!(tdb.n.get(net).tdb_wnd, 0);

            let mut ii = IpsecInit::default();
            tdb.lock().set_flags(TDBF_INVALID | TDBF_TIMER);
            import_sa(net, tdb, &h, Some(&mut ii));
            assert_eq!(
                (ii.ii_encalg, ii.ii_authalg, ii.ii_compalg),
                (SADB_X_EALG_AES, SADB_X_AALG_SHA2_256, SADB_X_EALG_AES)
            );
            assert!(ii.ii_enckey.is_empty() && ii.ii_authkey.is_empty());
            assert_eq!(tdb.n.get(net).tdb_spi, 0x0102_0304u32.to_be());
            assert_eq!(tdb.n.get(net).tdb_wnd, 32);
            assert_eq!(
                tdb.tdb_flags(),
                TDBF_INVALID | TDBF_TIMER | TDBF_PFS | TDBF_UDPENCAP | TDBF_ESN,
                "the C sets flags and clears none"
            );
            tdb.lock().clr_flags(!0);

            // Each flag alone.
            for (saflag, tdbf) in [
                (SADB_SAFLAGS_PFS, TDBF_PFS),
                (SADB_X_SAFLAGS_TUNNEL, TDBF_TUNNELING),
                (SADB_X_SAFLAGS_UDPENCAP, TDBF_UDPENCAP),
                (SADB_X_SAFLAGS_ESN, TDBF_ESN),
            ] {
                let sa = SadbSa {
                    sadb_sa_flags: saflag,
                    ..mature()
                };
                let m = add(&sa, |b| b);
                let h = pfkeyv2_check(&m, PID).unwrap();
                import_sa(net, tdb, &h, Some(&mut ii));
                assert_eq!(tdb.tdb_flags(), tdbf);
                tdb.lock().clr_flags(!0);
            }

            // A state that is not mature (no SADB_ADD's: the parser refuses it there).
            for state in [0, 2] {
                let sa = SadbSa {
                    sadb_sa_state: state,
                    ..SadbSa::default()
                };
                let m = Builder::new(SADB_DELETE, SADB_SATYPE_ESP, PID)
                    .ext(SADB_EXT_SA, &sa, &[])
                    .ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &sin4(1, 0))
                    .build();
                import_sa(net, tdb, &pfkeyv2_check(&m, PID).unwrap(), None);
                assert_eq!(tdb.tdb_flags(), TDBF_INVALID, "state {state}");
                tdb.lock().clr_flags(!0);
            }

            // Without the extension, nothing.
            let m = Builder::new(SADB_FLUSH, 0, PID).build();
            ii.ii_encalg = 77;
            import_sa(net, tdb, &pfkeyv2_check(&m, PID).unwrap(), Some(&mut ii));
            assert_eq!((tdb.tdb_flags(), ii.ii_encalg), (0, 77));
            assert_eq!(tdb.n.get(net).tdb_wnd, 0);
        });
    }

    /// The lifetimes: each bound with its flag, a bound of 0 clearing it, and what goes back
    /// out, against the C's `struct sadb_lifetime`.
    #[test]
    fn lifetimes_are_imported_and_exported_bound_by_bound() {
        fn c_lifetime(t: u16, l: [u64; 4]) -> Vec<u8> {
            c_ext(
                t,
                &[
                    &(l[0] as u32).to_ne_bytes(),
                    &l[1].to_ne_bytes(),
                    &l[2].to_ne_bytes(),
                    &l[3].to_ne_bytes(),
                ],
            )
        }
        fn lifetime(l: [u64; 4]) -> SadbLifetime {
            SadbLifetime {
                sadb_lifetime_allocations: l[0] as u32,
                sadb_lifetime_bytes: l[1],
                sadb_lifetime_addtime: l[2],
                sadb_lifetime_usetime: l[3],
                ..SadbLifetime::default()
            }
        }
        const HARD: [u32; 4] = [0x8, 0x4, 0x2, 0x20];
        const SOFT: [u32; 4] = [0x200, 0x100, 0x80, 0x400];
        // The largest value of each field: what the process sent is what it gets back.
        const MAX: [u64; 4] = [u32::MAX as u64, u64::MAX, u64::MAX - 1, u64::MAX - 2];
        let _t = setup();
        with_sa(|net, tdb| {
            for (slot, t, flags) in [(LifetimeSlot::Hard, 3, HARD), (LifetimeSlot::Soft, 4, SOFT)] {
                // Every combination of bounds given and not.
                for bits in (0..16u32).chain([15, 0]) {
                    let given = |i: usize| bits & (1 << i) != 0;
                    let want: [u64; 4] =
                        core::array::from_fn(|i| if given(i) { MAX[i] } else { 0 });
                    let m = add(&mature(), |b| b.ext(t, &lifetime(want), &[]));
                    let h = pfkeyv2_check(&m, PID).unwrap();
                    import_lifetime(net, tdb, &h, slot);
                    let set: u32 = (0..4).filter(|&i| given(i)).map(|i| flags[i]).sum();
                    assert_eq!(tdb.tdb_flags(), set, "{slot:?} {bits:#b}");
                    assert_eq!(
                        written(|s| export_lifetime(s, net, tdb, slot).unwrap()),
                        c_lifetime(t, want)
                    );
                }
                // A bound no longer checked (a soft timer that fired) is not exported.
                let m = add(&mature(), |b| b.ext(t, &lifetime([1, 2, 3, 4]), &[]));
                import_lifetime(net, tdb, &pfkeyv2_check(&m, PID).unwrap(), slot);
                tdb.lock().clr_flags(flags[2]);
                assert_eq!(
                    written(|s| export_lifetime(s, net, tdb, slot).unwrap()),
                    c_lifetime(t, [1, 2, 0, 4])
                );
                tdb.lock().clr_flags(!0);
            }
            let n = tdb.n.get(net);
            assert_eq!(
                (n.tdb_exp_bytes, n.tdb_exp_timeout, n.tdb_exp_first_use),
                (2, 3, 4)
            );
            assert_eq!(
                (n.tdb_soft_bytes, n.tdb_soft_timeout, n.tdb_soft_first_use),
                (2, 3, 4)
            );
            assert_eq!((n.tdb_exp_allocations, n.tdb_soft_allocations), (1, 1));

            // The current one is the SA's counters and times, with no flag.
            let m = add(&mature(), |b| b.ext(2, &lifetime([5, 6, 7, 8]), &[]));
            import_lifetime(
                net,
                tdb,
                &pfkeyv2_check(&m, PID).unwrap(),
                LifetimeSlot::Current,
            );
            assert_eq!(tdb.tdb_flags(), 0);
            assert_eq!(tdb.tdb_cur_allocations.load(Ordering::Relaxed), 5);
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 6);
            assert_eq!(tdb.n.get(net).tdb_established, 7);
            assert_eq!(tdb.tdb_first_use.load(Ordering::Relaxed), 8);
            assert_eq!(
                written(|s| export_lifetime(s, net, tdb, LifetimeSlot::Current).unwrap()),
                c_lifetime(2, [5, 6, 7, 8])
            );

            // The last use: the one time, the counters left out.
            tdb.tdb_last_used.store(9, Ordering::Relaxed);
            assert_eq!(
                written(|s| export_lifetime(s, net, tdb, LifetimeSlot::LastUse).unwrap()),
                c_lifetime(SADB_X_EXT_LIFETIME_LASTUSE, [0, 0, 0, 9])
            );

            // A slot the message has not: nothing.
            import_lifetime(
                net,
                tdb,
                &pfkeyv2_check(&m, PID).unwrap(),
                LifetimeSlot::Hard,
            );
            assert_eq!(tdb.n.get(net).tdb_exp_bytes, 2);
        });
    }

    /// The identities: which one is the local one, the pair shared by value, what makes none,
    /// and their bytes back out on the side they came from.
    #[test]
    fn identities_are_imported_as_a_pair_and_exported_on_their_side() {
        let c_ident =
            |t: u16, ty: u16, tail: &[u8]| c_ext(t, &[&ty.to_ne_bytes(), &[0; 2], &[0; 8], tail]);
        let ident = |ty: u16| SadbIdent {
            sadb_ident_type: ty,
            // The process's number for it, which the kernel does not keep.
            sadb_ident_id: 0xdead_beef,
            ..SadbIdent::default()
        };
        let _t = setup();
        let types = [(1, 1), (2, 2), (3, 3), (4, 4)];
        for (ty, id_type) in types {
            let m = add(&mature(), |b| {
                b.ext(10, &ident(ty), b"left.example\0").ext(
                    11,
                    &ident(SADB_IDENTTYPE_FQDN),
                    b"right\0",
                )
            });
            let h = pfkeyv2_check(&m, PID).unwrap();
            let ids = import_identities(&h, false).unwrap();
            assert_eq!(ids.id_local().id_type(), id_type);
            assert_eq!(ids.id_local().data(), b"left.example\0\0\0\0");
            assert_eq!(ids.id_remote().id_type(), IPSP_IDENTITY_FQDN);
            assert_eq!(ids.id_remote().data(), b"right\0\0\0");

            // Again: the same pair; swapped: the other pair.
            assert!(ipsp_ids_match(&ids, &import_identities(&h, false).unwrap()));
            let swapped = import_identities(&h, true).unwrap();
            assert!(!ipsp_ids_match(&ids, &swapped));
            assert_eq!(swapped.id_local().data(), b"right\0\0\0");

            // An SA of either direction exports what its message said.
            let mut want = c_ident(10, ty, b"left.example\0\0\0\0");
            want.extend(c_ident(11, 2, b"right\0\0\0"));
            assert_eq!(
                written(|s| export_identities(s, &ids, false).unwrap()),
                want
            );
            assert_eq!(
                written(|s| export_identities(s, &swapped, true).unwrap()),
                want
            );
            let mut other = c_ident(10, 2, b"right\0\0\0");
            other.extend(c_ident(11, ty, b"left.example\0\0\0\0"));
            assert_eq!(
                written(|s| export_identities(s, &ids, true).unwrap()),
                other
            );
        }

        // Two of no bytes are a pair too; one missing, or of type 0, is none.
        let pair = |a: Option<u16>, b: Option<u16>| {
            let m = add(&mature(), |mut m| {
                if let Some(ty) = a {
                    m = m.ext(10, &ident(ty), &[]);
                }
                if let Some(ty) = b {
                    m = m.ext(11, &ident(ty), &[]);
                }
                m
            });
            let h = pfkeyv2_check(&m, PID).unwrap();
            import_identities(&h, false)
        };
        let empty = pair(Some(1), Some(1)).unwrap();
        assert!(empty.id_local().data().is_empty());
        let mut want = c_ident(10, 1, &[]);
        want.extend(c_ident(11, 1, &[]));
        assert_eq!(
            written(|s| export_identities(s, &empty, false).unwrap()),
            want
        );
        for (a, b) in [
            (None, None),
            (Some(1), None),
            (None, Some(1)),
            (Some(0), Some(1)),
            (Some(1), Some(0)),
        ] {
            assert!(pair(a, b).is_none(), "{a:?} {b:?}");
        }
        drop(empty);
        // The collector's timeout for the unused pairs is this test's.
        tdb_test_reset();
    }

    /// What an export hands the sink: where the pieces lie.
    struct Probe(Vec<(u16, Vec<(*const u8, usize)>)>);

    impl ExtSink for Probe {
        fn ext(&mut self, t: u16, _fixed: &[u8], tail: &[&[u8]]) -> Result<(), Errno> {
            self.0
                .push((t, tail.iter().map(|p| (p.as_ptr(), p.len())).collect()));
            Ok(())
        }
    }

    /// The keys: lent from the message on the way in, from the SA on the way out, with the
    /// C's bit count and zeros for padding; never more bytes than the extension has.
    #[test]
    fn keys_are_lent_both_ways() {
        let c_key =
            |t: u16, bits: u16, tail: &[u8]| c_ext(t, &[&bits.to_ne_bytes(), &[0; 2], tail]);
        let secret = |n: usize| (0..n).map(|i| 0x80 | i as u8).collect::<Vec<u8>>();
        let _t = setup();
        with_sa(|net, tdb| {
            // Bits, the bytes of key they are, and the bytes the extension has for them.
            for (bits, n, len) in [
                (1u16, 0, 8),
                (8, 1, 8),
                (63, 7, 8),
                (64, 8, 8),
                (65, 8, 16),
                (160, 20, 24),
                (256, 32, 32),
                (2048, 256, 256),
            ] {
                let bytes = secret(len);
                let hdr = SadbKey {
                    sadb_key_bits: bits,
                    ..SadbKey::default()
                };
                let m = add(&mature(), |b| {
                    b.ext(8, &hdr, &bytes).ext(9, &hdr, &bytes[..])
                });
                let h = pfkeyv2_check(&m, PID).unwrap();
                let mut ii = IpsecInit::default();
                import_key(&mut ii, &h, KeySlot::Auth);
                assert!(ii.ii_enckey.is_empty());
                import_key(&mut ii, &h, KeySlot::Encrypt);
                for (key, slot) in [
                    (ii.ii_authkey, KeySlot::Auth),
                    (ii.ii_enckey, KeySlot::Encrypt),
                ] {
                    assert_eq!(key, &bytes[..n], "{bits} bits");
                    assert_eq!(
                        key.as_ptr(),
                        h.raw(slot as u16).unwrap()[8..].as_ptr(),
                        "the message's own bytes"
                    );
                }

                // The SA's copy is the transform's to make; here it is made by hand.
                let k = tdb.n.get_mut(net);
                k.tdb_amxkey = SaKey::new(ii.ii_authkey, M_WAITOK);
                k.tdb_emxkey = SaKey::new(ii.ii_enckey, M_WAITOK);
                let mut tail = bytes[..n].to_vec();
                tail.resize(padup(n), 0);
                for slot in [KeySlot::Auth, KeySlot::Encrypt] {
                    assert_eq!(
                        written(|s| export_key(s, net, tdb, slot).unwrap()),
                        c_key(slot as u16, n as u16 * 8, &tail)
                    );
                }
                let mut p = Probe(Vec::new());
                export_key(&mut p, net, tdb, KeySlot::Encrypt).unwrap();
                let own = tdb.n.get(net).tdb_emxkey.as_ref().unwrap();
                assert_eq!(p.0, [(9, alloc::vec![(own.as_ptr(), n)])], "no copy");
            }

            // No key: none imported, and the C's empty extension.
            let m = add(&mature(), |b| b);
            let h = pfkeyv2_check(&m, PID).unwrap();
            let mut ii = IpsecInit {
                ii_enckey: b"kept",
                ..IpsecInit::default()
            };
            import_key(&mut ii, &h, KeySlot::Encrypt);
            assert_eq!(ii.ii_enckey, b"kept");
            tdb.n.get_mut(net).tdb_emxkey = None;
            assert_eq!(
                written(|s| export_key(s, net, tdb, KeySlot::Encrypt).unwrap()),
                c_key(9, 0, &[])
            );
        });
    }

    /// The extensions of one fixed structure: the port, the routing domains, the interfaces,
    /// the replay counter, the MTU, the SA type and the counters.
    #[test]
    fn the_fixed_extensions_go_in_and_come_out() {
        let _t = setup();
        with_sa(|net, tdb| {
            let m = add(&mature(), |b| {
                b.ext(
                    SADB_X_EXT_UDPENCAP,
                    &SadbXUdpencap {
                        sadb_x_udpencap_port: 4500u16.to_be(),
                        sadb_x_udpencap_reserved: 0xffff,
                        ..SadbXUdpencap::default()
                    },
                    &[],
                )
                .ext(
                    SADB_X_EXT_RDOMAIN,
                    &SadbXRdomain {
                        sadb_x_rdomain_dom1: 3,
                        sadb_x_rdomain_dom2: 255,
                        ..SadbXRdomain::default()
                    },
                    &[],
                )
                .ext(
                    SADB_X_EXT_TAP,
                    &SadbXTap {
                        sadb_x_tap_unit: 0x0a0b_0c0d,
                        ..SadbXTap::default()
                    },
                    &[],
                )
                .ext(
                    SADB_X_EXT_IFACE,
                    &SadbXIface {
                        sadb_x_iface_unit: 0x0102_0304,
                        sadb_x_iface_direction: 2,
                        sadb_x_iface_reserved: [0xee; 7],
                        ..SadbXIface::default()
                    },
                    &[],
                )
            });
            let h = pfkeyv2_check(&m, PID).unwrap();
            import_udpencap(net, tdb, &h);
            import_rdomain(net, tdb, &h);
            import_tap(net, tdb, &h);
            assert_eq!(tdb.tdb_flags(), 0);
            import_iface(net, tdb, &h);
            assert_eq!(tdb.tdb_flags(), TDBF_IFACE);

            // What the process left in a reserved field is not kept, and the first routing
            // domain is the SA's own.
            assert_eq!(
                written(|s| export_udpencap(s, net, tdb).unwrap()),
                c_ext(SADB_X_EXT_UDPENCAP, &[&4500u16.to_be_bytes(), &[0; 2]])
            );
            assert_eq!(
                written(|s| export_rdomain(s, net, tdb).unwrap()),
                c_ext(
                    SADB_X_EXT_RDOMAIN,
                    &[&0u16.to_ne_bytes(), &255u16.to_ne_bytes()]
                )
            );
            assert_eq!(
                written(|s| export_tap(s, net, tdb).unwrap()),
                c_ext(SADB_X_EXT_TAP, &[&0x0a0b_0c0du32.to_ne_bytes()])
            );
            assert_eq!(
                written(|s| export_iface(s, net, tdb).unwrap()),
                c_ext(
                    SADB_X_EXT_IFACE,
                    &[&0x0102_0304u32.to_ne_bytes(), &[2], &[0; 7]]
                )
            );

            // Absent, each leaves the SA as it was.
            let none = Builder::new(SADB_FLUSH, 0, PID).build();
            let none = pfkeyv2_check(&none, PID).unwrap();
            tdb.lock().clr_flags(TDBF_IFACE);
            import_udpencap(net, tdb, &none);
            import_rdomain(net, tdb, &none);
            import_tap(net, tdb, &none);
            import_iface(net, tdb, &none);
            import_tag(net, tdb, &none);
            assert_eq!(tdb.tdb_flags(), 0);
            let n = tdb.n.get(net);
            assert_eq!(
                (n.tdb_udpencap_port, n.tdb_rdomain_post, n.tdb_tap),
                (4500u16.to_be(), 255, 0x0a0b_0c0d)
            );
            assert_eq!((n.tdb_iface, n.tdb_iface_dir), (0x0102_0304, 2));

            tdb.lock().tdb_rpl = u64::MAX - 5;
            assert_eq!(
                written(|s| export_replay(s, tdb).unwrap()),
                c_ext(SADB_X_EXT_REPLAY, &[&[0; 4], &(u64::MAX - 5).to_ne_bytes()])
            );
            tdb.tdb_mtu.store(1400, Ordering::Relaxed);
            assert_eq!(
                written(|s| export_mtu(s, tdb).unwrap()),
                c_ext(SADB_X_EXT_MTU, &[&1400u32.to_ne_bytes()])
            );
            tdb.n.get_mut(net).tdb_satype = SADB_SATYPE_ESP;
            assert_eq!(
                written(|s| export_satype(s, net, tdb).unwrap()),
                c_ext(SADB_X_EXT_SATYPE2, &[&[SADB_SATYPE_ESP, 0, 0, 0]])
            );

            // The counters in the order of `struct sadb_x_counter`, not of `tdb_counters`.
            for (i, c) in [
                TdbCounters::TdbIpackets,
                TdbCounters::TdbOpackets,
                TdbCounters::TdbIbytes,
                TdbCounters::TdbObytes,
                TdbCounters::TdbIdrops,
                TdbCounters::TdbOdrops,
                TdbCounters::TdbIdecompbytes,
                TdbCounters::TdbOuncompbytes,
            ]
            .into_iter()
            .enumerate()
            {
                tdbstat_add(tdb, c, 100 + i as u64);
            }
            let mut c = alloc::vec![0; 4];
            for v in 100..108u64 {
                c.extend_from_slice(&v.to_ne_bytes());
            }
            assert_eq!(
                written(|s| export_counter(s, tdb).unwrap()),
                c_ext(SADB_X_EXT_COUNTER, &[&c])
            );
        });
    }

    /// A tag's name of every length the parser accepts, with and without a NUL: it ends where
    /// its extension does (OPENBSD_BUGS row 631), the next extension is not read, and the one
    /// longer than pf keeps loses its last byte, as pf's `strlcpy` does.
    #[test]
    fn a_tag_name_ends_with_its_extension() {
        let tag_hdr = SadbXTag {
            // What the process says of the length is not read.
            sadb_x_tag_taglen: 0xffff_ffff,
            ..SadbXTag::default()
        };
        // The extension after the tag: every byte of it would be a letter of the name.
        let next = SadbXTap {
            sadb_x_tap_unit: 0x4141_4141,
            ..SadbXTap::default()
        };
        let message = |name: &[u8]| {
            add(&mature(), |b| {
                b.ext(SADB_X_EXT_TAG, &tag_hdr, name)
                    .ext(SADB_X_EXT_TAP, &next, &[])
            })
        };
        let c_tag = |name: &[u8]| {
            let mut tail = name.to_vec();
            tail.push(0);
            let taglen = tail.len() as u32;
            tail.resize(padup(tail.len()), 0);
            c_ext(SADB_X_EXT_TAG, &[&taglen.to_ne_bytes(), &tail])
        };
        clock();
        let _tags = pf_tag_test_setup();
        let _t = setup();
        with_sa(|net, tdb| {
            for n in (0..=PF_TAG_NAME_SIZE).step_by(8) {
                let full = alloc::vec![b'a'; n];
                let m = message(&full);
                let h = pfkeyv2_check(&m, PID).unwrap();
                assert_eq!(h.tag(), Some(&full[..]), "accepted as the C accepts it");
                import_tag(net, tdb, &h);
                assert_ne!(tdb.n.get(net).tdb_tag(), 0);
                assert_eq!(
                    written(|s| export_tag(s, net, tdb).unwrap()),
                    c_tag(&full[..n.min(PF_TAG_NAME_SIZE - 1)]),
                    "{n} bytes, no NUL"
                );
            }
            // With a NUL: the name before it, whatever lies after it.
            let m = message(b"web\0junk");
            import_tag(net, tdb, &pfkeyv2_check(&m, PID).unwrap());
            assert_eq!(written(|s| export_tag(s, net, tdb).unwrap()), c_tag(b"web"));
            // The same name is the same tag, for a rule too; another name, another tag, and
            // the SA's reference to the first is given back.
            let mut web = [0; PF_TAG_NAME_SIZE];
            web[..3].copy_from_slice(b"web");
            let id = tdb.n.get(net).tdb_tag();
            assert_eq!(pf_tagname2tag(&web, false), id);
            let m = message(b"mail");
            import_tag(net, tdb, &pfkeyv2_check(&m, PID).unwrap());
            pf_tag_unref(id);
            assert_eq!(pf_tagname2tag(&web, false), 0, "nobody holds it");

            // Eight bytes and no NUL are the name a rule says (`tagged exactly8`).
            let mut rule = [0; PF_TAG_NAME_SIZE];
            rule[..8].copy_from_slice(b"exactly8");
            let id = pf_tagname2tag(&rule, true);
            let m = message(b"exactly8");
            import_tag(net, tdb, &pfkeyv2_check(&m, PID).unwrap());
            assert_eq!(tdb.n.get(net).tdb_tag(), id);
            pf_tag_unref(id);

            // A tag that is not pf's any more has no name.
            tdb_set_tag(net, tdb, 0);
            assert_eq!(written(|s| export_tag(s, net, tdb).unwrap()), c_tag(b""));
        });
    }

    /// An SA with everything `pfkeyv2_get` may export.
    fn full_sa(net: &mut NetWriter<'_>, tdb: &Tdb) {
        tdb.lock().tdb_rpl = 0x1111_2222_3333;
        tdb.lock()
            .set_flags(TDBF_IFACE | TDBF_TUNNELING | TDBF_SOFT_BYTES | TDBF_TIMER);
        tdb.tdb_last_used.store(1_700_000_001, Ordering::Relaxed);
        tdb.tdb_mtu.store(1280, Ordering::Relaxed);
        tdbstat_add(tdb, TdbCounters::TdbOdrops, 9);
        let n = tdb.n.get_mut(net);
        n.tdb_wnd = 64;
        n.tdb_soft_bytes = 1 << 40;
        n.tdb_exp_timeout = 3600;
        n.tdb_authalgxform = Some(&auth_hash_hmac_sha2_256_128);
        n.tdb_encalgxform = Some(&enc_xform_aes);
        n.tdb_amxkey = SaKey::new(&[0x61; 32], M_WAITOK);
        n.tdb_emxkey = SaKey::new(&[0x62; 20], M_WAITOK);
        n.tdb_udpencap_port = 4500u16.to_be();
        n.tdb_rdomain_post = 1;
        n.tdb_tap = 7;
        n.tdb_iface = 8;
        n.tdb_iface_dir = 1;
        n.tdb_satype = SADB_SATYPE_ESP;
    }

    /// The exports of `pfkeyv2_get` in the C's order, `ids` and a tag included.
    fn export_all<S: ExtSink>(
        s: &mut S,
        net: &NetWriter<'_>,
        tdb: &Tdb,
        ids: &IpsecIds,
    ) -> Result<(), Errno> {
        let n = tdb.n.get(net);
        export_sa(s, net, tdb, SaSlot::Sa)?;
        for l in [
            LifetimeSlot::Current,
            LifetimeSlot::Soft,
            LifetimeSlot::Hard,
            LifetimeSlot::LastUse,
        ] {
            export_lifetime(s, net, tdb, l)?;
        }
        export_address(s, SADB_EXT_ADDRESS_SRC, &n.tdb_src)?;
        export_address(s, SADB_EXT_ADDRESS_DST, &n.tdb_dst)?;
        export_identities(s, ids, false)?;
        export_key(s, net, tdb, KeySlot::Auth)?;
        export_key(s, net, tdb, KeySlot::Encrypt)?;
        export_sa(s, net, tdb, SaSlot::Sa2)?;
        export_address(s, SADB_X_EXT_DST2, &n.tdb_dst)?;
        export_satype(s, net, tdb)?;
        export_udpencap(s, net, tdb)?;
        export_replay(s, tdb)?;
        export_mtu(s, tdb)?;
        export_rdomain(s, net, tdb)?;
        export_tag(s, net, tdb)?;
        export_tap(s, net, tdb)?;
        export_iface(s, net, tdb)?;
        export_counter(s, tdb)
    }

    /// A whole reply: the two passes agree, a buffer cut anywhere refuses the extension that
    /// does not fit and writes nothing past its end, and the table of what was written reads
    /// back what the SA holds.
    #[test]
    fn a_whole_sa_fits_the_buffer_its_size_made_and_no_less() {
        clock();
        let _tags = pf_tag_test_setup();
        let _t = setup();
        let id = |s: &[u8]| IpsecId::new(IPSP_IDENTITY_FQDN, s, M_WAITOK).unwrap();
        let ids = ipsp_ids_insert(
            IpsecIdsNew {
                id_local: id(b"a.example\0\0\0\0\0\0\0"),
                id_remote: id(b"b\0\0\0\0\0\0\0"),
            },
            M_WAITOK,
        )
        .unwrap();
        with_sa(|net, tdb| {
            full_sa(net, tdb);
            let mut name = [0; PF_TAG_NAME_SIZE];
            name[..5].copy_from_slice(b"ipsec");
            tdb_set_tag(net, tdb, pf_tagname2tag(&name, true));

            let mut size = ExtSizer::new();
            export_all(&mut size, net, tdb, &ids).unwrap();
            let total = size.total();
            let whole = written(|s| export_all(s, net, tdb, &ids).unwrap());
            assert_eq!(whole.len() + size_of::<SadbMsg>(), total);

            // Every shorter buffer, over a byte pattern that watches its end.
            let mut b = buf(total);
            for cut in size_of::<SadbMsg>()..total {
                b.fill(0xaa);
                let (short, rest) = b.split_at_mut(cut);
                let mut w = writer_over(short);
                assert_eq!(
                    export_all(&mut w, net, tdb, &ids),
                    Err(Errno::ENOBUFS),
                    "{cut} of {total}"
                );
                let n = w.written();
                assert!(rest.iter().all(|&x| x == 0xaa));
                assert_eq!(b[16..n], whole[..n - 16], "what fits is the reply's start");
                assert!(
                    b[n..].iter().all(|&x| x == 0xaa),
                    "nothing of what does not"
                );
            }

            let mut w = ExtWriter::new(&mut b).unwrap();
            export_all(&mut w, net, tdb, &ids).unwrap();
            let h = w.finish(&SadbMsg::default());
            assert_eq!(h.bytes().len(), total);
            assert_eq!(h.bytes()[16..], whole[..]);
            assert_eq!(h.key(KeySlot::Encrypt).unwrap().bits(), 160);
            assert_eq!(h.key(KeySlot::Encrypt).unwrap().bytes()[20..], [0; 4]);
            assert_eq!(
                h.sa(SaSlot::Sa2),
                h.sa(SaSlot::Sa).map(|sa| SadbSa {
                    sadb_sa_exttype: SADB_X_EXT_SA2,
                    ..sa
                })
            );
            assert_eq!(h.counter().unwrap().sadb_x_counter_odrops, 9);
            assert_eq!(h.replay().unwrap().sadb_x_replay_count, 0x1111_2222_3333);
            // An SA made from the reply's own table is the SA the reply is about.
            let again = tdb_alloc(0);
            let mut ii = IpsecInit::default();
            import_sa(net, &again, &h, Some(&mut ii));
            for l in [
                LifetimeSlot::Current,
                LifetimeSlot::Soft,
                LifetimeSlot::Hard,
            ] {
                import_lifetime(net, &again, &h, l);
            }
            import_key(&mut ii, &h, KeySlot::Auth);
            import_key(&mut ii, &h, KeySlot::Encrypt);
            import_udpencap(net, &again, &h);
            import_rdomain(net, &again, &h);
            import_tag(net, &again, &h);
            import_tap(net, &again, &h);
            import_iface(net, &again, &h);
            assert!(ipsp_ids_match(&ids, &import_identities(&h, false).unwrap()));
            assert_eq!(
                (ii.ii_authkey, ii.ii_enckey),
                (&[0x61; 32][..], &[0x62; 20][..])
            );
            assert_eq!(again.tdb_flags(), tdb.tdb_flags());
            assert_eq!(again.n.get(net).tdb_tag(), tdb.n.get(net).tdb_tag());
            let n = again.n.get_mut(net);
            let addr = |slot| h.address(slot).unwrap();
            import_address(&mut n.tdb_src, &addr(AddrSlot::Src));
            import_address(&mut n.tdb_dst, &addr(AddrSlot::Dst));
            n.tdb_satype = h
                .protocol(ProtocolSlot::Satype2)
                .unwrap()
                .sadb_protocol_proto;
            n.tdb_authalgxform = Some(&auth_hash_hmac_sha2_256_128);
            n.tdb_encalgxform = Some(&enc_xform_aes);
            n.tdb_amxkey = SaKey::new(ii.ii_authkey, M_WAITOK);
            n.tdb_emxkey = SaKey::new(ii.ii_enckey, M_WAITOK);
            again.lock().tdb_rpl = 0x1111_2222_3333;
            again.tdb_last_used.store(1_700_000_001, Ordering::Relaxed);
            again.tdb_mtu.store(1280, Ordering::Relaxed);
            tdbstat_add(&again, TdbCounters::TdbOdrops, 9);
            assert_eq!(
                written(|s| export_all(s, net, &again, &ids).unwrap()),
                whole
            );
        });
        drop(ids);
        tdb_test_reset();
    }

    /// An SA's addresses: every family-0 address the parser accepts goes in and out within the
    /// union, and a longer one is no message (OPENBSD_BUGS row 490).
    #[test]
    fn an_sa_s_address_never_leaves_its_union() {
        let _t = setup();
        with_sa(|net, tdb| {
            let mut refused = 0;
            for c in family_zero_table() {
                let mut m = c.msg;
                repid(&mut m, PID);
                let what = std::format!("type {} slot {} sa_len {}", c.ty, c.slot, c.sa_len);
                let h = match pfkeyv2_check(&m, PID) {
                    Ok(h) => h,
                    Err(e) => {
                        assert!(!c.accepted && e == Refusal::FamilyZeroSaLen, "{what}");
                        refused += 1;
                        continue;
                    }
                };
                assert!(c.accepted, "{what}");
                let slot = match c.slot {
                    SADB_EXT_ADDRESS_SRC => AddrSlot::Src,
                    SADB_EXT_ADDRESS_DST => AddrSlot::Dst,
                    _ => continue,
                };
                let a = h.address(slot).unwrap();
                let n = tdb.n.get_mut(net);
                n.tdb_src = SockaddrUnion::new();
                n.tdb_dst = su(0x0a00_0002);
                import_address(&mut n.tdb_src, &a);
                assert_eq!(usize::from(n.tdb_src.sa_len()), a.sa_len().into(), "{what}");
                assert_eq!(n.tdb_dst, su(0x0a00_0002), "{what}");
                let sa_len = usize::from(c.sa_len);
                let mut tail = a.sockaddr()[..sa_len].to_vec();
                tail.resize(padup(sa_len), 0);
                assert_eq!(
                    written(|s| export_address(s, c.slot, &tdb.n.get(net).tdb_src).unwrap()),
                    c_ext(c.slot, &[&[0; 4], &tail]),
                    "{what}"
                );
            }
            assert!(refused > 0);
        });
    }

    /// Whatever message the parser lets through, every import stays within the extension it
    /// reads: what it takes is compared with the message's bytes at the place the parser's
    /// table says, and what the message has not leaves the SA alone.
    #[test]
    fn no_import_of_a_random_message_reads_outside_its_extension() {
        /// Bytes `off..off + N` of extension `e`.
        fn at<const N: usize>(e: &[u8], off: usize) -> [u8; N] {
            e[off..off + N].try_into().unwrap()
        }
        clock();
        let _tags = pf_tag_test_setup();
        let _t = setup();
        let mut accepted = 0;
        let mut seen = 0;
        for seed in [63, 0x6b3, 20_261_222] {
            let mut r = Rng(seed);
            with_sa(|net, tdb| {
                for i in 0..1_500 {
                    let m = message(&mut r, PID);
                    let Ok(h) = pfkeyv2_check(&m, PID) else {
                        continue;
                    };
                    accepted += 1;
                    seen |= h.seen();
                    let what = std::format!("seed {seed} message {i}");
                    let raw = |t: u16| {
                        layout(&h)
                            .into_iter()
                            .find(|l| l.0 == t)
                            .map(|(_, off, len)| &m[off..off + len])
                    };

                    tdb.lock().clr_flags(!0);
                    let mut ii = IpsecInit::default();
                    import_sa(net, tdb, &h, Some(&mut ii));
                    if let Some(e) = raw(SADB_EXT_SA) {
                        assert_eq!(e.len(), 16);
                        let n = tdb.n.get(net);
                        assert_eq!(n.tdb_spi, u32::from_ne_bytes(at(e, 4)), "{what}");
                        assert_eq!(
                            [n.tdb_wnd, ii.ii_authalg, ii.ii_encalg],
                            [e[8], e[10], e[11]]
                        );
                        assert_eq!(tdb.has_flags(TDBF_INVALID), e[9] != 1, "{what}");
                    } else {
                        assert_eq!((tdb.tdb_flags(), ii.ii_encalg), (0, 0), "{what}");
                    }

                    for (slot, t) in [(KeySlot::Auth, 8), (KeySlot::Encrypt, 9)] {
                        import_key(&mut ii, &h, slot);
                        let key = match slot {
                            KeySlot::Auth => ii.ii_authkey,
                            KeySlot::Encrypt => ii.ii_enckey,
                        };
                        let want = raw(t).map_or(&[][..], |e| {
                            let bits = u16::from_ne_bytes(at(e, 4));
                            &e[8..8 + usize::from(bits / 8)]
                        });
                        assert_eq!(key.as_ptr_range(), want.as_ptr_range(), "{what}");
                    }

                    let ids = import_identities(&h, r.one_in(2));
                    let known = |t| raw(t).is_some_and(|e| at::<2>(e, 4) != [0, 0]);
                    assert_eq!(ids.is_some(), known(10) && known(11), "{what}");
                    if let Some(ids) = ids {
                        let pair = [ids.id_local().data(), ids.id_remote().data()];
                        let sent = [&raw(10).unwrap()[16..], &raw(11).unwrap()[16..]];
                        assert!(pair == sent || pair == [sent[1], sent[0]], "{what}");
                    }

                    for (slot, t) in [
                        (LifetimeSlot::Current, 2),
                        (LifetimeSlot::Hard, 3),
                        (LifetimeSlot::Soft, 4),
                    ] {
                        import_lifetime(net, tdb, &h, slot);
                        if let Some(e) = raw(t) {
                            // Every bound the generator writes is not 0 but for a mutation's:
                            // a 0 is exported as 0 all the same.
                            assert_eq!(
                                written(|s| export_lifetime(s, net, tdb, slot).unwrap()),
                                e,
                                "{what}"
                            );
                        }
                    }

                    import_tag(net, tdb, &h);
                    if let Some(e) = raw(SADB_X_EXT_TAG) {
                        let name = cstr(&e[8..]);
                        let name = &name[..name.len().min(PF_TAG_NAME_SIZE - 1)];
                        let out = written(|s| export_tag(s, net, tdb).unwrap());
                        assert_eq!(cstr(&out[8..]), name, "{what}");
                    }

                    import_udpencap(net, tdb, &h);
                    import_rdomain(net, tdb, &h);
                    import_tap(net, tdb, &h);
                    import_iface(net, tdb, &h);
                    let n = tdb.n.get(net);
                    if let Some(e) = raw(SADB_X_EXT_UDPENCAP) {
                        assert_eq!(n.tdb_udpencap_port.to_ne_bytes(), at(e, 4), "{what}");
                    }
                    if let Some(e) = raw(SADB_X_EXT_RDOMAIN) {
                        let dom2 = u16::from_ne_bytes(at(e, 6));
                        assert_eq!(n.tdb_rdomain_post, u32::from(dom2), "{what}");
                    }
                    if let Some(e) = raw(SADB_X_EXT_TAP) {
                        assert_eq!(n.tdb_tap.to_ne_bytes(), at(e, 4), "{what}");
                    }
                    assert_eq!(
                        tdb.has_flags(TDBF_IFACE),
                        raw(SADB_X_EXT_IFACE).is_some(),
                        "{what}"
                    );
                    if let Some(e) = raw(SADB_X_EXT_IFACE) {
                        assert_eq!(n.tdb_iface.to_ne_bytes(), at(e, 4), "{what}");
                        assert_eq!(n.tdb_iface_dir, e[8], "{what}");
                    }
                }
            });
        }
        // The run saw every extension an SA imports, not only their absence.
        for t in [
            SADB_EXT_SA,
            SADB_EXT_KEY_AUTH,
            9,
            10,
            11,
            2,
            3,
            4,
            SADB_X_EXT_TAG,
            SADB_X_EXT_UDPENCAP,
            SADB_X_EXT_RDOMAIN,
            SADB_X_EXT_TAP,
            SADB_X_EXT_IFACE,
        ] {
            assert!(seen & bit(t) != 0, "type {t} never seen");
        }
        assert!(accepted > 500, "{accepted} accepted");
        tdb_test_reset();
    }

    /// An address of `sa_len` 0 is an extension of its header alone: no family byte is stored
    /// past it, onto whatever follows (OPENBSD_BUGS row 495).
    #[test]
    fn an_address_of_no_length_writes_nothing_past_its_header() {
        let mut none = SockaddrUnion::new();
        none.set_sa_family(AF_INET);
        let mut b = buf(64);
        let mut w = ExtWriter::new(&mut b).unwrap();
        export_address(&mut w, SADB_EXT_ADDRESS_DST, &none).unwrap();
        let h = w.finish(&SadbMsg::default());
        assert_eq!(h.raw(SADB_EXT_ADDRESS_DST).unwrap().len(), 8);
    }
}
/* </TESTS> */

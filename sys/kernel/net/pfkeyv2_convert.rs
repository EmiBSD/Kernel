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

use core::ops::{Deref, DerefMut};

use hal::mem::explicit_bzero;
use hal::mem::malloc::MArray;
use hal::mem::pod;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::net::pfkeyv2::{SADB_EXT_MAX, SadbExt, SadbMsg};

use super::pfkeyv2_parsemessage::{Headers, PFKEYV2_MSG_MAXBYTES, Span, padup};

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
    ext: [Span; SADB_EXT_MAX + 1],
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
        let mut ext = [Span::NONE; SADB_EXT_MAX + 1];
        ext[0] = Span::new(0, size_of::<SadbMsg>());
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
        self.ext[usize::from(t)] = Span::new(self.off, n);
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

    use super::super::pfkeyv2_parsemessage::pfkeyv2_check;
    use super::super::pfkeyv2_parsemessage::testmsg::{Rng, layout, valid};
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
        let mut ext = [Span::NONE; SADB_EXT_MAX + 1];
        ext[0] = Span::new(0, size_of::<SadbMsg>());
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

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
 * Copyright (c) 2001 Constantine Sapuntzakis
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

/*
 * Copyright (c) 1998, 2001 Manuel Bouyer.  All rights reserved.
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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum, by Onno van der Linden and by Manuel Bouyer.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The trace of an IDE channel (`option WDCDEBUG`, feature `wdcdebug`): what was written to and read
//! from its registers, in a ring that `ATAIOGETTRACE` reads back.
//!
//! Upstream: sys/dev/ic/wdcevent.h @ 3ce1f3f79392
//! Upstream: sys/dev/ic/wdc.c @ 3ce1f3f79392
//! LZ: sys/dev/ic/wdcevent.rs@e8249449d905
//! LZ: sys/dev/ic/wdc.rs@e8249449d905
//!
//! A record is the type's byte, a byte with the channel's number (3 bits) and the length of what
//! follows (5 bits), and that.
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - The `WDC_LOG_*` macros are one type ([`Event`]), which knows its record; the channel's one
//!   `log` takes it and does nothing without the option. The two events of ATAPI commands are
//!   atapiscsi(4)'s, which is not ported.
//! - `wdc_log_buf` and its indexes are a [`Ring`] behind a lock of its own, and `wdc_log` and
//!   `wdc_get_log` its methods: a record that does not fit at the end of the ring starts at its
//!   beginning, and what is read back is whole records.

use crate::dev::ic::wdcvar::Wr;

/// The longest record's payload, [`Event::AtaExt`]'s.
const PAYLOAD_MAX: usize = 9;

/// What a channel did (`enum wdcevent_type` with the payload of each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `WDCEVENT_STATUS`: the status register, when it is not what it was.
    Status(u8),
    /// `WDCEVENT_ERROR`: the error register.
    Error(u8),
    /// `WDCEVENT_ATA_SHORT`: a command with no registers.
    AtaShort(u8),
    /// `WDCEVENT_ATA_LONG`: head, features, the cylinder's low byte and its high one, sector, count
    /// and command.
    AtaLong([u8; 7]),
    /// `WDCEVENT_SET_DRIVE0`, `WDCEVENT_SET_DRIVE1`.
    SetDrive(u8),
    /// `WDCEVENT_REG`: a register's number and what it has.
    Reg(Wr, u16),
    /// `WDCEVENT_ATA_EXT`: the six bytes of the block number in the order they are written, the two
    /// of the count, and the command.
    AtaExt([u8; PAYLOAD_MAX]),
}

impl Event {
    /// The type's byte, and the payload in the first bytes of `p`: how many.
    fn record(&self, p: &mut [u8; PAYLOAD_MAX]) -> (u8, usize) {
        match *self {
            Self::Status(v) => {
                p[0] = v;
                (1, 1)
            }
            Self::Error(v) => {
                p[0] = v;
                (2, 1)
            }
            Self::AtaShort(c) => {
                p[0] = c;
                (5, 1)
            }
            Self::AtaLong(r) => {
                p[..7].copy_from_slice(&r);
                (6, 7)
            }
            Self::SetDrive(1) => (7, 0),
            Self::SetDrive(_) => (8, 0),
            Self::Reg(r, v) => {
                p[0] = r.offset() as u8;
                p[1..3].copy_from_slice(&v.to_be_bytes());
                (9, 3)
            }
            Self::AtaExt(r) => {
                *p = r;
                (10, PAYLOAD_MAX)
            }
        }
    }
}

/// The records, oldest first from `tail` to `head`; the same place for both is none.
pub struct Ring<'a> {
    /// `wdc_log_buf`, `wdc_log_cap` bytes long.
    pub buf: &'a mut [u8],
    /// `wdc_tail`.
    pub tail: usize,
    /// `wdc_head`.
    pub head: usize,
}

impl Ring<'_> {
    /// How many bytes are in use.
    fn used(&self) -> usize {
        if self.head >= self.tail {
            self.head - self.tail
        } else {
            self.head + self.buf.len() - self.tail
        }
    }

    /// The length of the record at `at`; 1 for a byte of the gap at the end.
    fn rec_size(&self, at: usize) -> usize {
        if self.buf[at] == 0 {
            1
        } else {
            usize::from(self.buf[at + 1] & 0x1f) + 2
        }
    }

    /// `wdc_log`: a record of `ev` for channel `idx`, over the oldest ones when there is no room.
    pub fn log(&mut self, idx: u8, ev: &Event) {
        let mut p = [0; PAYLOAD_MAX];
        let (ty, n) = ev.record(&mut p);
        let (cap, want) = (self.buf.len(), n + 2);

        // Check how many bytes are left.
        if self.used() + want >= cap {
            let mut nb = 0;
            while nb <= want * 2 && self.tail != self.head {
                let rec = self.rec_size(self.tail);
                self.tail = (self.tail + rec) % cap;
                nb += rec;
            }
        }
        // Avoid wrapping in the middle of a record.
        if self.head + want >= cap {
            self.buf[self.head..].fill(0);
            self.head = 0;
        }
        let at = &mut self.buf[self.head..self.head + want];
        at[0] = ty;
        at[1] = (idx & 7) << 5 | n as u8;
        at[2..].copy_from_slice(&p[..n]);
        self.head = (self.head + want) % cap;
    }

    /// `wdc_get_log`: the oldest records, as many whole ones as are shorter than `dst`, taken off
    /// the ring: the bytes of `dst` used and those that are left in the ring.
    pub fn get(&mut self, dst: &mut [u8]) -> (usize, usize) {
        let (used, cap) = (self.used(), self.buf.len());
        let room = used.min(dst.len());
        let mut nb = 0;
        loop {
            // The end of the ring is the end of what there is.
            if nb >= used {
                break;
            }
            let rec = self.rec_size(self.tail);
            if nb + rec >= room {
                break;
            }
            dst[nb..nb + rec].copy_from_slice(&self.buf[self.tail..self.tail + rec]);
            self.tail = (self.tail + rec) % cap;
            nb += rec;
        }
        (nb, used - nb)
    }
}

/// The ring of `option WDCDEBUG`: 16 KB from the first channel that attaches on.
#[cfg(feature = "wdcdebug")]
pub mod trace {
    use core::sync::atomic::{AtomicU8, Ordering};
    use hal::cpu::intr::IPL_BIO;
    use hal::mem::malloc::MArray;
    use hal::sync::mutex::Mutexed;
    use sysdefs::base::malloc::{M_DEVBUF, M_NOWAIT};

    use super::{Event, Ring};

    /// `wdc_log_cap`.
    const CAP: usize = 16 * 1024;

    /// `wdc_log_buf`, `wdc_tail`, `wdc_head`. Taken with a queue's lock held, never the other way.
    static LOG: Mutexed<(Option<MArray<u8>>, usize, usize)> = Mutexed::new(IPL_BIO, (None, 0, 0));
    /// `chp_idx`: the next channel's number.
    static IDX: AtomicU8 = AtomicU8::new(1);

    /// Runs `f` on the ring, if there is one.
    fn with<R>(f: impl FnOnce(&mut Ring<'_>) -> R) -> Option<R> {
        let mut g = LOG.lock();
        let (buf, tail, head) = &mut *g;
        let mut ring = Ring {
            buf: buf.as_mut()?,
            tail: *tail,
            head: *head,
        };
        let r = f(&mut ring);
        (*tail, *head) = (ring.tail, ring.head);
        Some(r)
    }

    /// A channel's place in the trace: `ch_log_idx`, and the last status that is there.
    pub struct Trace(u8, u8);

    /// A new channel's.
    pub fn start() -> Trace {
        Trace(channel(), 0)
    }

    /// The `WDC_LOG_*` macros: what the channel at `at` did. A status is a record when it changed.
    pub fn trace(at: &mut Trace, ev: &Event) {
        if let Event::Status(st) = *ev {
            if st == at.1 {
                return;
            }
            at.1 = st;
        }
        with(|r| r.log(at.0, ev));
    }

    /// A number for a new channel, and the ring with the first.
    fn channel() -> u8 {
        let buf = MArray::new(M_DEVBUF, M_NOWAIT, CAP, |_| 0);
        let mut g = LOG.lock();
        let spare = if g.0.is_none() {
            core::mem::replace(&mut g.0, buf)
        } else {
            buf
        };
        drop(g);
        drop(spare);
        IDX.fetch_add(1, Ordering::Relaxed)
    }

    /// `wdc_get_log`: [`Ring::get`].
    pub fn get(dst: &mut [u8]) -> (usize, usize) {
        with(|r| r.get(dst)).unwrap_or((0, 0))
    }
}

/// Nothing is kept without `option WDCDEBUG`.
#[cfg(not(feature = "wdcdebug"))]
pub mod trace {
    use super::Event;

    /// A channel's place in no trace.
    pub struct Trace;

    /// A new channel's.
    pub const fn start() -> Trace {
        Trace
    }

    /// The `WDC_LOG_*` macros: nothing.
    #[inline]
    pub const fn trace(_at: &mut Trace, _ev: &Event) {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn each_event_has_its_record() {
        let mut buf = [0xff; 64];
        for (ev, want) in [
            (Event::Status(0x50), &[1, 0x21, 0x50][..]),
            (Event::Error(4), &[2, 0x21, 4]),
            (Event::AtaShort(0x10), &[5, 0x21, 0x10]),
            (
                Event::AtaLong([1, 2, 3, 4, 5, 6, 7]),
                &[6, 0x27, 1, 2, 3, 4, 5, 6, 7],
            ),
            (Event::SetDrive(1), &[7, 0x20]),
            (Event::SetDrive(0), &[8, 0x20]),
            (Event::Reg(Wr::CylLo, 0xeb14), &[9, 0x23, 4, 0xeb, 0x14]),
            (
                Event::AtaExt([1, 2, 3, 4, 5, 6, 7, 8, 9]),
                &[10, 0x29, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            ),
        ] {
            let mut r = Ring {
                buf: &mut buf,
                tail: 0,
                head: 0,
            };
            r.log(1, &ev);
            assert_eq!(&r.buf[..r.head], want);
        }
    }

    /// The records go round the ring many times: what is read back is always whole records, the
    /// newest ones, in order.
    #[test]
    fn a_full_ring_keeps_its_newest_records_whole() {
        for cap in [33, 64, 100] {
            let mut buf = vec![0; cap];
            let mut r = Ring {
                buf: &mut buf,
                tail: 0,
                head: 0,
            };
            for i in 0..500u32 {
                let b = (i % 251) as u8;
                if i % 3 == 0 {
                    r.log(2, &Event::AtaLong([b; 7]));
                } else {
                    r.log(2, &Event::Status(b));
                }
                assert!(r.used() < cap);
                if i % 17 != 0 {
                    continue;
                }
                let mut dst = [0; 256];
                let (n, left) = r.get(&mut dst);
                let (mut at, mut last) = (0, None);
                while at < n {
                    if dst[at] == 0 {
                        at += 1;
                        continue;
                    }
                    let len = usize::from(dst[at + 1] & 0x1f);
                    assert!(matches!((dst[at], len), (1, 1) | (6, 7)), "cap {cap} i {i}");
                    let v = dst[at + 2];
                    assert!(dst[at + 2..at + 2 + len].iter().all(|&x| x == v));
                    assert!(last.is_none_or(|l: u8| (l + 1) % 251 == v));
                    (at, last) = (at + 2 + len, Some(v));
                }
                assert_eq!(at, n);
                assert_eq!(r.used(), left);
            }
        }
    }

    #[test]
    fn a_short_buffer_gets_what_fits() {
        let mut buf = [0; 64];
        let mut r = Ring {
            buf: &mut buf,
            tail: 0,
            head: 0,
        };
        for v in 0..4 {
            r.log(0, &Event::Error(v));
        }
        let mut dst = [0xee; 7];
        assert_eq!(r.get(&mut dst), (6, 6));
        assert_eq!(dst, [2, 1, 0, 2, 1, 1, 0xee]);
        assert_eq!(r.get(&mut []), (0, 6));
    }
}
/* </TESTS> */

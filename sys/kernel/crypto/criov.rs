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
 * Copyright (c) 1999 Theo de Raadt
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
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
/* </LICENSES> */

/* <CODE> */
//! `cuio_*`: the crypto framework's view of a `struct uio` as a flat buffer of bytes (the
//! same four operations `m_copydata`, `m_copyback`, `m_getptr` and `m_apply` are for mbuf
//! chains).
//!
//! Upstream: sys/crypto/criov.c @ 3ce1f3f79392
//! LZ: sys/crypto/criov.rs@e8249449d905
//!
//! ## Redesign
//! - The `struct uio` of a request is [`Ciov`], a list of lent kernel slices and a count
//!   (`uio_iov`, `uio_iovcnt`): what crypto(9) reads of a uio, and no more. LZ's `Uio` holds
//!   raw addresses, which `iov_run` and `iov_run_mut` made slices of under the caller's word
//!   and an assertion of `UIO_SYSSPACE`; both functions and the assertion are gone, because
//!   the type is a list of kernel slices and nothing else.
//! - `cuio_copyback` takes the list by `&mut`: it writes the bytes the segments lend.
//!
//! ## Deviations
//! - The data buffers are slices (`caddr_t cp` and `len`), so the C's `len < 0` panics of
//!   `cuio_copydata` and `cuio_copyback` have no case; the C's other panics are the same.
//! - `cuio_getptr` returns `Option<(usize, i32)>` (the index of the segment and the offset in
//!   it) for the C's index or -1 and `*off`. `cuio_apply`'s callback is a closure over the
//!   byte run (see `m_apply`) and the function returns `Result<(), Errno>`.

use core::cmp::min;

use sysdefs::base::errno::Errno;

use crate::assert::kpanic;

/// The part of a `struct uio` the crypto framework works on: segments of kernel memory
/// (`uio_iov`) and how many of them count (`uio_iovcnt`).
pub struct Ciov<'a> {
    iov: &'a mut [&'a mut [u8]],
    iovcnt: usize,
}

impl<'a> Ciov<'a> {
    /// A uio of the segments `iov`, all of them.
    pub fn new(iov: &'a mut [&'a mut [u8]]) -> Self {
        let iovcnt = iov.len();
        Self { iov, iovcnt }
    }

    /// `uio_iovcnt`: how many segments there are.
    pub fn iovcnt(&self) -> usize {
        self.iovcnt
    }

    /// The segments that count.
    fn segs(&self) -> &[&'a mut [u8]] {
        &self.iov[..self.iovcnt]
    }

    /// `uio_iov[ind]`: the bytes of segment `ind`.
    pub fn iov(&self, ind: usize) -> &[u8] {
        &*self.segs()[ind]
    }

    /// `uio_iov[ind]`, to write its bytes.
    pub fn iov_mut(&mut self, ind: usize) -> &mut [u8] {
        &mut *self.iov[..self.iovcnt][ind]
    }

    /// Cuts the uio after `len` bytes of segment `ind`, which becomes the last one
    /// (`uio_iov[ind].iov_len = len; uio_iovcnt = ind + 1`).
    pub fn truncate(&mut self, ind: usize, len: usize) {
        let seg = &mut self.iov[..self.iovcnt][ind];
        let whole = core::mem::take(seg);
        *seg = &mut whole[..len];
        self.iovcnt = ind + 1;
    }
}

/// `cuio_copydata`: copies `cp.len()` bytes from `off` bytes into the uio into `cp`.
pub fn cuio_copydata(uio: &Ciov<'_>, off: i32, cp: &mut [u8]) {
    if off < 0 {
        kpanic(format_args!("cuio_copydata: off {off} < 0"));
    }
    let mut off = off as usize;
    let mut cp = cp;
    let mut iov = uio.segs().iter();
    let mut cur = iov.next();
    while off > 0 {
        let Some(seg) = cur else {
            kpanic(format_args!("iov_copydata: empty in skip"));
        };
        if off < seg.len() {
            break;
        }
        off -= seg.len();
        cur = iov.next();
    }
    while !cp.is_empty() {
        let Some(seg) = cur else {
            kpanic(format_args!("cuio_copydata: empty"));
        };
        let count = min(seg.len() - off, cp.len());
        let (now, rest) = cp.split_at_mut(count);
        now.copy_from_slice(&seg[off..off + count]);
        cp = rest;
        off = 0;
        cur = iov.next();
    }
}

/// `cuio_copyback`: copies `cp` into the uio, `off` bytes in.
pub fn cuio_copyback(uio: &mut Ciov<'_>, off: i32, cp: &[u8]) {
    if off < 0 {
        kpanic(format_args!("cuio_copyback: off {off} < 0"));
    }
    let mut off = off as usize;
    let mut cp = cp;
    let mut iov = uio.iov[..uio.iovcnt].iter_mut();
    let mut cur = iov.next();
    while off > 0 {
        let Some(seg) = &cur else {
            kpanic(format_args!("cuio_copyback: empty in skip"));
        };
        if off < seg.len() {
            break;
        }
        off -= seg.len();
        cur = iov.next();
    }
    while !cp.is_empty() {
        let Some(seg) = cur else {
            kpanic(format_args!("uio_copyback: empty"));
        };
        let count = min(seg.len() - off, cp.len());
        let (now, rest) = cp.split_at(count);
        seg[off..off + count].copy_from_slice(now);
        cp = rest;
        off = 0;
        cur = iov.next();
    }
}

/// `cuio_getptr`: the segment (its index) and the offset in it of location `loc`; the end of
/// the last segment when `loc` is the total length; `None` past it.
pub fn cuio_getptr(uio: &Ciov<'_>, loc: i32) -> Option<(usize, i32)> {
    let mut loc = loc;
    let segs = uio.segs();

    for (ind, seg) in segs.iter().enumerate() {
        if loc < 0 {
            break;
        }
        let len = seg.len() as i32;
        if len > loc {
            return Some((ind, loc));
        }
        loc -= len;
    }

    match segs.last() {
        Some(last) if loc == 0 => Some((segs.len() - 1, last.len() as i32)),
        _ => None,
    }
}

/// `cuio_apply`: applies `f` to the runs of the uio's bytes in `[off, off + len)`; the first
/// error stops the walk.
pub fn cuio_apply(
    uio: &Ciov<'_>,
    off: i32,
    len: i32,
    mut f: impl FnMut(&[u8]) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if len < 0 {
        kpanic(format_args!("cuio_apply: len {len} < 0"));
    }
    if off < 0 {
        kpanic(format_args!("cuio_apply: off {off} < 0"));
    }
    let mut off = off as usize;
    let mut len = len as usize;
    let segs = uio.segs();
    let mut ind = 0usize;

    while off > 0 {
        let Some(seg) = segs.get(ind) else {
            kpanic(format_args!(
                "cuio_apply: ind {ind} >= uio_iovcnt {} for off",
                segs.len()
            ));
        };
        if off < seg.len() {
            break;
        }
        off -= seg.len();
        ind += 1;
    }
    while len > 0 {
        let Some(seg) = segs.get(ind) else {
            kpanic(format_args!(
                "cuio_apply: ind {ind} >= uio_iovcnt {} for len",
                segs.len()
            ));
        };
        let count = min(seg.len() - off, len);

        f(&seg[off..off + count])?;

        len -= count;
        off = 0;
        ind += 1;
    }

    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of the `cuio_*` functions over uios of several segments, including empty ones, and
    // against a flat buffer over random layouts.

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use ::crypto::base::testutil::XorShift;

    use super::*;

    /// `buf` cut into segments of the given lengths, which cover it.
    fn cut<'a>(buf: &'a mut [u8], cuts: &[usize]) -> Vec<&'a mut [u8]> {
        let mut rest = buf;
        let mut segs = Vec::new();
        for &c in cuts {
            let (seg, r) = rest.split_at_mut(c);
            segs.push(seg);
            rest = r;
        }
        assert_eq!(rest.len(), 0);
        segs
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + 1) as u8).collect()
    }

    #[test]
    fn copydata_crosses_iovecs() {
        let mut buf = data(20);
        let mut iov = cut(&mut buf, &[3, 0, 9, 8]);
        let uio = Ciov::new(&mut iov);
        let mut out = [0u8; 12];
        cuio_copydata(&uio, 2, &mut out);
        assert_eq!(out[..], data(20)[2..14]);
        let mut all = [0u8; 20];
        cuio_copydata(&uio, 0, &mut all);
        assert_eq!(all[..], data(20)[..]);
        // Starting exactly at a segment boundary, and copying nothing.
        let mut one = [0u8; 1];
        cuio_copydata(&uio, 12, &mut one);
        assert_eq!(one[0], data(20)[12]);
        cuio_copydata(&uio, 20, &mut []);
    }

    #[test]
    fn copyback_writes_through_the_iovecs() {
        let mut buf = vec![0u8; 20];
        let mut iov = cut(&mut buf, &[5, 5, 5, 5]);
        let mut uio = Ciov::new(&mut iov);
        cuio_copyback(&mut uio, 3, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        let mut want = vec![0u8; 20];
        want[3..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(buf, want);
    }

    #[test]
    fn getptr_finds_the_iovec_and_the_offset() {
        let mut buf = data(20);
        let mut iov = cut(&mut buf, &[4, 0, 6, 10]);
        let uio = Ciov::new(&mut iov);
        assert_eq!(cuio_getptr(&uio, 0), Some((0, 0)));
        assert_eq!(cuio_getptr(&uio, 3), Some((0, 3)));
        // The boundary belongs to the next non-empty segment.
        assert_eq!(cuio_getptr(&uio, 4), Some((2, 0)));
        assert_eq!(cuio_getptr(&uio, 9), Some((2, 5)));
        assert_eq!(cuio_getptr(&uio, 19), Some((3, 9)));
        // The end of the data is the end of the last segment; past it is nothing.
        assert_eq!(cuio_getptr(&uio, 20), Some((3, 10)));
        assert_eq!(cuio_getptr(&uio, 21), None);
        assert_eq!(cuio_getptr(&uio, -1), None);
        assert_eq!(cuio_getptr(&Ciov::new(&mut []), 0), None);
    }

    #[test]
    fn apply_walks_the_runs_and_stops_at_the_first_error() {
        let mut buf = data(20);
        let mut iov = cut(&mut buf, &[3, 0, 9, 8]);
        let uio = Ciov::new(&mut iov);
        let mut runs: Vec<Vec<u8>> = Vec::new();
        cuio_apply(&uio, 2, 14, |b| {
            runs.push(b.to_vec());
            Ok(())
        })
        .expect("apply");
        let d = data(20);
        // An empty segment is a run of no bytes, as in the C.
        assert_eq!(
            runs,
            [
                d[2..3].to_vec(),
                Vec::new(),
                d[3..12].to_vec(),
                d[12..16].to_vec()
            ]
        );
        // The first error stops the walk and is returned.
        let mut n = 0;
        let r = cuio_apply(&uio, 0, 20, |_| {
            n += 1;
            if n == 2 { Err(Errno::EIO) } else { Ok(()) }
        });
        assert_eq!((r, n), (Err(Errno::EIO), 2));
        // An empty range calls nothing.
        cuio_apply(&uio, 5, 0, |_| Err(Errno::EIO)).expect("nothing to do");
    }

    #[test]
    fn a_truncated_uio_ends_where_it_was_cut() {
        let mut buf = data(20);
        let mut iov = cut(&mut buf, &[4, 6, 10]);
        let mut uio = Ciov::new(&mut iov);
        uio.truncate(1, 2);
        assert_eq!(uio.iovcnt(), 2);
        assert_eq!(uio.iov(1), &data(20)[4..6]);
        assert_eq!(cuio_getptr(&uio, 6), Some((1, 2)));
        assert_eq!(cuio_getptr(&uio, 7), None);
        uio.iov_mut(0)[0] = 0xff;
        assert_eq!(buf[0], 0xff);
    }

    /// The C's panics, each on its own uio of 8 bytes in two segments.
    fn panics(f: impl FnOnce(&mut Ciov<'_>) + std::panic::UnwindSafe) -> std::string::String {
        let e = std::panic::catch_unwind(|| {
            let mut buf = data(8);
            let mut iov = cut(&mut buf, &[3, 5]);
            f(&mut Ciov::new(&mut iov));
        })
        .expect_err("a panic");
        match e.downcast_ref::<std::string::String>() {
            Some(s) => s.clone(),
            None => std::string::String::from(*e.downcast_ref::<&str>().expect("text")),
        }
    }

    #[test]
    fn a_range_outside_the_uio_is_a_panic() {
        let cases: [(&str, fn(&mut Ciov<'_>)); 10] = [
            ("cuio_copydata: off -1 < 0", |u| {
                cuio_copydata(u, -1, &mut [])
            }),
            ("iov_copydata: empty in skip", |u| {
                cuio_copydata(u, 9, &mut [])
            }),
            ("cuio_copydata: empty", |u| cuio_copydata(u, 7, &mut [0; 2])),
            ("cuio_copyback: off -1 < 0", |u| cuio_copyback(u, -1, &[])),
            ("cuio_copyback: empty in skip", |u| cuio_copyback(u, 9, &[])),
            ("uio_copyback: empty", |u| cuio_copyback(u, 7, &[0; 2])),
            ("cuio_apply: len -1 < 0", |u| {
                let _ = cuio_apply(u, 0, -1, |_| Ok(()));
            }),
            ("cuio_apply: off -1 < 0", |u| {
                let _ = cuio_apply(u, -1, 0, |_| Ok(()));
            }),
            ("cuio_apply: ind 2 >= uio_iovcnt 2 for off", |u| {
                let _ = cuio_apply(u, 9, 1, |_| Ok(()));
            }),
            ("cuio_apply: ind 2 >= uio_iovcnt 2 for len", |u| {
                let _ = cuio_apply(u, 7, 2, |_| Ok(()));
            }),
        ];
        for (want, f) in cases {
            let got = panics(f);
            assert!(got.contains(want), "{got:?} for {want:?}");
        }
    }

    #[test]
    fn random_layouts_read_and_write_as_a_flat_buffer() {
        let mut r = XorShift::new(0x4352_494f_5631);
        for _ in 0..400 {
            let n = r.below(200);
            let mut flat = r.bytes(n);
            let mut buf = flat.clone();
            let mut cuts = Vec::new();
            let mut left = n;
            while left > 0 {
                // Empty segments too.
                let c = r.below(24).min(left);
                cuts.push(c);
                left -= c;
            }
            {
                let mut iov = cut(&mut buf, &cuts);
                let mut uio = Ciov::new(&mut iov);
                for _ in 0..8 {
                    let off = r.below(n + 1);
                    let len = r.below(n - off + 1);
                    let mut out = vec![0u8; len];
                    cuio_copydata(&uio, off as i32, &mut out);
                    assert_eq!(out, flat[off..off + len]);
                    let mut runs = Vec::new();
                    cuio_apply(&uio, off as i32, len as i32, |b| {
                        runs.extend_from_slice(b);
                        Ok(())
                    })
                    .expect("apply");
                    assert_eq!(runs, flat[off..off + len]);
                    match cuio_getptr(&uio, off as i32) {
                        Some((ind, at)) => {
                            let before: usize = cuts[..ind].iter().sum();
                            assert_eq!(before + at as usize, off);
                        }
                        None => assert!(cuts.is_empty()),
                    }
                    let new = r.bytes(len);
                    cuio_copyback(&mut uio, off as i32, &new);
                    flat[off..off + len].copy_from_slice(&new);
                }
            }
            assert_eq!(buf, flat);
        }
    }
}
/* </TESTS> */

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
 * Copyright (c) 2014-2015 Stefan Fritsch <sf@sfritsch.de>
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
 * Copyright (c) 2014-2015 Stefan Fritsch <sf@sfritsch.de>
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
//! `<machine/codepatch.h>`: the places of the kernel's text that the boot may replace, as the
//! table has them, and the bytes that take a place's when nothing is to be done there.
//!
//! Upstream: sys/arch/amd64/include/codepatch.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/codepatch.c @ 3ce1f3f79392
//!
//! ## Deviations
//! - The macros that mark a place are the assembly's own (`vector.S`, `copy.S`), each with the
//!   table's line that [`Codepatch`] reads.
//!
//! ## Redesign
//! - The text is not named here: a place is checked against the bounds it is given
//!   ([`Codepatch::place`]) and the no-ops are written in a buffer, so both are tested on the host.
//!   What writes the text is `codepatch.rs`.

use core::ops::Range;

/// `CPTAG_STAC`: where user memory is opened.
pub const CPTAG_STAC: u16 = 1;
/// `CPTAG_CLAC`: where user memory is closed again.
pub const CPTAG_CLAC: u16 = 2;
/// `CPTAG_MELTDOWN_NOP`: a change of page table that only a processor with Meltdown needs.
pub const CPTAG_MELTDOWN_NOP: u16 = 6;
/// `CPTAG_FENCE_SWAPGS_MIS_TAKEN`: the fence after a `swapgs` that a branch chose.
pub const CPTAG_FENCE_SWAPGS_MIS_TAKEN: u16 = 11;
/// `CPTAG_FENCE_NO_SAFE_SMAP`: a fence that a CPU with a safe SMAP does without.
pub const CPTAG_FENCE_NO_SAFE_SMAP: u16 = 12;

/// The most bytes one no-op of [`fill_nop`] takes: a short jump over what follows it.
pub const NOP_MAX: usize = 127;

/// `struct codepatch`: a line of the `.codepatch` table, as the assembly writes it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Codepatch {
    /// Where the place starts, in the text.
    addr: usize,
    /// How many bytes it has.
    len: u16,
    /// Which kind of place it is, a `CPTAG_*`.
    tag: u16,
    _padding: u32,
}

impl Codepatch {
    /// Whether it is a place of kind `tag`.
    pub fn is(&self, tag: u16) -> bool {
        self.tag == tag
    }

    /// The addresses of its bytes, which are all in `text`; `None` when they are not, or when it
    /// has none.
    pub fn place(&self, text: &Range<usize>) -> Option<Range<usize>> {
        let end = self.addr.checked_add(self.len.into())?;
        (self.len != 0 && self.addr >= text.start && end <= text.end).then_some(self.addr..end)
    }
}

/// `codepatch_fill_nop(addr, len)`: `to` with instructions that do nothing, and not many of them: a
/// jump over at most [`NOP_MAX`] bytes each, whose middle traps if anybody lands there.
pub fn fill_nop(to: &mut [u8]) {
    for piece in to.chunks_mut(NOP_MAX) {
        match piece {
            [] => {}
            [one] => *one = 0x90,
            [prefix, nop] => (*prefix, *nop) = (0x66, 0x90),
            [jmp, over, rest @ ..] => {
                // At most NOP_MAX - 2, which the jump's signed byte has.
                (*jmp, *over) = (0xeb, rest.len() as u8);
                rest.fill(0xcc);
            }
        }
    }
}

const _: () = assert!(size_of::<Codepatch>() == 16);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    fn at(addr: usize, len: u16) -> Codepatch {
        Codepatch {
            addr,
            len,
            tag: CPTAG_CLAC,
            _padding: 0,
        }
    }

    /// What the processor does with `code`: how many bytes each instruction takes.
    fn steps(code: &[u8]) -> std::vec::Vec<usize> {
        let (mut all, mut i) = (std::vec::Vec::new(), 0);
        while i < code.len() {
            let len = match code[i..] {
                [0x90, ..] => 1,
                [0x66, 0x90, ..] => 2,
                [0xeb, over, ..] => {
                    assert!(over < 0x80, "a jump back");
                    let len = 2 + usize::from(over);
                    assert!(code[i + 2..i + len].iter().all(|&b| b == 0xcc));
                    len
                }
                _ => panic!("not a no-op at {i}"),
            };
            all.push(len);
            i += len;
        }
        assert_eq!(i, code.len(), "the last one goes past the place");
        all
    }

    #[test]
    fn no_ops_take_the_place_and_nothing_more() {
        for (len, want) in [
            (0, &[][..]),
            (1, &[1]),
            (2, &[2]),
            (3, &[3]),
            (18, &[18]),
            (126, &[126]),
            (127, &[127]),
            (128, &[127, 1]),
            (129, &[127, 2]),
            (300, &[127, 127, 46]),
        ] {
            let mut code = std::vec![0x5a_u8; len + 2];
            fill_nop(&mut code[1..=len]);
            assert_eq!(steps(&code[1..=len]), want, "{len}");
            assert_eq!((code[0], code[len + 1]), (0x5a, 0x5a), "{len}");
        }
    }

    #[test]
    fn a_place_is_inside_the_text() {
        let text = 0x1000..0x2000;
        for (addr, len, want) in [
            (0x1000, 3, Some(0x1000..0x1003)),
            (0x1ffd, 3, Some(0x1ffd..0x2000)),
            (0x1ffe, 3, None),
            (0x0fff, 3, None),
            (0x2000, 1, None),
            (0x1800, 0, None),
            (usize::MAX - 1, 3, None),
        ] {
            assert_eq!(at(addr, len).place(&text), want, "{addr:#x} {len}");
        }
        assert!(at(0x1000, 1).is(CPTAG_CLAC));
        assert!(!at(0x1000, 1).is(CPTAG_STAC));
    }
}
/* </TESTS> */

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
 * Copyright (c) 2013 Ted Unangst <tedu@openbsd.org>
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
//! The known text a free item is filled with, so that a write after the put is seen
//! (`option DIAGNOSTIC`).
//!
//! Upstream: sys/kern/subr_poison.c @ 3ce1f3f79392
//!
//! `pool(9)` fills an item when it is put back and looks for the text when it is taken again
//! or its page goes ([`crate::mem::poolcore`], [`crate::mem::poolcache`]), under `diagnostic`
//! and while `kern.pool_debug` is not 0. The text is one of four words, chosen by the page, so
//! that a free item copied over another one's shows too.
//!
//! ## Redesign
//! - `poison_mem(v, len)` and `poison_check(v, len, &idx, &val)` over an address -> [`fill`]
//!   and [`check`] over the item's words, which the allocator that owns the free item lends:
//!   nothing here makes a pointer. The words are atomics: a holder that still writes to an item
//!   it gave back is the very bug this looks for.
//! - The index and the value that `poison_check` left behind pointers are its result.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch::current::param::PAGE_SIZE;

/// `POISON0`.
const POISON0: u32 = 0xdead_beef;
/// `POISON1`.
const POISON1: u32 = 0xdeaf_bead;
/// `POISON_SIZE`: how much of an item is filled, in bytes.
pub(super) const POISON_SIZE: usize = 64;

/// `poison_value`: the word for the memory at `at`, by its page.
fn value(at: usize) -> u32 {
    match at / PAGE_SIZE % 4 {
        0 => POISON0,
        1 => POISON1,
        2 => (POISON0 & 0xffff_0000) | (!POISON0 & 0xffff),
        _ => (POISON1 & 0xffff_0000) | (!POISON1 & 0xffff),
    }
}

/// `poison_mem`: `words`, whose first is at `at`, all become the text.
pub(super) fn fill(at: usize, words: &[AtomicU32]) {
    let poison = value(at);
    for w in words {
        w.store(poison, Ordering::Relaxed);
    }
}

/// A word that is no longer the text.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Written {
    /// Where, in bytes from the first word (`*pidx`).
    pub(super) offset: usize,
    /// What is there.
    pub(super) found: u32,
    /// What was (`*pval`).
    pub(super) poison: u32,
}

/// `poison_check`: the first of `words`, whose first is at `at`, that is not the text.
pub(super) fn check(at: usize, words: &[AtomicU32]) -> Option<Written> {
    let poison = value(at);
    words.iter().enumerate().find_map(|(i, w)| {
        let found = w.load(Ordering::Relaxed);
        (found != poison).then_some(Written {
            offset: i * size_of::<u32>(),
            found,
            poison,
        })
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_chosen_by_the_page() {
        for (page, want) in [
            (0, 0xdead_beef),
            (1, 0xdeaf_bead),
            (2, 0xdead_4110),
            (3, 0xdeaf_4152),
            (4, 0xdead_beef),
        ] {
            assert_eq!(value(page * PAGE_SIZE), want);
            assert_eq!(value((page + 1) * PAGE_SIZE - 1), want);
        }
    }

    #[test]
    fn the_first_word_written_is_the_one_reported() {
        let words: [AtomicU32; 16] = [const { AtomicU32::new(0) }; 16];
        let at = 3 * PAGE_SIZE + 16;
        fill(at, &words);
        assert_eq!(check(at, &words), None);
        assert_eq!(check(at, &[]), None);
        words[9].store(7, Ordering::Relaxed);
        words[5].store(1, Ordering::Relaxed);
        assert_eq!(
            check(at, &words),
            Some(Written {
                offset: 20,
                found: 1,
                poison: 0xdeaf_4152,
            })
        );
        // The same text is another page's no more.
        assert!(check(at + PAGE_SIZE, &words).is_some());
    }
}
/* </TESTS> */

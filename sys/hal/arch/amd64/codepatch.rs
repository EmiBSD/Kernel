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
/* </LICENSES> */

/* <CODE> */
//! The code patcher of amd64: the kernel's text made what this processor needs, once, while the
//! machine starts.
//!
//! Upstream: sys/arch/amd64/amd64/codepatch.c @ 3ce1f3f79392
//!
//! The assembly marks its places in the `.codepatch` table (`include/codepatch.rs`). The text is
//! read-only where it runs and stays so: a place is written through the pmap's window
//! ([`text_write`]), a page of its own that names the text's frame, writable and never executable,
//! while the write lasts. When the processors are set up, [`disable`] takes the patcher's own code
//! (`.cptext`) out of the kernel's map.
//!
//! ## Deviations
//! - `codepatch_replace`, `codepatch_call` and `codepatch_jmp` are not here: nothing uses them before
//!   the protections that do (N10.7.1 `stac` and `clac`, N10.7.3 the reuse of a PCID, N10.7.4 the
//!   MDS handlers, N10.7.5 the plain jumps). Each comes with its first caller.
//! - Each line of the table is compared with the bounds of the text before it is written; one that is
//!   not whole inside them is a panic.
//!
//! ## Redesign
//! - There is no patcher of any tag for the kernel, and no address in a call: each door says one
//!   thing the kernel may decide of the processor ([`no_cr3_switch`]), and every byte written is
//!   chosen here. A door used after [`disable`] is a panic and not a fault.
//! - The window is the one page that `ddb` writes the text through, put back after each write, so
//!   nothing is allocated for it. Its writer stays after [`disable`], as `db_write_text` does in
//!   the C.

use core::ops::Range;
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpufunc::{intr_disable, intr_restore};
use super::include::codepatch::{CPTAG_MELTDOWN_NOP, Codepatch, NOP_MAX, fill_nop};
use super::pmap::{remove_text, text_range, text_write};
use crate::assert::{hal_panic, kassert};

/// `codepatch_disable` has been: the patcher's code is not mapped any more.
static GONE: AtomicBool = AtomicBool::new(false);

// SAFETY: every name is a label of this crate's own `kernel.ld`, an address the script places in
// the image: zero bytes are behind each reference, so nothing is read or claimed.
unsafe extern "C" {
    /// `codepatch_begin`: the first line of the `.codepatch` table.
    safe static codepatch_begin: [Codepatch; 0];
    /// `codepatch_end`: past its last one.
    safe static codepatch_end: [Codepatch; 0];
    /// `__cptext_start`: the patcher's own code, from a page's start.
    safe static __cptext_start: [u8; 0];
    /// `__cptext_end`: to a page's end.
    safe static __cptext_end: [u8; 0];
}

/// The `.codepatch` table.
fn table() -> &'static [Codepatch] {
    let begin = ptr::from_ref(&codepatch_begin).cast::<Codepatch>();
    let len = ptr::from_ref(&codepatch_end).addr() - begin.addr();
    // SAFETY: `kernel.ld` puts between the two labels the `.codepatch` sections of this image and
    // nothing else, from an address that is a multiple of 8. Only `vector.S` and `copy.S` write
    // such a section, by macros whose line is the 16 bytes of a `Codepatch` (a `.quad`, two
    // `.short`s and a `.long`), any value of which is valid. The table is in the image's
    // read-only data, which `start.S` and the pmap's bootstrap map and nothing unmaps or writes, so
    // the shared borrow holds for ever.
    unsafe { slice::from_raw_parts(begin, len / size_of::<Codepatch>()) }
}

/// `codepatch_nop(tag)`: every place of kind `tag` does nothing from here on; how many there were.
///
/// The interrupts are masked meanwhile, since an interrupt's way in has places too.
#[inline(never)]
// SAFETY: a section name places the function and nothing else: `.cptext` is in the kernel's text,
// mapped to be run as `.text` is, until [`disable`], after which no door calls it.
#[unsafe(link_section = ".cptext")]
fn codepatch_nop(tag: u16) -> usize {
    let text = text_range();
    let mut patched = 0;
    let saved = intr_disable();
    for line in table().iter().filter(|line| line.is(tag)) {
        let Some(place) = line.place(&text) else {
            hal_panic(format_args!("codepatch_nop: {line:x?} is not in the text"));
        };
        fill(place);
        patched += 1;
    }
    intr_restore(saved);
    // A kind with no place is a table that the link lost, or a macro with another tag.
    kassert!(patched > 0);
    patched
}

/// No-ops in `place`, which is in the text.
fn fill(place: Range<usize>) {
    let mut nops = [0; NOP_MAX];
    for at in place.clone().step_by(NOP_MAX) {
        let piece = &mut nops[..NOP_MAX.min(place.end - at)];
        fill_nop(piece);
        if let Err(at) = text_write(at, piece) {
            hal_panic(format_args!("codepatch_nop: no text at {at:#x}"));
        }
    }
}

/// `replacemeltdown`'s answer for a processor without Meltdown: the way in from a program and the
/// way out to it stay on the page table they find. How many places had the change.
///
/// Its caller has decided, once, while one processor runs and no program has.
pub fn no_cr3_switch() -> usize {
    if GONE.load(Ordering::Relaxed) {
        hal_panic(format_args!("codepatch_nop after codepatch_disable"));
    }
    codepatch_nop(CPTAG_MELTDOWN_NOP)
}

/// Whether [`disable`] has been: every place is as it stays.
pub(super) fn done() -> bool {
    GONE.load(Ordering::Relaxed)
}

/// `codepatch_disable()`: the patcher's code leaves the kernel's map.
pub fn disable() {
    if !GONE.swap(true, Ordering::Relaxed) {
        let start = ptr::from_ref(&__cptext_start).addr();
        let end = ptr::from_ref(&__cptext_end).addr();
        // If this fails, something is wrong with the cptext section.
        kassert!(end > start);
        remove_text(start..end);
    }
}
/* </CODE> */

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
//! The host double of the emulator's exit (`hal::cpu::qemu::exit`, feature `qemu`): there is
//! no emulator to end, so the calling test thread panics with the status, which a test can
//! expect (`should_panic`) and which ends any other run loudly instead of the process. The
//! probes of the machine's memory have no machine to read: they answer that there is no word.

/// Panics with `qemu exit <code>`.
pub(crate) fn exit(code: u32) -> ! {
    crate::assert::hal_panic(format_args!("qemu exit {code}"))
}

/// No word: an address of the doubles' pmap is not one the host's process can read.
pub(crate) fn probe_word(_va: usize) -> Option<u64> {
    None
}
/* </CODE> */

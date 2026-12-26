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
 * Copyright (c) 1996 John S. Dyson
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Absolutely no warranty of function or purpose is made by the author
 *    John S. Dyson.
 * 4. This work was done expressly for inclusion into FreeBSD.  Other use
 *    is allowed if this notation is included.
 * 5. Modifications may be freely made to this file if the above conditions
 *    are met.
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/pipe.h>`: the sizes of a pipe's buffer and the bits of its `pipe_state`.
//!
//! Upstream: sys/sys/pipe.h @ 3ce1f3f79392
//! LZ: sys/sys/pipe.rs@e8249449d905
//!
//! `struct pipe`, `struct pipebuf` and the locking are `kernel::file::pipe`'s: the kernel's own
//! records, which no system call copies out.
//!
//! ## Redesign
//! - N9.0.10b: moved from `kernel::file::pipe` into `sysdefs` (decision 54), values unchanged;
//!   `c_abi!` binds every public item to its C name, and `crate::check` holds its value to the
//!   header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/time.h";
}

/// `PIPE_SIZE`: pipe buffer size, keep moderate in value, pipes take kva space.
pub const PIPE_SIZE: usize = 16384;
/// `BIG_PIPE_SIZE`: the size a pipe grows to for a large write.
pub const BIG_PIPE_SIZE: usize = 64 * 1024;

/// `PIPE_ASYNC`: async I/O.
pub const PIPE_ASYNC: u32 = 0x004;
/// `PIPE_WANTR`: reader wants some characters.
pub const PIPE_WANTR: u32 = 0x008;
/// `PIPE_WANTW`: writer wants space to put characters.
pub const PIPE_WANTW: u32 = 0x010;
/// `PIPE_WANTD`: pipe is wanted to be run-down.
pub const PIPE_WANTD: u32 = 0x020;
/// `PIPE_EOF`: pipe is in EOF condition.
pub const PIPE_EOF: u32 = 0x080;
/// `PIPE_LOCK`: thread has exclusive I/O access.
pub const PIPE_LOCK: u32 = 0x100;
/// `PIPE_LWANT`: thread wants exclusive I/O access.
pub const PIPE_LWANT: u32 = 0x200;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_bits_are_distinct() {
        let bits = [
            PIPE_ASYNC, PIPE_WANTR, PIPE_WANTW, PIPE_WANTD, PIPE_EOF, PIPE_LOCK, PIPE_LWANT,
        ];
        assert_eq!(bits.iter().fold(0, |a, b| a | b), 0x3bc);
        assert_eq!(bits.iter().map(|b| b.count_ones()).sum::<u32>(), 7);
        assert_eq!((PIPE_SIZE, BIG_PIPE_SIZE), (16384, 65536));
    }
}
/* </TESTS> */

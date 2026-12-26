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
 * Copyright (c) 1996 Theo de Raadt
 * All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! `<poll.h>` (`<sys/poll.h>`): the event bits, `INFTIM` and `struct pollfd` of `poll(2)` and
//! `ppoll(2)`.
//!
//! Upstream: sys/sys/poll.h @ 3ce1f3f79392
//! LZ: sys/sys/poll.rs@e8249449d905
//!
//! `POLL_NOHUP`, which the header marks as internal (and shows only under `_KERNEL`), is
//! `kernel::file::select`'s, with the calls.
//!
//! ## Redesign
//! - N9.0.10b: moved from `kernel::file::select` into `sysdefs` (decision 54), values and
//!   layout unchanged; `c_abi!` binds every public item to its C name, and `crate::check` holds
//!   its value or layout to the header's in every build.

crate::c_abi! {
    typedef nfds_t = Nfds;
    struct pollfd = Pollfd;
}

/// `POLLIN`.
pub const POLLIN: i16 = 0x0001;
/// `POLLPRI`.
pub const POLLPRI: i16 = 0x0002;
/// `POLLOUT`.
pub const POLLOUT: i16 = 0x0004;
/// `POLLERR`.
pub const POLLERR: i16 = 0x0008;
/// `POLLHUP`.
pub const POLLHUP: i16 = 0x0010;
/// `POLLNVAL`.
pub const POLLNVAL: i16 = 0x0020;
/// `POLLRDNORM`.
pub const POLLRDNORM: i16 = 0x0040;
/// `POLLNORM`.
pub const POLLNORM: i16 = POLLRDNORM;
/// `POLLWRNORM`.
pub const POLLWRNORM: i16 = POLLOUT;
/// `POLLRDBAND`.
pub const POLLRDBAND: i16 = 0x0080;
/// `POLLWRBAND`.
pub const POLLWRBAND: i16 = 0x0100;
/// `INFTIM`: an infinite `poll(2)` timeout.
pub const INFTIM: i32 = -1;

/// `nfds_t`.
pub type Nfds = u32;

/// `struct pollfd` (`pollfd_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pollfd {
    /// `fd`.
    pub fd: i32,
    /// `events`.
    pub events: i16,
    /// `revents`.
    pub revents: i16,
}

crate::abi_pod!(Pollfd {
    fd: i32,
    events: i16,
    revents: i16
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_one_event_are_one_bit() {
        assert_eq!((POLLNORM, POLLWRNORM), (POLLRDNORM, POLLOUT));
        let bits = [
            POLLIN, POLLPRI, POLLOUT, POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLRDBAND,
            POLLWRBAND,
        ];
        assert_eq!(bits.iter().fold(0, |a, b| a | b), 0x1ff);
        assert_eq!(bits.iter().map(|b| b.count_ones()).sum::<u32>(), 9);
    }
}
/* </TESTS> */

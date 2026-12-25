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
 * Copyright 1998 Massachusetts Institute of Technology
 *
 * Permission to use, copy, modify, and distribute this software and
 * its documentation for any purpose and without fee is hereby
 * granted, provided that both the above copyright notice and this
 * permission notice appear in all copies, that both the above
 * copyright notice and this permission notice appear in all
 * supporting documentation, and that the name of M.I.T. not be used
 * in advertising or publicity pertaining to distribution of the
 * software without specific, written prior permission.  M.I.T. makes
 * no representations about the suitability of this software for any
 * purpose.  It is provided "as is" without express or implied
 * warranty.
 *
 * THIS SOFTWARE IS PROVIDED BY M.I.T. ``AS IS''.  M.I.T. DISCLAIMS
 * ALL EXPRESS OR IMPLIED WARRANTIES WITH REGARD TO THIS SOFTWARE,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT
 * SHALL M.I.T. BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
 * USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $FreeBSD: src/sys/net/if_vlan_var.h,v 1.3 1999/08/28 00:48:24 peter Exp $
 */
/* </LICENSES> */

/* <CODE> */
//! vlan(4)'s userland interface: `<net/if_vlan_var.h>`, which LandingZone never ported,
//! written here from the C (the user's decision of 2026-11-29, an `[[extra]]` with
//! `upstream`, `lineage.md`): the configuration structure of the old `SIOCSETVLAN` and
//! `SIOCGETVLAN` requests and the two sysctl(3) tags kept for compatibility. The header's
//! kernel part (`vlan_input`, `vlan_inject`) is `kernel::net::if_vlan`'s.
//!
//! Upstream: sys/net/if_vlan_var.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - None. No sysctl node of the C uses `VLANCTL_PROTO` or `VLANCTL_MAX` (no `.c` under
//!   `sys/` names them): they are kept as the header has them.
//!
//! ## Redesign
//! - `struct vlanreq` is an `abi_pod!` image ([`Vlanreq`]) with its size and its member's
//!   offset asserted at compile time: the kernel copies it in and out of the request's
//!   `ifr_data` pointer as bytes, never through a cast.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use core::mem::{offset_of, size_of};

use crate::net::if_::IFNAMSIZ;

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "net/if.h";
    struct vlanreq = Vlanreq;
}

/// `VLANCTL_PROTO`: sysctl(3) tag, for compatibility purposes.
pub const VLANCTL_PROTO: i32 = 1;
/// `VLANCTL_MAX`: sysctl(3) tag, for compatibility purposes.
pub const VLANCTL_MAX: i32 = 2;

/// `struct vlanreq`: the configuration structure of the `SIOCSETVLAN` and `SIOCGETVLAN`
/// ioctls, at the request's `ifr_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vlanreq {
    /// `vlr_parent`: the parent interface's name, NUL-padded (empty: no parent).
    pub vlr_parent: [u8; IFNAMSIZ],
    /// `vlr_tag`: the 802.1Q tag (`u_short`).
    pub vlr_tag: u16,
}

crate::abi_pod!(Vlanreq {
    vlr_parent: [u8; IFNAMSIZ],
    vlr_tag: u16,
});

// The C structure's size and its tag's place.
const _: () = assert!(size_of::<Vlanreq>() == 18);
const _: () = assert!(offset_of!(Vlanreq, vlr_tag) == 16);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/net/if_vlan_var.h");
        let ours = crate::base::reftest::assert_defines!(defs; VLANCTL_PROTO, VLANCTL_MAX);
        crate::base::reftest::assert_complete(&defs, "VLANCTL", &ours);
    }
}
/* </TESTS> */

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
 * Copyright (c) 2010 Reyk Floeter <reyk@vantronix.net>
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
 * Copyright (c) 2010 Reyk Floeter <reyk@vantronix.net>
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
//! `<net/if_enc.h>`'s data: the header bpf(4) shows in front of a packet on enc(4)
//! (`struct enchdr`, `DLT_ENC`'s, which tcpdump(8) reads), its length and the interface's
//! MTU. The header's kernel part (`struct enc_softc`, `enc_getif`, `enc_getifa`) is
//! `kernel::net::if_enc`'s.
//!
//! Upstream: sys/net/if_enc.h @ 3ce1f3f79392
//! Upstream: sys/net/if_enc.c @ 3ce1f3f79392
//! LZ: sys/net/if_enc.rs@e8249449d905
//!
//! ## Redesign
//! - N8.6c2a: `struct enchdr`, `ENC_HDRLEN` and `ENCMTU` moved here from `bsd`'s
//!   `sys/bsd/net/if_enc.rs`, gone since N8.7. No name, size, offset or value changed. The
//!   structure is an `abi_pod!` with its layout checked at compile time.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    kernel after "sys/param.h", "sys/mbuf.h", "sys/socket.h", "sys/queue.h", "sys/timeout.h",
        "sys/refcnt.h", "net/if.h", "net/if_var.h";
    struct enchdr = Enchdr;
}

/// `ENCMTU`: XXX should be bigger, maybe `LOMTU`.
pub const ENCMTU: u32 = 1536;
/// `ENC_HDRLEN`.
pub const ENC_HDRLEN: usize = 12;

/// `struct enchdr`: the header bpf(4) sees in front of a packet on enc(4). The bytes of each
/// member are the C's: whatever its writer stored, in memory order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Enchdr {
    /// `af`: the address family of the SA's destination.
    pub af: u32,
    /// `spi`: the SA's SPI, network order.
    pub spi: u32,
    /// `flags`: similar to mbuf `m_flags`.
    pub flags: u32,
}

crate::abi_pod!(Enchdr {
    af: u32,
    spi: u32,
    flags: u32,
});

impl Enchdr {
    /// The structure's bytes as the C lays it out (`(char *)&hdr`, `ENC_HDRLEN` bytes).
    pub fn to_bytes(&self) -> [u8; ENC_HDRLEN] {
        let mut b = [0u8; ENC_HDRLEN];
        b[0..4].copy_from_slice(&self.af.to_ne_bytes());
        b[4..8].copy_from_slice(&self.spi.to_ne_bytes());
        b[8..12].copy_from_slice(&self.flags.to_ne_bytes());
        b
    }
}

// The layout of `struct enchdr` (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Enchdr>() == ENC_HDRLEN && align_of::<Enchdr>() == 4);
    assert!(offset_of!(Enchdr, af) == 0);
    assert!(offset_of!(Enchdr, spi) == 4);
    assert!(offset_of!(Enchdr, flags) == 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_s_bytes_are_the_members_in_memory_order() {
        let h = Enchdr {
            af: 2,
            spi: 0x1000u32.to_be(),
            flags: 0x0c00,
        };
        let b = h.to_bytes();
        assert_eq!(b[..4], 2u32.to_ne_bytes());
        assert_eq!(b[4..8], [0, 0, 0x10, 0], "the SPI as on the wire");
        assert_eq!(b[8..], 0x0c00u32.to_ne_bytes());
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/net/if_enc.h");
        let ours = crate::base::reftest::assert_defines!(defs; ENCMTU, ENC_HDRLEN);
        crate::base::reftest::assert_complete(&defs, "ENC", &ours);
    }
}
/* </TESTS> */

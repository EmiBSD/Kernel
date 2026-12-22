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
 * Copyright (c) 2005 Markus Friedl <markus@openbsd.org>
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
//! The AES-CTR vectors of OpenBSD's regress test `aesctr`: RFC 3686, section 6.
//!
//! Upstream: regress/sys/crypto/aesctr/aesctr.c @ 3ce1f3f79392
//!
//! Host tests only (the crate's feature `testutil`), never in a kernel image. The counter mode
//! itself is `kernel::crypto::xform`'s (`aes_ctr_crypt`, in the C `xform.c`'s), so its tests
//! run the table on the transform, and `kernel::crypto::cryptosoft`'s through `crypto_invoke`.
//!
//! ## Deviations
//!
//! - None in the values: vectors 3, 6 and 9 leave out the RFC's last four bytes, as the C does,
//!   which runs whole blocks.
//!
//! ## Redesign
//!
//! - The table alone, as hex strings with a name each; the C's parser, its stubs of `xform.c`'s
//!   neighbours and its `main` are the tests that read it. A reference-backed test
//!   (`just test-ref`) compares the table with the C file, value by value.

/// One case: the key material, the IV, and the text before and after, in hex.
pub struct AesCtrVector {
    /// The vector's name in its source.
    pub name: &'static str,
    /// The AES key (16, 24 or 32 bytes) followed by the 4-byte nonce.
    pub key: &'static str,
    /// The 8-byte IV.
    pub iv: &'static str,
    /// The plaintext, whole blocks.
    pub plain: &'static str,
    /// The ciphertext.
    pub cipher: &'static str,
}

/// The C's `tests[]`, in its order: 128, 192 and 256-bit keys, three of each.
pub static AESCTR_VECTORS: [AesCtrVector; 9] = [
    AesCtrVector {
        name: "RFC 3686 test vector 1",
        key: "ae6852f8121067cc4bf7a5765577f39e00000030",
        iv: "0000000000000000",
        plain: "53696e676c6520626c6f636b206d7367",
        cipher: "e4095d4fb7a7b3792d6175a3261311b8",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 2",
        key: "7e24067817fae0d743d6ce1f32539163006cb6db",
        iv: "c0543b59da48d90b",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 3",
        key: "7691be035e5020a8ac6e618529f9a0dc00e0017b",
        iv: "27777f3f4a1786f0",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef31053",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 4",
        key: "16af5b145fc9f579c175f93e3bfb0eed863d06ccfdb7851500000048",
        iv: "36733c147d6d93cb",
        plain: "53696e676c6520626c6f636b206d7367",
        cipher: "4b55384fe259c9c84e7935a003cbe928",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 5",
        key: "7c5cb2401b3dc33c19e7340819e0f69c678c3db8e6f6a91a0096b03b",
        iv: "020c6eadc2cb500d",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "453243fc609b23327edfaafa7131cd9f8490701c5ad4a79cfc1fe0ff42f4fb00",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 6",
        key: "02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe0007bdfd",
        iv: "5cbd60278dcc0912",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "96893fc55e5c722f540b7dd1ddf7e758d288bc95c69165884536c811662f2188",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 7",
        key: "776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104
              00000060",
        iv: "db5672c97aa8f0b2",
        plain: "53696e676c6520626c6f636b206d7367",
        cipher: "145ad01dbf824ec7560863dc71e3e0c0",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 8",
        key: "f6d66d6bd52d59bb0796365879eff886c66dd51a5b6a99744b50590c87a23884
              00faac24",
        iv: "c1585ef15a43d875",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "f05e231b3894612c49ee000b804eb2a9b8306b508f839d6a5530831d9344af1c",
    },
    AesCtrVector {
        name: "RFC 3686 test vector 9",
        key: "ff7a617ce69148e4f1726e2f43581de2aa62d9f805532edff1eed687fb54153d
              001cc5b7",
        iv: "51a51d70a1c11148",
        plain: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        cipher: "eb6c52821d0bbbf7ce7594462aca4faab407df866569fd07f48cc0b583d6071f",
    },
];
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::testutil::{c_strings, hex};

    #[test]
    #[ignore = "reads $OPENBSD_SRC; run `just test-ref`"]
    fn the_table_is_the_c_files() {
        let c = c_strings("regress/sys/crypto/aesctr/aesctr.c", "tests");
        assert_eq!(c.len(), AESCTR_VECTORS.len() * 4);
        for (c, v) in c.chunks(4).zip(&AESCTR_VECTORS) {
            let ours = [Some(v.key), Some(v.iv), Some(v.plain), Some(v.cipher)];
            assert!(
                c.iter()
                    .map(|s| s.as_deref().map(hex))
                    .eq(ours.iter().map(|s| s.map(hex))),
                "{}",
                v.name
            );
        }
    }
}
/* </TESTS> */

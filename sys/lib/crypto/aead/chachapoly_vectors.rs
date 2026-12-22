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
 * Copyright (c) 2010,2015 Mike Belopuhov <mikeb@openbsd.org>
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
//! The ChaCha20 and ChaCha20-Poly1305 vectors of OpenBSD's regress test `chachapoly`: RFC 7539
//! (now RFC 8439), RFC 7634 (the AEAD in IPsec), and one case of libcrypto's `aeadtests.txt`.
//!
//! Upstream: regress/sys/crypto/chachapoly/chachapoly_test.c @ 3ce1f3f79392
//!
//! Host tests only (the crate's feature `testutil`), never in a kernel image.
//! `aead::chachapoly`'s tests run the table on the cipher and the authenticator;
//! `kernel::crypto::cryptosoft`'s run it through `crypto_invoke`, both together.
//!
//! ## Deviations
//!
//! - None in the values. The C writes an absent field as `NULL`; here no additional data is the
//!   empty string and no tag is `None` (the cipher alone).
//!
//! ## Redesign
//!
//! - The table alone, as hex strings with a name each; the C's parser and its `main` are the
//!   tests that read it. The C's `run` keeps only the Poly1305 half's verdict when a vector has
//!   both halves; the tests here assert each. A reference-backed test (`just test-ref`) compares
//!   the table with the C file, value by value.

/// One case: the key material, the IV, the additional data, and the text before and after, in
/// hex, with the tag when there is one.
pub struct ChachaPolyVector {
    /// The vector's name in its source.
    pub name: &'static str,
    /// The 32-byte key followed by the 4-byte salt.
    pub key: &'static str,
    /// The 8-byte IV.
    pub iv: &'static str,
    /// The additional data; empty for a cipher-only vector.
    pub aad: &'static str,
    /// The plaintext.
    pub plain: &'static str,
    /// The ciphertext.
    pub cipher: &'static str,
    /// The 16-byte tag; `None` for a cipher-only vector.
    pub tag: Option<&'static str>,
}

/// The C's `tests[]`, in its order.
pub static CHACHAPOLY_VECTORS: [ChachaPolyVector; 7] = [
    ChachaPolyVector {
        name: "RFC 7539 section 2.4.2",
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
              00000000",
        iv: "0000004a00000000",
        aad: "",
        plain: "4c616469657320616e642047656e746c656d656e206f662074686520636c6173
                73206f66202739393a204966204920636f756c64206f6666657220796f75206f
                6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
                637265656e20776f756c642062652069742e",
        cipher: "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b
                 f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8
                 07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736
                 5af90bbf74a35be6b40b8eedf2785e42874d",
        tag: None,
    },
    ChachaPolyVector {
        name: "RFC 7539 A.2 vector 2",
        key: "0000000000000000000000000000000000000000000000000000000000000001
              00000000",
        iv: "0000000000000002",
        aad: "",
        plain: "416e79207375626d697373696f6e20746f20746865204945544620696e74656e
                6465642062792074686520436f6e7472696275746f7220666f72207075626c69
                636174696f6e20617320616c6c206f722070617274206f6620616e2049455446
                20496e7465726e65742d4472616674206f722052464320616e6420616e792073
                746174656d656e74206d6164652077697468696e2074686520636f6e74657874
                206f6620616e204945544620616374697669747920697320636f6e7369646572
                656420616e20224945544620436f6e747269627574696f6e222e205375636820
                73746174656d656e747320696e636c756465206f72616c2073746174656d656e
                747320696e20494554462073657373696f6e732c2061732077656c6c20617320
                7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361
                74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c
                207768696368206172652061646472657373656420746f",
        cipher: "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec
                 2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d
                 4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950
                 42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a
                 d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d
                 c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b
                 0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c
                 cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b
                 c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f
                 5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6
                 98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab
                 7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221",
        tag: None,
    },
    ChachaPolyVector {
        name: "RFC 7539 section 2.8.2",
        key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
              07000000",
        iv: "4041424344454647",
        aad: "50515253c0c1c2c3c4c5c6c7",
        plain: "4c616469657320616e642047656e746c656d656e206f662074686520636c6173
                73206f66202739393a204966204920636f756c64206f6666657220796f75206f
                6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
                637265656e20776f756c642062652069742e",
        cipher: "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
                 3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
                 92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
                 3ff4def08e4b7a9de576d26586cec64b6116",
        tag: Some("1ae10b594f09e26a7e902ecbd0600691"),
    },
    ChachaPolyVector {
        name: "RFC 7539 Appendix A.5",
        key: "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0
              00000000",
        iv: "0102030405060708",
        aad: "f33388860000000000004e91",
        plain: "496e7465726e65742d4472616674732061726520647261667420646f63756d65
                6e74732076616c696420666f722061206d6178696d756d206f6620736978206d
                6f6e74687320616e64206d617920626520757064617465642c207265706c6163
                65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65
                6e747320617420616e792074696d652e20497420697320696e617070726f7072
                6961746520746f2075736520496e7465726e65742d4472616674732061732072
                65666572656e6365206d6174657269616c206f7220746f206369746520746865
                6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67
                726573732e2fe2809d",
        cipher: "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2
                 4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf
                 332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855
                 9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4
                 b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e
                 af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a
                 0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10
                 49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29
                 a6ad5cb4022b02709b",
        tag: Some("eead9d67890cbb22392336fea1851f38"),
    },
    ChachaPolyVector {
        name: "RFC 7634 Appendix A",
        key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
              a0a1a2a3",
        iv: "1011121314151617",
        aad: "0102030400000005",
        plain: "45000054a6f200004001e778c6336405c000020508005b7a3a080000553bec10
                0007362708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223
                2425262728292a2b2c2d2e2f303132333435363701020204",
        cipher: "24039428b97f417e3c13753a4f05087b67c352e6a7fab1b982d466ef407ae5c6
                 14ee8099d52844eb61aa95dfab4c02f72aa71e7c4c4f64c9befe2facc638e8f3
                 cbec163fac469b502773f6fb94e664da9165b82829f641e0",
        tag: Some("76aaa8266b7fb0f7b11b369907e1ad43"),
    },
    ChachaPolyVector {
        name: "RFC 7634 Appendix B",
        key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
              a0a1a2a3",
        iv: "1011121314151617",
        aad: "c0c1c2c3c4c5c6c7d0d1d2d3d4d5d6d72e202500000000090000004529000029",
        plain: "0000000c000040010000000a00",
        cipher: "610394701f8d017f7c12924889",
        tag: Some("6b71bfe25236efd7cdc67066906315b2"),
    },
    ChachaPolyVector {
        name: "libcrypto's aeadtests.txt",
        key: "4290bcb154173531f314af57f3be3b5006da371ece272afa1b5dbdd1100a1007
              00000000",
        iv: "cd7cf67be39c794a",
        aad: "",
        plain: "86d09974840bded2a5ca",
        cipher: "e3e446f7ede9a19b62a4",
        tag: None,
    },
];
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::testutil::{c_strings, hex};

    /// A field the C may write as `NULL`.
    fn some(s: &str) -> Option<&str> {
        (!s.is_empty()).then_some(s)
    }

    #[test]
    #[ignore = "reads $OPENBSD_SRC; run `just test-ref`"]
    fn the_table_is_the_c_files() {
        let c = c_strings("regress/sys/crypto/chachapoly/chachapoly_test.c", "tests");
        assert_eq!(c.len(), CHACHAPOLY_VECTORS.len() * 6);
        for (c, v) in c.chunks(6).zip(&CHACHAPOLY_VECTORS) {
            let ours = [
                Some(v.key),
                Some(v.iv),
                some(v.aad),
                Some(v.plain),
                Some(v.cipher),
                v.tag,
            ];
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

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
 * Copyright (c) 2010 Mike Belopuhov <mikeb@openbsd.org>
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
//! The GMAC vectors of OpenBSD's regress test `gmac`: McGrew and Viega's GCM specification
//! (`gcm-spec.pdf`), draft-mcgrew-gcm-test-01, and the test's own.
//!
//! Upstream: regress/sys/crypto/gmac/gmac_test.c @ 3ce1f3f79392
//!
//! Host tests only (the crate's feature `testutil`), never in a kernel image. `mac::gmac`'s
//! tests run the table on the authenticator; `kernel::crypto::cryptosoft`'s run it through
//! `crypto_invoke`, AES-GCM's cipher and authenticator together.
//!
//! ## Deviations
//!
//! - None in the values. The C writes an absent field as `NULL`, which its runner reads as no
//!   bytes; here it is the empty string.
//!
//! ## Redesign
//!
//! - The table alone, as hex strings with a name each; the C's parser and its `main` are the
//!   tests that read it. A reference-backed test (`just test-ref`) compares the table with the C
//!   file, value by value.

/// One case: the key material, the IV, what is authenticated, and the tag, in hex.
pub struct GmacVector {
    /// The vector's name in its source.
    pub name: &'static str,
    /// The AES key (16, 24 or 32 bytes) followed by the 4-byte salt.
    pub key: &'static str,
    /// The 8-byte IV.
    pub iv: &'static str,
    /// The additional data; may be empty.
    pub aad: &'static str,
    /// The ciphertext; may be empty.
    pub cipher: &'static str,
    /// The 16-byte tag.
    pub tag: &'static str,
}

/// The C's `tests[]`, in its order.
pub static GMAC_VECTORS: [GmacVector; 34] = [
    GmacVector {
        name: "gcm-spec test case 1",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "",
        tag: "58e2fccefa7e3061367f1d57a4e7455a",
    },
    GmacVector {
        name: "gcm-spec test case 2",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "0388dace60b6a392f328c2b971b2fe78",
        tag: "ab6e47d42cec13bdf53a67b21257bddf",
    },
    GmacVector {
        name: "gcm-spec test case 3",
        key: "feffe9928665731c6d6a8f9467308308cafebabe",
        iv: "facedbaddecaf888",
        aad: "",
        cipher: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        tag: "4d5c2af327cd64a62cf35abd2ba6fab4",
    },
    GmacVector {
        name: "gcm-spec test case 4",
        key: "feffe9928665731c6d6a8f9467308308cafebabe",
        iv: "facedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        cipher: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        tag: "5bc94fbc3221a5db94fae95ae7121a47",
    },
    GmacVector {
        name: "gcm-spec test case 7",
        key: "00000000000000000000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "",
        tag: "cd33b28ac773f74ba00ed1f312572435",
    },
    GmacVector {
        name: "gcm-spec test case 8",
        key: "00000000000000000000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "98e7247c07f0fe411c267e4384b0f600",
        tag: "2ff58d80033927ab8ef4d4587514f0fb",
    },
    GmacVector {
        name: "gcm-spec test case 9",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731ccafebabe",
        iv: "facedbaddecaf888",
        aad: "",
        cipher: "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c
                 7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256",
        tag: "9924a7c8587336bfb118024db8674a14",
    },
    GmacVector {
        name: "gcm-spec test case 10",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731ccafebabe",
        iv: "facedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        cipher: "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c
                 7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
        tag: "2519498e80f1478f37ba55bd6d27618c",
    },
    GmacVector {
        name: "gcm-spec test case 13",
        key: "0000000000000000000000000000000000000000000000000000000000000000
              00000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "",
        tag: "530f8afbc74536b9a963b4f1c4cb738b",
    },
    GmacVector {
        name: "gcm-spec test case 14",
        key: "0000000000000000000000000000000000000000000000000000000000000000
              00000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "cea7403d4d606b6e074ec5d3baf39d18",
        tag: "d0d1c8a799996bf0265b98b5d48ab919",
    },
    GmacVector {
        name: "gcm-spec test case 15",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308
              cafebabe",
        iv: "facedbaddecaf888",
        aad: "",
        cipher: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        tag: "b094dac5d93471bdec1a502270e3cc6c",
    },
    GmacVector {
        name: "gcm-spec test case 16",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308
              cafebabe",
        iv: "facedbaddecaf888",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        cipher: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        tag: "76fc6ece0f4e1768cddf8853bb2d551b",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 6",
        key: "4c80cdefbb5d10da906ac73c3613a6342e443b68",
        iv: "4956ed7e3b244cfe",
        aad: "000043218765432100000000",
        cipher: "fecf537e729d5b07dc30df528dd22b768d1b98736696a6fd348509fa13ceac34
                 cfa2436f14a3f3cf65925bf1f4a13c5d15b21e1884f5ff6247aeabb786b93bce
                 61bc17d768fd9732",
        tag: "459018148f6cbe722fd04796562dfdb4",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 7",
        key: "feffe9928665731c6d6a8f9467308308cafebabe",
        iv: "facedbaddecaf888",
        aad: "0000a5f80000000a",
        cipher: "deb22cd9b07c72c16e3a65beeb8df304a5a5897d33ae530f1ba76d5d114d2a5c
                 3de81827c10e9a4f51330d0eec416642cfbb85a5b47e48a4ec3b9ba95d918bd1",
        tag: "83b70d3aa8bc6ee4c309e9d85a41ad4a",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 8",
        key: "abbccddef00112233445566778899aababbccddef00112233445566778899aab
              11223344",
        iv: "0102030405060708",
        aad: "4a2cbfe300000002",
        cipher: "ff425c9b724599df7a3bcd510194e00d6a78107f1b0b1cbf06efae9d65a5d763
                 748a637985771d347f0545659f14e99def842d8e",
        tag: "b335f4eecfdbf831824b4c4915956c96",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 9",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "0000000000000001",
        cipher: "4688daf2f973a392732909c331d56d60f694abaa414b5e7ff5fdcdfff5e9a284
                 456476492719ffb64de7d9dca1e1d894bc3bd57873ed4d181d19d4d5c8c18af3",
        tag: "f821d496eeb096e98ad2b69e4799c71d",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 10",
        key: "3de09874b388e6491988d0c3607eae1f57690e43",
        iv: "4e280000a2fca1a3",
        aad: "42f67e3f1010101010101010",
        cipher: "fba2caa4853cf9f0f22cb10d86dd83b0fec75691cf1a04b00d1138ec9c357917
                 65acbd8701ad79845bf9fe3fba487bc91755e6662b4c8d0d1f5e22739530320a",
        tag: "e0d731cc978ecafaeae88f00e80d6e48",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 11 (1 of 2)",
        key: "3de09874b388e6491988d0c3607eae1f57690e43",
        iv: "4e280000a2fca1a3",
        aad: "42f67e3f1010101010101010",
        cipher: "fba2ca845e5df9f0f22c3e6e86dd831e1fc65792cd1af9130e1379ed",
        tag: "369f071f35e034be95f112e4e7d05d35",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 11 (2 of 2)",
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731ccafebabe",
        iv: "facedbaddecaf888",
        aad: "0000a5f80000000a",
        cipher: "a5b1f8066029aea40e598b8122de02420938b3ab33f828e687b8858b5bfbdbd0
                 315b27452144cc77",
        tag: "95457b9652037f5318027b5b4cd7a636",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 12",
        key: "abbccddef00112233445566778899aabdecaf888",
        iv: "cafedebaceface74",
        aad: "000001000000000000000001",
        cipher: "18a6fd42f72cbf4ab2a2ea901f73d814e3e7f243d95412e1c349c1d2fbec168f
                 9190feebaf2cb01984e65863965d7472b79da345e0e780191f0d2f0e0f496c22
                 6f2127b27db35724e7845d68",
        tag: "651f57e65f354f75ff17015769623436",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 13",
        key: "abbccddef00112233445566778899aababbccddef00112233445566778899aab
              73616c74",
        iv: "616e640169766563",
        aad: "17405e67156f3126dd0db99b",
        cipher: "f2d69ecdbd5a0d5b8d5ef38bad4da58d1f278fde98ef67549d524a3018d9a57f
                 f4d3a31ce673119e",
        tag: "451626c2415771e3b7eebca614c89b35",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 14",
        key: "3de09874b388e6491988d0c3607eae1f57690e43",
        iv: "4e280000a2fca1a3",
        aad: "42f67e3f1010101010101010",
        cipher: "fba2cad12fc1f9f00d3cebf305410db83d7784b607323d220f24b0a97d541828
                 00cadb0f68d99ef0e0c0c89ae9bea8884e52d65bc1afd0740f742444747b5b39
                 ab533163aad4550ee5160975",
        tag: "cdb608c5769189609763b8e18caa81e2",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 15",
        key: "abbccddef00112233445566778899aababbccddef00112233445566778899aab
              73616c74",
        iv: "616e640169766563",
        aad: "17405e67156f3126dd0db99b",
        cipher: "d4b7ed86a1777f2ea13d6973d324c69e7b43f826fb56831226508bebd2dceb18
                 d0a6df10e5487df074113e14c641024e3e6773d91a62ee429b043a10e3efe6b0
                 12a49363412364f8",
        tag: "c0cac587f249e56b11e24f30e44ccc76",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 16 (1 of 2)",
        key: "7d773d00c144c525ac619d18c84a3f47d9664267",
        iv: "43457e9182443bc6",
        aad: "335467aeffffffff",
        cipher: "437f866b",
        tag: "cb3f699fe9b0822bac961c4504bef270",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 16 (2 of 2)",
        key: "abbccddef00112233445566778899aabdecaf888",
        iv: "cafedebaceface74",
        aad: "000001000000000000000001",
        cipher: "29c9fc69a197d038ccdd14e2ddfcaa0543332164",
        tag: "412503524303ed3c6c5f283843af8c3e",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 17",
        key: "6c6567616c697a656d6172696a75616e61616e64646f69746265666f72656961
              7475726e",
        iv: "333021696765746d",
        aad: "796b6963ffffffffffffffff",
        cipher: "f97ab2aa356d8edce17644ac8c78e25dd24dedbb29ebf1b64a274b39b49c3a86
                 4cd3d78ca4ae68a32b42458fb57dbe821dcc63b9",
        tag: "d0937ba2945f669368661a329fb4c053",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 18",
        key: "4c80cdefbb5d10da906ac73c3613a63422433c64",
        iv: "0000000000000000",
        aad: "0000432100000007000000000000000045000030da3a00008001df3bc0a80005
              c0a800010800c6cd020007006162636465666768696a6b6c6d6e6f7071727374
              01020201",
        cipher: "",
        tag: "f2a9a836e155106aa8dcd618e4099aaa",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 19",
        key: "3de09874b388e6491988d0c3607eae1f57690e43",
        iv: "4e280000a2fca1a3",
        aad: "3f7ef6421010101010101010",
        cipher: "fba2caa8c6c5f9f0f22ca54a061210ad3f6e5791cf1aca210d117cec9c357917
                 65acbd8701ad79845bf9fe3fba487bc963219306",
        tag: "84eecadb56912546e7a95c9740d7cb05",
    },
    GmacVector {
        name: "draft-mcgrew-gcm-test-01 page 20",
        key: "4c80cdefbb5d10da906ac73c3613a63422433c64",
        iv: "4855ec7d3a234bfd",
        aad: "000043218765432100000007",
        cipher: "74752e8aeb5d873cd7c0f4acc36c4bff84b7d7b98f0ca8b6acda6894bc619069",
        tag: "ef9cbc28fe1b56a7c4e0d58c86cd2bc0",
    },
    GmacVector {
        name: "local, 128 bytes aad",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
              1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255
              522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa
              8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        cipher: "",
        tag: "5fea793a2d6f974d37e68e0cb8ff9492",
    },
    GmacVector {
        name: "local, 48 bytes plaintext",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "0388dace60b6a392f328c2b971b2fe78f795aaab494b5923f7fd89ff948bc1e0
                 200211214e7394da2089b6acd093abe0",
        tag: "9dd0a376b08e40eb00c35f29f9ea61a4",
    },
    GmacVector {
        name: "local, 80 bytes plaintext",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "0388dace60b6a392f328c2b971b2fe78f795aaab494b5923f7fd89ff948bc1e0
                 200211214e7394da2089b6acd093abe0c94da219118e297d7b7ebcbcc9c388f2
                 8ade7d85a8ee35616f7124a9d5270291",
        tag: "98885a3a22bd4742fe7b72172193b163",
    },
    GmacVector {
        name: "local, 128 bytes plaintext",
        key: "0000000000000000000000000000000000000000",
        iv: "0000000000000000",
        aad: "",
        cipher: "0388dace60b6a392f328c2b971b2fe78f795aaab494b5923f7fd89ff948bc1e0
                 200211214e7394da2089b6acd093abe0c94da219118e297d7b7ebcbcc9c388f2
                 8ade7d85a8ee35616f7124a9d527029195b84d1b96c690ff2f2de30bf2ec89e0
                 0253786e126504f0dab90c48a30321de3345e6b0461e7c9e6c6b7afedde83f40",
        tag: "cac45f60e31efd3b5a43b98a22ce1aa1",
    },
    GmacVector {
        name: "local, 80 bytes plaintext, submitted by Intel",
        key: "843ffcf5d2b72694d19ed01d01249412dbcca32e",
        iv: "bf9b804617c3aa9e",
        aad: "00000000000000000000000000000000101112131415161718191a1b1c1d1e1f",
        cipher: "6268c6fa2a80b2d137467f092f657ac04d89be2beaa623d61b5a868c8f03ff95
                 d3dcee23ad2f1ab3a6c80eaf4b140eb05de3457f0fbc111a6b43d0763aa422a3
                 013cf1dc37fe417d1fbfc449b75d4cc5",
        tag: "3b629ccfbc1119b7319e1dce2cd6fd6d",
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
        let c = c_strings("regress/sys/crypto/gmac/gmac_test.c", "tests");
        assert_eq!(c.len(), GMAC_VECTORS.len() * 5);
        for (c, v) in c.chunks(5).zip(&GMAC_VECTORS) {
            let ours = [
                Some(v.key),
                Some(v.iv),
                some(v.aad),
                some(v.cipher),
                Some(v.tag),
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

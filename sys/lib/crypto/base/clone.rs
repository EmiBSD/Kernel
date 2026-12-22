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
//! `Clone` for a context that may hold a secret, whose `clone_from` copies in place.
//!
//! The C copies a keyed context with `bcopy` or a struct assignment (`swcr_authcompute`'s
//! `sw_ictx`, `tcp_set_iss_tsm`'s `tcp_secret_ctx`): one copy, where the caller put its variable,
//! which the `Final` wipes. A derived `Clone` builds the copy field by field in `clone`'s own
//! frame and moves it out, and its `clone_from` is `*self = source.clone()`: each leaves a second
//! copy on the stack that no `Drop` reaches.

/// Implements `Clone` for the context `$ctx`, all of whose fields are named (a missing one does
/// not compile). `clone_from` copies each field where it lives, so it leaves nothing behind;
/// `clone`, which returns its copy, is for a context whose state is public.
macro_rules! clone_in_place {
    ($ctx:ident { $($field:tt),+ $(,)? }) => {
        impl Clone for $ctx {
            /// The copy is returned: for a context that holds no secret (`clone_from`).
            fn clone(&self) -> Self {
                let mut copy = Self::default();
                copy.clone_from(self);
                copy
            }

            /// Copies each field where it lives, as the C's `bcopy` of a context: a keyed one is
            /// copied this way.
            fn clone_from(&mut self, source: &Self) {
                let Self { $($field: _),+ } = source;
                $(self.$field.clone_from(&source.$field);)+
            }
        }
    };
}
pub(crate) use clone_in_place;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use crate::aead::chachapoly::Chacha20Poly1305Ctx;
    use crate::hash::md5::Md5Ctx;
    use crate::hash::rmd160::Rmd160Ctx;
    use crate::hash::sha1::Sha1Ctx;
    use crate::hash::sha2::{Sha256Ctx, Sha384Ctx, Sha512Ctx};
    use crate::mac::gmac::AesGmacCtx;

    /// `$ctx` copied into `$to`, which may have held another message: both, and the source, go
    /// on to the same digest, and the source is not changed by its copy.
    macro_rules! copied {
        ($ctx:expr, $to:expr, $len:expr) => {{
            let (mut ctx, mut to) = ($ctx, $to);
            ctx.update(&[7; 85]);
            to.update(&[9; 40]);
            to.clone_from(&ctx);
            let mut by_value = ctx.clone();
            let mut digests = [[0u8; $len]; 3];
            for (c, d) in [&mut to, &mut ctx, &mut by_value]
                .into_iter()
                .zip(&mut digests)
            {
                c.update(b"the rest");
                c.finalize(d);
            }
            assert_ne!(digests[0], [0; $len]);
            assert_eq!(digests[0], digests[1]);
            assert_eq!(digests[0], digests[2]);
        }};
    }

    #[test]
    fn a_context_copied_in_place_goes_on_as_its_source() {
        copied!(Md5Ctx::new(), Md5Ctx::new(), 16);
        copied!(Sha1Ctx::new(), Sha1Ctx::new(), 20);
        copied!(Rmd160Ctx::new(), Rmd160Ctx::new(), 20);
        copied!(Sha256Ctx::new(), Sha256Ctx::new(), 32);
        copied!(Sha384Ctx::new(), Sha384Ctx::new(), 48);
        copied!(Sha512Ctx::new(), Sha512Ctx::new(), 64);

        let mut gmac = AesGmacCtx::default();
        gmac.init();
        gmac.setkey(&[3; 36]).unwrap();
        gmac.reinit(&[5; 8]);
        copied!(gmac, AesGmacCtx::default(), 16);

        let mut poly = Chacha20Poly1305Ctx::default();
        poly.setkey(&[3; 36]);
        poly.reinit(&[5; 8]);
        copied!(poly, Chacha20Poly1305Ctx::default(), 16);
    }
}
/* </TESTS> */

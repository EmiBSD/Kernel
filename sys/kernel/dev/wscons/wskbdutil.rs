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

/*-
 * Copyright (c) 1997 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Juergen Hannken-Illjes.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The keysym helpers of `wskbd(4)`: the compose table, the upper case of a keysym, and the
//! loading of a keyboard's keymap from its layout descriptions.
//!
//! Upstream: sys/dev/wscons/wskbdutil.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wskbdutil.rs@e8249449d905
//!
//! A layout ([`WsconsKeydesc`]) is a delta over its base: [`wskbd_load_keymap`] stacks the
//! layout and its bases, sizes the map after the largest key code any of them names, and
//! fills it from the base up, so that the layout's own entries win; [`wskbd_get_mapentry`]
//! looks one key up the same way without building a map (the console keyboard before it
//! attaches). An entry's keysyms fill the four of a [`WsconsKeymap`] ([`fillmapentry`]): one
//! keysym is both groups' plain symbol with its upper case shifted, two are plain and
//! shifted in both groups, three or four set group 2 too. Two keysyms typed after the
//! compose key, or a dead accent and a letter, become one ([`wskbd_compose_value`]).
//!
//! Uncalled until the image flips to the kernel's wscons (N7.9b5): `bsd`'s copy is the one
//! that runs until then (U59).
//!
//! ## Deviations
//! - `compose_tab` is sorted at compile time ([`COMPOSE_TAB`] is the C's table and
//!   [`compose_tab_sorted`] the C's insertion sort, run by `const` evaluation): the C sorts
//!   its static table in place on the first lookup (`compose_tab_inorder`). The binary
//!   search over it is the C's.
//! - [`wskbd_init_keymap`] and [`wskbd_load_keymap`] answer `ENOMEM` when the allocator has
//!   no memory to give, which the C's `M_WAITOK` never returns (it sleeps): `MArray` reports
//!   the allocator's `NULL` before the bridge is registered.
//! - A layout table is a slice: the C's walk to the `map_size == 0` terminator is a walk over
//!   the slice, and an entry's command keysym is looked for only inside the table (the C
//!   reads one keysym past the end of a table whose last entry is a bare key code,
//!   `wskbdutil.c:357` and `:448`).
//! - A negative key code (`wskbd_get_mapentry`'s `kc`, an `int`) matches no entry, as the
//!   C's comparison with the unsigned `KS_VALUE` never does.
//! - [`fillmapentry`] takes the entry's keysyms as a slice (its length is the C's `len`).
//!
//! ## Redesign
//! - `wskbd_init_keymap` and `wskbd_load_keymap` return the map as an owned
//!   [`MArray`]`<`[`WsconsKeymap`]`>` (`mallocarray(9)` of `M_DEVBUF`, as the C's; its length is
//!   the C's `maplen` out-parameter), which frees itself where the C's
//!   `free(sc_map, M_DEVBUF, ...)` runs: LZ's `NonNull` and its `unsafe` writes and slice are
//!   gone.
//! - `const struct wskbd_mapdata *` -> [`Mapdata`], the layouts and the layout in force by
//!   value (two words and a `kbd_t`): a keyboard keeps them in its own cells and lends a copy
//!   for a lookup. `wskbd_get_mapentry` returns the entry instead of filling an
//!   out-parameter.
//! - Cost against the C: the same linear scans over the layout tables, and one allocation
//!   per map, as the C's.

use hal::mem::malloc::{M_WAITOK, MArray};
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::ksym::{
    KB_HANDLEDBYWSKBD, KS_A, KS_Aacute, KS_Acircumflex, KS_Adiaeresis, KS_Agrave, KS_Aring,
    KS_Atilde, KS_C, KS_Ccedilla, KS_Cmd, KS_Cmd1, KS_Cmd2, KS_E, KS_Eacute, KS_Ecircumflex,
    KS_Ediaeresis, KS_Egrave, KS_F1, KS_GROUP_Ascii, KS_GROUP_Command, KS_GROUP_Keycode, KS_I,
    KS_Iacute, KS_Icircumflex, KS_Idiaeresis, KS_Igrave, KS_L2_Scaron, KS_L2_Zcaron, KS_L2_caron,
    KS_L2_scaron, KS_L2_zcaron, KS_N, KS_Ntilde, KS_O, KS_Oacute, KS_Ocircumflex, KS_Odiaeresis,
    KS_Ograve, KS_Otilde, KS_S, KS_U, KS_Uacute, KS_Ucircumflex, KS_Udiaeresis, KS_Ugrave, KS_Y,
    KS_Yacute, KS_Z, KS_a, KS_aacute, KS_acircumflex, KS_acute, KS_adiaeresis, KS_agrave,
    KS_apostrophe, KS_aring, KS_asciicircum, KS_asciitilde, KS_asterisk, KS_at, KS_atilde,
    KS_backslash, KS_bar, KS_braceleft, KS_braceright, KS_bracketleft, KS_bracketright, KS_c,
    KS_ccedilla, KS_cedilla, KS_cent, KS_comma, KS_copyright, KS_currency, KS_dead_abovering,
    KS_dead_acute, KS_dead_caron, KS_dead_cedilla, KS_dead_circumflex, KS_dead_diaeresis,
    KS_dead_grave, KS_dead_tilde, KS_e, KS_eacute, KS_ecircumflex, KS_ediaeresis, KS_egrave,
    KS_exclam, KS_exclamdown, KS_f1, KS_f20, KS_grave, KS_greater, KS_guillemotleft,
    KS_guillemotright, KS_i, KS_iacute, KS_icircumflex, KS_idiaeresis, KS_igrave, KS_l, KS_less,
    KS_minus, KS_n, KS_ntilde, KS_numbersign, KS_o, KS_oacute, KS_ocircumflex, KS_odiaeresis,
    KS_ograve, KS_otilde, KS_parenleft, KS_parenright, KS_plus, KS_question, KS_questiondown,
    KS_quotedbl, KS_s, KS_section, KS_slash, KS_space, KS_sterling, KS_u, KS_uacute,
    KS_ucircumflex, KS_udiaeresis, KS_ugrave, KS_voidSymbol, KS_x, KS_y, KS_yacute, KS_ydiaeresis,
    KS_yen, KS_z, KbdT, KeysymT, WsconsKeydesc, WsconsKeymap, ks_group, ks_value,
};

use crate::assert::kpanic;
use crate::dev::device::M_DEVBUF;

/// `struct compose_tab_s`: two keysyms and the one they compose to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComposeTabS {
    /// `elem`.
    pub elem: [KeysymT; 2],
    /// `result`.
    pub result: KeysymT,
}

/// An entry of [`COMPOSE_TAB`].
const fn ct(a: KeysymT, b: KeysymT, result: KeysymT) -> ComposeTabS {
    ComposeTabS {
        elem: [a, b],
        result,
    }
}

/// `compose_tab[]`, in the C's order.
#[rustfmt::skip]
pub const COMPOSE_TAB: [ComposeTabS; 134] = [
    ct(KS_plus, KS_plus, KS_numbersign),
    ct(KS_a, KS_a, KS_at),
    ct(KS_parenleft, KS_parenleft, KS_bracketleft),
    ct(KS_slash, KS_slash, KS_backslash),
    ct(KS_parenright, KS_parenright, KS_bracketright),
    ct(KS_parenleft, KS_minus, KS_braceleft),
    ct(KS_slash, KS_minus, KS_bar),
    ct(KS_parenright, KS_minus, KS_braceright),
    ct(KS_exclam, KS_exclam, KS_exclamdown),
    ct(KS_c, KS_slash, KS_cent),
    ct(KS_l, KS_minus, KS_sterling),
    ct(KS_y, KS_minus, KS_yen),
    ct(KS_s, KS_o, KS_section),
    ct(KS_x, KS_o, KS_currency),
    ct(KS_c, KS_o, KS_copyright),
    ct(KS_less, KS_less, KS_guillemotleft),
    ct(KS_greater, KS_greater, KS_guillemotright),
    ct(KS_question, KS_question, KS_questiondown),
    ct(KS_dead_acute, KS_space, KS_apostrophe),
    ct(KS_dead_grave, KS_space, KS_grave),
    ct(KS_dead_tilde, KS_space, KS_asciitilde),
    ct(KS_dead_circumflex, KS_space, KS_asciicircum),
    ct(KS_dead_diaeresis, KS_space, KS_quotedbl),
    ct(KS_dead_cedilla, KS_space, KS_comma),
    ct(KS_dead_circumflex, KS_A, KS_Acircumflex),
    ct(KS_dead_diaeresis, KS_A, KS_Adiaeresis),
    ct(KS_dead_grave, KS_A, KS_Agrave),
    ct(KS_dead_abovering, KS_A, KS_Aring),
    ct(KS_dead_tilde, KS_A, KS_Atilde),
    ct(KS_dead_cedilla, KS_C, KS_Ccedilla),
    ct(KS_dead_acute, KS_E, KS_Eacute),
    ct(KS_dead_circumflex, KS_E, KS_Ecircumflex),
    ct(KS_dead_diaeresis, KS_E, KS_Ediaeresis),
    ct(KS_dead_grave, KS_E, KS_Egrave),
    ct(KS_dead_acute, KS_I, KS_Iacute),
    ct(KS_dead_circumflex, KS_I, KS_Icircumflex),
    ct(KS_dead_diaeresis, KS_I, KS_Idiaeresis),
    ct(KS_dead_grave, KS_I, KS_Igrave),
    ct(KS_dead_tilde, KS_N, KS_Ntilde),
    ct(KS_dead_acute, KS_O, KS_Oacute),
    ct(KS_dead_circumflex, KS_O, KS_Ocircumflex),
    ct(KS_dead_diaeresis, KS_O, KS_Odiaeresis),
    ct(KS_dead_grave, KS_O, KS_Ograve),
    ct(KS_dead_tilde, KS_O, KS_Otilde),
    ct(KS_dead_acute, KS_U, KS_Uacute),
    ct(KS_dead_circumflex, KS_U, KS_Ucircumflex),
    ct(KS_dead_diaeresis, KS_U, KS_Udiaeresis),
    ct(KS_dead_grave, KS_U, KS_Ugrave),
    ct(KS_dead_acute, KS_Y, KS_Yacute),
    ct(KS_dead_acute, KS_a, KS_aacute),
    ct(KS_dead_circumflex, KS_a, KS_acircumflex),
    ct(KS_dead_diaeresis, KS_a, KS_adiaeresis),
    ct(KS_dead_grave, KS_a, KS_agrave),
    ct(KS_dead_abovering, KS_a, KS_aring),
    ct(KS_dead_tilde, KS_a, KS_atilde),
    ct(KS_dead_cedilla, KS_c, KS_ccedilla),
    ct(KS_dead_acute, KS_e, KS_eacute),
    ct(KS_dead_circumflex, KS_e, KS_ecircumflex),
    ct(KS_dead_diaeresis, KS_e, KS_ediaeresis),
    ct(KS_dead_grave, KS_e, KS_egrave),
    ct(KS_dead_acute, KS_i, KS_iacute),
    ct(KS_dead_circumflex, KS_i, KS_icircumflex),
    ct(KS_dead_diaeresis, KS_i, KS_idiaeresis),
    ct(KS_dead_grave, KS_i, KS_igrave),
    ct(KS_dead_tilde, KS_n, KS_ntilde),
    ct(KS_dead_acute, KS_o, KS_oacute),
    ct(KS_dead_circumflex, KS_o, KS_ocircumflex),
    ct(KS_dead_diaeresis, KS_o, KS_odiaeresis),
    ct(KS_dead_grave, KS_o, KS_ograve),
    ct(KS_dead_tilde, KS_o, KS_otilde),
    ct(KS_dead_acute, KS_u, KS_uacute),
    ct(KS_dead_circumflex, KS_u, KS_ucircumflex),
    ct(KS_dead_diaeresis, KS_u, KS_udiaeresis),
    ct(KS_dead_grave, KS_u, KS_ugrave),
    ct(KS_dead_acute, KS_y, KS_yacute),
    ct(KS_dead_diaeresis, KS_y, KS_ydiaeresis),
    ct(KS_quotedbl, KS_A, KS_Adiaeresis),
    ct(KS_quotedbl, KS_E, KS_Ediaeresis),
    ct(KS_quotedbl, KS_I, KS_Idiaeresis),
    ct(KS_quotedbl, KS_O, KS_Odiaeresis),
    ct(KS_quotedbl, KS_U, KS_Udiaeresis),
    ct(KS_quotedbl, KS_a, KS_adiaeresis),
    ct(KS_quotedbl, KS_e, KS_ediaeresis),
    ct(KS_quotedbl, KS_i, KS_idiaeresis),
    ct(KS_quotedbl, KS_o, KS_odiaeresis),
    ct(KS_quotedbl, KS_u, KS_udiaeresis),
    ct(KS_quotedbl, KS_y, KS_ydiaeresis),
    ct(KS_acute, KS_A, KS_Aacute),
    ct(KS_asciicircum, KS_A, KS_Acircumflex),
    ct(KS_grave, KS_A, KS_Agrave),
    ct(KS_asterisk, KS_A, KS_Aring),
    ct(KS_asciitilde, KS_A, KS_Atilde),
    ct(KS_cedilla, KS_C, KS_Ccedilla),
    ct(KS_acute, KS_E, KS_Eacute),
    ct(KS_asciicircum, KS_E, KS_Ecircumflex),
    ct(KS_grave, KS_E, KS_Egrave),
    ct(KS_acute, KS_I, KS_Iacute),
    ct(KS_asciicircum, KS_I, KS_Icircumflex),
    ct(KS_grave, KS_I, KS_Igrave),
    ct(KS_asciitilde, KS_N, KS_Ntilde),
    ct(KS_acute, KS_O, KS_Oacute),
    ct(KS_asciicircum, KS_O, KS_Ocircumflex),
    ct(KS_grave, KS_O, KS_Ograve),
    ct(KS_asciitilde, KS_O, KS_Otilde),
    ct(KS_acute, KS_U, KS_Uacute),
    ct(KS_asciicircum, KS_U, KS_Ucircumflex),
    ct(KS_grave, KS_U, KS_Ugrave),
    ct(KS_acute, KS_Y, KS_Yacute),
    ct(KS_acute, KS_a, KS_aacute),
    ct(KS_asciicircum, KS_a, KS_acircumflex),
    ct(KS_grave, KS_a, KS_agrave),
    ct(KS_asterisk, KS_a, KS_aring),
    ct(KS_asciitilde, KS_a, KS_atilde),
    ct(KS_cedilla, KS_c, KS_ccedilla),
    ct(KS_acute, KS_e, KS_eacute),
    ct(KS_asciicircum, KS_e, KS_ecircumflex),
    ct(KS_grave, KS_e, KS_egrave),
    ct(KS_acute, KS_i, KS_iacute),
    ct(KS_asciicircum, KS_i, KS_icircumflex),
    ct(KS_grave, KS_i, KS_igrave),
    ct(KS_asciitilde, KS_n, KS_ntilde),
    ct(KS_acute, KS_o, KS_oacute),
    ct(KS_asciicircum, KS_o, KS_ocircumflex),
    ct(KS_grave, KS_o, KS_ograve),
    ct(KS_asciitilde, KS_o, KS_otilde),
    ct(KS_acute, KS_u, KS_uacute),
    ct(KS_asciicircum, KS_u, KS_ucircumflex),
    ct(KS_grave, KS_u, KS_ugrave),
    ct(KS_acute, KS_y, KS_yacute),
    ct(KS_dead_caron, KS_space, KS_L2_caron),
    ct(KS_dead_caron, KS_S, KS_L2_Scaron),
    ct(KS_dead_caron, KS_Z, KS_L2_Zcaron),
    ct(KS_dead_caron, KS_s, KS_L2_scaron),
    ct(KS_dead_caron, KS_z, KS_L2_zcaron),
];

/// `COMPOSE_SIZE`.
const COMPOSE_SIZE: usize = COMPOSE_TAB.len();

/// `compose_tab`, sorted as the C's first `wskbd_compose_value` sorts it.
static COMPOSE_TAB_SORTED: [ComposeTabS; COMPOSE_SIZE] = compose_tab_sorted(COMPOSE_TAB);

/// `latin1_to_upper[]`: the upper case of each Latin-1 letter, 0 for the rest.
#[rustfmt::skip]
static LATIN1_TO_UPPER: [u8; 256] = [
//      0  8  1  9  2  a  3  b  4  c  5  d  6  e  7  f
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 3
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 3
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 4
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 4
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 5
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 5
    0x00, b'A', b'B', b'C', b'D', b'E', b'F', b'G',         // 6
    b'H', b'I', b'J', b'K', b'L', b'M', b'N', b'O',         // 6
    b'P', b'Q', b'R', b'S', b'T', b'U', b'V', b'W',         // 7
    b'X', b'Y', b'Z', 0x00, 0x00, 0x00, 0x00, 0x00,         // 7
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 8
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 8
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 9
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // 9
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // a
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // a
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // b
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // b
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // c
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // c
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // d
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,         // d
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,         // e
    0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,         // e
    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0x00,         // f
    0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0x00,         // f
];

/// `compose_tab_cmp`: order by the first keysym, then the second.
const fn compose_tab_cmp(i: ComposeTabS, j: ComposeTabS) -> i32 {
    if i.elem[0] == j.elem[0] {
        i.elem[1] as i32 - j.elem[1] as i32
    } else {
        i.elem[0] as i32 - j.elem[0] as i32
    }
}

/// The C's insertion sort of `compose_tab` (the first `wskbd_compose_value`), as a `const
/// fn`.
const fn compose_tab_sorted(mut tab: [ComposeTabS; COMPOSE_SIZE]) -> [ComposeTabS; COMPOSE_SIZE] {
    let mut i = 1;
    while i < COMPOSE_SIZE {
        let v = tab[i];
        // find correct slot, moving others up
        let mut j = i;
        while j > 0 && compose_tab_cmp(v, tab[j - 1]) < 0 {
            tab[j] = tab[j - 1];
            j -= 1;
        }
        tab[j] = v;
        i += 1;
    }
    tab
}

/// `wskbd_compose_value`: the keysym `compose_buf`'s two compose to, `KS_voidSymbol` if
/// none.
pub fn wskbd_compose_value(compose_buf: &[KeysymT; 2]) -> KeysymT {
    let tab = &COMPOSE_TAB_SORTED;

    let mut j = 0;
    let mut i = COMPOSE_SIZE;
    while i != 0 {
        let e = &tab[j + i / 2];
        let r = if e.elem[0] == compose_buf[0] {
            if e.elem[1] == compose_buf[1] {
                return e.result;
            }
            e.elem[1] < compose_buf[1]
        } else {
            e.elem[0] < compose_buf[0]
        };
        if r {
            j += i / 2 + 1;
            i -= 1;
        }
        i /= 2;
    }

    KS_voidSymbol
}

/// `ksym_upcase`: the upper case of a keysym: `KS_F*` for `KS_f*`, the capital of a Latin-1
/// letter, itself otherwise.
pub fn ksym_upcase(ksym: KeysymT) -> KeysymT {
    if (KS_f1..=KS_f20).contains(&ksym) {
        return KS_F1 - KS_f1 + ksym;
    }

    if ks_group(u32::from(ksym)) == KS_GROUP_Ascii
        && ksym <= 0xff
        && LATIN1_TO_UPPER[ksym as usize] != 0x00
    {
        return KeysymT::from(LATIN1_TO_UPPER[ksym as usize]);
    }

    ksym
}

/// `fillmapentry`: the groups of `mapentry` from an entry's keysyms `kp` (0 to 4 of them).
pub fn fillmapentry(kp: &[KeysymT], mapentry: &mut WsconsKeymap) {
    match kp.len() {
        0 => {
            mapentry.group1[0] = KS_voidSymbol;
            mapentry.group1[1] = KS_voidSymbol;
            mapentry.group2[0] = KS_voidSymbol;
            mapentry.group2[1] = KS_voidSymbol;
        }
        1 => {
            mapentry.group1[0] = kp[0];
            mapentry.group1[1] = ksym_upcase(kp[0]);
            mapentry.group2[0] = mapentry.group1[0];
            mapentry.group2[1] = mapentry.group1[1];
        }
        2 => {
            mapentry.group1[0] = kp[0];
            mapentry.group1[1] = kp[1];
            mapentry.group2[0] = mapentry.group1[0];
            mapentry.group2[1] = mapentry.group1[1];
        }
        3 => {
            mapentry.group1[0] = kp[0];
            mapentry.group1[1] = kp[1];
            mapentry.group2[0] = kp[2];
            mapentry.group2[1] = ksym_upcase(kp[2]);
        }
        4 => {
            mapentry.group1[0] = kp[0];
            mapentry.group1[1] = kp[1];
            mapentry.group2[0] = kp[2];
            mapentry.group2[1] = kp[3];
        }
        _ => {}
    }
}

/// Whether `ks` is an entry's command keysym (`KS_GROUP_Command`, `KS_Cmd`, `KS_Cmd1` or
/// `KS_Cmd2`).
fn is_command(ks: KeysymT) -> bool {
    ks_group(u32::from(ks)) == KS_GROUP_Command || ks == KS_Cmd || ks == KS_Cmd1 || ks == KS_Cmd2
}

/// The number of keysyms from `kp`'s start up to the next key code (or the end).
fn entry_len(kp: &[KeysymT]) -> usize {
    kp.iter()
        .position(|&k| ks_group(u32::from(k)) == KS_GROUP_Keycode)
        .unwrap_or(kp.len())
}

/// The description of layout `cur` among `keydesc` (the C's walk to the terminator).
fn find_keydesc(keydesc: &'static [WsconsKeydesc], cur: KbdT) -> Option<&'static WsconsKeydesc> {
    keydesc
        .iter()
        .take_while(|mp| mp.map_size > 0)
        .find(|mp| mp.name == cur)
}

/// `struct wskbd_mapdata` as the helpers read it: the layouts a keyboard knows and the layout
/// in force.
#[derive(Clone, Copy, Debug)]
pub struct Mapdata {
    /// `keydesc`: the layouts.
    pub keydesc: &'static [WsconsKeydesc],
    /// `layout`: the layout in force (`KB_*`).
    pub layout: KbdT,
}

/// An entry whose every keysym is `KS_voidSymbol`.
pub const VOID_ENTRY: WsconsKeymap = WsconsKeymap {
    command: KS_voidSymbol,
    group1: [KS_voidSymbol; 2],
    group2: [KS_voidSymbol; 2],
};

/// `wskbd_get_mapentry`: the keymap entry of key code `kc` in `mapdata`'s layout (and its
/// bases), without building the map; every keysym `KS_voidSymbol` for a key no layer has.
pub fn wskbd_get_mapentry(mapdata: &Mapdata, kc: i32) -> WsconsKeymap {
    let mut mapentry = VOID_ENTRY;
    let Ok(kc) = u32::try_from(kc) else {
        return mapentry;
    };

    let mut cur = mapdata.layout & !KB_HANDLEDBYWSKBD;
    while cur != 0 {
        // If map not found, return
        let Some(mp) = find_keydesc(mapdata.keydesc, cur) else {
            return mapentry;
        };

        let map = mp.map;
        let mut k = 0;
        while let Some(&ks) = map.get(k) {
            k += 1;
            if ks_group(u32::from(ks)) != KS_GROUP_Keycode || ks_value(u32::from(ks)) != kc {
                continue;
            }
            // First skip keycode and possible command
            if let Some(&c) = map.get(k)
                && is_command(c)
            {
                mapentry.command = c;
                k += 1;
            }

            let rest = map.get(k..).unwrap_or(&[]);
            let l = entry_len(rest);
            if l > 4 {
                kpanic(format_args!(
                    "wskbd_get_mapentry: {}({}): bad entry",
                    mp.name,
                    rest.first().copied().unwrap_or(0)
                ));
            }
            fillmapentry(rest.get(..l).unwrap_or(&[]), &mut mapentry);
            return mapentry;
        }

        cur = mp.base;
    }
    mapentry
}

/// `wskbd_init_keymap`: a map of `maplen` entries, every keysym `KS_voidSymbol`; `ENOMEM`
/// when the allocator has no memory (the module's deviations).
pub fn wskbd_init_keymap(maplen: usize) -> Result<MArray<WsconsKeymap>, Errno> {
    MArray::new(M_DEVBUF, M_WAITOK, maplen, |_| VOID_ENTRY).ok_or(Errno::ENOMEM)
}

/// `wskbd_load_keymap`: the map of `layout` built from `mapdata`'s descriptions (`mapdata`'s
/// own layout only names the chain in the recursion's panic): `EINVAL` if a layout of the
/// chain is missing.
pub fn wskbd_load_keymap(mapdata: &Mapdata, layout: KbdT) -> Result<MArray<WsconsKeymap>, Errno> {
    let mut stack: [Option<&'static WsconsKeydesc>; 10] = [None; 10];
    let mut stack_ptr = 0;

    let mut cur = layout & !KB_HANDLEDBYWSKBD;
    while cur != 0 {
        let mp = find_keydesc(mapdata.keydesc, cur);

        if stack_ptr == stack.len() {
            kpanic(format_args!(
                "wskbd_load_keymap: {}: recursion too deep",
                mapdata.layout
            ));
        }
        let Some(mp) = mp else {
            return Err(Errno::EINVAL);
        };

        stack[stack_ptr] = Some(mp);
        cur = mp.base;
        stack_ptr += 1;
    }
    let stack = &stack[..stack_ptr];

    let mut i = 0;
    for mp in stack.iter().rev().flatten() {
        for &k in mp.map {
            if ks_group(u32::from(k)) == KS_GROUP_Keycode {
                i = i.max(ks_value(u32::from(k)) as usize);
            }
        }
    }

    let mut map = wskbd_init_keymap(i + 1)?;

    for mp in stack.iter().rev().flatten() {
        let m = mp.map;
        let mut k = 0;
        while let Some(&ks) = m.get(k) {
            if ks_group(u32::from(ks)) != KS_GROUP_Keycode {
                kpanic(format_args!(
                    "wskbd_load_keymap: {}({}): bad entry",
                    mp.name, ks
                ));
            }

            // Within the map: `i` is the largest key code of the chain.
            let kc = ks_value(u32::from(ks)) as usize;
            k += 1;

            let Some(entry) = map.get_mut(kc) else {
                kpanic(format_args!("wskbd_load_keymap: {kc}: not in the map"));
            };

            if let Some(&c) = m.get(k)
                && is_command(c)
            {
                entry.command = c;
                k += 1;
            }

            let rest = m.get(k..).unwrap_or(&[]);
            let l = entry_len(rest);

            if l > 4 {
                kpanic(format_args!(
                    "wskbd_load_keymap: {}({}): bad entry",
                    mp.name,
                    rest.first().copied().unwrap_or(0)
                ));
            }

            fillmapentry(rest.get(..l).unwrap_or(&[]), entry);
            k += l;
        }
    }

    Ok(map)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the keysym helpers: the upper case, the compose table, the map entries,
    // and the keymaps of a small table of layouts (a US base, a German delta over it, a
    // German variant over that) built both ways (`wskbd_load_keymap` against
    // `wskbd_get_mapentry` for every key of every layout). `bsd`'s tests ran the same checks
    // over `ukbdmap.rs`'s tables, which are `bsd`'s until the USB keyboard moves.

    use super::*;
    use crate::testutil;
    use sysdefs::dev::wscons::ksym::{
        KB_APPLE, KB_DE, KB_DEFAULT, KB_HU, KB_NODEAD, KB_PT, KB_US, KS_1, KS_2, KS_3, KS_7, KS_8,
        KS_Alt_L, KS_AudioMute, KS_B, KS_Caps_Lock, KS_Cmd_BacklightToggle, KS_Cmd_Debugger,
        KS_Cmd_Screen0, KS_Cmd_Screen1, KS_Cmd_ScrollBack, KS_Control_L, KS_Escape, KS_F2, KS_F20,
        KS_Hold_Screen, KS_KP_1, KS_KP_End, KS_Meta_R, KS_Mode_switch, KS_Multi_key, KS_Num_Lock,
        KS_Prior, KS_Q, KS_Return, KS_Shift_L, KS_THORN, KS_ampersand, KS_b, KS_d, KS_division,
        KS_equal, KS_f2, KS_q, KS_thorn, ks_keycode,
    };

    /// `KC(n)`: the keysym of key code `n`.
    pub(crate) const fn kc(n: u32) -> KeysymT {
        ks_keycode(n) as KeysymT
    }

    /// The US layout of the test table: USB key codes, as `ukbdmap.c`'s.
    #[rustfmt::skip]
    static MAP_US: [KeysymT; 74] = [
        kc(4), KS_a,
        kc(6), KS_c,
        kc(8), KS_e,
        kc(20), KS_q,
        kc(28), KS_y,
        kc(29), KS_z,
        kc(30), KS_1, KS_exclam,
        kc(31), KS_2, KS_at,
        kc(32), KS_3, KS_numbersign,
        kc(36), KS_7, KS_ampersand,
        kc(37), KS_8, KS_asterisk,
        kc(40), KS_Return,
        kc(41), KS_Cmd_Debugger, KS_Escape,
        kc(44), KS_space,
        kc(46), KS_equal, KS_plus,
        kc(57), KS_Caps_Lock,
        kc(58), KS_Cmd_Screen0, KS_f1, KS_F1,
        kc(59), KS_Cmd_Screen1, KS_f2, KS_F2,
        kc(71), KS_Hold_Screen,
        kc(75), KS_Cmd_ScrollBack, KS_Prior,
        kc(83), KS_Num_Lock,
        kc(89), KS_KP_End, KS_KP_1,
        kc(127), KS_AudioMute,
        kc(224), KS_Cmd1, KS_Control_L,
        kc(225), KS_Shift_L,
        kc(226), KS_Cmd2, KS_Alt_L,
        kc(230), KS_Cmd2, KS_Mode_switch, KS_Multi_key,
        kc(231), KS_Cmd_BacklightToggle, KS_Meta_R,
    ];

    /// The German layout: a delta over [`MAP_US`].
    #[rustfmt::skip]
    static MAP_DE: [KeysymT; 11] = [
        kc(20), KS_q, KS_Q, KS_at,
        kc(28), KS_z,
        kc(29), KS_y,
        kc(46), KS_dead_acute, KS_dead_grave,
    ];

    /// German without dead accents: a delta over [`MAP_DE`].
    #[rustfmt::skip]
    static MAP_DE_NODEAD: [KeysymT; 3] = [
        kc(46), KS_apostrophe, KS_grave,
    ];

    /// A layout whose entry has five keysyms.
    #[rustfmt::skip]
    static MAP_BAD: [KeysymT; 6] = [
        kc(4), KS_a, KS_b, KS_c, KS_d, KS_e,
    ];

    /// The test table of layouts.
    pub(crate) static TEST_KEYDESC: [WsconsKeydesc; 4] = [
        WsconsKeydesc {
            name: KB_US,
            base: 0,
            map_size: MAP_US.len() as i32,
            map: &MAP_US,
        },
        WsconsKeydesc {
            name: KB_DE,
            base: KB_US,
            map_size: MAP_DE.len() as i32,
            map: &MAP_DE,
        },
        WsconsKeydesc {
            name: KB_DE | KB_NODEAD,
            base: KB_DE,
            map_size: MAP_DE_NODEAD.len() as i32,
            map: &MAP_DE_NODEAD,
        },
        WsconsKeydesc {
            name: KB_PT,
            base: 0,
            map_size: MAP_BAD.len() as i32,
            map: &MAP_BAD,
        },
    ];

    /// The test table with `layout` in force.
    pub(crate) fn mapdata(layout: KbdT) -> Mapdata {
        Mapdata {
            keydesc: &TEST_KEYDESC,
            layout,
        }
    }

    /// The map `wskbd_load_keymap` builds for `layout`.
    fn load(layout: KbdT) -> MArray<WsconsKeymap> {
        testutil::install();
        wskbd_load_keymap(&mapdata(layout), layout).unwrap()
    }

    #[test]
    fn upcase_of_letters_and_function_keys() {
        assert_eq!(ksym_upcase(KS_a), KS_A);
        assert_eq!(ksym_upcase(KS_z), KS_Z);
        assert_eq!(ksym_upcase(KS_agrave), KS_Agrave);
        assert_eq!(ksym_upcase(KS_thorn), KS_THORN);
        assert_eq!(
            ksym_upcase(KS_ydiaeresis),
            KS_ydiaeresis,
            "no Latin-1 capital"
        );
        assert_eq!(ksym_upcase(KS_division), KS_division);
        assert_eq!(ksym_upcase(KS_1), KS_1);
        assert_eq!(ksym_upcase(KS_A), KS_A);
        assert_eq!(ksym_upcase(KS_f1), KS_F1);
        assert_eq!(ksym_upcase(KS_f20), KS_F20);
        assert_eq!(ksym_upcase(KS_Return), KS_Return);
    }

    #[test]
    fn compose_table_is_sorted_and_every_pair_is_found() {
        let sorted = &COMPOSE_TAB_SORTED;
        for w in sorted.windows(2) {
            assert!(compose_tab_cmp(w[0], w[1]) <= 0, "{w:?}");
        }
        for e in &COMPOSE_TAB {
            assert!(sorted.contains(e));
            assert_eq!(wskbd_compose_value(&e.elem), e.result, "{e:?}");
        }
        assert_eq!(wskbd_compose_value(&[KS_a, KS_a]), KS_at);
        assert_eq!(wskbd_compose_value(&[KS_dead_acute, KS_e]), KS_eacute);
        assert_eq!(wskbd_compose_value(&[KS_dead_caron, KS_s]), KS_L2_scaron);
        assert_eq!(wskbd_compose_value(&[KS_e, KS_dead_acute]), KS_voidSymbol);
        assert_eq!(wskbd_compose_value(&[KS_x, KS_x]), KS_voidSymbol);
    }

    #[test]
    fn fillmapentry_by_number_of_keysyms() {
        let mut m = WsconsKeymap::default();
        fillmapentry(&[], &mut m);
        assert_eq!(
            (m.group1, m.group2),
            ([KS_voidSymbol; 2], [KS_voidSymbol; 2])
        );
        fillmapentry(&[KS_b], &mut m);
        assert_eq!((m.group1, m.group2), ([KS_b, KS_B], [KS_b, KS_B]));
        fillmapentry(&[KS_1, KS_exclam], &mut m);
        assert_eq!((m.group1, m.group2), ([KS_1, KS_exclam], [KS_1, KS_exclam]));
        fillmapentry(&[KS_q, KS_Q, KS_at], &mut m);
        assert_eq!((m.group1, m.group2), ([KS_q, KS_Q], [KS_at, KS_at]));
        fillmapentry(&[KS_e, KS_E, KS_currency, KS_cent], &mut m);
        assert_eq!((m.group1, m.group2), ([KS_e, KS_E], [KS_currency, KS_cent]));
    }

    #[test]
    fn us_keymap() {
        let map = load(KB_US | KB_DEFAULT);
        assert_eq!(map.len(), 232, "up to KC(231)");
        assert_eq!(map[4].group1, [KS_a, KS_A]);
        assert_eq!(map[4].command, KS_voidSymbol);
        assert_eq!(map[30].group1, [KS_1, KS_exclam]);
        assert_eq!(map[40].group1[0], KS_Return);
        assert_eq!(map[41].command, KS_Cmd_Debugger);
        assert_eq!(map[41].group1[0], KS_Escape);
        assert_eq!(map[58].command, KS_Cmd_Screen0);
        assert_eq!(map[58].group1, [KS_f1, KS_F1]);
        assert_eq!(map[89].group1, [KS_KP_End, KS_KP_1]);
        assert_eq!(map[224].command, KS_Cmd1);
        assert_eq!(map[224].group1[0], KS_Control_L);
        assert_eq!(map[0].group1, [KS_voidSymbol; 2], "an unused code");
    }

    #[test]
    fn german_keymap_is_a_delta_over_us() {
        let map = load(KB_DE);
        assert_eq!(map[28].group1, [KS_z, KS_Z], "y and z swap");
        assert_eq!(map[29].group1, [KS_y, KS_Y]);
        assert_eq!(map[4].group1, [KS_a, KS_A], "from the base");
        assert_eq!(map[20].group2, [KS_at, KS_at]);
        assert_eq!(map[46].group1, [KS_dead_acute, KS_dead_grave]);
        // A variant over a variant: de.nodead over de over us.
        let map = load(KB_DE | KB_NODEAD);
        assert_eq!(map[28].group1, [KS_z, KS_Z]);
        assert_eq!(map[46].group1, [KS_apostrophe, KS_grave]);
    }

    #[test]
    fn every_layout_loads_and_matches_the_lookup_of_each_key() {
        // The lookup stops at the first layer that has the key, the load fills each layer
        // over the one below: a command of the base stays in the loaded map where a layer
        // redefines the key without one (the C's two functions differ there too).
        for kd in TEST_KEYDESC.iter().filter(|kd| kd.name != KB_PT) {
            let map = load(kd.name);
            let md = mapdata(kd.name);
            for (code, want) in map.iter().enumerate() {
                let got = wskbd_get_mapentry(&md, i32::try_from(code).unwrap());
                assert_eq!(
                    (got.group1, got.group2),
                    (want.group1, want.group2),
                    "layout {:#x} key {code}",
                    kd.name
                );
                if got.command != KS_voidSymbol {
                    assert_eq!(
                        got.command, want.command,
                        "layout {:#x} key {code}",
                        kd.name
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_layout_is_einval() {
        testutil::install();
        assert_eq!(
            wskbd_load_keymap(&mapdata(KB_US), KB_HU | KB_APPLE).err(),
            Some(Errno::EINVAL)
        );
        let e = wskbd_get_mapentry(&mapdata(KB_HU | KB_APPLE), 4);
        assert_eq!(e.group1, [KS_voidSymbol; 2]);
    }

    #[test]
    fn init_keymap_is_void() {
        testutil::install();
        let map = wskbd_init_keymap(3).unwrap();
        assert_eq!(map.len(), 3);
        for e in map.iter() {
            assert_eq!(*e, VOID_ENTRY);
        }
        // `malloc(0)` is a block too, as the C asks for one: an empty map.
        assert_eq!(wskbd_init_keymap(0).unwrap().len(), 0);
    }

    #[test]
    fn negative_and_unknown_key_codes_have_no_symbols() {
        let md = mapdata(KB_US);
        assert_eq!(wskbd_get_mapentry(&md, -1), VOID_ENTRY);
        assert_eq!(wskbd_get_mapentry(&md, i32::MIN), VOID_ENTRY);
        assert_eq!(wskbd_get_mapentry(&md, 5), VOID_ENTRY);
        assert_eq!(wskbd_get_mapentry(&md, 41).command, KS_Cmd_Debugger);
    }

    #[test]
    #[should_panic(expected = "bad entry")]
    fn an_entry_of_five_keysyms_panics_like_the_c() {
        testutil::install();
        let _ = wskbd_load_keymap(&mapdata(KB_PT), KB_PT);
    }

    /// The compose table against the C's: same pairs, same results, same order.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn compose_table_matches_the_c() {
        let path = crate::reftest::openbsd_src().join("sys/dev/wscons/wskbdutil.c");
        let text = std::fs::read_to_string(path).unwrap();
        let defs = crate::reftest::defines("sys/dev/wscons/wsksymdef.h");
        let ks = |name: &str| crate::reftest::int(&defs, name).unwrap() as KeysymT;
        let mut c = std::vec::Vec::new();
        for line in text.lines() {
            let l = line.trim();
            let Some(rest) = l.strip_prefix("{ {") else {
                continue;
            };
            let names: std::vec::Vec<&str> = rest
                .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .filter(|s| s.starts_with("KS_"))
                .collect();
            assert_eq!(names.len(), 3, "{l}");
            c.push(ct(ks(names[0]), ks(names[1]), ks(names[2])));
        }
        assert_eq!(&c[..], &COMPOSE_TAB[..]);
    }
}
/* </TESTS> */

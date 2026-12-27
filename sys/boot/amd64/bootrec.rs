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
//! The bytes of amd64's boot argument records (`sysdefs::dev::biosvar`), as `addbootarg` takes
//! them: the C passes each structure's address and size, and here each is written out field by
//! field, with no view of its memory and no `unsafe`.

use alloc::vec::Vec;
use core::mem::{offset_of, size_of};

use crate::biosvar::{
    BiosBootduid, BiosConsdev, BiosDdb, BiosDiskinfo, BiosEfiinfo, BiosMemmap, BiosUcode,
};

/// A record of the boot arguments.
pub trait BootRecord {
    /// The structure's bytes, in memory order.
    fn to_bytes(&self) -> Vec<u8>;
}

/// Implements [`BootRecord`] for structures of integers. The fields listed are all of the
/// structure's (the pattern has no `..`) and in its order (asserted), and `abi_pod!` proves in
/// `sysdefs` that they tile it: so their bytes, one after the other, are the structure's.
macro_rules! boot_record {
    ($($ty:ident { $($field:ident),+ $(,)? })+) => {$(
        impl BootRecord for $ty {
            fn to_bytes(&self) -> Vec<u8> {
                let $ty { $($field),+ } = *self;
                let mut bytes = Vec::with_capacity(size_of::<$ty>());
                $(bytes.extend_from_slice(&$field.to_ne_bytes());)+
                bytes
            }
        }

        const _: () = {
            let offsets = [$(offset_of!($ty, $field)),+];
            let mut i = 1;
            while i < offsets.len() {
                assert!(offsets[i - 1] < offsets[i], "boot_record!: fields out of order");
                i += 1;
            }
        };
    )+};
}

boot_record! {
    BiosMemmap { addr, size, r#type }
    BiosDiskinfo {
        bios_number, bios_cylinders, bios_heads, bios_sectors, bios_edd, bsd_dev, checksum, flags,
    }
    BiosConsdev { consdev, conspeed, consaddr, consfreq, flags, reg_width, reg_shift }
    BiosDdb { db_console }
    BiosEfiinfo {
        config_acpi, config_smbios, fb_addr, fb_size, fb_height, fb_width, fb_pixpsl, fb_red_mask,
        fb_green_mask, fb_blue_mask, fb_reserved_mask, flags, mmap_desc_ver, mmap_desc_size,
        mmap_size, mmap_start, system_table, config_esrt,
    }
    BiosUcode { uc_addr, uc_size }
}

impl BootRecord for BiosBootduid {
    fn to_bytes(&self) -> Vec<u8> {
        self.duid.to_vec()
    }
}
/* </CODE> */

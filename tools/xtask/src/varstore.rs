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
//! An empty EFI variable store for amd64's EDK2 (OVMF), as its flash holds one.
//!
//! QEMU 11 ships the firmware's code (`edk2-x86_64-code.fd`) and no longer the store's template,
//! and the firmware refuses a flash without a store's headers. So xtask writes one, for each VM
//! in its run's directory: nothing but headers, whose shapes are the UEFI Platform
//! Initialization specification's (the firmware volume) and EDK2's (`VariableFormat.h`,
//! `WorkingBlockHeader.h`), and whose sizes are those EDK2 gives a 4 MiB OVMF
//! (`OvmfPkg/VarStore.fdf.inc`), which QEMU's is: 0x37c000 bytes of code after 0x84000 of store.
//!
//! | offset | what |
//! |---|---|
//! | 0 | the firmware volume's header, then the variable store's, then the variables: erased |
//! | 0x40000 | the event log: erased |
//! | 0x41000 | the header of the fault tolerant write's working block |
//! | 0x42000 | its spare block, as long as all of the above: erased |

/// The store's length, and the erase block's.
const LENGTH: u64 = 0x84000;
const BLOCK: u32 = 0x1000;
/// The variables' part of it.
const VARIABLES: u32 = 0x40000;
/// The working block, and its length.
const WORKING: usize = 0x41000;
const WORKING_LENGTH: u32 = 0x1000;
/// The firmware volume header's length, with its one entry of the block map and the end's.
const VOLUME_HEADER: u16 = 0x48;

/// `gEfiSystemNvDataFvGuid`: fff12b8d-7696-4c8b-a985-2747075b4f50, as memory has it.
const NV_DATA: [u8; 16] = [
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50,
];
/// `gEfiAuthenticatedVariableGuid`: aaf32c78-947b-439a-a180-2e144ec37792.
const AUTHENTICATED: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];
/// `gEdkiiWorkingBlockSignatureGuid`: 9e58292b-7c68-497d-a0ce-6500fd9f1b95.
const WORKING_BLOCK: [u8; 16] = [
    0x2b, 0x29, 0x58, 0x9e, 0x68, 0x7c, 0x7d, 0x49, 0xa0, 0xce, 0x65, 0x00, 0xfd, 0x9f, 0x1b, 0x95,
];
/// `EFI_FVB_ATTRIBUTES_2`: read, write and lock enabled or possible, sticky writes, a memory
/// mapped volume, erased bits are 1.
const ATTRIBUTES: u32 = 0x0004_feff;

/// The CRC-32 of zlib and of EFI, bit by bit.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |c, _| {
            (c >> 1) ^ if c & 1 == 1 { 0xedb8_8320 } else { 0 }
        })
    })
}

/// The store, erased, with its three headers.
pub(crate) fn empty_amd64() -> Vec<u8> {
    let mut volume = vec![0u8; 16]; // ZeroVector
    volume.extend(NV_DATA);
    volume.extend(LENGTH.to_le_bytes());
    volume.extend(b"_FVH");
    volume.extend(ATTRIBUTES.to_le_bytes());
    volume.extend(VOLUME_HEADER.to_le_bytes());
    volume.extend([0; 2]); // Checksum, below
    volume.extend([0; 2]); // ExtHeaderOffset
    volume.extend([0, 2]); // Reserved, Revision
    volume.extend((LENGTH as u32 / BLOCK).to_le_bytes());
    volume.extend(BLOCK.to_le_bytes());
    volume.extend([0; 8]); // the block map's end
    let words = volume.as_chunks().0.iter();
    let sum = words.fold(0u16, |s, &w| s.wrapping_add(u16::from_le_bytes(w)));
    volume[50..52].copy_from_slice(&sum.wrapping_neg().to_le_bytes());

    // VARIABLE_STORE_HEADER: formatted (0x5a) and healthy (0xfe).
    volume.extend(AUTHENTICATED);
    volume.extend((VARIABLES - u32::from(VOLUME_HEADER)).to_le_bytes());
    volume.extend([0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);

    // EFI_FAULT_TOLERANT_WORKING_BLOCK_HEADER: its CRC is of the header with the CRC and the
    // state erased; then the state, valid (0xfe), and the write queue, the rest of the block.
    let mut working = WORKING_BLOCK.to_vec();
    working.extend([0xff; 8]);
    working.extend(u64::from(WORKING_LENGTH - 32).to_le_bytes());
    let crc = crc32(&working);
    working[16..20].copy_from_slice(&crc.to_le_bytes());
    working[20] = 0xfe;

    let mut store = vec![0xff; LENGTH as usize];
    store[..volume.len()].copy_from_slice(&volume);
    store[WORKING..WORKING + working.len()].copy_from_slice(&working);
    store
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The headers of the template QEMU 10 shipped (`edk2-i386-vars.fd`), byte for byte.
    #[test]
    fn the_store_is_the_template_qemu_shipped() {
        let s = empty_amd64();
        assert_eq!(s.len(), 540_672);
        let hex = |r: std::ops::Range<usize>| -> String {
            s[r].iter().map(|b| format!("{b:02x}")).collect()
        };
        assert_eq!(
            hex(0..0x64),
            "00000000000000000000000000000000\
             8d2bf1ff96768b4ca9852747075b4f50\
             00400800000000005f465648fffe0400\
             4800afb8000000028400000000100000\
             0000000000000000782cf3aa7b949a43\
             a1802e144ec37792b8ff03005afe0000\
             00000000"
        );
        assert_eq!(
            hex(WORKING..WORKING + 32),
            "2b29589e687c7d49a0ce6500fd9f1b952caf2c64feffffffe00f000000000000"
        );
        let headers = [0..0x64, WORKING..WORKING + 32];
        assert!(
            s.iter()
                .enumerate()
                .all(|(i, &b)| b == 0xff || headers.iter().any(|r| r.contains(&i)))
        );
    }

    #[test]
    fn crc32_is_zlibs() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
/* </TESTS> */

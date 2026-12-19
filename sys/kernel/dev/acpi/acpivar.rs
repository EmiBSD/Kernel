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
 * Copyright (c) 2005 Thorsten Lockert <tholo@sigmasoft.com>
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
//! `<dev/acpi/acpivar.h>` in the kernel: what the AML interpreter needs of it so far
//! (N7.11a part B): the fixed registers' indices, the direction of an access, the global
//! lock's bits and the record of a loaded table. acpi0's softc, its attach arguments and
//! the rest of the header come with acpi(4)'s core (part C); until then `bsd`'s copy
//! (`dev/acpi/acpivar.rs`) is the one the image runs.
//!
//! Upstream: sys/dev/acpi/acpivar.h @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpivar.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own in these items.
//!
//! ## Redesign
//! - `TAILQ_HEAD(acpi_devlist_head, acpi_devlist)` is a `Vec` of [`AcpiDevlist`], as in LZ:
//!   the lists are built by `acpi_getdevlist` and dropped by `acpi_freedevlist`, never
//!   shared; a device is its node's [`NodeId`].
//! - `struct acpi_q` is [`AcpiQ`], a copy of the table's id and of its bytes (a
//!   `&'static [u8]`: the copy `acpi_maptable` makes is never freed, as in C), kept by value
//!   in acpi0's table list (`acpi.rs`'s `ACPI_TABLES`), where LZ linked a raw `q_table`
//!   pointer and a `SIMPLEQ` entry.

use alloc::vec::Vec;

use super::amltypes::NodeId;

/// `ACPIREG_PM1A_STS`: the index of a fixed register in `sc_pmregs`.
pub const ACPIREG_PM1A_STS: i32 = 0x00;
/// `ACPIREG_PM1A_EN`.
pub const ACPIREG_PM1A_EN: i32 = 0x01;
/// `ACPIREG_PM1A_CNT`.
pub const ACPIREG_PM1A_CNT: i32 = 0x02;
/// `ACPIREG_PM1B_STS`.
pub const ACPIREG_PM1B_STS: i32 = 0x03;
/// `ACPIREG_PM1B_EN`.
pub const ACPIREG_PM1B_EN: i32 = 0x04;
/// `ACPIREG_PM1B_CNT`.
pub const ACPIREG_PM1B_CNT: i32 = 0x05;
/// `ACPIREG_PM2_CNT`.
pub const ACPIREG_PM2_CNT: i32 = 0x06;
/// `ACPIREG_PM_TMR`.
pub const ACPIREG_PM_TMR: i32 = 0x07;
/// `ACPIREG_GPE0_STS`.
pub const ACPIREG_GPE0_STS: i32 = 0x08;
/// `ACPIREG_GPE0_EN`.
pub const ACPIREG_GPE0_EN: i32 = 0x09;
/// `ACPIREG_GPE1_STS`.
pub const ACPIREG_GPE1_STS: i32 = 0x0A;
/// `ACPIREG_GPE1_EN`.
pub const ACPIREG_GPE1_EN: i32 = 0x0B;
/// `ACPIREG_SMICMD`.
pub const ACPIREG_SMICMD: i32 = 0x0C;
/// `ACPIREG_MAXREG`: the number of mapped registers.
pub const ACPIREG_MAXREG: usize = 0x0D;

/// `ACPIREG_PM1_STS`: a special register, both PM1 status blocks.
pub const ACPIREG_PM1_STS: i32 = 0x0E;
/// `ACPIREG_PM1_EN`.
pub const ACPIREG_PM1_EN: i32 = 0x0F;
/// `ACPIREG_PM1_CNT`.
pub const ACPIREG_PM1_CNT: i32 = 0x10;
/// `ACPIREG_GPE_STS`.
pub const ACPIREG_GPE_STS: i32 = 0x11;
/// `ACPIREG_GPE_EN`.
pub const ACPIREG_GPE_EN: i32 = 0x12;

/// `ACPI_IOREAD`: the direction of `acpi_gasio`/`acpi_genio` and of field accesses.
pub const ACPI_IOREAD: i32 = 0;
/// `ACPI_IOWRITE`.
pub const ACPI_IOWRITE: i32 = 1;

/// `GL_BIT_PENDING`: the firmware waits for the global lock (section 5.2.10.1).
pub const GL_BIT_PENDING: u32 = 0x01;
/// `GL_BIT_OWNED`.
pub const GL_BIT_OWNED: u32 = 0x02;

/// `struct acpi_devlist`: one device of a `_EDL`/`_EJD`-style package.
pub struct AcpiDevlist {
    /// `dev_node`.
    pub dev_node: NodeId,
}

/// `struct acpi_devlist_head`.
pub type AcpiDevlistHead = Vec<AcpiDevlist>;

/// `struct acpi_q`: a table `acpi_maptable` copied, in acpi0's list (`sc_tables`).
#[derive(Clone, Copy)]
pub struct AcpiQ {
    /// `q_id`: the table's index, also the DDB handle `Load` returns.
    pub q_id: i32,
    /// `q_table`: the copy of the table (`struct acpi_table_header` first), for good.
    pub q_table: &'static [u8],
}
/* </CODE> */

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
 * Copyright (c) 2005 Marco Peereboom <marco@openbsd.org>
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
 * Copyright (c) 2005 Jordan Hargrave <jordan@openbsd.org>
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
//! The AML interpreter: `<dev/acpi/dsdt.h>` (the parser's scope, the resource descriptors,
//! the `_OSI` table) and `dev/acpi/dsdt.c` (the namespace, the value routines, the parser
//! and evaluator, operation regions and fields, and the external API the ACPI drivers call:
//! `aml_evalnode`, `aml_evalname`, `aml_evalinteger`, `aml_searchname`, `aml_find_node`,
//! `aml_walknodes`, `aml_parse_resource`, ...).
//!
//! Upstream: sys/dev/acpi/dsdt.h @ 3ce1f3f79392
//! Upstream: sys/dev/acpi/dsdt.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/dsdt.rs@e8249449d905
//!
//! `acpi.c` loads the DSDT and the SSDTs and hands their byte code to [`acpi_parse_aml`],
//! which builds the namespace under [`aml_root`] by running the tables' top-level terms.
//! Drivers then find their devices ([`aml_find_node`], [`aml_searchname`]) and evaluate
//! names and methods ([`aml_evalname`], [`aml_evalinteger`]); methods read and write
//! hardware through operation regions, whose accesses go to the handler registered for the
//! region's address space ([`aml_register_regionspace`]; system memory, system I/O, PCI
//! configuration space and the embedded controller default to `acpi_gasio`).
//!
//! The parser is the C's: `aml_parse` decodes one opcode, parses its arguments as the
//! opcode table's argument string says (recursing for terms), executes it, and, for a term
//! list (`'T'`), keeps going in the same frame, pushing a scope for `If`/`While`/`Scope`/
//! `Device` bodies and popping it at its end.
//!
//! Every entry point takes an [`AmlLock`], the write witness of acpi(4)'s lock (`sc_lck`,
//! [`super::acpi::ACPI_LCK`]): the namespace, every value's contents and every scope's
//! position are cells of that lock, so the interpreter is the lock holder's alone. An AML
//! `Sleep`, a contended `Acquire` and a `Wait` release it while they sleep, as the C's
//! sleeps release the kernel lock, and other evaluators run meanwhile.
//!
//! ## Deviations
//! - `ACPI_DEBUG` and `ACPI_MEMDEBUG` are not configured: `dnprintf`, `aml_dump`,
//!   `aml_showstack`, `aml_print_resource` and `acpi_walkmem` are compiled out, as in C.
//!   `SMALL_KERNEL` is not defined, so `aml_showvalue`, `aml_val_to_string`,
//!   `acpi_getdevlist` and the full `aml_rwgsb` are here.
//! - `aml_disasm` and `aml_disprintf` (`#ifdef DDB`) are called only by `acpidebug.c`
//!   (ddb's `machine acpi` commands): they wait for that file's port.
//! - `acpi_nalloc`, `struct acpi_memblock` and `_acpi_os_malloc`/`_acpi_os_free` are the
//!   values' and scopes' `MArc` blocks of `malloc(9)` type `M_ACPI`; `aml_addref`/
//!   `aml_delref` are handle clones and drops. Where the C leaks a reference
//!   (`aml_compare`'s converted operand, `aml_createfield`'s converted buffer, a scope an
//!   `If` pushed outside a term list) or keeps a dangling one, the value is dropped or kept
//!   alive.
//! - `aml_hashopcodes` is gone: the perfect hash of `aml_table[]` is built at compile time
//!   (`AML_OPHASH`), so `acpi_attach_common`'s call has nothing to run (`lineage.toml`).
//! - The static buffers the C returns (`aml_nodename`, `aml_getname`, `aml_mnem`,
//!   `aml_eisaid`, `aml_val_to_string`) are returned by value.
//! - Callbacks with a `void *arg` (`aml_find_node`, `aml_walknodes`, `aml_parse_resource`,
//!   `aml_foreachpkg`) take closures; `aml_register_notify`'s and
//!   `aml_register_regionspace`'s keep a counted argument ([`AnyArc`]), the driver's
//!   softc.
//! - `union acpi_resource` is [`AcpiResource`], a view of the descriptor's bytes with one
//!   accessor per member (`crs.sr_irq_irq_mask()` for `crs->sr_irq.irq_mask`); reads past
//!   the descriptor's length give zeros, which is what `aml_mapresource`'s zeroed copy
//!   gives the C callbacks.
//! - A read past the end of an AML table reads zeros (`AmlPtr`); the C reads past it.
//!   `Buffer(n){...}` with an initializer longer than `n` copies `n` bytes (the C overruns
//!   the allocation). Shifts by 64 or more wrap the count, as the amd64 instruction does;
//!   overflowing sums wrap, as C's unsigned arithmetic does; a remainder by zero (`Mod`,
//!   whose divisor the C never checks) is the dividend, what OpenBSD/arm64's division
//!   computes, where amd64 traps (LZ's port answered 0). Bit copies into a buffer stop at its end, and
//!   read zeros past their source's end (a buffer field past its buffer).
//!   (`docs/OPENBSD_BUGS.md`, rows 426 to 431.)
//! - Bit positions and lengths are summed in 64 bits or saturate, where the C's `int` sums
//!   overflow: a bit past `i32::MAX` is out of range (read as 0, not written), `Mid` is cut
//!   at its source's end, and a field list past 2^31 bits keeps its later fields at the
//!   last representable bit (row 434).
//! - A buffer field wider than an integer reads as a buffer and is written from a buffer
//!   (the C copies its bits into and out of the 8-byte `v_integer`, past its end).
//! - `AML_ARG_CONST` turns `Ones` (`0xFF`) into -1 through `(char)opcode`; that is amd64's
//!   signed `char`. On arm64, where `char` is unsigned, the C makes 255; here both archs
//!   make -1 (row 432).
//! - A write of a buffer or a string to an operation region field of 64 bits or less
//!   writes the integer `aml_convert` made of it; the C writes the old value's union, its
//!   heap address (`vbit` is taken before the conversion: row 433).
//! - Paths that dereference NULL in C (no `acpi_softc` yet, a scope without a node, an
//!   operand missing after a parse error) do nothing or use an uninitialised value
//!   instead: `aml_notify` and `acpi_poll` need acpi0.
//! - A walk over a node's children (`aml_walknodes`, `aml_find_node`) that finds the node
//!   it stands on deleted by its callback stops there; the C reads the freed node's `sib`.
//! - `aml_rwgsb` never finds an I2C controller (`struct aml_node` has no `i2c` until
//!   `dev/i2c` is ported) and answers `EIO` in the status byte, as the C does when the
//!   controller is missing.
//! - `acpi_event_wait` sleeps on the event with the caller's witness of `sc_lck`; the C
//!   calls `rwsleep` on `sc_lck` from any evaluator, though only the acpi thread holds it
//!   (`docs/OPENBSD_BUGS.md`, row 424).
//! - A contended `Acquire` with a timeout waits for the mutex (`"amlmtx"`) and answers
//!   `AE_TIME` (-1) when the timeout expires; the C answers success at once without owning
//!   it ("Wait for mutex", never written: row 425). A mutex's owner is the thread that
//!   acquired it (ACPI's own rule), where the C records the scope: a thread acquiring a
//!   mutex it owns, from any scope, gets it again as the C's same scope does. The mutexes a
//!   thread acquired inside an [`aml_evalnode`] and still owns when its outermost one ends
//!   are released then (ACPICA's rule), so a method that returns without `Release` cannot
//!   leave another evaluator's `Acquire` asleep for ever; the C keeps them owned. Those
//!   acquired by a table's own code at load time stay owned, as in C.
//! - A visible gap until the part of N7.11a that owns it lands (`unported!`, in
//!   [`super::acpi`]): a PCI configuration region's bus behind a bridge
//!   (`pci_lookup_segment`, part D). The PM1 write after a pending global lock release goes
//!   to a register arm64 does not map (`acpi_write_pmreg`).
//! - `aml_evalnode`'s `argv` is a slice (the C's `argc` is its length) and its result the
//!   function's: [`aml_evalnode`], [`aml_evalname`] and [`aml_evalinteger`] answer
//!   `Result`s, `ACPI_E_BADVALUE` being `EINVAL` (no node, or nothing to evaluate) and the
//!   interpreter's errors `EIO`.
//!
//! ## Redesign
//! - The namespace is a slab under acpi(4)'s lock (`Namespace`, in `AML`): a node is a
//!   [`NodeId`], its slot and the slot's generation, and the C's links (`parent`, the
//!   children's `SIMPLEQ`, a value's `node`) are ids, so a node `aml_delchildren` deleted
//!   answers `None` through the ids that outlive it. LZ had `Rc<AmlNode>` with a `Vec` of
//!   children, `Weak` parents and `RefCell`s, sound only because every path held the kernel
//!   lock (`AmlGlobal`'s `unsafe impl Sync`); the slab is the C's tree again (O(1) a step of
//!   a walk) and safe for any thread holding the witness.
//! - The interpreter's globals (`aml_root`, `aml_global_lock`, `aml_notify_list`,
//!   `aml_regionspace[]`, `aml_lastscope`) are members of that `Namespace`; `aml_root` is a
//!   constant id, `aml_lastscope` a handle (LZ: a `Weak`; a pop moves it to the parent, so
//!   it keeps no scope alive that the C frees).
//! - A scope is a [`ScopeRef`], an `MArc<AmlScope>` of `M_ACPI` (the C mallocs each one),
//!   its parent a handle; its position, locals, arguments and return value are a cell of
//!   the same lock (LZ: `Rc` and `Cell`/`RefCell`).
//! - The callbacks of `aml_register_notify` and `aml_register_regionspace` are functions
//!   with an [`AnyArc`] argument (LZ: a raw `void *`); a notification's task names the
//!   node by its id (LZ leaked an `Rc::into_raw` when the task could not be queued).
//! - `AmlGlobal` and the `Rc` helpers are dropped (`lineage.toml`).
//! - Cost against the C: `aml_evalnode` finds its thread's record among the evaluators
//!   (one a thread, so a handful) on entry and exit, and `Acquire` and `Release` keep the
//!   owner's list of held mutexes (a push, a `retain` over those lists): the release at
//!   the outermost evaluation's end needs them; the C has none of it. No lock or spl
//!   transition is added: all of it is under the witness the evaluation holds.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc};
use hal::mem::pool::AnyArc;
use hal::sync::rwlock::Guarded;
use hal::sync::sleep::{PWAIT, cold, curproc_word, wakeup};
use sysdefs::base::errno::Errno;

use super::acpi::{
    ACPI_LCK, ACPI_POLL_ENABLED, AcpiTask, AmlLock, acpi_addtask, acpi_dotask, acpi_gasio,
    acpi_maptable, acpi_read_pmreg, acpi_softc, acpi_wakeup, acpi_write_pmreg, pci_lookup_segment,
};
use super::acpidev::{ACPIDEV_POLL, ACPIDEV_WAKEUP};
use super::acpireg::{
    ACPI_OPREG_EC, ACPI_OPREG_GPIO, ACPI_OPREG_GSB, ACPI_OPREG_PCICFG, ACPI_OPREG_SYSIO,
    ACPI_OPREG_SYSMEM, ACPI_PM1_GBL_RLS, AcpiTableHeader, GAS_EMBEDDED, GAS_PCI_CFG_SPACE,
    GAS_SYSTEM_IOSPACE, GAS_SYSTEM_MEMORY, acpi_pci_bus, acpi_pci_seg,
};
use super::acpivar::{
    ACPI_IOREAD, ACPI_IOWRITE, ACPIREG_PM1_CNT, AcpiDevlist, AcpiDevlistHead, AcpiQ,
};
#[allow(
    clippy::wildcard_imports,
    reason = "amltypes.h's opcodes, object types, field flags and argument kinds, named as the C names them"
)]
use super::amltypes::*;
use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::sysctl::hw_vendor;
use crate::dev::arm64::acpi_machdep::{acpi_acquire_glk, acpi_release_glk};
use crate::dev::pci::pcireg::{
    PCI_CLASS_BRIDGE, PCI_CLASS_REG, PCI_SUBCLASS_BRIDGE_PCI, pci_class, pci_subclass,
};
use crate::dev::pci::ppbreg::{PPB_REG_BUSINFO, ppb_businfo_secondary};
use crate::time::clock::delay;
use crate::time::tc::nanouptime;
use crate::time::timeout::{hz, tick_nsec};

/// `printf(9)` with the C's arguments.
macro_rules! kprintf {
    ($($arg:tt)*) => {
        printf(format_args!($($arg)*))
    };
}

/// `opsize(opcode)`: the bytes an opcode takes.
const fn opsize(opcode: i32) -> i32 {
    if opcode & 0xFF00 != 0 { 2 } else { 1 }
}

/// `AML_FIELD_ATTRIB` (dsdt.c's own; `AML_FIELD_RESERVED` is amltypes.h's).
const AML_FIELD_ATTRIB: i32 = 0x01;

/// `AML_REVISION`: what `Revision` answers.
pub const AML_REVISION: i64 = 0x01;
/// `AML_INTSTRLEN`.
pub const AML_INTSTRLEN: i32 = 16;
/// `AML_NAMESEG_LEN`: the length of a name segment.
pub const AML_NAMESEG_LEN: usize = 4;

/// `SRT_IRQ2`: a small resource's full first byte (`SR_TAG(SR_IRQ, 2)`).
pub const SRT_IRQ2: u8 = 0x22;
/// `SRT_IRQ3`.
pub const SRT_IRQ3: u8 = 0x23;
/// `SRT_DMA`.
pub const SRT_DMA: u8 = 0x2A;
/// `SRT_STARTDEP0`.
pub const SRT_STARTDEP0: u8 = 0x30;
/// `SRT_STARTDEP1`.
pub const SRT_STARTDEP1: u8 = 0x31;
/// `SRT_ENDDEP`.
pub const SRT_ENDDEP: u8 = 0x38;
/// `SRT_IOPORT`.
pub const SRT_IOPORT: u8 = 0x47;
/// `SRT_FIXEDPORT`.
pub const SRT_FIXEDPORT: u8 = 0x4B;
/// `SRT_ENDTAG`.
pub const SRT_ENDTAG: u8 = 0x79;

/// `SR_IRQ`: a small resource type (`AML_CRSTYPE`).
pub const SR_IRQ: i32 = 0x04;
/// `SR_DMA`.
pub const SR_DMA: i32 = 0x05;
/// `SR_STARTDEP`.
pub const SR_STARTDEP: i32 = 0x06;
/// `SR_ENDDEP`.
pub const SR_ENDDEP: i32 = 0x07;
/// `SR_IOPORT`.
pub const SR_IOPORT: i32 = 0x08;
/// `SR_FIXEDPORT`.
pub const SR_FIXEDPORT: i32 = 0x09;
/// `SR_ENDTAG`.
pub const SR_ENDTAG: i32 = 0x0F;

/// `SR_TAG(tag, len)`: byte zero of a small resource, the tag above a length in [1..7].
pub const fn sr_tag(tag: i32, len: i32) -> i32 {
    (tag << 3) + len
}

/// `LR_MEM24`: a large resource type.
pub const LR_MEM24: i32 = 0x81;
/// `LR_GENREGISTER`.
pub const LR_GENREGISTER: i32 = 0x82;
/// `LR_MEM32`.
pub const LR_MEM32: i32 = 0x85;
/// `LR_MEM32FIXED`.
pub const LR_MEM32FIXED: i32 = 0x86;
/// `LR_DWORD`.
pub const LR_DWORD: i32 = 0x87;
/// `LR_WORD`.
pub const LR_WORD: i32 = 0x88;
/// `LR_EXTIRQ`.
pub const LR_EXTIRQ: i32 = 0x89;
/// `LR_QWORD`.
pub const LR_QWORD: i32 = 0x8A;
/// `LR_GPIO`.
pub const LR_GPIO: i32 = 0x8C;
/// `LR_SERBUS`.
pub const LR_SERBUS: i32 = 0x8E;

/// `SR_IRQ_SHR`: `sr_irq.irq_flags`, shareable.
pub const SR_IRQ_SHR: u8 = 1 << 4;
/// `SR_IRQ_POLARITY`.
pub const SR_IRQ_POLARITY: u8 = 1 << 3;
/// `SR_IRQ_MODE`.
pub const SR_IRQ_MODE: u8 = 1 << 0;
/// `SR_DMA_TYP_MASK`.
pub const SR_DMA_TYP_MASK: u8 = 0x3;
/// `SR_DMA_TYP_SHIFT`.
pub const SR_DMA_TYP_SHIFT: u8 = 5;
/// `SR_DMA_BM`.
pub const SR_DMA_BM: u8 = 1 << 2;
/// `SR_DMA_SIZE_MASK`.
pub const SR_DMA_SIZE_MASK: u8 = 0x3;
/// `SR_DMA_SIZE_SHIFT`.
pub const SR_DMA_SIZE_SHIFT: u8 = 0;
/// `SR_IOPORT_DEC`.
pub const SR_IOPORT_DEC: u8 = 1 << 0;
/// `LR_EXTIRQ_SHR`.
pub const LR_EXTIRQ_SHR: u8 = 1 << 3;
/// `LR_EXTIRQ_POLARITY`.
pub const LR_EXTIRQ_POLARITY: u8 = 1 << 2;
/// `LR_EXTIRQ_MODE`.
pub const LR_EXTIRQ_MODE: u8 = 1 << 1;
/// `LR_TYPE_MEMORY`: `lr_word`/`lr_dword`/`lr_qword` `type`.
pub const LR_TYPE_MEMORY: u8 = 0;
/// `LR_TYPE_IO`.
pub const LR_TYPE_IO: u8 = 1;
/// `LR_TYPE_BUS`.
pub const LR_TYPE_BUS: u8 = 2;
/// `LR_MEMORY_TTP`.
pub const LR_MEMORY_TTP: u8 = 1 << 5;
/// `LR_IO_TTP`.
pub const LR_IO_TTP: u8 = 1 << 4;
/// `LR_GPIO_INT`: `lr_gpio.type`.
pub const LR_GPIO_INT: u8 = 0x00;
/// `LR_GPIO_IO`.
pub const LR_GPIO_IO: u8 = 0x01;
/// `LR_GPIO_SHR`: `lr_gpio.tflags`.
pub const LR_GPIO_SHR: u16 = 3 << 3;
/// `LR_GPIO_POLARITY`.
pub const LR_GPIO_POLARITY: u16 = 3 << 1;
/// `LR_GPIO_ACTHI`.
pub const LR_GPIO_ACTHI: u16 = 0 << 1;
/// `LR_GPIO_ACTLO`.
pub const LR_GPIO_ACTLO: u16 = 1 << 1;
/// `LR_GPIO_ACTBOTH`.
pub const LR_GPIO_ACTBOTH: u16 = 2 << 1;
/// `LR_GPIO_MODE`.
pub const LR_GPIO_MODE: u16 = 1 << 0;
/// `LR_GPIO_LEVEL`.
pub const LR_GPIO_LEVEL: u16 = 0;
/// `LR_GPIO_EDGE`.
pub const LR_GPIO_EDGE: u16 = 1 << 0;
/// `LR_SERBUS_I2C`: `lr_serbus.type`.
pub const LR_SERBUS_I2C: u8 = 1;

/// `ACPI_E_NOERROR`: `aml_evalnode` succeeded.
pub const ACPI_E_NOERROR: i32 = 0x00;
/// `ACPI_E_BADVALUE`: `aml_evalnode` got no node or a node without a value.
pub const ACPI_E_BADVALUE: i32 = 0x01;

/// `AML_MAX_ARG`: the arguments a method takes at most.
pub const AML_MAX_ARG: i32 = 7;
/// `AML_MAX_LOCAL`: a method's locals.
pub const AML_MAX_LOCAL: i32 = 8;

/// `AML_WALK_PRE`: `aml_walknodes` calls back before the children.
pub const AML_WALK_PRE: i32 = 0x00;
/// `AML_WALK_POST`: after them.
pub const AML_WALK_POST: i32 = 0x01;

/// `enum acpi_osi`: `OSI_UNKNOWN`, the newest Windows the firmware asked about with `_OSI`
/// (an index into [`AML_VALID_OSI`]).
pub const OSI_UNKNOWN: i32 = -1;
/// `OSI_WIN_2000`.
pub const OSI_WIN_2000: i32 = 0;
/// `OSI_WIN_XP`.
pub const OSI_WIN_XP: i32 = 1;
/// `OSI_WIN_2003`.
pub const OSI_WIN_2003: i32 = 2;
/// `OSI_WIN_2003_SP1`.
pub const OSI_WIN_2003_SP1: i32 = 3;
/// `OSI_WIN_XP_SP0`.
pub const OSI_WIN_XP_SP0: i32 = 4;
/// `OSI_WIN_XP_SP1`.
pub const OSI_WIN_XP_SP1: i32 = 5;
/// `OSI_WIN_XP_SP2`.
pub const OSI_WIN_XP_SP2: i32 = 6;
/// `OSI_WIN_XP_SP3`.
pub const OSI_WIN_XP_SP3: i32 = 7;
/// `OSI_WIN_XP_SP4`.
pub const OSI_WIN_XP_SP4: i32 = 8;
/// `OSI_WIN_VISTA`.
pub const OSI_WIN_VISTA: i32 = 9;
/// `OSI_WIN_2008`.
pub const OSI_WIN_2008: i32 = 10;
/// `OSI_WIN_VISTA_SP1`.
pub const OSI_WIN_VISTA_SP1: i32 = 11;
/// `OSI_WIN_VISTA_SP2`.
pub const OSI_WIN_VISTA_SP2: i32 = 12;
/// `OSI_WIN_7`.
pub const OSI_WIN_7: i32 = 13;
/// `OSI_WIN_8`.
pub const OSI_WIN_8: i32 = 14;
/// `OSI_WIN_8_1`.
pub const OSI_WIN_8_1: i32 = 15;
/// `OSI_WIN_10`.
pub const OSI_WIN_10: i32 = 16;
/// `OSI_WIN_10_1607`.
pub const OSI_WIN_10_1607: i32 = 17;
/// `OSI_WIN_10_1703`.
pub const OSI_WIN_10_1703: i32 = 18;
/// `OSI_WIN_10_1709`.
pub const OSI_WIN_10_1709: i32 = 19;
/// `OSI_WIN_10_1803`.
pub const OSI_WIN_10_1803: i32 = 20;
/// `OSI_WIN_10_1809`.
pub const OSI_WIN_10_1809: i32 = 21;
/// `OSI_WIN_10_1903`.
pub const OSI_WIN_10_1903: i32 = 22;
/// `OSI_WIN_10_2004`.
pub const OSI_WIN_10_2004: i32 = 23;
/// `OSI_WIN_11`.
pub const OSI_WIN_11: i32 = 24;
/// `OSI_WIN_11_22H2`.
pub const OSI_WIN_11_22H2: i32 = 25;

/// `AML_VALID_OSI` (`aml_valid_osi[]` without the NULL): the `_OSI` strings answered true,
/// indexed by `enum acpi_osi`.
pub const AML_VALID_OSI: [&[u8]; 26] = [
    b"Windows 2000",
    b"Windows 2001",
    b"Windows 2001.1",
    b"Windows 2001.1 SP1",
    b"Windows 2001 SP0",
    b"Windows 2001 SP1",
    b"Windows 2001 SP2",
    b"Windows 2001 SP3",
    b"Windows 2001 SP4",
    b"Windows 2006",
    b"Windows 2006.1",
    b"Windows 2006 SP1",
    b"Windows 2006 SP2",
    b"Windows 2009",
    b"Windows 2012",
    b"Windows 2013",
    b"Windows 2015",
    b"Windows 2016",
    b"Windows 2017",
    b"Windows 2017.2",
    b"Windows 2018",
    b"Windows 2018.2",
    b"Windows 2019",
    b"Windows 2020",
    b"Windows 2021",
    b"Windows 2022",
];

/// The members of `struct aml_scope` the parser changes while the scope runs, in a cell of
/// acpi(4)'s lock.
#[derive(Default)]
pub struct ScopeState {
    /// `pos`: the next byte; `None` (NULL) once a `Return` ended a `While`.
    pub pos: Option<AmlPtr>,
    /// `locals`: a package of `Local0`..`Local7`, made on first use.
    pub locals: Option<AmlValueRef>,
    /// `args`: a package of `Arg0`..`Arg6`.
    pub args: Option<AmlValueRef>,
    /// `retv`: what `Return` stored.
    pub retv: Option<AmlValueRef>,
}

/// `struct aml_scope`: one level of the parser: a range of byte code being run, the node it
/// runs in, and, for a method, its locals, arguments and return value.
pub struct AmlScope {
    /// `start`.
    pub start: AmlPtr,
    /// `end`.
    pub end: AmlPtr,
    /// `node`: the namespace node names are created and looked up in.
    pub node: Option<NodeId>,
    /// `parent`: the scope that pushed this one.
    pub parent: Option<ScopeRef>,
    /// `type`: the opcode that pushed the scope (`AMLOP_METHOD`, `AMLOP_WHILE`, ...).
    pub r#type: i32,
    /// `depth`.
    pub depth: i32,
    /// `pos`, `locals`, `args` and `retv`, under [`ACPI_LCK`].
    st: Guarded<ScopeState>,
}

/// A `struct aml_scope *`: the C mallocs each scope (`M_ACPI`) and links it to its parent.
pub type ScopeRef = MArc<AmlScope>;

impl AmlScope {
    /// The members the parser changes, for the lock's holder.
    pub fn state<'a>(&'a self, w: &'a mut AmlLock) -> &'a mut ScopeState {
        self.st.get_mut(w)
    }

    /// `scope->pos`.
    pub fn pos(&self, w: &AmlLock) -> Option<AmlPtr> {
        self.st.get(w).pos
    }

    /// `scope->pos = pos`.
    pub fn set_pos(&self, w: &mut AmlLock, pos: Option<AmlPtr>) {
        self.st.get_mut(w).pos = pos;
    }

    /// `scope->pos`, the end when it is NULL (the C would dereference NULL).
    fn cur(&self, w: &AmlLock) -> AmlPtr {
        self.pos(w).unwrap_or(self.end)
    }

    /// `scope->pos += n`.
    fn advance(&self, w: &mut AmlLock, n: usize) {
        let p = self.cur(w).add(n);
        self.set_pos(w, Some(p));
    }

    /// `scope->pos >= scope->end` (false for a NULL `pos`, as the C pointer comparison).
    fn pos_ge_end(&self, w: &AmlLock) -> bool {
        matches!(self.pos(w), Some(p) if p >= self.end)
    }
}

/// `struct aml_opcode`: an entry of the opcode table.
pub struct AmlOpcode {
    /// `opcode`.
    pub opcode: u32,
    /// `mnem`: the ASL name.
    pub mnem: &'static str,
    /// `args`: one `AML_ARG_*` letter per argument.
    pub args: &'static [u8],
}

/// Builds an `aml_table[]` entry.
const fn op(opcode: i32, mnem: &'static str, args: &'static [u8]) -> AmlOpcode {
    AmlOpcode {
        opcode: opcode as u32,
        mnem,
        args,
    }
}

/// `aml_table[]`: every opcode the parser knows, its mnemonic and its arguments.
pub static AML_TABLE: [AmlOpcode; 116] = [
    // Simple types
    op(AMLOP_ZERO, "Zero", b"c"),
    op(AMLOP_ONE, "One", b"c"),
    op(AMLOP_ONES, "Ones", b"c"),
    op(AMLOP_REVISION, "Revision", b"R"),
    op(AMLOP_BYTEPREFIX, ".Byte", b"b"),
    op(AMLOP_WORDPREFIX, ".Word", b"w"),
    op(AMLOP_DWORDPREFIX, ".DWord", b"d"),
    op(AMLOP_QWORDPREFIX, ".QWord", b"q"),
    op(AMLOP_STRINGPREFIX, ".String", b"a"),
    op(AMLOP_DEBUG, "DebugOp", b"D"),
    op(AMLOP_BUFFER, "Buffer", b"piB"),
    op(AMLOP_PACKAGE, "Package", b"pbT"),
    op(AMLOP_VARPACKAGE, "VarPackage", b"piT"),
    // Simple objects
    op(AMLOP_LOCAL0, "Local0", b"L"),
    op(AMLOP_LOCAL1, "Local1", b"L"),
    op(AMLOP_LOCAL2, "Local2", b"L"),
    op(AMLOP_LOCAL3, "Local3", b"L"),
    op(AMLOP_LOCAL4, "Local4", b"L"),
    op(AMLOP_LOCAL5, "Local5", b"L"),
    op(AMLOP_LOCAL6, "Local6", b"L"),
    op(AMLOP_LOCAL7, "Local7", b"L"),
    op(AMLOP_ARG0, "Arg0", b"A"),
    op(AMLOP_ARG1, "Arg1", b"A"),
    op(AMLOP_ARG2, "Arg2", b"A"),
    op(AMLOP_ARG3, "Arg3", b"A"),
    op(AMLOP_ARG4, "Arg4", b"A"),
    op(AMLOP_ARG5, "Arg5", b"A"),
    op(AMLOP_ARG6, "Arg6", b"A"),
    // Control flow
    op(AMLOP_IF, "If", b"piI"),
    op(AMLOP_ELSE, "Else", b"pT"),
    op(AMLOP_WHILE, "While", b"piT"),
    op(AMLOP_BREAK, "Break", b""),
    op(AMLOP_CONTINUE, "Continue", b""),
    op(AMLOP_RETURN, "Return", b"t"),
    op(AMLOP_FATAL, "Fatal", b"bdi"),
    op(AMLOP_NOP, "Nop", b""),
    op(AMLOP_BREAKPOINT, "BreakPoint", b""),
    // Arithmetic operations
    op(AMLOP_INCREMENT, "Increment", b"S"),
    op(AMLOP_DECREMENT, "Decrement", b"S"),
    op(AMLOP_ADD, "Add", b"iir"),
    op(AMLOP_SUBTRACT, "Subtract", b"iir"),
    op(AMLOP_MULTIPLY, "Multiply", b"iir"),
    op(AMLOP_DIVIDE, "Divide", b"iirr"),
    op(AMLOP_SHL, "ShiftLeft", b"iir"),
    op(AMLOP_SHR, "ShiftRight", b"iir"),
    op(AMLOP_AND, "And", b"iir"),
    op(AMLOP_NAND, "Nand", b"iir"),
    op(AMLOP_OR, "Or", b"iir"),
    op(AMLOP_NOR, "Nor", b"iir"),
    op(AMLOP_XOR, "Xor", b"iir"),
    op(AMLOP_NOT, "Not", b"ir"),
    op(AMLOP_MOD, "Mod", b"iir"),
    op(AMLOP_FINDSETLEFTBIT, "FindSetLeftBit", b"ir"),
    op(AMLOP_FINDSETRIGHTBIT, "FindSetRightBit", b"ir"),
    // Logical test operations
    op(AMLOP_LAND, "LAnd", b"ii"),
    op(AMLOP_LOR, "LOr", b"ii"),
    op(AMLOP_LNOT, "LNot", b"i"),
    op(AMLOP_LNOTEQUAL, "LNotEqual", b"tt"),
    op(AMLOP_LLESSEQUAL, "LLessEqual", b"tt"),
    op(AMLOP_LGREATEREQUAL, "LGreaterEqual", b"tt"),
    op(AMLOP_LEQUAL, "LEqual", b"tt"),
    op(AMLOP_LGREATER, "LGreater", b"tt"),
    op(AMLOP_LLESS, "LLess", b"tt"),
    // Named objects
    op(AMLOP_NAMECHAR, ".NameRef", b"n"),
    op(AMLOP_ALIAS, "Alias", b"nN"),
    op(AMLOP_NAME, "Name", b"Nt"),
    op(AMLOP_EVENT, "Event", b"N"),
    op(AMLOP_MUTEX, "Mutex", b"Nb"),
    op(AMLOP_DATAREGION, "DataRegion", b"Nttt"),
    op(AMLOP_OPREGION, "OpRegion", b"Nbii"),
    op(AMLOP_SCOPE, "Scope", b"pnT"),
    op(AMLOP_DEVICE, "Device", b"pNT"),
    op(AMLOP_POWERRSRC, "Power Resource", b"pNbwT"),
    op(AMLOP_THERMALZONE, "ThermalZone", b"pNT"),
    op(AMLOP_PROCESSOR, "Processor", b"pNbdbT"),
    op(AMLOP_METHOD, "Method", b"pNbM"),
    // Field operations
    op(AMLOP_FIELD, "Field", b"pnbF"),
    op(AMLOP_INDEXFIELD, "IndexField", b"pnnbF"),
    op(AMLOP_BANKFIELD, "BankField", b"pnnibF"),
    op(AMLOP_CREATEFIELD, "CreateField", b"tiiN"),
    op(AMLOP_CREATEQWORDFIELD, "CreateQWordField", b"tiN"),
    op(AMLOP_CREATEDWORDFIELD, "CreateDWordField", b"tiN"),
    op(AMLOP_CREATEWORDFIELD, "CreateWordField", b"tiN"),
    op(AMLOP_CREATEBYTEFIELD, "CreateByteField", b"tiN"),
    op(AMLOP_CREATEBITFIELD, "CreateBitField", b"tiN"),
    // Conversion operations
    op(AMLOP_TOINTEGER, "ToInteger", b"tr"),
    op(AMLOP_TOBUFFER, "ToBuffer", b"tr"),
    op(AMLOP_TODECSTRING, "ToDecString", b"tr"),
    op(AMLOP_TOHEXSTRING, "ToHexString", b"tr"),
    op(AMLOP_TOSTRING, "ToString", b"tir"),
    op(AMLOP_MID, "Mid", b"tiir"),
    op(AMLOP_FROMBCD, "FromBCD", b"ir"),
    op(AMLOP_TOBCD, "ToBCD", b"ir"),
    // Mutex/Signal operations
    op(AMLOP_ACQUIRE, "Acquire", b"Sw"),
    op(AMLOP_RELEASE, "Release", b"S"),
    op(AMLOP_SIGNAL, "Signal", b"S"),
    op(AMLOP_WAIT, "Wait", b"Si"),
    op(AMLOP_RESET, "Reset", b"S"),
    op(AMLOP_INDEX, "Index", b"tir"),
    op(AMLOP_DEREFOF, "DerefOf", b"t"),
    op(AMLOP_REFOF, "RefOf", b"S"),
    op(AMLOP_CONDREFOF, "CondRef", b"Sr"),
    op(AMLOP_LOADTABLE, "LoadTable", b"tttttt"),
    op(AMLOP_STALL, "Stall", b"i"),
    op(AMLOP_SLEEP, "Sleep", b"i"),
    op(AMLOP_TIMER, "Timer", b""),
    op(AMLOP_LOAD, "Load", b"nS"),
    op(AMLOP_UNLOAD, "Unload", b"t"),
    op(AMLOP_STORE, "Store", b"tS"),
    op(AMLOP_CONCAT, "Concat", b"ttr"),
    op(AMLOP_CONCATRES, "ConcatRes", b"ttt"),
    op(AMLOP_NOTIFY, "Notify", b"Si"),
    op(AMLOP_SIZEOF, "Sizeof", b"S"),
    op(AMLOP_MATCH, "Match", b"tbibii"),
    op(AMLOP_OBJECTTYPE, "ObjectType", b"S"),
    op(AMLOP_COPYOBJECT, "CopyObject", b"tS"),
];

/// `HASH_OFF`: the perfect hash's key offset.
const HASH_OFF: i32 = 6904;
/// `HASH_SIZE`.
const HASH_SIZE: usize = 179;

/// `HASH_KEY(k)`; `None` where the C's `%` of a negative key would index before the table.
const fn hash_key(k: i32) -> Option<usize> {
    let h = (k ^ HASH_OFF) % HASH_SIZE as i32;
    if h < 0 { None } else { Some(h as usize) }
}

/// `aml_ophash`, built by `aml_hashopcodes` in C: the index of each opcode's entry plus one
/// (0 for an empty slot), at its hash key. A later entry with the same key wins, as there.
static AML_OPHASH: [u8; HASH_SIZE] = {
    let mut h = [0u8; HASH_SIZE];
    let mut i = 0;
    while i < AML_TABLE.len() {
        if let Some(k) = hash_key(AML_TABLE[i].opcode as i32) {
            h[k] = (i + 1) as u8;
        }
        i += 1;
    }
    h
};

/// `union acpi_resource`: one resource descriptor of a `_CRS` buffer, as the bytes of the
/// descriptor. Each `view.member` of the C union is a method `view_member()`; a member past
/// the descriptor's bytes reads 0.
#[derive(Clone, Copy)]
pub struct AcpiResource<'a> {
    b: &'a [u8],
}

/// Defines the accessors of [`AcpiResource`]: `name: type @ offset`.
macro_rules! acpi_resource_members {
    ($($(#[$m:meta])* $name:ident: $t:ident @ $off:expr;)*) => {
        // `sr_ioport__min` is `sr_ioport._min`: the C members' names start with `_`.
        #[allow(non_snake_case)]
        impl AcpiResource<'_> {
            $(
                $(#[$m])*
                pub fn $name(&self) -> $t {
                    let mut b = [0u8; core::mem::size_of::<$t>()];
                    for (i, x) in b.iter_mut().enumerate() {
                        *x = self.byte($off + i);
                    }
                    $t::from_le_bytes(b)
                }
            )*
        }
    };
}

impl<'a> AcpiResource<'a> {
    /// A view of the descriptor in `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { b: bytes }
    }

    /// `pad[i]`: byte `i` of the descriptor, 0 past its end.
    pub fn byte(&self, i: usize) -> u8 {
        self.b.get(i).copied().unwrap_or(0)
    }

    /// The descriptor's bytes (and, for a descriptor of 64 bytes or more, what follows it in
    /// the buffer, as the C's pointer into it reaches).
    pub fn bytes(&self) -> &'a [u8] {
        self.b
    }

    /// `lr_extirq.irq[i]`.
    pub fn lr_extirq_irq(&self, i: usize) -> u32 {
        let o = 5 + 4 * i;
        u32::from_le_bytes([
            self.byte(o),
            self.byte(o + 1),
            self.byte(o + 2),
            self.byte(o + 3),
        ])
    }
}

acpi_resource_members! {
    /// `hdr.typecode`.
    hdr_typecode: u8 @ 0;
    /// `hdr.length`: a large descriptor's length after the three header bytes.
    hdr_length: u16 @ 1;
    /// `sr_irq.irq_mask`.
    sr_irq_irq_mask: u16 @ 1;
    /// `sr_irq.irq_flags`.
    sr_irq_irq_flags: u8 @ 3;
    /// `sr_dma.channel`.
    sr_dma_channel: u8 @ 1;
    /// `sr_dma.flags`.
    sr_dma_flags: u8 @ 2;
    /// `sr_ioport.flags`.
    sr_ioport_flags: u8 @ 1;
    /// `sr_ioport._min`.
    sr_ioport__min: u16 @ 2;
    /// `sr_ioport._max`.
    sr_ioport__max: u16 @ 4;
    /// `sr_ioport._aln`.
    sr_ioport__aln: u8 @ 6;
    /// `sr_ioport._len`.
    sr_ioport__len: u8 @ 7;
    /// `sr_fioport._bas`.
    sr_fioport__bas: u16 @ 1;
    /// `sr_fioport._len`.
    sr_fioport__len: u8 @ 3;
    /// `lr_m24._info`.
    lr_m24__info: u8 @ 3;
    /// `lr_m24._min`.
    lr_m24__min: u16 @ 4;
    /// `lr_m24._max`.
    lr_m24__max: u16 @ 6;
    /// `lr_m24._aln`.
    lr_m24__aln: u16 @ 8;
    /// `lr_m24._len`.
    lr_m24__len: u16 @ 10;
    /// `lr_m32._info`.
    lr_m32__info: u8 @ 3;
    /// `lr_m32._min`.
    lr_m32__min: u32 @ 4;
    /// `lr_m32._max`.
    lr_m32__max: u32 @ 8;
    /// `lr_m32._aln`.
    lr_m32__aln: u32 @ 12;
    /// `lr_m32._len`.
    lr_m32__len: u32 @ 16;
    /// `lr_m32fixed._info`.
    lr_m32fixed__info: u8 @ 3;
    /// `lr_m32fixed._bas`.
    lr_m32fixed__bas: u32 @ 4;
    /// `lr_m32fixed._len`.
    lr_m32fixed__len: u32 @ 8;
    /// `lr_extirq.flags`.
    lr_extirq_flags: u8 @ 3;
    /// `lr_extirq.irq_count`.
    lr_extirq_irq_count: u8 @ 4;
    /// `lr_word.type`.
    lr_word_type: u8 @ 3;
    /// `lr_word.flags`.
    lr_word_flags: u8 @ 4;
    /// `lr_word.tflags`.
    lr_word_tflags: u8 @ 5;
    /// `lr_word._gra`.
    lr_word__gra: u16 @ 6;
    /// `lr_word._min`.
    lr_word__min: u16 @ 8;
    /// `lr_word._max`.
    lr_word__max: u16 @ 10;
    /// `lr_word._tra`.
    lr_word__tra: u16 @ 12;
    /// `lr_word._len`.
    lr_word__len: u16 @ 14;
    /// `lr_word.src_index`.
    lr_word_src_index: u8 @ 16;
    /// `lr_dword.type`.
    lr_dword_type: u8 @ 3;
    /// `lr_dword.flags`.
    lr_dword_flags: u8 @ 4;
    /// `lr_dword.tflags`.
    lr_dword_tflags: u8 @ 5;
    /// `lr_dword._gra`.
    lr_dword__gra: u32 @ 6;
    /// `lr_dword._min`.
    lr_dword__min: u32 @ 10;
    /// `lr_dword._max`.
    lr_dword__max: u32 @ 14;
    /// `lr_dword._tra`.
    lr_dword__tra: u32 @ 18;
    /// `lr_dword._len`.
    lr_dword__len: u32 @ 22;
    /// `lr_dword.src_index`.
    lr_dword_src_index: u8 @ 26;
    /// `lr_qword.type`.
    lr_qword_type: u8 @ 3;
    /// `lr_qword.flags`.
    lr_qword_flags: u8 @ 4;
    /// `lr_qword.tflags`.
    lr_qword_tflags: u8 @ 5;
    /// `lr_qword._gra`.
    lr_qword__gra: u64 @ 6;
    /// `lr_qword._min`.
    lr_qword__min: u64 @ 14;
    /// `lr_qword._max`.
    lr_qword__max: u64 @ 22;
    /// `lr_qword._tra`.
    lr_qword__tra: u64 @ 30;
    /// `lr_qword._len`.
    lr_qword__len: u64 @ 38;
    /// `lr_qword.src_index`.
    lr_qword_src_index: u8 @ 46;
    /// `lr_gpio.revid`.
    lr_gpio_revid: u8 @ 3;
    /// `lr_gpio.type`.
    lr_gpio_type: u8 @ 4;
    /// `lr_gpio.flags`.
    lr_gpio_flags: u16 @ 5;
    /// `lr_gpio.tflags`.
    lr_gpio_tflags: u16 @ 7;
    /// `lr_gpio._ppi`.
    lr_gpio__ppi: u8 @ 9;
    /// `lr_gpio._drs`.
    lr_gpio__drs: u16 @ 10;
    /// `lr_gpio._dbt`.
    lr_gpio__dbt: u16 @ 12;
    /// `lr_gpio.pin_off`.
    lr_gpio_pin_off: u16 @ 14;
    /// `lr_gpio.residx`.
    lr_gpio_residx: u8 @ 16;
    /// `lr_gpio.res_off`.
    lr_gpio_res_off: u16 @ 17;
    /// `lr_gpio.vd_off`.
    lr_gpio_vd_off: u16 @ 19;
    /// `lr_gpio.vd_len`.
    lr_gpio_vd_len: u16 @ 21;
    /// `lr_serbus.revid`.
    lr_serbus_revid: u8 @ 3;
    /// `lr_serbus.residx`.
    lr_serbus_residx: u8 @ 4;
    /// `lr_serbus.type`.
    lr_serbus_type: u8 @ 5;
    /// `lr_serbus.flags`.
    lr_serbus_flags: u8 @ 6;
    /// `lr_serbus.tflags`.
    lr_serbus_tflags: u16 @ 7;
    /// `lr_serbus.trevid`.
    lr_serbus_trevid: u8 @ 9;
    /// `lr_serbus.tlength`.
    lr_serbus_tlength: u16 @ 10;
    /// `lr_i2cbus.revid`.
    lr_i2cbus_revid: u8 @ 3;
    /// `lr_i2cbus.residx`.
    lr_i2cbus_residx: u8 @ 4;
    /// `lr_i2cbus.type`.
    lr_i2cbus_type: u8 @ 5;
    /// `lr_i2cbus.flags`.
    lr_i2cbus_flags: u8 @ 6;
    /// `lr_i2cbus.tflags`.
    lr_i2cbus_tflags: u16 @ 7;
    /// `lr_i2cbus.trevid`.
    lr_i2cbus_trevid: u8 @ 9;
    /// `lr_i2cbus.tlength`.
    lr_i2cbus_tlength: u16 @ 10;
    /// `lr_i2cbus._spe`.
    lr_i2cbus__spe: u32 @ 12;
    /// `lr_i2cbus._adr`.
    lr_i2cbus__adr: u16 @ 16;
}

/// Offset of `lr_word.src` in the descriptor.
pub const LR_WORD_SRC: usize = 17;
/// Offset of `lr_dword.src`.
pub const LR_DWORD_SRC: usize = 27;
/// Offset of `lr_qword.src`.
pub const LR_QWORD_SRC: usize = 47;
/// Offset of `lr_serbus.tdata`.
pub const LR_SERBUS_TDATA: usize = 12;
/// Offset of `lr_i2cbus.vdata`.
pub const LR_I2CBUS_VDATA: usize = 18;
/// `sizeof(union acpi_resource)`: its `pad[64]`.
pub const ACPI_RESOURCE_SIZE: usize = 64;

/// `AML_CRSTYPE(x)`: a large descriptor's type byte, or a small one's tag.
pub fn aml_crstype(x: &AcpiResource<'_>) -> i32 {
    let t = x.hdr_typecode();
    if t & 0x80 != 0 {
        i32::from(t)
    } else {
        i32::from(t >> 3)
    }
}

/// `AML_CRSLEN(x)`: the descriptor's length in bytes.
pub fn aml_crslen(x: &AcpiResource<'_>) -> i32 {
    let t = x.hdr_typecode();
    if t & 0x80 != 0 {
        3 + i32::from(x.hdr_length())
    } else {
        1 + i32::from(t & 0x7)
    }
}

/// `union amlpci_t`: a PCI configuration address, `addr` or its parts (little-endian:
/// `reg` in bits 0-15, `fun` 16-31, `dev` 32-39, `bus` 40-47, `seg` 48-63).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct AmlpciT {
    /// `addr`.
    pub addr: u64,
}

impl AmlpciT {
    /// Replaces `width` bits at `shift` with `v`.
    fn put(&mut self, shift: u32, width: u32, v: u64) {
        let mask = ((1u64 << width) - 1) << shift;
        self.addr = (self.addr & !mask) | ((v << shift) & mask);
    }

    /// `reg`.
    pub fn reg(&self) -> u16 {
        self.addr as u16
    }

    /// `fun`.
    pub fn fun(&self) -> u16 {
        (self.addr >> 16) as u16
    }

    /// `dev`.
    pub fn dev(&self) -> u8 {
        (self.addr >> 32) as u8
    }

    /// `bus`.
    pub fn bus(&self) -> u8 {
        (self.addr >> 40) as u8
    }

    /// `seg`.
    pub fn seg(&self) -> u16 {
        (self.addr >> 48) as u16
    }

    /// `fun = v`.
    pub fn set_fun(&mut self, v: u64) {
        self.put(16, 16, v);
    }

    /// `dev = v`.
    pub fn set_dev(&mut self, v: u64) {
        self.put(32, 8, v);
    }

    /// `bus = v`.
    pub fn set_bus(&mut self, v: u64) {
        self.put(40, 8, v);
    }

    /// `seg = v`.
    pub fn set_seg(&mut self, v: u64) {
        self.put(48, 16, v);
    }
}

/// The callback of `aml_register_notify`: `int (*)(struct aml_node *, int, void *)`, its
/// argument the driver's counted softc.
pub type AmlNotifyFn = fn(&mut AmlLock, NodeId, i32, &AnyArc) -> i32;

/// The handler of an address space: `int (*)(void *cookie, int iodir, uint64_t address,
/// int size, uint64_t *value)`; the default handlers have no cookie (`NULL`).
pub type AmlRegionFn = fn(&mut AmlLock, Option<&AnyArc>, i32, u64, i32, &mut u64) -> i32;

/// `struct aml_notify_data`: a driver's request to hear about notifications on a node.
struct AmlNotifyData {
    /// `node`.
    node: NodeId,
    /// `pnpid`.
    pnpid: [u8; 20],
    /// `cbarg`.
    cbarg: AnyArc,
    /// `cbproc`.
    cbproc: AmlNotifyFn,
    /// `flags`.
    flags: i32,
}

/// One entry of `struct aml_defval aml_defobj[]`: an object `aml_create_defaultobjects`
/// puts in the namespace.
struct AmlDefval {
    /// `name`.
    name: &'static [u8],
    /// `type`.
    r#type: i32,
    /// `ival`.
    ival: i64,
    /// `bval`.
    bval: DefBval,
    /// `gval`: the value is `\_GL`.
    gval: bool,
}

/// The `bval` of an `aml_defobj[]` entry.
#[derive(Clone, Copy)]
enum DefBval {
    /// `NULL`.
    None,
    /// `osstring` (`"Windows 2015"`).
    Osstring,
    /// A built-in method.
    Fneval(AmlFneval),
}

/// A slot of the namespace's slab: its node, and the generation that tells the ids of the
/// nodes it held apart.
struct Slot {
    /// Bumped each time the slot's node is deleted.
    generation: u32,
    /// The node, `None` while the slot is free.
    node: Option<AmlNode>,
}

/// The interpreter's state, a cell of acpi(4)'s lock: the namespace's nodes (the C's
/// `malloc`'d `struct aml_node`s and their links) and the globals of `dsdt.c` that hold
/// values (`aml_root`, `aml_global_lock`, `aml_notify_list`, `aml_regionspace[]`,
/// `aml_lastscope`).
pub struct Namespace {
    /// `aml_root`: `\`, whose id is [`AML_ROOT`].
    root: AmlNode,
    /// The other nodes.
    slots: Vec<Slot>,
    /// The free slots.
    free: Vec<u32>,
    /// `aml_global_lock`: the value of `\_GL`.
    global_lock: Option<AmlValueRef>,
    /// `aml_notify_list`, in registration order (the C inserts at the head: its walks go
    /// from the end).
    notify: Vec<AmlNotifyData>,
    /// `aml_regionspace[].handler`.
    rs_handler: [Option<AmlRegionFn>; 256],
    /// `aml_regionspace[].cookie`.
    rs_cookie: [Option<AnyArc>; 256],
    /// `aml_lastscope`: the scope pushed last, or the parent of the one popped last, whose
    /// methods `aml_die` prints.
    last_scope: Option<ScopeRef>,
    /// The threads inside an [`aml_evalnode`], with the AML mutexes each acquired there and
    /// still owns (not in the C: row 425).
    evaluators: Vec<Evaluator>,
}

/// One thread's evaluation: the depth of its nested [`aml_evalnode`] calls and the AML
/// mutexes it acquired and has not released, which the outermost call's end releases.
struct Evaluator {
    /// The thread (`curproc_word`).
    owner: usize,
    /// Its `aml_evalnode` calls under way.
    depth: u32,
    /// The mutexes it owns.
    held: Vec<AmlValueRef>,
}

impl Namespace {
    /// The namespace before any table: the root alone, and the default handlers of the
    /// address spaces `acpi_gasio` serves.
    const fn new() -> Self {
        let mut rs_handler: [Option<AmlRegionFn>; 256] = [None; 256];
        rs_handler[ACPI_OPREG_SYSMEM as usize] = Some(aml_opreg_sysmem_handler);
        rs_handler[ACPI_OPREG_SYSIO as usize] = Some(aml_opreg_sysio_handler);
        rs_handler[ACPI_OPREG_PCICFG as usize] = Some(aml_opreg_pcicfg_handler);
        rs_handler[ACPI_OPREG_EC as usize] = Some(aml_opreg_ec_handler);
        Self {
            root: AmlNode::new(None, *b"\\\0\0\0\0"),
            slots: Vec::new(),
            free: Vec::new(),
            global_lock: None,
            notify: Vec::new(),
            rs_handler,
            rs_cookie: [const { None }; 256],
            last_scope: None,
            evaluators: Vec::new(),
        }
    }

    /// The node `id` names, if it still exists.
    fn node(&self, id: NodeId) -> Option<&AmlNode> {
        if id == AML_ROOT {
            return Some(&self.root);
        }
        let slot = self.slots.get(id.idx as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.node.as_ref()
    }

    /// The node `id` names, mutably.
    fn node_mut(&mut self, id: NodeId) -> Option<&mut AmlNode> {
        if id == AML_ROOT {
            return Some(&mut self.root);
        }
        let slot = self.slots.get_mut(id.idx as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.node.as_mut()
    }

    /// `acpi_os_malloc(sizeof(struct aml_node))`: a slot for `node`.
    fn insert(&mut self, node: AmlNode) -> NodeId {
        if let Some(idx) = self.free.pop()
            && let Some(slot) = self.slots.get_mut(idx as usize)
        {
            slot.node = Some(node);
            return NodeId {
                idx,
                generation: slot.generation,
            };
        }
        let idx = self.slots.len() as u32;
        self.slots.push(Slot {
            generation: 0,
            node: Some(node),
        });
        NodeId { idx, generation: 0 }
    }

    /// `acpi_os_free(node)`: the node out of its slot, whose generation moves on so the ids
    /// of the node answer `None`.
    fn remove(&mut self, id: NodeId) -> Option<AmlNode> {
        if id == AML_ROOT {
            return None;
        }
        let slot = self.slots.get_mut(id.idx as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        let node = slot.node.take()?;
        slot.generation = slot.generation.wrapping_add(1);
        self.free.push(id.idx);
        Some(node)
    }
}

/// The id of `aml_root`.
pub const AML_ROOT: NodeId = NodeId {
    idx: u32::MAX,
    generation: 0,
};

/// The namespace and the interpreter's globals, under [`ACPI_LCK`].
static AML: Guarded<Namespace> = Guarded::new_static(&ACPI_LCK, Namespace::new());

/// `global_lock_count`: how deep the firmware's global lock is held (changed under
/// [`ACPI_LCK`]).
static GLOBAL_LOCK_COUNT: AtomicI64 = AtomicI64::new(0);

/// `acpi_max_osi`: the most recent Windows the firmware asked about (`enum acpi_osi`).
pub static ACPI_MAX_OSI: AtomicI32 = AtomicI32::new(OSI_UNKNOWN);

/// `aml_error`: errors since the last `acpi_parse_aml`/`aml_evalnode`.
pub static AML_ERROR: AtomicI32 = AtomicI32::new(0);

/// `aml_busy`: nonzero while a table is being parsed.
pub static AML_BUSY: AtomicI32 = AtomicI32::new(0);

/// `odp`: the depth of `aml_parse` calls.
static ODP: AtomicI32 = AtomicI32::new(0);

/// `maxdp`: the deepest it went.
static MAXDP: AtomicI32 = AtomicI32::new(0);

/// `acpinowait` (`acpi_sleep`'s): the channel nobody wakes.
static ACPINOWAIT: AtomicI32 = AtomicI32::new(0);

/// `aml_die(...)`: `_aml_die(__FUNCTION__, __LINE__, ...)`, with the witness.
macro_rules! aml_die {
    ($w:expr, $func:expr, $($arg:tt)*) => {
        _aml_die(&*$w, $func, line!(), format_args!($($arg)*))
    };
}

/// The NULL `uint8_t *` of a method without byte code (`_OSI`).
const AML_NULL: AmlPtr = AmlPtr::new(&[]);

/// The `const void *bval` of `_aml_setvalue`/`aml_allocvalue`, whose meaning depends on the
/// type being set.
#[derive(Clone)]
pub enum Bval<'a> {
    /// `NULL`.
    Null,
    /// The bytes of a buffer or string.
    Bytes(&'a [u8]),
    /// A method's `fneval`.
    Fneval(AmlFneval),
    /// A `NAMEREF`'s name in the byte code.
    Name(AmlPtr),
    /// An `OBJREF`'s target.
    Ref(AmlValueRef),
}

/// `aml_root`: the root of the namespace, `\`.
pub const fn aml_root() -> NodeId {
    AML_ROOT
}

/// The namespace, for the lock's holder.
fn ns(w: &AmlLock) -> &Namespace {
    AML.get(w)
}

/// The namespace, mutably.
fn ns_mut(w: &mut AmlLock) -> &mut Namespace {
    AML.get_mut(w)
}

/// The node `id` names (`*node`), or `None` once it was deleted.
pub fn aml_node(w: &AmlLock, id: NodeId) -> Option<&AmlNode> {
    ns(w).node(id)
}

/// The node `id` names, mutably (`acpi.c` sets `attached`, `pci`; a GPIO driver `gpio`).
pub fn aml_node_mut(w: &mut AmlLock, id: NodeId) -> Option<&mut AmlNode> {
    ns_mut(w).node_mut(id)
}

/// Whether the node `id` names still exists.
pub fn aml_node_live(w: &AmlLock, id: NodeId) -> bool {
    ns(w).node(id).is_some()
}

/// `node->parent`.
pub fn aml_parent(w: &AmlLock, id: NodeId) -> Option<NodeId> {
    ns(w).node(id)?.parent
}

/// `node->value`, a handle of its own.
pub fn aml_nodevalue(w: &AmlLock, id: NodeId) -> Option<AmlValueRef> {
    ns(w).node(id)?.value.clone()
}

/// `node->name`, without the NUL (empty for a deleted node).
pub fn aml_nodename_seg(w: &AmlLock, id: NodeId) -> Vec<u8> {
    ns(w).node(id).map_or_else(Vec::new, |n| n.name().to_vec())
}

/// `aml_global_lock`: the value of `\_GL` once `aml_create_defaultobjects` made it.
pub fn aml_global_lock(w: &AmlLock) -> Option<AmlValueRef> {
    ns(w).global_lock.clone()
}

/// `aml_pc(src)`: the offset of `src` in the table being run (for messages).
pub fn aml_pc(w: &AmlLock, src: AmlPtr) -> i32 {
    match ns(w).root.start {
        Some(start) => src.diff(start) as i32,
        None => src.addr() as i32,
    }
}

/// `aml_getstack` for the backtrace: the `LocalX`/`ArgX` of `scope`'s method as they are,
/// without making the package (the C makes an empty one, whose values print nothing).
fn stack_peek(w: &AmlLock, scope: &ScopeRef, opcode: i32) -> Option<AmlValueRef> {
    let mut s = Some(scope);
    while let Some(sc) = s {
        if sc.r#type == AMLOP_METHOD {
            break;
        }
        s = sc.parent.as_ref();
    }
    let sc = s?;
    let st = sc.st.get(w);
    if (AMLOP_LOCAL0..=AMLOP_LOCAL7).contains(&opcode) {
        st.locals
            .as_ref()?
            .v_package(w, (opcode - AMLOP_LOCAL0) as usize)
    } else {
        let sp = st
            .args
            .as_ref()?
            .v_package(w, (opcode - AMLOP_ARG0) as usize)?;
        match sp.v_objref(w) {
            Some(o) => o.r#ref,
            None => Some(sp),
        }
    }
}

/// `_aml_die(fn, line, fmt, ...)`: prints the message and the arguments and locals of every
/// method being run from the last scope pushed up, then panics.
pub fn _aml_die(w: &AmlLock, func: &str, line: u32, args: fmt::Arguments<'_>) -> ! {
    kprintf!("{}\n", args);
    let last = ns(w).last_scope.clone();
    let mut root = last.as_ref();
    while let Some(r) = root {
        let Some(pos) = r.pos(w) else { break };
        kprintf!(
            "{:04x} Called: {}\n",
            aml_pc(w, pos),
            Str(&aml_nodename(w, r.node))
        );
        for idx in 0..AML_MAX_ARG {
            if let Some(sp) = stack_peek(w, r, AMLOP_ARG0 + idx)
                && sp.r#type(w) != 0
            {
                kprintf!("  arg{}: ", idx);
                aml_showvalue(w, Some(&sp));
            }
        }
        for idx in 0..AML_MAX_LOCAL {
            if let Some(sp) = stack_peek(w, r, AMLOP_LOCAL0 + idx)
                && sp.r#type(w) != 0
            {
                kprintf!("  local{}: ", idx);
                aml_showvalue(w, Some(&sp));
            }
        }
        root = r.parent.as_ref();
    }

    // XXX: don't panic (the C's own comment)
    kpanic(format_args!("aml_die {func}:{line}"));
}

/// `aml_findopcode(opcode)`: the table entry of `opcode`.
pub fn aml_findopcode(opcode: i32) -> Option<&'static AmlOpcode> {
    let k = hash_key(opcode)?;
    let i = AML_OPHASH[k];
    if i == 0 {
        return None;
    }
    let hop = &AML_TABLE[usize::from(i) - 1];
    if hop.opcode as i32 == opcode {
        Some(hop)
    } else {
        None
    }
}

/// Cuts `b` to what fits a C buffer of `size` bytes with its NUL.
fn cap(mut b: Vec<u8>, size: usize) -> Vec<u8> {
    b.truncate(size - 1);
    b
}

/// `aml_mnem(opcode, pos)`: the mnemonic of `opcode`, with its immediate operand at `pos`
/// for the prefixes and names.
pub fn aml_mnem(opcode: i32, pos: Option<AmlPtr>) -> Vec<u8> {
    let Some(tab) = aml_findopcode(opcode) else {
        return b"xxx".to_vec();
    };
    let mut s = tab.mnem.as_bytes().to_vec();
    if let Some(pos) = pos {
        match opcode {
            AMLOP_STRINGPREFIX => {
                s = alloc::format!("\"{}\"", Str(cstr(pos.tail()))).into_bytes();
            }
            AMLOP_BYTEPREFIX => s = alloc::format!("0x{:02x}", pos.get8()).into_bytes(),
            // The C prints a DWord's low 16 bits, as a Word's.
            AMLOP_WORDPREFIX | AMLOP_DWORDPREFIX => {
                s = alloc::format!("0x{:04x}", pos.get16()).into_bytes();
            }
            AMLOP_NAMECHAR => s = aml_getname(pos.tail()),
            _ => {}
        }
    }
    cap(s, 32)
}

/// `acpi_sleep(ms, reason)`: sleeps (or spins while cold) for `ms` milliseconds; the
/// caller's witness is released while it sleeps, as the C's `tsleep_nsec` releases the
/// kernel lock.
pub fn acpi_sleep(w: &mut AmlLock, ms: i32, reason: &'static str) {
    // XXX ACPI integers are supposed to be unsigned.
    let ms = ms.max(1);

    if cold() {
        delay((ms as u32).saturating_mul(1000));
    } else {
        let _ = w.sleep_nsec(
            ptr::from_ref(&ACPINOWAIT),
            PWAIT,
            reason,
            (ms as u64).saturating_mul(1_000_000),
        );
    }
}

/// `acpi_stall(us)`.
pub fn acpi_stall(us: i32) {
    delay(us.max(0) as u32);
}

/// `aml_tstbit(pb, bit)`: bit `bit` of `pb` (its mask, as the C); 0 past the end.
pub fn aml_tstbit(pb: &[u8], bit: i32) -> u8 {
    pb.get(aml_bytepos(bit) as usize)
        .map_or(0, |b| b & aml_bitmask(bit))
}

/// `aml_setbit(pb, bit, val)`; a bit past the end is not written.
pub fn aml_setbit(pb: &mut [u8], bit: i32, val: bool) {
    if let Some(b) = pb.get_mut(aml_bytepos(bit) as usize) {
        if val {
            *b |= aml_bitmask(bit);
        } else {
            *b &= !aml_bitmask(bit);
        }
    }
}

/// `acpi_poll(arg)`: the `sc_dev_timeout` handler: queues a poll of the `ACPIDEV_POLL`
/// devices for the acpi thread and comes back in ten seconds.
pub fn acpi_poll(_arg: *mut core::ffi::c_void) {
    let Some(sc) = acpi_softc() else {
        return;
    };
    acpi_addtask(AcpiTask::PollNotify);
    acpi_wakeup(sc);
    let _ = core::pin::Pin::static_ref(&sc.sc_dev_timeout).add_sec(10);
}

/// The `i`th entry of `aml_notify_list` counted from its tail, as the callbacks need it:
/// its node, flags, callback and argument (a handle of its own, so the callback may take
/// the witness).
fn notify_entry(w: &AmlLock, i: usize) -> Option<(NodeId, i32, AmlNotifyFn, AnyArc)> {
    let e = ns(w).notify.get(i)?;
    Some((e.node, e.flags, e.cbproc, e.cbarg.clone()))
}

/// `aml_notify_task(node, notify_value)`: runs the callbacks registered on `node`.
pub fn aml_notify_task(w: &mut AmlLock, node: NodeId, notify_value: i32) {
    // SLIST_FOREACH from the head: the newest registration first. One registered by a
    // callback lands past `i` and is not visited, as a new head is not in the C.
    let mut i = ns(w).notify.len();
    while i > 0 {
        i -= 1;
        if let Some((n, _, cbproc, cbarg)) = notify_entry(w, i)
            && n == node
        {
            cbproc(w, n, notify_value, &cbarg);
        }
    }
}

/// `aml_register_notify(node, pnpid, proc, arg, flags)`: calls `proc(node, value, arg)` on
/// each `Notify` of `node` (and on `aml_notify_dev(pnpid, ...)`); `ACPIDEV_POLL` also polls
/// it every ten seconds.
pub fn aml_register_notify(
    w: &mut AmlLock,
    node: NodeId,
    pnpid: Option<&[u8]>,
    proc_: AmlNotifyFn,
    arg: AnyArc,
    flags: i32,
) {
    let mut id = [0u8; 20];
    if let Some(pnpid) = pnpid {
        let n = cstr(pnpid).len().min(id.len() - 1);
        id[..n].copy_from_slice(&pnpid[..n]);
    }
    ns_mut(w).notify.push(AmlNotifyData {
        node,
        pnpid: id,
        cbarg: arg,
        cbproc: proc_,
        flags,
    });

    if flags & ACPIDEV_POLL != 0
        && ACPI_POLL_ENABLED.load(Ordering::Relaxed) == 0
        && let Some(sc) = acpi_softc()
    {
        let _ = core::pin::Pin::static_ref(&sc.sc_dev_timeout).add_sec(10);
    }
}

/// `aml_notify(node, notify_value)`: queues the callbacks of `node` for the acpi thread.
pub fn aml_notify(w: &AmlLock, node: Option<NodeId>, notify_value: i32) {
    let Some(node) = node else { return };
    let Some(sc) = acpi_softc() else {
        return;
    };

    if ns(w)
        .notify
        .iter()
        .any(|e| e.node == node && e.flags & ACPIDEV_WAKEUP != 0)
    {
        sc.sc_wakeup.store(1, Ordering::Relaxed);
    }

    acpi_addtask(AcpiTask::Notify(node, notify_value));
}

/// `aml_notify_dev(pnpid, notify_value)`: runs the callbacks registered under `pnpid`.
pub fn aml_notify_dev(w: &mut AmlLock, pnpid: Option<&[u8]>, notify_value: i32) {
    let Some(pnpid) = pnpid else { return };
    let mut i = ns(w).notify.len();
    while i > 0 {
        i -= 1;
        let matches = ns(w)
            .notify
            .get(i)
            .is_some_and(|e| cstr(&e.pnpid) == cstr(pnpid));
        if matches && let Some((n, _, cbproc, cbarg)) = notify_entry(w, i) {
            cbproc(w, n, notify_value, &cbarg);
        }
    }
}

/// `acpi_poll_notify_task(arg0, arg1)`: calls every `ACPIDEV_POLL` callback with 0.
pub fn acpi_poll_notify_task(w: &mut AmlLock) {
    let mut i = ns(w).notify.len();
    while i > 0 {
        i -= 1;
        if let Some((n, flags, cbproc, cbarg)) = notify_entry(w, i)
            && flags & ACPIDEV_POLL != 0
        {
            cbproc(w, n, 0, &cbarg);
        }
    }
}

/// The bytes of `s` up to its first NUL (a C string in a buffer).
pub fn cstr(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// `strncmp(node->name, nameseg, AML_NAMESEG_LEN) == 0`.
fn nameseg_eq(name: [u8; 5], seg: &[u8]) -> bool {
    for (i, &a) in name.iter().take(AML_NAMESEG_LEN).enumerate() {
        let b = seg.get(i).copied().unwrap_or(0);
        if a != b {
            return false;
        }
        if a == 0 {
            return true;
        }
    }
    true
}

/// The child of `root` named `nameseg`: the search half of `__aml_search`, for a holder of
/// the witness that only reads.
fn aml_child(w: &AmlLock, root: Option<NodeId>, nameseg: &[u8]) -> Option<NodeId> {
    let mut child = ns(w).node(root?)?.first_child;
    while let Some(c) = child {
        let node = ns(w).node(c)?;
        if nameseg_eq(node.name, nameseg) {
            return Some(c);
        }
        child = node.next;
    }
    None
}

/// `__aml_search(root, nameseg, create)`: the child of `root` named `nameseg` (four bytes),
/// made (with an uninitialised value) when absent and `create` is set.
pub fn __aml_search(
    w: &mut AmlLock,
    root: Option<NodeId>,
    nameseg: &[u8],
    create: bool,
) -> Option<NodeId> {
    let root = root?;
    if let Some(c) = aml_child(w, Some(root), nameseg) {
        return Some(c);
    }
    if create {
        let mut name = [0u8; 5];
        for (i, c) in name.iter_mut().take(AML_NAMESEG_LEN).enumerate() {
            *c = nameseg.get(i).copied().unwrap_or(0);
        }
        let value = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
        let mut node = AmlNode::new(Some(root), name);
        node.value = Some(value.clone());
        let ns = ns_mut(w);
        let id = ns.insert(node);
        // SIMPLEQ_INSERT_TAIL(&root->son, node, sib)
        match ns.node(root).and_then(|r| r.last_child) {
            Some(last) => {
                if let Some(l) = ns.node_mut(last) {
                    l.next = Some(id);
                }
            }
            None => {
                if let Some(r) = ns.node_mut(root) {
                    r.first_child = Some(id);
                }
            }
        }
        if let Some(r) = ns.node_mut(root) {
            r.last_child = Some(id);
        }
        value.set_node(w, Some(id));
        return Some(id);
    }
    None
}

/// Appends `s` to `buf` as `strlcat` into a 128-byte buffer would.
fn strlcat128(buf: &mut Vec<u8>, s: &[u8]) {
    for &c in cstr(s) {
        if buf.len() >= 127 {
            break;
        }
        buf.push(c);
    }
}

/// `aml_nodename(node)`: the absolute name of `node` (`\_SB_.PCI0`).
pub fn aml_nodename(w: &AmlLock, node: Option<NodeId>) -> Vec<u8> {
    /// The C's recursion over `namebuf`, which starts with an extra character.
    fn build(w: &AmlLock, node: Option<NodeId>, buf: &mut Vec<u8>) {
        buf.clear();
        if let Some(n) = node.and_then(|id| ns(w).node(id)) {
            let parent = n.parent;
            build(w, parent, buf);
            if parent != Some(AML_ROOT) {
                strlcat128(buf, b".");
            }
            strlcat128(buf, n.name());
        }
    }
    let mut buf = Vec::new();
    build(w, node, &mut buf);
    if node.is_some() && !buf.is_empty() {
        buf.remove(0);
    }
    buf
}

/// `aml_getname(name)`: an encoded AML name string (`\`, `^` prefixes, a segment, a dual or
/// a multi name) as dotted text (`\_SB_.PCI0`).
pub fn aml_getname(name: &[u8]) -> Vec<u8> {
    let g = |i: usize| name.get(i).copied().unwrap_or(0);
    let mut out = Vec::new();
    let mut i = 0;

    while i32::from(g(i)) == AMLOP_ROOTCHAR || i32::from(g(i)) == AMLOP_PARENTPREFIX {
        out.push(g(i));
        i += 1;
    }
    let count = match i32::from(g(i)) {
        0x00 => 0,
        AMLOP_MULTINAMEPREFIX => {
            let c = usize::from(g(i + 1));
            i += 2;
            c
        }
        AMLOP_DUALNAMEPREFIX => {
            i += 1;
            2
        }
        _ => 1,
    };
    for _ in 0..count {
        for k in 0..AML_NAMESEG_LEN {
            out.push(g(i + k));
        }
        out.push(b'.');
        i += AML_NAMESEG_LEN;
        if g(i) == b'.' {
            i += 1;
        }
    }
    // `*(--p) = 0`: drops the last '.', or the last prefix of a NULL name.
    out.pop();
    let mut out = cstr(&out).to_vec();
    out.truncate(127);
    out
}

/// `aml_delchildren(node)`: deletes every node below `node`. A value something else still
/// refers to survives, without its node.
pub fn aml_delchildren(w: &mut AmlLock, node: Option<NodeId>) {
    let Some(node) = node else { return };
    loop {
        // SIMPLEQ_REMOVE_HEAD(&node->son, sib)
        let ns = ns_mut(w);
        let Some(onode) = ns.node(node).and_then(|n| n.first_child) else {
            return;
        };
        let next = ns.node(onode).and_then(|n| n.next);
        if let Some(n) = ns.node_mut(node) {
            n.first_child = next;
            if next.is_none() {
                n.last_child = None;
            }
        }

        aml_delchildren(w, Some(onode));

        // Don't delete values that have references
        let gone = ns_mut(w).remove(onode);
        if let Some(value) = gone.and_then(|n| n.value)
            && MArc::count(&value) > 1
        {
            value.set_node(w, None);
        }
    }
}

/// `acpi_glk_enter()`: takes the firmware's global lock, spinning until it is ours.
pub fn acpi_glk_enter() {
    // If lock is already ours, just continue.
    if GLOBAL_LOCK_COUNT.fetch_add(1, Ordering::Relaxed) != 0 {
        return;
    }

    // Spin to acquire the lock.
    while !acpi_acquire_glk(acpi_softc().and_then(|sc| sc.sc_facs.get())) {
        // XXX - yield/delay?
    }
}

/// `acpi_glk_leave()`: releases it, and tells the firmware if it was waiting.
pub fn acpi_glk_leave() {
    // If we are the last one, turn out the lights.
    if GLOBAL_LOCK_COUNT.fetch_sub(1, Ordering::Relaxed) - 1 != 0 {
        return;
    }

    let Some(sc) = acpi_softc() else {
        return;
    };
    if !acpi_release_glk(sc.sc_facs.get()) {
        return;
    }

    // If pending, notify the BIOS that the lock was released by OSPM. No locking is
    // needed because nobody outside the ACPI thread is supposed to touch this register.
    let mut x = acpi_read_pmreg(sc, ACPIREG_PM1_CNT, 0);
    x |= i32::from(ACPI_PM1_GBL_RLS);
    acpi_write_pmreg(sc, ACPIREG_PM1_CNT, 0, x);
}

/// `aml_lockfield(scope, field)`: takes the global lock for a field with `LockRule` on.
pub fn aml_lockfield(w: &AmlLock, field: &AmlValue) {
    let flags = field.v_field(w).map_or(0, |f| f.flags);
    if aml_field_lock(flags) != AML_FIELD_LOCK_ON {
        return;
    }
    acpi_glk_enter();
}

/// `aml_unlockfield(scope, field)`.
pub fn aml_unlockfield(w: &AmlLock, field: &AmlValue) {
    let flags = field.v_field(w).map_or(0, |f| f.flags);
    if aml_field_lock(flags) != AML_FIELD_LOCK_ON {
        return;
    }
    acpi_glk_leave();
}

/// `aml_showvalue(val)`: prints a value (for `aml_die` and errors).
pub fn aml_showvalue(w: &AmlLock, val: Option<&AmlValueRef>) {
    let Some(val) = val else { return };

    if let Some(node) = val.node(w) {
        kprintf!(" [{}]", Str(&aml_nodename(w, Some(node))));
    }
    kprintf!(
        " {:p} cnt:{:02x} stk:{:02x}",
        ptr::from_ref::<AmlValue>(val),
        MArc::count(val),
        val.stack(w)
    );
    match val.obj(w) {
        AmlObj::Integer(i) => {
            kprintf!(" integer: {:x}\n", i);
        }
        AmlObj::String(s) => {
            kprintf!(" string: {}\n", Str(cstr(s)));
        }
        AmlObj::Method(m) => {
            kprintf!(" method: {:02x}\n", m.flags);
        }
        AmlObj::Package(p) => {
            kprintf!(" package: {:02x}\n", p.len());
            for e in p {
                aml_showvalue(w, Some(e));
            }
        }
        AmlObj::Buffer(b) => {
            kprintf!(" buffer: {:02x} {{", b.len());
            for (idx, x) in b.iter().enumerate() {
                kprintf!("{}{:02x}", if idx != 0 { ", " } else { "" }, x);
            }
            kprintf!("}}\n");
        }
        AmlObj::FieldUnit(f) | AmlObj::BufferField(f) => {
            kprintf!(
                " field: bitpos={:04x} bitlen={:04x} ref1:{:p} ref2:{:p} [{}]\n",
                f.bitpos,
                f.bitlen,
                f.ref1
                    .as_ref()
                    .map_or(ptr::null(), |r| ptr::from_ref::<AmlValue>(r)),
                f.ref2
                    .as_ref()
                    .map_or(ptr::null(), |r| ptr::from_ref::<AmlValue>(r)),
                Str(&aml_mnem(f.r#type, None))
            );
            if let Some(r) = &f.ref1 {
                kprintf!("  ref1: {}\n", Str(&aml_nodename(w, r.node(w))));
            }
            if let Some(r) = &f.ref2 {
                kprintf!("  ref2: {}\n", Str(&aml_nodename(w, r.node(w))));
            }
        }
        // v_mutex is never a struct acpi_mutex (see amltypes.rs): the C's NULL case.
        AmlObj::Mutex(_) => {
            kprintf!(" mutex:  ref: 0\n");
        }
        AmlObj::Event(_) => {
            kprintf!(" event:\n");
        }
        AmlObj::OpRegion(r) => {
            kprintf!(
                " opregion: {:02x},{:08x},{:x}\n",
                r.iospace,
                r.iobase,
                r.iolen
            );
        }
        AmlObj::NameRef(p) => {
            kprintf!(" nameref: {}\n", Str(&aml_getname(p.tail())));
        }
        AmlObj::Device => {
            kprintf!(" device:\n");
        }
        AmlObj::Processor(p) => {
            kprintf!(
                " cpu: {:02x},{:04x},{:02x}\n",
                p.proc_id,
                p.proc_addr,
                p.proc_len
            );
        }
        AmlObj::ThermZone => {
            kprintf!(" thermzone:\n");
        }
        AmlObj::PowerRsrc(p) => {
            kprintf!(" pwrrsrc: {:02x},{:02x}\n", p.pwr_level, p.pwr_order);
        }
        AmlObj::ObjRef(o) => {
            kprintf!(
                " objref: {:p} index:{:x} opcode:{}\n",
                o.r#ref
                    .as_ref()
                    .map_or(ptr::null(), |r| ptr::from_ref::<AmlValue>(r)),
                o.index,
                Str(&aml_mnem(o.r#type, None))
            );
            aml_showvalue(w, o.r#ref.as_ref());
        }
        other => {
            kprintf!(" !!type: {:x}\n", other.r#type());
        }
    }
}

/// `aml_val2int(rval)`: an integer, buffer or (hex) string as an integer; 0 otherwise.
pub fn aml_val2int(w: &AmlLock, rval: Option<&AmlValue>) -> i64 {
    let Some(rval) = rval else { return 0 };
    match rval.obj(w) {
        AmlObj::Integer(i) => *i,
        AmlObj::Buffer(b) => {
            let mut ival = [0u8; 8];
            let bits = i64::from(aml_intlen()).min(b.len() as i64 * 8) as i32;
            aml_bufcpy(&mut ival, 0, b, 0, bits);
            i64::from_le_bytes(ival)
        }
        AmlObj::String(s) => aml_hextoint(s),
        _ => 0,
    }
}

/// The value of `type` with its union zeroed (`memset(&lhs->_, 0, ...)`).
fn zero_obj(r#type: i32) -> AmlObj {
    match r#type {
        AML_OBJTYPE_UNINITIALIZED => AmlObj::Uninitialized,
        AML_OBJTYPE_INTEGER => AmlObj::Integer(0),
        AML_OBJTYPE_STRING => AmlObj::String(Vec::new()),
        AML_OBJTYPE_BUFFER => AmlObj::Buffer(Vec::new()),
        AML_OBJTYPE_PACKAGE => AmlObj::Package(Vec::new()),
        AML_OBJTYPE_FIELDUNIT => AmlObj::FieldUnit(AmlField::default()),
        AML_OBJTYPE_DEVICE => AmlObj::Device,
        AML_OBJTYPE_EVENT => AmlObj::Event(0),
        AML_OBJTYPE_METHOD => AmlObj::Method(AmlMethod::default()),
        AML_OBJTYPE_MUTEX => AmlObj::Mutex(AmlMtx::default()),
        AML_OBJTYPE_OPREGION => AmlObj::OpRegion(AmlOpregion::default()),
        AML_OBJTYPE_POWERRSRC => AmlObj::PowerRsrc(AmlPowerrsrc::default()),
        AML_OBJTYPE_PROCESSOR => AmlObj::Processor(AmlProcessor::default()),
        AML_OBJTYPE_THERMZONE => AmlObj::ThermZone,
        AML_OBJTYPE_BUFFERFIELD => AmlObj::BufferField(AmlField::default()),
        AML_OBJTYPE_DDBHANDLE => AmlObj::DdbHandle(0),
        AML_OBJTYPE_DEBUGOBJ => AmlObj::DebugObj,
        AML_OBJTYPE_NAMEREF => AmlObj::NameRef(AML_NULL),
        AML_OBJTYPE_OBJREF => AmlObj::ObjRef(AmlObjref::default()),
        AML_OBJTYPE_SCOPE => AmlObj::Scope(AML_NULL, 0),
        AML_OBJTYPE_NOTARGET => AmlObj::NoTarget,
        t => AmlObj::Other(t),
    }
}

/// `strncpy(dst, src, n)` into `n` zeroed bytes.
fn strncpy(src: &[u8], n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    for (d, &s) in v.iter_mut().zip(src.iter()) {
        if s == 0 {
            break;
        }
        *d = s;
    }
    v
}

/// The contents `_aml_setvalue(lhs, type, ival, bval)` gives a value: of `type`, built from
/// `ival` and `bval` (what they mean depends on the type).
fn make_obj(r#type: i32, ival: i64, bval: Bval<'_>) -> AmlObj {
    match r#type {
        AML_OBJTYPE_INTEGER => AmlObj::Integer(ival),
        AML_OBJTYPE_METHOD => AmlObj::Method(AmlMethod {
            flags: ival as i32,
            fneval: match bval {
                Bval::Fneval(f) => Some(f),
                _ => None,
            },
            ..AmlMethod::default()
        }),
        AML_OBJTYPE_NAMEREF => AmlObj::NameRef(match bval {
            Bval::Name(p) => p,
            _ => AML_NULL,
        }),
        AML_OBJTYPE_OBJREF => AmlObj::ObjRef(AmlObjref {
            r#type: ival as i32,
            index: 0,
            r#ref: match bval {
                Bval::Ref(r) => Some(r),
                _ => None,
            },
        }),
        AML_OBJTYPE_BUFFER => {
            let n = ival.max(0) as usize;
            let mut b = vec![0u8; n];
            if let Bval::Bytes(src) = bval {
                let m = n.min(src.len());
                b[..m].copy_from_slice(&src[..m]);
            }
            AmlObj::Buffer(b)
        }
        AML_OBJTYPE_STRING => {
            let src = match bval {
                Bval::Bytes(s) => s,
                _ => &[],
            };
            let n = if ival == -1 {
                cstr(src).len()
            } else {
                ival.max(0) as usize
            };
            AmlObj::String(strncpy(src, n))
        }
        AML_OBJTYPE_PACKAGE => AmlObj::Package(
            (0..ival.max(0))
                .map(|_| aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null))
                .collect(),
        ),
        t => zero_obj(t),
    }
}

/// `_aml_setvalue(lhs, type, ival, bval)`: makes `lhs` a value of `type` built from `ival`
/// and `bval` (what they mean depends on the type). The old contents are dropped.
pub fn _aml_setvalue(w: &mut AmlLock, lhs: &AmlValue, r#type: i32, ival: i64, bval: Bval<'_>) {
    let old = lhs.replace_obj(w, make_obj(r#type, ival, bval));
    drop(old);
}

/// A copy of `o` (a value of type `rtype`) as `aml_copyvalue` makes it, for every type but
/// a package.
fn copy_obj(o: &AmlObj, rtype: i32) -> AmlObj {
    match o {
        AmlObj::Uninitialized => AmlObj::Uninitialized,
        AmlObj::Integer(i) => AmlObj::Integer(*i),
        // The C copies `v_mutex`, which overlays `synclvl` and `savelvl`.
        AmlObj::Mutex(m) => AmlObj::Mutex(AmlMtx {
            synclvl: m.synclvl,
            savelvl: m.savelvl,
            ..AmlMtx::default()
        }),
        AmlObj::PowerRsrc(p) => AmlObj::PowerRsrc(*p),
        AmlObj::Method(m) => AmlObj::Method(*m),
        AmlObj::Buffer(b) => AmlObj::Buffer(b.clone()),
        AmlObj::String(s) => AmlObj::String(strncpy(s, s.len())),
        AmlObj::OpRegion(o) => AmlObj::OpRegion(*o),
        AmlObj::Processor(p) => AmlObj::Processor(*p),
        AmlObj::NameRef(p) => AmlObj::NameRef(*p),
        AmlObj::ObjRef(o) => AmlObj::ObjRef(o.clone()),
        AmlObj::Device => AmlObj::Device,
        AmlObj::ThermZone => AmlObj::ThermZone,
        _ => {
            kprintf!("copyvalue: {:x}", rtype);
            zero_obj(rtype)
        }
    }
}

/// `aml_copyvalue(lhs, rhs)`: copies `rhs` into `lhs` (deeply for packages, by reference
/// for object references).
pub fn aml_copyvalue(w: &mut AmlLock, lhs: &AmlValue, rhs: &AmlValue) {
    let rtype = rhs.r#type(w);
    let obj = match rhs.obj(w) {
        AmlObj::Package(p) => {
            // The elements' handles, so each copy may take the witness.
            let p = p.clone();
            AmlObj::Package(
                p.iter()
                    .map(|e| {
                        let v = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
                        aml_copyvalue(w, &v, e);
                        v
                    })
                    .collect(),
            )
        }
        o => copy_obj(o, rtype),
    };
    if matches!(
        rtype,
        AML_OBJTYPE_POWERRSRC | AML_OBJTYPE_PROCESSOR | AML_OBJTYPE_DEVICE | AML_OBJTYPE_THERMZONE
    ) {
        let node = rhs.node(w);
        lhs.set_node(w, node);
    }
    let old = lhs.replace_obj(w, obj);
    drop(old);
}

/// `aml_allocvalue(type, ival, bval)`: a new value (see [`_aml_setvalue`]).
pub fn aml_allocvalue(r#type: i32, ival: i64, bval: Bval<'_>) -> AmlValueRef {
    AmlValue::from_obj(make_obj(r#type, ival, bval)).into_ref()
}

/// `aml_freevalue(val)`: drops the contents, leaving an uninitialised value.
pub fn aml_freevalue(w: &mut AmlLock, val: Option<&AmlValue>) {
    if let Some(val) = val {
        let old = val.replace_obj(w, AmlObj::Uninitialized);
        drop(old);
    }
}

/// `aml_convradix(val, iradix, oradix)`: rewrites the digits of `val` in radix `iradix` as
/// digits in radix `oradix` (BCD conversions).
pub fn aml_convradix(mut val: u64, iradix: i32, oradix: i32) -> u64 {
    let (iradix, oradix) = (iradix as u64, oradix as u64);
    let mut rv: u64 = 0;
    let mut pwr: u64 = 1;
    while val != 0 {
        rv = rv.wrapping_add((val % iradix).wrapping_mul(pwr));
        val /= iradix;
        pwr = pwr.wrapping_mul(oradix);
    }
    rv
}

/// `aml_lsb(val)`: the 1-based position of the lowest set bit; 0 for 0.
pub fn aml_lsb(mut val: u64) -> i32 {
    if val == 0 {
        return 0;
    }
    let mut lsb = 1;
    while val & 0x1 == 0 {
        val >>= 1;
        lsb += 1;
    }
    lsb
}

/// `aml_msb(val)`: the 1-based position of the highest set bit; 0 for 0.
pub fn aml_msb(mut val: u64) -> i32 {
    if val == 0 {
        return 0;
    }
    let mut msb = 1;
    while val != 0x1 {
        val >>= 1;
        msb += 1;
    }
    msb
}

/// `-(cond)` of the C's logical operators: all ones for true.
fn lbool(c: bool) -> u64 {
    if c { u64::MAX } else { 0 }
}

/// `aml_evalexpr(lhs, rhs, opcode)`: the arithmetic and logical operators.
pub fn aml_evalexpr(lhs: u64, rhs: u64, opcode: i32) -> u64 {
    match opcode {
        // Math operations
        AMLOP_INCREMENT | AMLOP_ADD => lhs.wrapping_add(rhs),
        AMLOP_DECREMENT | AMLOP_SUBTRACT => lhs.wrapping_sub(rhs),
        AMLOP_MULTIPLY => lhs.wrapping_mul(rhs),
        // A zero divisor is undefined in C: amd64 traps, arm64's `udiv` answers 0 and the
        // remainder (`msub`) is then the dividend, which is what these give. `aml_parse`
        // refuses Divide's zero divisor first, never Mod's (docs/OPENBSD_BUGS.md row 431).
        AMLOP_DIVIDE => lhs.checked_div(rhs).unwrap_or(0),
        AMLOP_MOD => lhs.checked_rem(rhs).unwrap_or(lhs),
        AMLOP_SHL => lhs.wrapping_shl(rhs as u32),
        AMLOP_SHR => lhs.wrapping_shr(rhs as u32),
        AMLOP_AND => lhs & rhs,
        AMLOP_NAND => !(lhs & rhs),
        AMLOP_OR => lhs | rhs,
        AMLOP_NOR => !(lhs | rhs),
        AMLOP_XOR => lhs ^ rhs,
        AMLOP_NOT => !lhs,

        // Conversion/misc
        AMLOP_FINDSETLEFTBIT => aml_msb(lhs) as u64,
        AMLOP_FINDSETRIGHTBIT => aml_lsb(lhs) as u64,
        AMLOP_TOINTEGER => lhs,
        AMLOP_FROMBCD => aml_convradix(lhs, 16, 10),
        AMLOP_TOBCD => aml_convradix(lhs, 10, 16),

        // Logical/Comparison
        AMLOP_LAND => lbool(lhs != 0 && rhs != 0),
        AMLOP_LOR => lbool(lhs != 0 || rhs != 0),
        AMLOP_LNOT => lbool(lhs == 0),
        AMLOP_LNOTEQUAL => lbool(lhs != rhs),
        AMLOP_LLESSEQUAL => lbool(lhs <= rhs),
        AMLOP_LGREATEREQUAL => lbool(lhs >= rhs),
        AMLOP_LEQUAL => lbool(lhs == rhs),
        AMLOP_LGREATER => lbool(lhs > rhs),
        AMLOP_LLESS => lbool(lhs < rhs),
        _ => 0,
    }
}

/// `aml_bufcpy(dst, dstpos, src, srcpos, len)`: copies `len` bits from bit `srcpos` of
/// `src` to bit `dstpos` of `dst`, bytewise when everything is byte-aligned. Bits outside
/// the destination are not written, and bits outside the source read as 0 (the C reads and
/// writes past both: `docs/OPENBSD_BUGS.md` row 429).
pub fn aml_bufcpy(dst: &mut [u8], dst_pos: i32, src: &[u8], src_pos: i32, len: i32) {
    if len <= 0 {
        return;
    }
    if aml_bytealigned(dst_pos | src_pos | len) {
        // Aligned transfer: bytewise, over the destination's bytes the copy covers
        let d = i64::from(aml_bytepos(dst_pos));
        let s = i64::from(aml_bytepos(src_pos));
        let end = i64::from(aml_bytelen(len)).min(dst.len() as i64 - d);
        for i in 0.max(-d)..end {
            let byte = usize::try_from(s + i).ok().and_then(|j| src.get(j));
            dst[(d + i) as usize] = byte.copied().unwrap_or(0);
        }
        return;
    }

    // Misaligned transfer: perform bitwise copy (slow). The positions are 64-bit sums, so
    // a position past `i32::MAX` is out of range (read as 0, not written), and the walk
    // stops at the destination's end.
    let (dst_pos, src_pos) = (i64::from(dst_pos), i64::from(src_pos));
    let end = i64::from(len).min(dst.len() as i64 * 8 - dst_pos);
    for idx in 0.max(-dst_pos)..end {
        put_bit(dst, dst_pos + idx, bit_at(src, src_pos + idx));
    }
}

/// Bit `bit` of `pb`; false outside it.
fn bit_at(pb: &[u8], bit: i64) -> bool {
    usize::try_from(bit >> 3)
        .ok()
        .and_then(|i| pb.get(i))
        .is_some_and(|b| b & (1 << (bit & 7)) != 0)
}

/// Sets or clears bit `bit` of `pb`; nothing outside it.
fn put_bit(pb: &mut [u8], bit: i64, val: bool) {
    if let Some(b) = usize::try_from(bit >> 3).ok().and_then(|i| pb.get_mut(i)) {
        if val {
            *b |= 1 << (bit & 7);
        } else {
            *b &= !(1 << (bit & 7));
        }
    }
}

/// `aml_walknodes(node, mode, nodecb, arg)`: calls `nodecb` on `node` and every node below
/// it, before (`AML_WALK_PRE`; a nonzero answer skips the children) or after
/// (`AML_WALK_POST`) the children. A child its callback deleted ends the walk of its
/// siblings (the C reads its freed `sib`).
pub fn aml_walknodes(
    w: &mut AmlLock,
    node: Option<NodeId>,
    mode: i32,
    nodecb: &mut dyn FnMut(&mut AmlLock, NodeId) -> i32,
) {
    let Some(node) = node else { return };
    if !aml_node_live(w, node) {
        return;
    }
    if mode == AML_WALK_PRE && nodecb(w, node) != 0 {
        return;
    }
    let mut child = aml_node(w, node).and_then(|n| n.first_child);
    while let Some(c) = child {
        aml_walknodes(w, Some(c), mode, nodecb);
        child = aml_node(w, c).and_then(|n| n.next);
    }
    if mode == AML_WALK_POST {
        nodecb(w, node);
    }
}

/// `aml_find_node(node, name, cbproc, arg)`: calls `cbproc` on every node below `node`
/// named `name`; a nonzero answer stops the search among that node's siblings.
pub fn aml_find_node(
    w: &mut AmlLock,
    node: NodeId,
    name: &[u8],
    cbproc: &mut dyn FnMut(&mut AmlLock, NodeId) -> i32,
) {
    let name = cstr(name);

    // match child of this node first before recursing
    let mut child = aml_node(w, node).and_then(|n| n.first_child);
    while let Some(c) = child {
        let Some(cn) = aml_node(w, c) else { return };
        let mut nn = cn.name();
        if nn
            .first()
            .is_some_and(|&ch| i32::from(ch) == AMLOP_ROOTCHAR)
        {
            nn = &nn[1..];
        }
        while nn
            .first()
            .is_some_and(|&ch| i32::from(ch) == AMLOP_PARENTPREFIX)
        {
            nn = &nn[1..];
        }
        // Only recurse if cbproc() wants us to
        if name == nn && cbproc(w, c) != 0 {
            return;
        }
        child = aml_node(w, c).and_then(|n| n.next);
    }

    let mut child = aml_node(w, node).and_then(|n| n.first_child);
    while let Some(c) = child {
        aml_find_node(w, c, name, cbproc);
        child = aml_node(w, c).and_then(|n| n.next);
    }
}

/// `aml_parseopcode(scope)`: decodes the opcode at `scope->pos` and steps over it; an
/// embedded name is `AMLOP_NAMECHAR` and is not stepped over.
pub fn aml_parseopcode(w: &mut AmlLock, scope: &AmlScope) -> i32 {
    let pos = scope.cur(w);
    if pos >= scope.end {
        return AMLOP_INVALID;
    }
    let opcode = i32::from(pos.at(0));

    // Check if this is an embedded name
    match opcode {
        AMLOP_ROOTCHAR
        | AMLOP_PARENTPREFIX
        | AMLOP_MULTINAMEPREFIX
        | AMLOP_DUALNAMEPREFIX
        | AMLOP_NAMECHAR => return AMLOP_NAMECHAR,
        _ => {}
    }
    if (i32::from(b'A')..=i32::from(b'Z')).contains(&opcode) {
        return AMLOP_NAMECHAR;
    }

    // Treat AMLOP_LNOT special. It might be a single-byte opcode, but it can also be the
    // start of a dual-byte opcode. Since AMLOP_LNOT has fixed-list arguments, it needs to
    // be followed by at least some additional bytes. So we can safely handle it together
    // with the other dual-byte opcodes.
    if opcode != AMLOP_LNOT && opcode != AMLOP_EXTPREFIX {
        scope.advance(w, 1);
        return opcode;
    }

    if pos.add(1) >= scope.end {
        return AMLOP_INVALID;
    }
    let twocode = (i32::from(pos.at(0)) << 8) + i32::from(pos.at(1));

    // Check for single-byte AMLOP_LNOT.
    if opcode == AMLOP_LNOT
        && twocode != AMLOP_LNOTEQUAL
        && twocode != AMLOP_LLESSEQUAL
        && twocode != AMLOP_LGREATEREQUAL
    {
        scope.advance(w, 1);
        return opcode;
    }

    scope.advance(w, 2);
    twocode
}

/// `aml_parsename(inode, pos, &rval, create)`: decodes the name string at `pos` relative to
/// `inode` and returns the position after it and the value it names (an alias resolved;
/// a `NAMEREF` when the name does not exist and `create` is not set).
pub fn aml_parsename(
    w: &mut AmlLock,
    inode: Option<NodeId>,
    pos: AmlPtr,
    create: bool,
) -> (AmlPtr, AmlValueRef) {
    let start = pos;
    let mut pos = pos;
    let mut node = inode;

    if i32::from(pos.get8()) == AMLOP_ROOTCHAR {
        pos = pos.add(1);
        node = Some(aml_root());
    }
    while i32::from(pos.get8()) == AMLOP_PARENTPREFIX {
        pos = pos.add(1);
        node = node
            .and_then(|n| aml_parent(w, n))
            .or_else(|| Some(aml_root()));
    }
    match i32::from(pos.get8()) {
        0x00 => pos = pos.add(1),
        AMLOP_MULTINAMEPREFIX => {
            let n = usize::from(pos.at(1));
            for i in 0..n {
                node = __aml_search(
                    w,
                    node,
                    pos.add(2 + i * AML_NAMESEG_LEN).bytes(AML_NAMESEG_LEN),
                    create,
                );
            }
            pos = pos.add(2 + n * AML_NAMESEG_LEN);
        }
        AMLOP_DUALNAMEPREFIX => {
            node = __aml_search(w, node, pos.add(1).bytes(AML_NAMESEG_LEN), create);
            node = __aml_search(
                w,
                node,
                pos.add(1 + AML_NAMESEG_LEN).bytes(AML_NAMESEG_LEN),
                create,
            );
            pos = pos.add(1 + 2 * AML_NAMESEG_LEN);
        }
        _ => {
            // If Relative Search (pos == start), recursively go up root
            let mut relnode = node;
            loop {
                node = __aml_search(w, relnode, pos.bytes(AML_NAMESEG_LEN), create);
                relnode = relnode.and_then(|r| aml_parent(w, r));
                if node.is_some() || pos != start || relnode.is_none() {
                    break;
                }
            }
            pos = pos.add(AML_NAMESEG_LEN);
        }
    }

    let rval = match node {
        Some(node) => {
            let mut rval = aml_nodevalue(w, node)
                .unwrap_or_else(|| aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null));
            // Dereference ALIAS here
            if let Some(o) = rval.v_objref(w)
                && o.r#type == AMLOP_ALIAS
                && let Some(r) = o.r#ref
            {
                rval = r;
            }
            rval
        }
        None => aml_allocvalue(AML_OBJTYPE_NAMEREF, 0, Bval::Name(start)),
    };
    (pos, rval)
}

/// `aml_parselength(scope)`: decodes a package length (one to four bytes) and steps over
/// it.
///
/// ```text
///  byte0    byte1    byte2    byte3
///  00xxxxxx                             : if upper bits == 00, length = xxxxxx
///  01--xxxx yyyyyyyy                    : if upper bits == 01, length = yyyyyyyyxxxx
///  10--xxxx yyyyyyyy zzzzzzzz           : if upper bits == 10, length = zzzzzzzzyyyyyyyyxxxx
///  11--xxxx yyyyyyyy zzzzzzzz wwwwwwww  : if upper bits == 11, length = wwwwwwwwzzzzzzzzyyyyyyyyxxxx
/// ```
pub fn aml_parselength(w: &mut AmlLock, scope: &AmlScope) -> i32 {
    let next = |w: &mut AmlLock| {
        let b = scope.cur(w).get8();
        scope.advance(w, 1);
        i32::from(b)
    };
    let lcode = next(w);
    if lcode <= 0x3F {
        return lcode;
    }

    // lcode >= 0x40, multibyte length, get first byte of extended length
    let mut len = lcode & 0xF;
    len += next(w) << 4;
    if lcode >= 0x80 {
        len += next(w) << 12;
    }
    if lcode >= 0xC0 {
        len += next(w) << 20;
    }
    len
}

/// `aml_parseend(scope)`: the end of the object whose package length is at `scope->pos`
/// (stepped over), cut at the scope's end.
pub fn aml_parseend(w: &mut AmlLock, scope: &AmlScope) -> AmlPtr {
    let pos = scope.cur(w);
    let len = aml_parselength(w, scope);
    let e = pos.add(len.max(0) as usize);
    if e > scope.end {
        return scope.end;
    }
    e
}

/// `hext[]`.
const HEXT: &[u8; 16] = b"0123456789ABCDEF";

/// `aml_eisaid(pid)`: a compressed EISA id (`_HID` integer) as its seven characters
/// (`PNP0A03`).
pub fn aml_eisaid(pid: u32) -> [u8; 7] {
    [
        b'@'.wrapping_add(((pid >> 2) & 0x1F) as u8),
        b'@'.wrapping_add((((pid << 3) & 0x18) + ((pid >> 13) & 0x7)) as u8),
        b'@'.wrapping_add(((pid >> 8) & 0x1F) as u8),
        HEXT[((pid >> 20) & 0xF) as usize],
        HEXT[((pid >> 16) & 0xF) as usize],
        HEXT[((pid >> 28) & 0xF) as usize],
        HEXT[((pid >> 24) & 0xF) as usize],
    ]
}

/// `aml_defobj[]`: the objects every namespace starts with.
static AML_DEFOBJ: [AmlDefval; 9] = [
    AmlDefval {
        name: b"_OS_\0",
        r#type: AML_OBJTYPE_STRING,
        ival: -1,
        bval: DefBval::Osstring,
        gval: false,
    },
    AmlDefval {
        name: b"_REV\0",
        r#type: AML_OBJTYPE_INTEGER,
        ival: 2,
        bval: DefBval::None,
        gval: false,
    },
    AmlDefval {
        name: b"_GL\0",
        r#type: AML_OBJTYPE_MUTEX,
        ival: 1,
        bval: DefBval::None,
        gval: true,
    },
    AmlDefval {
        name: b"_OSI\0",
        r#type: AML_OBJTYPE_METHOD,
        ival: 1,
        bval: DefBval::Fneval(aml_callosi),
        gval: false,
    },
    // Create default scopes
    AmlDefval {
        name: b"_GPE\0",
        r#type: AML_OBJTYPE_DEVICE,
        ival: 0,
        bval: DefBval::None,
        gval: false,
    },
    AmlDefval {
        name: b"_PR_\0",
        r#type: AML_OBJTYPE_DEVICE,
        ival: 0,
        bval: DefBval::None,
        gval: false,
    },
    AmlDefval {
        name: b"_SB_\0",
        r#type: AML_OBJTYPE_DEVICE,
        ival: 0,
        bval: DefBval::None,
        gval: false,
    },
    AmlDefval {
        name: b"_TZ_\0",
        r#type: AML_OBJTYPE_DEVICE,
        ival: 0,
        bval: DefBval::None,
        gval: false,
    },
    AmlDefval {
        name: b"_SI_\0",
        r#type: AML_OBJTYPE_DEVICE,
        ival: 0,
        bval: DefBval::None,
        gval: false,
    },
];

/// `aml_callosi(scope, val)`: the built-in `_OSI` method. True for the Windows versions of
/// [`AML_VALID_OSI`] (remembering the newest asked about in [`ACPI_MAX_OSI`]), and on
/// Apple hardware for "Darwin" only.
pub fn aml_callosi(
    w: &mut AmlLock,
    scope: &ScopeRef,
    _val: Option<&AmlValueRef>,
) -> Option<AmlValueRef> {
    let fa = aml_getstack(w, scope, AMLOP_ARG0)
        .map(|v| v.v_string(w))
        .unwrap_or_default();

    if let Some(vendor) = hw_vendor.read() {
        let vendor = cstr(vendor);
        if vendor == b"Apple Inc." || vendor == b"Apple Computer, Inc." {
            let result = i64::from(fa == b"Darwin");
            return Some(aml_allocvalue(AML_OBJTYPE_INTEGER, result, Bval::Null));
        }
    }

    let mut result = 0;
    for (idx, osi) in AML_VALID_OSI.iter().enumerate() {
        if fa.as_slice() == *osi {
            result = 1;
            ACPI_MAX_OSI.fetch_max(idx as i32, Ordering::Relaxed);
            break;
        }
    }
    Some(aml_allocvalue(AML_OBJTYPE_INTEGER, result, Bval::Null))
}

/// `osstring`: what `\_OS_` answers.
static OSSTRING: [u8; 21] = {
    let mut s = *b"Macrosift Windogs MT\0";
    s[1] = b'i';
    s[6] = b'o';
    s[15] = b'w';
    s[18] = b'N';
    s
};

/// `aml_create_defaultobjects()`: starts the namespace: `\`, `_OS_`, `_REV`, `_GL`, `_OSI`
/// and the predefined scopes.
pub fn aml_create_defaultobjects(w: &mut AmlLock) {
    let root = aml_root();
    // SIMPLEQ_INIT(&aml_root.son): the C forgets what was there.
    let value = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
    {
        let r = &mut ns_mut(w).root;
        r.first_child = None;
        r.last_child = None;
        r.value = Some(value.clone());
    }
    value.set_node(w, Some(root));

    for def in &AML_DEFOBJ {
        // Allocate object value + add to namespace
        let (_, tmp) = aml_parsename(w, Some(root), AmlPtr::new(def.name), true);
        let bval = match def.bval {
            DefBval::None => Bval::Null,
            DefBval::Osstring => Bval::Bytes(&OSSTRING),
            DefBval::Fneval(f) => Bval::Fneval(f),
        };
        _aml_setvalue(w, &tmp, def.r#type, def.ival, bval);
        if def.gval {
            // Set root object pointer
            ns_mut(w).global_lock = Some(tmp);
        }
    }
}

/// `aml_parse_resource(res, crs_enum, arg)`: calls `crs_enum(index, descriptor)` on each
/// descriptor of the resource template `res` up to its end tag; -1 if `res` is no buffer of
/// at least five bytes.
pub fn aml_parse_resource(
    w: &AmlLock,
    res: &AmlValue,
    crs_enum: &mut dyn FnMut(i32, &AcpiResource<'_>) -> i32,
) -> i32 {
    let buf: &[u8] = match res.obj(w) {
        AmlObj::Buffer(b) if b.len() >= 5 => b,
        _ => return -1,
    };
    let len = buf.len();
    let mut off = 0;
    let mut crsidx = 0;
    while off < len {
        let crs = AcpiResource::new(&buf[off..]);
        let rlen = aml_crslen(&crs) as usize;
        if crs.hdr_typecode() == SRT_ENDTAG || rlen == 0 {
            break;
        }

        // aml_mapresource: a short descriptor is seen through a zeroed copy of its bytes.
        let crs = if rlen >= ACPI_RESOURCE_SIZE {
            crs
        } else {
            AcpiResource::new(&buf[off..(off + rlen).min(len)])
        };
        crs_enum(crsidx, &crs);
        off += rlen;
        crsidx += 1;
    }
    0
}

/// `aml_foreachpkg(pkg, start, fn, arg)`: calls `f` on each element of `pkg` from `start`.
pub fn aml_foreachpkg(
    w: &mut AmlLock,
    pkg: &AmlValue,
    start: i32,
    f: &mut dyn FnMut(&mut AmlLock, &AmlValueRef),
) {
    if pkg.r#type(w) != AML_OBJTYPE_PACKAGE {
        return;
    }
    let mut idx = start.max(0);
    while idx < pkg.length(w) {
        if let Some(e) = pkg.v_package(w, idx as usize) {
            f(w, &e);
        }
        idx += 1;
    }
}

/// `aml_fixup_node(node, arg)`: resolves the `NAMEREF`s of a node's value (and of the
/// packages in it) now that the whole namespace exists.
fn aml_fixup_node(w: &mut AmlLock, node: NodeId, val: Option<&AmlValueRef>) -> i32 {
    let Some(nval) = aml_nodevalue(w, node) else {
        return 0;
    };
    let Some(val) = val else {
        return aml_fixup_node(w, node, Some(&nval));
    };
    match val.obj(w) {
        AmlObj::NameRef(p) => {
            let name = aml_getname(p.tail());
            if let Some(n) = aml_searchname(w, Some(node), &name)
                && let Some(v) = aml_nodevalue(w, n)
            {
                _aml_setvalue(
                    w,
                    val,
                    AML_OBJTYPE_OBJREF,
                    i64::from(AMLOP_NAMECHAR),
                    Bval::Ref(v),
                );
            }
        }
        AmlObj::Package(p) => {
            let mut idx = 0;
            let mut len = p.len();
            while idx < len {
                if let Some(e) = val.v_package(w, idx) {
                    aml_fixup_node(w, node, Some(&e));
                }
                idx += 1;
                len = val.length(w).max(0) as usize;
            }
        }
        _ => {}
    }
    0
}

/// `aml_postparse()`: resolves forward references after the tables were parsed.
pub fn aml_postparse(w: &mut AmlLock) {
    aml_walknodes(w, Some(aml_root()), AML_WALK_PRE, &mut |w, n| {
        aml_fixup_node(w, n, None)
    });
}

/// `aml_val_to_string(val)`: a buffer, string or integer as text.
pub fn aml_val_to_string(w: &AmlLock, val: &AmlValue) -> Vec<u8> {
    let s = match val.obj(w) {
        AmlObj::Buffer(b) => cstr(&b[..b.len().min(255)]).to_vec(),
        AmlObj::String(s) => cstr(&s[..s.len().min(255)]).to_vec(),
        AmlObj::Integer(i) => alloc::format!("{i:x}").into_bytes(),
        other => {
            alloc::format!("Failed to convert type {} to string!", other.r#type()).into_bytes()
        }
    };
    cap(s, 256)
}

/// `aml_findscope(scope, type, endscope)`: the innermost scope of `type`. With `endscope`
/// (`Return`, `Break`, `Continue`) every scope on the way is ended, and a `Break` also ends
/// the loop in its parent.
pub fn aml_findscope<'a>(
    w: &mut AmlLock,
    scope: &'a ScopeRef,
    r#type: i32,
    endscope: i32,
) -> Option<&'a ScopeRef> {
    let mut s = Some(scope);
    while let Some(sc) = s {
        match endscope {
            AMLOP_RETURN => {
                sc.set_pos(w, Some(sc.end));
                if sc.r#type == AMLOP_WHILE {
                    sc.set_pos(w, None);
                }
            }
            AMLOP_CONTINUE => sc.set_pos(w, Some(sc.end)),
            AMLOP_BREAK => {
                sc.set_pos(w, Some(sc.end));
                if sc.r#type == r#type
                    && let Some(p) = &sc.parent
                {
                    p.set_pos(w, Some(sc.end));
                }
            }
            _ => {}
        }
        if sc.r#type == r#type {
            return Some(sc);
        }
        s = sc.parent.as_ref();
    }
    None
}

/// `aml_getstack(scope, opcode)`: the `LocalX`/`ArgX` of the method `scope` runs in (an
/// argument passed by reference is dereferenced).
pub fn aml_getstack(w: &mut AmlLock, scope: &ScopeRef, opcode: i32) -> Option<AmlValueRef> {
    let scope = aml_findscope(w, scope, AMLOP_METHOD, 0)?;
    if (AMLOP_LOCAL0..=AMLOP_LOCAL7).contains(&opcode) {
        let locals = scope
            .state(w)
            .locals
            .get_or_insert_with(|| aml_allocvalue(AML_OBJTYPE_PACKAGE, 8, Bval::Null))
            .clone();
        let sp = locals.v_package(w, (opcode - AMLOP_LOCAL0) as usize)?;
        sp.set_stack(w, opcode);
        Some(sp)
    } else if (AMLOP_ARG0..=AMLOP_ARG6).contains(&opcode) {
        let args = scope
            .state(w)
            .args
            .get_or_insert_with(|| aml_allocvalue(AML_OBJTYPE_PACKAGE, 7, Bval::Null))
            .clone();
        let sp = args.v_package(w, (opcode - AMLOP_ARG0) as usize)?;
        match sp.v_objref(w) {
            Some(o) => o.r#ref,
            None => Some(sp),
        }
    } else {
        None
    }
}

/// `aml_pushscope(parent, range, node, type)`: a scope running the byte code of `range` (a
/// method, or an AML range); `None` for an empty range.
pub fn aml_pushscope(
    w: &mut AmlLock,
    parent: Option<&ScopeRef>,
    range: &AmlValue,
    node: Option<NodeId>,
    r#type: i32,
) -> Option<ScopeRef> {
    let (start, end) = match range.obj(w) {
        AmlObj::Method(m) => (m.start.unwrap_or(AML_NULL), m.end.unwrap_or(AML_NULL)),
        AmlObj::Scope(p, len) => {
            let (s, e) = (*p, p.add((*len).max(0) as usize));
            if s == e {
                return None;
            }
            (s, e)
        }
        _ => return None,
    };
    let scope = AmlScope {
        start,
        end,
        node,
        parent: parent.cloned(),
        r#type,
        depth: parent.map_or(0, |p| p.depth + 1),
        st: Guarded::new_static(
            &ACPI_LCK,
            ScopeState {
                pos: Some(start),
                ..ScopeState::default()
            },
        ),
    };
    let Some(scope) = MArc::new(M_ACPI, M_WAITOK, scope) else {
        kpanic(format_args!("aml_pushscope: out of memory"));
    };
    ns_mut(w).last_scope = Some(scope.clone());
    Some(scope)
}

/// `aml_popscope(scope)`: ends `scope` (deleting the names a method made) and returns its
/// parent.
pub fn aml_popscope(w: &mut AmlLock, scope: ScopeRef) -> Option<ScopeRef> {
    let nscope = scope.parent.clone();

    if scope.r#type == AMLOP_METHOD {
        aml_delchildren(w, scope.node);
    }
    let locals = scope.state(w).locals.take();
    aml_freevalue(w, locals.as_deref());
    let args = scope.state(w).args.take();
    aml_freevalue(w, args.as_deref());
    // The caller's handle ends here (the C's acpi_os_free); a scope a child or
    // `last_scope` still names lives on until they let it go.
    drop(scope);
    ns_mut(w).last_scope.clone_from(&nscope);

    nscope
}

/// `aml_matchtest(a, b, op)`: one `Match()` comparison.
pub fn aml_matchtest(a: i64, b: i64, op: i32) -> bool {
    match op {
        AML_MATCH_TR => true,
        AML_MATCH_EQ => a == b,
        AML_MATCH_LT => a < b,
        AML_MATCH_LE => a <= b,
        AML_MATCH_GE => a >= b,
        AML_MATCH_GT => a > b,
        _ => false,
    }
}

/// `aml_match(pkg, index, op1, v1, op2, v2)`: the first element from `index` that passes
/// both comparisons, or -1.
pub fn aml_match(
    w: &mut AmlLock,
    pkg: &AmlValue,
    mut index: i32,
    op1: i32,
    v1: i32,
    op2: i32,
    v2: i32,
) -> i32 {
    while index >= 0 && index < pkg.length(w) {
        let Some(e) = pkg.v_package(w, index as usize) else {
            break;
        };
        // Convert package value to integer
        let tmp = aml_convert(w, &e, AML_OBJTYPE_INTEGER, -1);

        // Perform test
        let x = tmp.v_integer(w);
        let flag = aml_matchtest(x, i64::from(v1), op1) && aml_matchtest(x, i64::from(v2), op2);
        if flag {
            return index;
        }
        index += 1;
    }
    -1
}

/// `aml_hextoint(str)`: the hexadecimal number at the start of `str`.
pub fn aml_hextoint(s: &[u8]) -> i64 {
    let mut v: i64 = 0;
    for &ch in s {
        let c = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            b'A'..=b'F' => ch - b'A' + 10,
            _ => break,
        };
        v = v.wrapping_shl(4).wrapping_add(i64::from(c));
    }
    v
}

/// The `length` bytes of an integer's `v_integer` (`&a->v_integer`).
fn int_bytes(w: &AmlLock, a: &AmlValue) -> Vec<u8> {
    let n = a.length(w).clamp(0, 8) as usize;
    a.v_integer(w).to_le_bytes()[..n].to_vec()
}

/// `aml_tryconv(a, ctype, clen)`: `a` converted to `ctype` (`a` itself if it has that type),
/// or `None` when the conversion is not defined.
pub fn aml_tryconv(
    w: &mut AmlLock,
    a: &AmlValueRef,
    ctype: i32,
    _clen: i32,
) -> Option<AmlValueRef> {
    // Object is already this type
    let atype = a.r#type(w);
    if atype == ctype {
        return Some(a.clone());
    }
    match ctype {
        AML_OBJTYPE_BUFFER => match atype {
            AML_OBJTYPE_INTEGER => Some(aml_allocvalue(
                AML_OBJTYPE_BUFFER,
                i64::from(a.length(w)),
                Bval::Bytes(&int_bytes(w, a)),
            )),
            AML_OBJTYPE_STRING => Some(aml_allocvalue(
                AML_OBJTYPE_BUFFER,
                i64::from(a.length(w)),
                Bval::Bytes(a.bytes(w)),
            )),
            AML_OBJTYPE_BUFFERFIELD | AML_OBJTYPE_FIELDUNIT => {
                let c = aml_allocvalue(AML_OBJTYPE_BUFFER, 0, Bval::Null);
                let bitlen = a.v_field(w).map_or(0, |f| f.bitlen);
                aml_rwfield(w, a, 0, bitlen, &c, ACPI_IOREAD);
                Some(c)
            }
            _ => None,
        },
        AML_OBJTYPE_INTEGER => match atype {
            AML_OBJTYPE_BUFFER => {
                let b = a.bytes(w);
                let mut x = [0u8; 8];
                let n = b.len().min((aml_intlen() >> 3) as usize);
                x[..n].copy_from_slice(&b[..n]);
                Some(aml_allocvalue(
                    AML_OBJTYPE_INTEGER,
                    i64::from_le_bytes(x),
                    Bval::Null,
                ))
            }
            AML_OBJTYPE_STRING => Some(aml_allocvalue(
                AML_OBJTYPE_INTEGER,
                aml_hextoint(&a.v_string(w)),
                Bval::Null,
            )),
            AML_OBJTYPE_UNINITIALIZED => Some(aml_allocvalue(AML_OBJTYPE_INTEGER, 0, Bval::Null)),
            AML_OBJTYPE_BUFFERFIELD | AML_OBJTYPE_FIELDUNIT => {
                let bitlen = a.v_field(w).map_or(0, |f| f.bitlen);
                if bitlen > aml_intlen() {
                    return None;
                }
                let c = aml_allocvalue(AML_OBJTYPE_INTEGER, 0, Bval::Null);
                aml_rwfield(w, a, 0, bitlen, &c, ACPI_IOREAD);
                Some(c)
            }
            _ => None,
        },
        AML_OBJTYPE_STRING | AML_OBJTYPE_HEXSTRING | AML_OBJTYPE_DECSTRING => match atype {
            AML_OBJTYPE_INTEGER => {
                let text = if ctype == AML_OBJTYPE_HEXSTRING {
                    alloc::format!("0x{:x}", a.v_integer(w))
                } else {
                    alloc::format!("{}", a.v_integer(w))
                };
                // snprintf into the 20 bytes of the new string.
                let text = cap(text.into_bytes(), 20);
                Some(aml_allocvalue(AML_OBJTYPE_STRING, 20, Bval::Bytes(&text)))
            }
            AML_OBJTYPE_BUFFER => Some(aml_allocvalue(
                AML_OBJTYPE_STRING,
                i64::from(a.length(w)),
                Bval::Bytes(a.bytes(w)),
            )),
            AML_OBJTYPE_STRING => Some(a.clone()),
            // XXX Deal with broken Lenovo X1 BIOS.
            AML_OBJTYPE_PACKAGE => Some(aml_allocvalue(AML_OBJTYPE_STRING, 0, Bval::Null)),
            _ => None,
        },
        _ => None,
    }
}

/// `aml_convert(a, ctype, clen)`: [`aml_tryconv`], dying when it cannot.
pub fn aml_convert(w: &mut AmlLock, a: &AmlValueRef, ctype: i32, clen: i32) -> AmlValueRef {
    if let Some(c) = aml_tryconv(w, a, ctype, clen) {
        return c;
    }
    aml_showvalue(w, Some(a));
    aml_die!(
        w,
        "aml_convert",
        "Could not convert {:x} to {:x}\n",
        a.r#type(w),
        ctype
    )
}

/// `aml_compare(a1, a2, opcode)`: a logical comparison (`LEqual`, `LLess`, ...) of two
/// operands, the second converted to the first's type; -1 (true) or 0.
pub fn aml_compare(w: &mut AmlLock, a1: &AmlValueRef, a2: &AmlValueRef, opcode: i32) -> i32 {
    // Convert A1 to integer, string, or buffer.
    //
    // The possible conversions listed in Table 19.6 of the ACPI spec imply that unless we
    // already got one of the three supported types, the conversion must be from field unit
    // or buffer field. In both cases, the rules (Table 19.7) state that we should convert
    // to integer if possible with buffer as a fallback.
    let t1 = a1.r#type(w);
    let a1 = if t1 != AML_OBJTYPE_INTEGER && t1 != AML_OBJTYPE_STRING && t1 != AML_OBJTYPE_BUFFER {
        match aml_tryconv(w, a1, AML_OBJTYPE_INTEGER, -1) {
            Some(cv) => cv,
            None => aml_convert(w, a1, AML_OBJTYPE_BUFFER, -1),
        }
    } else {
        a1.clone()
    };

    // Convert A2 to type of A1
    let t1 = a1.r#type(w);
    let a2 = aml_convert(w, a2, t1, -1);
    if t1 == AML_OBJTYPE_INTEGER {
        aml_evalexpr(a1.v_integer(w) as u64, a2.v_integer(w) as u64, opcode) as i32
    } else {
        // Perform String/Buffer comparison
        let (b1, b2) = (a1.bytes(w), a2.bytes(w));
        let n = b1.len().min(b2.len());
        let mut rc: i32 = match b1[..n].cmp(&b2[..n]) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        };
        if rc == 0 {
            // If buffers match, which one is longer
            rc = b1.len() as i32 - b2.len() as i32;
        }
        // Perform comparison against zero (as the C: unsigned)
        aml_evalexpr(i64::from(rc) as u64, 0, opcode) as i32
    }
}

/// `aml_concat(a1, a2)`: `Concatenate`: two integers into a buffer, or two buffers or
/// strings (the second converted to the first's type).
pub fn aml_concat(w: &mut AmlLock, a1: &AmlValueRef, a2: &AmlValueRef) -> AmlValueRef {
    // Make A1 an integer, string, or buffer. Unless we already got one of these three
    // types, convert to string.
    let t1 = a1.r#type(w);
    let a1 = if t1 != AML_OBJTYPE_INTEGER && t1 != AML_OBJTYPE_STRING && t1 != AML_OBJTYPE_BUFFER {
        aml_convert(w, a1, AML_OBJTYPE_STRING, -1)
    } else {
        a1.clone()
    };

    // Convert arg2 to type of arg1
    let t1 = a1.r#type(w);
    let a2 = aml_convert(w, a2, t1, -1);
    let (b1, b2) = match t1 {
        AML_OBJTYPE_INTEGER => (int_bytes(w, &a1), int_bytes(w, &a2)),
        AML_OBJTYPE_BUFFER | AML_OBJTYPE_STRING => (a1.v_buffer(w), a2.v_buffer(w)),
        t => aml_die!(
            w,
            "aml_concat",
            "concat type mismatch {} != {}\n",
            t,
            a2.r#type(w)
        ),
    };
    let mut c = b1;
    c.extend_from_slice(&b2);
    let obj = if t1 == AML_OBJTYPE_STRING {
        AmlObj::String(c)
    } else {
        AmlObj::Buffer(c)
    };
    AmlValue::from_obj(obj).into_ref()
}

/// `aml_concatres(a1, a2)`: `ConcatenateResTemplate`: the descriptors of two resource
/// templates and a new end tag.
pub fn aml_concatres(w: &AmlLock, a1: &AmlValueRef, a2: &AmlValueRef) -> AmlValueRef {
    if a1.r#type(w) != AML_OBJTYPE_BUFFER || a2.r#type(w) != AML_OBJTYPE_BUFFER {
        aml_die!(w, "aml_concatres", "concatres: not buffers\n");
    }

    // Walk a1, a2, get length minus end tags, concatenate buffers, add end tag
    let (mut l1, mut l2) = (0usize, 0usize);
    aml_parse_resource(w, a1, &mut |_, rs| {
        l1 += aml_crslen(rs) as usize; // aml_ccrlen
        0
    });
    aml_parse_resource(w, a2, &mut |_, rs| {
        l2 += aml_crslen(rs) as usize;
        0
    });

    // Concatenate buffers, add end tag
    let (b1, b2) = (a1.bytes(w), a2.bytes(w));
    let mut c = Vec::with_capacity(l1 + l2 + 2);
    c.extend_from_slice(&b1[..l1.min(b1.len())]);
    c.extend_from_slice(&b2[..l2.min(b2.len())]);
    c.resize(l1 + l2, 0);
    c.extend_from_slice(&[SRT_ENDTAG, 0x00]);
    AmlValue::from_obj(AmlObj::Buffer(c)).into_ref()
}

/// `aml_mid(src, index, length)`: `Mid`: `length` bytes of a string or buffer from `index`.
pub fn aml_mid(w: &AmlLock, src: &AmlValue, mut index: i32, mut length: i32) -> AmlValueRef {
    let len = src.length(w);
    if index > len {
        index = len;
    }
    // In 64 bits: a sum past `i32::MAX` is past the end.
    if i64::from(index) + i64::from(length) > i64::from(len) {
        length = len - index;
    }
    let b = src.bytes(w);
    let from = (index.max(0) as usize).min(b.len());
    aml_allocvalue(src.r#type(w), i64::from(length), Bval::Bytes(&b[from..]))
}

/// `aml_evalhid(node, val)`: the device's `_HID`, an EISA id turned into its string;
/// `EINVAL` or `EIO` (the C's -1) when it has none.
pub fn aml_evalhid(w: &mut AmlLock, node: NodeId) -> Result<AmlValueRef, Errno> {
    let val = aml_evalname(w, Some(node), b"_HID", &[])?;

    // Integer _HID: convert to EISA ID
    if val.r#type(w) == AML_OBJTYPE_INTEGER {
        let id = aml_eisaid(val.v_integer(w) as u32);
        _aml_setvalue(w, &val, AML_OBJTYPE_STRING, -1, Bval::Bytes(&id));
    }
    Ok(val)
}

/// An address space `acpi_gasio` serves, reached through `value`'s bytes.
fn opreg_gasio(iodir: i32, space: i32, address: u64, size: i32, value: &mut u64) -> i32 {
    let mut b = value.to_le_bytes();
    let n = (size.clamp(0, 8)) as usize;
    let r = acpi_gasio(iodir, space, address, size, size, &mut b[..n]);
    *value = u64::from_le_bytes(b);
    r
}

/// `aml_opreg_sysmem_handler`: `SystemMemory` regions.
pub fn aml_opreg_sysmem_handler(
    _w: &mut AmlLock,
    _cookie: Option<&AnyArc>,
    iodir: i32,
    address: u64,
    size: i32,
    value: &mut u64,
) -> i32 {
    opreg_gasio(iodir, GAS_SYSTEM_MEMORY, address, size, value)
}

/// `aml_opreg_sysio_handler`: `SystemIO` regions.
pub fn aml_opreg_sysio_handler(
    _w: &mut AmlLock,
    _cookie: Option<&AnyArc>,
    iodir: i32,
    address: u64,
    size: i32,
    value: &mut u64,
) -> i32 {
    opreg_gasio(iodir, GAS_SYSTEM_IOSPACE, address, size, value)
}

/// `aml_opreg_pcicfg_handler`: `PCI_Config` regions.
pub fn aml_opreg_pcicfg_handler(
    _w: &mut AmlLock,
    _cookie: Option<&AnyArc>,
    iodir: i32,
    address: u64,
    size: i32,
    value: &mut u64,
) -> i32 {
    opreg_gasio(iodir, GAS_PCI_CFG_SPACE, address, size, value)
}

/// `aml_opreg_ec_handler`: `EmbeddedControl` regions.
pub fn aml_opreg_ec_handler(
    _w: &mut AmlLock,
    _cookie: Option<&AnyArc>,
    iodir: i32,
    address: u64,
    size: i32,
    value: &mut u64,
) -> i32 {
    opreg_gasio(iodir, GAS_EMBEDDED, address, size, value)
}

/// `aml_register_regionspace(node, iospace, cookie, handler)`: routes address space
/// `iospace` to `handler` and tells the firmware (`_REG(iospace, 1)` below `node`).
pub fn aml_register_regionspace(
    w: &mut AmlLock,
    node: NodeId,
    iospace: i32,
    cookie: AnyArc,
    handler: AmlRegionFn,
) {
    kassert!((0..256).contains(&iospace));

    let i = (iospace & 0xff) as usize;
    let old = {
        let ns = ns_mut(w);
        ns.rs_handler[i] = Some(handler);
        ns.rs_cookie[i].replace(cookie)
    };
    drop(old);

    // Register address space.
    let arg = [
        AmlValue::integer(i64::from(iospace)).into_ref(),
        AmlValue::integer(1).into_ref(),
    ];
    let node = aml_searchname(w, Some(node), b"_REG");
    if node.is_some() {
        let _ = aml_evalnode(w, node, &arg);
    }
}

/// `aml_rdpciaddr(pcidev, addr)`: the PCI segment, bus, device and function of the device
/// an operation region belongs to: `_SEG`/`_ADR` of the path from the root, crossing PCI
/// bridges.
pub fn aml_rdpciaddr(w: &mut AmlLock, pcidev: NodeId, addr: &mut AmlpciT) -> i32 {
    // invert
    let mut path: Vec<NodeId> = Vec::with_capacity(10);
    let mut cur = Some(pcidev);
    while let Some(n) = cur {
        cur = aml_parent(w, n);
        path.push(n);
        if path.len() == 10 {
            break;
        }
    }
    // What the C's `pcidev` is after the loop: the node above the path, usually NULL.
    let above = cur;

    // start from root
    addr.set_seg(0);
    for n in (0..path.len()).rev() {
        if let Ok(res) = aml_evalinteger(w, Some(path[n]), b"_ADR", &[]) {
            addr.set_dev((res >> 16) as u64);
            addr.set_fun((res & 0xFFFF) as u64);
        } else if __aml_search(w, Some(path[n]), b"_HID", false).is_some() {
            // HID device (PCI or PCIE root): eval _SEG and _BBN
            if let Ok(res) = aml_evalinteger(w, Some(path[n]), b"_SEG", &[]) {
                addr.set_seg(res as u64);
                addr.set_bus(0);
                addr.set_dev(0);
                addr.set_fun(0);
            }
            if let Ok(res) = aml_evalinteger(w, above, b"_BBN", &[]) {
                addr.set_bus(res as u64);
                addr.set_dev(0);
                addr.set_fun(0);
            }
        } else {
            continue;
        }

        if n == 0 {
            break;
        }

        // an intermediate device, if it's a bridge jump busses
        let Some(pc) = pci_lookup_segment(
            i32::from(acpi_pci_seg(addr.addr)),
            i32::from(acpi_pci_bus(addr.addr)),
        ) else {
            continue;
        };
        let tag = pc.make_tag(
            u32::from(addr.bus()),
            u32::from(addr.dev()),
            u32::from(addr.fun()),
        );
        let reg = pc.conf_read(tag, PCI_CLASS_REG);
        if pci_class(reg) == PCI_CLASS_BRIDGE && pci_subclass(reg) == PCI_SUBCLASS_BRIDGE_PCI {
            let reg = pc.conf_read(tag, PPB_REG_BUSINFO);
            addr.set_bus(u64::from(ppb_businfo_secondary(reg)));
            addr.set_dev(0);
            addr.set_fun(0);
        }
    }
    0
}

/// `acpi_genio(sc, iodir, iospace, address, access_size, len, buffer)`: `len` bytes of
/// address space `iospace` at `address`, `access_size` at a time, through the space's
/// handler; 0 or the handler's error (-1 for a bad access size).
pub fn acpi_genio(
    w: &mut AmlLock,
    iodir: i32,
    iospace: i32,
    address: u64,
    access_size: i32,
    len: i32,
    buffer: &mut [u8],
) -> i32 {
    let i = (iospace & 0xff) as usize;
    let Some(handler) = ns(w).rs_handler[i] else {
        return -1;
    };
    // The cookie's handle, so the handler may take the witness.
    let cookie = ns(w).rs_cookie[i].clone();

    kassert!(access_size > 0 && len % access_size == 0);
    if access_size <= 0 {
        return -1;
    }

    let mut reg = 0;
    while reg < len {
        let at = reg as usize;
        let sz = access_size as usize;
        let mut value: u64 = 0;
        if iodir == ACPI_IOREAD {
            let err = handler(
                w,
                cookie.as_ref(),
                iodir,
                address.wrapping_add(reg as u64),
                access_size,
                &mut value,
            );
            if err != 0 {
                return err;
            }
            match access_size {
                1 | 2 | 4 => {
                    let b = value.to_le_bytes();
                    for (i, &x) in b.iter().take(sz).enumerate() {
                        if let Some(d) = buffer.get_mut(at + i) {
                            *d = x;
                        }
                    }
                }
                _ => {
                    kprintf!("acpi_genio: invalid access size {} on read\n", access_size);
                    return -1;
                }
            }
        } else {
            match access_size {
                1 | 2 | 4 => {
                    let mut b = [0u8; 8];
                    for (i, x) in b.iter_mut().take(sz).enumerate() {
                        *x = buffer.get(at + i).copied().unwrap_or(0);
                    }
                    value = u64::from_le_bytes(b);
                }
                _ => {
                    kprintf!("acpi_genio: invalid access size {} on write\n", access_size);
                    return -1;
                }
            }
            let err = handler(
                w,
                cookie.as_ref(),
                iodir,
                address.wrapping_add(reg as u64),
                access_size,
                &mut value,
            );
            if err != 0 {
                return err;
            }
        }
        reg += access_size;
    }
    0
}

/// The bytes a field access reads a value's bits from (`&val->v_integer` or
/// `val->v_buffer`): an integer's eight bytes, a buffer's or string's bytes, else zeros.
fn value_bits(w: &AmlLock, val: &AmlValue) -> Vec<u8> {
    match val.obj(w) {
        AmlObj::Integer(i) => i.to_le_bytes().to_vec(),
        AmlObj::Buffer(b) | AmlObj::String(b) => b.clone(),
        _ => vec![0; 8],
    }
}

/// The integer held in the first eight bytes of `b`.
fn le_i64(b: &[u8]) -> i64 {
    let mut x = [0u8; 8];
    let n = b.len().min(8);
    x[..n].copy_from_slice(&b[..n]);
    i64::from_le_bytes(x)
}

/// `roundup(x, y)`, in 64 bits (a field's end bit can pass `i32::MAX`).
const fn roundup(x: i64, y: i64) -> i64 {
    ((x + (y - 1)) / y) * y
}

/// `aml_rwgen(rgn, bpos, blen, val, mode, flag)`: reads (into `val`) or writes (from it)
/// `blen` bits at bit `bpos` of operation region `rgn`, with the access width and update
/// rule of `flag`.
pub fn aml_rwgen(
    w: &mut AmlLock,
    rgn: &AmlValue,
    bpos: i32,
    blen: i32,
    val: &AmlValueRef,
    mode: i32,
    flag: i32,
) {
    let r = rgn.v_opregion(w).unwrap_or_default();
    let mut bpos = bpos;
    let mut blen = blen;

    // Get field access size
    let sz: i32 = match aml_field_access(flag) {
        AML_FIELD_WORDACC => 2,
        AML_FIELD_DWORDACC => 4,
        AML_FIELD_QWORDACC => 8,
        _ => 1,
    };

    let mut pi = AmlpciT {
        addr: r.iobase.wrapping_add((bpos >> 3) as u64) & !((sz - 1) as u64),
    };
    // Only the bits below the access width are kept: the sum may wrap, as the C's does.
    bpos = bpos.wrapping_add(((r.iobase & (sz - 1) as u64) << 3) as i32);
    bpos &= (sz << 3) - 1;

    if i32::from(r.iospace) == ACPI_OPREG_PCICFG {
        // Get PCI Root Address for this opregion
        if let Some(parent) = rgn.node(w).and_then(|n| aml_parent(w, n)) {
            aml_rdpciaddr(w, parent, &mut pi);
        }
    }

    let tlen = roundup(i64::from(bpos) + i64::from(blen), i64::from(sz << 3));
    let r#type = i32::from(r.iospace);

    if ns(w).rs_handler[r#type as usize].is_none() {
        kprintf!("aml_rwgen: unregistered RegionSpace 0x{:x}\n", r#type);
        return;
    }

    // Allocate temporary storage
    let tmp_is_buffer = tlen > i64::from(aml_intlen());
    let tbytes = (tlen >> 3) as i32;
    let mut tbit = vec![0u8; (tbytes as usize).max(8)];

    let big = blen > aml_intlen();
    let vbit: Vec<u8> = if mode == ACPI_IOREAD {
        // Read from a large field: create buffer; from a short field: an integer
        if big {
            vec![0u8; aml_bytelen(blen) as usize]
        } else {
            vec![0u8; 8]
        }
    } else if big {
        // Write to a large field.. create or convert buffer
        let v = aml_convert(w, val, AML_OBJTYPE_BUFFER, -1);
        if i64::from(blen) > i64::from(v.length(w)) * 8 {
            blen = v.length(w) << 3;
        }
        v.v_buffer(w)
    } else {
        // Write to a short field.. convert to integer
        let v = aml_convert(w, val, AML_OBJTYPE_INTEGER, -1);
        v.v_integer(w).to_le_bytes().to_vec()
    };

    if mode == ACPI_IOREAD {
        // Read bits from opregion
        let mut vbit = vbit;
        acpi_genio(w, ACPI_IOREAD, r#type, pi.addr, sz, tbytes, &mut tbit);
        aml_bufcpy(&mut vbit, 0, &tbit, bpos, blen);
        let obj = if big {
            AmlObj::Buffer(vbit)
        } else {
            AmlObj::Integer(le_i64(&vbit))
        };
        drop(val.replace_obj(w, obj));
    } else {
        // Write bits to opregion
        if aml_field_update(flag) == AML_FIELD_PRESERVE && (bpos != 0 || i64::from(blen) != tlen) {
            acpi_genio(w, ACPI_IOREAD, r#type, pi.addr, sz, tbytes, &mut tbit);
        } else if aml_field_update(flag) == AML_FIELD_WRITEASONES && tmp_is_buffer {
            // (an integer temporary has a length of 0 in C: nothing is set)
            tbit.fill(0xff);
        }
        // Copy target bits, then write to region
        aml_bufcpy(&mut tbit, bpos, &vbit, 0, blen);
        acpi_genio(w, ACPI_IOWRITE, r#type, pi.addr, sz, tbytes, &mut tbit);
    }
}

/// `aml_rwgpio(conn, bpos, blen, val, mode, flag)`: a `GeneralPurposeIO` field: one pin of
/// the controller the `GpioIo` connection names.
pub fn aml_rwgpio(
    w: &mut AmlLock,
    conn: &AmlValue,
    bpos: i32,
    blen: i32,
    val: &AmlValue,
    mode: i32,
    _flag: i32,
) {
    let b = match conn.obj(w) {
        AmlObj::Buffer(b) => b.clone(),
        _ => Vec::new(),
    };
    let crs = AcpiResource::new(&b);
    if b.len() < 5 || aml_crstype(&crs) != LR_GPIO || aml_crslen(&crs) as usize > b.len() {
        aml_die!(w, "aml_rwgpio", "Invalid GpioIo");
    }
    if bpos != 0 || blen != 1 {
        aml_die!(w, "aml_rwgpio", "Invalid GpioIo access");
    }

    let res_off = usize::from(crs.lr_gpio_res_off());
    let name = cstr(b.get(res_off..).unwrap_or(&[])).to_vec();
    let cnode = conn.node(w);
    let node = aml_searchname(w, cnode, &name);
    let pin_off = usize::from(crs.lr_gpio_pin_off());
    let pin = u16::from_le_bytes([crs.byte(pin_off), crs.byte(pin_off + 1)]);

    let Some(gpio) = node.and_then(|n| aml_node(w, n)).and_then(|n| n.gpio) else {
        aml_die!(w, "aml_rwgpio", "Could not find GpioIo pin");
    };

    if mode == ACPI_IOWRITE {
        let v = aml_val2int(w, Some(val)) as i32;
        gpio.write_pin(i32::from(pin), v);
    } else {
        let v = gpio.read_pin(i32::from(pin));
        _aml_setvalue(w, val, AML_OBJTYPE_INTEGER, i64::from(v), Bval::Null);
    }
}

/// `aml_rwgsb(conn, len, bpos, blen, val, mode, flag)`: a `GenericSerialBus` field over the
/// I2C connection `conn`. The status byte of the result is the transfer's error; without
/// `dev/i2c` no controller is ever found, so it is `EIO`, as the C answers then.
#[allow(clippy::too_many_arguments)] // the C's signature, and the witness
pub fn aml_rwgsb(
    w: &mut AmlLock,
    conn: &AmlValue,
    len: i32,
    bpos: i32,
    _blen: i32,
    val: &AmlValue,
    mode: i32,
    flag: i32,
) {
    let b = match conn.obj(w) {
        AmlObj::Buffer(b) => b.clone(),
        _ => Vec::new(),
    };
    let crs = AcpiResource::new(&b);
    if b.len() < 5
        || aml_crstype(&crs) != LR_SERBUS
        || aml_crslen(&crs) as usize > b.len()
        || crs.lr_i2cbus_revid() != 1
        || crs.lr_i2cbus_type() != LR_SERBUS_I2C
    {
        aml_die!(w, "aml_rwgsb", "Invalid GenericSerialBus");
    }
    if aml_field_access(flag) != AML_FIELD_BUFFERACC || bpos & 0x3 != 0 {
        aml_die!(w, "aml_rwgsb", "Invalid GenericSerialBus access");
    }

    let at = (LR_I2CBUS_VDATA + usize::from(crs.lr_i2cbus_tlength())).saturating_sub(6);
    let name = cstr(b.get(at..).unwrap_or(&[])).to_vec();
    let cnode = conn.node(w);
    let mut node = aml_searchname(w, cnode, &name);

    let (_cmdlen, buflen) = match (flag >> 6) & 0x3 {
        // Normal
        0 => match aml_field_attr(flag) {
            0x02 => (0, 0),   // AttribQuick
            0x04 => (0, 1),   // AttribSendReceive
            0x06 => (1, 1),   // AttribByte
            0x08 => (1, 2),   // AttribWord
            0x0b => (1, len), // AttribBytes
            0x0e => (0, len), // AttribRawBytes
            0x0f => {
                // AttribRawProcessBytes: XXX Not implemented yet but used by various WoA
                // laptops. Force an error status instead of a panic for now.
                node = None;
                (0, len)
            }
            _ => aml_die!(w, "aml_rwgsb", "unsupported access type 0x{:x}", flag),
        },
        1 => (1, aml_field_attr(flag)), // AttribBytes
        2 => (0, aml_field_attr(flag)), // AttribRawBytes
        _ => aml_die!(w, "aml_rwgsb", "unsupported access type 0x{:x}", flag),
    };

    if mode == ACPI_IOREAD {
        _aml_setvalue(
            w,
            val,
            AML_OBJTYPE_BUFFER,
            i64::from(buflen) + 2,
            Bval::Null,
        );
    }

    // Return an error if we can't find the I2C controller that we're supposed to use for
    // this request: `struct aml_node` has no `i2c` until dev/i2c is ported.
    let _ = node;
    if let AmlObj::Buffer(buf) = val.obj_mut(w)
        && let Some(b0) = buf.first_mut()
    {
        *b0 = Errno::EIO as i32 as u8;
    }
}

/// `aml_rwindexfield(fld, val, mode)`: an `IndexField`: each access unit is selected by
/// writing its offset to the index field, then read or written through the data field.
pub fn aml_rwindexfield(w: &mut AmlLock, fld: &AmlValue, val: &AmlValueRef, mode: i32) {
    let Some(f) = fld.v_field(w) else { return };
    let (Some(ref1), Some(ref2)) = (f.ref1, f.ref2) else {
        return;
    };
    let mut bpos = f.bitpos;
    let mut blen = f.bitlen;

    let tmp = AmlValue::new().into_ref();

    // Get field access size
    let sz: i32 = match aml_field_access(f.flags) {
        AML_FIELD_WORDACC => 2,
        AML_FIELD_DWORDACC => 4,
        AML_FIELD_QWORDACC => 8,
        _ => 1,
    };

    let big = blen > aml_intlen();
    if mode == ACPI_IOREAD {
        if big {
            // Read from a large field: create buffer
            _aml_setvalue(
                w,
                val,
                AML_OBJTYPE_BUFFER,
                i64::from(aml_bytelen(blen)),
                Bval::Null,
            );
        } else {
            // Read from a short field: initialize integer
            _aml_setvalue(w, val, AML_OBJTYPE_INTEGER, 0, Bval::Null);
        }
    }
    let mut vbit = value_bits(w, val);
    let mut vpos = 0;

    let mut indexval = (bpos >> 3) & !(sz - 1);
    bpos -= indexval << 3;

    while blen > 0 {
        let len = blen.min((sz << 3) - bpos);

        // Write index register
        _aml_setvalue(
            w,
            &tmp,
            AML_OBJTYPE_INTEGER,
            i64::from(indexval),
            Bval::Null,
        );
        aml_rwfield(w, &ref2, 0, aml_intlen(), &tmp, ACPI_IOWRITE);
        indexval += sz;

        // Read/write data register
        _aml_setvalue(w, &tmp, AML_OBJTYPE_INTEGER, 0, Bval::Null);
        if mode == ACPI_IOWRITE {
            let mut tbit = [0u8; 8];
            aml_bufcpy(&mut tbit, 0, &vbit, vpos, len);
            _aml_setvalue(
                w,
                &tmp,
                AML_OBJTYPE_INTEGER,
                i64::from_le_bytes(tbit),
                Bval::Null,
            );
        }
        aml_rwfield(w, &ref1, bpos, len, &tmp, mode);
        if mode == ACPI_IOREAD {
            aml_bufcpy(&mut vbit, vpos, &value_bits(w, &tmp), 0, len);
        }
        vpos += len;
        blen -= len;
        bpos = 0;
    }

    if mode == ACPI_IOREAD {
        let obj = if big {
            AmlObj::Buffer(vbit)
        } else {
            AmlObj::Integer(le_i64(&vbit))
        };
        drop(val.replace_obj(w, obj));
    }
}

/// `aml_rwfield(fld, bpos, blen, val, mode)`: reads (into `val`) or writes (from `val`)
/// `blen` bits at bit `bpos` of field unit or buffer field `fld`.
pub fn aml_rwfield(
    w: &mut AmlLock,
    fld: &AmlValue,
    bpos: i32,
    blen: i32,
    val: &AmlValueRef,
    mode: i32,
) {
    let Some(f) = fld.v_field(w) else { return };
    let blen = blen.min(f.bitlen);

    aml_lockfield(w, fld);
    if f.r#type == AMLOP_INDEXFIELD {
        aml_rwindexfield(w, fld, val, mode);
    } else if f.r#type == AMLOP_BANKFIELD {
        let tmp = aml_allocvalue(AML_OBJTYPE_INTEGER, i64::from(f.ref3), Bval::Null);
        if let Some(ref2) = &f.ref2 {
            aml_rwfield(w, ref2, 0, aml_intlen(), &tmp, ACPI_IOWRITE);
        }
        if let Some(ref1) = &f.ref1 {
            aml_rwgen(w, ref1, f.bitpos, f.bitlen, val, mode, f.flags);
        }
    } else if f.r#type == AMLOP_FIELD {
        let iospace = f
            .ref1
            .as_ref()
            .and_then(|r| r.v_opregion(w))
            .map_or(0, |r| i32::from(r.iospace));
        match (iospace, &f.ref1, &f.ref2) {
            (ACPI_OPREG_GPIO, _, Some(ref2)) => {
                aml_rwgpio(w, ref2, bpos, blen, val, mode, f.flags);
            }
            (ACPI_OPREG_GSB, _, Some(ref2)) => {
                let bpos = f.bitpos.saturating_add(bpos);
                aml_rwgsb(w, ref2, f.ref3, bpos, blen, val, mode, f.flags);
            }
            (_, Some(ref1), _) => {
                let bpos = f.bitpos.saturating_add(bpos);
                aml_rwgen(w, ref1, bpos, blen, val, mode, f.flags);
            }
            _ => {}
        }
    } else if mode == ACPI_IOREAD {
        // bufferfield:read
        let src: &[u8] = f.ref1.as_ref().map_or(&[], |r| r.bytes(w));
        let obj = if f.bitlen > aml_intlen() {
            let mut b = vec![0u8; aml_bytelen(f.bitlen) as usize];
            // The bits past the source's end read as zeros, which the new buffer holds:
            // copy only those the source has.
            let avail = (src.len() as i64 * 8 - i64::from(f.bitpos)).max(0);
            let n = i64::from(f.bitlen).min(avail) as i32;
            aml_bufcpy(&mut b, 0, src, f.bitpos, n);
            AmlObj::Buffer(b)
        } else {
            let mut b = [0u8; 8];
            aml_bufcpy(&mut b, 0, src, f.bitpos, f.bitlen);
            AmlObj::Integer(i64::from_le_bytes(b))
        };
        drop(val.replace_obj(w, obj));
    } else {
        // bufferfield:write
        let src = if f.bitlen > aml_intlen() {
            aml_convert(w, val, AML_OBJTYPE_BUFFER, -1).v_buffer(w)
        } else {
            aml_convert(w, val, AML_OBJTYPE_INTEGER, -1)
                .v_integer(w)
                .to_le_bytes()
                .to_vec()
        };
        if let Some(ref1) = &f.ref1 {
            let bitlen = i64::from(f.bitlen).min(src.len() as i64 * 8) as i32;
            if let AmlObj::Buffer(b) = ref1.obj_mut(w) {
                aml_bufcpy(b, f.bitpos, &src, 0, bitlen);
            }
        }
    }
    aml_unlockfield(w, fld);
}

/// `aml_createfield(field, opcode, data, bpos, blen, index, indexval, flags)`: makes `field`
/// a field unit (`Field`, `IndexField`, `BankField`) or a buffer field over `data`.
///
/// ```text
///  Create Field Object          data            index
///    AMLOP_FIELD                n:OpRegion      NULL
///    AMLOP_INDEXFIELD           n:Field         n:Field
///    AMLOP_BANKFIELD            n:OpRegion      n:Field
///    AMLOP_CREATEFIELD          t:Buffer        NULL
///    AMLOP_CREATEBITFIELD       t:Buffer        NULL
///    AMLOP_CREATEBYTEFIELD      t:Buffer        NULL
///    AMLOP_CREATEWORDFIELD      t:Buffer        NULL
///    AMLOP_CREATEDWORDFIELD     t:Buffer        NULL
///    AMLOP_CREATEQWORDFIELD     t:Buffer        NULL
///    AMLOP_INDEX                t:Buffer        NULL
/// ```
#[allow(clippy::too_many_arguments)] // the C's signature, and the witness
pub fn aml_createfield(
    w: &mut AmlLock,
    field: &AmlValue,
    opcode: i32,
    data: &AmlValueRef,
    bpos: i32,
    blen: i32,
    index: Option<&AmlValueRef>,
    indexval: i32,
    flags: i32,
) {
    let unit = opcode == AMLOP_FIELD || opcode == AMLOP_INDEXFIELD || opcode == AMLOP_BANKFIELD;
    let data = if !unit && data.r#type(w) != AML_OBJTYPE_BUFFER {
        aml_convert(w, data, AML_OBJTYPE_BUFFER, -1)
    } else {
        data.clone()
    };
    let f = AmlField {
        r#type: opcode,
        flags,
        bitpos: bpos,
        bitlen: blen,
        ref1: Some(data),
        ref2: index.cloned(),
        ref3: indexval,
    };
    let obj = if unit {
        AmlObj::FieldUnit(f)
    } else {
        AmlObj::BufferField(f)
    };
    drop(field.replace_obj(w, obj));
}

/// The byte at `s->pos`, stepped over.
fn next_byte(w: &mut AmlLock, s: &AmlScope) -> i32 {
    let b = s.cur(w).get8();
    s.advance(w, 1);
    i32::from(b)
}

/// `aml_parsefieldlist(mscope, opcode, flags, data, index, indexval)`: makes the named
/// fields of a `Field`/`IndexField`/`BankField` list, then pops `mscope`.
pub fn aml_parsefieldlist(
    w: &mut AmlLock,
    mscope: Option<ScopeRef>,
    opcode: i32,
    flags: i32,
    data: &AmlValueRef,
    index: Option<&AmlValueRef>,
    indexval: i32,
) {
    let Some(mscope) = mscope else { return };
    let mut flags = flags;
    let mut indexval = indexval;
    let mut conn: Option<AmlValueRef> = None;
    let mut bpos = 0;

    while mscope.cur(w) < mscope.end {
        let blen = match mscope.cur(w).get8() {
            0x00 => {
                // ReservedField
                mscope.advance(w, 1);
                aml_parselength(w, &mscope)
            }
            0x01 => {
                // AccessField
                mscope.advance(w, 1);
                flags = next_byte(w, &mscope);
                flags |= next_byte(w, &mscope) << 8;
                0
            }
            0x02 => {
                // ConnectionField
                mscope.advance(w, 1);
                let Some(c) = aml_parse(w, Some(&mscope), b'o', "Connection") else {
                    aml_die!(w, "aml_parsefieldlist", "Could not parse connection");
                };
                c.set_node(w, mscope.node);
                conn = Some(c);
                0
            }
            0x03 => {
                // ExtendedAccessField
                mscope.advance(w, 1);
                flags = next_byte(w, &mscope);
                flags |= next_byte(w, &mscope) << 8;
                indexval = next_byte(w, &mscope);
                0
            }
            _ => {
                // NamedField
                let at = mscope.cur(w);
                let (pos, rv) = aml_parsename(w, mscope.node, at, true);
                mscope.set_pos(w, Some(pos));
                let blen = aml_parselength(w, &mscope);
                aml_createfield(
                    w,
                    &rv,
                    opcode,
                    data,
                    bpos,
                    blen,
                    conn.as_ref().or(index),
                    indexval,
                    flags,
                );
                blen
            }
        };
        // A field list past 2^31 bits is out of range: its later fields stay at the last
        // representable bit (the C's int overflows).
        bpos = bpos.saturating_add(blen);
    }
    aml_popscope(w, mscope);
}

/// The system's uptime in nanoseconds, for a timed `Acquire`.
fn uptime_nsec() -> u64 {
    let ts = nanouptime();
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

/// `acpi_mutex_acquire(scope, mtx, timeout)`: `Acquire`: 0 when the running thread now owns
/// `mtx` (taking the firmware's global lock for `\_GL`), -1 (`AE_TIME`) when another thread
/// holds it and `timeout` milliseconds pass ([`AML_NO_TIMEOUT`] waits for ever). The C
/// answers 0 at once, without owning it ("Wait for mutex": `docs/OPENBSD_BUGS.md` row
/// 425); the waiter here sleeps on the mutex (`"amlmtx"`), the witness released, until
/// `Release` wakes it.
pub fn acpi_mutex_acquire(
    w: &mut AmlLock,
    _scope: &ScopeRef,
    mtx: &AmlValueRef,
    timeout: i32,
) -> i32 {
    let me = curproc_word();
    let forever = timeout >= AML_NO_TIMEOUT;
    let deadline = uptime_nsec().saturating_add((timeout.max(0) as u64).saturating_mul(1_000_000));
    let mut timeout = timeout;
    loop {
        let owner = match mtx.obj(w) {
            AmlObj::Mutex(m) => m.owner,
            _ => None,
        };
        if owner.is_none() || owner == Some(me) {
            // We are now the owner
            if let AmlObj::Mutex(m) = mtx.obj_mut(w) {
                m.owner = Some(me);
            }
            // Within an evaluation, the end of the outermost releases it if the AML does not.
            if owner.is_none()
                && let Some(e) = ns_mut(w).evaluators.iter_mut().find(|e| e.owner == me)
            {
                e.held.push(mtx.clone());
            }
            if aml_global_lock(w).is_some_and(|gl| MArc::ptr_eq(&gl, mtx)) {
                acpi_glk_enter();
            }
            return 0;
        } else if timeout == 0 {
            return -1;
        }
        // Wait for mutex
        if cold() {
            delay(1000);
            if !forever {
                timeout -= 1;
            }
            continue;
        }
        let nsecs = if forever {
            hal::sync::sleep::INFSLP
        } else {
            match deadline.checked_sub(uptime_nsec()) {
                Some(n) if n > 0 => n,
                _ => {
                    timeout = 0;
                    continue;
                }
            }
        };
        if w.sleep_nsec(ptr::from_ref::<AmlValue>(mtx), PWAIT, "amlmtx", nsecs)
            == Err(Errno::EWOULDBLOCK)
        {
            timeout = 0;
        }
    }
}

/// `acpi_mutex_release(scope, mtx)`: `Release`; the threads waiting for `mtx` look again.
pub fn acpi_mutex_release(w: &mut AmlLock, _scope: &ScopeRef, mtx: &AmlValueRef) {
    for e in &mut ns_mut(w).evaluators {
        e.held.retain(|m| !MArc::ptr_eq(m, mtx));
    }
    mutex_put(w, mtx);
}

/// Gives `mtx` up (leaving the firmware's global lock for `\_GL`) and wakes its waiters.
fn mutex_put(w: &mut AmlLock, mtx: &AmlValueRef) {
    if aml_global_lock(w).is_some_and(|gl| MArc::ptr_eq(&gl, mtx)) {
        acpi_glk_leave();
    }
    if let AmlObj::Mutex(m) = mtx.obj_mut(w) {
        m.owner = None;
    }
    // Wakeup waiters
    wakeup(ptr::from_ref::<AmlValue>(mtx));
}

/// `v_evt.state` of an event (0 for another type).
fn evt_state(w: &AmlLock, evt: &AmlValue) -> i32 {
    match evt.obj(w) {
        AmlObj::Event(s) => *s,
        _ => 0,
    }
}

/// Sets `v_evt.state` of an event.
fn set_evt_state(w: &mut AmlLock, evt: &AmlValue, f: impl FnOnce(i32) -> i32) {
    if let AmlObj::Event(s) = evt.obj_mut(w) {
        *s = f(*s);
    }
}

/// `acpi_event_wait(scope, evt, timeout)`: `Wait`: 0 once `evt` was signalled (consuming
/// one signal), -1 after `timeout` milliseconds. The acpi thread's tasks run meanwhile,
/// and the caller's witness is released while it sleeps (the C sleeps on `sc_lck`, which
/// only the acpi thread holds: `docs/OPENBSD_BUGS.md` row 424).
pub fn acpi_event_wait(w: &mut AmlLock, _scope: &ScopeRef, evt: &AmlValueRef, timeout: i32) -> i32 {
    let mut timeout = timeout;
    // Wait for event to occur; do work in meantime
    while evt_state(w, evt) == 0 && timeout >= 0 {
        if acpi_dotask(w) {
            continue;
        }
        if cold() {
            delay(1000);
            if timeout < AML_NO_TIMEOUT {
                timeout -= 1;
            }
        } else {
            let r = w.sleep_nsec(
                ptr::from_ref::<AmlValue>(evt),
                PWAIT,
                "acpievt",
                tick_nsec().max(1) as u64,
            );
            if r == Err(Errno::EWOULDBLOCK) && timeout < AML_NO_TIMEOUT {
                timeout -= 1000 / hz().max(1);
            }
        }
    }
    if evt_state(w, evt) == 0 {
        return -1;
    }
    set_evt_state(w, evt, |s| s - 1);
    0
}

/// `acpi_event_signal(scope, evt)`: `Signal`.
pub fn acpi_event_signal(w: &mut AmlLock, _scope: &ScopeRef, evt: &AmlValueRef) {
    set_evt_state(w, evt, |s| s + 1);
    if evt_state(w, evt) > 0 {
        hal::sync::sleep::wakeup_one(ptr::from_ref::<AmlValue>(evt));
    }
}

/// `acpi_event_reset(scope, evt)`: `Reset`.
pub fn acpi_event_reset(w: &mut AmlLock, _scope: &ScopeRef, evt: &AmlValueRef) {
    set_evt_state(w, evt, |_| 0);
}

/// Whether `v` is a method's `LocalX` (`AMLOP_LOCAL0 <= v->stack <= AMLOP_LOCAL7`).
fn is_local(w: &AmlLock, v: &AmlValue) -> bool {
    (AMLOP_LOCAL0..=AMLOP_LOCAL7).contains(&v.stack(w))
}

/// `aml_store(scope, lhs, ival, rhs)`: stores `rhs` (or the integer `ival` when it is NULL)
/// into the target `lhs`, with the implicit conversions of `Store`.
pub fn aml_store(
    w: &mut AmlLock,
    scope: &ScopeRef,
    lhs: Option<&AmlValueRef>,
    ival: i64,
    rhs: Option<&AmlValueRef>,
) {
    // Already set
    let Some(lhs) = lhs else { return };
    if rhs.is_some_and(|r| MArc::ptr_eq(lhs, r)) || lhs.r#type(w) == AML_OBJTYPE_NOTARGET {
        return;
    }
    let tmp = AmlValue::new().into_ref();
    let mut rhs = if let Some(r) = rhs {
        r.clone()
    } else {
        _aml_setvalue(w, &tmp, AML_OBJTYPE_INTEGER, ival, Bval::Null);
        tmp.clone()
    };
    if matches!(
        rhs.r#type(w),
        AML_OBJTYPE_BUFFERFIELD | AML_OBJTYPE_FIELDUNIT
    ) {
        let bitlen = rhs.v_field(w).map_or(0, |f| f.bitlen);
        aml_rwfield(w, &rhs, 0, bitlen, &tmp, ACPI_IOREAD);
        rhs = tmp.clone();
    }

    // Store to LocalX: free value
    if is_local(w, lhs) {
        aml_freevalue(w, Some(lhs));
    }

    let lhs = aml_gettgt(w, Some(lhs), AMLOP_STORE).unwrap_or_else(|| lhs.clone());

    // Store to LocalX: free value again
    if is_local(w, &lhs) {
        aml_freevalue(w, Some(&lhs));
    }
    match lhs.r#type(w) {
        AML_OBJTYPE_UNINITIALIZED => aml_copyvalue(w, &lhs, &rhs),
        AML_OBJTYPE_BUFFERFIELD | AML_OBJTYPE_FIELDUNIT => {
            let bitlen = lhs.v_field(w).map_or(0, |f| f.bitlen);
            aml_rwfield(w, &lhs, 0, bitlen, &rhs, ACPI_IOWRITE);
        }
        AML_OBJTYPE_DEBUGOBJ => {}
        AML_OBJTYPE_INTEGER => {
            let r = aml_convert(w, &rhs, AML_OBJTYPE_INTEGER, -1);
            let x = r.v_integer(w);
            drop(lhs.replace_obj(w, AmlObj::Integer(x)));
        }
        t @ (AML_OBJTYPE_BUFFER | AML_OBJTYPE_STRING) => {
            let r = aml_convert(w, &rhs, t, -1);
            // The source's bytes, copied: `r` may be `lhs` itself.
            let rb = r.v_buffer(w);
            if let AmlObj::Buffer(lb) | AmlObj::String(lb) = lhs.obj_mut(w) {
                if lb.len() < rb.len() {
                    *lb = vec![0u8; rb.len()];
                }
                lb.fill(0);
                lb[..rb.len()].copy_from_slice(&rb);
            }
        }
        AML_OBJTYPE_PACKAGE => {
            // Convert to LHS type, copy into LHS
            if rhs.r#type(w) != AML_OBJTYPE_PACKAGE {
                aml_die!(w, "aml_store", "Copy non-package into package?");
            }
            aml_copyvalue(w, &lhs, &rhs);
        }
        AML_OBJTYPE_NAMEREF => {
            let name = aml_getname(lhs.v_nameref(w).unwrap_or(AML_NULL).tail());
            let node = __aml_searchname(w, scope.node, &name, true);
            match node.and_then(|n| aml_nodevalue(w, n)) {
                Some(v) => aml_copyvalue(w, &v, &rhs),
                None => aml_die!(w, "aml_store", "Could not create node {}", Str(&name)),
            }
        }
        AML_OBJTYPE_OBJREF => {
            let o = lhs.v_objref(w).unwrap_or_default();
            if o.r#type != AMLOP_PACKAGE {
                aml_die!(w, "aml_store", "Package expected");
            }
            if let Some(r) = &o.r#ref {
                aml_copyvalue(w, r, &rhs);
            }
        }
        AML_OBJTYPE_METHOD => {
            // Method override
            if rhs.r#type(w) != AML_OBJTYPE_INTEGER {
                aml_die!(w, "aml_store", "Overriding a method with a non-int?");
            }
            aml_copyvalue(w, &lhs, &rhs);
        }
        t => aml_die!(w, "aml_store", "Store to default type!	 {:x}\n", t),
    }
}

/// `aml_eval(scope, my_ret, ret_type, argc, argv)`: the value of an object: a method is run
/// (with `argv`, or with arguments parsed from `scope`'s byte code when `argv` is `None`),
/// a field is read, anything else is itself.
pub fn aml_eval(
    w: &mut AmlLock,
    scope: Option<&ScopeRef>,
    my_ret: &AmlValueRef,
    ret_type: u8,
    _argc: i32,
    argv: Option<&[AmlValueRef]>,
) -> Option<AmlValueRef> {
    let tmp = my_ret.clone();
    let mut my_ret = Some(tmp.clone());

    match tmp.r#type(w) {
        AML_OBJTYPE_NAMEREF => {
            let name = aml_getname(tmp.v_nameref(w).unwrap_or(AML_NULL).tail());
            my_ret = Some(aml_seterror(
                w,
                scope,
                format_args!("Undefined name: {}", Str(&name)),
            ));
        }
        AML_OBJTYPE_METHOD => {
            let m = tmp.v_method(w).unwrap_or_default();
            let node = tmp.node(w);
            let ms = aml_pushscope(w, scope, &tmp, node, AMLOP_METHOD)?;

            // Parse method arguments
            for idx in 0..aml_method_argcount(m.flags) {
                let Some(sp) = aml_getstack(w, &ms, AMLOP_ARG0 + idx) else {
                    continue;
                };
                if let Some(argv) = argv {
                    if let Some(a) = argv.get(idx as usize) {
                        aml_copyvalue(w, &sp, a);
                    }
                } else {
                    _aml_setvalue(
                        w,
                        &sp,
                        AML_OBJTYPE_OBJREF,
                        i64::from(AMLOP_ARG0 + idx),
                        Bval::Null,
                    );
                    let r = aml_parse(w, scope, b't', "ARGX");
                    if let AmlObj::ObjRef(o) = sp.obj_mut(w) {
                        o.r#ref = r;
                    }
                }
            }

            // Evaluate method scope
            ns_mut(w).root.start = m.base;
            if let Some(fneval) = m.fneval {
                my_ret = fneval(w, &ms, None);
            } else {
                aml_parse(w, Some(&ms), b'T', "METHEVAL");
                my_ret = ms.state(w).retv.take();
            }
            aml_popscope(w, ms);
        }
        AML_OBJTYPE_BUFFERFIELD | AML_OBJTYPE_FIELDUNIT => {
            let r = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
            let bitlen = tmp.v_field(w).map_or(0, |f| f.bitlen);
            aml_rwfield(w, &tmp, 0, bitlen, &r, ACPI_IOREAD);
            my_ret = Some(r);
        }
        _ => {}
    }
    if ret_type == b'i'
        && let Some(r) = &my_ret
        && r.r#type(w) != AML_OBJTYPE_INTEGER
    {
        aml_showvalue(w, Some(r));
        aml_die!(w, "aml_eval", "Not Integer");
    }
    my_ret
}

/// `aml_parsesimple(scope, ch, rv)`: an immediate operand (`Revision`, `Debug`, the byte,
/// word, dword and qword constants, a string).
pub fn aml_parsesimple(
    w: &mut AmlLock,
    scope: &AmlScope,
    ch: u8,
    rv: Option<AmlValueRef>,
) -> AmlValueRef {
    let rv = rv.unwrap_or_else(|| aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null));
    let pos = scope.cur(w);
    match ch {
        AML_ARG_REVISION => _aml_setvalue(w, &rv, AML_OBJTYPE_INTEGER, AML_REVISION, Bval::Null),
        AML_ARG_DEBUG => _aml_setvalue(w, &rv, AML_OBJTYPE_DEBUGOBJ, 0, Bval::Null),
        AML_ARG_BYTE => {
            _aml_setvalue(
                w,
                &rv,
                AML_OBJTYPE_INTEGER,
                i64::from(pos.get8()),
                Bval::Null,
            );
            scope.advance(w, 1);
        }
        AML_ARG_WORD => {
            _aml_setvalue(
                w,
                &rv,
                AML_OBJTYPE_INTEGER,
                i64::from(pos.get16()),
                Bval::Null,
            );
            scope.advance(w, 2);
        }
        AML_ARG_DWORD => {
            _aml_setvalue(
                w,
                &rv,
                AML_OBJTYPE_INTEGER,
                i64::from(pos.get32()),
                Bval::Null,
            );
            scope.advance(w, 4);
        }
        AML_ARG_QWORD => {
            _aml_setvalue(w, &rv, AML_OBJTYPE_INTEGER, pos.get64() as i64, Bval::Null);
            scope.advance(w, 8);
        }
        AML_ARG_STRING => {
            _aml_setvalue(w, &rv, AML_OBJTYPE_STRING, -1, Bval::Bytes(pos.tail()));
            let n = rv.length(w) as usize + 1;
            scope.advance(w, n);
        }
        _ => {}
    }
    rv
}

/// `aml_gettgt(val, opcode)`: the object a chain of references ends at (a reference to a
/// package element is kept for `Store`, which handles it).
pub fn aml_gettgt(w: &AmlLock, val: Option<&AmlValueRef>, opcode: i32) -> Option<AmlValueRef> {
    let mut val = val.cloned();
    while let Some(v) = &val {
        let Some(o) = v.v_objref(w) else { break };
        // Stores into package elements need to be handled differently than other stores.
        // Return the corresponding object reference such that our caller can still
        // recognize them as such.
        if opcode == AMLOP_STORE && o.r#type == AMLOP_PACKAGE {
            return val;
        }
        val = o.r#ref;
    }
    val
}

/// `aml_seterror(scope, fmt, ...)`: reports a parse error, ends every scope up to the
/// table's, counts the error in [`AML_ERROR`], and yields an integer 0.
pub fn aml_seterror(
    w: &mut AmlLock,
    scope: Option<&ScopeRef>,
    args: fmt::Arguments<'_>,
) -> AmlValueRef {
    let pc = scope.map_or(0, |s| aml_pc(w, s.cur(w)));
    kprintf!("### AML PARSE ERROR (0x{:x}): {}\n", pc, args);

    let mut s = scope;
    while let Some(sc) = s {
        sc.set_pos(w, Some(sc.end));
        s = sc.parent.as_ref();
    }
    AML_ERROR.fetch_add(1, Ordering::Relaxed);
    aml_allocvalue(AML_OBJTYPE_INTEGER, 0, Bval::Null)
}

/// `strncmp(a, b, n) == 0` over byte strings that may end before `n` (at a NUL or at their
/// end).
fn strneq(a: &[u8], b: &[u8], n: usize) -> bool {
    for i in 0..n {
        let (ca, cb) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
    }
    true
}

/// The ids of a loaded table's header that `LoadTable` matches.
struct TableIds {
    /// `signature`.
    signature: [u8; 4],
    /// `oemid`.
    oemid: [u8; 6],
    /// `oemtableid`.
    oemtableid: [u8; 8],
}

/// The byte code of a table `acpi.c` loaded: its header's ids and the bytes after the
/// header, up to the length the header gives (cut at the copy's end).
fn table_aml(q: &AcpiQ) -> Option<(TableIds, &'static [u8])> {
    let t = q.q_table;
    let hlen = core::mem::size_of::<AcpiTableHeader>();
    let field = |off: usize, n: usize| t.get(off..off + n);
    let length = u32::from_le_bytes(
        field(core::mem::offset_of!(AcpiTableHeader, length), 4)?
            .try_into()
            .ok()?,
    ) as usize;
    let ids = TableIds {
        signature: field(core::mem::offset_of!(AcpiTableHeader, signature), 4)?
            .try_into()
            .ok()?,
        oemid: field(core::mem::offset_of!(AcpiTableHeader, oemid), 6)?
            .try_into()
            .ok()?,
        oemtableid: field(core::mem::offset_of!(AcpiTableHeader, oemtableid), 8)?
            .try_into()
            .ok()?,
    };
    let aml = t.get(hlen..length.clamp(hlen, t.len().max(hlen)))?;
    Some((ids, aml))
}

/// `aml_loadtable(sc, signature, oemid, oemtableid, rootpath, parameterpath,
/// parameterdata)`: `LoadTable`: parses the loaded table with those ids into the namespace
/// (at `rootpath`); a DDB handle, or the integer 0 when there is no such table.
pub fn aml_loadtable(
    w: &mut AmlLock,
    signature: &[u8],
    oemid: &[u8],
    oemtableid: &[u8],
    rootpath: &[u8],
    parameterpath: &[u8],
    _parameterdata: &AmlValueRef,
) -> AmlValueRef {
    if !cstr(parameterpath).is_empty() {
        aml_die!(
            w,
            "aml_loadtable",
            "LoadTable: ParameterPathString unsupported"
        );
    }

    let found = acpi_softc().and_then(|sc| {
        sc.sc_tables.get(w).iter().find_map(|entry| {
            let (ids, aml) = table_aml(entry)?;
            (strneq(&ids.signature, signature, ids.signature.len())
                && strneq(&ids.oemid, oemid, ids.oemid.len())
                && strneq(&ids.oemtableid, oemtableid, ids.oemtableid.len()))
            .then_some(aml)
        })
    });
    if let Some(aml) = found {
        acpi_parse_aml(w, Some(rootpath), aml);
        return aml_allocvalue(AML_OBJTYPE_DDBHANDLE, 0, Bval::Null);
    }

    aml_allocvalue(AML_OBJTYPE_INTEGER, 0, Bval::Null)
}

/// `aml_load(sc, scope, rgn, ddb)`: `Load`: maps the SSDT at the start of system-memory
/// region `rgn`, stores its handle in `ddb`, and returns a scope running it.
pub fn aml_load(
    w: &mut AmlLock,
    scope: &ScopeRef,
    rgn: &AmlValueRef,
    ddb: &AmlValueRef,
) -> Option<ScopeRef> {
    drop(ddb.replace_obj(w, AmlObj::DdbHandle(0)));

    let loaded = 'load: {
        let Some(r) = rgn.v_opregion(w) else {
            break 'load None;
        };
        if i32::from(r.iospace) != GAS_SYSTEM_MEMORY {
            break 'load None;
        }
        let Some(sc) = acpi_softc() else {
            break 'load None;
        };

        // Load SSDT from memory
        let Some(entry) = acpi_maptable(w, sc, r.iobase, Some(b"SSDT"), None, None, 1) else {
            break 'load None;
        };
        drop(ddb.replace_obj(w, AmlObj::DdbHandle(i64::from(entry.q_id))));

        let Some((_, aml)) = table_aml(&entry) else {
            break 'load None;
        };
        let tmp = AmlValue::from_obj(AmlObj::Scope(AmlPtr::new(aml), aml.len() as i32));
        Some(aml_pushscope(w, Some(scope), &tmp, scope.node, AMLOP_LOAD))
    };
    if loaded.is_none() {
        let xname = acpi_softc().map_or("acpi0", |sc| sc.xname());
        kprintf!(
            "{}: unable to load {}\n",
            xname,
            Str(&aml_nodename(w, rgn.node(w)))
        );
    }
    loaded.flatten()
}

/// The argument strings of `aml_parse` that differ only in their letter.
const IFELSE_ELSE: &[u8] = b"-TbpT";
/// `IF` without an `Else`.
const IFELSE_IF: &[u8] = b"-T";

/// `opargs[i]`, or an uninitialised value where a parse error left it NULL (the C would
/// dereference NULL).
fn oparg(opargs: &[Option<AmlValueRef>; 8], i: usize) -> AmlValueRef {
    opargs[i]
        .clone()
        .unwrap_or_else(|| AmlValue::new().into_ref())
}

/// `opargs[i]->v_integer`.
fn opint(w: &AmlLock, opargs: &[Option<AmlValueRef>; 8], i: usize) -> i64 {
    opargs[i].as_ref().map_or(0, |v| v.v_integer(w))
}

/// `aml_parse(scope, ret_type, stype)`: the parser and evaluator. Decodes and runs one term
/// at `scope->pos` and returns its value as `ret_type` asks:
///
/// - `'o'`: a data object (integer, string, buffer, package, name);
/// - `'i'`: an integer;
/// - `'t'`: a term argument (integer, string, buffer, package);
/// - `'r'`: a target (a named object, a local, an argument, or none);
/// - `'S'`: a super name (a named object, a local, an argument);
/// - `'T'`: a term list: runs terms to the end of `scope`, entering and leaving the scopes
///   of the control and named-object terms in this frame, and returns nothing.
pub fn aml_parse(
    w: &mut AmlLock,
    scope: Option<&ScopeRef>,
    ret_type: u8,
    stype: &str,
) -> Option<AmlValueRef> {
    let mut scope = scope?.clone();
    if scope.pos(w).is_none() || scope.pos_ge_end(w) {
        return None;
    }
    if ODP.fetch_add(1, Ordering::Relaxed) > 125 {
        kpanic(format_args!("depth"));
    }
    MAXDP.fetch_max(ODP.load(Ordering::Relaxed), Ordering::Relaxed);
    let _ = stype;

    let mut end: Option<AmlPtr> = None;
    let iscope = scope.clone();
    let mut my_ret: Option<AmlValueRef>;
    loop {
        // --== Stage 0: Get Opcode ==--
        let start = scope.cur(w);
        let pc = aml_pc(w, start);

        let opcode = aml_parseopcode(w, &scope);
        let Some(htab) = aml_findopcode(opcode) else {
            // No opcode handler
            aml_die!(
                w,
                "aml_parse",
                "Unknown opcode: {:04x} @ {:04x}",
                opcode,
                pc
            );
        };

        // --== Stage 1: Process opcode arguments ==--
        let mut opargs: [Option<AmlValueRef>; 8] = Default::default();
        let mut idx = 0;
        let mut args: &[u8] = htab.args;
        let mut ci = 0;
        let mut parse_error = false;
        my_ret = None;
        while ci < args.len() {
            let ch = args[ci];
            let mut rv: Option<AmlValueRef> = None;
            match ch {
                AML_ARG_OBJLEN => end = Some(aml_parseend(w, &scope)),
                AML_ARG_IFELSE => {
                    // Special Case: IF-ELSE:piTbpT or IF:piT
                    let e = end.unwrap_or(scope.end);
                    args = if i32::from(e.get8()) == AMLOP_ELSE && e < scope.end {
                        IFELSE_ELSE
                    } else {
                        IFELSE_IF
                    };
                    ci = 0;
                }

                // Complex arguments
                b's' | b'S' | AML_ARG_TARGET | AML_ARG_TERMOBJ | AML_ARG_INTEGER => {
                    if ch == AML_ARG_TARGET && i32::from(scope.cur(w).get8()) == AMLOP_ZERO {
                        // Special case: NULL Target
                        rv = Some(aml_allocvalue(AML_OBJTYPE_NOTARGET, 0, Bval::Null));
                        scope.advance(w, 1);
                    } else {
                        rv = aml_parse(w, Some(&scope), ch, htab.mnem);
                        if rv.is_none() || AML_ERROR.load(Ordering::Relaxed) != 0 {
                            parse_error = true;
                            break;
                        }
                    }
                }

                // Simple arguments
                AML_ARG_BUFFER | AML_ARG_METHOD | AML_ARG_FIELDLIST | AML_ARG_TERMOBJLIST => {
                    let p = scope.cur(w);
                    let e = end.unwrap_or(p);
                    rv = Some(AmlValue::from_obj(AmlObj::Scope(p, e.diff(p) as i32)).into_ref());
                    scope.set_pos(w, Some(e));
                }
                AML_ARG_CONST => {
                    // `(char)opcode`: Ones is -1.
                    rv = Some(aml_allocvalue(
                        AML_OBJTYPE_INTEGER,
                        i64::from(opcode as u8 as i8),
                        Bval::Null,
                    ));
                }
                AML_ARG_CREATENAME | AML_ARG_SEARCHNAME => {
                    let at = scope.cur(w);
                    let (p, v) = aml_parsename(w, scope.node, at, ch == AML_ARG_CREATENAME);
                    scope.set_pos(w, Some(p));
                    rv = Some(v);
                }
                AML_ARG_BYTE | AML_ARG_WORD | AML_ARG_DWORD | AML_ARG_QWORD | AML_ARG_DEBUG
                | AML_ARG_STRING | AML_ARG_REVISION => {
                    rv = Some(aml_parsesimple(w, &scope, ch, None));
                }
                AML_ARG_STKLOCAL | AML_ARG_STKARG => rv = aml_getstack(w, &scope, opcode),
                _ => aml_die!(w, "aml_parse", "Unknown arg type: {}\n", char::from(ch)),
            }
            if let Some(rv) = rv
                && idx < opargs.len()
            {
                opargs[idx] = Some(rv);
                idx += 1;
            }
            ci += 1;
        }

        if !parse_error {
            // --== Stage 2: Process opcode ==--
            let mut ival: i64 = 0;
            let mut mscope: Option<ScopeRef> = None;
            let a = |i: usize| oparg(&opargs, i);
            macro_rules! int {
                ($i:expr) => {
                    opint(w, &opargs, $i)
                };
            }
            let is_term = matches!(ret_type, b't' | b'i' | b'T');

            match opcode {
                AMLOP_NOP | AMLOP_BREAKPOINT => {}
                AMLOP_LOCAL0..=AMLOP_LOCAL7 | AMLOP_ARG0..=AMLOP_ARG6 => {
                    my_ret = opargs[0].clone();
                }
                AMLOP_NAMECHAR => {
                    // opargs[0] = named object (node != NULL), or nameref
                    let mut r = a(0);
                    if scope.r#type == AMLOP_PACKAGE && r.node(w).is_some() {
                        // Special case for package
                        r = aml_allocvalue(
                            AML_OBJTYPE_OBJREF,
                            i64::from(AMLOP_NAMECHAR),
                            Bval::Ref(a(0)),
                        );
                    } else if let Some(o) = r.v_objref(w) {
                        r = o.r#ref.unwrap_or(r);
                    }
                    my_ret = if matches!(ret_type, b'i' | b't' | b'T') {
                        // Return TermArg or Integer: Evaluate object
                        aml_eval(w, Some(&scope), &r, ret_type, 0, None)
                    } else {
                        // A non-termarg method: this should only happen with CondRef
                        Some(r)
                    };
                }

                AMLOP_ZERO | AMLOP_ONE | AMLOP_ONES | AMLOP_DEBUG | AMLOP_REVISION
                | AMLOP_BYTEPREFIX | AMLOP_WORDPREFIX | AMLOP_DWORDPREFIX | AMLOP_QWORDPREFIX
                | AMLOP_STRINGPREFIX => my_ret = opargs[0].clone(),

                AMLOP_BUFFER => {
                    // Buffer: iB => Buffer
                    let src = a(1);
                    my_ret = Some(aml_allocvalue(
                        AML_OBJTYPE_BUFFER,
                        int!(0),
                        Bval::Bytes(src.bytes(w)),
                    ));
                }
                AMLOP_PACKAGE | AMLOP_VARPACKAGE => {
                    // Package/VarPackage: bT/iT => Package
                    let pkg = aml_allocvalue(AML_OBJTYPE_PACKAGE, int!(0), Bval::Null);
                    let ms = aml_pushscope(w, Some(&scope), &a(1), scope.node, AMLOP_PACKAGE);

                    // Recursively parse package contents
                    for i in 0..pkg.length(w).max(0) as usize {
                        if let Some(rv) = aml_parse(w, ms.as_ref(), b'o', "Package")
                            && let AmlObj::Package(p) = pkg.obj_mut(w)
                            && let Some(slot) = p.get_mut(i)
                        {
                            *slot = rv;
                        }
                    }
                    if let Some(ms) = ms {
                        aml_popscope(w, ms);
                    }
                    my_ret = Some(pkg);
                }

                // Math/Logical operations
                AMLOP_OR | AMLOP_ADD | AMLOP_AND | AMLOP_NAND | AMLOP_XOR | AMLOP_SHL
                | AMLOP_SHR | AMLOP_NOR | AMLOP_MOD | AMLOP_SUBTRACT | AMLOP_MULTIPLY => {
                    // XXX: iir => I
                    ival = aml_evalexpr(int!(0) as u64, int!(1) as u64, opcode) as i64;
                    aml_store(w, &scope, opargs[2].as_ref(), ival, None);
                }
                AMLOP_DIVIDE => {
                    // Divide: iirr => I
                    if int!(1) == 0 {
                        my_ret = Some(aml_seterror(
                            w,
                            Some(&scope),
                            format_args!("Divide by Zero!"),
                        ));
                    } else {
                        let rem = aml_evalexpr(int!(0) as u64, int!(1) as u64, AMLOP_MOD) as i64;
                        ival = aml_evalexpr(int!(0) as u64, int!(1) as u64, AMLOP_DIVIDE) as i64;
                        aml_store(w, &scope, opargs[2].as_ref(), rem, None);
                        aml_store(w, &scope, opargs[3].as_ref(), ival, None);
                    }
                }
                AMLOP_NOT
                | AMLOP_TOBCD
                | AMLOP_FROMBCD
                | AMLOP_FINDSETLEFTBIT
                | AMLOP_FINDSETRIGHTBIT => {
                    // XXX: ir => I
                    ival = aml_evalexpr(int!(0) as u64, 0, opcode) as i64;
                    aml_store(w, &scope, opargs[1].as_ref(), ival, None);
                }
                AMLOP_INCREMENT | AMLOP_DECREMENT => {
                    // Inc/Dec: S => I
                    let r = aml_eval(w, Some(&scope), &a(0), AML_ARG_INTEGER, 0, None);
                    let cur = r.as_ref().map_or(0, |r| r.v_integer(w));
                    ival = aml_evalexpr(cur as u64, 1, opcode) as i64;
                    aml_store(w, &scope, opargs[0].as_ref(), ival, None);
                    my_ret = r;
                }
                AMLOP_LNOT => {
                    // LNot: i => Bool
                    ival = aml_evalexpr(int!(0) as u64, 0, opcode) as i64;
                }
                AMLOP_LOR | AMLOP_LAND => {
                    // XXX: ii => Bool
                    ival = aml_evalexpr(int!(0) as u64, int!(1) as u64, opcode) as i64;
                }
                AMLOP_LLESS | AMLOP_LEQUAL | AMLOP_LGREATER | AMLOP_LNOTEQUAL
                | AMLOP_LLESSEQUAL | AMLOP_LGREATEREQUAL => {
                    // XXX: tt => Bool
                    ival = i64::from(aml_compare(w, &a(0), &a(1), opcode));
                }

                // Reference/Store operations
                AMLOP_CONDREFOF => {
                    // CondRef: rr => I
                    ival = 0;
                    if a(0).node(w).is_some() {
                        // Create Object Reference
                        let rv =
                            aml_allocvalue(AML_OBJTYPE_OBJREF, i64::from(opcode), Bval::Ref(a(0)));
                        aml_store(w, &scope, opargs[1].as_ref(), 0, Some(&rv));

                        // Mark that we found it
                        ival = -1;
                    }
                }
                AMLOP_REFOF => {
                    // RefOf: r => ObjRef
                    my_ret = Some(aml_allocvalue(
                        AML_OBJTYPE_OBJREF,
                        i64::from(opcode),
                        Bval::Ref(a(0)),
                    ));
                }
                AMLOP_INDEX => 'index: {
                    // Index: tir => ObjRef
                    let a0 = a(0);
                    let i = int!(1) as i32;
                    // Reading past the end of the array? - Ignore
                    if i >= a0.length(w) || i < 0 {
                        break 'index;
                    }
                    match a0.r#type(w) {
                        AML_OBJTYPE_PACKAGE => {
                            let e = a0.v_package(w, i as usize);
                            if is_term {
                                my_ret = e;
                            } else {
                                let r = aml_allocvalue(
                                    AML_OBJTYPE_OBJREF,
                                    i64::from(AMLOP_PACKAGE),
                                    e.map_or(Bval::Null, Bval::Ref),
                                );
                                if let AmlObj::ObjRef(o) = r.obj_mut(w) {
                                    o.index = i;
                                }
                                my_ret = Some(r);
                            }
                        }
                        AML_OBJTYPE_BUFFER | AML_OBJTYPE_STRING | AML_OBJTYPE_INTEGER => {
                            let rv = aml_convert(w, &a0, AML_OBJTYPE_BUFFER, -1);
                            if is_term {
                                ival = i64::from(rv.bytes(w).get(i as usize).copied().unwrap_or(0));
                            } else {
                                let r = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
                                aml_createfield(
                                    w,
                                    &r,
                                    AMLOP_INDEX,
                                    &rv,
                                    8 * i,
                                    8,
                                    None,
                                    0,
                                    AML_FIELD_BYTEACC,
                                );
                                my_ret = Some(r);
                            }
                        }
                        t => aml_die!(w, "aml_parse", "Unknown index : {:x}\n", t),
                    }
                    aml_store(w, &scope, opargs[2].as_ref(), ival, my_ret.as_ref());
                }
                AMLOP_DEREFOF => {
                    // DerefOf: t:ObjRef => DataRefObj
                    my_ret = match a(0).v_objref(w) {
                        Some(o) => o.r#ref,
                        None => opargs[0].clone(),
                    };
                }
                AMLOP_COPYOBJECT => {
                    // CopyObject: t:DataRefObj, s:implename => DataRefObj
                    my_ret = opargs[0].clone();
                    aml_freevalue(w, opargs[1].as_deref());
                    aml_copyvalue(w, &a(1), &a(0));
                }
                AMLOP_STORE => {
                    // Store: t:DataRefObj, S:upername => DataRefObj
                    my_ret = opargs[0].clone();
                    aml_store(w, &scope, opargs[1].as_ref(), 0, opargs[0].as_ref());
                }

                // Conversion
                AMLOP_TOINTEGER | AMLOP_TOBUFFER | AMLOP_TOHEXSTRING | AMLOP_TODECSTRING => {
                    // Source:CData, Result => Integer, Buffer or String
                    let ctype = match opcode {
                        AMLOP_TOINTEGER => AML_OBJTYPE_INTEGER,
                        AMLOP_TOBUFFER => AML_OBJTYPE_BUFFER,
                        AMLOP_TOHEXSTRING => AML_OBJTYPE_HEXSTRING,
                        _ => AML_OBJTYPE_DECSTRING,
                    };
                    let r = aml_convert(w, &a(0), ctype, -1);
                    aml_store(w, &scope, opargs[1].as_ref(), 0, Some(&r));
                    my_ret = Some(r);
                }
                AMLOP_TOSTRING => {
                    // Source:B, Length:I, Result => String
                    let len = int!(1) as i32;
                    let r = aml_convert(w, &a(0), AML_OBJTYPE_STRING, len);
                    aml_store(w, &scope, opargs[2].as_ref(), 0, Some(&r));
                    my_ret = Some(r);
                }
                AMLOP_CONCAT => {
                    // Source1:CData, Source2:CData, Result => CData
                    let r = aml_concat(w, &a(0), &a(1));
                    aml_store(w, &scope, opargs[2].as_ref(), 0, Some(&r));
                    my_ret = Some(r);
                }
                AMLOP_CONCATRES => {
                    // Concat two resource buffers: buf1, buf2, result => Buffer
                    let r = aml_concatres(w, &a(0), &a(1));
                    aml_store(w, &scope, opargs[2].as_ref(), 0, Some(&r));
                    my_ret = Some(r);
                }
                AMLOP_MID => {
                    // Source:BS, Index:I, Length:I, Result => BS
                    let r = aml_mid(w, &a(0), int!(1) as i32, int!(2) as i32);
                    aml_store(w, &scope, opargs[3].as_ref(), 0, Some(&r));
                    my_ret = Some(r);
                }
                AMLOP_MATCH => {
                    // Match: Pkg, Op1, Val1, Op2, Val2, Index
                    let (i5, i1, i2, i3, i4) = (
                        int!(5) as i32,
                        int!(1) as i32,
                        int!(2) as i32,
                        int!(3) as i32,
                        int!(4) as i32,
                    );
                    ival = i64::from(aml_match(w, &a(0), i5, i1, i2, i3, i4));
                }
                AMLOP_SIZEOF => {
                    // Sizeof: S => i
                    ival = aml_gettgt(w, opargs[0].as_ref(), opcode)
                        .map_or(0, |r| i64::from(r.length(w)));
                }
                AMLOP_OBJECTTYPE => {
                    // ObjectType: S => i
                    ival = aml_gettgt(w, opargs[0].as_ref(), opcode)
                        .map_or(0, |r| i64::from(r.r#type(w)));
                }

                // Mutex/Event handlers
                AMLOP_ACQUIRE => {
                    // Acquire: Sw => Bool
                    if let Some(rv) = aml_gettgt(w, opargs[0].as_ref(), opcode) {
                        let timeout = int!(1) as i32;
                        ival = i64::from(acpi_mutex_acquire(w, &scope, &rv, timeout));
                    }
                }
                AMLOP_RELEASE => {
                    // Release: S
                    if let Some(rv) = aml_gettgt(w, opargs[0].as_ref(), opcode) {
                        acpi_mutex_release(w, &scope, &rv);
                    }
                }
                AMLOP_WAIT => {
                    // Wait: Si => Bool
                    if let Some(rv) = aml_gettgt(w, opargs[0].as_ref(), opcode) {
                        let timeout = int!(1) as i32;
                        ival = i64::from(acpi_event_wait(w, &scope, &rv, timeout));
                    }
                }
                AMLOP_RESET => {
                    // Reset: S
                    if let Some(rv) = aml_gettgt(w, opargs[0].as_ref(), opcode) {
                        acpi_event_reset(w, &scope, &rv);
                    }
                }
                AMLOP_SIGNAL => {
                    // Signal: S
                    if let Some(rv) = aml_gettgt(w, opargs[0].as_ref(), opcode) {
                        acpi_event_signal(w, &scope, &rv);
                    }
                }

                // Named objects
                AMLOP_NAME => {
                    // Name: Nt
                    let rv = a(0);
                    aml_freevalue(w, Some(&*rv));
                    aml_copyvalue(w, &rv, &a(1));
                }
                AMLOP_ALIAS => {
                    // Alias: nN
                    let rv = a(1);
                    _aml_setvalue(w, &rv, AML_OBJTYPE_OBJREF, i64::from(opcode), Bval::Null);
                    let tgt = aml_gettgt(w, opargs[0].as_ref(), opcode);
                    if let AmlObj::ObjRef(o) = rv.obj_mut(w) {
                        o.r#ref = tgt;
                    }
                }
                AMLOP_OPREGION => {
                    // OpRegion: Nbii
                    let r = AmlOpregion {
                        iospace: int!(1) as u8,
                        iobase: int!(2) as u64,
                        iolen: int!(3) as u32,
                        flag: 0,
                    };
                    drop(a(0).replace_obj(w, AmlObj::OpRegion(r)));
                }
                AMLOP_DATAREGION => {
                    // DataTableRegion: N,t:SigStr,t:OemIDStr,t:OemTableIDStr
                    let r = AmlOpregion {
                        iospace: GAS_SYSTEM_MEMORY as u8,
                        ..AmlOpregion::default()
                    };
                    drop(a(0).replace_obj(w, AmlObj::OpRegion(r)));
                    aml_die!(w, "aml_parse", "AML-DataTableRegion\n");
                }
                AMLOP_EVENT => {
                    // Event: N
                    drop(a(0).replace_obj(w, AmlObj::Event(0)));
                }
                AMLOP_MUTEX => {
                    // Mutex: Nw
                    let m = AmlMtx {
                        synclvl: int!(1) as i32,
                        ..AmlMtx::default()
                    };
                    drop(a(0).replace_obj(w, AmlObj::Mutex(m)));
                }
                AMLOP_SCOPE => {
                    // Scope: NT
                    let rv = a(0);
                    if let Some(p) = rv.v_nameref(w) {
                        kprintf!("Undefined scope: {}\n", Str(&aml_getname(p.tail())));
                    } else {
                        let node = rv.node(w);
                        mscope = aml_pushscope(w, Some(&scope), &a(1), node, opcode);
                    }
                }
                AMLOP_DEVICE | AMLOP_THERMALZONE => {
                    // Device: NT, ThermalZone: NT
                    let rv = a(0);
                    let obj = if opcode == AMLOP_DEVICE {
                        AmlObj::Device
                    } else {
                        AmlObj::ThermZone
                    };
                    drop(rv.replace_obj(w, obj));
                    let node = rv.node(w);
                    mscope = aml_pushscope(w, Some(&scope), &a(1), node, opcode);
                }
                AMLOP_POWERRSRC => {
                    // PowerRsrc: NbwT
                    let rv = a(0);
                    let p = AmlPowerrsrc {
                        pwr_level: int!(1) as u8,
                        pwr_order: int!(2) as u16,
                    };
                    drop(rv.replace_obj(w, AmlObj::PowerRsrc(p)));
                    let node = rv.node(w);
                    mscope = aml_pushscope(w, Some(&scope), &a(3), node, opcode);
                }
                AMLOP_PROCESSOR => {
                    // Processor: NbdbT
                    let rv = a(0);
                    let p = AmlProcessor {
                        proc_id: int!(1) as u8,
                        proc_addr: int!(2) as u32,
                        proc_len: int!(3) as u8,
                    };
                    drop(rv.replace_obj(w, AmlObj::Processor(p)));
                    let node = rv.node(w);
                    mscope = aml_pushscope(w, Some(&scope), &a(4), node, opcode);
                }
                AMLOP_METHOD => {
                    // Method: NbM
                    let (p, len) = match a(2).obj(w) {
                        AmlObj::Scope(p, len) => (*p, *len),
                        _ => (AML_NULL, 0),
                    };
                    let m = AmlMethod {
                        flags: int!(1) as i32,
                        start: Some(p),
                        end: Some(p.add(len.max(0) as usize)),
                        fneval: None,
                        base: ns(w).root.start,
                    };
                    drop(a(0).replace_obj(w, AmlObj::Method(m)));
                }

                // Field objects
                AMLOP_CREATEFIELD => {
                    // Source:B, BitIndex:I, NumBits:I, FieldName
                    let rv = a(3);
                    let (bpos, blen) = (int!(1) as i32, int!(2) as i32);
                    _aml_setvalue(w, &rv, AML_OBJTYPE_BUFFERFIELD, 0, Bval::Null);
                    aml_createfield(w, &rv, opcode, &a(0), bpos, blen, None, 0, 0);
                }
                AMLOP_CREATEBITFIELD
                | AMLOP_CREATEBYTEFIELD
                | AMLOP_CREATEWORDFIELD
                | AMLOP_CREATEDWORDFIELD
                | AMLOP_CREATEQWORDFIELD => {
                    // Source:B, BitIndex:I or ByteIndex:I, FieldName
                    // The C computes the bit position in 64 bits and passes it as an int.
                    let i1 = int!(1);
                    let byte = i1.wrapping_mul(8) as i32;
                    let (bpos, blen, flags) = match opcode {
                        AMLOP_CREATEBITFIELD => (i1 as i32, 1, 0),
                        AMLOP_CREATEBYTEFIELD => (byte, 8, AML_FIELD_BYTEACC),
                        AMLOP_CREATEWORDFIELD => (byte, 16, AML_FIELD_WORDACC),
                        AMLOP_CREATEDWORDFIELD => (byte, 32, AML_FIELD_DWORDACC),
                        _ => (byte, 64, AML_FIELD_QWORDACC),
                    };
                    let rv = a(2);
                    _aml_setvalue(w, &rv, AML_OBJTYPE_BUFFERFIELD, 0, Bval::Null);
                    aml_createfield(w, &rv, opcode, &a(0), bpos, blen, None, 0, flags);
                }
                AMLOP_FIELD => {
                    // Field: n:OpRegion, b:Flags, F:ieldlist
                    let ms = aml_pushscope(w, Some(&scope), &a(2), scope.node, opcode);
                    let flags = int!(1) as i32;
                    aml_parsefieldlist(w, ms, opcode, flags, &a(0), None, 0);
                }
                AMLOP_INDEXFIELD => {
                    // IndexField: n:Index, n:Data, b:Flags, F:ieldlist
                    let ms = aml_pushscope(w, Some(&scope), &a(3), scope.node, opcode);
                    let flags = int!(2) as i32;
                    aml_parsefieldlist(w, ms, opcode, flags, &a(1), Some(&a(0)), 0);
                }
                AMLOP_BANKFIELD => {
                    // BankField: n:OpRegion, n:Field, i:Bank, b:Flags, F:ieldlist
                    let ms = aml_pushscope(w, Some(&scope), &a(4), scope.node, opcode);
                    let (flags, bank) = (int!(3) as i32, int!(2) as i32);
                    aml_parsefieldlist(w, ms, opcode, flags, &a(0), Some(&a(1)), bank);
                }

                // Misc functions
                AMLOP_STALL => acpi_stall(int!(0) as i32),
                AMLOP_SLEEP => {
                    let ms = int!(0) as i32;
                    acpi_sleep(w, ms, "amlsleep");
                }
                AMLOP_NOTIFY => {
                    // Notify: Si
                    let rv = aml_gettgt(w, opargs[0].as_ref(), opcode);
                    let node = rv.and_then(|r| r.node(w));
                    aml_notify(w, node, int!(1) as i32);
                }
                AMLOP_TIMER => {
                    // Timer: => i
                    let ts = nanouptime();
                    ival = ts
                        .tv_sec
                        .wrapping_mul(10_000_000)
                        .wrapping_add(ts.tv_nsec / 100);
                }
                AMLOP_FATAL => {
                    // Fatal: bdi
                    aml_die!(
                        w,
                        "aml_parse",
                        "AML FATAL ERROR: {:x},{:x},{:x}\n",
                        int!(0),
                        int!(1),
                        int!(2)
                    );
                }
                AMLOP_LOADTABLE => {
                    // LoadTable(Sig:Str, OEMID:Str, OEMTable:Str, [RootPath:Str],
                    // [ParmPath:Str], [ParmData:DataRefObj]) => DDBHandle
                    let s: [Vec<u8>; 5] = core::array::from_fn(|i| a(i).v_string(w));
                    my_ret = Some(aml_loadtable(w, &s[0], &s[1], &s[2], &s[3], &s[4], &a(5)));
                }
                AMLOP_LOAD => {
                    // Load(Object:NameString, DDBHandle:SuperName)
                    mscope = aml_load(w, &scope, &a(0), &a(1));
                }
                AMLOP_UNLOAD => {
                    // DDBHandle
                    aml_die!(w, "aml_parse", "Unload");
                }

                // Control Flow
                AMLOP_IF => {
                    // Arguments: iT or iTbT
                    if int!(0) != 0 {
                        mscope = aml_pushscope(w, Some(&scope), &a(1), scope.node, AMLOP_IF);
                    } else if let Some(e) = &opargs[3] {
                        mscope = aml_pushscope(w, Some(&scope), e, scope.node, AMLOP_ELSE);
                    }
                }
                AMLOP_WHILE => {
                    if int!(0) != 0 {
                        // Set parent position to start of WHILE
                        scope.set_pos(w, Some(start));
                        mscope = aml_pushscope(w, Some(&scope), &a(1), scope.node, AMLOP_WHILE);
                    }
                }
                AMLOP_BREAK => {
                    // Break: Find While Scope parent, mark type as null
                    aml_findscope(w, &scope, AMLOP_WHILE, AMLOP_BREAK);
                }
                AMLOP_CONTINUE => {
                    // Find Scope.. mark all objects as invalid on way to root
                    aml_findscope(w, &scope, AMLOP_WHILE, AMLOP_CONTINUE);
                }
                AMLOP_RETURN => {
                    if let Some(ms) = aml_findscope(w, &scope, AMLOP_METHOD, AMLOP_RETURN) {
                        if ms.state(w).retv.is_some() {
                            aml_die!(w, "aml_parse", "already allocated\n");
                        }
                        let r = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
                        aml_copyvalue(w, &r, &a(0));
                        ms.state(w).retv = Some(r);
                    }
                }
                _ => {
                    // may be set direct result
                    aml_die!(
                        w,
                        "aml_parse",
                        "Unknown opcode: {:x}:{}\n",
                        opcode,
                        htab.mnem
                    );
                }
            }
            if let Some(ms) = mscope {
                // Change our scope to new scope
                scope = ms;
            }
            if (ret_type == b'i' || ret_type == b't') && my_ret.is_none() {
                my_ret = Some(aml_allocvalue(AML_OBJTYPE_INTEGER, ival, Bval::Null));
            }
            if ret_type == b'i'
                && let Some(r) = &my_ret
                && r.r#type(w) != AML_OBJTYPE_INTEGER
            {
                let c = aml_convert(w, r, AML_OBJTYPE_INTEGER, -1);
                my_ret = Some(c);
            }
        }

        // End opcode: display/free arguments (parse_error:)
        drop(opargs);

        // If parsing whole scope and not done, start again
        if ret_type == b'T' {
            my_ret = None;
            while scope.pos_ge_end(w) && !MArc::ptr_eq(&scope, &iscope) {
                // Pop intermediate scope
                match aml_popscope(w, scope.clone()) {
                    Some(p) => scope = p,
                    None => break,
                }
            }
            if let Some(p) = scope.pos(w)
                && p < scope.end
            {
                continue;
            }
        }
        break;
    }

    ODP.fetch_sub(1, Ordering::Relaxed);
    my_ret
}

/// `acpi_parse_aml(sc, rootpath, start, length)`: runs the top level of a definition block
/// (the DSDT's or an SSDT's byte code, `aml`), building the namespace; 0, or -1 when the
/// parser reported errors.
pub fn acpi_parse_aml(w: &mut AmlLock, rootpath: Option<&[u8]>, aml: &'static [u8]) -> i32 {
    let root = aml_root();
    if let Some(rootpath) = rootpath
        && aml_searchname(w, Some(root), rootpath).is_none()
    {
        aml_die!(
            w,
            "acpi_parse_aml",
            "Invalid RootPathName {}\n",
            Str(rootpath)
        );
    }

    ns_mut(w).root.start = Some(AmlPtr::new(aml));
    let res = AmlValue::from_obj(AmlObj::Scope(AmlPtr::new(aml), aml.len() as i32));

    // Push toplevel scope, parse AML
    AML_ERROR.store(0, Ordering::Relaxed);
    let scope = aml_pushscope(w, None, &res, Some(root), AMLOP_SCOPE);
    AML_BUSY.fetch_add(1, Ordering::Relaxed);
    aml_parse(w, scope.as_ref(), b'T', "TopLevel");
    AML_BUSY.fetch_sub(1, Ordering::Relaxed);
    if let Some(scope) = scope {
        aml_popscope(w, scope);
    }

    if AML_ERROR.load(Ordering::Relaxed) != 0 {
        kprintf!("error in acpi_parse_aml\n");
        return -1;
    }
    0
}

/// `aml_evalnode(sc, node, argc, argv, res)`: evaluates `node` (runs a method with the
/// arguments `argv`) and answers a copy of the result (uninitialised for a method that
/// returns nothing): `EINVAL` (`ACPI_E_BADVALUE`) when there is no node or value, `EIO`
/// (the C's -1) when the interpreter reported an error.
pub fn aml_evalnode(
    w: &mut AmlLock,
    node: Option<NodeId>,
    argv: &[AmlValueRef],
) -> Result<AmlValueRef, Errno> {
    let res = aml_allocvalue(AML_OBJTYPE_UNINITIALIZED, 0, Bval::Null);
    let node = node.ok_or(Errno::EINVAL)?;
    let value = aml_nodevalue(w, node).ok_or(Errno::EINVAL)?;

    AML_ERROR.store(0, Ordering::Relaxed);
    let argv = if argv.is_empty() { None } else { Some(argv) };
    let me = curproc_word();
    eval_enter(w, me);
    let xres = aml_eval(
        w,
        None,
        &value,
        b't',
        argv.map_or(0, |a| a.len() as i32),
        argv,
    );
    if let Some(xres) = xres {
        aml_copyvalue(w, &res, &xres);
    }
    eval_leave(w, me);
    if AML_ERROR.load(Ordering::Relaxed) != 0 {
        kprintf!("error evaluating: {}\n", Str(&aml_nodename(w, Some(node))));
        return Err(Errno::EIO);
    }
    Ok(res)
}

/// Counts an [`aml_evalnode`] of thread `me` in.
fn eval_enter(w: &mut AmlLock, me: usize) {
    let ns = ns_mut(w);
    if let Some(e) = ns.evaluators.iter_mut().find(|e| e.owner == me) {
        e.depth += 1;
    } else {
        ns.evaluators.push(Evaluator {
            owner: me,
            depth: 1,
            held: Vec::new(),
        });
    }
}

/// Counts it out: the outermost releases the AML mutexes `me` acquired and still owns, as
/// ACPICA does when a thread's evaluation ends, so a method that returns without its
/// `Release` leaves no waiter asleep for ever (the C keeps them owned: row 425).
fn eval_leave(w: &mut AmlLock, me: usize) {
    let ns = ns_mut(w);
    let Some(i) = ns.evaluators.iter().position(|e| e.owner == me) else {
        return;
    };
    ns.evaluators[i].depth -= 1;
    if ns.evaluators[i].depth > 0 {
        return;
    }
    let e = ns.evaluators.swap_remove(i);
    for mtx in &e.held {
        let mine = matches!(mtx.obj(w), AmlObj::Mutex(m) if m.owner == Some(me));
        if mine {
            mutex_put(w, mtx);
        }
    }
}

/// `aml_node_setval(sc, node, val)`: runs the method `node` with the one argument `val`;
/// no node is no error.
pub fn aml_node_setval(w: &mut AmlLock, node: Option<NodeId>, val: i64) -> Result<(), Errno> {
    if node.is_none() {
        return Ok(());
    }
    let env = [AmlValue::integer(val).into_ref()];
    aml_evalnode(w, node, &env).map(drop)
}

/// `aml_evalname(sc, parent, name, argc, argv, res)`: [`aml_evalnode`] of `name` below
/// `parent`.
pub fn aml_evalname(
    w: &mut AmlLock,
    parent: Option<NodeId>,
    name: &[u8],
    argv: &[AmlValueRef],
) -> Result<AmlValueRef, Errno> {
    let node = aml_searchname(w, parent, name);
    aml_evalnode(w, node, argv)
}

/// `aml_evalinteger(sc, parent, name, argc, argv, &ival)`: [`aml_evalname`] read as an
/// integer.
pub fn aml_evalinteger(
    w: &mut AmlLock,
    parent: Option<NodeId>,
    name: &[u8],
    argv: &[AmlValueRef],
) -> Result<i64, Errno> {
    let res = aml_evalname(w, parent, name, argv)?;
    Ok(aml_val2int(w, Some(&res)))
}

/// Walks the dotted name `vname` (short segments padded with `_`) from `root`, or from `\`
/// for an absolute name, one segment at a time through `step`: the loop of
/// `__aml_searchname`.
fn aml_walkname(
    root: Option<NodeId>,
    vname: &[u8],
    mut step: impl FnMut(Option<NodeId>, &[u8; 4]) -> Option<NodeId>,
) -> Option<NodeId> {
    let name = cstr(vname);
    let mut root = root;
    let mut i = 0;
    while name.get(i).is_some_and(|&c| i32::from(c) == AMLOP_ROOTCHAR) {
        root = Some(aml_root());
        i += 1;
    }
    while i < name.len() {
        // Ugh.. we can have short names here: append '_'
        let mut nseg = *b"____";
        let mut k = 0;
        while k < AML_NAMESEG_LEN && i < name.len() && name[i] != b'.' {
            nseg[k] = name[i];
            k += 1;
            i += 1;
        }
        if name.get(i) == Some(&b'.') {
            i += 1;
        }
        root = step(root, &nseg);
    }
    root
}

/// `__aml_searchname(root, vname, create)`: the node of the dotted name `vname` (short
/// segments padded with `_`) below `root`, or from `\` for an absolute name; the missing
/// segments made when `create` is set.
pub fn __aml_searchname(
    w: &mut AmlLock,
    root: Option<NodeId>,
    vname: &[u8],
    create: bool,
) -> Option<NodeId> {
    aml_walkname(root, vname, |r, seg| __aml_search(w, r, seg, create))
}

/// `aml_searchname(root, vname)`: [`__aml_searchname`] without creating, for a holder of
/// the witness that only reads.
pub fn aml_searchname(w: &AmlLock, root: Option<NodeId>, vname: &[u8]) -> Option<NodeId> {
    aml_walkname(root, vname, |r, seg| aml_child(w, r, seg))
}

/// `aml_searchrel(root, vname)`: `vname` below `root` or below the nearest ancestor that has
/// it.
pub fn aml_searchrel(w: &AmlLock, root: Option<NodeId>, vname: &[u8]) -> Option<NodeId> {
    let mut root = root;
    while let Some(r) = root {
        if let Some(res) = aml_searchname(w, Some(r), vname) {
            return Some(res);
        }
        root = aml_parent(w, r);
    }
    None
}

/// `acpi_getdevlist(list, root, pkg, off)`: appends to `list` the devices the elements of
/// `pkg` from `off` name (names resolved relative to `root`).
pub fn acpi_getdevlist(
    w: &AmlLock,
    list: &mut AcpiDevlistHead,
    root: Option<NodeId>,
    pkg: &AmlValue,
    off: i32,
) {
    for idx in off.max(0)..pkg.length(w) {
        let Some(mut val) = pkg.v_package(w, idx as usize) else {
            continue;
        };
        if let Some(p) = val.v_nameref(w) {
            let name = aml_getname(p.tail());
            let Some(node) = aml_searchrel(w, root, &name) else {
                kprintf!("acpi_getdevlist: device {} not found\n", Str(&name));
                continue;
            };
            let Some(v) = aml_nodevalue(w, node) else {
                continue;
            };
            val = v;
        }
        if let Some(o) = val.v_objref(w)
            && let Some(r) = o.r#ref
        {
            val = r;
        }
        if let Some(node) = val.node(w) {
            list.push(AcpiDevlist { dev_node: node });
        }
    }
}

/// `acpi_freedevlist(list)`.
pub fn acpi_freedevlist(list: &mut AcpiDevlistHead) {
    list.clear();
}

const _: () = {
    assert!(AML_TABLE.len() < u8::MAX as usize);
    assert!(opsize(AMLOP_MUTEX) == 2 && opsize(AMLOP_STORE) == 1);
    assert!(AML_FIELD_ATTRIB == AML_FIELD_ATTR__);
};

/// Forgets the namespace, its notify list and its region handlers, the parser's counters
/// and the acpi thread's queued tasks (which name the namespace's nodes), for a host test
/// that starts the interpreter afresh: the old records are leaked, never freed
/// (`testing.md`). The caller holds the tests' own lock.
#[cfg(any(test, feature = "doubles"))]
pub fn aml_test_reset(w: &mut AmlLock) {
    core::mem::forget(core::mem::replace(ns_mut(w), Namespace::new()));
    super::acpi::acpi_taskq_test_reset();
    GLOBAL_LOCK_COUNT.store(0, Ordering::Relaxed);
    ACPI_MAX_OSI.store(OSI_UNKNOWN, Ordering::Relaxed);
    AML_ERROR.store(0, Ordering::Relaxed);
    AML_BUSY.store(0, Ordering::Relaxed);
    ODP.store(0, Ordering::Relaxed);
    MAXDP.store(0, Ordering::Relaxed);
}

/// The namespace is global: a host test that resets it or reads it holds this lock for its
/// whole run, beside the witness, which an AML sleep releases (the interpreter's tests and
/// acpi(4)'s).
#[cfg(test)]
pub(crate) static AML_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the AML interpreter: hand-assembled AML (each block says the ASL it
    // encodes) parsed into a fresh namespace and evaluated through the external API, with
    // acpi(4)'s lock taken as the evaluators take it.

    use alloc::boxed::Box;
    use alloc::string::String;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::*;
    use crate::dev::acpi::acpi::acpi_lock;

    /// The namespace's test lock, shared with acpi(4)'s tests.
    use super::AML_TEST_LOCK as NS_LOCK;

    /// A fresh namespace (`aml_test_reset`, then `aml_create_defaultobjects`) and the
    /// witness, for the test's run.
    fn fresh() -> (MutexGuard<'static, ()>, AmlLock) {
        crate::testutil::install();
        let g = NS_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut w = acpi_lock();
        aml_test_reset(&mut w);
        aml_create_defaultobjects(&mut w);
        (g, w)
    }

    /// Parses `aml` as a definition block's byte code; the parser keeps pointers into it, so
    /// it lives for the rest of the test run, as a mapped table does.
    fn load(w: &mut AmlLock, aml: Vec<u8>) -> i32 {
        let aml: &'static [u8] = Box::leak(aml.into_boxed_slice());
        acpi_parse_aml(w, None, aml)
    }

    /// `aml_evalinteger(\, name)`.
    fn int(w: &mut AmlLock, name: &[u8], argv: &[AmlValueRef]) -> i64 {
        aml_evalinteger(w, Some(aml_root()), name, argv)
            .unwrap_or_else(|e| panic!("{}: {e:?}", String::from_utf8_lossy(name)))
    }

    /// `aml_evalname(\, name)`.
    fn eval(w: &mut AmlLock, name: &[u8], argv: &[AmlValueRef]) -> AmlValueRef {
        aml_evalname(w, Some(aml_root()), name, argv)
            .unwrap_or_else(|e| panic!("{}: {e:?}", String::from_utf8_lossy(name)))
    }

    /// A counted argument for a callback that reads none (the C's NULL `void *`).
    fn cookie() -> AnyArc {
        MArc::erase(MArc::new(M_ACPI, M_WAITOK, ()).expect("cookie"))
    }

    // A few encoders, so the byte strings below stay readable.

    /// `PkgLength` of a body of `n` bytes (the length counts its own bytes).
    fn pkglen(n: usize) -> Vec<u8> {
        if n < 0x3F {
            vec![(n + 1) as u8]
        } else if n + 2 <= 0xFFF {
            let t = n + 2;
            vec![0x40 | (t & 0xF) as u8, (t >> 4) as u8]
        } else {
            let t = n + 3;
            vec![0x80 | (t & 0xF) as u8, (t >> 4) as u8, (t >> 12) as u8]
        }
    }

    /// Concatenates byte strings.
    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// `op PkgLength body`.
    fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
        cat(&[op, &pkglen(body.len()), body])
    }

    /// `0x1234` as a `WordPrefix` constant.
    fn wd(x: u16) -> Vec<u8> {
        cat(&[&[0x0B], &x.to_le_bytes()])
    }

    /// A `DWordPrefix` constant.
    fn d(x: u32) -> Vec<u8> {
        cat(&[&[0x0C], &x.to_le_bytes()])
    }

    /// A `BytePrefix` constant.
    fn b(x: u8) -> Vec<u8> {
        vec![0x0A, x]
    }

    /// A string constant.
    fn s(x: &str) -> Vec<u8> {
        cat(&[&[0x0D], x.as_bytes(), &[0]])
    }

    /// `Name(n, v)`.
    fn name(n: &[u8], v: &[u8]) -> Vec<u8> {
        cat(&[&[0x08], n, v])
    }

    /// `Method(n, flags) { body }`.
    fn method(n: &[u8], flags: u8, body: &[u8]) -> Vec<u8> {
        pkg(&[0x14], &cat(&[n, &[flags], body]))
    }

    /// `Return(t)`.
    fn ret(t: &[u8]) -> Vec<u8> {
        cat(&[&[0xA4], t])
    }

    /// `Buffer(size) { bytes }`.
    fn buffer(size: &[u8], bytes: &[u8]) -> Vec<u8> {
        pkg(&[0x11], &cat(&[size, bytes]))
    }

    /// `Package(n) { elems }`.
    fn package(n: u8, elems: &[u8]) -> Vec<u8> {
        pkg(&[0x12], &cat(&[&[n], elems]))
    }

    /// `Device(n) { body }`.
    fn device(n: &[u8], body: &[u8]) -> Vec<u8> {
        pkg(&[0x5B, 0x82], &cat(&[n, body]))
    }

    /// `Scope(n) { body }`.
    fn scope(n: &[u8], body: &[u8]) -> Vec<u8> {
        pkg(&[0x10], &cat(&[n, body]))
    }

    /// `If (pred) { body }`.
    fn if_(pred: &[u8], body: &[u8]) -> Vec<u8> {
        pkg(&[0xA0], &cat(&[pred, body]))
    }

    /// `Else { body }`.
    fn else_(body: &[u8]) -> Vec<u8> {
        pkg(&[0xA1], body)
    }

    /// `While (pred) { body }`.
    fn while_(pred: &[u8], body: &[u8]) -> Vec<u8> {
        pkg(&[0xA2], &cat(&[pred, body]))
    }

    const LOCAL0: u8 = 0x60;
    const LOCAL1: u8 = 0x61;
    const ARG0: u8 = 0x68;
    const ARG1: u8 = 0x69;
    const NULLNAME: u8 = 0x00;

    #[test]
    fn opcode_table_is_a_perfect_hash() {
        for op in &AML_TABLE {
            let found = aml_findopcode(op.opcode as i32).map(|o| o.mnem);
            assert_eq!(found, Some(op.mnem));
        }
        assert!(aml_findopcode(0x5B99).is_none());
        assert!(aml_findopcode(AMLOP_INVALID).is_none());
        assert_eq!(aml_mnem(AMLOP_STORE, None), b"Store");
        assert_eq!(aml_mnem(0x5B99, None), b"xxx");
    }

    #[test]
    fn math_and_logic_follow_the_c() {
        assert_eq!(aml_evalexpr(u64::MAX, 2, AMLOP_ADD), 1);
        assert_eq!(aml_evalexpr(1, 65, AMLOP_SHL), 2);
        assert_eq!(aml_evalexpr(3, 3, AMLOP_LEQUAL), u64::MAX);
        assert_eq!(aml_evalexpr(3, 4, AMLOP_LGREATER), 0);
        assert_eq!(aml_evalexpr(0x80, 0, AMLOP_FINDSETLEFTBIT), 8);
        assert_eq!(aml_evalexpr(0x80, 0, AMLOP_FINDSETRIGHTBIT), 8);
        assert_eq!(aml_evalexpr(0x1234, 0, AMLOP_FROMBCD), 1234);
        assert_eq!(aml_evalexpr(1234, 0, AMLOP_TOBCD), 0x1234);
        // OpenBSD/arm64's remainder by zero (LZ answered 0; row 431).
        assert_eq!(aml_evalexpr(7, 0, AMLOP_MOD), 7);
        assert_eq!(aml_hextoint(b"1fZ"), 0x1f);

        let mut dst = [0u8; 4];
        aml_bufcpy(&mut dst, 4, &[0xAB], 0, 8);
        assert_eq!(dst, [0xB0, 0x0A, 0, 0]);
    }

    #[test]
    fn names_and_ids_decode() {
        assert_eq!(aml_getname(b"\\\x2e_SB_PCI0"), b"\\_SB_.PCI0");
        assert_eq!(aml_getname(b"\x2f\x03ABCDEFGHIJKL"), b"ABCD.EFGH.IJKL");
        assert_eq!(aml_getname(b"^^FOO_"), b"^^FOO_");
        assert_eq!(aml_getname(b"\\\0"), b"");
        assert_eq!(&aml_eisaid(0x030A_D041), b"PNP0A03");
        assert_eq!(&aml_eisaid(0x080A_D041), b"PNP0A08");
    }

    #[test]
    fn data_objects() {
        let (_g, mut w) = fresh();
        // Name(INT1, 0x1234)
        // Name(STR1, "abc")
        // Name(BUF1, Buffer(4) {1, 2, 3})
        // Name(PKG1, Package(3) {One, "x", Package(1) {2}})
        // Name(ONES, Ones)
        let aml = cat(&[
            &name(b"INT1", &wd(0x1234)),
            &name(b"STR1", &s("abc")),
            &name(b"BUF1", &buffer(&b(4), &[1, 2, 3])),
            &name(
                b"PKG1",
                &package(3, &cat(&[&[0x01], &s("x"), &package(1, &b(2))])),
            ),
            &name(b"ONES", &[0xFF]),
        ]);
        assert_eq!(load(&mut w, aml), 0);

        assert_eq!(int(&mut w, b"INT1", &[]), 0x1234);
        assert_eq!(int(&mut w, b"ONES", &[]), -1);
        let s1 = eval(&mut w, b"STR1", &[]);
        assert_eq!(s1.r#type(&w), AML_OBJTYPE_STRING);
        assert_eq!(s1.v_string(&w), b"abc");
        let b1 = eval(&mut w, b"BUF1", &[]);
        assert_eq!(b1.v_buffer(&w), [1, 2, 3, 0]);
        let p = eval(&mut w, b"PKG1", &[]);
        assert_eq!(p.length(&w), 3);
        assert_eq!(p.v_package(&w, 0).map(|v| v.v_integer(&w)), Some(1));
        assert_eq!(
            p.v_package(&w, 1).map(|v| v.v_string(&w)),
            Some(b"x".to_vec())
        );
        let inner = p.v_package(&w, 2).expect("inner package");
        assert_eq!(inner.v_package(&w, 0).map(|v| v.v_integer(&w)), Some(2));

        // The default objects.
        assert_eq!(
            eval(&mut w, b"_OS_", &[]).v_string(&w),
            b"Microsoft Windows NT"
        );
        assert_eq!(int(&mut w, b"_REV", &[]), 2);
        assert!(aml_searchname(&w, Some(aml_root()), b"\\_SB_").is_some());
        assert!(aml_global_lock(&w).is_some());
    }

    #[test]
    fn methods_arguments_and_control_flow() {
        let (_g, mut w) = fresh();
        // Method(ADD1, 2) { Return(Add(Arg0, Arg1)) }
        let add1 = method(b"ADD1", 2, &ret(&[0x72, ARG0, ARG1, NULLNAME]));
        // Method(MAXV, 2) { If (LGreater(Arg0, Arg1)) { Return(Arg0) } Else { Return(Arg1) } }
        let maxv = method(
            b"MAXV",
            2,
            &cat(&[
                &if_(&[0x94, ARG0, ARG1], &ret(&[ARG0])),
                &else_(&ret(&[ARG1])),
            ]),
        );
        // Method(SUMN, 1) {
        //     Store(Zero, Local0)
        //     Store(Zero, Local1)
        //     While (LLess(Local1, Arg0)) { Increment(Local1); Add(Local0, Local1, Local0) }
        //     Return(Local0)
        // }
        let sumn = method(
            b"SUMN",
            1,
            &cat(&[
                &[0x70, 0x00, LOCAL0],
                &[0x70, 0x00, LOCAL1],
                &while_(
                    &[0x95, LOCAL1, ARG0],
                    &[0x75, LOCAL1, 0x72, LOCAL0, LOCAL1, LOCAL0],
                ),
                &ret(&[LOCAL0]),
            ]),
        );
        // Method(BRKT) {
        //     Store(Zero, Local0)
        //     While (One) { Increment(Local0); If (LEqual(Local0, 5)) { Break } }
        //     Return(Local0)
        // }
        let brkt = method(
            b"BRKT",
            0,
            &cat(&[
                &[0x70, 0x00, LOCAL0],
                &while_(
                    &[0x01],
                    &cat(&[
                        &[0x75, LOCAL0],
                        &if_(&cat(&[&[0x93, LOCAL0], &b(5)]), &[0xA5]),
                    ]),
                ),
                &ret(&[LOCAL0]),
            ]),
        );
        // Method(CALL) { Return(ADD1(MAXV(3, 9), 1)) }: a method calling methods, its arguments
        // parsed from the byte code.
        let call = method(
            b"CALL",
            0,
            &ret(&cat(&[b"ADD1", b"MAXV", &b(3), &b(9), &[0x01]])),
        );
        // Method(RIW_) { While (One) { Return(42) } }: a Return inside a While.
        let riw = method(b"RIW_", 0, &while_(&[0x01], &ret(&b(42))));
        assert_eq!(
            load(&mut w, cat(&[&add1, &maxv, &sumn, &brkt, &call, &riw])),
            0
        );

        assert_eq!(
            int(
                &mut w,
                b"ADD1",
                &[
                    AmlValue::integer(2).into_ref(),
                    AmlValue::integer(3).into_ref()
                ]
            ),
            5
        );
        assert_eq!(
            int(
                &mut w,
                b"MAXV",
                &[
                    AmlValue::integer(7).into_ref(),
                    AmlValue::integer(4).into_ref()
                ]
            ),
            7
        );
        assert_eq!(
            int(
                &mut w,
                b"MAXV",
                &[
                    AmlValue::integer(1).into_ref(),
                    AmlValue::integer(4).into_ref()
                ]
            ),
            4
        );
        assert_eq!(
            int(&mut w, b"SUMN", &[AmlValue::integer(10).into_ref()]),
            55
        );
        assert_eq!(int(&mut w, b"BRKT", &[]), 5);
        assert_eq!(int(&mut w, b"CALL", &[]), 10);
        assert_eq!(int(&mut w, b"RIW_", &[]), 42);
        // Locals start fresh on every call.
        assert_eq!(int(&mut w, b"BRKT", &[]), 5);
    }

    #[test]
    fn names_made_by_a_method_go_away() {
        let (_g, mut w) = fresh();
        // Method(TMPN) { Name(TEMP, 7); Return(Add(TEMP, 1)) }
        let tmpn = method(
            b"TMPN",
            0,
            &cat(&[
                &name(b"TEMP", &b(7)),
                &ret(&cat(&[&[0x72], b"TEMP", &[0x01, NULLNAME]])),
            ]),
        );
        assert_eq!(load(&mut w, tmpn), 0);
        assert_eq!(int(&mut w, b"TMPN", &[]), 8);
        let node = aml_searchname(&w, Some(aml_root()), b"TMPN").expect("TMPN");
        assert!(aml_node(&w, node).is_some_and(|n| n.first_child.is_none()));
        assert_eq!(int(&mut w, b"TMPN", &[]), 8);
    }

    #[test]
    fn buffer_fields_and_store() {
        let (_g, mut w) = fresh();
        // Name(BUF0, Buffer(8) {})
        // CreateDWordField(BUF0, 0, DW00)
        // CreateByteField(BUF0, 4, BY04)
        // CreateBitField(BUF0, 47, BI47)
        // CreateField(BUF0, 40, 4, NB40)
        // Method(SETF) { Store(0x11223344, DW00); Store(0xAB, BY04); Store(One, BI47);
        //                Store(0x5, NB40); Return(DW00) }
        let aml = cat(&[
            &name(b"BUF0", &buffer(&b(8), &[])),
            &cat(&[&[0x8A], b"BUF0", &[0x00], b"DW00"]),
            &cat(&[&[0x8C], b"BUF0", &b(4), b"BY04"]),
            &cat(&[&[0x8D], b"BUF0", &b(47), b"BI47"]),
            &cat(&[&[0x5B, 0x13], b"BUF0", &b(40), &b(4), b"NB40"]),
            &method(
                b"SETF",
                0,
                &cat(&[
                    &cat(&[&[0x70], &d(0x1122_3344), b"DW00"]),
                    &cat(&[&[0x70], &b(0xAB), b"BY04"]),
                    &cat(&[&[0x70, 0x01], b"BI47"]),
                    &cat(&[&[0x70], &b(5), b"NB40"]),
                    &ret(b"DW00"),
                ]),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        assert_eq!(int(&mut w, b"SETF", &[]), 0x1122_3344);
        assert_eq!(
            eval(&mut w, b"BUF0", &[]).v_buffer(&w),
            [0x44, 0x33, 0x22, 0x11, 0xAB, 0x85, 0, 0]
        );
        assert_eq!(int(&mut w, b"BY04", &[]), 0xAB);
        assert_eq!(int(&mut w, b"BI47", &[]), 1);
    }

    /// The memory behind the test address space (0x80, an OEM space).
    static TESTMEM: Mutex<[u8; 16]> = Mutex::new([0; 16]);

    /// The handler of space 0x80: `TESTMEM` at 0x100..0x110.
    fn testspace(
        _w: &mut AmlLock,
        _cookie: Option<&AnyArc>,
        iodir: i32,
        address: u64,
        size: i32,
        value: &mut u64,
    ) -> i32 {
        let mut m = TESTMEM.lock().unwrap_or_else(|e| e.into_inner());
        let off = (address - 0x100) as usize;
        for i in 0..size as usize {
            if iodir == ACPI_IOREAD {
                let b = u64::from(m[off + i]);
                if i == 0 {
                    *value = 0;
                }
                *value |= b << (8 * i);
            } else {
                m[off + i] = (*value >> (8 * i)) as u8;
            }
        }
        0
    }

    #[test]
    fn operation_region_fields() {
        let (_g, mut w) = fresh();
        *TESTMEM.lock().unwrap_or_else(|e| e.into_inner()) =
            [0x5A, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // OperationRegion(TREG, 0x80, 0x100, 0x10)
        // Field(TREG, ByteAcc, NoLock, Preserve) { FLD0, 8, FLD1, 16, , 4, NIB0, 4 }
        // Method(WRF1, 1) { Store(Arg0, FLD1); Store(0xF, NIB0) }
        // Method(_REG, 2) { Store(Arg0, REGS) }
        // Name(REGS, Zero)
        let aml = cat(&[
            &cat(&[&[0x5B, 0x80], b"TREG", &[0x80], &wd(0x100), &b(0x10)]),
            &pkg(
                &[0x5B, 0x81],
                &cat(&[
                    b"TREG",
                    &[0x01],
                    b"FLD0",
                    &[8],
                    b"FLD1",
                    &[16],
                    &[0x00, 4],
                    b"NIB0",
                    &[4],
                ]),
            ),
            &method(
                b"WRF1",
                1,
                &cat(&[&[0x70, ARG0], b"FLD1", &[0x70], &b(0xF), b"NIB0"]),
            ),
            &method(b"_REG", 2, &cat(&[&[0x70, ARG0], b"REGS"])),
            &name(b"REGS", &[0x00]),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        aml_register_regionspace(&mut w, aml_root(), 0x80, cookie(), testspace);
        assert_eq!(int(&mut w, b"REGS", &[]), 0x80);

        assert_eq!(int(&mut w, b"FLD0", &[]), 0x5A);
        assert_eq!(int(&mut w, b"FLD1", &[]), 0x1234);
        let argv = [AmlValue::integer(0xBEEF).into_ref()];
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WRF1", &argv).is_ok());
        let m = *TESTMEM.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(&m[..4], &[0x5A, 0xEF, 0xBE, 0xF0]);

        // A buffer and a string stored into the 16-bit field write the integers they
        // convert to, never the old value's bits (docs/OPENBSD_BUGS.md row 433).
        let argv = [AmlValue::buffer(&[0x22, 0x11]).into_ref()];
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WRF1", &argv).is_ok());
        let m = *TESTMEM.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(&m[..3], &[0x5A, 0x22, 0x11]);
        let argv = [AmlValue::string(b"4433").into_ref()];
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WRF1", &argv).is_ok());
        let m = *TESTMEM.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(&m[..3], &[0x5A, 0x33, 0x44]);
    }

    #[test]
    fn osi_answers_windows() {
        let (_g, mut w) = fresh();
        // Method(OSIT, 1) { If (_OSI(Arg0)) { Return(One) } Return(Zero) }
        // Method(OSIW) { Return(_OSI("Windows 2015")) }
        let aml = cat(&[
            &method(
                b"OSIT",
                1,
                &cat(&[
                    &if_(&cat(&[b"_OSI", &[ARG0]]), &ret(&[0x01])),
                    &ret(&[0x00]),
                ]),
            ),
            &method(b"OSIW", 0, &ret(&cat(&[b"_OSI", &s("Windows 2015")]))),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        assert_eq!(int(&mut w, b"OSIW", &[]), 1);
        assert_eq!(
            int(
                &mut w,
                b"OSIT",
                &[AmlValue::string(b"Windows 2009").into_ref()]
            ),
            1
        );
        assert_eq!(
            int(&mut w, b"OSIT", &[AmlValue::string(b"Linux").into_ref()]),
            0
        );
        assert!(ACPI_MAX_OSI.load(Ordering::Relaxed) >= OSI_WIN_10);
    }

    #[test]
    fn strings_conversions_and_references() {
        let (_g, mut w) = fresh();
        // Name(PKG2, Package(3) {0x10, 0x20, 0x30})
        // Method(CONC) { Return(Concat("ab", "cd")) }
        // Method(HEXS) { Return(ToHexString(0x1F)) }
        // Method(DECS) { Return(ToDecString(42)) }
        // Method(MIDS) { Return(Mid("abcdef", 2, 3)) }
        // Method(TOIN) { Return(ToInteger("1F")) }
        // Method(SIZE) { Return(SizeOf(PKG2)) }
        // Method(OTYP) { Return(ObjectType(PKG2)) }
        // Method(IDX1) { Return(DerefOf(Index(PKG2, 1))) }
        // Method(MTCH) { Return(Match(PKG2, MEQ, 0x30, MTR, 0, 0)) }
        // Method(REFT) { Store(RefOf(PKG2), Local0); Return(SizeOf(DerefOf(Local0))) }
        // Method(SIDX) { Store(5, Index(PKG2, 0)); Return(DerefOf(Index(PKG2, 0))) }
        // Method(DIV0) { Return(Divide(1, 0)) }
        // Method(DIVM) { Divide(17, 5, Local0, Local1); Return(Add(Multiply(Local1, 10), Local0)) }
        let aml = cat(&[
            &name(b"PKG2", &package(3, &cat(&[&b(0x10), &b(0x20), &b(0x30)]))),
            &method(
                b"CONC",
                0,
                &ret(&cat(&[&[0x73], &s("ab"), &s("cd"), &[NULLNAME]])),
            ),
            &method(b"HEXS", 0, &ret(&cat(&[&[0x98], &b(0x1F), &[NULLNAME]]))),
            &method(b"DECS", 0, &ret(&cat(&[&[0x97], &b(42), &[NULLNAME]]))),
            &method(
                b"MIDS",
                0,
                &ret(&cat(&[&[0x9E], &s("abcdef"), &b(2), &b(3), &[NULLNAME]])),
            ),
            &method(b"TOIN", 0, &ret(&cat(&[&[0x99], &s("1F"), &[NULLNAME]]))),
            &method(b"SIZE", 0, &ret(&cat(&[&[0x87], b"PKG2"]))),
            &method(b"OTYP", 0, &ret(&cat(&[&[0x8E], b"PKG2"]))),
            &method(
                b"IDX1",
                0,
                &ret(&cat(&[&[0x83, 0x88], b"PKG2", &[0x01, NULLNAME]])),
            ),
            &method(
                b"MTCH",
                0,
                &ret(&cat(&[
                    &[0x89],
                    b"PKG2",
                    &[1],
                    &b(0x30),
                    &[0],
                    &[0x00],
                    &[0x00],
                ])),
            ),
            &method(
                b"REFT",
                0,
                &cat(&[
                    &[0x70, 0x71],
                    b"PKG2",
                    &[LOCAL0],
                    &ret(&[0x87, 0x83, LOCAL0]),
                ]),
            ),
            &method(
                b"SIDX",
                0,
                &cat(&[
                    &cat(&[&[0x70], &b(5), &[0x88], b"PKG2", &[0x00, NULLNAME]]),
                    &ret(&cat(&[&[0x83, 0x88], b"PKG2", &[0x00, NULLNAME]])),
                ]),
            ),
            &method(b"DIV0", 0, &ret(&[0x78, 0x01, 0x00, NULLNAME, NULLNAME])),
            &method(
                b"DIVM",
                0,
                &cat(&[
                    &cat(&[&[0x78], &b(17), &b(5), &[LOCAL0, LOCAL1]]),
                    &ret(&cat(&[
                        &[0x72, 0x77, LOCAL1],
                        &b(10),
                        &[NULLNAME, LOCAL0, NULLNAME],
                    ])),
                ]),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        assert_eq!(eval(&mut w, b"CONC", &[]).v_string(&w), b"abcd");
        assert_eq!(eval(&mut w, b"HEXS", &[]).v_string(&w), b"0x1f");
        assert_eq!(eval(&mut w, b"DECS", &[]).v_string(&w), b"42");
        assert_eq!(eval(&mut w, b"MIDS", &[]).v_string(&w), b"cde");
        assert_eq!(int(&mut w, b"TOIN", &[]), 0x1F);
        assert_eq!(int(&mut w, b"SIZE", &[]), 3);
        assert_eq!(int(&mut w, b"OTYP", &[]), i64::from(AML_OBJTYPE_PACKAGE));
        assert_eq!(int(&mut w, b"IDX1", &[]), 0x20);
        assert_eq!(int(&mut w, b"MTCH", &[]), 2);
        assert_eq!(int(&mut w, b"REFT", &[]), 3);
        assert_eq!(int(&mut w, b"SIDX", &[]), 5);
        assert_eq!(int(&mut w, b"DIVM", &[]), 32);

        assert_eq!(
            aml_evalname(&mut w, Some(aml_root()), b"DIV0", &[]).map(drop),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn devices_and_namespace_walks() {
        let (_g, mut w) = fresh();
        // Scope(\_SB) {
        //     Device(PCI0) {
        //         Name(_HID, EisaId("PNP0A08"))
        //         Name(_CID, EisaId("PNP0A03"))
        //         Name(_ADR, Zero)
        //         Device(ISA_) { Name(_ADR, 0x001F0000) }
        //     }
        //     Device(COM1) { Name(_HID, "PNP0501") }
        // }
        // Alias(\_SB.PCI0, \PCIA)
        let aml = cat(&[
            &scope(
                b"\\_SB_",
                &cat(&[
                    &device(
                        b"PCI0",
                        &cat(&[
                            &name(b"_HID", &d(0x080A_D041)),
                            &name(b"_CID", &d(0x030A_D041)),
                            &name(b"_ADR", &[0x00]),
                            &device(b"ISA_", &name(b"_ADR", &d(0x001F_0000))),
                        ]),
                    ),
                    &device(b"COM1", &name(b"_HID", &s("PNP0501"))),
                ]),
            ),
            &cat(&[&[0x06, b'\\', 0x2E], b"_SB_PCI0", b"\\", b"PCIA"]),
        ]);
        assert_eq!(load(&mut w, aml), 0);

        let mut hids = Vec::new();
        aml_find_node(&mut w, aml_root(), b"_HID", &mut |w, n| {
            let parent = aml_parent(w, n).expect("parent");
            let hid = aml_evalhid(w, parent).expect("_HID");
            hids.push((aml_nodename(w, Some(parent)), hid.v_string(w)));
            0
        });
        assert_eq!(
            hids,
            [
                (b"\\_SB_.PCI0".to_vec(), b"PNP0A08".to_vec()),
                (b"\\_SB_.COM1".to_vec(), b"PNP0501".to_vec()),
            ]
        );

        let isa = aml_searchname(&w, Some(aml_root()), b"\\_SB_.PCI0.ISA_").expect("ISA_");
        assert_eq!(aml_nodename(&w, Some(isa)), b"\\_SB_.PCI0.ISA_");
        assert_eq!(
            aml_evalinteger(&mut w, Some(isa), b"_ADR", &[]),
            Ok(0x001F_0000)
        );
        assert!(aml_searchrel(&w, Some(isa), b"COM1").is_some());
        assert!(aml_searchrel(&w, Some(isa), b"NOPE").is_none());
        assert!(aml_searchrel(&w, Some(isa), b"PCI0").is_some());

        let mut count = 0;
        aml_walknodes(&mut w, Some(aml_root()), AML_WALK_POST, &mut |_, _| {
            count += 1;
            0
        });
        // \, _OS_, _REV, _GL, _OSI, _GPE, _PR_, _SB_, _TZ_, _SI_, PCI0 (+5), COM1 (+1), PCIA
        assert_eq!(count, 19);

        // The alias reads as the device it names.
        let pcia = aml_searchname(&w, Some(aml_root()), b"PCIA").expect("PCIA");
        let (_, v) = aml_parsename(&mut w, Some(aml_root()), AmlPtr::new(b"PCIA"), false);
        assert_eq!(v.r#type(&w), AML_OBJTYPE_DEVICE);
        assert!(aml_nodevalue(&w, pcia).is_some_and(|v| v.r#type(&w) == AML_OBJTYPE_OBJREF));
    }

    #[test]
    fn resource_templates_parse() {
        let (_g, mut w) = fresh();
        // Name(_CRS, ResourceTemplate() {
        //     IO(Decode16, 0x3F8, 0x3F8, 1, 8)
        //     IRQNoFlags() {4}
        //     DWordMemory(ResourceProducer, PosDecode, MinFixed, MaxFixed, NonCacheable,
        //                 ReadWrite, 0, 0xFEBC0000, 0xFEBFFFFF, 0, 0x40000)
        // })
        let io = [0x47, 0x01, 0xF8, 0x03, 0xF8, 0x03, 0x01, 0x08];
        let irq = [0x22, 0x10, 0x00];
        let mut dw = vec![0x87, 0x17, 0x00, 0x00, 0x0C, 0x01];
        for x in [0u32, 0xFEBC_0000, 0xFEBF_FFFF, 0, 0x4_0000] {
            dw.extend_from_slice(&x.to_le_bytes());
        }
        let tmpl = cat(&[&io, &irq, &dw, &[0x79, 0x00]]);
        assert_eq!(
            load(&mut w, name(b"_CRS", &buffer(&b(tmpl.len() as u8), &tmpl))),
            0
        );

        let crs = eval(&mut w, b"_CRS", &[]);
        let mut seen = Vec::new();
        assert_eq!(
            aml_parse_resource(&w, &crs, &mut |idx, r| {
                match aml_crstype(r) {
                    SR_IOPORT => seen.push((
                        idx,
                        u64::from(r.sr_ioport__min()),
                        u64::from(r.sr_ioport__len()),
                    )),
                    SR_IRQ => seen.push((idx, u64::from(r.sr_irq_irq_mask()), 0u64)),
                    LR_DWORD => seen.push((
                        idx,
                        u64::from(r.lr_dword__min()),
                        u64::from(r.lr_dword__len()),
                    )),
                    t => panic!("unexpected descriptor {t:#x}"),
                }
                0
            }),
            0
        );
        assert_eq!(
            seen,
            [(0, 0x3F8, 8), (1, 0x10, 0), (2, 0xFEBC_0000, 0x4_0000)]
        );

        // ConcatenateResTemplate of the template with itself keeps one end tag.
        let (c1, c2) = (eval(&mut w, b"_CRS", &[]), eval(&mut w, b"_CRS", &[]));
        let both = aml_concatres(&w, &c1, &c2);
        assert_eq!(both.length(&w) as usize, 2 * (tmpl.len() - 2) + 2);
    }

    #[test]
    fn forward_references_in_packages_are_fixed_up() {
        let (_g, mut w) = fresh();
        // Name(DEPS, Package(1) {\LATE})
        // Device(LATE) {}
        let aml = cat(&[
            &name(b"DEPS", &package(1, b"\\LATE")),
            &device(b"LATE", &[]),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        let deps = aml_searchname(&w, Some(aml_root()), b"DEPS")
            .and_then(|n| aml_nodevalue(&w, n))
            .expect("DEPS");
        assert_eq!(
            deps.v_package(&w, 0).map(|v| v.r#type(&w)),
            Some(AML_OBJTYPE_NAMEREF)
        );
        let mut list = AcpiDevlistHead::new();
        acpi_getdevlist(&w, &mut list, Some(aml_root()), &deps, 0);
        assert_eq!(list.len(), 1);
        aml_postparse(&mut w);
        assert_eq!(
            deps.v_package(&w, 0).map(|v| v.r#type(&w)),
            Some(AML_OBJTYPE_OBJREF)
        );
        acpi_freedevlist(&mut list);
        assert!(list.is_empty());
    }

    /// Counts the callbacks of `notify_dev_reaches_its_callback`.
    static NOTIFIED: AtomicI32 = AtomicI32::new(0);

    fn on_notify(_w: &mut AmlLock, _node: NodeId, value: i32, _arg: &AnyArc) -> i32 {
        NOTIFIED.fetch_add(value, Ordering::Relaxed);
        0
    }

    #[test]
    fn notify_dev_reaches_its_callback() {
        let (_g, mut w) = fresh();
        let sb = aml_searchname(&w, Some(aml_root()), b"_SB_").expect("_SB_");
        aml_register_notify(&mut w, sb, Some(b"ACPI0003\0"), on_notify, cookie(), 0);
        aml_notify_dev(&mut w, Some(b"ACPI0003"), 0x80);
        aml_notify_dev(&mut w, Some(b"PNP0C0A"), 0x80);
        assert_eq!(NOTIFIED.load(Ordering::Relaxed), 0x80);
    }

    /// A piece of a real DSDT, written the way QEMU's q35 one is: `\_S5`, `\_SB.PCI0` with a
    /// `_CRS` method that patches a resource template through `CreateDWordField`s, and an
    /// `_OSC` that reads and edits its capabilities buffer.
    #[test]
    fn q35_style_dsdt_excerpt() {
        let (_g, mut w) = fresh();
        // Name(\_S5, Package(4) {Zero, Zero, Zero, Zero})
        // Scope(\_SB) {
        //     Device(PCI0) {
        //         Name(_HID, EisaId("PNP0A08"))
        //         Name(_UID, Zero)
        //         Name(CRES, ResourceTemplate() {
        //             DWordMemory(ResourceProducer, PosDecode, MinFixed, MaxFixed, NonCacheable,
        //                         ReadWrite, 0, 0x80000000, 0xFEBFFFFF, 0, 0x7EC00000)
        //         })
        //         Method(_CRS) {
        //             CreateDWordField(CRES, 0x0A, PMIN)    // _MIN of the descriptor
        //             CreateDWordField(CRES, 0x16, PLEN)    // _LEN
        //             Store(0xC0000000, PMIN)
        //             Subtract(0xFEC00000, PMIN, PLEN)
        //             Return(CRES)
        //         }
        //         Method(_OSC, 4) {
        //             CreateDWordField(Arg3, 0, CDW1)
        //             CreateDWordField(Arg3, 8, CDW3)
        //             If (LEqual(Arg1, One)) { And(CDW3, 0x1F, CDW3) } Else { Or(CDW1, 0x08, CDW1) }
        //             Return(Arg3)
        //         }
        //     }
        // }
        let mut dw = vec![0x87, 0x17, 0x00, 0x00, 0x0C, 0x01];
        for x in [0u32, 0x8000_0000, 0xFEBF_FFFF, 0, 0x7EC0_0000] {
            dw.extend_from_slice(&x.to_le_bytes());
        }
        let tmpl = cat(&[&dw, &[0x79, 0x00]]);
        let crs = method(
            b"_CRS",
            0,
            &cat(&[
                &cat(&[&[0x8A], b"CRES", &b(0x0A), b"PMIN"]),
                &cat(&[&[0x8A], b"CRES", &b(0x16), b"PLEN"]),
                &cat(&[&[0x70], &d(0xC000_0000), b"PMIN"]),
                &cat(&[&[0x74], &d(0xFEC0_0000), b"PMIN", b"PLEN"]),
                &ret(b"CRES"),
            ]),
        );
        let osc = method(
            b"_OSC",
            4,
            &cat(&[
                &cat(&[&[0x8A, 0x6B, 0x00], b"CDW1"]),
                &cat(&[&[0x8A, 0x6B], &b(8), b"CDW3"]),
                &if_(
                    &[0x93, ARG1, 0x01],
                    &cat(&[&[0x7B], b"CDW3", &b(0x1F), b"CDW3"]),
                ),
                &else_(&cat(&[&[0x7D], b"CDW1", &b(0x08), b"CDW1"])),
                &ret(&[0x6B]),
            ]),
        );
        let aml = cat(&[
            &name(b"\\_S5_", &package(4, &[0, 0, 0, 0])),
            &scope(
                b"\\_SB_",
                &device(
                    b"PCI0",
                    &cat(&[
                        &name(b"_HID", &d(0x080A_D041)),
                        &name(b"_UID", &[0x00]),
                        &name(b"CRES", &buffer(&b(tmpl.len() as u8), &tmpl)),
                        &crs,
                        &osc,
                    ]),
                ),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);

        assert_eq!(eval(&mut w, b"\\_S5_", &[]).length(&w), 4);

        let pci0 = aml_searchname(&w, Some(aml_root()), b"\\_SB_.PCI0").expect("PCI0");
        let res = aml_evalname(&mut w, Some(pci0), b"_CRS", &[]).expect("_CRS");
        let mut win = None;
        aml_parse_resource(&w, &res, &mut |_, r| {
            win = Some((r.lr_dword__min(), r.lr_dword__len()));
            0
        });
        assert_eq!(win, Some((0xC000_0000, 0x3EC0_0000)));

        let caps = [1u32, 0, 0xFF, 0];
        let mut bytes = Vec::new();
        for c in caps {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        let argv = [
            AmlValue::buffer(&[0; 16]).into_ref(),
            AmlValue::integer(1).into_ref(),
            AmlValue::integer(4).into_ref(),
            AmlValue::buffer(&bytes).into_ref(),
        ];
        let out = aml_evalname(&mut w, Some(pci0), b"_OSC", &argv).expect("_OSC");
        let o = out.v_buffer(&w);
        assert_eq!(&o[8..12], &0x1Fu32.to_le_bytes());
        assert_eq!(&o[0..4], &1u32.to_le_bytes());
    }

    #[test]
    fn bad_byte_code_reports_an_error() {
        let (_g, mut w) = fresh();
        // Method(UNDF) { Return(NOPE) }: NOPE does not exist.
        assert_eq!(load(&mut w, method(b"UNDF", 0, &ret(b"NOPE"))), 0);
        assert_eq!(
            aml_evalname(&mut w, Some(aml_root()), b"UNDF", &[]).map(drop),
            Err(Errno::EIO)
        );
        assert_eq!(
            aml_evalname(&mut w, Some(aml_root()), b"NONE", &[]).map(drop),
            Err(Errno::EINVAL)
        );
    }

    /// The index/data register pair behind space 0x81: 0x100 selects, 0x101 reads and writes
    /// the selected register.
    static INDEXREGS: Mutex<(usize, [u8; 8])> = Mutex::new((0, [0; 8]));

    /// The handler of space 0x81.
    fn indexspace(
        _w: &mut AmlLock,
        _cookie: Option<&AnyArc>,
        iodir: i32,
        address: u64,
        _size: i32,
        value: &mut u64,
    ) -> i32 {
        let mut r = INDEXREGS.lock().unwrap_or_else(|e| e.into_inner());
        match (address, iodir) {
            (0x100, ACPI_IOWRITE) => r.0 = (*value as usize) & 7,
            (0x100, _) => *value = r.0 as u64,
            (_, ACPI_IOWRITE) => {
                let i = r.0;
                r.1[i] = *value as u8;
            }
            _ => *value = u64::from(r.1[r.0]),
        }
        0
    }

    #[test]
    fn index_and_bank_fields() {
        let (_g, mut w) = fresh();
        *INDEXREGS.lock().unwrap_or_else(|e| e.into_inner()) = (0, [0, 0, 0, 0x34, 0x12, 0, 0, 0]);
        // OperationRegion(IREG, 0x81, 0x100, 2)
        // Field(IREG, ByteAcc, NoLock, Preserve) { IDX0, 8, DAT0, 8 }
        // IndexField(IDX0, DAT0, ByteAcc, NoLock, Preserve) { , 16, REG2, 8, REG3, 16 }
        // OperationRegion(BREG, 0x80, 0x108, 4)
        // Field(BREG, ByteAcc, NoLock, Preserve) { BNK0, 8 }
        // BankField(BREG, BNK0, One, ByteAcc, NoLock, Preserve) { Offset(2), BFL0, 8 }
        // Method(WREG, 1) { Store(Arg0, REG2) }
        let aml = cat(&[
            &cat(&[&[0x5B, 0x80], b"IREG", &[0x81], &wd(0x100), &b(2)]),
            &pkg(
                &[0x5B, 0x81],
                &cat(&[b"IREG", &[0x01], b"IDX0", &[8], b"DAT0", &[8]]),
            ),
            &pkg(
                &[0x5B, 0x86],
                &cat(&[
                    b"IDX0",
                    b"DAT0",
                    &[0x01],
                    &[0x00, 16],
                    b"REG2",
                    &[8],
                    b"REG3",
                    &[16],
                ]),
            ),
            &cat(&[&[0x5B, 0x80], b"BREG", &[0x80], &wd(0x108), &b(4)]),
            &pkg(&[0x5B, 0x81], &cat(&[b"BREG", &[0x01], b"BNK0", &[8]])),
            &pkg(
                &[0x5B, 0x87],
                &cat(&[
                    b"BREG",
                    b"BNK0",
                    &[0x01],
                    &[0x01],
                    &[0x00, 16],
                    b"BFL0",
                    &[8],
                ]),
            ),
            &method(b"WREG", 1, &cat(&[&[0x70, ARG0], b"REG2"])),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        aml_register_regionspace(&mut w, aml_root(), 0x81, cookie(), indexspace);
        aml_register_regionspace(&mut w, aml_root(), 0x80, cookie(), testspace);
        *TESTMEM.lock().unwrap_or_else(|e| e.into_inner()) =
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0, 0, 0, 0, 0];

        assert_eq!(int(&mut w, b"REG3", &[]), 0x1234);
        let argv = [AmlValue::integer(0x77).into_ref()];
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WREG", &argv).is_ok());
        assert_eq!(
            INDEXREGS.lock().unwrap_or_else(|e| e.into_inner()).1[2],
            0x77
        );

        // BFL0 is the byte at 0x10A once bank 1 is selected in BNK0 (0x108).
        assert_eq!(int(&mut w, b"BFL0", &[]), 0x99);
        assert_eq!(TESTMEM.lock().unwrap_or_else(|e| e.into_inner())[8], 1);
    }

    #[test]
    fn mutexes_events_and_small_operators() {
        let (_g, mut w) = fresh();
        // Mutex(MUT0, 0)
        // Event(EVT0)
        // Name(BUFX, Buffer(2) {})
        // Method(MTXT) { Store(Acquire(MUT0, 0xFFFF), Local0); Release(MUT0); Return(Local0) }
        // Method(EVTT) { Signal(EVT0); Return(Wait(EVT0, 10)) }
        // Method(CRF1) { Return(CondRefOf(EVT0, Local0)) }
        // Method(CRF0) { Return(CondRefOf(NONE, Local0)) }
        // Method(IDXB) { Store(0x55, Index(BUFX, 1)); Return(DerefOf(Index(BUFX, 1))) }
        // Method(MISC) { Return(Add(ShiftLeft(1, 4), FindSetLeftBit(0x10))) }
        // Method(LNEQ) { Return(LNotEqual(1, 2)) }
        // Method(LNOT) { Return(LNot(Zero)) }
        // Method(CATI) { Return(SizeOf(Concat(1, 2))) }
        // Method(TBUF) { Return(ToBuffer("ab")) }
        // Method(VPKG) { Store(3, Local0); Return(SizeOf(VarPackage(Local0) {1, 2, 3})) }
        let aml = cat(&[
            &cat(&[&[0x5B, 0x01], b"MUT0", &[0x00]]),
            &cat(&[&[0x5B, 0x02], b"EVT0"]),
            &name(b"BUFX", &buffer(&b(2), &[])),
            &method(
                b"MTXT",
                0,
                &cat(&[
                    &cat(&[&[0x70, 0x5B, 0x23], b"MUT0", &[0xFF, 0xFF, LOCAL0]]),
                    &cat(&[&[0x5B, 0x27], b"MUT0"]),
                    &ret(&[LOCAL0]),
                ]),
            ),
            &method(
                b"EVTT",
                0,
                &cat(&[
                    &cat(&[&[0x5B, 0x24], b"EVT0"]),
                    &ret(&cat(&[&[0x5B, 0x25], b"EVT0", &b(10)])),
                ]),
            ),
            &method(b"CRF1", 0, &ret(&cat(&[&[0x5B, 0x12], b"EVT0", &[LOCAL0]]))),
            &method(b"CRF0", 0, &ret(&cat(&[&[0x5B, 0x12], b"NONE", &[LOCAL0]]))),
            &method(
                b"IDXB",
                0,
                &cat(&[
                    &cat(&[&[0x70], &b(0x55), &[0x88], b"BUFX", &[0x01, NULLNAME]]),
                    &ret(&cat(&[&[0x83, 0x88], b"BUFX", &[0x01, NULLNAME]])),
                ]),
            ),
            &method(
                b"MISC",
                0,
                &ret(&cat(&[
                    &[0x72, 0x79, 0x01],
                    &b(4),
                    &[NULLNAME, 0x81],
                    &b(0x10),
                    &[NULLNAME, NULLNAME],
                ])),
            ),
            &method(b"LNEQ", 0, &ret(&[0x92, 0x93, 0x01, 0x0A, 0x02])),
            &method(b"LNOT", 0, &ret(&[0x92, 0x00])),
            &method(b"CATI", 0, &ret(&[0x87, 0x73, 0x01, 0x0A, 0x02, NULLNAME])),
            &method(b"TBUF", 0, &ret(&cat(&[&[0x96], &s("ab"), &[NULLNAME]]))),
            &method(
                b"VPKG",
                0,
                &cat(&[
                    &[0x70, 0x0A, 0x03, LOCAL0],
                    &ret(&cat(&[
                        &[0x87],
                        &pkg(&[0x13], &[LOCAL0, 0x01, 0x0A, 0x02, 0x0A, 0x03]),
                    ])),
                ]),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        assert_eq!(int(&mut w, b"MTXT", &[]), 0);
        assert_eq!(int(&mut w, b"EVTT", &[]), 0);
        assert_eq!(int(&mut w, b"CRF1", &[]), -1);
        assert_eq!(int(&mut w, b"CRF0", &[]), 0);
        assert_eq!(int(&mut w, b"IDXB", &[]), 0x55);
        assert_eq!(eval(&mut w, b"BUFX", &[]).v_buffer(&w), [0, 0x55]);
        assert_eq!(int(&mut w, b"MISC", &[]), 16 + 5);
        assert_eq!(int(&mut w, b"LNEQ", &[]), -1);
        assert_eq!(int(&mut w, b"LNOT", &[]), -1);
        assert_eq!(int(&mut w, b"CATI", &[]), 16);
        let tb = eval(&mut w, b"TBUF", &[]);
        assert_eq!(
            (tb.r#type(&w), tb.v_buffer(&w)),
            (AML_OBJTYPE_BUFFER, b"ab".to_vec())
        );
        assert_eq!(int(&mut w, b"VPKG", &[]), 3);
    }

    // The redesign's own tests: the ids, the witness across threads, the table-driven rows.

    #[test]
    fn stale_node_ids_answer_none() {
        let (_g, mut w) = fresh();
        let child = __aml_searchname(&mut w, Some(aml_root()), b"\\TMP1.CHLD", true).expect("made");
        let tmp1 = aml_parent(&w, child).expect("parent");
        assert_eq!(aml_nodename(&w, Some(child)), b"\\TMP1.CHLD");
        assert!(aml_nodevalue(&w, child).is_some_and(|v| v.node(&w) == Some(child)));
        aml_delchildren(&mut w, Some(tmp1));
        // The deleted node answers None through the id that outlived it ...
        assert!(aml_node(&w, child).is_none());
        assert!(aml_nodevalue(&w, child).is_none());
        assert!(!aml_node_live(&w, child));
        assert!(aml_searchname(&w, Some(tmp1), b"CHLD").is_none());
        assert!(aml_node(&w, tmp1).is_some_and(|n| n.first_child.is_none()));
        // ... and still once its slot holds another node.
        let again = __aml_searchname(&mut w, Some(tmp1), b"NEW_", true).expect("made");
        assert!(again != child);
        assert!(aml_node(&w, child).is_none());
        assert!(aml_node(&w, again).is_some_and(|n| n.name() == b"NEW_"));
    }

    /// The owner of the AML mutex `name`, if any.
    fn mutex_owner(w: &AmlLock, name: &[u8]) -> Option<usize> {
        aml_searchname(w, Some(aml_root()), name)
            .and_then(|n| aml_nodevalue(w, n))
            .and_then(|v| match v.obj(w) {
                AmlObj::Mutex(m) => m.owner,
                _ => None,
            })
    }

    /// Waits until another thread's evaluation owns the AML mutex `name`.
    fn wait_owned(name: &[u8]) {
        loop {
            let w = acpi_lock();
            if mutex_owner(&w, name).is_some() {
                return;
            }
            drop(w);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Mutex(MTX0, 0) and the methods the mutex tests run.
    fn mutex_methods() -> Vec<u8> {
        let acq = |t: [u8; 2]| cat(&[&[0x5B, 0x23], b"MTX0", &t]);
        let sleep = |ms: u16| cat(&[&[0x5B, 0x22], &wd(ms)]);
        // Method(ACQF) { Return(Acquire(MTX0, 0xFFFF)) }
        // Method(ACQT) { Return(Acquire(MTX0, 100)) }
        // Method(ACQ0) { Return(Acquire(MTX0, 0)) }
        // Method(REC_) { Acquire(MTX0, 0xFFFF); Return(Acquire(MTX0, 0)) }
        // Method(HOLD) { Acquire(MTX0, 0xFFFF); Sleep(1000); Release(MTX0) }
        // Method(LEAK) { Acquire(MTX0, 0xFFFF); Sleep(300); Return(One) }
        cat(&[
            &cat(&[&[0x5B, 0x01], b"MTX0", &[0x00]]),
            &method(b"ACQF", 0, &ret(&acq([0xFF, 0xFF]))),
            &method(b"ACQT", 0, &ret(&acq([100, 0]))),
            &method(b"ACQ0", 0, &ret(&acq([0, 0]))),
            &method(b"REC_", 0, &cat(&[&acq([0xFF, 0xFF]), &ret(&acq([0, 0]))])),
            &method(
                b"HOLD",
                0,
                &cat(&[&acq([0xFF, 0xFF]), &sleep(1000), &[0x5B, 0x27], b"MTX0"]),
            ),
            &method(
                b"LEAK",
                0,
                &cat(&[&acq([0xFF, 0xFF]), &sleep(300), &ret(&[0x01])]),
            ),
        ])
    }

    #[test]
    fn a_contended_acquire_waits_or_times_out() {
        let (_g, mut w) = fresh();
        assert_eq!(load(&mut w, mutex_methods()), 0);
        // An evaluation acquires a mutex it owns again (the owner is the thread).
        assert_eq!(int(&mut w, b"REC_", &[]), 0);
        drop(w);

        // While another evaluation holds the mutex (asleep in its method, the witness
        // released): without a timeout an Acquire fails at once; with 100 ms it sleeps on the
        // mutex and answers AE_TIME (Ones); without one it waits for the Release and owns the
        // mutex then. The C answered success at once without owning the mutex
        // (docs/OPENBSD_BUGS.md row 425).
        let holder = std::thread::spawn(|| {
            crate::testutil::install();
            let mut w = acpi_lock();
            aml_evalname(&mut w, Some(aml_root()), b"HOLD", &[]).is_ok()
        });
        wait_owned(b"MTX0");
        let mut w = acpi_lock();
        assert_eq!(int(&mut w, b"ACQ0", &[]), -1);
        assert_eq!(int(&mut w, b"ACQT", &[]), -1);
        assert_eq!(int(&mut w, b"ACQF", &[]), 0);
        drop(w);
        assert!(holder.join().expect("holder"));
        let w = acpi_lock();
        assert_eq!(mutex_owner(&w, b"MTX0"), None);
    }

    #[test]
    fn a_method_that_keeps_a_mutex_releases_it_at_its_end() {
        let (_g, mut w) = fresh();
        assert_eq!(load(&mut w, mutex_methods()), 0);
        // ACQF returns owning the mutex: the end of its evaluation releases it (ACPICA's
        // rule; the C kept it owned, and a waiter slept for ever).
        assert_eq!(int(&mut w, b"ACQF", &[]), 0);
        assert_eq!(mutex_owner(&w, b"MTX0"), None);
        drop(w);
        let other = std::thread::spawn(|| {
            crate::testutil::install();
            let mut w = acpi_lock();
            int(&mut w, b"ACQ0", &[])
        });
        assert_eq!(other.join().expect("evaluator"), 0);

        // A waiter without a timeout wakes when the holder's method returns without its
        // Release, and owns the mutex then.
        let holder = std::thread::spawn(|| {
            crate::testutil::install();
            let mut w = acpi_lock();
            int(&mut w, b"LEAK", &[])
        });
        wait_owned(b"MTX0");
        let mut w = acpi_lock();
        assert_eq!(int(&mut w, b"ACQF", &[]), 0);
        drop(w);
        assert_eq!(holder.join().expect("holder"), 1);
        let w = acpi_lock();
        assert_eq!(mutex_owner(&w, b"MTX0"), None);
    }

    #[test]
    fn a_wait_from_a_second_evaluator_is_signalled_or_times_out() {
        let (_g, mut w) = fresh();
        // Event(EVT0)
        // Name(FLAG, Zero)
        // Method(WT50) { Return(Wait(EVT0, 50)) }
        // Method(WTF_) { Store(One, FLAG); Return(Wait(EVT0, 0xFFFF)) }
        // Method(SIG_) { Signal(EVT0) }
        let wait = |t: &[u8]| cat(&[&[0x5B, 0x25], b"EVT0", t]);
        let aml = cat(&[
            &cat(&[&[0x5B, 0x02], b"EVT0"]),
            &name(b"FLAG", &[0x00]),
            &method(b"WT50", 0, &ret(&wait(&b(50)))),
            &method(
                b"WTF_",
                0,
                &cat(&[&[0x70, 0x01], b"FLAG", &ret(&wait(&wd(0xFFFF)))]),
            ),
            &method(b"SIG_", 0, &cat(&[&[0x5B, 0x24], b"EVT0"])),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        // Nothing signals it: the wait times out and answers Ones.
        assert_eq!(int(&mut w, b"WT50", &[]), -1);
        drop(w);

        // A second evaluator waits on the event with the witness of acpi(4)'s lock released
        // (the C's rwsleep on a lock only the acpi thread holds: docs/OPENBSD_BUGS.md row
        // 424), so this thread's Signal reaches it.
        let waiter = std::thread::spawn(|| {
            crate::testutil::install();
            let mut w = acpi_lock();
            int(&mut w, b"WTF_", &[])
        });
        loop {
            let mut w = acpi_lock();
            if int(&mut w, b"FLAG", &[]) == 1 {
                assert!(aml_evalname(&mut w, Some(aml_root()), b"SIG_", &[]).is_ok());
                break;
            }
            drop(w);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(waiter.join().expect("waiter"), 0);
    }

    #[test]
    fn an_aml_sleep_lets_another_evaluator_run() {
        let (_g, mut w) = fresh();
        // Name(FLAG, Zero)
        // Method(SLPF) { Store(One, FLAG); Sleep(500); Return(FLAG) }
        // Method(SET2) { Store(2, FLAG) }
        let aml = cat(&[
            &name(b"FLAG", &[0x00]),
            &method(
                b"SLPF",
                0,
                &cat(&[
                    &[0x70, 0x01],
                    b"FLAG",
                    &[0x5B, 0x22],
                    &wd(500),
                    &ret(b"FLAG"),
                ]),
            ),
            &method(b"SET2", 0, &cat(&[&[0x70], &b(2), b"FLAG"])),
        ]);
        assert_eq!(load(&mut w, aml), 0);
        drop(w);
        // SLPF's Sleep releases the witness: this thread evaluates SET2 meanwhile, and SLPF
        // returns what it stored.
        let sleeper = std::thread::spawn(|| {
            crate::testutil::install();
            let mut w = acpi_lock();
            int(&mut w, b"SLPF", &[])
        });
        loop {
            let mut w = acpi_lock();
            if int(&mut w, b"FLAG", &[]) == 1 {
                assert!(aml_evalname(&mut w, Some(aml_root()), b"SET2", &[]).is_ok());
                break;
            }
            drop(w);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(sleeper.join().expect("sleeper"), 2);
    }

    #[test]
    fn bit_copies_stay_inside_both_buffers() {
        // (destination, its bit position, source, its bit position, bits, the destination
        // after): a copy stops at the destination's end and reads zeros past the source's
        // (docs/OPENBSD_BUGS.md row 429).
        let rows: &[(&[u8], i32, &[u8], i32, i32, &[u8])] = &[
            (&[0, 0], 0, &[1, 2, 3], 0, 24, &[1, 2]),
            (&[0], 4, &[0xFF], 0, 8, &[0xF0]),
            (&[0xFF, 0xFF], 0, &[0x0F], 4, 12, &[0x00, 0xF0]),
            (&[0], -4, &[0xAB], 0, 8, &[0x0A]),
            (&[0x55], 0, &[], 0, 8, &[0x00]),
            (&[0x55], 1, &[], 0, 7, &[0x01]),
        ];
        for &(dst, dpos, src, spos, len, after) in rows {
            let mut d = dst.to_vec();
            aml_bufcpy(&mut d, dpos, src, spos, len);
            assert_eq!(d, after, "{dst:?} {dpos} {src:?} {spos} {len}");
        }
    }

    #[test]
    fn buffer_fields_past_their_buffer_or_wider_than_an_integer() {
        let (_g, mut w) = fresh();
        // Name(BUF0, Buffer(4) {0x11, 0x22, 0x33, 0x44})
        // CreateField(BUF0, 24, 16, FX__)        half past the end, aligned
        // CreateField(BUF0, 28, 8, FY__)         half past the end, a bit copy
        // Method(WRX_) { Store(0xABCD, FX__) }
        // Name(BUF1, Buffer(16) {1, ..., 16})
        // CreateField(BUF1, 0, 96, WIDE)         wider than an integer
        // Method(WRW_) { Store(Buffer(12) {0xA0, ..., 0xAB}, WIDE) }
        let one_to_16: Vec<u8> = (1..=16).collect();
        let a0_to_ab: Vec<u8> = (0xA0..=0xAB).collect();
        let aml = cat(&[
            &name(b"BUF0", &buffer(&b(4), &[0x11, 0x22, 0x33, 0x44])),
            &cat(&[&[0x5B, 0x13], b"BUF0", &b(24), &b(16), b"FX__"]),
            &cat(&[&[0x5B, 0x13], b"BUF0", &b(28), &b(8), b"FY__"]),
            &method(b"WRX_", 0, &cat(&[&[0x70], &wd(0xABCD), b"FX__"])),
            &name(b"BUF1", &buffer(&b(16), &one_to_16)),
            &cat(&[&[0x5B, 0x13], b"BUF1", &[0x00], &b(96), b"WIDE"]),
            &method(
                b"WRW_",
                0,
                &cat(&[&[0x70], &buffer(&b(12), &a0_to_ab), b"WIDE"]),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);

        // The bits past BUF0 read as zeros, and a write stops at its end (row 429).
        assert_eq!(int(&mut w, b"FX__", &[]), 0x44);
        assert_eq!(int(&mut w, b"FY__", &[]), 0x04);
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WRX_", &[]).is_ok());
        assert_eq!(
            eval(&mut w, b"BUF0", &[]).v_buffer(&w),
            [0x11, 0x22, 0x33, 0xCD]
        );

        // A 96-bit field reads as a 12-byte buffer and is written from one (row 430).
        let wide = eval(&mut w, b"WIDE", &[]);
        assert_eq!(wide.r#type(&w), AML_OBJTYPE_BUFFER);
        assert_eq!(wide.v_buffer(&w), one_to_16[..12]);
        assert!(aml_evalname(&mut w, Some(aml_root()), b"WRW_", &[]).is_ok());
        let mut after = a0_to_ab.clone();
        after.extend_from_slice(&one_to_16[12..]);
        assert_eq!(eval(&mut w, b"BUF1", &[]).v_buffer(&w), after);
    }

    #[test]
    fn integer_operators_table() {
        let (_g, mut w) = fresh();
        // (ASL, its byte code): each row is Method(Tnnn) { Return(<term>) }.
        let rows: &[(&str, Vec<u8>, i64)] = &[
            (
                "ShiftLeft(1, 65)",
                cat(&[&[0x79, 0x01], &b(65), &[NULLNAME]]),
                2,
            ),
            (
                "ShiftRight(0x80, 4)",
                cat(&[&[0x7A], &b(0x80), &b(4), &[NULLNAME]]),
                8,
            ),
            (
                "And(0xF0, 0x3C)",
                cat(&[&[0x7B], &b(0xF0), &b(0x3C), &[NULLNAME]]),
                0x30,
            ),
            (
                "Or(0xF0, 0x0F)",
                cat(&[&[0x7D], &b(0xF0), &b(0x0F), &[NULLNAME]]),
                0xFF,
            ),
            (
                "XOr(0xFF, 0x0F)",
                cat(&[&[0x7F], &b(0xFF), &b(0x0F), &[NULLNAME]]),
                0xF0,
            ),
            ("NAnd(Ones, Ones)", vec![0x7C, 0xFF, 0xFF, NULLNAME], 0),
            // Ones is all ones on both archs (row 432: 255 under arm64's unsigned char).
            ("Ones", vec![0xFF], -1),
            ("NOr(Zero, Zero)", vec![0x7E, 0x00, 0x00, NULLNAME], -1),
            ("Not(Zero)", vec![0x80, 0x00, NULLNAME], -1),
            (
                "Subtract(1, 2)",
                cat(&[&[0x74, 0x01], &b(2), &[NULLNAME]]),
                -1,
            ),
            (
                "Multiply(6, 7)",
                cat(&[&[0x77], &b(6), &b(7), &[NULLNAME]]),
                42,
            ),
            ("Mod(17, 5)", cat(&[&[0x85], &b(17), &b(5), &[NULLNAME]]), 2),
            // A remainder by zero is the dividend (docs/OPENBSD_BUGS.md row 431).
            ("Mod(7, Zero)", cat(&[&[0x85], &b(7), &[0x00, NULLNAME]]), 7),
            // A shift count wraps modulo 64 (row 428).
            (
                "ShiftRight(0x100, 68)",
                cat(&[&[0x7A], &wd(0x100), &b(68), &[NULLNAME]]),
                0x10,
            ),
            (
                "FindSetRightBit(0x18)",
                cat(&[&[0x82], &b(0x18), &[NULLNAME]]),
                4,
            ),
            ("FindSetLeftBit(Zero)", vec![0x81, 0x00, NULLNAME], 0),
            (
                "ToBCD(99)",
                cat(&[&[0x5B, 0x29], &b(99), &[NULLNAME]]),
                0x99,
            ),
            (
                "FromBCD(0x42)",
                cat(&[&[0x5B, 0x28], &b(0x42), &[NULLNAME]]),
                42,
            ),
            ("LAnd(One, Zero)", vec![0x90, 0x01, 0x00], 0),
            ("LOr(One, Zero)", vec![0x91, 0x01, 0x00], -1),
            ("LLess(1, 2)", cat(&[&[0x95, 0x01], &b(2)]), -1),
            ("LGreaterEqual(1, 2)", cat(&[&[0x92, 0x95, 0x01], &b(2)]), 0),
            ("LLessEqual(2, 2)", cat(&[&[0x92, 0x94], &b(2), &b(2)]), -1),
            ("SizeOf(\"abc\")", cat(&[&[0x87], &s("abc")]), 3),
        ];
        let names: Vec<[u8; 4]> = (0..rows.len())
            .map(|i| {
                let d = |k: usize| b'0' + ((i / k) % 10) as u8;
                [b'T', d(100), d(10), d(1)]
            })
            .collect();
        let aml: Vec<u8> = rows
            .iter()
            .zip(&names)
            .flat_map(|((_, term, _), n)| method(n, 0, &ret(term)))
            .collect();
        assert_eq!(load(&mut w, aml), 0);
        for ((asl, _, val), n) in rows.iter().zip(&names) {
            assert_eq!(int(&mut w, n, &[]), *val, "{asl}");
        }
    }

    #[test]
    fn buffer_and_string_operators_table() {
        let (_g, mut w) = fresh();
        // (ASL, its byte code, the result's type, its contents (a string's up to its NUL), its
        // length): Method(Bnnn) { Return(<term>) }. A string converted from an integer keeps the
        // C's length, the 20 bytes of its snprintf buffer.
        let rows: &[(&str, Vec<u8>, i32, &[u8], i32)] = &[
            (
                "Mid(Buffer(4) {1, 2, 3, 4}, 1, 2)",
                cat(&[
                    &[0x9E],
                    &buffer(&b(4), &[1, 2, 3, 4]),
                    &[0x01],
                    &b(2),
                    &[NULLNAME],
                ]),
                AML_OBJTYPE_BUFFER,
                &[2, 3],
                2,
            ),
            (
                "Concatenate(Buffer(1) {1}, Buffer(1) {2})",
                cat(&[
                    &[0x73],
                    &buffer(&b(1), &[1]),
                    &buffer(&b(1), &[2]),
                    &[NULLNAME],
                ]),
                AML_OBJTYPE_BUFFER,
                &[1, 2],
                2,
            ),
            (
                "ToBuffer(0x0102)",
                cat(&[&[0x96], &wd(0x0102), &[NULLNAME]]),
                AML_OBJTYPE_BUFFER,
                &[2, 1, 0, 0, 0, 0, 0, 0],
                8,
            ),
            (
                "ToDecimalString(1234)",
                cat(&[&[0x97], &wd(1234), &[NULLNAME]]),
                AML_OBJTYPE_STRING,
                b"1234",
                20,
            ),
            (
                "ToHexString(0x1A)",
                cat(&[&[0x98], &b(0x1A), &[NULLNAME]]),
                AML_OBJTYPE_STRING,
                b"0x1a",
                20,
            ),
            (
                "Mid(\"abcdef\", 4, 10)",
                cat(&[&[0x9E], &s("abcdef"), &b(4), &b(10), &[NULLNAME]]),
                AML_OBJTYPE_STRING,
                b"ef",
                2,
            ),
            // An initializer longer than the declared size stops at it (row 427)...
            (
                "Buffer(2) {1, 2, 3, 4}",
                buffer(&b(2), &[1, 2, 3, 4]),
                AML_OBJTYPE_BUFFER,
                &[1, 2],
                2,
            ),
            // ... and a shorter one leaves the rest zero, as the C.
            (
                "Buffer(4) {1}",
                buffer(&b(4), &[1]),
                AML_OBJTYPE_BUFFER,
                &[1, 0, 0, 0],
                4,
            ),
        ];
        let names: Vec<[u8; 4]> = (0..rows.len())
            .map(|i| [b'B', b'0', b'0', b'0' + i as u8])
            .collect();
        let aml: Vec<u8> = rows
            .iter()
            .zip(&names)
            .flat_map(|((_, term, _, _, _), n)| method(n, 0, &ret(term)))
            .collect();
        assert_eq!(load(&mut w, aml), 0);
        for ((asl, _, ty, contents, len), n) in rows.iter().zip(&names) {
            let v = eval(&mut w, n, &[]);
            let got = if *ty == AML_OBJTYPE_STRING {
                v.v_string(&w)
            } else {
                v.bytes(&w).to_vec()
            };
            assert_eq!(
                (v.r#type(&w), got.as_slice(), v.length(&w)),
                (*ty, *contents, *len),
                "{asl}"
            );
        }
    }

    #[test]
    fn overflowing_bit_positions_are_out_of_range() {
        let (_g, mut w) = fresh();
        // Name(BUF0, Buffer(4) {1, 2, 3, 4})
        // CreateField(BUF0, 0x7FFFFFF9, 16, FHI_)   bits from 0x7FFFFFF9 (aml_bufcpy's sum)
        // CreateField(BUF0, 0, 0x7FFFFFFF, FWID)    the widest field (its length in bytes)
        // Method(MID_) { Return(Mid(BUF0, 1, 0x7FFFFFFF)) }   (aml_mid's sum)
        // OperationRegion(TREG, 0x80, 0x100, 0x10)
        // Field(TREG, ByteAcc, NoLock, Preserve) { , 0xFFFFFFF (nine times), FAR_, 8 }
        let far = [0x00, 0xCF, 0xFF, 0xFF, 0xFF]; // a reserved field of 0x0FFFFFFF bits
        let aml = cat(&[
            &name(b"BUF0", &buffer(&b(4), &[1, 2, 3, 4])),
            &cat(&[&[0x5B, 0x13], b"BUF0", &d(0x7FFF_FFF9), &b(16), b"FHI_"]),
            &cat(&[&[0x5B, 0x13], b"BUF0", &[0x00], &d(0x7FFF_FFFF), b"FWID"]),
            &method(
                b"MID_",
                0,
                &ret(&cat(&[
                    &[0x9E],
                    b"BUF0",
                    &[0x01],
                    &d(0x7FFF_FFFF),
                    &[NULLNAME],
                ])),
            ),
            &cat(&[&[0x5B, 0x80], b"TREG", &[0x80], &wd(0x100), &b(0x10)]),
            &pkg(
                &[0x5B, 0x81],
                &cat(&[b"TREG", &[0x01], &far.repeat(9), b"FAR_", &[8]]),
            ),
        ]);
        assert_eq!(load(&mut w, aml), 0);

        // The bits past the buffer, at positions past i32::MAX, read as zeros.
        assert_eq!(int(&mut w, b"FHI_", &[]), 0);

        // The widest field reads as a buffer of 2^28 bytes, the buffer's four first.
        let fwid = aml_searchname(&w, Some(aml_root()), b"FWID")
            .and_then(|n| aml_nodevalue(&w, n))
            .expect("FWID");
        let v = AmlValue::new().into_ref();
        aml_rwfield(&mut w, &fwid, 0, 0x7FFF_FFFF, &v, ACPI_IOREAD);
        assert_eq!(v.r#type(&w), AML_OBJTYPE_BUFFER);
        assert_eq!(v.length(&w), 0x1000_0000);
        assert_eq!(&v.bytes(&w)[..6], &[1, 2, 3, 4, 0, 0]);
        drop(v.replace_obj(&mut w, AmlObj::Uninitialized));

        // Mid past i32::MAX is cut at the end.
        let mid = eval(&mut w, b"MID_", &[]);
        assert_eq!(mid.bytes(&w), &[2, 3, 4]);

        // A field list past 2^31 bits keeps its later fields at the last bit.
        let far = aml_searchname(&w, Some(aml_root()), b"FAR_")
            .and_then(|n| aml_nodevalue(&w, n))
            .and_then(|v| v.v_field(&w))
            .expect("FAR_");
        assert_eq!((far.bitpos, far.bitlen), (i32::MAX, 8));
    }

    #[test]
    fn truncated_byte_code_reads_zeros() {
        // (a definition block cut inside a constant, its name, the value): the bytes cut off
        // read as zeros, where the C reads past the table (docs/OPENBSD_BUGS.md row 426).
        let rows: &[(&[u8], &[u8], i64)] = &[
            (&[0x08, b'W', b'R', b'D', b'_', 0x0B, 0x34], b"WRD_", 0x34),
            (
                &[0x08, b'D', b'W', b'R', b'D', 0x0C, 0x78, 0x56],
                b"DWRD",
                0x5678,
            ),
            (&[0x08, b'Q', b'W', b'R', b'D', 0x0E, 0x01], b"QWRD", 1),
            (&[0x08, b'B', b'Y', b'T', b'E', 0x0A], b"BYTE", 0),
        ];
        for &(aml, name, val) in rows {
            let (_g, mut w) = fresh();
            assert_eq!(load(&mut w, aml.to_vec()), 0);
            assert_eq!(int(&mut w, name, &[]), val);
        }
    }

    #[test]
    fn large_resource_descriptors_parse() {
        let (_g, mut w) = fresh();
        // Memory32Fixed(ReadWrite, 0xFE000000, 0x1000)
        // Interrupt(ResourceConsumer, Level, ActiveHigh, Shared) {33}
        // QWordMemory(ResourceProducer, PosDecode, MinFixed, MaxFixed, Cacheable, ReadWrite,
        //             0, 0x8000000000, 0xFFFFFFFFFF, 0, 0x8000000000)
        let mut m32 = vec![0x86, 0x09, 0x00, 0x01];
        m32.extend_from_slice(&0xFE00_0000u32.to_le_bytes());
        m32.extend_from_slice(&0x1000u32.to_le_bytes());
        let extirq = [0x89, 0x06, 0x00, 0x09, 0x01, 33, 0, 0, 0];
        let mut qw = vec![0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x03];
        for x in [0u64, 0x80_0000_0000, 0xFF_FFFF_FFFF, 0, 0x80_0000_0000] {
            qw.extend_from_slice(&x.to_le_bytes());
        }
        let tmpl = cat(&[&m32, &extirq, &qw, &[0x79, 0x00]]);
        assert_eq!(
            load(&mut w, name(b"_CRS", &buffer(&b(tmpl.len() as u8), &tmpl))),
            0
        );
        let crs = eval(&mut w, b"_CRS", &[]);
        let mut seen = Vec::new();
        assert_eq!(
            aml_parse_resource(&w, &crs, &mut |_, r| {
                match aml_crstype(r) {
                    LR_MEM32FIXED => seen.push((
                        LR_MEM32FIXED,
                        u64::from(r.lr_m32fixed__bas()),
                        u64::from(r.lr_m32fixed__len()),
                    )),
                    LR_EXTIRQ => seen.push((
                        LR_EXTIRQ,
                        u64::from(r.lr_extirq_irq(0)),
                        u64::from(r.lr_extirq_flags()),
                    )),
                    LR_QWORD => seen.push((LR_QWORD, r.lr_qword__min(), r.lr_qword__len())),
                    t => panic!("unexpected descriptor {t:#x}"),
                }
                0
            }),
            0
        );
        assert_eq!(
            seen,
            [
                (LR_MEM32FIXED, 0xFE00_0000, 0x1000),
                (LR_EXTIRQ, 33, 0x09),
                (LR_QWORD, 0x80_0000_0000, 0x80_0000_0000),
            ]
        );
        // A template cut inside its last descriptor ends the walk without reading past it.
        let short = AmlValue::buffer(&tmpl[..tmpl.len() - 20]).into_ref();
        let mut n = 0;
        aml_parse_resource(&w, &short, &mut |_, _| {
            n += 1;
            0
        });
        assert!(n <= 3);
    }
}
/* </TESTS> */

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
//! Another processor of amd64 from its start to the kernel's text: `hal::cpu::start`'s machine half.
//!
//! Upstream: sys/arch/amd64/amd64/mptramp.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/mptramp.rs@e8249449d905
//!
//! **The two pages.** A processor starts in real mode at a page below 1 MB, which the command that
//! starts it names. The kernel keeps two there, of the memory that the firmware's map calls free
//! ([`keep_start_pages`]): the code of `mptramp.S`, then the words it reads ([`StartData`]). They are
//! mapped at their own physical addresses, the code to be read and run and the words to be read and
//! written, so that the processor goes on at the same address when it turns paging on. No page is
//! both writable and executable. They are filled for one processor at a time, mapped before the first command
//! of its start and unmapped and zeroed when it says that it runs in the kernel's text, or after a second
//! without an answer: the kernel has no executable page at a low address but in between.
//!
//! **The words** are written in a static of the kernel, whose page is then copied: nothing but [`start`]
//! writes them, from the core whose claim it holds, the memory of that claim and the kernel's own page
//! table, [`StartData::fill`] puts the claim there last, and the processor reads them after the command,
//! which is ordered after all of them (`hal::cpu::ipi::send`). `mptramp.S` takes the claim first, by an
//! exchange, so one processor uses the stack that they name, whoever else runs that page.
//!
//! **The landing** ([`ap_landing`]) is on the kernel's page table, with `%gs` naming the core and its own
//! stack, the interrupts masked. It loads the processor's own descriptor tables, so an exception from
//! there on says what it was; before, for some thirty instructions, one resets the machine, as the C's.
//! It finds its core again in the registry, by the claim, and looks that it is the processor that was
//! asked, before it answers.
//!
//! **One that does not answer** is given up by the same word that it answers with ([`STATE`]): whoever
//! changes it first is right. The starter then sends INIT again, after which that processor runs nothing
//! until somebody starts it. Its stack and its core stay claimed for good.
//!
//! ## Deviations
//! - The pages are any two that are free, taken with the page tables that map them; the C's are 16 and
//!   17, whatever the firmware has there (OPENBSD_BUGS 1771). They are zeroed after each start.
//! - The page table's address is one of 32 bits: `start.S` makes it after the image. The C, whose table
//!   may be anywhere, goes through a low one when it is above 4 GB.
//! - The flags, `%cr0` and `%cr4` are written whole, not over what the processor started with.
//! - The processor finds its core in the words, not by its APIC's number; that number is looked at in
//!   the landing. The x2APIC is turned on by the kernel's `cpu(4)`, before it touches the APIC.
//! - `%cr0` and `%cr3` are written once: what the processor starts with is what it goes on with.
//! - It lands on a stack of its own, not on its idle thread's: 28 KB for each processor more than in the C.
//!
//! ## Redesign
//! - The C and LZ map the pages when the machine starts (`map_tramps`), patch the page table's address
//!   in them, and map them again in `cpu_start_secondary`; `mp_cpu_start` sends the commands and
//!   `cpu_spinup_finish` finds the core. It is all [`start`] here. What is the firmware's (the warm reset
//!   vector, the CMOS byte) is the kernel's, in `kernel::dev::amd64::cpu`, by [`start_page`].
//! - The words are named by their place in a structure, not by addresses that the assembler works out for
//!   one page: `mptramp.S` runs wherever it is copied.

use core::arch::global_asm;
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use super::cpufunc::{cpuid, hlt};
use super::gdt::{AP_AREA, load_ap, prepare_ap};
use super::include::segments::{
    GCODE_SEL, GDATA_SEL, MemSegmentDescriptor, SDT_MEMERA, SDT_MEMRWA, SEL_KPL, gsel,
};
use super::include::specialreg::{
    CR0_DEFAULT, CR0_PE, CR4_DEFAULT, EFER_LME, EFER_NXE, EFER_SCE, MSR_EFER, MSR_GSBASE,
};
use super::msr;
use super::pmap::{Backend, kernel_root};
use super::start::CPUID_NXE;
use crate::boot::{Zone, zone};
use crate::cpu::ipi::{self, Command, Dest};
use crate::cpu::start::{StartError, landing};
use crate::cpu::{CpuCore, curcpu};
use crate::vm::pmap::PmapBackend;
use sysdefs::base::param::{PAGE_SHIFT, PAGE_SIZE};
use sysdefs::base::types::{Paddr, Vaddr, Vsize};
use sysdefs::vm::mman::{PROT_EXEC, PROT_READ, PROT_WRITE};

/// The memory that a processor starts with: its tables, then the stack it lands on (`gdt.rs`).
pub(crate) const STACK_MIN: usize = AP_AREA;

/// The descriptor of 32-bit code, the first of the start's table.
const CODE32: u16 = 1;
/// Of its data and stack.
const DATA32: u16 = 2;
/// Of 64-bit code.
const CODE64: u16 = 3;
/// How many the table has.
const NGDT: usize = 4;

/// The wait for the answer: this many turns of ten microseconds, a second.
const ANSWER_TURNS: usize = 100_000;

/// [`STATE`]: no processor is being started.
const IDLE: u8 = 0;
/// One was, and has not said anything yet.
const STARTING: u8 = 1;
/// It runs in the kernel's text.
const ARRIVED: u8 = 2;
/// Nobody waits for it any more.
const GIVEN_UP: u8 = 3;

/// The bytes of [`StartData`]'s members.
const DATA_USED: usize = 88;

/// What `mptramp.S` reads, by its place in the page after the code.
#[repr(C, align(4096))]
struct StartData {
    /// 1 until a processor takes it.
    claim: AtomicU32,
    /// The page table's root, `mp_pdirpa`.
    pdirpa: AtomicU32,
    /// The far pointer to the 32-bit part: where, and its segment.
    far32: AtomicU32,
    far32_sel: AtomicU16,
    /// `lgdt`'s operand: the table's last byte, then its address in two halves.
    gdtr: [AtomicU16; 3],
    /// The far pointer to the 64-bit part.
    far64: AtomicU32,
    far64_sel: AtomicU32,
    /// The core's address, for `%gs`.
    core: AtomicU64,
    /// The top of the stack.
    stack: AtomicU64,
    /// [`ap_landing`].
    landing: AtomicU64,
    /// The table: null, [`CODE32`], [`DATA32`], [`CODE64`].
    gdt: [AtomicU64; NGDT],
    _rest: [AtomicU8; PAGE_SIZE - DATA_USED],
}

/// The words of the processor that is being started, before they are copied to their page.
static DATA: StartData = StartData {
    claim: AtomicU32::new(0),
    pdirpa: AtomicU32::new(0),
    far32: AtomicU32::new(0),
    far32_sel: AtomicU16::new(0),
    gdtr: [const { AtomicU16::new(0) }; 3],
    far64: AtomicU32::new(0),
    far64_sel: AtomicU32::new(0),
    core: AtomicU64::new(0),
    stack: AtomicU64::new(0),
    landing: AtomicU64::new(0),
    gdt: [const { AtomicU64::new(0) }; NGDT],
    _rest: [const { AtomicU8::new(0) }; PAGE_SIZE - DATA_USED],
};

/// The first of the two pages, 0 while there are none.
static START_PAGE: AtomicUsize = AtomicUsize::new(0);

/// How far the one start under way is ([`IDLE`] and the rest): whose the pages and [`DATA`] are.
static STATE: AtomicU8 = AtomicU8::new(IDLE);

global_asm!(
    include_str!("mptramp.S"),
    NBPG = const PAGE_SIZE,
    SD_CLAIM = const offset_of!(StartData, claim),
    SD_PDIRPA = const offset_of!(StartData, pdirpa),
    SD_FAR32 = const offset_of!(StartData, far32),
    SD_GDTR = const offset_of!(StartData, gdtr),
    SD_FAR64 = const offset_of!(StartData, far64),
    SD_CORE = const offset_of!(StartData, core),
    SD_STACK = const offset_of!(StartData, stack),
    SD_LANDING = const offset_of!(StartData, landing),
    DATA32 = const gsel(DATA32, SEL_KPL),
    CR0_PE = const CR0_PE,
    CR0_DEFAULT = const CR0_DEFAULT,
    CR4_DEFAULT = const CR4_DEFAULT,
    CPUID_NXE = const CPUID_NXE,
    MSR_EFER = const MSR_EFER,
    EFER_LME = const EFER_LME,
    EFER_SCE = const EFER_SCE,
    EFER_NXE = const EFER_NXE,
    MSR_GSBASE = const MSR_GSBASE,
    options(att_syntax)
);

// SAFETY: the three are labels of `mptramp.S`, above. `hal_ap_start` is the start of a page of the
// read-only data (`.balign` before it and at its end), all of it written by the linker and by nobody
// else, and any byte is a `u8`. The other two are places in it: nothing is behind the references, whose
// addresses alone are asked for.
unsafe extern "C" {
    /// `cpu_spinup_trampoline`: the page's first instruction, in real mode.
    safe static hal_ap_start: [u8; PAGE_SIZE];
    /// Its 32-bit part.
    safe static hal_ap_start32: [u8; 0];
    /// Its 64-bit part.
    safe static hal_ap_start64: [u8; 0];
}

/// How a processor is started: nothing but time passes between the commands.
#[derive(Clone, Copy)]
pub struct StartMethod<'a> {
    /// `delay(9)`: so many microseconds.
    pub delay: &'a dyn Fn(i32),
}

/// The two pages at `pa` are for the start of the other processors, for good: free memory of the
/// caller's below 640 KB, mapped by the tables that `pmap_prealloc_lowmem_ptps` makes. A panic for
/// memory where no processor can start.
pub(super) fn keep_start_pages(pa: Paddr) {
    let page = pa.as_usize();
    if page == 0 || !page.is_multiple_of(PAGE_SIZE) || page + 2 * PAGE_SIZE > 0xa_0000 {
        crate::assert::hal_panic(format_args!("mptramp: no processor starts at {page:#x}"));
    }
    START_PAGE.store(page, Ordering::Release);
}

/// The address of the page where a processor starts, for the firmware's warm reset vector; `None` on a
/// machine that had no memory for it.
pub fn start_page() -> Option<Paddr> {
    let page = START_PAGE.load(Ordering::Acquire);
    (page != 0).then(|| Paddr::new(page))
}

impl StartData {
    /// Fills the words, for a start at `page` on the page table `root`; the claim last.
    fn fill(&self, page: u32, root: u32, core: &'static CpuCore, stack_top: usize) {
        let place = |label: &'static [u8; 0]| {
            let at = ptr::from_ref(label).addr() - ptr::from_ref(&hal_ap_start).addr();
            page + at as u32
        };
        let flat = |type_: u8, long: bool| {
            // A whole segment of ring 0, by pages; `sd_long` for 64-bit code, `sd_def32` for the rest.
            let d = MemSegmentDescriptor::long(0xf_ffff, type_, SEL_KPL as u8).0;
            let (sd_long, sd_def32) = (1 << 53, 1 << 54);
            d & !(sd_long | sd_def32) | if long { sd_long } else { sd_def32 }
        };
        let gdt = page + PAGE_SIZE as u32 + offset_of!(Self, gdt) as u32;
        self.gdt[usize::from(CODE32)].store(flat(SDT_MEMERA, false), Ordering::Relaxed);
        self.gdt[usize::from(DATA32)].store(flat(SDT_MEMRWA, false), Ordering::Relaxed);
        self.gdt[usize::from(CODE64)].store(flat(SDT_MEMERA, true), Ordering::Relaxed);
        self.gdtr[0].store(size_of::<[u64; NGDT]>() as u16 - 1, Ordering::Relaxed);
        self.gdtr[1].store(gdt as u16, Ordering::Relaxed);
        self.gdtr[2].store((gdt >> 16) as u16, Ordering::Relaxed);
        self.far32.store(place(&hal_ap_start32), Ordering::Relaxed);
        self.far32_sel
            .store(gsel(CODE32, SEL_KPL), Ordering::Relaxed);
        self.far64.store(place(&hal_ap_start64), Ordering::Relaxed);
        self.far64_sel
            .store(gsel(CODE64, SEL_KPL).into(), Ordering::Relaxed);

        self.pdirpa.store(root, Ordering::Relaxed);
        self.core.store(core.word() as u64, Ordering::Relaxed);
        self.stack.store(stack_top as u64, Ordering::Relaxed);
        let to = ap_landing as extern "C" fn(usize) -> !;
        self.landing
            .store(to as *const () as u64, Ordering::Relaxed);
        self.claim.store(1, Ordering::Release);
    }
}

/// The frame of a page of the kernel's image.
fn image_frame(va: usize) -> Result<Paddr, StartError> {
    Backend::extract(Backend::kernel(), Vaddr::new(va)).ok_or(StartError::NotMapped)
}

/// `cpu_start_secondary` and `mp_cpu_start`: starts the processor whose local APIC is `hwid` to run
/// `core`'s claim, and waits for it (`hal::cpu::start` checked the core and the memory, whose last
/// [`STACK_MIN`] bytes end 16 after `stack_top`, and holds the claim). `Ok(0)` once it is in the
/// landing. An error other than [`StartError::NoAnswer`] leaves nothing done.
pub(crate) fn start(
    _n: usize,
    hwid: u64,
    how: &StartMethod<'_>,
    core: &'static CpuCore,
    stack_top: usize,
) -> Result<i32, StartError> {
    let Some(page) = start_page().filter(|_| ipi::installed()) else {
        return Err(StartError::NoStartPage);
    };
    let root = u32::try_from(kernel_root().as_usize()).map_err(|_| StartError::NotMapped)?;
    if root == 0 {
        return Err(StartError::NotMapped);
    }
    let code = image_frame(ptr::from_ref(&hal_ap_start).addr())?;
    let data = image_frame(ptr::from_ref(&DATA).addr())?;
    if STATE
        .compare_exchange(IDLE, STARTING, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(StartError::Busy);
    }
    // The last step that may refuse: from here on a processor may be told of that memory.
    if prepare_ap(stack_top + 16 - AP_AREA, core).is_none() {
        STATE.store(IDLE, Ordering::Release);
        return Err(StartError::CoreInUse);
    }

    msr::keep_pat();
    let (code_at, data_at) = (page.as_usize(), page.as_usize() + PAGE_SIZE);
    DATA.fill(code_at as u32, root, core, stack_top);
    // The copies are read by another address, that of the direct map.
    fence(Ordering::SeqCst);
    Backend::copy_page(code, page);
    Backend::copy_page(data, Paddr::new(data_at));
    Backend::kenter(Vaddr::new(code_at), page, PROT_READ | PROT_EXEC);
    Backend::kenter(
        Vaddr::new(data_at),
        Paddr::new(data_at),
        PROT_READ | PROT_WRITE,
    );

    let to = Dest::One(hwid as u32);
    let stop = || {
        ipi::send(to, Command::Init);
        (how.delay)(10_000);
        ipi::send(to, Command::InitDeassert);
    };
    stop();
    (how.delay)(10_000);
    for _ in 0..2 {
        ipi::send(to, Command::Startup((code_at >> PAGE_SHIFT) as u8));
        (how.delay)(200);
    }
    let arrived = || STATE.load(Ordering::Acquire) == ARRIVED;
    for _ in 0..ANSWER_TURNS {
        if arrived() {
            break;
        }
        (how.delay)(10);
    }
    let gave_up = STATE
        .compare_exchange(STARTING, GIVEN_UP, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if gave_up {
        // It may be anywhere, or come yet: from here on it waits, whatever it was doing.
        stop();
    }

    Backend::kremove(Vaddr::new(code_at), Vsize::new(2 * PAGE_SIZE));
    Backend::zero_page(page);
    Backend::zero_page(Paddr::new(data_at));
    STATE.store(IDLE, Ordering::Release);
    if gave_up {
        Err(StartError::NoAnswer)
    } else {
        Ok(0)
    }
}

/// `cpu_spinup_finish`'s end: where `mptramp.S` jumps, on the claim's own stack (the module's docs).
extern "C" fn ap_landing(core_word: usize) -> ! {
    if !load_ap() {
        park()
    }
    let Some((core, main)) = landing(core_word) else {
        park()
    };
    // CPUID(1)'s answer has 8 bits of the APIC's number, as many as a command can name.
    let me = cpuid(1, 0).ebx >> 24;
    if !ptr::eq(curcpu(), core) || u64::from(me) != core.hwid() & 0xff {
        park()
    }
    msr::take_pat();
    if zone(Zone::ApLanding) {
        // An image made to stop here (`--boot-die d`): it answers nobody.
        park()
    }
    if STATE
        .compare_exchange(STARTING, ARRIVED, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        park()
    }
    main(core)
}

/// A processor with nothing to run: asleep for ever, its interrupts masked.
fn park() -> ! {
    loop {
        hlt();
    }
}

const _: () = {
    // The place of each far pointer and of `lgdt`'s operand: six bytes in a row.
    assert!(offset_of!(StartData, far32_sel) == offset_of!(StartData, far32) + 4);
    assert!(offset_of!(StartData, far64_sel) == offset_of!(StartData, far64) + 4);
    assert!(offset_of!(StartData, _rest) == DATA_USED && size_of::<StartData>() == PAGE_SIZE);
    // `gdt.rs`'s own table has the same kinds in its first places: `%ss` and `%ds` go from one to the
    // other as they are.
    assert!(GCODE_SEL == CODE32 && GDATA_SEL == DATA32);
};
/* </CODE> */

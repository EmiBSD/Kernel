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
//! amd64's devices in the kernel, arm64's twins by name (`kernel::dev::machine`). What a boot
//! does not reach yet is a `panic(9)` whose text names the step that writes it (`amd64 gap
//! N10.4.<k>: ...`; docs/ROADMAP.md, N10): acpi(4)'s machine half (`acpi_machdep`), PCI's host bridges
//! (`acpipci`), its configuration space and interrupts (`pci_machdep`), autoconfiguration (`autoconf`), bios(4) (`bios`), `bus_dma(9)` (`bus_dma`), the clock of `delay(9)` (`clock`), the device
//! switch (`conf`), the match of the BIOS's disks with the kernel's (`dkcsum`), the firmware's screen (`efifb`), the processors (`cpu`) and their sensors (`cpu_sensors`), the interrupts (`intr`, `i8259`, `ioapic`) and what one processor asks of another by one (`ipi`), the ISA's (`isa_machdep`), `config(8)`'s tables
//! (`ioconf`), mainbus(4), mm(4) (`mem`), nvram(4) (`nvram`), the battery clock (`rtc`), the time counter of the i8254 (`i8254_tc`) and the time stamp counter
//! (`tsc`). The device switch and mm(4) name nothing that only
//! this machine has, so the host compiles them too, for their tests.

pub mod acpi_firmware;
#[cfg(target_arch = "x86_64")]
pub mod acpi_machdep;
pub mod acpipci;
#[cfg(target_arch = "x86_64")]
pub mod autoconf;
#[cfg(target_arch = "x86_64")]
pub mod bios;
pub mod bus_dma;
pub mod cacheinfo;
pub mod clock;
pub mod conf;
#[cfg(target_arch = "x86_64")]
pub mod cpu;
pub mod cpu_sensors;
pub mod dkcsum;
pub mod efifb;
pub mod i82489reg;
pub mod i8254_tc;
pub mod i8259;
pub mod identcpu;
pub mod intr;
pub mod ioapic;
#[cfg(target_arch = "x86_64")]
pub mod ioconf;
pub mod ipi;
pub mod isa_machdep;
pub mod lapic;
#[cfg(target_arch = "x86_64")]
pub mod mainbus;
pub mod mem;
pub mod nvram;
pub mod nvramreg;
pub mod pci_machdep;
pub mod rtc;
pub mod specialreg;
pub mod tsc;
/* </CODE> */

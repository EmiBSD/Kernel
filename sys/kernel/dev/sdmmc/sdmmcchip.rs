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
 * Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>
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
//! `<dev/sdmmc/sdmmcchip.h>`: the interface between the SD/MMC bus (`sdmmc(4)`) and the host
//! controller drivers below it (`sdhc(4)`, ...): the chip's functions, the bus clock, signal
//! voltage and timing selectors, and the bus attach arguments.
//!
//! Upstream: sys/dev/sdmmc/sdmmcchip.h @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmcchip.rs@e8249449d905
//!
//! The functions the header declares (`sdmmc_needs_discover`, `sdmmc_card_intr`,
//! `sdmmc_delay`) live in `sdmmc.rs` and `sdmmc_io.rs`, the modules of the C files that
//! define them.
//!
//! ## Deviations
//! - `hibernate_init` is not written: HIBERNATE is not compiled (amd64 alone has it; N10
//!   writes it with `sdmmc_scsi_hibernate_io` and `sdmmc_mem_hibernate_write`).
//! - `saa.dmap` and `saa.cookies[]` are not written: only dwmmc(4), amlmmc(4) and bwfm(4)'s
//!   FDT side set them, and none is ported; the bus makes its own map, as the C does when the
//!   host gives none.
//! - The chip's functions answer `Result<(), Errno>` where the C answers 0 or an errno,
//!   `card_detect` a `bool`, `host_maxblklen` a `usize`.
//! - Bug 1806 (docs/OPENBSD_BUGS.md): sdhc(4) leaves `execute_tuning` NULL and
//!   `sdmmc_mem_execute_tuning` calls it without a test (unreachable with sdhc's
//!   capabilities today); here a chip without it answers `EINVAL`.
//!
//! ## Redesign
//! - `struct sdmmc_chip_functions` with its `sdmmc_chipset_handle_t` is the trait
//!   [`SdmmcChip`] (decision 46, U361): one method per entry, the handle `self`. The entries
//!   the C tests for NULL are default methods: `card_intr_mask` is tested
//!   (`sdmmc_intr_establish`, `_disestablish`, `sdmmc_card_intr`) and is
//!   [`SdmmcChip::has_card_intr`] with the two card interrupt methods; `execute_tuning`
//!   answers `EINVAL` by default (row 1806). The `sdmmc_chip_*` macros are the method calls.
//! - `struct sdmmcbus_attach_args` ([`SdmmcbusAttachArgs`]) hands the chip to the bus as a
//!   boxed trait object in a [`LoanSlot`], which `sdmmc_attach` takes (`saa_adapter`'s
//!   idiom); the bus owns it from then on. `max_seg`, `max_xfer` and `dma_boundary` are
//!   `usize`s. The bus's typed marker is [`Sdmmcbus`].

use alloc::boxed::Box;

use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;

use crate::dev::bus_dma::DmaRef;
use crate::dev::device::Bus;
use crate::dev::sdmmc::sdmmcvar::SdmmcCommand;

/* clock frequencies for sdmmc_chip_bus_clock() */
/// `SDMMC_SDCLK_OFF`.
pub const SDMMC_SDCLK_OFF: i32 = 0;
/// `SDMMC_SDCLK_400KHZ`.
pub const SDMMC_SDCLK_400KHZ: i32 = 400;
/// `SDMMC_SDCLK_25MHZ`.
pub const SDMMC_SDCLK_25MHZ: i32 = 25000;
/// `SDMMC_SDCLK_50MHZ`.
pub const SDMMC_SDCLK_50MHZ: i32 = 50000;

/* voltage levels for sdmmc_chip_signal_voltage() */
/// `SDMMC_SIGNAL_VOLTAGE_330`.
pub const SDMMC_SIGNAL_VOLTAGE_330: i32 = 0;
/// `SDMMC_SIGNAL_VOLTAGE_180`.
pub const SDMMC_SIGNAL_VOLTAGE_180: i32 = 1;

/// `SDMMC_TIMING_LEGACY`.
pub const SDMMC_TIMING_LEGACY: i32 = 0;
/// `SDMMC_TIMING_HIGHSPEED`.
pub const SDMMC_TIMING_HIGHSPEED: i32 = 1;
/// `SDMMC_TIMING_UHS_SDR50`.
pub const SDMMC_TIMING_UHS_SDR50: i32 = 2;
/// `SDMMC_TIMING_UHS_SDR104`.
pub const SDMMC_TIMING_UHS_SDR104: i32 = 3;
/// `SDMMC_TIMING_MMC_DDR52`.
pub const SDMMC_TIMING_MMC_DDR52: i32 = 4;
/// `SDMMC_TIMING_MMC_HS200`.
pub const SDMMC_TIMING_MMC_HS200: i32 = 5;

/// `SDMMC_MAX_FUNCTIONS`.
pub const SDMMC_MAX_FUNCTIONS: usize = 8;

/// `struct sdmmc_chip_functions` with its handle: what the bus asks of its host controller
/// (U361). Every method runs with the bus's lock held by the caller (`sc_lock`), except
/// `card_detect` (the discovery task's), the card interrupt pair (under the bus's interrupt
/// list) and `host_ocr`/`host_maxblklen` (constants of the host).
pub trait SdmmcChip: Send + Sync + 'static {
    /// `host_reset`: the controller reset.
    fn host_reset(&self) -> Result<(), Errno>;
    /// `host_ocr`: the voltages the host supplies (`MMC_OCR_*`, with `MMC_OCR_S18A` when it
    /// switches to 1.8 V signalling).
    fn host_ocr(&self) -> u32;
    /// `host_maxblklen`: the longest block the host moves.
    fn host_maxblklen(&self) -> usize;
    /// `card_detect`: a card is inserted.
    fn card_detect(&self) -> bool;
    /// `bus_power(ocr)`: the bus powered at the lowest voltage of `ocr` (0: off).
    fn bus_power(&self, ocr: u32) -> Result<(), Errno>;
    /// `bus_clock(freq, timing)`: the bus clock at `freq` kHz at most (`SDMMC_SDCLK_OFF`:
    /// stopped), with the timing `SDMMC_TIMING_*`.
    fn bus_clock(&self, freq: i32, timing: i32) -> Result<(), Errno>;
    /// `bus_width(width)`: 1, 4 or 8 data lines.
    fn bus_width(&self, width: i32) -> Result<(), Errno>;
    /// `exec_command(cmd)`: the command sent and its data moved; the result is
    /// `cmd.error` (the C's `void`, its `c_error`), the response `cmd.resp`.
    fn exec_command(&self, cmd: &mut SdmmcCommand<'_>);
    /// The C's `card_intr_mask != NULL`: the host passes a card's interrupt on.
    fn has_card_intr(&self) -> bool {
        false
    }
    /// `card_intr_mask(enable)`; called only when [`SdmmcChip::has_card_intr`].
    fn card_intr_mask(&self, _enable: bool) {}
    /// `card_intr_ack`; called only when [`SdmmcChip::has_card_intr`].
    fn card_intr_ack(&self) {}
    /// `signal_voltage(v)`: the signalling voltage `SDMMC_SIGNAL_VOLTAGE_*`.
    fn signal_voltage(&self, v: i32) -> Result<(), Errno>;
    /// `execute_tuning(timing)`: the sampling point tuned for `timing`; a host without it
    /// (the C's NULL, bug 1806) answers `EINVAL`.
    fn execute_tuning(&self, _timing: i32) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
}

/// `struct sdmmcbus_attach_args`: what a host controller tells `sdmmc` when it attaches one
/// (`config_found(&sc->sc_dev, &saa, NULL)`), as the typed aux.
pub struct SdmmcbusAttachArgs {
    /// `saa_busname`: the driver it is for (`"sdmmc"`).
    pub busname: &'static [u8],
    /// `sct` with `sch`: the host's functions, taken by `sdmmc_attach`.
    pub chip: LoanSlot<Option<Box<dyn SdmmcChip>>>,
    /// `dmat`: the host's DMA tag (`None` for a host without DMA).
    pub dmat: Option<DmaRef>,
    /// `flags`: the bus's first `SMF_*` flags.
    pub flags: i32,
    /// `caps`: `SMC_CAPS_*`.
    pub caps: u32,
    /// `max_seg`: the longest DMA segment (0: `MAXPHYS`).
    pub max_seg: usize,
    /// `max_xfer`: the most sectors a transfer moves (0: no limit but `minphys`).
    pub max_xfer: usize,
    /// `dma_boundary`: a power of two no DMA segment crosses (0: none).
    pub dma_boundary: usize,
}

/// The bus `sdmmc` attaches to (`sdmmcbus`, config(8)'s interface attribute of the hosts).
pub struct Sdmmcbus;

impl Bus for Sdmmcbus {
    type Args = SdmmcbusAttachArgs;
    const MISS: &'static str = "not a sdmmcbus_attach_args";
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::sdmmc::sdmmcvar::CmdData;
    use crate::reftest;

    /// A chip that has only the entries the C requires.
    struct Bare;

    impl SdmmcChip for Bare {
        fn host_reset(&self) -> Result<(), Errno> {
            Ok(())
        }
        fn host_ocr(&self) -> u32 {
            0
        }
        fn host_maxblklen(&self) -> usize {
            512
        }
        fn card_detect(&self) -> bool {
            false
        }
        fn bus_power(&self, _ocr: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn bus_clock(&self, _freq: i32, _timing: i32) -> Result<(), Errno> {
            Ok(())
        }
        fn bus_width(&self, _width: i32) -> Result<(), Errno> {
            Ok(())
        }
        fn exec_command(&self, cmd: &mut SdmmcCommand<'_>) {
            cmd.error = Some(Errno::ETIMEDOUT);
        }
        fn signal_voltage(&self, _v: i32) -> Result<(), Errno> {
            Ok(())
        }
    }

    #[test]
    fn a_chip_without_the_optional_entries_answers_as_their_null() {
        let chip: Box<dyn SdmmcChip> = Box::new(Bare);
        assert!(!chip.has_card_intr());
        chip.card_intr_mask(true);
        chip.card_intr_ack();
        // Bug 1806: the C would call through NULL.
        assert_eq!(
            chip.execute_tuning(SDMMC_TIMING_UHS_SDR104),
            Err(Errno::EINVAL)
        );
        let mut cmd = SdmmcCommand::new(0, 0, 0);
        chip.exec_command(&mut cmd);
        assert_eq!(cmd.error, Some(Errno::ETIMEDOUT));
        assert!(matches!(cmd.data, CmdData::None));
    }

    #[test]
    fn the_attach_arguments_lend_the_chip_once() {
        let saa = SdmmcbusAttachArgs {
            busname: b"sdmmc",
            chip: LoanSlot::new(Some(Box::new(Bare))),
            dmat: None,
            flags: 0,
            caps: 0,
            max_seg: 0,
            max_xfer: 0,
            dma_boundary: 0,
        };
        assert!(saa.chip.take().is_some());
        assert!(saa.chip.take().is_none());
    }

    #[test]
    #[ignore = "reads the C reference (just test-ref)"]
    fn defines_match_the_reference() {
        let defs = reftest::defines("sys/dev/sdmmc/sdmmcchip.h");
        let ours: &[(&str, i64)] = &[
            ("SDMMC_SDCLK_OFF", SDMMC_SDCLK_OFF.into()),
            ("SDMMC_SDCLK_400KHZ", SDMMC_SDCLK_400KHZ.into()),
            ("SDMMC_SDCLK_25MHZ", SDMMC_SDCLK_25MHZ.into()),
            ("SDMMC_SDCLK_50MHZ", SDMMC_SDCLK_50MHZ.into()),
            ("SDMMC_SIGNAL_VOLTAGE_330", SDMMC_SIGNAL_VOLTAGE_330.into()),
            ("SDMMC_SIGNAL_VOLTAGE_180", SDMMC_SIGNAL_VOLTAGE_180.into()),
            ("SDMMC_TIMING_LEGACY", SDMMC_TIMING_LEGACY.into()),
            ("SDMMC_TIMING_HIGHSPEED", SDMMC_TIMING_HIGHSPEED.into()),
            ("SDMMC_TIMING_UHS_SDR50", SDMMC_TIMING_UHS_SDR50.into()),
            ("SDMMC_TIMING_UHS_SDR104", SDMMC_TIMING_UHS_SDR104.into()),
            ("SDMMC_TIMING_MMC_DDR52", SDMMC_TIMING_MMC_DDR52.into()),
            ("SDMMC_TIMING_MMC_HS200", SDMMC_TIMING_MMC_HS200.into()),
            ("SDMMC_MAX_FUNCTIONS", SDMMC_MAX_FUNCTIONS as i64),
        ];
        for &(name, v) in ours {
            assert_eq!(reftest::int(&defs, name), Some(v), "{name}");
        }
    }
}
/* </TESTS> */

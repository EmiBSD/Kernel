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
 * Copyright (c) 1998, 1999 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The cards that puc(4) knows, and where their ports are.
//!
//! Upstream: sys/dev/pci/pucdata.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/pucdata.rs@e8249449d905
//!
//! ## Deviations
//! - None: the C's table, in its order, which counts: the first card that matches is the one. Six
//!   of its lines are never that one (OPENBSD_BUGS 2161).
//!
//! ## Redesign
//! - A card is a line, and its ports the ones it has. What the C's compiler would take and no card
//!   has (a seventeenth port, a register that is no base address) does not compile here.
//! - `puc_ndevs` is the table's own length.

use PortKind::{Com, ComMul4, ComMul8, ComMul10, ComMul128, ComXr17V35X, Lpt};

use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_3COM_GLOBALMODEM56, PCI_PRODUCT_3COM_MODEM56, PCI_PRODUCT_ASIX_AX99100,
    PCI_PRODUCT_AVLAB_LPPCI4S, PCI_PRODUCT_AVLAB_LPPCI4S_2, PCI_PRODUCT_AVLAB_PCI2S,
    PCI_PRODUCT_BRAINBOXES_IS200_BB16PCI958, PCI_PRODUCT_BROADCOM_SERIAL,
    PCI_PRODUCT_BROADCOM_SERIAL_2, PCI_PRODUCT_BROADCOM_SERIAL_GC, PCI_PRODUCT_DCI_APCI2,
    PCI_PRODUCT_DCI_APCI4, PCI_PRODUCT_DCI_APCI8, PCI_PRODUCT_DELL_DRAC_3_VUART,
    PCI_PRODUCT_DELL_DRAC_4_VUART, PCI_PRODUCT_DIGI_NEO4, PCI_PRODUCT_DIGI_NEO8,
    PCI_PRODUCT_DIGI_NEO8_PCIE, PCI_PRODUCT_EXAR_XR17C152, PCI_PRODUCT_EXAR_XR17C154,
    PCI_PRODUCT_EXAR_XR17C158, PCI_PRODUCT_EXAR_XR17V352, PCI_PRODUCT_EXAR_XR17V354,
    PCI_PRODUCT_IBM_4810_SCC, PCI_PRODUCT_INTEL_6SERIES_KT, PCI_PRODUCT_INTEL_7SERIES_KT,
    PCI_PRODUCT_INTEL_8SERIES_KT, PCI_PRODUCT_INTEL_8SERIES_LP_KT, PCI_PRODUCT_INTEL_9SERIES_KT,
    PCI_PRODUCT_INTEL_9SERIES_LP_KT, PCI_PRODUCT_INTEL_82G33_KT, PCI_PRODUCT_INTEL_82G965_KT,
    PCI_PRODUCT_INTEL_82GM45_KT, PCI_PRODUCT_INTEL_82GM965_KT, PCI_PRODUCT_INTEL_82GME965_KT,
    PCI_PRODUCT_INTEL_82Q33_KT, PCI_PRODUCT_INTEL_82Q35_KT, PCI_PRODUCT_INTEL_82Q45_KT,
    PCI_PRODUCT_INTEL_82Q965_KT, PCI_PRODUCT_INTEL_82X38_KT, PCI_PRODUCT_INTEL_100SERIES_KT,
    PCI_PRODUCT_INTEL_100SERIES_LP_KT, PCI_PRODUCT_INTEL_200SERIES_KT,
    PCI_PRODUCT_INTEL_300SERIES_KT, PCI_PRODUCT_INTEL_300SERIES_U_KT,
    PCI_PRODUCT_INTEL_400SERIES_KT, PCI_PRODUCT_INTEL_400SERIES_LP_KT,
    PCI_PRODUCT_INTEL_400SERIES_V_KT, PCI_PRODUCT_INTEL_495SERIES_LP_KT,
    PCI_PRODUCT_INTEL_500SERIES_KT, PCI_PRODUCT_INTEL_500SERIES_LP_KT,
    PCI_PRODUCT_INTEL_600SERIES_KT, PCI_PRODUCT_INTEL_600SERIES_LP_KT,
    PCI_PRODUCT_INTEL_700SERIES_KT, PCI_PRODUCT_INTEL_3400_KT, PCI_PRODUCT_INTEL_82946GZ_KT,
    PCI_PRODUCT_INTEL_ATOM_S1200_UART, PCI_PRODUCT_INTEL_C3000_HSUART,
    PCI_PRODUCT_INTEL_EG20T_SERIAL_1, PCI_PRODUCT_INTEL_EG20T_SERIAL_2,
    PCI_PRODUCT_INTEL_EG20T_SERIAL_3, PCI_PRODUCT_INTEL_EG20T_SERIAL_4, PCI_PRODUCT_INTEL_MODEM56,
    PCI_PRODUCT_INTEL_MTL_KT, PCI_PRODUCT_LAVA_650, PCI_PRODUCT_LAVA_IOFLEX_2S_0,
    PCI_PRODUCT_LAVA_IOFLEX_2S_1, PCI_PRODUCT_LAVA_LAVAPORT_0, PCI_PRODUCT_LAVA_LAVAPORT_2,
    PCI_PRODUCT_LAVA_OCTOPUS550_0, PCI_PRODUCT_LAVA_OCTOPUS550_1, PCI_PRODUCT_LAVA_QUATTRO_AB2,
    PCI_PRODUCT_LAVA_TWOSP_1P, PCI_PRODUCT_LAVA_TWOSP_2S, PCI_PRODUCT_LUCENT_VENUSMODEM,
    PCI_PRODUCT_MOLEX_VSCOM_PCI400L, PCI_PRODUCT_MOSCHIP_MCS9865, PCI_PRODUCT_MOXA_C104H,
    PCI_PRODUCT_MOXA_C168H, PCI_PRODUCT_MOXA_CP104EL, PCI_PRODUCT_MOXA_CP104JU,
    PCI_PRODUCT_MOXA_CP104UL, PCI_PRODUCT_MOXA_CP114, PCI_PRODUCT_MOXA_CP168U,
    PCI_PRODUCT_NEC_MARTH, PCI_PRODUCT_NEC_PKUG, PCI_PRODUCT_NETMOS_NM9805,
    PCI_PRODUCT_NETMOS_NM9820, PCI_PRODUCT_NETMOS_NM9835, PCI_PRODUCT_NETMOS_NM9845,
    PCI_PRODUCT_NETMOS_NM9865, PCI_PRODUCT_NETMOS_NM9900, PCI_PRODUCT_NETMOS_NM9901,
    PCI_PRODUCT_NETMOS_NM9922, PCI_PRODUCT_OXFORD_VSCOM_PCI010L, PCI_PRODUCT_OXFORD_VSCOM_PCI100H,
    PCI_PRODUCT_OXFORD_VSCOM_PCI100L, PCI_PRODUCT_OXFORD_VSCOM_PCI110L,
    PCI_PRODUCT_OXFORD_VSCOM_PCI200H, PCI_PRODUCT_OXFORD_VSCOM_PCI200HV2,
    PCI_PRODUCT_OXFORD_VSCOM_PCI200L, PCI_PRODUCT_OXFORD_VSCOM_PCI210L,
    PCI_PRODUCT_OXFORD_VSCOM_PCI800H_0, PCI_PRODUCT_OXFORD_VSCOM_PCI800H_1,
    PCI_PRODUCT_OXFORD_VSCOM_PCI800L, PCI_PRODUCT_OXFORD_VSCOM_PCIX10H,
    PCI_PRODUCT_OXFORD2_EXSYS_EX41092, PCI_PRODUCT_OXFORD2_EXSYS_EX41098,
    PCI_PRODUCT_OXFORD2_OX16PCI952, PCI_PRODUCT_OXFORD2_OX16PCI952P,
    PCI_PRODUCT_OXFORD2_OX16PCI954, PCI_PRODUCT_OXFORD2_OX16PCI954K,
    PCI_PRODUCT_OXFORD2_OX16PCI954P, PCI_PRODUCT_OXFORD2_OXCB950, PCI_PRODUCT_OXFORD2_OXMPCI954,
    PCI_PRODUCT_OXFORD2_OXPCIE952, PCI_PRODUCT_OXFORD2_OXPCIE952S,
    PCI_PRODUCT_OXFORD2_VSCOM_PCI011H, PCI_PRODUCT_PERLE_SPEED8_LE, PCI_PRODUCT_PLX_1076,
    PCI_PRODUCT_PLX_1077, PCI_PRODUCT_PLX_9016, PCI_PRODUCT_PLX_9050, PCI_PRODUCT_PLX_CRONYX_OMEGA,
    PCI_PRODUCT_REDHAT_SERIAL, PCI_PRODUCT_REDHAT_SERIAL2, PCI_PRODUCT_REDHAT_SERIAL4,
    PCI_PRODUCT_SIIG_1000, PCI_PRODUCT_SIIG_1001, PCI_PRODUCT_SIIG_1002, PCI_PRODUCT_SIIG_1010,
    PCI_PRODUCT_SIIG_1011, PCI_PRODUCT_SIIG_1012, PCI_PRODUCT_SIIG_1020, PCI_PRODUCT_SIIG_1021,
    PCI_PRODUCT_SIIG_1030, PCI_PRODUCT_SIIG_1031, PCI_PRODUCT_SIIG_1032, PCI_PRODUCT_SIIG_1034,
    PCI_PRODUCT_SIIG_1035, PCI_PRODUCT_SIIG_1036, PCI_PRODUCT_SIIG_1050, PCI_PRODUCT_SIIG_1051,
    PCI_PRODUCT_SIIG_1052, PCI_PRODUCT_SIIG_2000, PCI_PRODUCT_SIIG_2001, PCI_PRODUCT_SIIG_2002,
    PCI_PRODUCT_SIIG_2010, PCI_PRODUCT_SIIG_2011, PCI_PRODUCT_SIIG_2012, PCI_PRODUCT_SIIG_2020,
    PCI_PRODUCT_SIIG_2021, PCI_PRODUCT_SIIG_2030, PCI_PRODUCT_SIIG_2031, PCI_PRODUCT_SIIG_2032,
    PCI_PRODUCT_SIIG_2040, PCI_PRODUCT_SIIG_2041, PCI_PRODUCT_SIIG_2042, PCI_PRODUCT_SIIG_2050,
    PCI_PRODUCT_SIIG_2051, PCI_PRODUCT_SIIG_2052, PCI_PRODUCT_SIIG_2060, PCI_PRODUCT_SIIG_2061,
    PCI_PRODUCT_SIIG_2062, PCI_PRODUCT_SIIG_2081, PCI_PRODUCT_SIIG_2082, PCI_PRODUCT_SUNIX_40XX,
    PCI_PRODUCT_SUNIX_4018A, PCI_PRODUCT_SUNIX2_50XX, PCI_PRODUCT_SYBA_4S, PCI_PRODUCT_SYBA_4S2P,
    PCI_PRODUCT_TOPIC_5634PCV, PCI_PRODUCT_TXIC_TX382B, PCI_PRODUCT_USR_3CP5610,
    PCI_PRODUCT_WCH_CH352, PCI_PRODUCT_WCH2_CH351, PCI_PRODUCT_WCH2_CH382_1,
    PCI_PRODUCT_WCH2_CH382_2, PCI_PRODUCT_XIRCOM_CBEM56G, PCI_PRODUCT_XIRCOM_MODEM_56K,
    PCI_PRODUCT_XIRCOM_MODEM56, PCI_VENDOR_3COM, PCI_VENDOR_ASIX, PCI_VENDOR_AVLAB,
    PCI_VENDOR_BRAINBOXES, PCI_VENDOR_BROADCOM, PCI_VENDOR_DCI, PCI_VENDOR_DELL, PCI_VENDOR_DIGI,
    PCI_VENDOR_EXAR, PCI_VENDOR_IBM, PCI_VENDOR_INTEL, PCI_VENDOR_IODATA, PCI_VENDOR_LAVA,
    PCI_VENDOR_LUCENT, PCI_VENDOR_MOLEX, PCI_VENDOR_MOSCHIP, PCI_VENDOR_MOXA, PCI_VENDOR_NEC,
    PCI_VENDOR_NETMOS, PCI_VENDOR_OXFORD, PCI_VENDOR_OXFORD2, PCI_VENDOR_PERLE, PCI_VENDOR_PLX,
    PCI_VENDOR_REDHAT, PCI_VENDOR_SIIG, PCI_VENDOR_SUNIX, PCI_VENDOR_SUNIX2, PCI_VENDOR_SYBA,
    PCI_VENDOR_TOPIC, PCI_VENDOR_TXIC, PCI_VENDOR_USR, PCI_VENDOR_WCH, PCI_VENDOR_WCH2,
    PCI_VENDOR_XIRCOM,
};
use crate::dev::pci::pcireg::{PCI_MAPREG_START, PCI_VENDOR_MASK};
use crate::dev::pci::pucvar::{PUC_MAX_PORTS, PUC_NBARS, PortKind, PucDeviceDescription, PucPort};

/// A card of the table. Each identity is 16 bits of a register's.
const fn card(rval: [u32; 4], rmask: [u32; 4], ports: &'static [PucPort]) -> PucDeviceDescription {
    const fn low(v: [u32; 4]) -> [u16; 4] {
        assert!((v[0] | v[1] | v[2] | v[3]) <= PCI_VENDOR_MASK);
        [v[0] as u16, v[1] as u16, v[2] as u16, v[3] as u16]
    }
    assert!(!ports.is_empty() && ports.len() <= PUC_MAX_PORTS);
    PucDeviceDescription {
        rval: low(rval),
        rmask: low(rmask),
        ports,
    }
}

/// A port of a card, `offset` after the address in the register `bar`.
const fn port(kind: PortKind, bar: u8, offset: u16) -> PucPort {
    let nth = (bar as usize).wrapping_sub(PCI_MAPREG_START as usize);
    assert!(nth < 4 * PUC_NBARS && nth.is_multiple_of(4));
    PucPort { kind, bar, offset }
}

/// `puc_devs[]`.
#[rustfmt::skip] // a line per card, and one for each four of its ports
pub static PUC_DEVS: [PucDeviceDescription; 218] = [
    // 6 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_6SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 7 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_7SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 8 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_8SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 8 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_8SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 9 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_9SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 9 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_9SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 100 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_100SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 100 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_100SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 200 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_200SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 300 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_300SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 300 Series U KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_300SERIES_U_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 400 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_400SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 400 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_400SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 400 Series V KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_400SERIES_V_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 495 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_495SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 500 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_500SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 500 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_500SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 600 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_600SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 600 Series LP KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_600SERIES_LP_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 700 Series KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_700SERIES_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // MTL KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_MTL_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82946GZ KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82946GZ_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82Q965 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82Q965_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82G965 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82G965_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82Q35 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82Q35_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82G33 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82G33_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82Q33 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82Q33_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 82X38 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82X38_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // GM965 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82GM965_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // GME965 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82GME965_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // GM45 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82GM45_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Q45 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_82Q45_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // 3400 KT
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_3400_KT, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Intel EG20T
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_EG20T_SERIAL_1, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Intel EG20T
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_EG20T_SERIAL_2, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Intel EG20T
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_EG20T_SERIAL_3, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Intel EG20T
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_EG20T_SERIAL_4, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Atom S1200 UART
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_ATOM_S1200_UART, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Intel C3000 UART
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_C3000_HSUART, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // XXX no entry because I have no data:
    // XXX Dolphin Peripherals 4006 (single parallel)
    // Dolphin Peripherals 4014 (dual parallel port) card.  PLX 9050, with
    // a seemingly-lame EEPROM setup that puts the Dolphin IDs
    // into the subsystem fields, and claims that it's a
    // network/misc (0x02/0x80) device.
    // "Dolphin Peripherals 4014"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_9050, 0xd84d, 0x6810], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Lpt, 0x20, 0x0000), port(Lpt, 0x24, 0x0000),
    ]),
    // XXX no entry because I have no data:
    // XXX Dolphin Peripherals 4025 (single serial)
    // Dolphin Peripherals 4035 (dual serial port) card.  PLX 9050, with
    // a seemingly-lame EEPROM setup that puts the Dolphin IDs
    // into the subsystem fields, and claims that it's a
    // network/misc (0x02/0x80) device.
    // "Dolphin Peripherals 4035"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_9050, 0xd84d, 0x6808], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // XXX no entry because I have no data:
    // XXX Dolphin Peripherals 4078 (dual serial and single parallel)
    // Decision PCCOM PCI series. PLX 9052 with 1 or 2 16554 UARTS
    // Decision Computer Inc PCCOM 2 Port RS232/422/485: 2S
    // "Decision Computer Inc PCCOM 2 Port RS232/422/485",
    card([PCI_VENDOR_DCI, PCI_PRODUCT_DCI_APCI2, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x1c, 0x0000), port(Com, 0x1c, 0x0008),
    ]),
    // Decision Computer Inc PCCOM 4 Port RS232/422/485: 4S
    // "Decision Computer Inc PCCOM 4 Port RS232/422/485",
    card([PCI_VENDOR_DCI, PCI_PRODUCT_DCI_APCI4, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x1c, 0x0000), port(Com, 0x1c, 0x0008), port(Com, 0x1c, 0x0010), port(Com, 0x1c, 0x0018),
    ]),
    // Decision Computer Inc PCCOM 8 Port RS232/422/485: 8S
    // "Decision Computer Inc PCCOM 8 Port RS232/422/485",
    card([PCI_VENDOR_DCI, PCI_PRODUCT_DCI_APCI8, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x1c, 0x0000), port(Com, 0x1c, 0x0008), port(Com, 0x1c, 0x0010), port(Com, 0x1c, 0x0018),
        port(Com, 0x1c, 0x0020), port(Com, 0x1c, 0x0028), port(Com, 0x1c, 0x0030), port(Com, 0x1c, 0x0038),
    ]),
    // IBM SurePOS 300 Series (481033H) serial ports
    // "IBM SurePOS 300 Series (481033H) serial ports",
    card([PCI_VENDOR_IBM, PCI_PRODUCT_IBM_4810_SCC, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Boards.
    // SIIG provides documentation for their boards at:
    // <URL:http://www.siig.com/driver.htm>
    // Please excuse the weird ordering, it's the order they
    // use in their documentation.
    // SIIG "10x" family boards.
    // SIIG Cyber Serial PCI 16C550 (10x family): 1S
    // "SIIG Cyber Serial PCI 16C550 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1000, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000),
    ]),
    // SIIG Cyber Serial PCI 16C650 (10x family): 1S
    // "SIIG Cyber Serial PCI 16C650 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1001, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000),
    ]),
    // SIIG Cyber Serial PCI 16C850 (10x family): 1S
    // "SIIG Cyber Serial PCI 16C850 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1002, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C550 (10x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C550 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1010, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C650 (10x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C650 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1011, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C850 (10x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C850 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1012, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber Parallel PCI (10x family): 1P
    // "SIIG Cyber Parallel PCI (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1020, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x18, 0x0000),
    ]),
    // SIIG Cyber Parallel Dual PCI (10x family): 2P
    // "SIIG Cyber Parallel Dual PCI (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1021, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x18, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C550 (10x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C550 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1030, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C650 (10x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C650 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1031, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C850 (10x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C850 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1032, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C550 (10x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C550 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1034, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C650 (10x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C650 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1035, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C850 (10x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C850 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1036, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C550 (10x family): 4S
    // "SIIG Cyber 4S PCI 16C550 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1050, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Com, 0x20, 0x0000), port(Com, 0x24, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C650 (10x family): 4S
    // "SIIG Cyber 4S PCI 16C650 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1051, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Com, 0x20, 0x0000), port(Com, 0x24, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C850 (10x family): 4S
    // "SIIG Cyber 4S PCI 16C850 (10x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_1052, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Com, 0x20, 0x0000), port(Com, 0x24, 0x0000),
    ]),
    // SIIG "20x" family boards.
    // SIIG Cyber Parallel PCI (20x family): 1P
    // "SIIG Cyber Parallel PCI (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2020, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // SIIG Cyber Parallel Dual PCI (20x family): 2P
    // "SIIG Cyber Parallel Dual PCI (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2021, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SIIG Cyber 2P1S PCI 16C550 (20x family): 1S, 2P
    // "SIIG Cyber 2P1S PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2040, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 2P1S PCI 16C650 (20x family): 1S, 2P
    // "SIIG Cyber 2P1S PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2041, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 2P1S PCI 16C850 (20x family): 1S, 2P
    // "SIIG Cyber 2P1S PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2042, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // SIIG Cyber Serial PCI 16C550 (20x family): 1S
    // "SIIG Cyber Serial PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2000, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // SIIG Cyber Serial PCI 16C650 (20x family): 1S
    // "SIIG Cyber Serial PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2001, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // SIIG Cyber Serial PCI 16C850 (20x family): 1S
    // "SIIG Cyber Serial PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2002, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C550 (20x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2010, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C650 (20x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2011, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000),
    ]),
    // SIIG Cyber I/O PCI 16C850 (20x family): 1S, 1P
    // "SIIG Cyber I/O PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2012, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Lpt, 0x14, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C550 (20x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2030, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C650 (20x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2031, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // SIIG Cyber Serial Dual PCI 16C850 (20x family): 2S
    // "SIIG Cyber Serial Dual PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2032, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C550 (20x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2060, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C650 (20x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2061, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SIIG Cyber 2S1P PCI 16C850 (20x family): 2S, 1P
    // "SIIG Cyber 2S1P PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2062, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C550 (20x family): 4S
    // "SIIG Cyber 4S PCI 16C550 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2050, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C650 (20x family): 4S
    // "SIIG Cyber 4S PCI 16C650 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2051, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 4S PCI 16C850 (20x family): 4S
    // "SIIG Cyber 4S PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2052, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // SIIG Cyber 8S PCI 16C850 (20x family): 8S
    // "SIIG Cyber 8S PCI 16C850 (20x family)",
    card([PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2081, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
        port(Com, 0x20, 0x0000), port(Com, 0x20, 0x0008), port(Com, 0x20, 0x0010), port(Com, 0x20, 0x0018),
    ]),
    // SIIG Cyber 8S PCI 16C850 (20x family): 8S
    // "SIIG Cyber 8S PCI 16C850 (20x family)",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954, PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2082], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul10, 0x10, 0x0000), port(ComMul10, 0x10, 0x0008), port(ComMul10, 0x10, 0x0010), port(ComMul10, 0x10, 0x0018),
    ]),
    // OX16PCI954, first part of Serial Technologies Expander PCI-232-108
    // "OX16PCI954"
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954, PCI_VENDOR_OXFORD2, 0], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // Exsys EX-41092 (sold as SIIG JJ-E10011-S3)
    // "Exsys EX-41092",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_EXSYS_EX41092, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(ComMul10, 0x10, 0x0000),
    ]),
    // Exsys EX-41098, second part of Serial Technologies Expander PCI-232-108
    // "Exsys EX-41098",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_EXSYS_EX41098, PCI_VENDOR_OXFORD2, 0], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // Exsys EX-41098, second part of SIIG Cyber 8S PCI Card
    // "Exsys EX-41098",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_EXSYS_EX41098, PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2082], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul10, 0x10, 0x0000), port(ComMul10, 0x10, 0x0008), port(ComMul10, 0x10, 0x0010), port(ComMul10, 0x10, 0x0018),
    ]),
    // VScom PCI-400S, based on PLX 9050 Chip, 16k buffer
    // "VScom PCI-400S",
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_1077, 0x10b5, 0x1077], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // VScom PCI-800, as sold on http://www.swann.com.au/isp/titan.html.
    // Some PLX chip.  Note: This board has a software selectable(?)
    // clock multiplier which this driver doesn't support, so you'll
    // have to use an appropriately scaled baud rate when talking to
    // the card.
    // "VScom PCI-800",
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_1076, 0x10b5, 0x1076], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x18, 0x0000), port(Com, 0x18, 0x0008), port(Com, 0x18, 0x0010), port(Com, 0x18, 0x0018),
        port(Com, 0x18, 0x0020), port(Com, 0x18, 0x0028), port(Com, 0x18, 0x0030), port(Com, 0x18, 0x0038),
    ]),
    // VScom PCI 011H, 1 lpt.
    // "VScom PCI-011H",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_VSCOM_PCI011H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // VScom PCI x10H, 1 lpt.
    // is the lpt part of VScom 110H, 210H, 410H
    // "VScom PCI-x10H",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCIX10H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // VScom PCI 100H, little sister of 800H, 1 com.
    // also com part of VScom 110H
    // The one I have defaults to a frequency of 14.7456 MHz which is
    // jumper J1 set to 2-3.
    // "VScom PCI-100H",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI100H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000),
    ]),
    // VScom PCI 200H, little sister of 800H, 2 com.
    // also com part of VScom 210H
    // The one I have defaults to a frequency of 14.7456 MHz which is
    // jumper J1 set to 2-3.
    // "VScom PCI-200H",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI200H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008),
    ]),
    // VScom PCI 400H and 800H. Uses 4/8 16950 UART, behind a PCI chips
    // that offers 4 com port on PCI device 0 (both 400H and 800H)
    // and 4 on PCI device 1 (800H only). PCI device 0 has
    // device ID 3 and PCI device 1 device ID 4. Uses a 14.7456 MHz crystal
    // instead of the standard 1.8432MHz.
    // There's a version with a jumper for selecting the crystal frequency,
    // defaults to 8x as used here. The jumperless version uses 8x, too.
    // "VScom PCI-400H/800H",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI800H_0, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // "VScom PCI-400H/800H",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI800H_1, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // VScom PCI 200HV2, is 200H Version 2.
    // Sells as 200H
    // "VScom PCI-200HV2",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI200HV2, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x14, 0x0000),
    ]),
    // VScom PCI 010L
    // one lpt
    // untested
    // "VScom PCI-010L",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI010L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x1c, 0x0000),
    ]),
    // VScom PCI 100L
    // one com
    // The one I have defaults to a frequency of 14.7456 MHz which is
    // jumper J1 set to 2-3.
    // "VScom PCI-100L",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI100L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000),
    ]),
    // VScom PCI 110L
    // one com, one lpt
    // untested
    // "VScom PCI-110L",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI110L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // VScom PCI-200L has 2 x 16550 UARTS.
    // The board has a jumper which allows you to select a clock speed
    // of either 14.7456MHz or 1.8432MHz. By default it runs at
    // the fast speed.
    // "VScom PCI-200L with 2 x 16550 UARTS"
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI200L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x18, 0x0000),
    ]),
    // VScom PCI-210L
    // Has a jumper for frequency selection, defaults to 8x as used here
    // two com, one lpt
    // "VScom PCI-210L"
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI210L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x18, 0x0000), port(Lpt, 0x1c, 0x0000),
    ]),
    // VScom PCI 400L
    // Has a jumper for frequency selection, defaults to 8x as used here
    // This is equal to J1 in pos 2-3
    // VendorID mismatch with docs, should be 14d2 (oxford), is 10d2 (molex)
    // "VScom PCI-400L",
    card([PCI_VENDOR_MOLEX, PCI_PRODUCT_MOLEX_VSCOM_PCI400L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x20, 0x0000), port(ComMul8, 0x20, 0x0008),
    ]),
    // VScom PCI 800L
    // Has a jumper for frequency selection, defaults to 8x as used here
    // "VScom PCI-800L",
    card([PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI800L, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x20, 0x0000), port(ComMul8, 0x20, 0x0008),
        port(ComMul8, 0x20, 0x0010), port(ComMul8, 0x20, 0x0018), port(ComMul8, 0x20, 0x0020), port(ComMul8, 0x20, 0x0028),
    ]),
    // Exsys EX-41098
    // "Exsys EX-41098",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_EXSYS_EX41098, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x10, 0x0008), port(Com, 0x10, 0x0010), port(Com, 0x10, 0x0018),
    ]),
    // Boards with an Oxford Semiconductor chip.
    // Oxford Semiconductor provides documentation for their chip at:
    // <URL:http://www.plxtech.com/products/uart/>
    // As sold by Kouwell <URL:http://www.kouwell.com/>.
    // I/O Flex PCI I/O Card Model-223 with 4 serial and 1 parallel ports.
    // Exsys EX-1372 (uses Oxford OX16PCI952 and a 8x clock)
    // "Oxford Semiconductor OX16PCI952 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI952, PCI_VENDOR_OXFORD2, 0x0001], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x14, 0x0000),
    ]),
    // Oxford Semiconductor OX16PCI952 PCI `950 UARTs - 128 byte FIFOs
    // "Oxford Semiconductor OX16PCI952 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI952, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // Oxford Semiconductor OX16PCI952 PCI Parallel port
    // "Oxford Semiconductor OX16PCI952 Parallel port",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI952P, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // Oxford Semiconductor OXPCIE952 PCIE Parallel port
    // "Oxford Semiconductor OXPCIE952 PCIE Parallel port",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OXPCIE952, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // SIIG 2050 (uses Oxford 16PCI954 and a 10x clock)
    // "Oxford Semiconductor OX16PCI954 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954, PCI_VENDOR_SIIG, PCI_PRODUCT_SIIG_2050], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul10, 0x10, 0x0000), port(ComMul10, 0x10, 0x0008), port(ComMul10, 0x10, 0x0010), port(ComMul10, 0x10, 0x0018),
    ]),
    // I-O DATA RSA-PCI2 (uses Oxford 16PCI954 and a 8x clock)
    // "Oxford Semiconductor OX16PCI954 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954, PCI_VENDOR_IODATA, 0xc070], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008),
    ]),
    // Oxford Semiconductor OX16PCI954 PCI UARTs
    // "Oxford Semiconductor OX16PCI954 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x10, 0x0008), port(Com, 0x10, 0x0010), port(Com, 0x10, 0x0018),
    ]),
    // Commell MP-954GPS, GPS and 2 COM
    // "Oxford Semiconductor OX16mPCI954 UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OXMPCI954, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul4, 0x10, 0x0000), port(ComMul4, 0x10, 0x0008), port(ComMul4, 0x10, 0x0010),
    ]),
    // Oxford Semiconductor OX16PCI954K PCI UARTs
    // "Oxford Semiconductor OX16PCI954K UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954K, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // Oxford Semiconductor OX16PCI954 PCI Parallel port
    // "Oxford Semiconductor OX16PCI954 Parallel port",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954P, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // Oxford Semiconductor PCIE `950 UARTs - 128 byte FIFOs
    // "Oxford Semiconductor PCIE UARTs",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OXPCIE952S, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Brainboxes BB16PCI958.
    // Apparently based on an Oxford Semiconductor OX16PCI958 chip.
    // "Brainboxes BB16PCI958 UARTs",
    card([PCI_VENDOR_BRAINBOXES, PCI_PRODUCT_BRAINBOXES_IS200_BB16PCI958, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x18, 0x0008),
    ]),
    // NEC PK-UG-X001 K56flex PCI Modem card.
    // NEC MARTH bridge chip and Rockwell RCVDL56ACF/SP using.
    // "NEC PK-UG-X001 K56flex PCI Modem",
    card([PCI_VENDOR_NEC, PCI_PRODUCT_NEC_MARTH, 0x1033, 0x8014], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // NEC PK-UG-X008
    // "NEC PK-UG-X008",
    card([PCI_VENDOR_NEC, PCI_PRODUCT_NEC_PKUG, 0x1033, 0x8012], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Lava Computers 2SP-PCI (0x8000-0x8003)
    // "Lava Computers 2SP-PCI parallel port",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_TWOSP_1P, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // Lava Computers 2SP-PCI and Quattro-PCI serial ports
    // "Lava Computers dual serial port",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_TWOSP_2S, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // Lava Computers Quattro-PCI serial ports.
    // A second version of the Quattro-PCI with different PCI ids.
    // "Lava Computers Quattro-PCI 4-port serial",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_QUATTRO_AB2, 0, 0], [0xffff, 0xfffe, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // Lava Computers LavaPort-Dual and LavaPort-Quad 4*clock PCI
    // serial ports.
    // "Lava Computers high-speed port",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_LAVAPORT_0, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(ComMul4, 0x10, 0x0000), port(ComMul4, 0x14, 0x0000),
    ]),
    // Lava Computers LavaPort-single serial port.
    // "Lava Computers high-speed port",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_LAVAPORT_2, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(ComMul4, 0x10, 0x0000),
    ]),
    // Lava Computers LavaPort-650
    // "Lava Computers high-speed port",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_650, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(ComMul4, 0x10, 0x0000),
    ]),
    // Koutech IOFLEX-2S PCI Dual Port Serial, port 1
    // "Koutech IOFLEX-2S PCI Dual Port Serial, port 1",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_IOFLEX_2S_0, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Koutech IOFLEX-2S PCI Dual Port Serial, port 2
    // "Koutech IOFLEX-2S PCI Dual Port Serial, port 2",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_IOFLEX_2S_1, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Lava Computers Octopus-550 serial ports
    // "Lava Computers Octopus-550 8-port serial",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_OCTOPUS550_0, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // Lava Computers Octopus-550 serial ports
    // "Lava Computers Octopus-550 8-port serial",
    card([PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_OCTOPUS550_1, 0, 0], [0xffff, 0xfffc, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // US Robotics (3Com) PCI Modems
    // "US Robotics (3Com) 3CP5610 PCI 16550 Modem",
    card([PCI_VENDOR_USR, PCI_PRODUCT_USR_3CP5610, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // IBM 33L4618: AT&T/Lucent Venus Modem
    // "IBM 33L4618: AT&T/Lucent Venus Modem",
    // "Actiontec 56K PCI Master"
    card([PCI_VENDOR_LUCENT, PCI_PRODUCT_LUCENT_VENUSMODEM, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0008),
    ]),
    // Topic/SmartLink 5634PCV SurfRider
    // "Topic/SmartLink 5634PCV SurfRider"
    card([PCI_VENDOR_TOPIC, PCI_PRODUCT_TOPIC_5634PCV, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // SD-LAB PCI I/O Card 4S
    // "Syba Tech Ltd. PCI-4S"
    card([PCI_VENDOR_SYBA, PCI_PRODUCT_SYBA_4S, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x03e8), port(Com, 0x10, 0x02e8), port(Com, 0x10, 0x03f8), port(Com, 0x10, 0x02f8),
    ]),
    // SD-LAB PCI I/O Card 4S2P
    // "Syba Tech Ltd. PCI-4S2P-550-ECP"
    card([PCI_VENDOR_SYBA, PCI_PRODUCT_SYBA_4S2P, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x02e8), port(Com, 0x10, 0x02f8), port(Lpt, 0x10, 0x0000), port(Com, 0x10, 0x03e8),
        port(Com, 0x10, 0x03f8), port(Lpt, 0x10, 0x0000),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 4S RS232/422/485
    // "Moxa Technologies, Industio CP-114"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_CP114, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 4S RS232/422/485
    // "Moxa Technologies, SmartIO C104H/PCI"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_C104H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 4S RS232
    // "Moxa Technologies, SmartIO CP104UL/PCI"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_CP104UL, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 4S RS232
    // "Moxa Technologies, SmartIO CP104JU/PCI"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_CP104JU, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 4S RS232
    // "Moxa Technologies, SmartIO CP104EL/PCI"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_CP104EL, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 8S RS232
    // "Moxa Technologies, Industio C168H"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_C168H, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
        port(ComMul8, 0x18, 0x0020), port(ComMul8, 0x18, 0x0028), port(ComMul8, 0x18, 0x0030), port(ComMul8, 0x18, 0x0038),
    ]),
    // Moxa Technologies Co., Ltd. PCI I/O Card 8S RS232
    // "Moxa Technologies, CP-168U"
    card([PCI_VENDOR_MOXA, PCI_PRODUCT_MOXA_CP168U, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x18, 0x0008), port(ComMul8, 0x18, 0x0010), port(ComMul8, 0x18, 0x0018),
        port(ComMul8, 0x18, 0x0020), port(ComMul8, 0x18, 0x0028), port(ComMul8, 0x18, 0x0030), port(ComMul8, 0x18, 0x0038),
    ]),
    // NetMos 1P PCI: 1P
    // "NetMos NM9805 1284 Printer Port"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9805, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // NetMos 1S PCI 16C650 : 1S
    // "NetMos NM9835 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9835, 0x1000, 0x0001], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // NetMos 2S1P PCI 16C650 : 2S, 1P
    // "NetMos NM9835 Dual UART and 1284 Printer port"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9835, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // NetMos 4S PCI 16C650 : 4S, 0P
    // "NetMos NM9845 Quad UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9845, 0x1000, 0x0004], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // NetMos 4S1P PCI 16C650 : 4S, 1P
    // "NetMos NM9845 Quad UART and 1284 Printer port"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9845, 0x1000, 0x0014], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
        port(Lpt, 0x20, 0x0000),
    ]),
    // NetMos 6S PCI 16C650 : 6S, 0P
    // "NetMos NM9845 6 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9845, 0x1000, 0x0006], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
        port(Com, 0x20, 0x0000), port(Com, 0x24, 0x0000),
    ]),
    // NetMos 2S PCI 16C650 : 2S
    // "NetMos NM9845 Dual UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9845, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // NetMos 6S PCI 16C650 : 6S
    // Shows up as three PCI devices, two with a single serial
    // port and one with four serial ports (on a special ISA
    // extender chip).
    // "NetMos NM9865 6 UART: 1 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9865, 0xa000, 0x1000], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "NetMos NM9865 6 UART: 4 UART ISA"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9865, 0xa000, 0x3004], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // NetMos PCIe Peripheral Controller :UART part
    // "NetMos NM9900 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9900, 0xa000, 0x1000], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // NetMos PCIe Peripheral Controller :UART part
    // "NetMos NM9901 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9901, 0xa000, 0x1000], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // NetMos PCIe Peripheral Controller :parallel part
    // "NetMos NM9901 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9901, 0xa000, 0x2000], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // NetMos NM9922: 2S
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9922, 0xa000, 0x1000], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // Perle Speed8 LE.
    // Based on an Oxford Semiconductor OX16PCI954 chip, using the
    // 8-bit pass-through Local Bus function to hook up 4
    // additional UARTs.
    // OX16PCI954 internal UARTs
    card([PCI_VENDOR_PERLE, PCI_PRODUCT_PERLE_SPEED8_LE, PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OX16PCI954], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // OX16PCI954 8-bit pass-through Local Bus
    card([PCI_VENDOR_PERLE, PCI_PRODUCT_PERLE_SPEED8_LE, PCI_VENDOR_OXFORD2, 0x9511], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // Sunix 4018A : 2-port parallel
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_4018A, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Lpt, 0x10, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SUNIX 40XX series of serial/parallel combo cards.
    // Tested with 4055A and 4065A.
    // SUNIX 400X 1P
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4000], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(Lpt, 0x10, 0x0000),
    ]),
    // SUNIX 401X 2P
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4010], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(Lpt, 0x10, 0x0000), port(Lpt, 0x18, 0x0000),
    ]),
    // SUNIX 402X 1S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4020], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000),
    ]),
    // SUNIX 403X 2S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4030], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008),
    ]),
    // SUNIX 4036 2S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x0002], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008),
    ]),
    // SUNIX 405X 4S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4050], [0xffff, 0xffff, 0xffff, 0xe0f0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Com, 0x14, 0x0000), port(Com, 0x14, 0x0008),
    ]),
    // SUNIX 406X 8S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x5066], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Com, 0x14, 0x0000), port(Com, 0x14, 0x0008),
        port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000), port(Com, 0x20, 0x0000), port(Com, 0x24, 0x0000),
    ]),
    // SUNIX 406X 8S
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4060], [0xffff, 0xffff, 0xffff, 0xe0f0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x14, 0x0008),
        port(ComMul8, 0x18, 0x0000), port(ComMul8, 0x1c, 0x0000), port(ComMul8, 0x20, 0x0000), port(ComMul8, 0x24, 0x0000),
    ]),
    // SUNIX 407X 2S/1P
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4070], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Lpt, 0x18, 0x0000),
    ]),
    // SUNIX 408X 2S/2P
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4080], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Lpt, 0x18, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SUNIX 409X 4S/2P
    card([PCI_VENDOR_SUNIX, PCI_PRODUCT_SUNIX_40XX, 0x1409, 0x4090], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Com, 0x14, 0x0000), port(Com, 0x14, 0x0008),
        port(Lpt, 0x18, 0x0000), port(Lpt, 0x20, 0x0000),
    ]),
    // SUNIX 50XX series of serial/parallel combo cards.
    // Tested with 5066A.
    // SUNIX 5008 1P
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0100], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(Lpt, 0x14, 0x0000),
    ]),
    // SUNIX 5016 16S
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0010], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x14, 0x0008), port(ComMul8, 0x14, 0x0010), port(ComMul8, 0x14, 0x0018),
        port(ComMul8, 0x14, 0x0020), port(ComMul8, 0x14, 0x0028), port(ComMul8, 0x14, 0x0030), port(ComMul8, 0x14, 0x0038),
        port(ComMul8, 0x14, 0x0040), port(ComMul8, 0x14, 0x0048), port(ComMul8, 0x14, 0x0050), port(ComMul8, 0x14, 0x0058),
    ]),
    // SUNIX 5027 1S
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0001], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000),
    ]),
    // SUNIX 5037 2S
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0002], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008),
    ]),
    // SUNIX 5056 4S
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0004], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
    ]),
    // SUNIX 5066 8S
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0008], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
        port(ComMul8, 0x14, 0x0000), port(ComMul8, 0x14, 0x0008), port(ComMul8, 0x14, 0x0010), port(ComMul8, 0x14, 0x0018),
    ]),
    // SUNIX 5069 1S / 1P
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0101], [0xffff, 0xffff, 0xffff, 0xeff0], &[
        port(ComMul8, 0x10, 0x0000), port(Lpt, 0x14, 0x0000),
    ]),
    // SUNIX 5079 2S / 1P
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0102], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(Lpt, 0x14, 0x0000),
    ]),
    // SUNIX 5099 4S / 1P
    card([PCI_VENDOR_SUNIX2, PCI_PRODUCT_SUNIX2_50XX, 0x1fd4, 0x0104], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0008), port(ComMul8, 0x10, 0x0010), port(ComMul8, 0x10, 0x0018),
        port(Lpt, 0x14, 0x0000),
    ]),
    // Boca Research Turbo Serial 654 (4 serial port) card.
    // Appears to be the same as Chase Research PLC PCI-FAST4 card,
    // same as Perle PCI-FAST4 Multi-Port serial card
    // "Boca Turbo Serial 654 - IOP654"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_9050, 0x12e0, 0x0031], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul4, 0x18, 0x0000), port(ComMul4, 0x18, 0x0008), port(ComMul4, 0x18, 0x0010), port(ComMul4, 0x18, 0x0018),
    ]),
    // Boca Research Turbo Serial 658 (8 serial port) card.
    // Appears to be the same as Chase Research PLC PCI-FAST8 card
    // same as Perle PCI-FAST8 Multi-Port serial card
    // "Boca Turbo Serial 658 - IOP658"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_9050, 0x12e0, 0x0021], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul4, 0x18, 0x0000), port(ComMul4, 0x18, 0x0008), port(ComMul4, 0x18, 0x0010), port(ComMul4, 0x18, 0x0018),
        port(ComMul4, 0x18, 0x0020), port(ComMul4, 0x18, 0x0028), port(ComMul4, 0x18, 0x0030), port(ComMul4, 0x18, 0x0038),
    ]),
    // Cronyx Engineering Ltd. Omega-PCI (8 serial port) card.
    // "Cronyx Omega-PCI"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_CRONYX_OMEGA, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x18, 0x0000), port(Com, 0x18, 0x0008), port(Com, 0x18, 0x0010), port(Com, 0x18, 0x0018),
        port(Com, 0x18, 0x0020), port(Com, 0x18, 0x0028), port(Com, 0x18, 0x0030), port(Com, 0x18, 0x0038),
    ]),
    // PLX 9016 8 port serial card. (i.e. Syba)
    // "PLX 9016 - Syba"
    card([PCI_VENDOR_PLX, PCI_PRODUCT_PLX_9016, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul4, 0x10, 0x0000), port(ComMul4, 0x10, 0x0008), port(ComMul4, 0x10, 0x0010), port(ComMul4, 0x10, 0x0018),
        port(ComMul4, 0x10, 0x0020), port(ComMul4, 0x10, 0x0028), port(ComMul4, 0x10, 0x0030), port(ComMul4, 0x10, 0x0038),
    ]),
    // Avlab Technology, Inc. Low Profile PCI 4 Serial: 4S
    // "Avlab Low Profile PCI 4 Serial"
    card([PCI_VENDOR_AVLAB, PCI_PRODUCT_AVLAB_LPPCI4S_2, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // Avlab Technology, Inc. Low Profile PCI 4 Serial: 4S
    // "Avlab Low Profile PCI 4 Serial"
    card([PCI_VENDOR_AVLAB, PCI_PRODUCT_AVLAB_LPPCI4S, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // Avlab Technology, Inc. PCI 2 Serial: 2S
    // "Avlab PCI 2 Serial"
    card([PCI_VENDOR_AVLAB, PCI_PRODUCT_AVLAB_PCI2S, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // Digi International Digi Neo 4 Serial
    card([PCI_VENDOR_DIGI, PCI_PRODUCT_DIGI_NEO4, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
    ]),
    // Digi International Digi Neo 8 Serial
    card([PCI_VENDOR_DIGI, PCI_PRODUCT_DIGI_NEO8, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
        port(ComMul8, 0x10, 0x0800), port(ComMul8, 0x10, 0x0a00), port(ComMul8, 0x10, 0x0c00), port(ComMul8, 0x10, 0x0e00),
    ]),
    // Digi International Digi Neo 8 PCIe Serial
    card([PCI_VENDOR_DIGI, PCI_PRODUCT_DIGI_NEO8_PCIE, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
        port(ComMul8, 0x10, 0x0800), port(ComMul8, 0x10, 0x0a00), port(ComMul8, 0x10, 0x0c00), port(ComMul8, 0x10, 0x0e00),
    ]),
    // Multi-Tech ISI5634PCI/4 4-port modem board.
    // Has a 4-channel Exar XR17C154 UART, but with bogus product ID in its
    // config EEPROM.
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17C158, 0x2205, 0x2003], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
    ]),
    // EXAR XR17C152 Dual UART
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17C152, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200),
    ]),
    // Exar XR17C154 Quad UART
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17C154, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
    ]),
    // Exar XR17C158 Eight Channel UART
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17C158, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul8, 0x10, 0x0000), port(ComMul8, 0x10, 0x0200), port(ComMul8, 0x10, 0x0400), port(ComMul8, 0x10, 0x0600),
        port(ComMul8, 0x10, 0x0800), port(ComMul8, 0x10, 0x0a00), port(ComMul8, 0x10, 0x0c00), port(ComMul8, 0x10, 0x0e00),
    ]),
    // Exar XR17V352 Dual UART
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17V352, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComXr17V35X, 0x10, 0x0000), port(ComXr17V35X, 0x10, 0x0400),
    ]),
    // Exar XR17V354 Quad UART
    card([PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17V354, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComXr17V35X, 0x10, 0x0000), port(ComXr17V35X, 0x10, 0x0400), port(ComXr17V35X, 0x10, 0x0800), port(ComXr17V35X, 0x10, 0x0C00),
    ]),
    // Dell DRAC 3 Virtual UART
    card([PCI_VENDOR_DELL, PCI_PRODUCT_DELL_DRAC_3_VUART, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul128, 0x14, 0x0000),
    ]),
    // Dell DRAC 4 Virtual UART
    card([PCI_VENDOR_DELL, PCI_PRODUCT_DELL_DRAC_4_VUART, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(ComMul128, 0x14, 0x0000),
    ]),
    // Cardbus devices which can potentially show up because of
    // Expresscard adapters
    // XXX Keep this list synchronized with cardbus/com_cardbus.c
    // "",
    card([PCI_VENDOR_3COM, PCI_PRODUCT_3COM_GLOBALMODEM56, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_3COM, PCI_PRODUCT_3COM_MODEM56, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_BROADCOM, PCI_PRODUCT_BROADCOM_SERIAL, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_BROADCOM, PCI_PRODUCT_BROADCOM_SERIAL_2, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_BROADCOM, PCI_PRODUCT_BROADCOM_SERIAL_GC, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_INTEL, PCI_PRODUCT_INTEL_MODEM56, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "",
    card([PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_OXCB950, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "Xircom Cardbus 56K Modem",
    card([PCI_VENDOR_XIRCOM, PCI_PRODUCT_XIRCOM_MODEM_56K, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "Xircom CBEM56G Modem",
    card([PCI_VENDOR_XIRCOM, PCI_PRODUCT_XIRCOM_CBEM56G, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "Xircom 56k Modem",
    card([PCI_VENDOR_XIRCOM, PCI_PRODUCT_XIRCOM_MODEM56, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "WinChipHead CH351 (2S)",
    card([PCI_VENDOR_WCH2, PCI_PRODUCT_WCH2_CH351, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // "WinChipHead CH352",
    card([PCI_VENDOR_WCH, PCI_PRODUCT_WCH_CH352, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // "WinChipHead CH382 (2S)",
    card([PCI_VENDOR_WCH2, PCI_PRODUCT_WCH2_CH382_1, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x00c0), port(Com, 0x10, 0x00c8),
    ]),
    // "WinChipHead CH382 (2S1P)",
    card([PCI_VENDOR_WCH2, PCI_PRODUCT_WCH2_CH382_2, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x00c0), port(Com, 0x10, 0x00c8),
    ]),
    // "TXIC TX382B (2S)",
    card([PCI_VENDOR_TXIC, PCI_PRODUCT_TXIC_TX382B, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // "ASIX AX99100",
    card([PCI_VENDOR_ASIX, PCI_PRODUCT_ASIX_AX99100, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "NetMos NM9820 UART"
    card([PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9820, 0, 0], [0xffff, 0xffff, 0, 0], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "MosChip MCS9865 Quad Serial Port"
    card([PCI_VENDOR_MOSCHIP, PCI_PRODUCT_MOSCHIP_MCS9865, 0x1000, 0x4], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000), port(Com, 0x18, 0x0000), port(Com, 0x1c, 0x0000),
    ]),
    // "MosChip MCS9865 Dual Serial Port"
    card([PCI_VENDOR_MOSCHIP, PCI_PRODUCT_MOSCHIP_MCS9865, 0x1000, 0x2], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000), port(Com, 0x14, 0x0000),
    ]),
    // "MosChip MCS9865 Single Serial Port"
    card([PCI_VENDOR_MOSCHIP, PCI_PRODUCT_MOSCHIP_MCS9865, 0x1000, 0x1], [0xffff, 0xffff, 0xffff, 0xffff], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "Redhat QEMU PCI Serial"
    card([PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000),
    ]),
    // "Redhat QEMU PCI Serial 2x"
    card([PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL2, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000), port(Com, 0x10, 0x0008),
    ]),
    // "Redhat QEMU PCI Serial 4x"
    card([PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL4, 0x0000, 0x0000], [0xffff, 0xffff, 0x0000, 0x0000], &[
        port(Com, 0x10, 0x0000), port(Com, 0x10, 0x0008), port(Com, 0x10, 0x0010), port(Com, 0x10, 0x0018),
    ]),
];
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn the_last_cards_are_qemus() {
        // pci-serial, pci-serial-2x and pci-serial-4x: what the smokes boot with.
        for (d, n) in PUC_DEVS[215..].iter().zip([1u16, 2, 4]) {
            assert_eq!(d.rval[0], 0x1b36);
            let ports: Vec<PucPort> = (0..n).map(|i| port(Com, 0x10, 8 * i)).collect();
            assert_eq!(d.ports, ports);
        }
        assert_eq!(
            PUC_DEVS[215..].iter().map(|d| d.rval[1]).sum::<u16>(),
            2 + 3 + 4
        );
    }

    #[test]
    fn a_line_is_reached_by_its_own_card() {
        // OPENBSD_BUGS 2161: (the line, the one that its card gets).
        let others: Vec<(usize, usize)> = PUC_DEVS
            .iter()
            .enumerate()
            .filter_map(|(n, d)| Some((n, PUC_DEVS.iter().position(|o| o.is(d.rval))?)))
            .filter(|(n, first)| n != first)
            .collect();
        let lava = [(122, 123), (126, 125), (128, 127)];
        let sunix = [(174, 168), (175, 168), (176, 168)];
        assert_eq!(others, [lava, sunix].concat());
    }

    /// `text` without its comments and its preprocessor's lines.
    fn code(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, comment)) = rest.split_once("/*") {
            out.push_str(before);
            rest = comment.split_once("*/").expect("the comment's end").1;
        }
        out.push_str(rest);
        out.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect()
    }

    /// What is between the brace that `text` starts with and the one that closes it, and what comes
    /// after.
    fn braces(text: &str) -> (&str, &str) {
        let mut depth = 0;
        for (i, c) in text.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                assert_eq!(&text[..1], "{");
                return (&text[1..i], &text[i + 1..]);
            }
        }
        panic!("no end");
    }

    /// The braced items of a list.
    fn items(mut text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        while let Some(i) = text.find('{') {
            assert!(
                text[..i].trim_matches([' ', '\t', ',']).is_empty(),
                "{text}"
            );
            let (item, rest) = braces(&text[i..]);
            out.push(item);
            text = rest;
        }
        assert!(text.trim_matches([' ', '\t', ',']).is_empty(), "{text}");
        out
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn every_card_is_the_cs() {
        let file = crate::reftest::openbsd_src().join("sys/dev/pci/pucdata.c");
        let text = code(&std::fs::read_to_string(file).expect("pucdata.c"));
        let (_, table) = text.split_once("puc_devs[] = ").expect("the table");
        let (table, rest) = braces(table);
        assert_eq!(rest, ";int puc_ndevs = nitems(puc_devs);");

        let ids = crate::reftest::defines("sys/dev/pci/pcidevs.h");
        let number = |v: &str| {
            let v = v.trim();
            crate::reftest::parse_int(v)
                .or_else(|| crate::reftest::int(&ids, v))
                .unwrap_or_else(|| panic!("{v}"))
        };
        let fields = |v: &str| -> Vec<String> {
            let v = v.trim().trim_end_matches(',');
            v.split(',').map(|f| f.trim().into()).collect()
        };
        let four = |v: &str| -> [u16; 4] {
            let v: Vec<u16> = fields(v)
                .iter()
                .map(|f| u16::try_from(number(f)).expect("16 bits"))
                .collect();
            v.try_into().expect("four of them")
        };
        let kind = |v: &str| match v {
            "PUC_PORT_LPT" => Lpt,
            "PUC_PORT_COM" => Com,
            "PUC_PORT_COM_MUL4" => ComMul4,
            "PUC_PORT_COM_MUL8" => ComMul8,
            "PUC_PORT_COM_MUL10" => ComMul10,
            "PUC_PORT_COM_MUL128" => ComMul128,
            "PUC_PORT_COM_XR17V35X" => ComXr17V35X,
            _ => panic!("{v}"),
        };

        let cards = items(table);
        assert_eq!(cards.len(), PUC_DEVS.len());
        for (n, (theirs, ours)) in cards.iter().zip(&PUC_DEVS).enumerate() {
            let [rval, rmask, ports] = items(theirs)[..] else {
                panic!("card {n}: {theirs}");
            };
            assert_eq!(four(rval), ours.rval, "card {n}");
            assert_eq!(four(rmask), ours.rmask, "card {n}");
            let ports: Vec<PucPort> = items(ports)
                .iter()
                .map(|p| {
                    let p = fields(p);
                    assert_eq!(p.len(), 3);
                    PucPort {
                        kind: kind(&p[0]),
                        bar: u8::try_from(number(&p[1])).expect("a register"),
                        offset: u16::try_from(number(&p[2])).expect("an offset"),
                    }
                })
                .collect();
            assert_eq!(ports, ours.ports, "card {n}");
        }
        // 566 of them, so nothing was passed over.
        assert_eq!(PUC_DEVS.iter().map(|d| d.ports.len()).sum::<usize>(), 566);
        assert_eq!(text.matches("PUC_PORT_").count(), 566);
    }
}
/* </TESTS> */

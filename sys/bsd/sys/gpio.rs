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
 * Copyright (c) 2004 Alexander Yurchenko <grange@openbsd.org>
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
//! `<sys/gpio.h>`: the gpio(4) device's pin flags and `ioctl(2)` interface.
//!
//! Upstream: sys/sys/gpio.h @ 3ce1f3f79392
//!
//! The constants and the structures are `sysdefs::dev::gpio`'s, re-exported under LZ's path
//! for `bsd`'s gpio(4) (N7.12b).

pub use sysdefs::dev::gpio::{
    GPIO_PIN_HIGH, GPIO_PIN_INOUT, GPIO_PIN_INPUT, GPIO_PIN_INVIN, GPIO_PIN_INVOUT, GPIO_PIN_LOW,
    GPIO_PIN_OPENDRAIN, GPIO_PIN_OUTPUT, GPIO_PIN_PULLDOWN, GPIO_PIN_PULLUP, GPIO_PIN_PUSHPULL,
    GPIO_PIN_SET, GPIO_PIN_TRISTATE, GPIO_PIN_USER, GPIOATTACH, GPIODETACH, GPIOINFO,
    GPIOPINMAXNAME, GPIOPINREAD, GPIOPINSET, GPIOPINTOGGLE, GPIOPINUNSET, GPIOPINWRITE, GpioAttach,
    GpioInfo, GpioPinOp, GpioPinSet,
};
/* </CODE> */

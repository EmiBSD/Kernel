# EmiBSD's own test program (see limits.c): an OpenBSD-style Makefile that
# tools/xtask/src/userland.rs evaluates like those of the reference tree.
# `just smoke-limits` runs it as root on the ramdisk.

PROG=	limits
BINDIR=	/usr/bin
LDSTATIC=	-static
NOMAN=	yes

.include <bsd.prog.mk>

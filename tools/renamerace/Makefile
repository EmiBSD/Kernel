# EmiBSD's own test program (see renamerace.c): an OpenBSD-style Makefile that
# tools/xtask/src/userland.rs evaluates like those of the reference tree.
# `just smoke-rename` runs it on tmpfs and on an ffs on vnd(4).

PROG=	renamerace
BINDIR=	/usr/bin
LDSTATIC=	-static
NOMAN=	yes

.include <bsd.prog.mk>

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
 * mmapstress: the vnode pager under two CPUs.
 *
 * EmiBSD's own test program, not OpenBSD code. A file of NPAGES pages is
 * mapped MAP_SHARED by a process and, after fork(2), by its child: the
 * parent dirties every page and msync(2)s the range with MS_SYNC (the
 * vnode pager's cluster write: a multi-page pager window, the object's lock
 * let go across VOP_WRITE) while the child madvise(2)s the same range
 * MADV_DONTNEED in a loop and reads it back (uvn_flush's PGO_DEACTIVATE:
 * pmap_page_protect(PROT_NONE) on pages the pager may hold busy in its
 * window, then faults). Each round both check their resident set size
 * (kinfo_proc's p_vm_rssize, what ps(1) prints) is not negative. At the end
 * the mapping and the file read back with read(2) must hold the last
 * round's pattern.
 *
 * usage: mmapstress file [rounds]
 *        mmapstress vnlock dir [rounds]
 * prints "mmapstress: ok <file> rounds=N" or "mmapstress: FAILED ..."
 * and exits 0 or 1.
 *
 * The vnlock form has two processes copy between two files of dir, crossed:
 * one read(2)s v1 into its mapping of v2 while the other read(2)s v2 into
 * its mapping of v1, the mappings' pages thrown away before each round so
 * that every copy faults on the other file (docs/OPENBSD_BUGS.md, rows 1004
 * and 1028); the same with write(2) and with appends, whose sizes must come
 * out exact; then the read against rename(v1, v2); then msync(2) against
 * ftruncate(2) of one file (row 1050). Two more processes keep the CPUs
 * busy, so that a copy is preempted in the middle. A kernel that waits for
 * a vnode with another one locked hangs here, for ever: the program then
 * prints nothing more and cannot be killed.
 * prints "mmapstress: vnlock ok" at the end.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NPAGES	16
#define WORDS	4		/* words written per page and round */

static long pagesz;

/* The pattern of word w of page p in round r. */
static uint32_t
pattern(int r, int p, int w)
{
	return (uint32_t)r * 0x10001u + (uint32_t)p * 0x101u + (uint32_t)w;
}

/* The offset in words of word w of a page. */
static size_t
wordoff(int w)
{
	return (size_t)w * (pagesz / sizeof(uint32_t) / WORDS);
}

/* The resident set size of process pid, in pages, or -1 if unknown. */
static int
rss_of(pid_t pid, long *rss)
{
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid,
	    sizeof(struct kinfo_proc), 1 };

	if (sysctl(mib, 6, &kp, &len, NULL, 0) == -1 || len != sizeof(kp))
		return -1;
	*rss = kp.p_vm_rssize;
	return 0;
}

/* Checks pid's rss; returns 1 when it is negative. */
static int
rss_negative(pid_t pid, const char *who)
{
	long rss;

	if (rss_of(pid, &rss) == 0 && rss < 0) {
		printf("mmapstress: FAILED %s rss %ld\n", who, rss);
		fflush(stdout);
		return 1;
	}
	return 0;
}

/*
 * The vnlock form.
 */
#define VPAGES	64		/* pages of each file */
#define APAGES	8		/* pages of one append */

static size_t vlen;

static void
vfail(const char *what)
{
	printf("mmapstress: FAILED vnlock %s: %s\n", what, strerror(errno));
	fflush(stdout);
	_exit(1);
}

/* Creates path, npages pages of the byte c. */
static int
vcreate(const char *path, int npages, int c)
{
	char *buf;
	int fd, p;

	if ((buf = malloc(pagesz)) == NULL)
		vfail("malloc");
	memset(buf, c, pagesz);
	if ((fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644)) == -1)
		vfail("open");
	for (p = 0; p < npages; p++)
		if (write(fd, buf, pagesz) != pagesz)
			vfail("write");
	free(buf);
	return fd;
}

static char *
vmap(int fd, size_t len)
{
	char *m;

	m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED)
		vfail("mmap");
	return m;
}

/* Every byte is one of the two that the files were made of. */
static void
vcheck(const char *m, size_t len, const char *what)
{
	size_t i;

	errno = 0;
	for (i = 0; i < len; i++)
		if (m[i] != 'A' && m[i] != 'B')
			vfail(what);
}

/* One side of the crossed copies: fd, and the mapping of the other file. */
static void
vcross(const char *path, int fd, char *m, int rounds)
{
	struct stat sb;
	size_t alen = (size_t)pagesz * APAGES;
	off_t size = vlen;
	int afd, r;

	for (r = 0; r < rounds; r++) {
		if (msync(m, vlen, MS_INVALIDATE) == -1)
			vfail("msync");
		if (pread(fd, m, vlen, 0) != (ssize_t)vlen)
			vfail("pread");
	}
	for (r = 0; r < rounds; r++) {
		if (msync(m, vlen, MS_INVALIDATE) == -1)
			vfail("msync");
		if (pwrite(fd, m, vlen, 0) != (ssize_t)vlen)
			vfail("pwrite");
	}
	if ((afd = open(path, O_WRONLY | O_APPEND)) == -1)
		vfail("open to append");
	for (r = 0; r < rounds; r++) {
		if (msync(m, vlen, MS_INVALIDATE) == -1)
			vfail("msync");
		if (write(afd, m, alen) != (ssize_t)alen)
			vfail("append");
		size += alen;
		if (fstat(afd, &sb) == -1)
			vfail("fstat");
		errno = 0;
		if (sb.st_size != size)
			vfail("size after an append");
		if (r % 8 == 7) {
			size = vlen;
			if (ftruncate(afd, size) == -1)
				vfail("ftruncate");
		}
	}
	close(afd);
}

/* read(v1, mapping of v2) against rename(v1, v2). */
static void
vrename(const char *p1, const char *p2)
{
	char *m;
	pid_t pid;
	int fd1, fd2, r, status;

	fd1 = vcreate(p1, APAGES, 'A');
	fd2 = vcreate(p2, APAGES, 'B');
	m = vmap(fd2, pagesz * APAGES);
	if ((pid = fork()) == -1)
		vfail("fork");
	if (pid == 0) {
		for (r = 0; r < 20; r++) {
			if (msync(m, pagesz * APAGES, MS_INVALIDATE) == -1)
				vfail("msync");
			if (pread(fd1, m, pagesz * APAGES, 0) !=
			    (ssize_t)(pagesz * APAGES))
				vfail("pread");
		}
		_exit(0);
	}
	if (rename(p1, p2) == -1)
		vfail("rename");
	if (waitpid(pid, &status, 0) == -1 || status != 0)
		vfail("reader");
	vcheck(m, pagesz * APAGES, "mapping of a renamed file");
	munmap(m, pagesz * APAGES);
	close(fd1);
	close(fd2);
}

static sigjmp_buf vbus;

static void
vsigbus(int sig)
{
	siglongjmp(vbus, 1);
}

/* msync(MS_SYNC) by a child of a file that this process cuts and extends. */
static void
vtruncate(const char *path, int rounds)
{
	volatile int r;
	char *m, c;
	pid_t pid;
	int fd, p, status;

	fd = vcreate(path, VPAGES, 'A');
	m = vmap(fd, vlen);
	if ((pid = fork()) == -1)
		vfail("fork");
	if (pid == 0) {
		signal(SIGBUS, vsigbus);
		signal(SIGSEGV, vsigbus);
		for (r = 0; r < rounds; r++) {
			/* The pages past the new end are a signal to touch. */
			if (sigsetjmp(vbus, 1) == 0)
				for (p = 0; p < VPAGES; p++)
					m[p * pagesz] = r % 2 ? 'A' : 'B';
			(void)msync(m, vlen, MS_SYNC);
		}
		_exit(0);
	}
	for (r = 0; r < rounds; r++)
		if (ftruncate(fd, vlen / 2) == -1 || ftruncate(fd, vlen) == -1)
			vfail("ftruncate");
	if (waitpid(pid, &status, 0) == -1 || status != 0)
		vfail("msync against ftruncate");
	/* What was never cut has the last round's byte, in the file too. */
	errno = 0;
	for (p = 0; p < VPAGES / 2; p++)
		if (pread(fd, &c, 1, (off_t)p * pagesz) != 1 ||
		    c != (rounds % 2 ? 'B' : 'A') || m[p * pagesz] != c)
			vfail("page after msync");
	munmap(m, vlen);
	close(fd);
}

static int
vnlock(const char *dir, int rounds)
{
	char p1[PATH_MAX], p2[PATH_MAX];
	char *m1, *m2;
	pid_t hog[2], pid;
	int fd1, fd2, i, status;

	vlen = (size_t)pagesz * VPAGES;
	snprintf(p1, sizeof(p1), "%s/v1", dir);
	snprintf(p2, sizeof(p2), "%s/v2", dir);
	for (i = 0; i < 2; i++) {
		if ((hog[i] = fork()) == -1)
			vfail("fork");
		if (hog[i] == 0)
			for (;;)
				(void)getppid();
	}

	fd1 = vcreate(p1, VPAGES, 'A');
	fd2 = vcreate(p2, VPAGES, 'B');
	m1 = vmap(fd1, vlen);
	m2 = vmap(fd2, vlen);
	if ((pid = fork()) == -1)
		vfail("fork");
	if (pid == 0) {
		vcross(p2, fd2, m1, rounds);
		_exit(0);
	}
	vcross(p1, fd1, m2, rounds);
	if (waitpid(pid, &status, 0) == -1 || status != 0)
		vfail("the other side");
	vcheck(m1, vlen, "bytes of v1");
	vcheck(m2, vlen, "bytes of v2");
	munmap(m1, vlen);
	munmap(m2, vlen);
	close(fd1);
	close(fd2);

	for (i = 0; i < rounds / 10; i++)
		vrename(p1, p2);
	vtruncate(p2, rounds);

	for (i = 0; i < 2; i++) {
		kill(hog[i], SIGKILL);
		(void)waitpid(hog[i], &status, 0);
	}
	unlink(p1);
	unlink(p2);
	printf("mmapstress: vnlock ok\n");
	return 0;
}

int
main(int argc, char *argv[])
{
	volatile int *done;
	uint32_t *m;
	char *buf;
	size_t len;
	pid_t child;
	int fd, r, p, w, rounds, status, bad = 0;

	if ((argc == 3 || argc == 4) && strcmp(argv[1], "vnlock") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return vnlock(argv[2], argc == 4 ? atoi(argv[3]) : 200);
	}
	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: mmapstress file [rounds]\n"
		    "       mmapstress vnlock dir [rounds]\n");
		return 2;
	}
	rounds = argc == 3 ? atoi(argv[2]) : 200;
	pagesz = sysconf(_SC_PAGESIZE);
	len = (size_t)pagesz * NPAGES;

	if ((fd = open(argv[1], O_RDWR | O_CREAT | O_TRUNC, 0644)) == -1)
		err(1, "open %s", argv[1]);
	if (ftruncate(fd, (off_t)len) == -1)
		err(1, "ftruncate");
	m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED)
		err(1, "mmap");
	done = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	if (done == MAP_FAILED)
		err(1, "mmap anon");
	*done = 0;

	switch ((child = fork())) {
	case -1:
		err(1, "fork");
	case 0:
		/* Deactivate and fault the pages back while the parent syncs. */
		for (r = 0; !*done; r++) {
			volatile uint32_t sum = 0;

			if (madvise(m, len, MADV_DONTNEED) == -1)
				err(1, "madvise");
			for (p = 0; p < NPAGES; p++)
				sum += m[p * (pagesz / sizeof(uint32_t))];
			(void)sum;
			if (rss_negative(getpid(), "child"))
				_exit(1);
		}
		_exit(0);
	}

	for (r = 1; r <= rounds && !bad; r++) {
		for (p = 0; p < NPAGES; p++)
			for (w = 0; w < WORDS; w++)
				m[p * (pagesz / sizeof(uint32_t)) + wordoff(w)] =
				    pattern(r, p, w);
		if (msync(m, len, MS_SYNC) == -1) {
			printf("mmapstress: FAILED msync round %d: %s\n", r,
			    strerror(errno));
			bad = 1;
		}
		bad |= rss_negative(getpid(), "parent");
		bad |= rss_negative(child, "child");
	}
	*done = 1;
	if (waitpid(child, &status, 0) == -1)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("mmapstress: FAILED child status %#x\n", status);
		bad = 1;
	}
	rounds = r - 1;

	/* The mapping, then the file, hold the last round's pattern. */
	for (p = 0; p < NPAGES && !bad; p++)
		for (w = 0; w < WORDS; w++)
			if (m[p * (pagesz / sizeof(uint32_t)) + wordoff(w)] !=
			    pattern(rounds, p, w)) {
				printf("mmapstress: FAILED mapping page %d "
				    "word %d\n", p, w);
				bad = 1;
				break;
			}
	if (munmap(m, len) == -1)
		err(1, "munmap");
	if ((buf = malloc(len)) == NULL)
		err(1, "malloc");
	if (pread(fd, buf, len, 0) != (ssize_t)len)
		err(1, "pread");
	for (p = 0; p < NPAGES && !bad; p++)
		for (w = 0; w < WORDS; w++) {
			uint32_t v;

			memcpy(&v, buf + (size_t)p * pagesz +
			    wordoff(w) * sizeof(uint32_t), sizeof(v));
			if (v != pattern(rounds, p, w)) {
				printf("mmapstress: FAILED file page %d "
				    "word %d\n", p, w);
				bad = 1;
				break;
			}
		}
	close(fd);

	if (bad)
		return 1;
	printf("mmapstress: ok %s rounds=%d\n", argv[1], rounds);
	return 0;
}

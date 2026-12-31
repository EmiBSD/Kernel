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
 *        mmapstress limits file
 *        mmapstress forks
 *        mmapstress memhog dir
 *        mmapstress full dir
 *        mmapstress leave dir
 *        mmapstress flush file
 *        mmapstress update file mountpoint
 * prints "mmapstress: ok <file> rounds=N" or "mmapstress: FAILED ..."
 * and exits 0 or 1.
 *
 * The limits form asks mmap(2), mprotect(2) and setrlimit(2) for more than
 * the soft RLIMIT_DATA and RLIMIT_MEMLOCK it was started with allow, by the
 * ways around them (reservations opened later, shared PROT_NONE mappings,
 * touched memory closed, files closed, mlockall(MCL_FUTURE)): each must be
 * ENOMEM. Start it with small ones: ulimit -d 65536; ulimit -l 4096.
 *
 * The forks form shares memory with a sibling, has minherit(2) give the
 * children of three forks a copy of it, and has everybody write: the parent
 * and the sibling go on seeing each other's writes, and each child sees the
 * memory as it was at its fork. Then again with the memory locked by the
 * parent, and by the sibling.
 *
 * The vnlock form has two processes copy between two files of dir, crossed:
 * one read(2)s v1 into its mapping of v2 while the other read(2)s v2 into
 * its mapping of v1, the mappings' pages thrown away before each round so
 * that every copy faults on the other file (OPENBSD_BUGS, rows 1004
 * and 1028); the same with write(2) and with appends, whose sizes must come
 * out exact; then the read against rename(v1, v2); then msync(2) against
 * ftruncate(2) of one file (row 1050). Two more processes keep the CPUs
 * busy, so that a copy is preempted in the middle, and a third keeps v3
 * locked, for a copy to wait there with its own file locked. A kernel that waits for
 * a vnode with another one locked hangs here, for ever: the program then
 * prints nothing more and cannot be killed.  It prints how many of the
 * copies met, which takes the kernel a second or two each to undo and ends
 * their part after three, and "mmapstress: vnlock ok" at the end.
 *
 * The memhog form fills the memory with pages of files, which only the page
 * daemon can take back (OPENBSD_BUGS, rows 1081 to 1083).  First with clean
 * ones: a sparse file larger than the memory, mapped and read page by page.
 * Then with dirty ones: anonymous memory, private and shared, is taken until
 * little is left; a mapped file larger than that is written page by page,
 * while a child write(2)s from that mapping to another file, so that it waits
 * for memory with a file locked; and both the mapping and the file must hold
 * what was written.  Give the machine little memory: it reads all of it.
 * A kernel that cannot take the pages back hangs, or panics.
 *
 * The full form fills the file system of dir and then writes to mapped files
 * there is no room for.  First to a small one: msync(2) must answer EIO each
 * time, the mapping must keep what was written, and once there is room msync
 * must succeed and the file hold it (OPENBSD_BUGS, row 1065).  Then to
 * a sparse one larger than the memory: the process must get a SIGBUS, and
 * msync's EIO, while there is still memory for others (row 1086).  Give the
 * machine little memory, as for memhog.
 *
 * The leave form has a process write to a mapped file of dir and exit, with
 * no msync(2) and no munmap(2), and needs the memory at once: it reads the
 * pages of a sparse file, as many as were free and those of the first file.
 * First with a file of less than the free memory, whose pages the exit has to
 * write; then with one of more, which the page daemon writes too, while the
 * process does.  The file must hold what was written.  A kernel that leaves
 * dirty pages behind with nobody to map them, and whose page daemon then
 * waits for itself, hangs (OPENBSD_BUGS, row 1095, which says why
 * none does).  Give the machine little memory here too.
 *
 * The flush form writes to four pages of a mapped file under an RLIMIT_FSIZE
 * of one: msync(2) must answer EIO, and munmap(2) keep what msync could not
 * write, with no SIGXFSZ, in a file as long as it was (OPENBSD_BUGS,
 * row 1098).  Then msync(2) of a range with a hole must be ENOMEM (row 1092).
 *
 * The update form maps the file, of the file system mounted read-write at
 * mountpoint, to write it, and closes it (row 1281).  "mount -ur" must be
 * refused as it is for an open file; by force it must be done, with what was
 * stored in the file, and the next store a SIGBUS.  Read-write again,
 * "mount -ur" must be accepted once the mapping is gone, with the file mapped
 * by a descriptor open only for reading, and privately to be written.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <uvm/uvmexp.h>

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

#define VMET	3		/* copies that met, to end a part */
#define VEVERY	5		/* rounds from one stop at v3 to the next */

enum { VREAD, VWRITE, VAPPEND, VPARTS };
static const char *vparts[VPARTS] = { "read", "write", "append" };

static size_t vlen;
static char *vstop;		/* a page of v3 */

/* What the two sides share: the rounds each has begun, the copies that met. */
static struct vshared {
	volatile int	begun[2];
	volatile int	met;
} *vsh;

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

/*
 * One side of the crossed copies: the file path, and the mapping of the other
 * one.  The two begin each round together, so that nobody waits for a file
 * before it has its own, and one round in VEVERY each copies first a page of
 * v3, a file that is nearly always locked: it waits there with its own file
 * locked, and then so does the other side.  They end after so many rounds or
 * once VMET of the copies have met.  A copy that took over half a second is
 * taken for one: the two sides waited for each other until the kernel had one
 * let go of its file.
 */
static void
vcross(const char *path, char *m, int part, int rounds, int side)
{
	struct timespec t, now;
	struct iovec iov[2];
	struct stat sb;
	size_t len = part == VAPPEND ? (size_t)pagesz * APAGES : vlen;
	off_t size = vlen;
	ssize_t n;
	int fd, r;

	if ((fd = open(path, O_RDWR | (part == VAPPEND ? O_APPEND : 0))) == -1)
		vfail("open");
	for (r = 0; r < rounds; r++) {
		if (msync(m, vlen, MS_INVALIDATE) == -1 ||
		    msync(vstop, pagesz, MS_INVALIDATE) == -1)
			vfail("msync");
		iov[0].iov_base = r % VEVERY == 0 ? vstop : m;
		iov[0].iov_len = pagesz;
		iov[1].iov_base = m + pagesz;
		iov[1].iov_len = len - pagesz;
		vsh->begun[side] = r + 1;
		while (vsh->begun[!side] < r + 1)
			sched_yield();
		if (vsh->met >= VMET) {
			/* The other side may have looked just before. */
			vsh->begun[side] = INT_MAX;
			break;
		}

		clock_gettime(CLOCK_MONOTONIC, &t);
		switch (part) {
		case VREAD:
			n = preadv(fd, iov, 2, 0);
			break;
		case VWRITE:
			n = pwritev(fd, iov, 2, 0);
			break;
		default:
			n = writev(fd, iov, 2);
			break;
		}
		if (n != (ssize_t)len)
			vfail(vparts[part]);
		clock_gettime(CLOCK_MONOTONIC, &now);
		if ((now.tv_sec - t.tv_sec) * 1000 +
		    (now.tv_nsec - t.tv_nsec) / 1000000 > 500)
			__sync_fetch_and_add(&vsh->met, 1);

		if (part != VAPPEND)
			continue;
		size += len;
		if (fstat(fd, &sb) == -1)
			vfail("fstat");
		errno = 0;
		if (sb.st_size != size)
			vfail("size after an append");
		if (r % 8 == 7) {
			size = vlen;
			if (ftruncate(fd, size) == -1)
				vfail("ftruncate");
		}
	}
	close(fd);
}

/* Both sides of a part of the crossed copies, on two new files. */
static void
vpart(const char *p1, const char *p2, int part, int rounds)
{
	char *m1, *m2;
	pid_t pid;
	int fd1, fd2, status;

	memset(vsh, 0, sizeof(*vsh));
	fd1 = vcreate(p1, VPAGES, 'A');
	fd2 = vcreate(p2, VPAGES, 'B');
	m1 = vmap(fd1, vlen);
	m2 = vmap(fd2, vlen);
	if ((pid = fork()) == -1)
		vfail("fork");
	if (pid == 0) {
		vcross(p2, m1, part, rounds, 1);
		_exit(0);
	}
	vcross(p1, m2, part, rounds, 0);
	if (waitpid(pid, &status, 0) == -1 || status != 0)
		vfail("the other side");
	/*
	 * Also after a write that let go of its file and was made again: the
	 * other side may have copied the file in between.
	 */
	vcheck(m1, vlen, "bytes of v1");
	vcheck(m2, vlen, "bytes of v2");
	printf("mmapstress: vnlock %s: %d copies met\n", vparts[part],
	    vsh->met);
	fflush(stdout);
	munmap(m1, vlen);
	munmap(m2, vlen);
	close(fd1);
	close(fd2);
	unlink(p1);
	unlink(p2);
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
	char p1[PATH_MAX], p2[PATH_MAX], p3[PATH_MAX], *buf;
	pid_t hog[3];
	int fd3, i, status;

	vlen = (size_t)pagesz * VPAGES;
	vsh = mmap(NULL, pagesz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED,
	    -1, 0);
	if (vsh == MAP_FAILED)
		vfail("mmap");
	snprintf(p1, sizeof(p1), "%s/v1", dir);
	snprintf(p2, sizeof(p2), "%s/v2", dir);
	snprintf(p3, sizeof(p3), "%s/v3", dir);
	fd3 = vcreate(p3, VPAGES, 'A');
	vstop = vmap(fd3, pagesz);
	for (i = 0; i < 3; i++) {
		if ((hog[i] = fork()) == -1)
			vfail("fork");
		if (hog[i] != 0)
			continue;
		if (i < 2)
			for (;;)
				(void)getppid();
		/* v3 locked for as long as a synchronous write takes. */
		if ((buf = malloc(vlen)) == NULL ||
		    fcntl(fd3, F_SETFL, O_SYNC) == -1)
			vfail("v3");
		memset(buf, 'A', vlen);
		while (pwrite(fd3, buf, vlen, 0) == (ssize_t)vlen)
			continue;
		vfail("v3");
	}

	for (i = 0; i < VPARTS; i++)
		vpart(p1, p2, i, rounds);
	for (i = 0; i < rounds / 10; i++)
		vrename(p1, p2);
	vtruncate(p2, rounds);

	for (i = 0; i < 3; i++) {
		kill(hog[i], SIGKILL);
		(void)waitpid(hog[i], &status, 0);
	}
	unlink(p1);
	unlink(p2);
	unlink(p3);
	printf("mmapstress: vnlock ok\n");
	return 0;
}

/* Reports a step of the limits or forks mode that did not go as it must. */
static void
failed(const char *what)
{
	printf("mmapstress: FAILED at %s: %s\n", what, strerror(errno));
	exit(1);
}

/* A mapping that must succeed. */
static char *
must_map(const char *what, size_t len, int prot, int flags, int fd)
{
	char *p = mmap(NULL, len, prot, flags, fd, 0);

	if (p == MAP_FAILED)
		failed(what);
	return p;
}

/* An anonymous mapping that must be ENOMEM. */
static void
no_map(const char *what, size_t len, int prot, int flags)
{
	errno = 0;
	if (mmap(NULL, len, prot, flags | MAP_ANON, -1, 0) != MAP_FAILED ||
	    errno != ENOMEM)
		failed(what);
}

/* An mprotect(2) to read and write that must be ENOMEM. */
static void
no_open(const char *what, char *p, size_t len)
{
	errno = 0;
	if (mprotect(p, len, PROT_READ | PROT_WRITE) != -1 || errno != ENOMEM)
		failed(what);
}

static void
must(const char *what, int error)
{
	if (error == -1)
		failed(what);
}

/* The system's wired pages. */
static int
wired(void)
{
	struct uvmexp u;
	size_t len = sizeof(u);
	int mib[2] = { CTL_VM, VM_UVMEXP };

	must("sysctl vm.uvmexp", sysctl(mib, 2, &u, &len, NULL, 0));
	return u.wired;
}

#define FLEN	(1024 * 1024)
#define RW	(PROT_READ | PROT_WRITE)

/* The ways around RLIMIT_DATA (OPENBSD_BUGS, row 1007). */
static void
data_limits(size_t data, int fd)
{
	char *p, *q;
	size_t i;
	pid_t pid;
	int status;

	/* A private reservation is free of charge, and opens up to the limit. */
	p = must_map("reserve", 4 * data, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1);
	no_open("open all", p, 4 * data);
	must("open half", mprotect(p, data / 2, RW));
	no_open("open more", p + data / 2, data);

	/* Touched memory that is closed is still held. */
	for (i = 0; i < data / 2; i += pagesz)
		p[i] = 1;
	must("close", mprotect(p, data / 2, PROT_NONE));
	no_map("map beside closed", data * 3 / 4, RW, MAP_PRIVATE);

	/* A file was never counted: closing it gives no room. */
	for (i = 0; i < data / 2; i += FLEN) {
		q = must_map("file", FLEN, PROT_READ, MAP_SHARED, fd);
		must("close file", mprotect(q, FLEN, PROT_NONE));
		must("unmap file", munmap(q, FLEN));
	}
	no_map("map beside files", data * 3 / 4, RW, MAP_PRIVATE);
	must("unmap", munmap(p, 4 * data));

	/* A shared mapping holds its memory's map whatever its protection. */
	p = must_map("shared", data / 2, PROT_NONE, MAP_SHARED | MAP_ANON, -1);
	no_map("shared again", data / 2, PROT_NONE, MAP_SHARED);
	must("unmap shared", munmap(p, data / 2));
	p = must_map("room back", data * 3 / 4, RW, MAP_PRIVATE | MAP_ANON, -1);
	must("unmap room", munmap(p, data * 3 / 4));

	/* A reservation shared across a fork is held; opening it asks too. */
	p = must_map("reserve to share", 4 * data, PROT_NONE,
	    MAP_PRIVATE | MAP_ANON, -1);
	must("minherit", minherit(p, 4 * data, MAP_INHERIT_SHARE));
	pid = fork();
	must("fork", pid);
	if (pid == 0)
		_exit(0);
	must("waitpid", waitpid(pid, &status, 0));
	no_open("open shared by a fork", p, 4 * data);
	no_open("open a page of it", p, pagesz);
	must("unmap reserve", munmap(p, 4 * data));
}

/* The ways around RLIMIT_MEMLOCK (rows 1006, 1035 and 1036). */
static void
lock_limits(size_t lock, int fd)
{
	struct rlimit rl, now, zero;
	char *p;
	size_t i;
	int before;

	/* A locked file that is closed leaves no page wired behind. */
	before = wired();
	p = must_map("lock file", FLEN, RW, MAP_SHARED, fd);
	must("mlock", mlock(p, FLEN));
	must("close locked", mprotect(p, FLEN, PROT_NONE));
	must("unmap locked", munmap(p, FLEN));
	if (wired() - before > FLEN / pagesz / 2) {
		errno = 0;
		failed("pages left wired");
	}

	/* Nor one that is written to again after its protection went down. */
	p = must_map("lock file again", FLEN, RW, MAP_SHARED, fd);
	must("mlock again", mlock(p, FLEN));
	must("protect locked", mprotect(p, FLEN, PROT_READ));
	must("open locked", mprotect(p, FLEN, RW));
	for (i = 0; i < FLEN; i += pagesz)
		p[i] = 2;
	must("munlock", munlock(p, FLEN));
	must("unmap again", munmap(p, FLEN));
	if (wired() - before > FLEN / pagesz / 2) {
		errno = 0;
		failed("pages left wired by faults");
	}

	must("mlockall", mlockall(MCL_FUTURE));
	p = must_map("reserve", 2 * lock, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1);
	no_open("open wired", p, 2 * lock);
	must("open a part", mprotect(p, lock / 2, RW));
	p[0] = 1;

	must("getrlimit stack", getrlimit(RLIMIT_STACK, &rl));
	now = rl;
	rl.rlim_cur += 2 * lock;
	errno = 0;
	if (setrlimit(RLIMIT_STACK, &rl) != -1 || errno != ENOMEM)
		failed("raise the stack");
	must("getrlimit stack", getrlimit(RLIMIT_STACK, &rl));
	if (rl.rlim_cur != now.rlim_cur)
		failed("the stack's limit moved");

	must("getrlimit memlock", getrlimit(RLIMIT_MEMLOCK, &rl));
	zero = rl;
	zero.rlim_cur = 0;
	must("limit of 0", setrlimit(RLIMIT_MEMLOCK, &zero));
	no_map("map at limit 0", pagesz, RW, MAP_PRIVATE);
	no_open("open at limit 0", p + lock, pagesz);
	errno = 0;
	if (mlockall(MCL_CURRENT) != -1 || errno != ENOMEM)
		failed("mlockall at limit 0");
	must("limit back", setrlimit(RLIMIT_MEMLOCK, &rl));
	must("munlockall", munlockall());
	must("unmap", munmap(p, 2 * lock));
}

static int
limits(const char *file)
{
	struct rlimit data, lock;
	int fd;

	/* The output's buffer is made now, not under the limits below. */
	printf("mmapstress: limits\n");
	must("getrlimit data", getrlimit(RLIMIT_DATA, &data));
	must("getrlimit memlock", getrlimit(RLIMIT_MEMLOCK, &lock));
	if (data.rlim_cur > 256 * FLEN || lock.rlim_cur > 8 * FLEN) {
		errno = EINVAL;
		failed("start it with a small ulimit -d and -l");
	}
	must("open", fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0644));
	must("ftruncate", ftruncate(fd, FLEN));
	data_limits(data.rlim_cur, fd);
	lock_limits(lock.rlim_cur, fd);
	close(fd);
	unlink(file);
	printf("mmapstress: ok limits\n");
	return 0;
}

/* What the pages of the forks mode hold, and who writes to which. */
#define AT_FORK		1		/* everywhere, before the forks */
#define BY_PARENT	2		/* page 0, after them */
#define BY_SIBLING	3		/* page 1, after them */
#define BY_CHILD	4		/* page 2, in each child's copy */
#define FORKS		3

/* Waits until the shared step reaches n. */
static void
await(volatile int *step, int n)
{
	while (*step < n)
		usleep(1000);
}

/* The sibling: 0 when it saw what it must. */
static int
sibling(volatile int *step, volatile int *pg[], int locks)
{
	/* A writable mapping of its own, which the forks must take away. */
	pg[1][0] = AT_FORK;
	if (locks && mlock((void *)pg[0], 3 * pagesz) == -1)
		return 2;
	*step = 1;
	await(step, 2);
	pg[1][0] = BY_SIBLING;
	*step = 3;
	await(step, 4);
	return pg[0][0] != BY_PARENT;
}

/* A child of a fork that copies: 0 when it saw what it must. */
static int
copy(volatile int *step, volatile int *pg[])
{
	int i;

	await(step, 4);
	for (i = 0; i < 3; i++)
		if (pg[i][0] != AT_FORK)
			return 1;
	pg[2][0] = BY_CHILD;
	return pg[2][0] != BY_CHILD;
}

/* One round; lock: 0 nobody, 1 the parent, 2 the sibling. */
static void
fork_round(int lock)
{
	volatile int *step, *pg[3];
	char *p;
	pid_t pid[FORKS + 1];
	int i, status, bad = 0;

	step = (volatile int *)must_map("step", pagesz, RW,
	    MAP_SHARED | MAP_ANON, -1);
	p = must_map("shared", 3 * pagesz, RW, MAP_SHARED | MAP_ANON, -1);
	for (i = 0; i < 3; i++) {
		pg[i] = (volatile int *)(p + i * pagesz);
		pg[i][0] = AT_FORK;
	}

	must("fork the sibling", pid[0] = fork());
	if (pid[0] == 0)
		_exit(sibling(step, pg, lock == 2));
	await(step, 1);
	if (lock == 1)
		must("mlock", mlock(p, 3 * pagesz));

	must("minherit", minherit(p, 3 * pagesz, MAP_INHERIT_COPY));
	for (i = 1; i <= FORKS; i++) {
		must("fork", pid[i] = fork());
		if (pid[i] == 0)
			_exit(copy(step, pg));
	}

	pg[0][0] = BY_PARENT;
	*step = 2;
	await(step, 3);
	if (pg[1][0] != BY_SIBLING) {
		printf("mmapstress: FAILED forks lock %d: the parent no longer "
		    "shares\n", lock);
		bad = 1;
	}
	*step = 4;
	for (i = 0; i <= FORKS; i++) {
		must("waitpid", waitpid(pid[i], &status, 0));
		if (status != 0) {
			printf("mmapstress: FAILED forks lock %d: %s %d: "
			    "status %#x\n", lock, i == 0 ? "sibling" : "child",
			    i, status);
			bad = 1;
		}
	}
	if (pg[0][0] != BY_PARENT || pg[2][0] != AT_FORK) {
		printf("mmapstress: FAILED forks lock %d: the parent sees a "
		    "copy's write\n", lock);
		bad = 1;
	}
	if (bad)
		exit(1);
	must("unmap", munmap(p, 3 * pagesz));
	must("unmap step", munmap((void *)step, pagesz));
}

static int
forks(void)
{
	int lock;

	/* A step that never comes ends everybody. */
	alarm(60);
	for (lock = 0; lock < 3; lock++)
		fork_round(lock);
	printf("mmapstress: ok forks\n");
	return 0;
}

/*
 * The memhog form.
 */
#define DIRTY	(20UL * 1024 * 1024)	/* of the file whose pages are written */
#define LEFT	(16UL * 1024 * 1024)	/* of memory left free for them */
#define CHUNK	(64UL * 1024)		/* one write(2) of the child */
#define CHUNKS	32			/* of the child's file */
#define COPIES	2000			/* the child's writes, at most */

static struct uvmexp
counters(void)
{
	struct uvmexp uvm;
	size_t len = sizeof(uvm);
	int mib[2] = { CTL_VM, VM_UVMEXP };

	must("vm.uvmexp", sysctl(mib, 2, &uvm, &len, NULL, 0));
	return uvm;
}

/* The bytes of memory that the machine has. */
static size_t
mem_all(void)
{
	int64_t physmem;
	size_t sz = sizeof(physmem);
	int mib[2] = { CTL_HW, HW_PHYSMEM64 };

	must("hw.physmem", sysctl(mib, 2, &physmem, &sz, NULL, 0));
	return (size_t)physmem;
}

/* The bytes of memory that are free now. */
static size_t
mem_free(void)
{
	return (size_t)counters().free * pagesz;
}

/*
 * Says how much was read or written, how long it took, and what the page
 * daemon did meanwhile.
 */
static void
hog_says(const char *what, size_t len, const struct uvmexp *was,
    const struct timespec *t0)
{
	struct uvmexp now = counters();
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	timespecsub(&t, t0, &t);
	printf("mmapstress: memhog %s %zu MB in %lld.%lld s, page daemon: "
	    "woken %d rounds %d scanned %d freed %d pageouts %d\n", what,
	    len >> 20, (long long)t.tv_sec, (long long)t.tv_nsec / 100000000,
	    now.pdwoke - was->pdwoke, now.pdrevs - was->pdrevs,
	    now.pdscans - was->pdscans, now.pdfreed - was->pdfreed,
	    now.pdpageouts - was->pdpageouts);
	fflush(stdout);
}

static char *
file_map(const char *path, size_t len, int prot, int *fdp)
{
	char *m;

	must(path, *fdp = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
	must("ftruncate", ftruncate(*fdp, (off_t)len));
	m = mmap(NULL, len, prot, MAP_SHARED, *fdp, 0);
	if (m == MAP_FAILED)
		failed("mmap of a file");
	return m;
}

/* Reads every page of a sparse file of len bytes. */
static void
hog_clean(const char *path, size_t len)
{
	struct uvmexp was = counters();
	struct timespec t0;
	volatile char *m;
	size_t i;
	int fd;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	m = file_map(path, len, PROT_READ, &fd);
	for (i = 0; i < len; i += pagesz)
		if (m[i] != 0)
			failed("a hole is not zero");
	must("munmap", munmap((char *)m, len));
	close(fd);
	must("unlink", unlink(path));
	hog_says("read", len, &was, &t0);
}

/* The word that every page of the written file begins with. */
static uint64_t
hog_word(size_t off)
{
	return 0x5061676544616521ULL ^ off;
}

/* The file system here must have room for len bytes. */
static void
hog_room(size_t len)
{
	struct statvfs vfs;
	size_t avail;

	must("statvfs", statvfs(".", &vfs));
	avail = (size_t)vfs.f_bavail * vfs.f_frsize;
	if (avail < len) {
		printf("mmapstress: FAILED: %zu MB of disk, not %zu\n",
		    avail >> 20, len >> 20);
		exit(1);
	}
}

/*
 * Takes memory, half of it private and half shared, until left bytes are
 * free; returns the bytes of each half.  Both halves count as data, and the
 * soft limit a process starts with may be less than the memory: 128 MB on
 * amd64, 512 MB on arm64.
 */
static size_t
hog_hold(char *held[2], size_t left)
{
	static const int flags[2] = { MAP_PRIVATE, MAP_SHARED };
	struct rlimit data;
	size_t avail, hold = 0, off;
	int i;

	must("getrlimit data", getrlimit(RLIMIT_DATA, &data));
	data.rlim_cur = data.rlim_max;
	must("setrlimit data", setrlimit(RLIMIT_DATA, &data));
	if ((avail = mem_free()) > left)
		hold = ((avail - left) / 2) & ~((size_t)pagesz - 1);
	for (i = 0; hold != 0 && i < 2; i++) {
		held[i] = mmap(NULL, hold, PROT_READ | PROT_WRITE,
		    flags[i] | MAP_ANON, -1, 0);
		if (held[i] == MAP_FAILED)
			failed("mmap of the memory to hold");
		for (off = 0; off < hold; off += pagesz)
			held[i][off] = 1;
	}
	printf("mmapstress: memhog holds %zu MB, %zu MB free\n",
	    2 * hold >> 20, mem_free() >> 20);
	fflush(stdout);
	return hold;
}

/* That memory must be as it was; and it goes. */
static void
hog_let_go(char *held[2], size_t hold)
{
	size_t off;
	int i;

	errno = 0;
	for (i = 0; hold != 0 && i < 2; i++) {
		for (off = 0; off < hold; off += pagesz)
			if (held[i][off] != 1)
				failed("a page of memory lost what was written");
		must("munmap", munmap(held[i], hold));
	}
}

/* The file open at fd must hold what was written to its pages. */
static void
hog_check(int fd, size_t len)
{
	uint64_t v;
	size_t off;

	for (off = 0; off < len; off += pagesz) {
		if (pread(fd, &v, sizeof(v), (off_t)off) != sizeof(v))
			failed("pread");
		errno = 0;
		if (v != hog_word(off))
			failed("a page of the file lost what was written");
	}
}

/* Writes more pages of a file than there is memory left for. */
static void
hog_dirty(const char *path, const char *copy)
{
	struct uvmexp was;
	struct timespec t0;
	volatile int *done;
	char *m, *held[2];
	size_t hold, off;
	pid_t child;
	int fd, cfd, i, status;

	hog_room(DIRTY + CHUNKS * CHUNK);
	done = mmap(NULL, pagesz, PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	if (done == MAP_FAILED)
		failed("mmap");
	hold = hog_hold(held, LEFT);

	was = counters();
	clock_gettime(CLOCK_MONOTONIC, &t0);
	m = file_map(path, DIRTY, PROT_READ | PROT_WRITE, &fd);
	must("open copy", cfd = open(copy, O_RDWR | O_CREAT | O_TRUNC, 0644));
	switch ((child = fork())) {
	case -1:
		failed("fork");
	case 0:
		for (i = 0; !*done && i < COPIES; i++)
			if (pwrite(cfd, m + (i * 7 * CHUNK) % DIRTY, CHUNK,
			    (off_t)(i % CHUNKS) * CHUNK) != CHUNK)
				failed("write from the mapping");
		printf("mmapstress: memhog copied %d times\n", i);
		fflush(stdout);
		_exit(0);
	}
	for (off = 0; off < DIRTY; off += pagesz)
		*(uint64_t *)(m + off) = hog_word(off);
	*done = 1;
	must("waitpid", waitpid(child, &status, 0));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		errno = 0;
		failed("the child");
	}

	hog_says("wrote", DIRTY, &was, &t0);

	/* The first pages have been written and thrown away by now. */
	errno = 0;
	for (off = 0; off < DIRTY; off += pagesz)
		if (*(uint64_t *)(m + off) != hog_word(off))
			failed("a page of the mapping lost what was written");
	must("munmap", munmap(m, DIRTY));
	hog_check(fd, DIRTY);
	hog_let_go(held, hold);
	close(cfd);
	close(fd);
	must("unlink", unlink(path));
	must("unlink", unlink(copy));
}

static int
memhog(const char *dir)
{
	must("chdir", chdir(dir));
	/* One that is half as large again as the memory. */
	hog_clean("hog.clean", mem_all() / 2 * 3 & ~((size_t)pagesz - 1));
	hog_dirty("hog.dirty", "hog.copy");
	printf("mmapstress: memhog ok\n");
	return 0;
}

/*
 * The leave form.
 *
 * A child writes to the len bytes of a mapped file and exits, with left bytes
 * of memory free before it; then all of those are needed, and the file's.
 */
static void
leave_one(const char *path, size_t len, size_t left)
{
	struct uvmexp was;
	char *m, *held[2];
	size_t hold, off;
	pid_t child;
	int fd, status;

	hold = hog_hold(held, left);
	was = counters();
	must(path, fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644));
	must("ftruncate", ftruncate(fd, (off_t)len));
	switch ((child = fork())) {
	case -1:
		failed("fork");
	case 0:
		m = must_map("a file", len, PROT_READ | PROT_WRITE,
		    MAP_SHARED, fd);
		for (off = 0; off < len; off += pagesz)
			*(uint64_t *)(m + off) = hog_word(off);
		_exit(0);
	}
	must("waitpid", waitpid(child, &status, 0));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		errno = 0;
		failed("the child");
	}
	printf("mmapstress: leave %zu MB of a file, %zu MB free, %d pageouts\n",
	    len >> 20, mem_free() >> 20, counters().pdpageouts - was.pdpageouts);
	fflush(stdout);

	hog_clean("hog.need", left + len);
	hog_check(fd, len);
	hog_let_go(held, hold);
	close(fd);
	must("unlink", unlink(path));
}

static int
leave(const char *dir)
{
	must("chdir", chdir(dir));
	hog_room(DIRTY);
	leave_one("hog.left", DIRTY, 3 * DIRTY);
	leave_one("hog.left", DIRTY, LEFT);
	printf("mmapstress: leave ok\n");
	return 0;
}

/*
 * The full form.
 */
#define FPAGES	32			/* of the small file */
#define SPARE	(32UL * 1024 * 1024)	/* memory that others must still get */

/* Writes to path until the file system takes no more, not even a little. */
static void
fill(const char *path)
{
	static char buf[CHUNK];
	size_t len, all = 0;
	ssize_t n;
	int fd;

	must(path, fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600));
	for (len = CHUNK; len >= 512; len /= 2)
		while ((n = write(fd, buf, len)) > 0)
			all += n;
	if (errno != ENOSPC)
		failed("filling the file system");
	close(fd);
	printf("mmapstress: full, %zu MB written\n", all >> 20);
	fflush(stdout);
}

/* msync(2) of what has no room in the file must say so. */
static void
full_msync(char *m, size_t len)
{
	errno = 0;
	if (msync(m, len, MS_SYNC) != -1 || errno != EIO)
		failed("msync with no room is not EIO");
}

static void
full_small(void)
{
	size_t len = FPAGES * pagesz, off;
	uint64_t v;
	char *m;
	int fd, i;

	m = file_map("full.map", len, PROT_READ | PROT_WRITE, &fd);
	fill("full.fill");
	for (off = 0; off < len; off += pagesz)
		*(uint64_t *)(m + off) = hog_word(off);
	for (i = 0; i < 2; i++)
		full_msync(m, len);
	must("unlink", unlink("full.fill"));
	must("msync with room", msync(m, len, MS_SYNC));
	for (off = 0; off < len; off += pagesz) {
		if (pread(fd, &v, sizeof(v), (off_t)off) != sizeof(v))
			failed("pread");
		errno = 0;
		if (v != hog_word(off) || *(uint64_t *)(m + off) != v)
			failed("a page that msync could not write is lost");
	}
	must("munmap", munmap(m, len));
	close(fd);
	must("unlink", unlink("full.map"));
	printf("mmapstress: full msync ok\n");
	fflush(stdout);
}

static void
full_large(void)
{
	size_t len = mem_all() / 2 * 3 & ~((size_t)pagesz - 1), i;
	volatile size_t off;
	char *m, *spare;
	int fd;

	m = file_map("full.map", len, PROT_READ | PROT_WRITE, &fd);
	fill("full.fill");
	signal(SIGBUS, vsigbus);
	if (sigsetjmp(vbus, 1) == 0) {
		for (off = 0; off < len; off += pagesz)
			*(uint64_t *)(m + off) = hog_word(off);
		errno = 0;
		failed("more was written than memory and disk have room for");
	}
	signal(SIGBUS, SIG_DFL);
	printf("mmapstress: full SIGBUS after %zu MB of %zu, %zu MB free\n",
	    off >> 20, len >> 20, mem_free() >> 20);
	fflush(stdout);
	spare = must_map("spare", SPARE, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1);
	for (i = 0; i < SPARE; i += pagesz)
		spare[i] = 1;
	full_msync(m, len);
	must("munmap", munmap(m, len));
	close(fd);
	must("unlink", unlink("full.map"));
	must("unlink", unlink("full.fill"));
	printf("mmapstress: full, %zu MB free without the file\n",
	    mem_free() >> 20);
}

static int
full(const char *dir)
{
	must("chdir", chdir(dir));
	full_small();
	full_large();
	printf("mmapstress: full ok\n");
	return 0;
}

static int
flush(const char *file)
{
	struct rlimit rl, one;
	size_t len = 4 * pagesz, off;
	struct stat st;
	uint64_t v;
	char *m;
	int fd;

	must("open", fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0644));
	must("ftruncate", ftruncate(fd, (off_t)len));
	m = must_map("flush", len, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
	for (off = 0; off < len; off += pagesz)
		*(uint64_t *)(m + off) = hog_word(off);
	must("getrlimit", getrlimit(RLIMIT_FSIZE, &rl));
	one = rl;
	one.rlim_cur = pagesz;
	must("setrlimit", setrlimit(RLIMIT_FSIZE, &one));
	signal(SIGXFSZ, SIG_IGN);
	full_msync(m, len);
	signal(SIGXFSZ, SIG_DFL);
	must("munmap", munmap(m, len));
	must("limit back", setrlimit(RLIMIT_FSIZE, &rl));
	must("fstat", fstat(fd, &st));
	errno = 0;
	if (st.st_size != (off_t)len)
		failed("the file is not as long as it was");
	for (off = 0; off < len; off += pagesz)
		if (pread(fd, &v, sizeof(v), (off_t)off) != sizeof(v) ||
		    v != hog_word(off))
			failed("munmap lost what was past the limit");
	close(fd);
	must("unlink", unlink(file));

	m = must_map("hole", 3 * pagesz, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1);
	must("msync", msync(m, 3 * pagesz, MS_SYNC));
	must("munmap", munmap(m + pagesz, pagesz));
	errno = 0;
	if (msync(m, 3 * pagesz, MS_SYNC) != -1 || errno != ENOMEM)
		failed("msync over a hole is not ENOMEM");
	printf("mmapstress: flush ok\n");
	return 0;
}

/* The exit status of mount(8) with the flags how on dir. */
static int
mount8(const char *how, const char *dir)
{
	int status;
	pid_t pid;

	fflush(stdout);
	must("fork", pid = fork());
	if (pid == 0) {
		execl("/sbin/mount", "mount", how, dir, (char *)NULL);
		_exit(127);
	}
	must("waitpid", waitpid(pid, &status, 0));
	errno = 0;
	if (!WIFEXITED(status) || WEXITSTATUS(status) == 127)
		failed("mount(8) did not run");
	return WEXITSTATUS(status);
}

static int
update(const char *file, const char *dir)
{
	char *m, *ro, *priv, c;
	int fd;

	must("open", fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0644));
	must("ftruncate", ftruncate(fd, (off_t)pagesz));
	m = must_map("update", pagesz, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
	must("close", close(fd));
	m[0] = 'a';
	if (mount8("-ur", dir) == 0)
		failed("mount -ur with a file mapped to be written");
	m[0] = 'b';
	if (mount8("-urf", dir) != 0)
		failed("mount -urf");
	signal(SIGBUS, vsigbus);
	if (sigsetjmp(vbus, 1) == 0) {
		m[0] = 'c';
		failed("a store in a file of a file system read-only by force");
	}
	signal(SIGBUS, SIG_DFL);
	must("munmap", munmap(m, pagesz));
	must("open", fd = open(file, O_RDONLY));
	if (pread(fd, &c, 1, 0) != 1 || c != 'b')
		failed("mount -urf lost what was stored");
	must("close", close(fd));

	if (mount8("-uw", dir) != 0)
		failed("mount -uw");
	must("open", fd = open(file, O_RDWR));
	m = must_map("update", pagesz, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
	must("close", close(fd));
	must("open", fd = open(file, O_RDONLY));
	ro = must_map("update", pagesz, PROT_READ, MAP_SHARED, fd);
	priv = must_map("update", pagesz, PROT_READ | PROT_WRITE, MAP_PRIVATE,
	    fd);
	must("close", close(fd));
	m[0] = priv[0] = 'd';
	must("munmap", munmap(m, pagesz));
	if (mount8("-ur", dir) != 0)
		failed("mount -ur with no file mapped to be written");
	priv[0] = 'e';
	if (ro[0] != 'd')
		failed("mount -ur lost what was stored");
	if (mount8("-uw", dir) != 0)
		failed("mount -uw");
	must("unlink", unlink(file));
	printf("mmapstress: update ok\n");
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
	if (argc == 4 && strcmp(argv[1], "update") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return update(argv[2], argv[3]);
	}
	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: mmapstress file [rounds]\n"
		    "       mmapstress vnlock dir [rounds]\n"
		    "       mmapstress limits file\n"
		    "       mmapstress forks\n"
		    "       mmapstress memhog dir\n"
		    "       mmapstress full dir\n"
		    "       mmapstress leave dir\n"
		    "       mmapstress flush file\n"
		    "       mmapstress update file mountpoint\n");
		return 2;
	}
	if (argc == 3 && strcmp(argv[1], "limits") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return limits(argv[2]);
	}
	if (argc == 3 && strcmp(argv[1], "memhog") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return memhog(argv[2]);
	}
	if (argc == 3 && strcmp(argv[1], "full") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return full(argv[2]);
	}
	if (argc == 3 && strcmp(argv[1], "leave") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return leave(argv[2]);
	}
	if (argc == 3 && strcmp(argv[1], "flush") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return flush(argv[2]);
	}
	if (argc == 2 && strcmp(argv[1], "forks") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return forks();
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

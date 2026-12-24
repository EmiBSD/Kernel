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
 *        mmapstress limits file
 *        mmapstress forks
 * prints "mmapstress: ok <file> rounds=N" or "mmapstress: FAILED ..."
 * and exits 0 or 1.
 *
 * The second form asks mmap(2), mprotect(2) and setrlimit(2) for more than
 * the soft RLIMIT_DATA and RLIMIT_MEMLOCK it was started with allow, by the
 * ways around them (reservations opened later, shared PROT_NONE mappings,
 * touched memory closed, files closed, mlockall(MCL_FUTURE)): each must be
 * ENOMEM. Start it with small ones: ulimit -d 65536; ulimit -l 4096.
 *
 * The third form shares memory with a sibling, has minherit(2) give the
 * children of three forks a copy of it, and has everybody write: the parent
 * and the sibling go on seeing each other's writes, and each child sees the
 * memory as it was at its fork. Then again with the memory locked by the
 * parent, and by the sibling.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

/* The ways around RLIMIT_DATA (docs/OPENBSD_BUGS.md, row 1007). */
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

int
main(int argc, char *argv[])
{
	volatile int *done;
	uint32_t *m;
	char *buf;
	size_t len;
	pid_t child;
	int fd, r, p, w, rounds, status, bad = 0;

	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: mmapstress file [rounds]\n"
		    "       mmapstress limits file\n"
		    "       mmapstress forks\n");
		return 2;
	}
	if (argc == 3 && strcmp(argv[1], "limits") == 0) {
		pagesz = sysconf(_SC_PAGESIZE);
		return limits(argv[2]);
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

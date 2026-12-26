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
 * bench: micro-benchmarks for `cargo xtask bench`.
 *
 * EmiBSD's own program, not OpenBSD code. The same static binary runs on
 * EmiBSD (from the ramdisk) and on a real OpenBSD VM under the same QEMU
 * configuration, so what it measures is the ratio between the two kernels,
 * not an absolute speed (under TCG absolute numbers say little). Each
 * measurement repeats a fixed amount of work, timed with CLOCK_MONOTONIC,
 * and prints one line:
 *
 *	@@BENCH <name> <ns per op> <ops>
 *
 * usage: bench all FILE	the first seven measurements below; FILE is
 *				the cold file `fileread` reads
 *        bench more FILE	the other five; `readdir` works in FILE's
 *				directory
 *        bench NAME [FILE]	one measurement
 *        bench true		exit 0 at once: what `forkexec` executes
 *
 * The program must be run by its absolute path: `forkexec` executes
 * argv[0] (OpenBSD keeps true(1) in /usr/bin, dynamically linked, and the
 * ramdisk has none, so the same static binary is the trivial program on
 * both systems).
 *
 * Measurements (an op is):
 *	pagefault	the first touch of one page of a fresh anonymous
 *			mapping (mmap and munmap of the mapping included,
 *			spread over its pages)
 *	forkexit	fork(2), the child's _exit(2), the parent's waitpid(2)
 *	forkexec	the same, the child executing `bench true` first
 *	pipe		a one-byte round trip between two processes over two
 *			pipes
 *	fileread	read(2) of 64 KiB of FILE, from its start to its end
 *			(the caller makes it cold: a fresh mount)
 *	filecreate	open(2) with O_CREAT of a new file in FILE's directory,
 *			close(2) and unlink(2) of it (after `fileread`, so the
 *			read stays cold)
 *	nullsys		getpid(2): a system call that does nothing, the cost
 *			of the way in and the way out alone (decision 56)
 * and, by `bench more` (N9.16):
 *	munmap		munmap(2) of RANGE_PAGES pages, each touched, in as
 *			many map entries (every other page read-only, so no
 *			two join); laying them out is not timed
 *	mprotect	mprotect(2) of such a range as a whole, to read-write
 *			and back to read-only
 *	mlock		mlock(2) and munlock(2) of such a range as a whole,
 *			each an op
 *	readdir		opendir(3), readdir(3) to the end and closedir(3) of a
 *			directory of DIR_FILES files, cached
 *	sockpair	a one-byte round trip between two processes over a
 *			socketpair(2)
 *
 * The first three are the host benches' munmap.1024, mprotect.1024 and
 * mlock-munlock.1024 (sys/kernel/benches/vm.rs) over the real pmap.
 *
 * `cargo xtask bench` runs `bench all` twice per boot: a warm-up pass it
 * discards, then, with the file system mounted again, the pass it records.
 * `bench more` comes after both, twice as well, so that the seven are
 * measured as they were before it existed.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define FAULT_PAGES	1024	/* pages per mapping */
#define FAULT_ROUNDS	32	/* mappings */
#define FORKEXIT_OPS	2000
#define FORKEXEC_OPS	800
#define PIPE_OPS	5000
#define READ_CHUNK	(64 * 1024)
#define CREATE_OPS	2000
#define NULLSYS_OPS	200000
#define RANGE_PAGES	1024	/* pages, and map entries, per range */
#define MUNMAP_OPS	20
#define MPROTECT_ROUNDS	50	/* two calls each */
#define MLOCK_ROUNDS	50	/* two calls each */
#define DIR_FILES	500
#define READDIR_OPS	100
#define SOCKPAIR_OPS	5000

static const char *self;

static unsigned long long
now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1)
		err(1, "clock_gettime");
	return (unsigned long long)ts.tv_sec * 1000000000ULL +
	    (unsigned long long)ts.tv_nsec;
}

static void
report(const char *name, unsigned long long ns, unsigned long long ops)
{
	if (ops == 0)
		errx(1, "%s: no operations", name);
	printf("@@BENCH %s %llu %llu\n", name, ns / ops, ops);
	fflush(stdout);
}

/* One mapping of `pages` pages, each touched once, then unmapped. */
static void
fault_round(size_t pages, size_t pagesz)
{
	volatile char *p;
	size_t i;

	p = mmap(NULL, pages * pagesz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		err(1, "mmap");
	for (i = 0; i < pages; i++)
		p[i * pagesz] = (char)i;
	if (munmap((void *)p, pages * pagesz) == -1)
		err(1, "munmap");
}

static void
bench_pagefault(void)
{
	unsigned long long t0;
	size_t pagesz;
	int r;

	pagesz = (size_t)sysconf(_SC_PAGESIZE);
	fault_round(FAULT_PAGES, pagesz);	/* warm-up */
	t0 = now_ns();
	for (r = 0; r < FAULT_ROUNDS; r++)
		fault_round(FAULT_PAGES, pagesz);
	report("pagefault", now_ns() - t0,
	    (unsigned long long)FAULT_PAGES * FAULT_ROUNDS);
}

/* fork(2); the child execs `bench true` when `exec` is set, else exits. */
static void
fork_one(int exec)
{
	char *const args[] = { (char *)self, "true", NULL };
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0) {
		if (exec) {
			execv(self, args);
			_exit(127);
		}
		_exit(0);
	}
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "child %d: status %#x", (int)pid, status);
}

static void
bench_fork(const char *name, int exec, int ops)
{
	unsigned long long t0;
	int i;

	for (i = 0; i < ops / 10; i++)	/* warm-up */
		fork_one(exec);
	t0 = now_ns();
	for (i = 0; i < ops; i++)
		fork_one(exec);
	report(name, now_ns() - t0, (unsigned long long)ops);
}

static void
bench_pipe(void)
{
	unsigned long long t0;
	int to_child[2], to_parent[2];
	int i, status, total;
	pid_t pid;
	char c;

	if (pipe(to_child) == -1 || pipe(to_parent) == -1)
		err(1, "pipe");
	total = PIPE_OPS + PIPE_OPS / 10;
	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0) {
		close(to_child[1]);
		close(to_parent[0]);
		for (i = 0; i < total; i++) {
			if (read(to_child[0], &c, 1) != 1)
				_exit(1);
			if (write(to_parent[1], &c, 1) != 1)
				_exit(1);
		}
		_exit(0);
	}
	close(to_child[0]);
	close(to_parent[1]);
	c = 'x';
	t0 = 0;
	for (i = 0; i < total; i++) {
		if (i == PIPE_OPS / 10)	/* the round trips before are warm-up */
			t0 = now_ns();
		if (write(to_child[1], &c, 1) != 1)
			err(1, "pipe write");
		if (read(to_parent[0], &c, 1) != 1)
			err(1, "pipe read");
	}
	report("pipe", now_ns() - t0, PIPE_OPS);
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "pipe child: status %#x", status);
	close(to_child[1]);
	close(to_parent[0]);
}

static void
bench_fileread(const char *path)
{
	unsigned long long t0, ops;
	ssize_t n;
	char *buf;
	int fd;

	if ((buf = malloc(READ_CHUNK)) == NULL)
		err(1, "malloc");
	if ((fd = open(path, O_RDONLY)) == -1)
		err(1, "%s", path);
	ops = 0;
	t0 = now_ns();
	while ((n = read(fd, buf, READ_CHUNK)) > 0)
		ops++;
	if (n == -1)
		err(1, "read %s", path);
	report("fileread", now_ns() - t0, ops);
	close(fd);
	free(buf);
}

static void
bench_filecreate(const char *path)
{
	unsigned long long t0;
	char name[PATH_MAX], *slash;
	size_t room;
	int i, fd;

	if (strlcpy(name, path, sizeof(name)) >= sizeof(name) ||
	    (slash = strrchr(name, '/')) == NULL)
		errx(1, "%s: not a path in a directory", path);
	room = sizeof(name) - (size_t)(slash + 1 - name);
	if (strlcpy(slash + 1, "bench.create", room) >= room)
		errx(1, "%s: too long", path);
	t0 = 0;
	for (i = 0; i < CREATE_OPS + CREATE_OPS / 10; i++) {
		if (i == CREATE_OPS / 10)	/* the files before are warm-up */
			t0 = now_ns();
		if ((fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644)) == -1)
			err(1, "%s", name);
		if (close(fd) == -1)
			err(1, "close %s", name);
		if (unlink(name) == -1)
			err(1, "unlink %s", name);
	}
	report("filecreate", now_ns() - t0, CREATE_OPS);
}

static void
bench_nullsys(void)
{
	unsigned long long t0;
	int i;

	for (i = 0; i < NULLSYS_OPS / 10; i++)	/* warm-up */
		getpid();
	t0 = now_ns();
	for (i = 0; i < NULLSYS_OPS; i++)
		getpid();
	report("nullsys", now_ns() - t0, NULLSYS_OPS);
}

/*
 * RANGE_PAGES pages of anonymous memory, each touched, every other one made
 * read-only, so that the map holds one entry per page.
 */
static char *
range_make(size_t pagesz)
{
	char *p;
	size_t i;

	p = mmap(NULL, RANGE_PAGES * pagesz, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		err(1, "mmap");
	for (i = 0; i < RANGE_PAGES; i++)
		((volatile char *)p)[i * pagesz] = (char)i;
	for (i = 0; i < RANGE_PAGES; i += 2)
		if (mprotect(p + i * pagesz, pagesz, PROT_READ) == -1)
			err(1, "mprotect");
	return p;
}

static void
bench_munmap(void)
{
	unsigned long long ns, t0;
	size_t pagesz;
	char *p;
	int i;

	pagesz = (size_t)sysconf(_SC_PAGESIZE);
	ns = 0;
	for (i = 0; i < MUNMAP_OPS + MUNMAP_OPS / 10; i++) {
		p = range_make(pagesz);
		t0 = now_ns();
		if (munmap(p, RANGE_PAGES * pagesz) == -1)
			err(1, "munmap");
		if (i >= MUNMAP_OPS / 10)	/* those before are warm-up */
			ns += now_ns() - t0;
	}
	report("munmap", ns, MUNMAP_OPS);
}

static void
bench_mprotect(void)
{
	unsigned long long t0;
	size_t len, pagesz;
	char *p;
	int i;

	pagesz = (size_t)sysconf(_SC_PAGESIZE);
	len = RANGE_PAGES * pagesz;
	p = range_make(pagesz);
	t0 = 0;
	for (i = 0; i < MPROTECT_ROUNDS + MPROTECT_ROUNDS / 10; i++) {
		if (i == MPROTECT_ROUNDS / 10)	/* those before are warm-up */
			t0 = now_ns();
		if (mprotect(p, len, PROT_READ | PROT_WRITE) == -1 ||
		    mprotect(p, len, PROT_READ) == -1)
			err(1, "mprotect");
	}
	report("mprotect", now_ns() - t0, 2 * MPROTECT_ROUNDS);
	if (munmap(p, len) == -1)
		err(1, "munmap");
}

static void
bench_mlock(void)
{
	unsigned long long t0;
	size_t len, pagesz;
	char *p;
	int i;

	pagesz = (size_t)sysconf(_SC_PAGESIZE);
	len = RANGE_PAGES * pagesz;
	p = range_make(pagesz);
	t0 = 0;
	for (i = 0; i < MLOCK_ROUNDS + MLOCK_ROUNDS / 10; i++) {
		if (i == MLOCK_ROUNDS / 10)	/* those before are warm-up */
			t0 = now_ns();
		if (mlock(p, len) == -1)
			err(1, "mlock");
		if (munlock(p, len) == -1)
			err(1, "munlock");
	}
	report("mlock", now_ns() - t0, 2 * MLOCK_ROUNDS);
	if (munmap(p, len) == -1)
		err(1, "munmap");
}

/* One pass over directory `path`; it must hold DIR_FILES files. */
static void
read_dir(const char *path)
{
	DIR *d;
	int n;

	if ((d = opendir(path)) == NULL)
		err(1, "%s", path);
	for (n = 0; readdir(d) != NULL; n++)
		;
	closedir(d);
	if (n != DIR_FILES + 2)		/* and `.' and `..' */
		errx(1, "%s: %d entries", path, n);
}

static void
bench_readdir(const char *path)
{
	unsigned long long t0;
	char dir[PATH_MAX], name[PATH_MAX];
	const char *slash;
	int fd, i, n;

	if ((slash = strrchr(path, '/')) == NULL)
		errx(1, "%s: not a path in a directory", path);
	n = snprintf(dir, sizeof(dir), "%.*s/bench.dir", (int)(slash - path),
	    path);
	if (n < 0 || (size_t)n >= sizeof(dir) - sizeof("/file000"))
		errx(1, "%s: too long", path);
	if (mkdir(dir, 0755) == -1)
		err(1, "mkdir %s", dir);
	for (i = 0; i < DIR_FILES; i++) {
		snprintf(name, sizeof(name), "%s/file%03d", dir, i);
		if ((fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0644)) == -1)
			err(1, "%s", name);
		close(fd);
	}
	for (i = 0; i < READDIR_OPS / 10; i++)	/* warm-up */
		read_dir(dir);
	t0 = now_ns();
	for (i = 0; i < READDIR_OPS; i++)
		read_dir(dir);
	report("readdir", now_ns() - t0, READDIR_OPS);
	for (i = 0; i < DIR_FILES; i++) {
		snprintf(name, sizeof(name), "%s/file%03d", dir, i);
		if (unlink(name) == -1)
			err(1, "unlink %s", name);
	}
	if (rmdir(dir) == -1)
		err(1, "rmdir %s", dir);
}

static void
bench_sockpair(void)
{
	unsigned long long t0;
	int i, status, sv[2], total;
	pid_t pid;
	char c;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1)
		err(1, "socketpair");
	total = SOCKPAIR_OPS + SOCKPAIR_OPS / 10;
	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0) {
		close(sv[0]);
		for (i = 0; i < total; i++)
			if (read(sv[1], &c, 1) != 1 || write(sv[1], &c, 1) != 1)
				_exit(1);
		_exit(0);
	}
	close(sv[1]);
	c = 'x';
	t0 = 0;
	for (i = 0; i < total; i++) {
		if (i == SOCKPAIR_OPS / 10)	/* those before are warm-up */
			t0 = now_ns();
		if (write(sv[0], &c, 1) != 1)
			err(1, "socketpair write");
		if (read(sv[0], &c, 1) != 1)
			err(1, "socketpair read");
	}
	report("sockpair", now_ns() - t0, SOCKPAIR_OPS);
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "socketpair child: status %#x", status);
	close(sv[0]);
}

static void __dead
usage(void)
{
	fprintf(stderr, "usage: bench all FILE | bench pagefault | "
	    "bench forkexit | bench forkexec | bench pipe | "
	    "bench fileread FILE | bench filecreate FILE | bench nullsys | "
	    "bench more FILE | bench munmap | bench mprotect | "
	    "bench mlock | bench readdir FILE | bench sockpair | "
	    "bench true\n");
	exit(2);
}

int
main(int argc, char *argv[])
{
	const char *what;

	if (argc < 2)
		usage();
	what = argv[1];
	if (strcmp(what, "true") == 0)
		return 0;
	self = argv[0];
	if (strchr(self, '/') == NULL)
		errx(2, "run me by my absolute path (forkexec executes it)");
	if (strcmp(what, "all") == 0) {
		if (argc != 3)
			usage();
		bench_pagefault();
		bench_fork("forkexit", 0, FORKEXIT_OPS);
		bench_fork("forkexec", 1, FORKEXEC_OPS);
		bench_pipe();
		bench_fileread(argv[2]);
		bench_filecreate(argv[2]);
		bench_nullsys();
	} else if (strcmp(what, "more") == 0) {
		if (argc != 3)
			usage();
		bench_munmap();
		bench_mprotect();
		bench_mlock();
		bench_readdir(argv[2]);
		bench_sockpair();
	} else if (strcmp(what, "pagefault") == 0)
		bench_pagefault();
	else if (strcmp(what, "forkexit") == 0)
		bench_fork("forkexit", 0, FORKEXIT_OPS);
	else if (strcmp(what, "forkexec") == 0)
		bench_fork("forkexec", 1, FORKEXEC_OPS);
	else if (strcmp(what, "pipe") == 0)
		bench_pipe();
	else if (strcmp(what, "fileread") == 0 && argc == 3)
		bench_fileread(argv[2]);
	else if (strcmp(what, "filecreate") == 0 && argc == 3)
		bench_filecreate(argv[2]);
	else if (strcmp(what, "nullsys") == 0)
		bench_nullsys();
	else if (strcmp(what, "munmap") == 0)
		bench_munmap();
	else if (strcmp(what, "mprotect") == 0)
		bench_mprotect();
	else if (strcmp(what, "mlock") == 0)
		bench_mlock();
	else if (strcmp(what, "readdir") == 0 && argc == 3)
		bench_readdir(argv[2]);
	else if (strcmp(what, "sockpair") == 0)
		bench_sockpair();
	else
		usage();
	return 0;
}

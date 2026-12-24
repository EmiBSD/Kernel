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
 * renamerace: rename(2) against other processes' calls.
 *
 * EmiBSD's own test program, not OpenBSD code. Three processes work on the
 * same few names of a directory, a number of rounds each:
 *
 * - replaced: a directory is renamed while another one takes its name, and
 *   the new name is removed (docs/OPENBSD_BUGS.md, row 1016);
 * - below: a directory is renamed below itself, which is EINVAL, while the
 *   path to that place is looked up from above (row 1017);
 * - files: two files change places between two directories, each way at the
 *   same time (row 1017);
 * - crossed: two directories are each moved into the other, and moved back
 *   (row 1019);
 * - dotdot: calls that name a directory's "..", which none of them may
 *   remove, move or replace, while that directory and its parent change
 *   places (rows 1032 and 1059).
 *
 * A kernel that gets one of these wrong stops: it panics, or the processes
 * wait for each other for ever. After each of them the tree is checked as
 * fsck(8) would, through the system calls: a directory's ".." is the
 * directory that holds it and its link count its subdirectories and two, a
 * file's link count the number of its names. Everything is removed then.
 *
 * usage: renamerace directory [rounds]
 * prints "renamerace: ok <directory> rounds=N" or "renamerace: FAILED ..."
 * and exits 0 or 1.
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NPROCS	3

struct race {
	const char	*name;
	void		(*make)(void);
	void		(*proc[NPROCS])(void);	/* one round of each process */
	int		 inodes;		/* left at the end, -1 for any */
};

static __dead void
failed(const char *fmt, ...)
{
	va_list ap;
	int e = errno;

	printf("renamerace: FAILED ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf(": %s\n", strerror(e));
	fflush(stdout);
	_exit(1);
}

/*
 * The answer of a call that may lose a race: 0, or one of the errors of the
 * list, which ends with 0.
 */
static void
may(int r, const char *call, ...)
{
	va_list ap;
	int e;

	if (r != -1)
		return;
	va_start(ap, call);
	while ((e = va_arg(ap, int)) != 0) {
		if (e == errno)
			break;
	}
	va_end(ap);
	if (e == 0)
		failed("%s", call);
}

static void
must(int r, const char *call)
{
	if (r == -1)
		failed("%s", call);
}

static void
create(const char *path)
{
	int fd;

	must(fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644), path);
	close(fd);
}

/* Holds the directory's lock while it is read. */
static void
readall(const char *path)
{
	DIR *d;

	if ((d = opendir(path)) == NULL) {
		may(-1, "opendir", ENOENT, 0);
		return;
	}
	while (readdir(d) != NULL)
		continue;
	closedir(d);
}

/* replaced */
static void
replaced_make(void)
{
	must(mkdir("a", 0755), "mkdir a");
}

static void
replaced_rename(void)
{
	may(rename("a", "b"), "rename a b", ENOENT, EINVAL, 0);
}

static void
replaced_replace(void)
{
	may(rmdir("a"), "rmdir a", ENOENT, EINVAL, 0);
	may(mkdir("a", 0755), "mkdir a", EEXIST, 0);
}

static void
replaced_remove(void)
{
	may(rmdir("b"), "rmdir b", ENOENT, EINVAL, 0);
}

/* below */
static void
below_make(void)
{
	must(mkdir("a", 0755), "mkdir a");
	must(mkdir("a/b", 0755), "mkdir a/b");
	must(mkdir("a/b/c", 0755), "mkdir a/b/c");
}

static void
below_rename(void)
{
	if (rename("a", "a/b/c") != -1)
		failed("rename a a/b/c went well");
	may(-1, "rename a a/b/c", EINVAL, 0);
}

static void
below_stat(void)
{
	struct stat st;

	must(stat("a/b", &st), "stat a/b");
}

static void
below_read(void)
{
	readall("a/b/c");
	readall("a/b");
}

/* files */
static void
files_make(void)
{
	must(mkdir("d", 0755), "mkdir d");
	must(mkdir("e", 0755), "mkdir e");
	create("d/f");
	create("e/g");
}

static void
files_there(void)
{
	may(rename("d/f", "e/g"), "rename d/f e/g", ENOENT, 0);
}

static void
files_back(void)
{
	may(rename("e/g", "d/f"), "rename e/g d/f", ENOENT, 0);
}

/* One file under both names, or one name gone: two files again. */
static void
files_again(void)
{
	int fd;

	may(unlink("e/g"), "unlink e/g", ENOENT, 0);
	if ((fd = open("e/g", O_CREAT | O_WRONLY, 0644)) == -1)
		failed("open e/g");
	close(fd);
}

/* crossed */
static void
crossed_make(void)
{
	must(mkdir("x", 0755), "mkdir x");
	must(mkdir("y", 0755), "mkdir y");
}

static void
crossed_x(void)
{
	may(rename("x", "y/c"), "rename x y/c", ENOENT, EINVAL, 0);
}

static void
crossed_y(void)
{
	may(rename("y", "x/d"), "rename y x/d", ENOENT, EINVAL, 0);
}

static void
crossed_back(void)
{
	may(rename("y/c", "x"), "rename y/c x", ENOENT, EINVAL, 0);
	may(rename("x/d", "y"), "rename x/d y", ENOENT, EINVAL, 0);
}

/* dotdot */
static void
dotdot_make(void)
{
	must(mkdir("d", 0755), "mkdir d");
	must(mkdir("d/e", 0755), "mkdir d/e");
	must(mkdir("g", 0755), "mkdir g");
}

/* EINVAL too: a directory that is being renamed is left alone. */
static void
refused(int r, const char *call, int e)
{
	if (r != -1) {
		errno = 0;
		failed("%s went well", call);
	}
	may(-1, call, ENOENT, EINVAL, e, 0);
}

static void
dotdot_calls(void)
{
	refused(rmdir("d/e/.."), "rmdir d/e/..", ENOTEMPTY);
	refused(mkdir("d/e/..", 0755), "mkdir d/e/..", EEXIST);
	refused(rename("d/e/..", "z"), "rename d/e/.. z", 0);
	refused(rename("g", "d/e/.."), "rename g d/e/..", 0);
}

static void
dotdot_swap(void)
{
	may(rename("d/e", "e"), "rename d/e e", ENOENT, EINVAL, 0);
	may(rename("d", "e/d"), "rename d e/d", ENOENT, EINVAL, 0);
}

static void
dotdot_back(void)
{
	struct stat st;

	may(stat("e/d/..", &st), "stat e/d/..", ENOENT, 0);
	may(rename("e/d", "d"), "rename e/d d", ENOENT, EINVAL, 0);
	may(rename("e", "d/e"), "rename e d/e", ENOENT, EINVAL, 0);
	may(stat("d/e/..", &st), "stat d/e/..", ENOENT, 0);
}

static const struct race races[] = {
	{ "replaced", replaced_make,
	    { replaced_rename, replaced_replace, replaced_remove }, -1 },
	{ "below", below_make, { below_rename, below_stat, below_read }, 3 },
	{ "files", files_make, { files_there, files_back, files_again }, -1 },
	{ "crossed", crossed_make, { crossed_x, crossed_y, crossed_back }, 2 },
	{ "dotdot", dotdot_make, { dotdot_calls, dotdot_swap, dotdot_back }, 3 },
};

/*
 * Checks the directory "dir", whose parent is "up", and removes what it
 * holds. Returns the number of inodes found in it. A file is counted at
 * its last name.
 */
static int
check(const char *dir, const struct stat *up)
{
	char path[PATH_MAX];
	struct stat self, dotdot, st;
	struct dirent *dp;
	DIR *d;
	int found = 0, subdirs = 0;

	must(lstat(dir, &self), dir);
	snprintf(path, sizeof(path), "%s/..", dir);
	must(lstat(path, &dotdot), path);
	if (dotdot.st_ino != up->st_ino || dotdot.st_dev != up->st_dev) {
		errno = 0;
		failed("%s is inode %llu, not %llu", path,
		    (unsigned long long)dotdot.st_ino,
		    (unsigned long long)up->st_ino);
	}

	if ((d = opendir(dir)) == NULL)
		failed("opendir %s", dir);
	while ((dp = readdir(d)) != NULL) {
		if (strcmp(dp->d_name, ".") == 0 ||
		    strcmp(dp->d_name, "..") == 0)
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, dp->d_name);
		must(lstat(path, &st), path);
		if (S_ISDIR(st.st_mode))
			subdirs++;
	}
	if (self.st_nlink != (nlink_t)subdirs + 2) {
		errno = 0;
		failed("%s has %u links and %d subdirectories", dir,
		    (unsigned int)self.st_nlink, subdirs);
	}

	/*
	 * The first name each time: removing one moves the others. The
	 * directory is opened again for it: rewinddir(3) gives the names
	 * back that readdir(3) has read already, the removed one too.
	 */
	for (;;) {
		closedir(d);
		if ((d = opendir(dir)) == NULL)
			failed("opendir %s", dir);
		while ((dp = readdir(d)) != NULL) {
			if (strcmp(dp->d_name, ".") != 0 &&
			    strcmp(dp->d_name, "..") != 0)
				break;
		}
		if (dp == NULL)
			break;
		snprintf(path, sizeof(path), "%s/%s", dir, dp->d_name);
		must(lstat(path, &st), path);
		if (S_ISDIR(st.st_mode)) {
			found += 1 + check(path, &self);
			must(rmdir(path), path);
		} else {
			if (st.st_nlink == 1)
				found++;
			must(unlink(path), path);
		}
	}
	closedir(d);
	return found;
}

static void
run(const struct race *r, int rounds)
{
	struct stat up;
	pid_t pid[NPROCS];
	int bad = 0, found, i, n, status;

	must(mkdir("race", 0755), "mkdir race");
	must(chdir("race"), "chdir race");
	r->make();
	for (i = 0; i < NPROCS; i++) {
		must(pid[i] = fork(), "fork");
		if (pid[i] == 0) {
			for (n = 0; n < rounds; n++)
				r->proc[i]();
			_exit(0);
		}
	}
	for (i = 0; i < NPROCS; i++) {
		must(waitpid(pid[i], &status, 0), "waitpid");
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
			bad = 1;
	}
	if (bad) {
		errno = 0;
		failed("%s: a process ended badly", r->name);
	}
	must(chdir(".."), "chdir ..");
	must(lstat(".", &up), "lstat .");
	found = check("race", &up);
	if (r->inodes != -1 && found != r->inodes) {
		errno = 0;
		failed("%s: %d inodes are left of %d", r->name, found,
		    r->inodes);
	}
	must(rmdir("race"), "rmdir race");
	printf("renamerace: %s\n", r->name);
	fflush(stdout);
}

int
main(int argc, char *argv[])
{
	const char *errstr;
	size_t i;
	int rounds = 2000;

	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: renamerace directory [rounds]\n");
		return 1;
	}
	if (argc == 3) {
		rounds = strtonum(argv[2], 1, INT_MAX, &errstr);
		if (errstr != NULL)
			errx(1, "rounds is %s: %s", errstr, argv[2]);
	}
	if (chdir(argv[1]) == -1)
		err(1, "%s", argv[1]);
	for (i = 0; i < sizeof(races) / sizeof(races[0]); i++)
		run(&races[i], rounds);
	printf("renamerace: ok %s rounds=%d\n", argv[1], rounds);
	return 0;
}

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
 * difftest: system call probes for `cargo xtask diff-openbsd`.
 *
 * EmiBSD's own test program, not OpenBSD code. The same static binary runs
 * on EmiBSD and on a real OpenBSD, and the outputs are compared line by
 * line, so everything it prints must be deterministic: return values,
 * errno names, file types and modes, sizes, wait statuses. Inode numbers
 * are printed as labels (#1, #2, ...) in order of first appearance within
 * one run; addresses and times are never printed, except times the program
 * set itself.
 *
 * usage: difftest syscalls [sect]   probes (one section of them) in the
 *                                   current directory
 *        difftest regs-load [sec]   amd64: the registers of more processes
 *                                   than CPUs, for some seconds (a smoke's)
 *        difftest syscalls pauth move
 *                                   the pointer authentication keys while
 *                                   processes move between CPUs (a smoke's)
 *        difftest stat path ...     lstat(2) fields of each path
 *        difftest dirents dir       readdir(3) order, types and inodes
 *        difftest truncate path len truncate(2)
 *        difftest utimes path sec   utimes(2), then the times read back
 */

#include <sys/types.h>
#include <sys/auxv.h>
#include <sys/disklabel.h>
#include <sys/dkio.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mtio.h>
#include <sys/queue.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/timeout.h>
#include <sys/tty.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <net/bpf.h>
#include <net/if.h>
#include <net/pfkeyv2.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_divert.h>
#include <netinet/ip_icmp.h>
#include <netinet/ip_mroute.h>
#include <netinet/icmp6.h>
#include <netinet/tcp.h>
#include <netinet/tcp_timer.h>
#include <netinet/tcp_var.h>
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/udp.h>
#include <netinet/udp_var.h>
#include <netinet6/raw_ip6.h>

#include <net/pfvar.h>

#include <arpa/inet.h>

#include <machine/cpu.h>
#include <machine/reg.h>

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __amd64__
/* regs_amd64.c */
void	regs_amd64(const char *);
void	regs_load(int);
int	regs_exec(void);

static const char *self;		/* argv[0] */
#endif

static const char *const errnames[] = {
	[0] = "0",
	[EPERM] = "EPERM", [ENOENT] = "ENOENT", [ESRCH] = "ESRCH",
	[EINTR] = "EINTR", [EIO] = "EIO", [ENXIO] = "ENXIO",
	[E2BIG] = "E2BIG", [ENOEXEC] = "ENOEXEC", [EBADF] = "EBADF",
	[ECHILD] = "ECHILD", [EDEADLK] = "EDEADLK", [ENOMEM] = "ENOMEM",
	[EACCES] = "EACCES", [EFAULT] = "EFAULT", [ENOTBLK] = "ENOTBLK",
	[EBUSY] = "EBUSY", [EEXIST] = "EEXIST", [EXDEV] = "EXDEV",
	[ENODEV] = "ENODEV", [ENOTDIR] = "ENOTDIR", [EISDIR] = "EISDIR",
	[EINVAL] = "EINVAL", [ENFILE] = "ENFILE", [EMFILE] = "EMFILE",
	[ENOTTY] = "ENOTTY", [ETXTBSY] = "ETXTBSY", [EFBIG] = "EFBIG",
	[ENOSPC] = "ENOSPC", [ESPIPE] = "ESPIPE", [EROFS] = "EROFS",
	[EMLINK] = "EMLINK", [EPIPE] = "EPIPE", [EDOM] = "EDOM",
	[ERANGE] = "ERANGE", [EAGAIN] = "EAGAIN",
	[EINPROGRESS] = "EINPROGRESS", [EALREADY] = "EALREADY",
	[ENOTSOCK] = "ENOTSOCK", [EDESTADDRREQ] = "EDESTADDRREQ",
	[EMSGSIZE] = "EMSGSIZE", [EPROTOTYPE] = "EPROTOTYPE",
	[ENOPROTOOPT] = "ENOPROTOOPT", [EPROTONOSUPPORT] = "EPROTONOSUPPORT",
	[ESOCKTNOSUPPORT] = "ESOCKTNOSUPPORT", [EOPNOTSUPP] = "EOPNOTSUPP",
	[EPFNOSUPPORT] = "EPFNOSUPPORT", [EAFNOSUPPORT] = "EAFNOSUPPORT",
	[EADDRINUSE] = "EADDRINUSE", [EADDRNOTAVAIL] = "EADDRNOTAVAIL",
	[ENETDOWN] = "ENETDOWN", [ENETUNREACH] = "ENETUNREACH",
	[ENETRESET] = "ENETRESET", [ECONNABORTED] = "ECONNABORTED",
	[ECONNRESET] = "ECONNRESET", [ENOBUFS] = "ENOBUFS",
	[EISCONN] = "EISCONN", [ENOTCONN] = "ENOTCONN",
	[ESHUTDOWN] = "ESHUTDOWN", [ETOOMANYREFS] = "ETOOMANYREFS",
	[ETIMEDOUT] = "ETIMEDOUT", [ECONNREFUSED] = "ECONNREFUSED",
	[ELOOP] = "ELOOP", [ENAMETOOLONG] = "ENAMETOOLONG",
	[EHOSTDOWN] = "EHOSTDOWN", [EHOSTUNREACH] = "EHOSTUNREACH",
	[ENOTEMPTY] = "ENOTEMPTY", [EPROCLIM] = "EPROCLIM",
	[EUSERS] = "EUSERS", [EDQUOT] = "EDQUOT", [ESTALE] = "ESTALE",
	[EREMOTE] = "EREMOTE", [EBADRPC] = "EBADRPC",
	[ERPCMISMATCH] = "ERPCMISMATCH", [EPROGUNAVAIL] = "EPROGUNAVAIL",
	[EPROGMISMATCH] = "EPROGMISMATCH", [EPROCUNAVAIL] = "EPROCUNAVAIL",
	[ENOLCK] = "ENOLCK", [ENOSYS] = "ENOSYS", [EFTYPE] = "EFTYPE",
	[EAUTH] = "EAUTH", [ENEEDAUTH] = "ENEEDAUTH", [EIPSEC] = "EIPSEC",
	[ENOATTR] = "ENOATTR", [EILSEQ] = "EILSEQ", [ENOMEDIUM] = "ENOMEDIUM",
	[EMEDIUMTYPE] = "EMEDIUMTYPE", [EOVERFLOW] = "EOVERFLOW",
	[ECANCELED] = "ECANCELED", [EIDRM] = "EIDRM", [ENOMSG] = "ENOMSG",
	[ENOTSUP] = "ENOTSUP", [EBADMSG] = "EBADMSG",
	[ENOTRECOVERABLE] = "ENOTRECOVERABLE", [EOWNERDEAD] = "EOWNERDEAD",
	[EPROTO] = "EPROTO",
};

static const char *
ename(int e)
{
	static char buf[32];

	if (e >= 0 && (size_t)e < sizeof(errnames) / sizeof(errnames[0]) &&
	    errnames[e] != NULL)
		return errnames[e];
	snprintf(buf, sizeof(buf), "errno %d", e);
	return buf;
}

/* Prints `name: value`, or `name: -1 ENAME` for a failed call. */
static void
report(const char *name, long r)
{
	if (r == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else
		printf("%s: %ld\n", name, r);
}

#define R(name, expr) do {					\
	errno = 0;						\
	report((name), (long)(expr));				\
} while (0)

/* Like R, for calls whose success value is not deterministic (an fd, an address). */
static void
report_ok(const char *name, int ok)
{
	if (ok)
		printf("%s: ok\n", name);
	else
		printf("%s: -1 %s\n", name, ename(errno));
}

#define OK(name, expr) do {					\
	errno = 0;						\
	report_ok((name), (expr));				\
} while (0)

/* For mmap(2): 0 when it mapped, -1 (errno kept) when it failed. */
#define MAPPED(p) ((p) == MAP_FAILED ? -1 : 0)

static void
section(const char *name)
{
	printf("# %s\n", name);
}

/* Inode labels: #1, #2, ... in order of first appearance. */
static ino_t inos[1024];
static int ninos;

static int
ino_label(ino_t ino)
{
	int i;

	for (i = 0; i < ninos; i++)
		if (inos[i] == ino)
			return i + 1;
	if (ninos < (int)(sizeof(inos) / sizeof(inos[0])))
		inos[ninos++] = ino;
	return ninos;
}

static const char *
ftype(mode_t m)
{
	if (S_ISREG(m))
		return "reg";
	if (S_ISDIR(m))
		return "dir";
	if (S_ISLNK(m))
		return "lnk";
	if (S_ISFIFO(m))
		return "fifo";
	if (S_ISCHR(m))
		return "chr";
	if (S_ISBLK(m))
		return "blk";
	if (S_ISSOCK(m))
		return "sock";
	return "?";
}

static void
print_stat(const char *name, const struct stat *st)
{
	printf("%s: type=%s mode=%04o nlink=%u uid=%u gid=%u size=%lld "
	    "blocks=%lld flags=0x%x ino=#%d\n", name, ftype(st->st_mode),
	    (unsigned)(st->st_mode & 07777), (unsigned)st->st_nlink,
	    (unsigned)st->st_uid, (unsigned)st->st_gid,
	    (long long)st->st_size, (long long)st->st_blocks,
	    (unsigned)st->st_flags, ino_label(st->st_ino));
}

static void
show(const char *path)
{
	struct stat st;

	if (lstat(path, &st) == -1)
		printf("%s: -1 %s\n", path, ename(errno));
	else
		print_stat(path, &st);
}

static void
show_fd(const char *name, int fd)
{
	struct stat st;

	if (fstat(fd, &st) == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else
		print_stat(name, &st);
}

/* Runs `fn` in a child and prints how it ended. */
static void
in_child(const char *name, void (*fn)(void))
{
	pid_t pid;
	int status;

	fflush(stdout);
	pid = fork();
	if (pid == -1) {
		printf("%s: fork: -1 %s\n", name, ename(errno));
		return;
	}
	if (pid == 0) {
		fn();
		fflush(stdout);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) == -1)
		printf("%s: waitpid: -1 %s\n", name, ename(errno));
	else if (WIFEXITED(status))
		printf("%s: exit %d\n", name, WEXITSTATUS(status));
	else if (WIFSIGNALED(status))
		printf("%s: signal %d\n", name, WTERMSIG(status));
	else
		printf("%s: status 0x%x\n", name, status);
}

static char *
repeat(char c, size_t n)
{
	char *s;

	if ((s = malloc(n + 1)) == NULL) {
		printf("difftest: out of memory\n");
		exit(1);
	}
	memset(s, c, n);
	s[n] = '\0';
	return s;
}

static void
t_files(void)
{
	char buf[64];
	struct iovec iov[2];
	char *longname, *longpath;
	int fd, fd2, fd3;
	size_t i;

	section("files");
	R("open missing", open("missing", O_RDONLY));
	fd = open("f", O_CREAT | O_EXCL | O_RDWR, 0644);
	R("open creat excl (lowest fd)", fd);
	R("open creat excl again", open("f", O_CREAT | O_EXCL | O_RDWR, 0644));
	R("write", write(fd, "hello\n", 6));
	R("lseek cur", lseek(fd, 0, SEEK_CUR));
	R("lseek end", lseek(fd, 0, SEEK_END));
	R("lseek bad whence", lseek(fd, 0, 42));
	R("lseek negative", lseek(fd, -100, SEEK_SET));
	R("pread", pread(fd, buf, sizeof(buf), 1));
	R("pread negative offset", pread(fd, buf, 1, -1));
	R("pwrite past eof", pwrite(fd, "x", 1, 70000));
	show_fd("after hole", fd);
	R("ftruncate shrink", ftruncate(fd, 3));
	R("ftruncate negative", ftruncate(fd, -1));
	show_fd("after ftruncate", fd);
	R("lseek past eof", lseek(fd, 100, SEEK_SET));
	R("read at eof", read(fd, buf, sizeof(buf)));
	iov[0].iov_base = "ab";
	iov[0].iov_len = 2;
	iov[1].iov_base = "cde";
	iov[1].iov_len = 3;
	R("writev", writev(fd, iov, 2));
	R("lseek set", lseek(fd, 100, SEEK_SET));
	memset(buf, 0, sizeof(buf));
	iov[0].iov_base = buf;
	iov[0].iov_len = 1;
	iov[1].iov_base = buf + 10;
	iov[1].iov_len = 10;
	R("readv", readv(fd, iov, 2));
	printf("readv data: %c %.4s\n", buf[0], buf + 10);
	R("writev too many", writev(fd, iov, IOV_MAX + 1));

	fd2 = open("f", O_RDONLY);
	OK("open rdonly", fd2 >= 0);
	R("write on rdonly", write(fd2, "x", 1));
	R("ftruncate on rdonly", ftruncate(fd2, 0));
	fd3 = open("f", O_WRONLY | O_APPEND);
	OK("open append", fd3 >= 0);
	R("lseek append to 0", lseek(fd3, 0, SEEK_SET));
	R("write append", write(fd3, "zz", 2));
	R("append offset", lseek(fd3, 0, SEEK_CUR));
	R("read on wronly", read(fd3, buf, 1));
	R("fcntl getfl append", fcntl(fd3, F_GETFL) & (O_ACCMODE | O_APPEND));
	close(fd3);
	close(fd2);

	R("open dir wronly", open(".", O_WRONLY));
	R("open dir rdwr", open(".", O_RDWR));
	R("open O_DIRECTORY on file", open("f", O_RDONLY | O_DIRECTORY));
	R("open trailing slash on file", open("f/", O_RDONLY));
	R("open through a file", open("f/x", O_RDONLY));
	R("open O_CREAT on dir", open(".", O_CREAT | O_RDONLY, 0644));
	R("open bad accmode", open("f", O_ACCMODE));
	R("open empty path", open("", O_RDONLY));
	longname = repeat('n', NAME_MAX + 1);
	R("open name too long", open(longname, O_RDONLY | O_CREAT, 0644));
	longname[NAME_MAX] = '\0';
	fd2 = open(longname, O_RDONLY | O_CREAT, 0644);
	OK("open name NAME_MAX", fd2 >= 0);
	close(fd2);
	R("unlink name NAME_MAX", unlink(longname));
	free(longname);
	longpath = repeat('p', PATH_MAX + 10);
	for (i = 1; i < PATH_MAX + 10; i += 2)
		longpath[i] = '/';
	R("open path too long", open(longpath, O_RDONLY));
	free(longpath);

	R("close -1", close(-1));
	R("close unopened", close(200));
	R("dup (lowest fd)", dup(fd));
	R("dup2 same", dup2(fd, fd));
	R("dup2 huge", dup2(fd, 1000000));
	R("dup2 to 40", dup2(fd, 40));
	R("fcntl getfd", fcntl(fd, F_GETFD));
	R("fcntl setfd", fcntl(fd, F_SETFD, FD_CLOEXEC));
	R("fcntl getfd after", fcntl(fd, F_GETFD));
	R("fcntl getfl", fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND | O_NONBLOCK));
	R("fcntl setfl nonblock", fcntl(fd, F_SETFL, O_NONBLOCK));
	R("fcntl getfl after", fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND | O_NONBLOCK));
	R("fcntl bad cmd", fcntl(fd, 9999));
	R("fcntl bad fd", fcntl(500, F_GETFD));
	R("fcntl dupfd 20", fcntl(fd, F_DUPFD, 20));
	R("fcntl dupfd 20 again", fcntl(fd, F_DUPFD, 20));
	R("fcntl dupfd_cloexec 30", fcntl(fd, F_DUPFD_CLOEXEC, 30));
	R("fcntl getfd of 30", fcntl(30, F_GETFD));
	R("fcntl getfd of 20", fcntl(20, F_GETFD));
	R("fcntl dupfd negative", fcntl(fd, F_DUPFD, -1));
	for (i = 3; i < 64; i++)
		close(i);
}

static void
t_dirs(void)
{
	char buf[PATH_MAX];
	int fd;

	section("directories");
	R("umask", umask(022));
	R("umask again", umask(022));
	R("mkdir d", mkdir("d", 0777));
	show("d");
	R("mkdir d again", mkdir("d", 0777));
	R("mkdir trailing slash", mkdir("e/", 0700));
	show("e");
	R("mkdir under a file", mkdir("f/x", 0777));
	R("mkdir missing parent", mkdir("nope/x", 0777));
	R("mkdir d/sub", mkdir("d/sub", 0755));
	show("d");
	R("rmdir non-empty", rmdir("d"));
	R("rmdir a file", rmdir("f"));
	R("rmdir dot", rmdir("."));
	R("rmdir dotdot", rmdir("d/sub/.."));
	R("rmdir missing", rmdir("missing"));
	R("unlink a dir", unlink("d/sub"));
	R("unlink missing", unlink("missing"));
	R("chdir a file", chdir("f"));
	R("chdir missing", chdir("missing"));
	R("chdir d", chdir("d"));
	OK("getcwd", getcwd(buf, sizeof(buf)) != NULL);
	printf("cwd basename: %s\n", strrchr(buf, '/') ? strrchr(buf, '/') + 1 : buf);
	OK("getcwd 1 byte", getcwd(buf, 1) != NULL);
	OK("getcwd 0 bytes", getcwd(buf, 0) != NULL);
	R("chdir ..", chdir(".."));
	fd = open("d", O_RDONLY | O_DIRECTORY);
	OK("open O_DIRECTORY", fd >= 0);
	R("fchdir", fchdir(fd));
	R("chdir back", chdir(".."));
	R("fchdir on a tty", fchdir(0));
	close(fd);
	R("rmdir d/sub", rmdir("d/sub"));
	R("rmdir d", rmdir("d"));
	R("rmdir e", rmdir("e"));
}

static void
t_links(void)
{
	struct stat st;
	char buf[PATH_MAX + 2];
	char *longtarget;
	int fd;

	section("links and renames");
	R("link f g", link("f", "g"));
	show("f");
	show("g");
	R("link f g again", link("f", "g"));
	R("link missing", link("missing", "x"));
	R("mkdir dl", mkdir("dl", 0755));
	R("link a dir", link("dl", "dlink"));
	R("link into missing dir", link("f", "nope/x"));
	R("symlink f s", symlink("f", "s"));
	R("symlink again", symlink("f", "s"));
	show("s");
	memset(buf, 0, sizeof(buf));
	R("readlink s", readlink("s", buf, sizeof(buf)));
	printf("readlink s data: %s\n", buf);
	R("readlink short buffer", readlink("s", buf, 0));
	R("readlink a file", readlink("f", buf, sizeof(buf)));
	R("readlink missing", readlink("missing", buf, sizeof(buf)));
	R("symlink loop1", symlink("loop2", "loop1"));
	R("symlink loop2", symlink("loop1", "loop2"));
	R("open loop", open("loop1", O_RDONLY));
	R("open O_NOFOLLOW on symlink", open("s", O_RDONLY | O_NOFOLLOW));
	R("symlink dangling", symlink("target-missing", "dang"));
	R("open dangling", open("dang", O_RDONLY));
	fd = open("dang", O_RDWR | O_CREAT, 0600);
	OK("open dangling O_CREAT", fd >= 0);
	close(fd);
	show("target-missing");
	R("open dangling O_CREAT|O_EXCL", open("dang", O_RDWR | O_CREAT | O_EXCL, 0600));
	longtarget = repeat('t', PATH_MAX);
	R("symlink target PATH_MAX", symlink(longtarget, "longlink"));
	free(longtarget);
	R("symlink empty target", symlink("", "emptylink"));
	R("open empty symlink", open("emptylink", O_RDONLY));

	R("rename f h", rename("f", "h"));
	R("rename h h", rename("h", "h"));
	R("rename missing", rename("missing", "x"));
	R("rename h g (same inode)", rename("h", "g"));
	show("h");
	show("g");
	R("mkdir r1", mkdir("r1", 0755));
	R("mkdir r1/in", mkdir("r1/in", 0755));
	R("mkdir r2", mkdir("r2", 0755));
	R("rename file over dir", rename("g", "r2"));
	R("rename dir over file", rename("r2", "g"));
	R("rename dir into itself", rename("r1", "r1/in/x"));
	R("rename dir over non-empty dir", rename("r2", "r1"));
	R("rename dir over empty dir", rename("r1", "r2"));
	show("r2");
	R("rename dot", rename(".", "x"));
	R("rename to dotdot", rename("r2", "r2/in/.."));
	R("rename trailing slash file", rename("g/", "g2"));
	R("rename dir trailing slash", rename("r2/", "r3/"));
	R("rename symlink", rename("s", "s2"));
	show("s2");

	section("at-calls");
	fd = open(".", O_RDONLY | O_DIRECTORY);
	if (fstatat(fd, "s2", &st, AT_SYMLINK_NOFOLLOW) == 0)
		print_stat("fstatat s2 nofollow", &st);
	if (fstatat(fd, "s2", &st, 0) == -1)
		printf("fstatat s2 follow: -1 %s\n", ename(errno));
	else
		print_stat("fstatat s2 follow", &st);
	close(fd);
	R("fstatat bad flag", fstatat(AT_FDCWD, "g", &st, 0x4000));
	R("openat closed fd", openat(77, "g", O_RDONLY));
	R("openat tty as dirfd", openat(0, "g", O_RDONLY));
	fd = openat(77, "/", O_RDONLY);
	OK("openat absolute ignores fd", fd >= 0);
	close(fd);
	R("unlinkat removedir on file", unlinkat(AT_FDCWD, "g", AT_REMOVEDIR));
	R("unlinkat bad flag", unlinkat(AT_FDCWD, "g", 0x4000));
	R("linkat follow", linkat(AT_FDCWD, "s2", AT_FDCWD, "viafollow", AT_SYMLINK_FOLLOW));
	R("linkat nofollow", linkat(AT_FDCWD, "s2", AT_FDCWD, "vianofollow", 0));
	show("viafollow");
	show("vianofollow");
	R("faccessat F_OK", faccessat(AT_FDCWD, "g", F_OK, 0));
	R("faccessat bad mode", faccessat(AT_FDCWD, "g", 0x100, 0));
	R("mkdirat", mkdirat(AT_FDCWD, "ma", 0700));
	R("renameat", renameat(AT_FDCWD, "ma", AT_FDCWD, "mb"));
	R("unlinkat removedir", unlinkat(AT_FDCWD, "mb", AT_REMOVEDIR));
}

/* Named pipes on the file system (fifofs). */
static void
t_fifo(void)
{
	int fd;

	section("fifo");
	R("mkfifo p", mkfifo("p", 0644));
	show("p");
	R("open fifo wronly nonblock no reader", open("p", O_WRONLY | O_NONBLOCK));
	fd = open("p", O_RDONLY | O_NONBLOCK);
	OK("open fifo rdonly nonblock", fd >= 0);
	close(fd);
	R("mkfifo existing", mkfifo("p", 0644));
	R("unlink p", unlink("p"));
}

static void
print_times(const char *path)
{
	struct stat st;

	if (stat(path, &st) == -1)
		printf("%s times: -1 %s\n", path, ename(errno));
	else
		printf("%s times: atime %lld.%09ld mtime %lld.%09ld\n", path,
		    (long long)st.st_atim.tv_sec, st.st_atim.tv_nsec,
		    (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
}

static void
t_perms(void)
{
	struct timeval tv[2];
	struct timespec ts[2];
	int fd;

	section("permissions and times");
	fd = open("pm", O_CREAT | O_RDWR, 0666);
	show("pm");
	R("chmod 0", chmod("pm", 0));
	show("pm");
	R("access R_OK as root", access("pm", R_OK));
	R("access X_OK no x bit", access("pm", X_OK));
	R("chmod 0755", chmod("pm", 0755));
	R("access X_OK", access("pm", X_OK));
	R("access bad mode", access("pm", 0x100));
	R("chmod sticky+setgid", chmod("pm", 03755));
	show("pm");
	R("fchmod 0600", fchmod(fd, 0600));
	R("chown 1000 1000", chown("pm", 1000, 1000));
	show("pm");
	R("fchown -1 -1", fchown(fd, -1, -1));
	R("chmod 04755 after chown", chmod("pm", 04755));
	show("pm");
	R("lchown symlink", lchown("s2", 5, 5));
	show("s2");
	R("chmod missing", chmod("missing", 0644));
	R("chflags nodump", chflags("pm", UF_NODUMP));
	show("pm");
	R("chflags 0", chflags("pm", 0));

	R("truncate 100", truncate("pm", 100));
	show("pm");
	R("truncate negative", truncate("pm", -1));
	R("truncate a dir", truncate(".", 0));
	R("truncate missing", truncate("missing", 0));

	tv[0].tv_sec = 1000000000;
	tv[0].tv_usec = 0;
	tv[1].tv_sec = 1000000001;
	tv[1].tv_usec = 500000;
	R("utimes", utimes("pm", tv));
	print_times("pm");
	ts[0].tv_sec = 1200000000;
	ts[0].tv_nsec = 123456789;
	ts[1].tv_sec = 0;
	ts[1].tv_nsec = UTIME_OMIT;
	R("futimens omit mtime", futimens(fd, ts));
	print_times("pm");
	ts[0].tv_nsec = 1000000000;
	R("futimens bad nsec", futimens(fd, ts));
	R("utimensat bad flag", utimensat(AT_FDCWD, "pm", NULL, 0x4000));
	close(fd);
}

static void
child_setuid(void)
{
	int fd;

	if (setuid(1000) == -1) {
		printf("setuid: -1 %s\n", ename(errno));
		return;
	}
	R("child setuid back to 0", setuid(0));
	R("child open root's 0600 file", open("secret", O_RDONLY));
	R("child chmod not owner", chmod("secret", 0777));
	R("child unlink in root's 0755 dir", unlink("secret"));
	R("child mkdir in root's dir", mkdir("x", 0755));
	fd = open("pm", O_RDONLY);
	OK("child open its own file", fd >= 0);
	R("child chown to root", chown("pm", 0, 0));
	R("child kill pid 1", kill(1, 0));
}

/*
 * As a user, no process left under RLIMIT_NPROC: fork(2) fails EAGAIN
 * (kern_fork.c's check, skipped for root); acct(2) is root's (EPERM).
 */
static void
child_nproc(void)
{
	struct rlimit rl = { 0, 0 };
	pid_t pid;

	if (setuid(1000) == -1) {
		printf("setuid: -1 %s\n", ename(errno));
		return;
	}
	R("child acct as a user", acct("x"));
	R("child setrlimit NPROC 0", setrlimit(RLIMIT_NPROC, &rl));
	fflush(stdout);
	errno = 0;
	pid = fork();
	if (pid == 0)
		_exit(0);
	if (pid > 0) {
		waitpid(pid, NULL, 0);
		printf("child fork over RLIMIT_NPROC: 0\n");
	} else
		printf("child fork over RLIMIT_NPROC: -1 %s\n", ename(errno));
}

static void
child_term(void)
{
	raise(SIGTERM);
}

static void
child_exit7(void)
{
	fflush(stdout);
	_exit(7);
}

static void
child_pledge(void)
{
	R("child pledge stdio", pledge("stdio", NULL));
	fflush(stdout);
	open("pm", O_RDONLY);
	printf("child survived open under pledge\n");
}

static void
child_pledge_bad(void)
{
	R("child pledge bogus promise", pledge("stdio bogus", NULL));
}

static void
child_unveil(void)
{
	int fd;

	R("child unveil . r", unveil(".", "r"));
	R("child unveil lock", unveil(NULL, NULL));
	R("child open outside unveil", open("/etc/passwd", O_RDONLY));
	fd = open("pm", O_RDONLY);
	OK("child open inside unveil", fd >= 0);
	R("child open inside for write", open("pm", O_WRONLY));
	R("child unveil after lock", unveil("/", "r"));
}

static void
child_segv(void)
{
	volatile char *p;

	p = mmap(NULL, 4096, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);
	if (p == MAP_FAILED)
		return;
	p[0] = 1;
}

static void
child_sigbus(void)
{
	volatile char *p;
	int fd;

	fd = open("small", O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (write(fd, "x", 1) != 1)
		return;
	p = mmap(NULL, 3 * 4096, PROT_READ, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		printf("mmap small: -1 %s\n", ename(errno));
		return;
	}
	printf("byte 0: %c\n", p[0]);
	fflush(stdout);
	printf("past eof page byte: %d\n", p[2 * 4096]);
}

static volatile sig_atomic_t got_usr1;

static void
on_usr1(int sig)
{
	(void)sig;
	got_usr1++;
}

static void
write_file(const char *path, mode_t mode, const char *text)
{
	int fd;

	if ((fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)) == -1)
		return;
	if (write(fd, text, strlen(text)) == -1)
		printf("write %s: -1 %s\n", path, ename(errno));
	close(fd);
}

static void
t_procs(void)
{
	struct sigaction sa;
	sigset_t set, old, pend;
	struct timespec ts;
	struct rlimit rl;
	struct itimerval itv;
	char *argv[] = { "x", NULL };
	char *envp[] = { NULL };
	char e[300];
	pid_t pid;
	int status, p[2];

	section("processes and signals");
	write_file("secret", 0600, "");
	chown("pm", 1000, 1000);
	in_child("setuid child", child_setuid);
	in_child("RLIMIT_NPROC child", child_nproc);
	in_child("raise SIGTERM", child_term);
	in_child("exit 7", child_exit7);
	in_child("pledge stdio then open", child_pledge);
	in_child("pledge bogus", child_pledge_bad);
	in_child("unveil", child_unveil);
	in_child("write to a PROT_READ page", child_segv);
	R("waitpid no children", waitpid(-1, &status, 0));
	R("waitpid WNOHANG no children", waitpid(-1, &status, WNOHANG));
	if (pipe(p) == 0) {
		fflush(stdout);
		if ((pid = fork()) == 0) {
			char c;

			close(p[1]);
			(void)read(p[0], &c, 1);
			_exit(3);
		}
		close(p[0]);
		R("waitpid WNOHANG running child", waitpid(pid, &status, WNOHANG));
		close(p[1]);
		R("waitpid child", waitpid(pid, &status, 0) == pid ? 0 : -1);
		printf("child status: exit %d\n", WEXITSTATUS(status));
	}
	R("waitpid bad options", waitpid(-1, &status, 0x10000));
	R("kill unused pid", kill(99998, 0));
	R("kill bad signal", kill(getpid(), 999));
	R("kill self 0", kill(getpid(), 0));
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_usr1;
	R("sigaction SIGKILL", sigaction(SIGKILL, &sa, NULL));
	R("sigaction SIGSTOP", sigaction(SIGSTOP, &sa, NULL));
	R("sigaction 0", sigaction(0, &sa, NULL));
	R("sigaction 999", sigaction(999, &sa, NULL));
	R("sigaction SIGUSR1", sigaction(SIGUSR1, &sa, NULL));
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	R("sigprocmask block", sigprocmask(SIG_BLOCK, &set, &old));
	R("raise SIGUSR1", raise(SIGUSR1));
	printf("handled while blocked: %d\n", (int)got_usr1);
	sigpending(&pend);
	printf("pending: %d\n", sigismember(&pend, SIGUSR1));
	R("sigprocmask unblock", sigprocmask(SIG_SETMASK, &old, NULL));
	printf("handled after unblock: %d\n", (int)got_usr1);
	R("sigprocmask bad how", sigprocmask(99, &set, NULL));

	R("execve missing", execve("/nonexistent/x", argv, envp));
	write_file("noexec", 0644, "#!/bin/sh\n");
	R("execve without x bit", execve("noexec", argv, envp));
	R("execve a dir", execve(".", argv, envp));
	write_file("garbage", 0755, "\177ELF garbage garbage garbage");
	R("execve garbage", execve("garbage", argv, envp));

	ts.tv_sec = -1;
	ts.tv_nsec = 0;
	R("nanosleep negative", nanosleep(&ts, NULL));
	ts.tv_sec = 0;
	ts.tv_nsec = 1000000000;
	R("nanosleep bad nsec", nanosleep(&ts, NULL));
	R("clock_gettime bad clock", clock_gettime(999, &ts));
	R("clock_gettime monotonic", clock_gettime(CLOCK_MONOTONIC, &ts));
	memset(&itv, 0, sizeof(itv));
	R("setitimer bad which", setitimer(99, &itv, NULL));
	R("getrlimit bad", getrlimit(999, &rl));
	if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
		rl.rlim_cur = rl.rlim_max + 1;
		R("setrlimit soft over hard", setrlimit(RLIMIT_NOFILE, &rl));
	}
	R("issetugid", issetugid());
	R("getpriority bad which", getpriority(99, 0));
	R("setpriority bad which", setpriority(99, 0, 0));
	{
		struct rusage ru;

		R("getrusage bad who", getrusage(99, &ru));
	}
	R("getentropy 256 bytes", getentropy(e, 256));
	R("getentropy 257 bytes", getentropy(e, 257));
}

static volatile sig_atomic_t got_alrm, got_usr2, usr2_on_altstack;
static char *altbase;
static size_t altsize;

static void
on_alrm(int sig)
{
	(void)sig;
	got_alrm++;
}

static void
on_usr2(int sig)
{
	char here;

	(void)sig;
	got_usr2++;
	usr2_on_altstack = (&here >= altbase && &here < altbase + altsize);
}

/* Waits up to 2 s for child `pid` to stop; whether it did. */
static int
stops_within(pid_t pid)
{
	struct timespec ts = { 0, 20000000 };
	int i, status;

	for (i = 0; i < 100; i++) {
		if (waitpid(pid, &status, WUNTRACED | WNOHANG) == pid)
			return WIFSTOPPED(status) ? WSTOPSIG(status) : -1;
		nanosleep(&ts, NULL);
	}
	return 0;
}

static void
child_priority(void)
{
	R("sched_yield", sched_yield());
	R("setpriority self 5", setpriority(PRIO_PROCESS, 0, 5));
	errno = 0;
	R("getpriority self", getpriority(PRIO_PROCESS, 0));
	R("setpriority bad which", setpriority(99, 0, 5));
}

/*
 * Job control and delivery (N4.5b): stop and continue a sleeping child, SIGTSTP to a job of
 * its own, sigsuspend(2), the alternate signal stack, a signal interrupting nanosleep(2), and
 * the priorities.
 */
static void
t_signals(void)
{
	struct sigaction sa;
	struct timespec ts, rem;
	sigset_t set, empty, old;
	stack_t ss, oss;
	pid_t pid;
	int status, p[2], q[2];
	char c;

	section("signals");

	/* A child asleep in read(2), stopped and continued; it exits when the pipe closes. */
	if (pipe(p) == 0) {
		fflush(stdout);
		if ((pid = fork()) == 0) {
			close(p[1]);
			(void)read(p[0], &c, 1);
			_exit(0);
		}
		close(p[0]);
		R("kill SIGSTOP", kill(pid, SIGSTOP));
		R("waitpid WUNTRACED", waitpid(pid, &status, WUNTRACED) == pid ? 0 : -1);
		printf("stopped %d signal %d\n", WIFSTOPPED(status), WSTOPSIG(status));
		R("kill SIGCONT", kill(pid, SIGCONT));
		R("waitpid WCONTINUED", waitpid(pid, &status, WCONTINUED) == pid ? 0 : -1);
		printf("continued %d\n", WIFCONTINUED(status));
		close(p[1]);
		R("waitpid exit", waitpid(pid, &status, 0) == pid ? 0 : -1);
		printf("exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	}

	/* SIGTSTP to a child in a process group of its own (in this session: not orphaned). */
	if (pipe(q) == 0) {
		fflush(stdout);
		if ((pid = fork()) == 0) {
			setpgid(0, 0);
			close(q[0]);
			(void)write(q[1], "r", 1);
			for (;;)
				pause();
		}
		close(q[1]);
		(void)read(q[0], &c, 1);
		close(q[0]);
		R("kill SIGTSTP", kill(pid, SIGTSTP));
		printf("tstp stopped by signal %d\n", stops_within(pid));
		R("kill SIGKILL", kill(pid, SIGKILL));
		R("waitpid killed", waitpid(pid, &status, 0) == pid ? 0 : -1);
		printf("killed %d signal %d\n", WIFSIGNALED(status), WTERMSIG(status));
	}

	/* sigsuspend(2) returns at once for a pending signal it unblocks, after its handler. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_usr1;
	sigaction(SIGUSR1, &sa, NULL);
	got_usr1 = 0;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigemptyset(&empty);
	sigprocmask(SIG_BLOCK, &set, &old);
	R("raise SIGUSR1 blocked", raise(SIGUSR1));
	R("sigsuspend", sigsuspend(&empty));
	printf("handled in sigsuspend: %d\n", (int)got_usr1);
	sigprocmask(SIG_SETMASK, &old, NULL);

	/* The alternate signal stack: refused below MINSIGSTKSZ, then a handler runs on it. */
	altsize = SIGSTKSZ;
	if ((altbase = malloc(altsize)) != NULL) {
		ss.ss_sp = altbase;
		ss.ss_size = MINSIGSTKSZ - 1;
		ss.ss_flags = 0;
		R("sigaltstack too small", sigaltstack(&ss, NULL));
		ss.ss_flags = SS_ONSTACK;
		R("sigaltstack bad flags", sigaltstack(&ss, NULL));
		ss.ss_size = altsize;
		ss.ss_flags = 0;
		R("sigaltstack", sigaltstack(&ss, &oss));
		printf("old stack disabled %d\n", (oss.ss_flags & SS_DISABLE) != 0);
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_usr2;
		sa.sa_flags = SA_ONSTACK;
		sigaction(SIGUSR2, &sa, NULL);
		R("raise SIGUSR2", raise(SIGUSR2));
		printf("handled %d on altstack %d\n", (int)got_usr2, (int)usr2_on_altstack);
		ss.ss_flags = SS_DISABLE;
		R("sigaltstack disable", sigaltstack(&ss, NULL));
		R("sigaltstack query", sigaltstack(NULL, &oss));
		printf("now disabled %d\n", (oss.ss_flags & SS_DISABLE) != 0);
		free(altbase);
	}

	/* A caught SIGALRM interrupts nanosleep(2), which reports the time left. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alrm;
	sigaction(SIGALRM, &sa, NULL);
	alarm(1);
	ts.tv_sec = 3;
	ts.tv_nsec = 0;
	memset(&rem, 0, sizeof(rem));
	R("nanosleep interrupted", nanosleep(&ts, &rem));
	printf("alarm handled %d, time left %d\n", (int)got_alrm,
	    rem.tv_sec > 0 || rem.tv_nsec > 0);

	in_child("priorities", child_priority);
}

static void
t_ipc(void)
{
	struct sockaddr_un sun;
	struct kevent kev, out;
	struct timespec zero = { 0, 0 };
	struct pollfd pfd;
	char buf[16];
	int p[2], sv[2], s, s2, kq, n, type;
	socklen_t len;

	section("pipes, sockets, kqueue");
	signal(SIGPIPE, SIG_IGN);
	R("pipe", pipe(p));
	R("write pipe", write(p[1], "12345", 5));
	R("FIONREAD", ioctl(p[0], FIONREAD, &n) == 0 ? n : -1);
	show_fd("pipe fstat", p[0]);
	R("lseek pipe", lseek(p[0], 0, SEEK_SET));
	pfd.fd = p[0];
	pfd.events = POLLIN | POLLOUT;
	R("poll pipe", poll(&pfd, 1, 0));
	printf("poll revents: 0x%x\n", pfd.revents);
	R("read pipe", read(p[0], buf, sizeof(buf)));
	R("set nonblock", fcntl(p[0], F_SETFL, O_NONBLOCK));
	R("read empty nonblock", read(p[0], buf, sizeof(buf)));
	R("write to read end", write(p[0], "x", 1));
	close(p[0]);
	R("write no reader", write(p[1], "x", 1));
	close(p[1]);
	R("pipe2 cloexec", pipe2(p, O_CLOEXEC));
	R("pipe2 getfd", fcntl(p[0], F_GETFD));
	close(p[0]);
	close(p[1]);
	R("pipe2 bad flag", pipe2(p, 0x40000000));

	R("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	R("send", write(sv[0], "hi", 2));
	R("recv", read(sv[1], buf, sizeof(buf)));
	R("shutdown wr", shutdown(sv[0], SHUT_WR));
	R("read after peer shutdown", read(sv[1], buf, sizeof(buf)));
	R("write after shutdown", write(sv[0], "x", 1));
	R("shutdown bad how", shutdown(sv[0], 7));
	len = sizeof(type);
	R("getsockopt SO_TYPE",
	    getsockopt(sv[1], SOL_SOCKET, SO_TYPE, &type, &len) == 0 ? type : -1);
	R("getsockopt bad level", getsockopt(sv[1], 9999, SO_TYPE, &type, &len));
	R("getsockopt on a tty", getsockopt(0, SOL_SOCKET, SO_TYPE, &type, &len));
	close(sv[0]);
	close(sv[1]);
	R("socket bad domain", socket(9999, SOCK_STREAM, 0));
	R("socket bad type", socket(AF_INET, 99, 0));
	R("socket stream udp", socket(AF_INET, SOCK_STREAM, IPPROTO_UDP));
	R("socket unix proto 5", socket(AF_UNIX, SOCK_STREAM, 5));
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "nosock", sizeof(sun.sun_path));
	R("connect missing", connect(s, (struct sockaddr *)&sun, sizeof(sun)));
	strlcpy(sun.sun_path, "g", sizeof(sun.sun_path));
	R("connect to a file", connect(s, (struct sockaddr *)&sun, sizeof(sun)));
	strlcpy(sun.sun_path, "sock", sizeof(sun.sun_path));
	R("bind", bind(s, (struct sockaddr *)&sun, sizeof(sun)));
	show("sock");
	s2 = socket(AF_UNIX, SOCK_STREAM, 0);
	R("bind in use", bind(s2, (struct sockaddr *)&sun, sizeof(sun)));
	R("connect not listening", connect(s2, (struct sockaddr *)&sun, sizeof(sun)));
	R("listen", listen(s, 5));
	R("connect", connect(s2, (struct sockaddr *)&sun, sizeof(sun)));
	R("connect again", connect(s2, (struct sockaddr *)&sun, sizeof(sun)));
	close(s2);
	close(s);
	s = socket(AF_UNIX, SOCK_DGRAM, 0);
	R("listen on dgram", listen(s, 5));
	R("accept on dgram", accept(s, NULL, NULL));
	close(s);
	R("accept on a tty", accept(0, NULL, NULL));

	kq = kqueue();
	OK("kqueue", kq >= 0);
	R("pipe for kqueue", pipe(p));
	R("write 3", write(p[1], "abc", 3));
	EV_SET(&kev, p[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("kevent add", kevent(kq, &kev, 1, NULL, 0, NULL));
	R("kevent poll", kevent(kq, NULL, 0, &out, 1, &zero));
	printf("kevent data: %lld filter %d\n", (long long)out.data, out.filter);
	EV_SET(&kev, 300, EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("kevent bad fd", kevent(kq, &kev, 1, NULL, 0, NULL));
	memset(&out, 0, sizeof(out));
	R("kevent bad fd with eventlist", kevent(kq, &kev, 1, &out, 1, &zero));
	printf("kevent error: flags 0x%x data %s\n", out.flags & EV_ERROR,
	    ename((int)out.data));
	EV_SET(&kev, p[0], 999, EV_ADD, 0, 0, NULL);
	R("kevent bad filter", kevent(kq, &kev, 1, NULL, 0, NULL));
	EV_SET(&kev, p[0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
	R("kevent delete", kevent(kq, &kev, 1, NULL, 0, NULL));
	R("kevent delete again", kevent(kq, &kev, 1, NULL, 0, NULL));
	close(p[0]);
	close(p[1]);
	close(kq);
}

static void
on_alarm(int sig)
{
	(void)sig;
}

/* Arms a one-shot ITIMER_REAL of 50 ms whose SIGALRM interrupts (no SA_RESTART). */
static void
alarm_soon(void)
{
	struct itimerval it;
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_alarm;
	sigaction(SIGALRM, &sa, NULL);
	memset(&it, 0, sizeof(it));
	it.it_value.tv_usec = 50000;
	setitimer(ITIMER_REAL, &it, NULL);
}

/* One event of `kq` without waiting: the count, and the event's filter, flags and fflags. */
static void
kq_one(const char *name, int kq, struct kevent *out)
{
	struct timespec zero = { 0, 0 };

	memset(out, 0, sizeof(*out));
	R(name, kevent(kq, NULL, 0, out, 1, &zero));
}

static void
t_kqueue(void)
{
	struct kevent kev, out;
	struct timespec zero = { 0, 0 }, ts;
	struct timeval tv;
	struct pollfd pfd;
	fd_set rs;
	sigset_t mask;
	pid_t pid;
	int p[2], kq, kq2, status, n;

	section("kqueue, select, poll");

	/* EVFILT_PROC on a child: NOTE_EXIT with its wait status. */
	kq = kqueue();
	OK("kqueue", kq >= 0);
	if ((pid = fork()) == 0) {
		usleep(100000);
		_exit(7);
	}
	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	R("kevent proc add", kevent(kq, &kev, 1, NULL, 0, NULL));
	memset(&out, 0, sizeof(out));
	R("kevent proc wait", kevent(kq, NULL, 0, &out, 1, NULL));
	printf("proc event: filter %d fflags 0x%x data 0x%llx ident is child %d\n",
	    out.filter, out.fflags, (long long)out.data, out.ident == (uintptr_t)pid);
	R("waitpid", waitpid(pid, &status, 0) == pid ? WEXITSTATUS(status) : -1);
	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	R("kevent proc gone", kevent(kq, &kev, 1, NULL, 0, NULL));
	EV_SET(&kev, 1, EVFILT_PROC, EV_ADD, 0x00ff0000, 0, NULL);
	R("kevent proc bad fflags", kevent(kq, &kev, 1, NULL, 0, NULL));

	/* NOTE_TRACK: the child's fork reports NOTE_FORK and makes a NOTE_CHILD knote. */
	if ((pid = fork()) == 0) {
		usleep(100000);
		if (fork() == 0)
			_exit(0);
		wait(NULL);
		_exit(0);
	}
	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD, NOTE_FORK | NOTE_TRACK | NOTE_EXIT,
	    0, NULL);
	R("kevent track add", kevent(kq, &kev, 1, NULL, 0, NULL));
	waitpid(pid, &status, 0);
	usleep(100000);
	for (n = 0; n < 4; n++) {
		kq_one("kevent track collect", kq, &out);
		if (out.filter == 0)
			break;
		printf("track event: fflags 0x%x child-of-tracked %d\n",
		    out.fflags & (NOTE_FORK | NOTE_EXIT | NOTE_CHILD | NOTE_TRACKERR),
		    (out.fflags & NOTE_CHILD) != 0 && out.ident != (uintptr_t)pid);
	}
	close(kq);

	/* A kqueue watching a kqueue: readable when the inner one has an event. */
	kq = kqueue();
	kq2 = kqueue();
	R("pipe", pipe(p));
	EV_SET(&kev, p[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("inner add", kevent(kq2, &kev, 1, NULL, 0, NULL));
	EV_SET(&kev, kq2, EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("outer add", kevent(kq, &kev, 1, NULL, 0, NULL));
	kq_one("outer before", kq, &out);
	R("write", write(p[1], "abc", 3));
	memset(&out, 0, sizeof(out));
	ts.tv_sec = 1;
	ts.tv_nsec = 0;
	R("outer after", kevent(kq, NULL, 0, &out, 1, &ts));
	printf("outer event: filter %d data %lld\n", out.filter, (long long)out.data);
	show_fd("kqueue fstat", kq2);
	EV_SET(&kev, kq2, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	R("kqueue write filter", kevent(kq, &kev, 1, NULL, 0, NULL));
	R("read kqueue", read(kq2, &n, sizeof(n)));
	R("write kqueue", write(kq2, &n, sizeof(n)));
	R("ioctl kqueue", ioctl(kq2, FIONREAD, &n));
	close(kq2);
	close(kq);

	/* EV_* errors: ENOENT, EBADF, EINVAL. */
	kq = kqueue();
	EV_SET(&kev, p[0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
	R("delete missing", kevent(kq, &kev, 1, NULL, 0, NULL));
	EV_SET(&kev, p[0], EVFILT_READ, EV_ENABLE, 0, 0, NULL);
	R("enable missing", kevent(kq, &kev, 1, NULL, 0, NULL));
	EV_SET(&kev, p[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("kevent on a pipe fd", kevent(p[0], &kev, 1, NULL, 0, NULL));
	R("kevent bad nchanges", kevent(kq, &kev, -1, NULL, 0, NULL));
	ts.tv_sec = 0;
	ts.tv_nsec = 1000000000;
	R("kevent bad timeout", kevent(kq, NULL, 0, &out, 1, &ts));
	EV_SET(&kev, 1, EVFILT_USER, EV_ADD, NOTE_TRIGGER, 0, NULL);
	R("user add triggered", kevent(kq, &kev, 1, NULL, 0, NULL));
	kq_one("user collect", kq, &out);
	printf("user event: filter %d fflags 0x%x\n", out.filter, out.fflags);
	EV_SET(&kev, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 10, NULL);
	R("timer add", kevent(kq, &kev, 1, NULL, 0, NULL));
	memset(&out, 0, sizeof(out));
	R("timer wait", kevent(kq, NULL, 0, &out, 1, NULL));
	printf("timer event: filter %d data %lld\n", out.filter, (long long)out.data);
	R("kqueue1 bad flags", kqueue1(0x40000000));
	close(kq);

	/* select, pselect, ppoll on a pipe: ready, timeout 0, EINTR by SIGALRM. */
	FD_ZERO(&rs);
	FD_SET(p[0], &rs);
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	R("select ready", select(p[0] + 1, &rs, NULL, NULL, &tv));
	R("read 3", read(p[0], &n, 3));
	FD_ZERO(&rs);
	FD_SET(p[0], &rs);
	R("select timeout 0", select(p[0] + 1, &rs, NULL, NULL, &tv));
	R("select bit after timeout", FD_ISSET(p[0], &rs));
	FD_ZERO(&rs);
	FD_SET(p[0], &rs);
	alarm_soon();
	R("select EINTR", select(p[0] + 1, &rs, NULL, NULL, NULL));
	tv.tv_usec = 1000000;
	R("select bad timeval", select(p[0] + 1, &rs, NULL, NULL, &tv));
	R("select bad nd", select(-1, NULL, NULL, NULL, NULL));
	FD_ZERO(&rs);
	FD_SET(p[0], &rs);
	sigemptyset(&mask);
	alarm_soon();
	R("pselect EINTR", pselect(p[0] + 1, &rs, NULL, NULL, NULL, &mask));
	pfd.fd = p[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	R("ppoll timeout 0", ppoll(&pfd, 1, &zero, NULL));
	alarm_soon();
	R("ppoll EINTR", ppoll(&pfd, 1, NULL, &mask));
	R("poll bad timeout", poll(&pfd, 1, -2));

	/* poll on a pipe whose writer is gone: POLLHUP. */
	close(p[1]);
	pfd.revents = 0;
	R("poll closed peer", poll(&pfd, 1, 0));
	printf("poll closed peer revents: 0x%x\n", pfd.revents);
	close(p[0]);
	pfd.revents = 0;
	R("poll closed fd", poll(&pfd, 1, 0));
	printf("poll closed fd revents: 0x%x\n", pfd.revents);
	signal(SIGALRM, SIG_DFL);
}

static void
t_memory(void)
{
	char *p;
	int fd;

	section("memory");
	R("mmap len 0", MAPPED(mmap(NULL, 0, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0)));
	p = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	OK("mmap anon", p != MAP_FAILED);
	if (p == MAP_FAILED)
		return;
	p[4096] = 'z';
	R("mprotect read", mprotect(p, 4096, PROT_READ));
	R("mprotect misaligned", mprotect(p + 1, 4096, PROT_READ));
	R("munmap misaligned", munmap(p + 1, 4096));
	R("madvise bad", madvise(p, 4096, 999));
	R("minherit bad", minherit(p, 4096, 999));
	R("munmap", munmap(p, 4 * 4096));
	R("mmap shared+private", MAPPED(mmap(NULL, 4096, PROT_READ,
	    MAP_SHARED | MAP_PRIVATE | MAP_ANON, -1, 0)));
	R("mmap write+exec", MAPPED(mmap(NULL, 4096, PROT_WRITE | PROT_EXEC,
	    MAP_ANON | MAP_PRIVATE, -1, 0)));
}

/* Mappings of files and descriptors. */
static void
t_mmapfile(void)
{
	int fd;

	section("mmapfile");
	R("mmap bad fd", MAPPED(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 77, 0)));
	fd = open("pm", O_RDONLY);
	R("mmap shared write on rdonly fd",
	    MAPPED(mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, fd, 0)));
	R("mmap misaligned offset",
	    MAPPED(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 1)));
	close(fd);
	fd = open(".", O_RDONLY);
	R("mmap a dir", MAPPED(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0)));
	close(fd);
	in_child("read past eof of a mapping", child_sigbus);
}

static void
t_sysctl(void)
{
	int mib[2], v;
	char s[64];
	size_t len;

	section("sysctl");
	mib[0] = CTL_HW;
	mib[1] = HW_PAGESIZE;
	len = sizeof(v);
	R("hw.pagesize", sysctl(mib, 2, &v, &len, NULL, 0) == 0 ? v : -1);
	mib[0] = CTL_KERN;
	mib[1] = KERN_ARGMAX;
	len = sizeof(v);
	R("kern.argmax", sysctl(mib, 2, &v, &len, NULL, 0) == 0 ? v : -1);
	mib[1] = KERN_MAXPARTITIONS;
	len = sizeof(v);
	R("kern.maxpartitions", sysctl(mib, 2, &v, &len, NULL, 0) == 0 ? v : -1);
	mib[1] = 99999;
	R("kern.99999", sysctl(mib, 2, &v, &len, NULL, 0));
	R("empty name", sysctl(mib, 0, &v, &len, NULL, 0));
	mib[1] = KERN_OSTYPE;
	len = 2;
	R("kern.ostype short buffer", sysctl(mib, 2, s, &len, NULL, 0));
	R("set kern.ostype", sysctl(mib, 2, NULL, NULL, "x", 1));

	/* N4.6b: the dispatcher, kern.proc and kern.proc_args of the kernel crate. */
	mib[1] = KERN_HOSTNAME;
	len = sizeof(s);
	R("kern.hostname", sysctl(mib, 2, s, &len, NULL, 0) == 0 && len > 0);
	mib[0] = CTL_HW;
	mib[1] = HW_NCPU;
	len = sizeof(v);
	R("hw.ncpu > 0", sysctl(mib, 2, &v, &len, NULL, 0) == 0 && v > 0);
	{
		int pmib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid(),
		    sizeof(struct kinfo_proc), 1 };
		int amib[4] = { CTL_KERN, KERN_PROC_ARGS, getpid(), KERN_PROC_NARGV };
		struct kinfo_proc kp;
		int argc;

		len = sizeof(kp);
		R("kern.proc self", sysctl(pmib, 6, &kp, &len, NULL, 0) == 0 &&
		    len == sizeof(kp) && kp.p_pid == getpid());
		len = sizeof(argc);
		R("kern.proc_args self argc",
		    sysctl(amib, 4, &argc, &len, NULL, 0) == 0 ? argc : -1);
	}
	mib[0] = CTL_MACHDEP;
	mib[1] = 99999;
	len = sizeof(v);
	R("machdep bad name", sysctl(mib, 2, &v, &len, NULL, 0));
	{
		int dmib[3] = { CTL_KERN, 99999, 1 };

		len = sizeof(v);
		R("unknown kern dir", sysctl(dmib, 3, &v, &len, NULL, 0));
	}
}

static void
child_script(void)
{
	char *argv[] = { "goodscript", "arg1", NULL };
	char *envp[] = { NULL };

	fflush(stdout);
	execve("goodscript", argv, envp);
	printf("execve goodscript: -1 %s\n", ename(errno));
}

/* Interpreter scripts (`#!`, exec_script.c). */
static void
t_script(void)
{
	char *argv[] = { "x", NULL };
	char *envp[] = { NULL };

	section("script");
	write_file("goodscript", 0755, "#!/bin/sh\necho script ran with \"$0\" \"$1\"\n");
	in_child("execve a script", child_script);
	write_file("badinterp", 0755, "#!/nonexistent/sh\n");
	R("execve missing interpreter", execve("badinterp", argv, envp));
	write_file("nointerp", 0755, "#!\n");
	R("execve empty interpreter", execve("nointerp", argv, envp));
}

/* The system's name: the one line EmiBSD's branding changes (kept apart). */
static void
t_ostype(void)
{
	int mib[2];
	char s[64];
	size_t len;

	section("ostype");
	mib[0] = CTL_KERN;
	mib[1] = KERN_OSTYPE;
	len = sizeof(s);
	R("kern.ostype", sysctl(mib, 2, s, &len, NULL, 0));
	printf("kern.ostype value: %s\n", s);
}

/*
 * Terminals (tty.c, tty_pty.c, subr_log.c's sendsyslog): pairs from /dev/ptm's PTMGET (what
 * openpty(3) does, without libutil), never their names, which depend on the ptys in use.
 */
static struct ptmget tty_pm;
static pid_t tty_parent_pgrp;

/* A pair from /dev/ptm; 0 when it opened. */
static int
tty_pair(void)
{
	int fd, r;

	if ((fd = open(PATH_PTMDEV, O_RDWR)) == -1)
		return -1;
	r = ioctl(fd, PTMGET, &tty_pm);
	close(fd);
	return r;
}

static void
tty_close_pair(void)
{
	close(tty_pm.cfd);
	close(tty_pm.sfd);
}

/* Prints the bytes as C escapes. */
static void
tty_bytes(const char *name, const char *buf, ssize_t n)
{
	ssize_t i;

	printf("%s: %zd \"", name, n);
	for (i = 0; i < n; i++) {
		if (buf[i] >= 0x20 && buf[i] < 0x7f && buf[i] != '\\' && buf[i] != '"')
			putchar(buf[i]);
		else
			printf("\\x%02x", (unsigned char)buf[i]);
	}
	printf("\"\n");
}

/* One read of fd once poll(2) says it is readable (1 s), so a missing byte cannot hang. */
static void
tty_read(const char *name, int fd, size_t len)
{
	struct pollfd pfd;
	char buf[128];
	ssize_t n;

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 1000) != 1) {
		printf("%s: not readable\n", name);
		return;
	}
	if (len > sizeof(buf))
		len = sizeof(buf);
	errno = 0;
	n = read(fd, buf, len);
	if (n == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else
		tty_bytes(name, buf, n);
}

static void
tty_write(const char *name, int fd, const char *s)
{
	R(name, write(fd, s, strlen(s)));
}

/* A child that is not a session leader. */
static void
child_tty_not_leader(void)
{
	R("child TIOCSCTTY not a session leader", ioctl(tty_pm.sfd, TIOCSCTTY));
}

/* poll(2) and kevent(2) of an open /dev/tty. */
static void
tty_ready(const char *name, int fd)
{
	struct pollfd pfd;
	struct timespec ts = { 0, 0 };
	struct kevent kev;
	int kq;

	pfd.fd = fd;
	pfd.events = POLLIN | POLLOUT;
	pfd.revents = 0;
	R(name, poll(&pfd, 1, 0));
	printf("%s: revents 0x%x\n", name, pfd.revents);
	if ((kq = kqueue()) == -1)
		return;
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	R("kevent on it", kevent(kq, &kev, 1, NULL, 0, &ts));
	close(kq);
}

/*
 * A member of the session that is not its leader: the verified authentication is root's to
 * set, and TIOCNOTTY leaves the process without the terminal (its open /dev/tty too).
 */
static int tty_ctty;

static void
child_tty_member(void)
{
	char c;
	int v;

	alarm(10);
	R("member setresuid", setresuid(32767, 32767, 0));
	v = 0;
	R("member TIOCSETVERAUTH 0 not root", ioctl(tty_ctty, TIOCSETVERAUTH, &v));
	v = 60;
	R("member TIOCSETVERAUTH 60 not root", ioctl(tty_ctty, TIOCSETVERAUTH, &v));
	R("member setresuid back", setresuid(-1, 0, -1));
	R("member TIOCSCTTY", ioctl(tty_ctty, TIOCSCTTY));
	R("member TIOCNOTTY", ioctl(tty_ctty, TIOCNOTTY));
	R("member open /dev/tty after TIOCNOTTY", open("/dev/tty", O_RDWR));
	fflush(stdout);
	R("member read after TIOCNOTTY", read(tty_ctty, &c, 1));
	R("member write after TIOCNOTTY", write(tty_ctty, "x", 1));
	R("member TIOCNOTTY again", ioctl(tty_ctty, TIOCNOTTY));
	R("member TIOCSCTTY after TIOCNOTTY", ioctl(tty_ctty, TIOCSCTTY));
	R("member TIOCCHKVERAUTH after TIOCNOTTY", ioctl(tty_ctty, TIOCCHKVERAUTH));
	tty_ready("member poll after TIOCNOTTY", tty_ctty);
}

/* The verified authentication of the session (doas.conf(5)'s persist), by its leader. */
static void
tty_verauth(int fd)
{
	int v;

	R("child TIOCCHKVERAUTH never set", ioctl(fd, TIOCCHKVERAUTH));
	v = 0;
	R("child TIOCSETVERAUTH 0", ioctl(fd, TIOCSETVERAUTH, &v));
	v = -1;
	R("child TIOCSETVERAUTH -1", ioctl(fd, TIOCSETVERAUTH, &v));
	v = 3601;
	R("child TIOCSETVERAUTH 3601", ioctl(fd, TIOCSETVERAUTH, &v));
	R("child TIOCCHKVERAUTH after the refusals", ioctl(fd, TIOCCHKVERAUTH));
	v = 3600;
	R("child TIOCSETVERAUTH 3600", ioctl(fd, TIOCSETVERAUTH, &v));
	R("child TIOCCHKVERAUTH", ioctl(fd, TIOCCHKVERAUTH));
	v = 1;
	R("child TIOCSETVERAUTH 1", ioctl(fd, TIOCSETVERAUTH, &v));
	sleep(2);
	R("child TIOCCHKVERAUTH after 2 seconds", ioctl(fd, TIOCCHKVERAUTH));
	v = 60;
	R("child TIOCSETVERAUTH 60", ioctl(fd, TIOCSETVERAUTH, &v));
	R("child TIOCCHKVERAUTH set again", ioctl(fd, TIOCCHKVERAUTH));
	R("child TIOCCLRVERAUTH", ioctl(fd, TIOCCLRVERAUTH));
	R("child TIOCCHKVERAUTH after TIOCCLRVERAUTH", ioctl(fd, TIOCCHKVERAUTH));
	R("child TIOCCLRVERAUTH again", ioctl(fd, TIOCCLRVERAUTH));
}

/*
 * The leader closes the terminal's last descriptor while another process of its session reads
 * /dev/tty: the terminal closes, and the reader wakes without one.
 */
static void
child_tty_last_close(void)
{
	pid_t pid;
	char c;
	int s, status, t;

	OK("child setsid", setsid() != -1);
	OK("child open the slave", (s = open(tty_pm.sn, O_RDWR | O_NOCTTY)) != -1);
	R("child TIOCSCTTY", ioctl(s, TIOCSCTTY));
	OK("child open /dev/tty", (t = open("/dev/tty", O_RDWR)) != -1);
	fflush(stdout);
	if ((pid = fork()) == 0) {
		close(s);
		alarm(10);
		errno = 0;
		R("read of /dev/tty over the last close", read(t, &c, 1));
		fflush(stdout);
		_exit(0);
	}
	sleep(1);
	R("child close the last slave", close(s));
	if (pid == -1 || waitpid(pid, &status, 0) != pid)
		printf("waitpid: -1 %s\n", ename(errno));
	else
		printf("reader: exit %d sig %d\n", WIFEXITED(status) ?
		    WEXITSTATUS(status) : -1, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
	R("child open /dev/tty after the last close", open("/dev/tty", O_RDWR));
	OK("child open the slave again", (s = open(tty_pm.sn, O_RDWR | O_NOCTTY)) != -1);
	R("child TIOCSCTTY again", ioctl(s, TIOCSCTTY));
	OK("child open /dev/tty again", open("/dev/tty", O_RDWR) != -1);
}

/*
 * The session's leader exits while another process of the session reads /dev/tty. That one
 * says what it saw only when the parent has reaped the leader and closed `tty_go`; the parent
 * reads `tty_done` until it has gone.
 */
static int tty_go[2], tty_done[2];

static void
child_tty_leader_exits(void)
{
	struct sigaction sa;
	char c;
	int e, n, t;

	OK("child setsid", setsid() != -1);
	R("child TIOCSCTTY", ioctl(tty_pm.sfd, TIOCSCTTY));
	OK("child open /dev/tty", (t = open("/dev/tty", O_RDWR)) != -1);
	fflush(stdout);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = SIG_IGN;
	sigaction(SIGHUP, &sa, NULL);
	if (fork() == 0) {
		close(tty_go[1]);
		close(tty_done[0]);
		alarm(10);
		errno = 0;
		n = read(t, &c, 1);
		e = errno;
		(void)read(tty_go[0], &c, 1);
		alarm(10);
		errno = e;
		report("read of /dev/tty over the leader's exit", n);
		fflush(stdout);
		R("read after the leader's exit", read(t, &c, 1));
		R("write after the leader's exit", write(t, "x", 1));
		R("TIOCCHKVERAUTH after the leader's exit", ioctl(t, TIOCCHKVERAUTH));
		R("TIOCNOTTY after the leader's exit", ioctl(t, TIOCNOTTY));
		R("open /dev/tty after the leader's exit", open("/dev/tty", O_RDWR));
		tty_ready("poll after the leader's exit", t);
		R("slave read after the leader's exit", read(tty_pm.sfd, &c, 1));
		R("slave write after the leader's exit", write(tty_pm.sfd, "x", 1));
		fflush(stdout);
		_exit(0);
	}
	sleep(1);
}

/* A session leader without a terminal, then with the pty's slave as its terminal. */
static void
child_tty_session(void)
{
	int fd, pg;

	OK("child setsid", setsid() != -1);
	R("child open /dev/tty without a terminal", open("/dev/tty", O_RDWR));
	R("child TIOCSPGRP not its terminal", ioctl(tty_pm.sfd, TIOCSPGRP, &tty_parent_pgrp));
	R("child TIOCSCTTY", ioctl(tty_pm.sfd, TIOCSCTTY));
	pg = -1;
	R("child TIOCGPGRP", ioctl(tty_pm.sfd, TIOCGPGRP, &pg));
	printf("child terminal's group is its own: %d\n", pg == getpgrp());
	R("child TIOCSPGRP another session's group",
	    ioctl(tty_pm.sfd, TIOCSPGRP, &tty_parent_pgrp));
	pg = 0;
	R("child TIOCSPGRP group 0", ioctl(tty_pm.sfd, TIOCSPGRP, &pg));
	pg = getpgrp();
	R("child TIOCSPGRP its own group", ioctl(tty_pm.sfd, TIOCSPGRP, &pg));
	fd = open("/dev/tty", O_RDWR);
	OK("child open /dev/tty", fd >= 0);
	R("child TIOCNOTTY by the leader", ioctl(fd, TIOCNOTTY));
	R("child TIOCSCTTY on /dev/tty", ioctl(fd, TIOCSCTTY));
	pg = -1;
	R("child TIOCGPGRP on /dev/tty", ioctl(fd, TIOCGPGRP, &pg));
	printf("/dev/tty's group is its own: %d\n", pg == getpgrp());
	printf("isatty /dev/tty: %d\n", isatty(fd));
	tty_ready("child poll /dev/tty", fd);
	tty_verauth(fd);
	tty_ctty = fd;
	in_child("session member", child_tty_member);
	R("child TIOCCHKVERAUTH at the end", ioctl(fd, TIOCCHKVERAUTH));
	close(fd);
}

static void
t_tty(void)
{
	struct termios t;
	struct winsize ws, ws2;
	int mib[3], v, one, zero;
	size_t i, len;

	section("tty");
	tty_parent_pgrp = getpgrp();
	if (tty_pair() == -1) {
		printf("PTMGET: -1 %s\n", ename(errno));
		return;
	}
	printf("PTMGET: ok\n");

	/* A fresh slave has ttydefaults.h's settings. */
	R("tcgetattr", tcgetattr(tty_pm.sfd, &t));
	printf("iflag 0x%x oflag 0x%x cflag 0x%x lflag 0x%x ispeed %d ospeed %d\n",
	    t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag, (int)cfgetispeed(&t),
	    (int)cfgetospeed(&t));
	printf("cc");
	for (i = 0; i < NCCS; i++)
		printf(" %d", t.c_cc[i]);
	printf("\n");
	t.c_lflag |= ICANON | ECHO;
	R("tcsetattr", tcsetattr(tty_pm.sfd, TCSANOW, &t));
	R("tcgetattr again", tcgetattr(tty_pm.sfd, &t));
	printf("lflag 0x%x\n", t.c_lflag);

	/* Canonical input: erase and kill, and their echo on the master. */
	tty_write("write a line with an erase", tty_pm.cfd, "ab\177c\n");
	tty_read("echo of the line", tty_pm.cfd, 64);
	tty_read("read the line", tty_pm.sfd, 64);
	tty_write("write a killed line", tty_pm.cfd, "xyz\025q\n");
	tty_read("echo of the killed line", tty_pm.cfd, 64);
	tty_read("read after the kill", tty_pm.sfd, 64);

	/* Raw input: VMIN and VTIME. */
	t.c_lflag &= ~(ICANON | ECHO);
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	R("tcsetattr raw", tcsetattr(tty_pm.sfd, TCSANOW, &t));
	tty_write("write two bytes", tty_pm.cfd, "xy");
	v = -1;
	R("FIONREAD", ioctl(tty_pm.sfd, FIONREAD, &v));
	printf("FIONREAD value: %d\n", v);
	tty_read("read VMIN 1 one byte", tty_pm.sfd, 1);
	tty_read("read VMIN 1 the other", tty_pm.sfd, 64);
	t.c_cc[VMIN] = 0;
	t.c_cc[VTIME] = 1;
	R("tcsetattr VMIN 0 VTIME 1", tcsetattr(tty_pm.sfd, TCSANOW, &t));
	{
		char c;

		R("read VMIN 0 VTIME 1 nothing", read(tty_pm.sfd, &c, 1));
	}
	v = -1;
	R("TIOCOUTQ", ioctl(tty_pm.sfd, TIOCOUTQ, &v));
	printf("TIOCOUTQ value: %d\n", v);

	/* The window size, set on the slave and read on the master. */
	memset(&ws, 0, sizeof(ws));
	ws.ws_row = 24;
	ws.ws_col = 80;
	R("TIOCSWINSZ", ioctl(tty_pm.sfd, TIOCSWINSZ, &ws));
	memset(&ws2, 0, sizeof(ws2));
	R("TIOCGWINSZ master", ioctl(tty_pm.cfd, TIOCGWINSZ, &ws2));
	printf("winsize %d x %d\n", ws2.ws_row, ws2.ws_col);

	/* Not this process's terminal: root may still read the (absent) group. */
	v = 0;
	R("TIOCGPGRP not the terminal", ioctl(tty_pm.sfd, TIOCGPGRP, &v));
	printf("TIOCGPGRP value: %d\n", v);
	in_child("TIOCSCTTY by a non-leader", child_tty_not_leader);

	/* Packet mode: a flush of the slave's queues is the master's next read. */
	one = 1;
	R("TIOCPKT on", ioctl(tty_pm.cfd, TIOCPKT, &one));
	tty_write("write before the flush", tty_pm.cfd, "zz");
	R("tcflush TCIOFLUSH", tcflush(tty_pm.sfd, TCIOFLUSH));
	tty_read("master read in packet mode", tty_pm.cfd, 64);
	zero = 0;
	R("TIOCPKT off", ioctl(tty_pm.cfd, TIOCPKT, &zero));

	/* The master goes away. */
	R("close master", close(tty_pm.cfd));
	tty_read("slave read after the master closed", tty_pm.sfd, 64);
	tty_read("slave read again", tty_pm.sfd, 64);
	tty_write("slave write after the master closed", tty_pm.sfd, "x");
	close(tty_pm.sfd);

	/* revoke(2) of the slave's name. */
	OK("PTMGET for revoke", (one = tty_pair()) == 0);
	if (one == 0) {
		R("revoke the slave", revoke(tty_pm.sn));
		tty_read("slave read after revoke", tty_pm.sfd, 64);
		tty_write("slave write after revoke", tty_pm.sfd, "x");
		tty_close_pair();
	}

	/* A session and its terminal; the leader's exit revokes it. */
	OK("PTMGET for a session", (one = tty_pair()) == 0);
	if (one == 0) {
		in_child("session leader", child_tty_session);
		tty_read("slave read after the leader exited", tty_pm.sfd, 64);
		tty_close_pair();
	}

	/* The last descriptor of a session's terminal closed under a reader of /dev/tty. */
	OK("PTMGET for the last close", (one = tty_pair()) == 0);
	if (one == 0) {
		close(tty_pm.sfd);
		in_child("last close", child_tty_last_close);
		close(tty_pm.cfd);
	}

	/* The leader's exit under a reader of /dev/tty. */
	OK("PTMGET for the leader's exit", (one = tty_pair()) == 0);
	if (one == 0 && pipe(tty_go) == 0 && pipe(tty_done) == 0) {
		char c;

		in_child("leader exits", child_tty_leader_exits);
		fflush(stdout);
		close(tty_go[0]);
		close(tty_go[1]);
		close(tty_done[1]);
		while (read(tty_done[0], &c, 1) > 0)
			continue;
		close(tty_done[0]);
		tty_close_pair();
	}

	/* sendsyslog(2) with a log socket: syslogd's when it runs, ours when /dev/klog is free. */
	{
		int klog, sv[2] = { -1, -1 }, fd;

		klog = open("/dev/klog", O_RDONLY);
		if (klog >= 0 && socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0) {
			fd = sv[0];
			if (ioctl(klog, LIOCSFD, &fd) == -1)
				printf("LIOCSFD: -1 %s\n", ename(errno));
			close(sv[0]);
		}
		R("sendsyslog", sendsyslog("<13>difftest", 12, 0));
		R("sendsyslog bad pointer", sendsyslog((const char *)1, 5, 0));
		if (klog >= 0)
			close(klog);
		if (sv[1] >= 0)
			close(sv[1]);
	}

	/* kern.tty.ttyinfo is an array of struct itty; kern.msgbufsize is positive. */
	mib[0] = CTL_KERN;
	mib[1] = KERN_TTY;
	mib[2] = KERN_TTY_INFO;
	len = 0;
	R("kern.tty.ttyinfo size", sysctl(mib, 3, NULL, &len, NULL, 0));
	printf("sizeof itty %zu, a multiple: %d\n", sizeof(struct itty),
	    len > 0 && len % sizeof(struct itty) == 0);
	mib[1] = KERN_MSGBUFSIZE;
	len = sizeof(v);
	v = 0;
	R("kern.msgbufsize", sysctl(mib, 2, &v, &len, NULL, 0));
	printf("kern.msgbufsize positive: %d\n", v > 0);
}

/*
 * Runs `probe` in a child with no controlling terminal (so the kernel's
 * uprintf(9) about it prints nothing; main() already took the core file
 * away), and prints how it ended: `name: sig N` when a signal killed it,
 * `name: exit N` otherwise.
 */
static void
entry_probe(const char *name, void (*probe)(void))
{
	pid_t pid;
	int status;

	fflush(stdout);
	if ((pid = fork()) == 0) {
		setsid();
		probe();
		_exit(0);
	}
	if (pid == -1 || waitpid(pid, &status, 0) != pid) {
		printf("%s: -1 %s\n", name, ename(errno));
		return;
	}
	if (WIFSIGNALED(status))
		printf("%s: sig %d\n", name, WTERMSIG(status));
	else
		printf("%s: exit %d\n", name, WEXITSTATUS(status));
}

#ifdef __aarch64__
/*
 * A system call made with the stack pointer moved into an anonymous
 * mapping that is not MAP_STACK (the shape of OpenBSD's regress
 * sys/kern/stackpivot): the kernel's check at the system call entry
 * signals SIGSEGV and fails the call with EPERM.
 */
static void
pivot_probe(void)
{
	char *stk;

	stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	if (stk == MAP_FAILED)
		_exit(2);
	__asm volatile(
	    "mov x19, sp\n"
	    "mov sp, %0\n"
	    "mov x8, #20\n"		/* SYS_getpid */
	    "svc 0\n"
	    "dsb nsh\n"
	    "isb\n"
	    "mov sp, x19\n"
	    : : "r"(stk + 65536)
	    : "x0", "x1", "x8", "x19", "memory", "cc");
}

/*
 * SYS_getpid with bit 32 set in x8, from a site no pin table names: the
 * arm64 entry reads the number into an int, so the call is getpid, and
 * pin_check kills the process (SIGABRT) for the unpinned site. Were the
 * whole register the number, the call would fail (ENOSYS) and the child
 * exit 2; had the binary's table pinned getpid everywhere ((u_int)-1),
 * the call would run and the child exit 0.
 */
static void
int_probe(void)
{
	int failed;

	__asm volatile(
	    "mov x8, #20\n"		/* SYS_getpid */
	    "orr x8, x8, #0x100000000\n"
	    "svc 0\n"
	    "dsb nsh\n"
	    "isb\n"
	    "cset %w0, cs\n"		/* the carry flag: an error */
	    : "=r"(failed) : : "x0", "x1", "x8", "memory", "cc");
	_exit(failed ? 2 : 0);
}

/*
 * A plain SYS_getpid from a site no pin table names: SIGABRT (exit 2 for
 * an error returned, 0 for a call that ran, as int_probe).
 */
static void
unpinned_probe(void)
{
	int failed;

	__asm volatile(
	    "mov x8, #20\n"		/* SYS_getpid */
	    "svc 0\n"
	    "dsb nsh\n"
	    "isb\n"
	    "cset %w0, cs\n"		/* the carry flag: an error */
	    : "=r"(failed) : : "x0", "x1", "x8", "memory", "cc");
	_exit(failed ? 2 : 0);
}
#endif

#ifdef __amd64__
/* As arm64's above: the same check, before the same call. */
static void
pivot_probe(void)
{
	char *stk;

	stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	if (stk == MAP_FAILED)
		_exit(2);
	__asm volatile(
	    "movq %%rsp, %%rbx\n"
	    "movq %0, %%rsp\n"
	    "movl $20, %%eax\n"		/* SYS_getpid */
	    "syscall\n"
	    "movq %%rbx, %%rsp\n"
	    : : "r"(stk + 65536)
	    : "rax", "rbx", "rcx", "r11", "memory", "cc");
}

static void
getpid_probe(uint64_t number)
{
	unsigned char failed;

	__asm volatile(
	    "syscall\n"
	    "setc %0\n"			/* the carry flag: an error */
	    : "=q"(failed), "+a"(number)
	    : : "rcx", "rdx", "r11", "memory", "cc");
	_exit(failed ? 2 : 0);
}

/*
 * SYS_getpid with bit 32 set. The amd64 entry looks at the whole of %rax,
 * so this is no call's number: it fails, and the child exits 2.
 */
static void
int_probe(void)
{
	getpid_probe(1ULL << 32 | 20);
}

/* A plain SYS_getpid from a site no pin table names: SIGABRT. */
static void
unpinned_probe(void)
{
	getpid_probe(20);
}
#endif

/*
 * The checks of the system call entry, each in a child: the stack pointer
 * must lie in a MAP_STACK mapping, the number is an int on arm64 and the
 * whole register on amd64, and the call site must be the one pinned for it.
 */
static void
t_entry(void)
{
	section("entry");
#if defined(__aarch64__) || defined(__amd64__)
	entry_probe("stackpivot", pivot_probe);
	entry_probe("int-syscall", int_probe);
	entry_probe("unpinned-svc", unpinned_probe);
#endif
}

/*
 * The trap classes of the user-mode entry (decision 56, slice E0), each in
 * a child with no controlling terminal: what the CPU's exceptions become
 * for userland. A SA_SIGINFO handler on a MAP_STACK alternate stack prints
 * `name: sig N code C` and ends the child; a case that returns without a
 * signal prints `name: no signal`. Nothing printed depends on the machine.
 * The cases are each architecture's own. What a trap leaves in the
 * registers is the `regs` section's.
 */
#if defined(__aarch64__) || defined(__amd64__)
static const char *trap_name;

static void
trap_handler(int sig, siginfo_t *si, void *uc)
{
	char b[96];
	int n;

	n = snprintf(b, sizeof(b), "%s: sig %d code %d\n", trap_name, sig,
	    si->si_code);
	write(STDOUT_FILENO, b, n);
	_exit(0);
}

static void
trap_case(const char *name, void (*probe)(void))
{
	struct sigaction sa;
	stack_t ss;
	pid_t pid;
	int status;

	fflush(stdout);
	if ((pid = fork()) == 0) {
		setsid();
		trap_name = name;
		ss.ss_size = 65536;
		ss.ss_flags = 0;
		ss.ss_sp = mmap(NULL, ss.ss_size, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
		if (ss.ss_sp == MAP_FAILED || sigaltstack(&ss, NULL) == -1)
			_exit(2);
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = trap_handler;
		sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
		sigemptyset(&sa.sa_mask);
		if (sigaction(SIGILL, &sa, NULL) == -1 ||
		    sigaction(SIGTRAP, &sa, NULL) == -1 ||
		    sigaction(SIGBUS, &sa, NULL) == -1 ||
		    sigaction(SIGSEGV, &sa, NULL) == -1 ||
		    sigaction(SIGFPE, &sa, NULL) == -1)
			_exit(2);
		probe();
		printf("%s: no signal\n", name);
		fflush(stdout);
		_exit(0);
	}
	if (pid == -1 || waitpid(pid, &status, 0) != pid)
		printf("%s: -1 %s\n", name, ename(errno));
	else if (WIFSIGNALED(status))
		printf("%s: killed %d\n", name, WTERMSIG(status));
	else if (WEXITSTATUS(status) != 0)
		printf("%s: exit %d\n", name, WEXITSTATUS(status));
}
#endif

#ifdef __amd64__
static void
ud2_probe(void)
{
	__asm volatile("ud2" : : : "memory");
}

static void
int3_probe(void)
{
	__asm volatile("int3" : : : "memory");
}

static void
div_probe(void)
{
	uint32_t a = 1, d = 0;

	__asm volatile("divl %2" : "+a"(a), "+d"(d) : "r"(0) : "cc");
}

static void
hlt_probe(void)
{
	__asm volatile("hlt" : : : "memory");
}

static void
sse_probe(void)
{
	__asm volatile("xorps %%xmm0, %%xmm0" : : : "xmm0");
}
#endif

#ifdef __aarch64__
static void
udf_probe(void)
{
	__asm volatile("udf #0" : : : "memory");
}

static void
brk_probe(void)
{
	__asm volatile("brk #1" : : : "memory");
}

/* A load through a stack pointer that is not 16-byte aligned (SP alignment fault). */
static void
align_probe(void)
{
	char *stk;

	stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
	if (stk == MAP_FAILED)
		_exit(2);
	__asm volatile(
	    "mov x19, sp\n"
	    "mov sp, %0\n"
	    "ldr x0, [sp]\n"
	    "mov sp, x19\n"
	    : : "r"(stk + 32768 + 8)
	    : "x0", "x19", "memory");
}

/* A floating-point instruction: the unit is on for userland. */
static void
fmov_probe(void)
{
	__asm volatile("fmov d0, x0" : : : "d0");
}
#endif

static void
t_entry_traps(void)
{
	section("traps");
#ifdef __aarch64__
	trap_case("udf #0", udf_probe);
	trap_case("brk #1", brk_probe);
	trap_case("misaligned sp", align_probe);
	trap_case("fmov d0, x0", fmov_probe);
#elif defined(__amd64__)
	trap_case("ud2", ud2_probe);
	trap_case("int3", int3_probe);
	trap_case("div by 0", div_probe);
	trap_case("hlt", hlt_probe);
	trap_case("xorps", sse_probe);
#endif
}

/*
 * The identification registers a user program may read (OpenBSD's
 * emulate_msr, arch/arm64/arm64/trap.c): sixteen reads, written as
 * S3_0_C0_Cm_op2 so the assembler needs no feature flag, each of them
 * answered without a signal. Printed per read: its name and whether the
 * value is what userland is told (MPIDR the constant 0x80000000, REVIDR
 * and the registers of features the kernel hides zero, PFR0, PFR1 and
 * ISAR0-2 the values of machdep.id_aa64*, MIDR not zero), never a value.
 */
#ifdef __aarch64__
#define ID_NONZERO	0
#define ID_CONST	1
#define ID_SYSCTL	2

static int
id_sysctl(int idx, uint64_t *v)
{
	int mib[2] = { CTL_MACHDEP, idx };
	size_t len = sizeof(*v);

	return sysctl(mib, 2, v, &len, NULL, 0);
}

static void
id_report(const char *name, uint64_t v, int kind, uint64_t arg)
{
	uint64_t want;
	int match = 0;

	switch (kind) {
	case ID_NONZERO:
		match = v != 0;
		break;
	case ID_CONST:
		match = v == arg;
		break;
	case ID_SYSCTL:
		match = id_sysctl((int)arg, &want) == 0 && v == want;
		break;
	}
	printf("%s: no signal match %s\n", name, match ? "yes" : "no");
	fflush(stdout);
	_exit(0);
}

#define IDREAD(fn, name, crm, op2, kind, arg)				\
static void								\
fn(void)								\
{									\
	uint64_t v;							\
									\
	__asm volatile("mrs %0, S3_0_C0_C" #crm "_" #op2		\
	    : "=r"(v) : : "memory");					\
	id_report(name, v, kind, arg);					\
}

/* The sysctl numbers are machine/cpu.h's CPU_ID_AA64*. */
IDREAD(id_midr, "MIDR_EL1", 0, 0, ID_NONZERO, 0)
IDREAD(id_mpidr, "MPIDR_EL1", 0, 5, ID_CONST, 0x80000000)
IDREAD(id_revidr, "REVIDR_EL1", 0, 6, ID_CONST, 0)
IDREAD(id_pfr0, "ID_AA64PFR0_EL1", 4, 0, ID_SYSCTL, 8)
IDREAD(id_pfr1, "ID_AA64PFR1_EL1", 4, 1, ID_SYSCTL, 9)
IDREAD(id_pfr2, "ID_AA64PFR2_EL1", 4, 2, ID_CONST, 0)
IDREAD(id_zfr0, "ID_AA64ZFR0_EL1", 4, 4, ID_CONST, 0)
IDREAD(id_smfr0, "ID_AA64SMFR0_EL1", 4, 5, ID_CONST, 0)
IDREAD(id_isar0, "ID_AA64ISAR0_EL1", 6, 0, ID_SYSCTL, 2)
IDREAD(id_isar1, "ID_AA64ISAR1_EL1", 6, 1, ID_SYSCTL, 3)
IDREAD(id_isar2, "ID_AA64ISAR2_EL1", 6, 2, ID_SYSCTL, 4)
IDREAD(id_mmfr0, "ID_AA64MMFR0_EL1", 7, 0, ID_CONST, 0)
IDREAD(id_mmfr1, "ID_AA64MMFR1_EL1", 7, 1, ID_CONST, 0)
IDREAD(id_mmfr2, "ID_AA64MMFR2_EL1", 7, 2, ID_CONST, 0)
IDREAD(id_mmfr3, "ID_AA64MMFR3_EL1", 7, 3, ID_CONST, 0)
IDREAD(id_mmfr4, "ID_AA64MMFR4_EL1", 7, 4, ID_CONST, 0)

/* rt = x30: the value lands in lr. */
static void
id_rt30(void)
{
	uint64_t v;

	__asm volatile(
	    "mrs x30, S3_0_C0_C0_5\n"
	    "mov %0, x30\n"
	    : "=r"(v) : : "x30", "memory");
	id_report("rt x30 (lr)", v, ID_CONST, 0x80000000);
}

/* rt = xzr: nothing is written and the next instruction runs. */
static void
id_rtzr(void)
{
	uint64_t v;

	__asm volatile(
	    "mov %0, #0\n"
	    "mrs xzr, S3_0_C0_C0_5\n"
	    "mov %0, #1\n"
	    : "=r"(v) : : "memory");
	id_report("rt xzr", v, ID_CONST, 1);
}

/* The carry flag, set or clear before an emulated read, is as it was after it. */
static void
id_carry_set(void)
{
	uint64_t v;

	__asm volatile(
	    "cmp x2, #0\n"		/* C = 1 */
	    "mrs x1, S3_0_C0_C0_5\n"
	    "cset %w0, cs\n"
	    : "=r"(v) : : "x1", "x2", "cc", "memory");
	id_report("carry set kept", v, ID_CONST, 1);
}

static void
id_carry_clear(void)
{
	uint64_t v;

	__asm volatile(
	    "cmn xzr, xzr\n"		/* C = 0 */
	    "mrs x1, S3_0_C0_C0_5\n"
	    "cset %w0, cs\n"
	    : "=r"(v) : : "x1", "cc", "memory");
	id_report("carry clear kept", v, ID_CONST, 0);
}

/* ID_AA64DFR0_EL1 (CRm 5) is not answered: SIGILL, ILL_ILLOPC. */
static void
id_dfr0(void)
{
	uint64_t v;

	__asm volatile("mrs %0, S3_0_C0_C5_0" : "=r"(v) : : "memory");
}

/* A write to an ID register is never emulated: SIGILL, ILL_ILLOPC. */
static void
id_write(void)
{
	__asm volatile("msr S3_0_C0_C0_5, x0" : : : "memory");
}
#endif

static void
t_entry_idregs(void)
{
	section("idregs");
#ifdef __aarch64__
	trap_case("MIDR_EL1", id_midr);
	trap_case("MPIDR_EL1", id_mpidr);
	trap_case("REVIDR_EL1", id_revidr);
	trap_case("ID_AA64PFR0_EL1", id_pfr0);
	trap_case("ID_AA64PFR1_EL1", id_pfr1);
	trap_case("ID_AA64PFR2_EL1", id_pfr2);
	trap_case("ID_AA64ZFR0_EL1", id_zfr0);
	trap_case("ID_AA64SMFR0_EL1", id_smfr0);
	trap_case("ID_AA64ISAR0_EL1", id_isar0);
	trap_case("ID_AA64ISAR1_EL1", id_isar1);
	trap_case("ID_AA64ISAR2_EL1", id_isar2);
	trap_case("ID_AA64MMFR0_EL1", id_mmfr0);
	trap_case("ID_AA64MMFR1_EL1", id_mmfr1);
	trap_case("ID_AA64MMFR2_EL1", id_mmfr2);
	trap_case("ID_AA64MMFR3_EL1", id_mmfr3);
	trap_case("ID_AA64MMFR4_EL1", id_mmfr4);
	trap_case("rt x30", id_rt30);
	trap_case("rt xzr", id_rtzr);
	trap_case("carry set", id_carry_set);
	trap_case("carry clear", id_carry_clear);
	trap_case("mrs ID_AA64DFR0_EL1", id_dfr0);
	trap_case("msr MPIDR_EL1", id_write);
#else
	printf("skipped: arm64 only\n");
#endif
}

/*
 * The register round trip of the user-mode entry (decision 56, E2's first
 * step): every register userland owns is loaded with a pattern, an event
 * happens, every register is stored back and compared. One case per
 * event, each in a child: a system call, a resolved page fault, a counted
 * loop that timer interrupts cross, and a signal handler left through
 * sigreturn. A case prints `name: ok` or the first register that differs
 * (`name: x9`), never a value; a fixed header names what each event is
 * allowed to change, the same text on every system.
 *
 * The registers: x0-x30, sp, nzcv, tpidr_el0, v0-v31 (all 128 bits), fpcr
 * and fpsr. One asm block per case, so the compiler cannot touch a
 * register between the load and the store: it saves the C state (x0-x30,
 * sp, nzcv, fpcr, fpsr, q0-q31) in a context that also holds the pattern
 * and the dump, moves sp onto that context (a MAP_STACK mapping: OpenBSD
 * checks sp on every trap and system call, arm64/trap.c:127 and
 * sys/syscall_mi.h:159), loads the pattern, runs the event, stores every
 * register sp-relative, and puts the C state back. tpidr_el0 is set
 * through __set_tcb(2), not with msr: cpu_switchto never saves the
 * register, it reloads it from pcb_tcb (arm64/cpuswitch.S:61-62), so a
 * value written by msr alone would be lost at the next switch.
 *
 * What an event may change, from the C:
 * - syscall: getppid(2) (no argument, so the patterned x0-x7 are not read)
 *   from an svc pinned in this binary's own .openbsd.syscalls table, the
 *   way libc pins its stubs (lib/libc/arch/DEFS.h:73): an svc nothing
 *   pins is killed (sys/syscall_mi.h, pin_check), and getpid is pinned
 *   in libc already, where a second entry would let it be called from
 *   anywhere (kern/exec_elf.c:322) and change syscalls/entry#1's
 *   unpinned-svc. On success svc_handler writes x0 = rval[0] and clears
 *   the carry (arm64/syscall.c:60-61) and skips the dsb/isb after the svc
 *   (:44); x1 is not written and x8 keeps the number.
 * - fault: nothing; x10 holds the two untouched pages' address.
 * - interrupt: nothing; x9 is the loop counter, 0 when the loop ends.
 * - signal: brk #2, a SIGTRAP whose SA_SIGINFO handler (on a MAP_STACK
 *   alternate stack) moves sc_elr past the brk and clobbers x0-x18,
 *   v0-v31, nzcv, fpsr and fpcr. sigreturn restores x0-x30, sp, the pc
 *   and nzcv from the sigcontext (arm64/sig_machdep.c:216-221; sendsig
 *   saves no floating-point context, :138); the trampoline restores
 *   q0-q31 (arm64/locore.S:374-389) but reads fpsr and fpcr back with mrs
 *   instead of writing them (locore.S:390-392), so after sigreturn they
 *   hold the handler's values.
 * This is arm64's. amd64's, with more events, is regs_amd64.c.
 */
#ifdef __aarch64__
void	__set_tcb(void *);

#define RG_NX		31

struct rg_gset {
	uint64_t	x[RG_NX];
	uint64_t	sp, nzcv, tpidr, fpcr, fpsr;
};

struct rg_ctx {
	uint64_t	vsave[64];	/* q0-q31 of the C code */
	uint64_t	vpat[64];	/* q0-q31 loaded */
	uint64_t	vout[64];	/* q0-q31 after the event */
	struct rg_gset	save;		/* the C code's */
	struct rg_gset	pat;		/* loaded (tpidr by __set_tcb) */
	struct rg_gset	out;		/* after the event */
};

/* The offsets the asm below writes as literals. */
#define RG_S(x)		#x
#define RG_XS(x)	RG_S(x)
#define RG_VSAVE	0
#define RG_VPAT		512
#define RG_VOUT		1024
#define RG_SAVE		1536
#define RG_PAT		1824
#define RG_OUT		2112
#define RG_SP		248
#define RG_NZCV		256
#define RG_TPIDR	264
#define RG_FPCR		272
#define RG_FPSR		280

_Static_assert(offsetof(struct rg_ctx, vpat) == RG_VPAT, "vpat");
_Static_assert(offsetof(struct rg_ctx, vout) == RG_VOUT, "vout");
_Static_assert(offsetof(struct rg_ctx, save) == RG_SAVE, "save");
_Static_assert(offsetof(struct rg_ctx, pat) == RG_PAT, "pat");
_Static_assert(offsetof(struct rg_ctx, out) == RG_OUT, "out");
_Static_assert(offsetof(struct rg_gset, sp) == RG_SP, "sp");
_Static_assert(offsetof(struct rg_gset, nzcv) == RG_NZCV, "nzcv");
_Static_assert(offsetof(struct rg_gset, tpidr) == RG_TPIDR, "tpidr");
_Static_assert(offsetof(struct rg_gset, fpcr) == RG_FPCR, "fpcr");
_Static_assert(offsetof(struct rg_gset, fpsr) == RG_FPSR, "fpsr");

/* One load or store of xN, qN or a field at a set's offset from a base register. */
#define RG_X(op, n, b, set)						\
	op " x" #n ", [" b ", #(" RG_XS(set) " + " #n " * 8)]\n"
#define RG_Q(op, n, b, set)						\
	op " q" #n ", [" b ", #(" RG_XS(set) " + " #n " * 16)]\n"
#define RG_F(op, r, b, set, f)						\
	op " " r ", [" b ", #(" RG_XS(set) " + " RG_XS(f) ")]\n"

#define RG_X8(op, b, s, n0, n1, n2, n3, n4, n5, n6, n7)		\
	RG_X(op, n0, b, s) RG_X(op, n1, b, s) RG_X(op, n2, b, s)	\
	RG_X(op, n3, b, s) RG_X(op, n4, b, s) RG_X(op, n5, b, s)	\
	RG_X(op, n6, b, s) RG_X(op, n7, b, s)
#define RG_X0_29(op, b, s)						\
	RG_X8(op, b, s, 0, 1, 2, 3, 4, 5, 6, 7)				\
	RG_X8(op, b, s, 8, 9, 10, 11, 12, 13, 14, 15)			\
	RG_X8(op, b, s, 16, 17, 18, 19, 20, 21, 22, 23)			\
	RG_X(op, 24, b, s) RG_X(op, 25, b, s) RG_X(op, 26, b, s)	\
	RG_X(op, 27, b, s) RG_X(op, 28, b, s) RG_X(op, 29, b, s)
#define RG_X0_30(op, b, s)	RG_X0_29(op, b, s) RG_X(op, 30, b, s)

#define RG_Q8(op, b, s, n0, n1, n2, n3, n4, n5, n6, n7)		\
	RG_Q(op, n0, b, s) RG_Q(op, n1, b, s) RG_Q(op, n2, b, s)	\
	RG_Q(op, n3, b, s) RG_Q(op, n4, b, s) RG_Q(op, n5, b, s)	\
	RG_Q(op, n6, b, s) RG_Q(op, n7, b, s)
#define RG_Q0_31(op, b, s)						\
	RG_Q8(op, b, s, 0, 1, 2, 3, 4, 5, 6, 7)				\
	RG_Q8(op, b, s, 8, 9, 10, 11, 12, 13, 14, 15)			\
	RG_Q8(op, b, s, 16, 17, 18, 19, 20, 21, 22, 23)			\
	RG_Q8(op, b, s, 24, 25, 26, 27, 28, 29, 30, 31)

/*
 * The round trip around `event`, `c` the context, which becomes sp. Once
 * x0-x30 are saved, x1 takes the context's address (the compiler may have
 * put `c` in x0) and x0 is the scratch. The C state is put back whole, so
 * the block clobbers only memory and the flags (restored too). sp is the
 * dump's base: a wrong sp after the event makes the child fault, which
 * its parent prints.
 */
#define RG_ROUND_TRIP(c, event)						\
	__asm volatile(							\
	    /* the C state */						\
	    RG_X0_30("str", "%[c]", RG_SAVE)				\
	    "mov x1, %[c]\n"						\
	    "mov x0, sp\n"						\
	    RG_F("str", "x0", "x1", RG_SAVE, RG_SP)			\
	    "mrs x0, nzcv\n"						\
	    RG_F("str", "x0", "x1", RG_SAVE, RG_NZCV)			\
	    "mrs x0, fpcr\n"						\
	    RG_F("str", "x0", "x1", RG_SAVE, RG_FPCR)			\
	    "mrs x0, fpsr\n"						\
	    RG_F("str", "x0", "x1", RG_SAVE, RG_FPSR)			\
	    "mov sp, x1\n"						\
	    RG_Q0_31("str", "sp", RG_VSAVE)				\
	    /* the pattern */						\
	    RG_F("ldr", "x0", "sp", RG_PAT, RG_NZCV)			\
	    "msr nzcv, x0\n"						\
	    RG_F("ldr", "x0", "sp", RG_PAT, RG_FPCR)			\
	    "msr fpcr, x0\n"						\
	    RG_F("ldr", "x0", "sp", RG_PAT, RG_FPSR)			\
	    "msr fpsr, x0\n"						\
	    RG_Q0_31("ldr", "sp", RG_VPAT)				\
	    RG_X0_30("ldr", "sp", RG_PAT)				\
	    event							\
	    /* the dump */						\
	    RG_X0_30("str", "sp", RG_OUT)				\
	    "mov x0, sp\n"						\
	    RG_F("str", "x0", "sp", RG_OUT, RG_SP)			\
	    "mrs x0, nzcv\n"						\
	    RG_F("str", "x0", "sp", RG_OUT, RG_NZCV)			\
	    "mrs x0, tpidr_el0\n"					\
	    RG_F("str", "x0", "sp", RG_OUT, RG_TPIDR)			\
	    "mrs x0, fpcr\n"						\
	    RG_F("str", "x0", "sp", RG_OUT, RG_FPCR)			\
	    "mrs x0, fpsr\n"						\
	    RG_F("str", "x0", "sp", RG_OUT, RG_FPSR)			\
	    RG_Q0_31("str", "sp", RG_VOUT)				\
	    /* the C state back */					\
	    RG_F("ldr", "x0", "sp", RG_SAVE, RG_FPSR)			\
	    "msr fpsr, x0\n"						\
	    RG_F("ldr", "x0", "sp", RG_SAVE, RG_FPCR)			\
	    "msr fpcr, x0\n"						\
	    RG_F("ldr", "x0", "sp", RG_SAVE, RG_NZCV)			\
	    "msr nzcv, x0\n"						\
	    RG_Q0_31("ldr", "sp", RG_VSAVE)				\
	    "mov x30, sp\n"						\
	    RG_F("ldr", "x0", "x30", RG_SAVE, RG_SP)			\
	    "mov sp, x0\n"						\
	    RG_X0_29("ldr", "x30", RG_SAVE)				\
	    RG_X("ldr", 30, "x30", RG_SAVE)				\
	    : : [c] "r"(c) : "memory", "cc")

#define RG_NZCV_C	(1ULL << 29)
#define RG_NZCV_PAT	0xb0000000ULL	/* N, C, V */
#define RG_FPCR_PAT	0x07c00000ULL	/* AHP, DN, FZ, RMode toward zero */
#define RG_FPSR_PAT	0x0800009fULL	/* QC, IDC, IXC, UFC, OFC, DZC, IOC */
#define RG_TPIDR_PAT	0x7470696472303030ULL
#define RG_FPCR_SIG	0x00400000ULL	/* RMode toward plus infinity */
#define RG_FPSR_SIG	0x00000010ULL	/* IXC */
#define RG_LOOPS	(1ULL << 27)

static uint64_t
rg_xpat(int n)
{
	return 0xa500000000000000ULL ^ (0x0101010101010101ULL * (n + 1));
}

static uint64_t
rg_vpat(int half)
{
	return 0x3c00000000000000ULL ^ (0x0001000100010001ULL * (half + 1));
}

/* The handler's own values for q0-q31, written to clobber them. */
static uint64_t rg_vsig[64];

static void
rg_syscall(struct rg_ctx *c)
{
	RG_ROUND_TRIP(c,
	    "1: svc #0\n"
	    "dsb nsh\n"
	    "isb\n"
	    ".pushsection .openbsd.syscalls,\"\",%%progbits\n"
	    ".p2align 2\n"
	    ".long 1b\n"
	    ".long 39\n"		/* SYS_getppid */
	    ".popsection\n");
}

static void
rg_fault(struct rg_ctx *c)
{
	RG_ROUND_TRIP(c,
	    "ldr xzr, [x10]\n"
	    "str x0, [x10, #4096]\n");
}

static void
rg_interrupt(struct rg_ctx *c)
{
	RG_ROUND_TRIP(c,
	    "1: sub x9, x9, #1\n"
	    "cbnz x9, 1b\n");
}

static void
rg_signal(struct rg_ctx *c)
{
	RG_ROUND_TRIP(c, "brk #2\n");
}

/*
 * Moves the pc past the brk and clobbers what a handler may: x0-x18, the
 * flags, q0-q31, fpsr and fpcr. It reads no thread state: tpidr_el0 holds
 * the pattern.
 */
static void
rg_handler(int sig, siginfo_t *si, void *ctx)
{
	struct sigcontext *sc = ctx;

	sc->sc_elr += 4;
	__asm volatile(
	    "mov x9, %[v]\n"
	    "ldp q0, q1, [x9], #32\n"
	    "ldp q2, q3, [x9], #32\n"
	    "ldp q4, q5, [x9], #32\n"
	    "ldp q6, q7, [x9], #32\n"
	    "ldp q8, q9, [x9], #32\n"
	    "ldp q10, q11, [x9], #32\n"
	    "ldp q12, q13, [x9], #32\n"
	    "ldp q14, q15, [x9], #32\n"
	    "ldp q16, q17, [x9], #32\n"
	    "ldp q18, q19, [x9], #32\n"
	    "ldp q20, q21, [x9], #32\n"
	    "ldp q22, q23, [x9], #32\n"
	    "ldp q24, q25, [x9], #32\n"
	    "ldp q26, q27, [x9], #32\n"
	    "ldp q28, q29, [x9], #32\n"
	    "ldp q30, q31, [x9], #32\n"
	    "msr fpsr, %[s]\n"
	    "msr fpcr, %[r]\n"
	    "mov x0, #0x5100\n" "mov x1, #0x5101\n" "mov x2, #0x5102\n"
	    "mov x3, #0x5103\n" "mov x4, #0x5104\n" "mov x5, #0x5105\n"
	    "mov x6, #0x5106\n" "mov x7, #0x5107\n" "mov x8, #0x5108\n"
	    "mov x9, #0x5109\n" "mov x10, #0x510a\n" "mov x11, #0x510b\n"
	    "mov x12, #0x510c\n" "mov x13, #0x510d\n" "mov x14, #0x510e\n"
	    "mov x15, #0x510f\n" "mov x16, #0x5110\n" "mov x17, #0x5111\n"
	    "mov x18, #0x5112\n"
	    "cmp x0, x1\n"
	    : : [v] "r"(rg_vsig), [s] "r"(RG_FPSR_SIG), [r] "r"(RG_FPCR_SIG)
	    : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
	      "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
	      "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9",
	      "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18",
	      "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
	      "v28", "v29", "v30", "v31", "cc", "memory");
}

/* The first register of the dump that is not the expected value, or NULL. */
static const char *
rg_diff(const struct rg_ctx *c, const struct rg_gset *want)
{
	static char name[8];
	int i;

	for (i = 0; i < RG_NX; i++)
		if (c->out.x[i] != want->x[i]) {
			snprintf(name, sizeof(name), "x%d", i);
			return name;
		}
	if (c->out.sp != want->sp)
		return "sp";
	if (c->out.nzcv != want->nzcv)
		return "nzcv";
	if (c->out.tpidr != want->tpidr)
		return "tpidr_el0";
	for (i = 0; i < 64; i++)
		if (c->vout[i] != c->vpat[i]) {
			snprintf(name, sizeof(name), "v%d", i / 2);
			return name;
		}
	if (c->out.fpcr != want->fpcr)
		return "fpcr";
	if (c->out.fpsr != want->fpsr)
		return "fpsr";
	return NULL;
}

static void
rg_case(const char *name, void (*run)(struct rg_ctx *))
{
	struct rg_gset want;
	struct sigaction sa;
	struct rg_ctx *c;
	stack_t ss;
	pid_t pid, ppid;
	const char *bad;
	uint64_t tcb;
	char *stk, *pages;
	int i, status;

	fflush(stdout);
	ppid = getpid();
	if ((pid = fork()) == 0) {
		setsid();
		ss.ss_size = 65536;
		ss.ss_flags = 0;
		ss.ss_sp = mmap(NULL, ss.ss_size, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
		stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
		pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		if (ss.ss_sp == MAP_FAILED || stk == MAP_FAILED ||
		    pages == MAP_FAILED || sigaltstack(&ss, NULL) == -1)
			_exit(2);
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = rg_handler;
		sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
		sigemptyset(&sa.sa_mask);
		if (sigaction(SIGTRAP, &sa, NULL) == -1)
			_exit(2);
		for (i = 0; i < 64; i++)
			rg_vsig[i] = ~rg_vpat(i);

		c = (struct rg_ctx *)(stk + 32768);
		memset(c, 0, sizeof(*c));
		for (i = 0; i < RG_NX; i++)
			c->pat.x[i] = rg_xpat(i);
		c->pat.x[8] = 39;		/* SYS_getppid */
		c->pat.x[9] = RG_LOOPS;
		c->pat.x[10] = (uint64_t)pages;
		c->pat.sp = (uint64_t)c;
		c->pat.nzcv = RG_NZCV_PAT;
		c->pat.tpidr = RG_TPIDR_PAT;
		c->pat.fpcr = RG_FPCR_PAT;
		c->pat.fpsr = RG_FPSR_PAT;
		for (i = 0; i < 64; i++)
			c->vpat[i] = rg_vpat(i);
		want = c->pat;

		/* Nothing between the two __set_tcb calls reads the TCB. */
		__asm volatile("mrs %0, tpidr_el0" : "=r"(tcb));
		__set_tcb((void *)RG_TPIDR_PAT);
		run(c);
		__set_tcb((void *)tcb);

		if (run == rg_syscall) {
			want.x[0] = ppid;
			want.nzcv &= ~RG_NZCV_C;
		} else if (run == rg_interrupt)
			want.x[9] = 0;
		else if (run == rg_signal) {
			want.fpcr = RG_FPCR_SIG;
			want.fpsr = RG_FPSR_SIG;
		}
		bad = rg_diff(c, &want);
		if (bad == NULL && run == rg_fault &&
		    *(uint64_t *)(pages + 4096) != c->pat.x[0])
			bad = "memory";
		printf("%s: %s\n", name, bad == NULL ? "ok" : bad);
		fflush(stdout);
		_exit(0);
	}
	if (pid == -1 || waitpid(pid, &status, 0) != pid)
		printf("%s: -1 %s\n", name, ename(errno));
	else if (WIFSIGNALED(status))
		printf("%s: killed %d\n", name, WTERMSIG(status));
	else if (WEXITSTATUS(status) != 0)
		printf("%s: exit %d\n", name, WEXITSTATUS(status));
}
#endif

static void
t_entry_regs(void)
{
	section("regs");
#ifdef __aarch64__
	printf("pattern: x0-x30 sp nzcv tpidr_el0 v0-v31 fpcr fpsr, "
	    "tpidr_el0 set by __set_tcb\n");
	printf("syscall: getppid from a pinned svc; x0 its result, "
	    "nzcv C clear, x8 the number\n");
	printf("fault: a load and a store on two untouched pages; "
	    "x10 their address\n");
	printf("interrupt: a loop of 2^27; x9 the counter, 0 at the end\n");
	printf("signal: brk, a handler that clobbers x0-x18 nzcv v0-v31 "
	    "fpsr fpcr; fpsr fpcr the handler's (not written back)\n");
	rg_case("syscall", rg_syscall);
	rg_case("fault", rg_fault);
	rg_case("interrupt", rg_interrupt);
	rg_case("signal", rg_signal);
#elif defined(__amd64__)
	regs_amd64(self);
#endif
}

/*
 * TCP over the loopback (N6.6a5, D-5): a connection on 127.0.0.1 and one on ::1 walked
 * through listen, a non-blocking connect, accept, a line each way, a half close and EOF;
 * the errnos of a closed port, a bound port, a second connect, an unconnected send and a
 * send after shutdown; the IPPROTO_TCP options set and read back; TCP_INFO's state in
 * LISTEN, ESTABLISHED and after the peer's close; the net.inet.tcp values that do not
 * depend on the run; TCPCTL_DROP of the probe's own connection, then of none. Only what
 * is deterministic is printed: no port number, sequence number or time.
 */
static void
tcp_state(const char *name, int s)
{
	struct tcp_info ti;
	socklen_t len = sizeof(ti);

	if (getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &len) == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else
		printf("%s: state %u len %u\n", name, ti.tcpi_state,
		    (unsigned)len);
}

static void
tcp_opt(const char *name, int s, int opt, int val)
{
	int got = -1;
	socklen_t len = sizeof(got);
	char n[64];

	snprintf(n, sizeof(n), "setsockopt %s %d", name, val);
	R(n, setsockopt(s, IPPROTO_TCP, opt, &val, sizeof(val)));
	snprintf(n, sizeof(n), "getsockopt %s", name);
	R(n, getsockopt(s, IPPROTO_TCP, opt, &got, &len) == 0 ? got : -1);
}

static void
tcp_pair(const char *fam, struct sockaddr *sa, socklen_t salen)
{
	struct pollfd pfd;
	char buf[32], name[64];
	int l, c, a, n, one = 1, flags;

	printf("-- %s\n", fam);
	l = socket(sa->sa_family, SOCK_STREAM, 0);
	OK("socket", l >= 0);
	R("SO_REUSEADDR", setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one,
	    sizeof(one)));
	R("bind", bind(l, sa, salen));
	R("listen", listen(l, 5));
	tcp_state("TCP_INFO listener", l);
	c = socket(sa->sa_family, SOCK_STREAM, 0);
	R("bind in use", bind(c, sa, salen));
	flags = fcntl(c, F_GETFL);
	R("set nonblock", fcntl(c, F_SETFL, flags | O_NONBLOCK));
	/* Over the loopback the handshake may end before connect returns. */
	errno = 0;
	n = connect(c, sa, salen);
	OK("connect nonblocking", n == 0 || errno == EINPROGRESS);
	pfd.fd = c;
	pfd.events = POLLOUT;
	R("poll connected", poll(&pfd, 1, 5000));
	R("connect again", connect(c, sa, salen));
	R("clear nonblock", fcntl(c, F_SETFL, flags));
	a = accept(l, NULL, NULL);
	OK("accept", a >= 0);
	tcp_state("TCP_INFO established", c);

	tcp_opt("TCP_NODELAY", c, TCP_NODELAY, 1);
	tcp_opt("TCP_NODELAY", c, TCP_NODELAY, 0);
	tcp_opt("TCP_NOPUSH", c, TCP_NOPUSH, 1);
	tcp_opt("TCP_NOPUSH", c, TCP_NOPUSH, 0);
	tcp_opt("TCP_MAXSEG", c, TCP_MAXSEG, 536);
	snprintf(name, sizeof(name), "setsockopt TCP_MAXSEG 0");
	one = 0;
	R(name, setsockopt(c, IPPROTO_TCP, TCP_MAXSEG, &one, sizeof(one)));
	one = 1;
	R("setsockopt TCP_SACK_ENABLE established", setsockopt(c, IPPROTO_TCP,
	    TCP_SACK_ENABLE, &one, sizeof(one)));
	R("setsockopt TCP_MD5SIG established", setsockopt(c, IPPROTO_TCP,
	    TCP_MD5SIG, &one, sizeof(one)));
	R("setsockopt unknown", setsockopt(c, IPPROTO_TCP, 0x7f, &one,
	    sizeof(one)));
	R("setsockopt short", setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, 1));

	R("send", write(c, "hello\n", 6));
	R("recv", read(a, buf, sizeof(buf)));
	R("send back", write(a, "world\n", 6));
	R("recv back", read(c, buf, sizeof(buf)));
	R("shutdown wr", shutdown(c, SHUT_WR));
	R("read after peer shutdown", read(a, buf, sizeof(buf)));
	tcp_state("TCP_INFO after the peer's close", a);
	signal(SIGPIPE, SIG_IGN);
	R("write after shutdown", write(c, "x", 1));
	close(a);
	close(c);
	close(l);
	c = socket(sa->sa_family, SOCK_STREAM, 0);
	R("send unconnected", write(c, "x", 1));
	close(c);
}

static void
tcp_sysctl(const char *name, int id)
{
	int mib[4] = { CTL_NET, PF_INET, IPPROTO_TCP, id };
	int v = -1;
	size_t len = sizeof(v);

	R(name, sysctl(mib, 4, &v, &len, NULL, 0) == 0 ? v : -1);
}

static void
t_tcp(void)
{
	struct sockaddr_in sin;
	struct sockaddr_in6 sin6;
	struct tcp_ident_mapping tir;
	int mib[4] = { CTL_NET, PF_INET, IPPROTO_TCP, TCPCTL_DROP };
	int l, c, a, one = 1;
	socklen_t len;

	section("tcp");
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(47123);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	tcp_pair("inet", (struct sockaddr *)&sin, sizeof(sin));
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(47124);
	sin6.sin6_addr = in6addr_loopback;
	tcp_pair("inet6", (struct sockaddr *)&sin6, sizeof(sin6));

	printf("-- refused\n");
	c = socket(AF_INET, SOCK_STREAM, 0);
	sin.sin_port = htons(47125);
	R("connect closed port", connect(c, (struct sockaddr *)&sin,
	    sizeof(sin)));
	close(c);

	printf("-- net.inet.tcp\n");
	tcp_sysctl("rfc1323", TCPCTL_RFC1323);
	tcp_sysctl("mssdflt", TCPCTL_MSSDFLT);
	tcp_sysctl("sack", TCPCTL_SACK);
	tcp_sysctl("ecn", TCPCTL_ECN);
	tcp_sysctl("rfc3390", TCPCTL_RFC3390);
	tcp_sysctl("synbucketlimit", TCPCTL_SYN_BUCKET_LIMIT);
	tcp_sysctl("synhashsize", TCPCTL_SYN_HASH_SIZE);

	printf("-- drop\n");
	sin.sin_port = htons(47126);
	l = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	R("bind", bind(l, (struct sockaddr *)&sin, sizeof(sin)));
	R("listen", listen(l, 5));
	c = socket(AF_INET, SOCK_STREAM, 0);
	R("connect", connect(c, (struct sockaddr *)&sin, sizeof(sin)));
	a = accept(l, NULL, NULL);
	OK("accept", a >= 0);
	memset(&tir, 0, sizeof(tir));
	len = sizeof(tir.laddr);
	R("getsockname", getsockname(c, (struct sockaddr *)&tir.faddr, &len));
	len = sizeof(tir.faddr);
	R("getpeername", getpeername(c, (struct sockaddr *)&tir.laddr, &len));
	R("TCPCTL_DROP no new value", sysctl(mib, 4, NULL, NULL, NULL, 0));
	R("TCPCTL_DROP short", sysctl(mib, 4, NULL, NULL, &tir, 8));
	R("TCPCTL_DROP the accepted end", sysctl(mib, 4, NULL, NULL, &tir,
	    sizeof(tir)));
	R("TCPCTL_DROP again", sysctl(mib, 4, NULL, NULL, &tir,
	    sizeof(tir)));
	R("read dropped", read(a, &one, 1));
	close(a);
	close(c);
	close(l);
}

/*
 * UDP between two sockets of family `fam` on the loopback address `sa` (its port
 * set): bind, the names, a datagram each way with its sender's address, the
 * control messages of the destination address and port, connect's rules, the
 * send errors. Only what does not depend on the run is printed (no picked port).
 */
static void
udp_pair(const char *fam, struct sockaddr *sa, socklen_t salen)
{
	struct sockaddr_storage ss, peer;
	struct msghdr msg;
	struct iovec iov;
	struct cmsghdr *cm;
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(struct sockaddr_in6)) +
		    CMSG_SPACE(sizeof(u_int16_t)) + CMSG_SPACE(sizeof(int))];
	} cmsgbuf;
	struct timeval tv = { 2, 0 };
	char buf[64], name[96];
	socklen_t len;
	int s, c, s2, one = 1, v;
	u_int16_t port;

	printf("-- %s\n", fam);
	s = socket(sa->sa_family, SOCK_DGRAM, 0);
	OK("socket", s >= 0);
	R("bind", bind(s, sa, salen));
	s2 = socket(sa->sa_family, SOCK_DGRAM, 0);
	R("bind again", bind(s2, sa, salen));
	close(s2);
	len = sizeof(ss);
	R("getsockname", getsockname(s, (struct sockaddr *)&ss, &len));
	R("getsockname len", len);
	port = sa->sa_family == AF_INET ?
	    ((struct sockaddr_in *)&ss)->sin_port :
	    ((struct sockaddr_in6 *)&ss)->sin6_port;
	R("getsockname port", ntohs(port));
	len = sizeof(v);
	R("SO_TYPE", getsockopt(s, SOL_SOCKET, SO_TYPE, &v, &len) == 0 ? v : -1);

	c = socket(sa->sa_family, SOCK_DGRAM, 0);
	R("write unconnected", write(c, "x", 1));
	R("sendto", sendto(c, "hello", 5, 0, sa, salen));
	len = sizeof(peer);
	memset(buf, 0, sizeof(buf));
	R("recvfrom", recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&peer,
	    &len));
	printf("data: %s\n", buf);
	R("recvfrom family", peer.ss_family);
	R("recvfrom len", len);

	/* The destination address and port as control messages. */
	if (sa->sa_family == AF_INET) {
		R("IP_RECVDSTADDR", setsockopt(s, IPPROTO_IP, IP_RECVDSTADDR,
		    &one, sizeof(one)));
		R("IP_RECVDSTPORT", setsockopt(s, IPPROTO_IP, IP_RECVDSTPORT,
		    &one, sizeof(one)));
	} else {
		R("IPV6_RECVPKTINFO", setsockopt(s, IPPROTO_IPV6,
		    IPV6_RECVPKTINFO, &one, sizeof(one)));
		R("IPV6_RECVDSTPORT", setsockopt(s, IPPROTO_IPV6,
		    IPV6_RECVDSTPORT, &one, sizeof(one)));
	}
	R("sendto again", sendto(c, "again", 5, 0, sa, salen));
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = sizeof(buf);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cmsgbuf.buf;
	msg.msg_controllen = sizeof(cmsgbuf.buf);
	R("recvmsg", recvmsg(s, &msg, 0));
	for (cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
		snprintf(name, sizeof(name), "cmsg level %d type %d len",
		    cm->cmsg_level, cm->cmsg_type);
		R(name, cm->cmsg_len);
		if (cm->cmsg_type == IP_RECVDSTPORT ||
		    cm->cmsg_type == IPV6_RECVDSTPORT) {
			memcpy(&port, CMSG_DATA(cm), sizeof(port));
			R("dst port", ntohs(port));
		}
	}

	/* Connected: send(2), the peer's name, and the refusals. */
	R("connect", connect(c, sa, salen));
	R("send", send(c, "conn", 4, 0));
	R("recv", recv(s, buf, sizeof(buf), 0));
	len = sizeof(peer);
	R("getpeername", getpeername(c, (struct sockaddr *)&peer, &len));
	R("sendto connected", sendto(c, "x", 1, 0, sa, salen));
	R("connect again", connect(c, sa, salen));
	if (sa->sa_family == AF_INET) {
		((struct sockaddr_in *)sa)->sin_port = 0;
		R("sendto port 0", sendto(s, "x", 1, 0, sa, salen));
		((struct sockaddr_in *)sa)->sin_port = port;
	} else {
		((struct sockaddr_in6 *)sa)->sin6_port = 0;
		R("sendto port 0", sendto(s, "x", 1, 0, sa, salen));
		((struct sockaddr_in6 *)sa)->sin6_port = port;
	}
	R("shutdown wr", shutdown(c, SHUT_WR));
	R("send after shutdown", send(c, "x", 1, 0));
	close(c);

	/*
	 * A connected socket's datagram to a closed port: the error on its next call, a
	 * receive that waits for it (at most 2 s) rather than a sleep and a non-blocking one.
	 */
	c = socket(sa->sa_family, SOCK_DGRAM, 0);
	R("rcvtimeo", setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
	if (sa->sa_family == AF_INET)
		((struct sockaddr_in *)sa)->sin_port = htons(47139);
	else
		((struct sockaddr_in6 *)sa)->sin6_port = htons(47139);
	R("connect closed port", connect(c, sa, salen));
	R("send closed port", send(c, "x", 1, 0));
	R("recv after unreachable", recv(c, buf, sizeof(buf), 0));
	close(c);
	close(s);
}

static void
udp_sysctl(const char *name, int id)
{
	int mib[4] = { CTL_NET, PF_INET, IPPROTO_UDP, id };
	int v = -1;
	size_t len = sizeof(v);

	R(name, sysctl(mib, 4, &v, &len, NULL, 0) == 0 ? v : -1);
}

static void
t_udp(void)
{
	struct sockaddr_in sin;
	struct sockaddr_in6 sin6;
	int mib[4] = { CTL_NET, PF_INET, IPPROTO_UDP, UDPCTL_STATS };
	size_t len;

	section("udp");
	signal(SIGPIPE, SIG_IGN);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(47131);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	udp_pair("inet", (struct sockaddr *)&sin, sizeof(sin));
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_len = sizeof(sin6);
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(47132);
	sin6.sin6_addr = in6addr_loopback;
	udp_pair("inet6", (struct sockaddr *)&sin6, sizeof(sin6));

	printf("-- net.inet.udp\n");
	udp_sysctl("checksum", UDPCTL_CHECKSUM);
	udp_sysctl("recvspace", UDPCTL_RECVSPACE);
	udp_sysctl("sendspace", UDPCTL_SENDSPACE);
	len = 0;
	R("stats", sysctl(mib, 4, NULL, &len, NULL, 0));
	R("stats len", len);
	R("stats write", sysctl(mib, 4, NULL, NULL, &len, sizeof(len)));
	mib[3] = UDPCTL_MAXID;
	len = 0;
	R("unknown", sysctl(mib, 4, NULL, &len, NULL, 0));
}

/* The Internet checksum of the n bytes at p (an ICMP message's). */
static uint16_t
raw_cksum(const void *p, size_t n)
{
	const uint8_t *b = p;
	uint32_t sum = 0;

	for (; n > 1; n -= 2, b += 2)
		sum += (uint32_t)(b[0] << 8 | b[1]);
	if (n == 1)
		sum += (uint32_t)(b[0] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return htons((uint16_t)~sum);
}

/* The type and length of the next message on raw socket s, or its timeout. */
static void
raw_recv(const char *name, int s)
{
	struct pollfd pfd = { .fd = s, .events = POLLIN };
	char buf[256];
	ssize_t n;

	if (poll(&pfd, 1, 2000) != 1) {
		printf("%s: timeout\n", name);
		return;
	}
	n = recv(s, buf, sizeof(buf), 0);
	if (n < 21)
		printf("%s: %zd bytes\n", name, n);
	else
		printf("%s: %zd bytes, ICMP type %d\n", name, n,
		    (unsigned char)buf[(buf[0] & 0x0f) * 4]);
}

/* A UDP datagram of 8 bytes from 127.0.0.1:47202 to 127.0.0.1:dport, IP header included. */
static size_t
raw_udp(char *p, int dport)
{
	struct ip ip;
	struct udphdr uh;

	memset(&ip, 0, sizeof(ip));
	ip.ip_v = 4;
	ip.ip_hl = 5;
	ip.ip_len = htons(20 + 8 + 8);
	ip.ip_ttl = 64;
	ip.ip_p = IPPROTO_UDP;
	ip.ip_src.s_addr = htonl(INADDR_LOOPBACK);
	ip.ip_dst.s_addr = htonl(INADDR_LOOPBACK);
	memset(&uh, 0, sizeof(uh));
	uh.uh_sport = htons(47202);
	uh.uh_dport = htons(dport);
	uh.uh_ulen = htons(8 + 8);
	memcpy(p, &ip, sizeof(ip));
	memcpy(p + 20, &uh, sizeof(uh));
	memcpy(p + 28, "divert!!", 8);
	return 36;
}

/* The size sysctl(2) gives for the node mib, or its error. */
static void
raw_sysctl_size(const char *name, int *mib, u_int n)
{
	size_t len = 0;

	if (sysctl(mib, n, NULL, &len, NULL, 0) == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else
		printf("%s: %zu bytes\n", name, len);
}

static void
t_raw(void)
{
	struct sockaddr_in sin, any;
	struct icmp6_filter f6;
	struct ip ip;
	char pkt[64];
	int s, u, d, one = 1, v, st;
	int dmib[4] = { CTL_NET, PF_INET, IPPROTO_DIVERT, DIVERTCTL_STATS };
	int rmib[4] = { CTL_NET, PF_INET6, IPPROTO_RAW, RIPV6CTL_STATS };
	int smib[4] = { CTL_NET, PF_INET, IPPROTO_DIVERT, DIVERTCTL_RECVSPACE };
	socklen_t len;
	size_t sz;
	pid_t pid;

	section("raw");
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	any = sin;
	any.sin_addr.s_addr = htonl(INADDR_ANY);

	printf("-- icmp\n");
	s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	OK("socket", s >= 0);
	len = sizeof(v);
	R("IP_HDRINCL get", getsockopt(s, IPPROTO_IP, IP_HDRINCL, &v, &len));
	printf("IP_HDRINCL: %d\n", v);
	R("IP_HDRINCL short", setsockopt(s, IPPROTO_IP, IP_HDRINCL, &one, 2));
	R("MRT_INIT", setsockopt(s, IPPROTO_IP, MRT_INIT, &one, sizeof(one)));
	R("level IPV6", setsockopt(s, IPPROTO_IPV6, IP_HDRINCL, &one,
	    sizeof(one)));
	memset(pkt, 0, sizeof(pkt));
	pkt[20] = ICMP_ECHO;
	pkt[25] = 1;			/* id 1 */
	pkt[27] = 1;			/* seq 1 */
	memcpy(pkt + 22, &(uint16_t){ raw_cksum(pkt + 20, 8) }, 2);
	R("sendto echo", sendto(s, pkt + 20, 8, 0, (struct sockaddr *)&sin,
	    sizeof(sin)));
	raw_recv("recv", s);
	R("IP_HDRINCL on", setsockopt(s, IPPROTO_IP, IP_HDRINCL, &one,
	    sizeof(one)));
	len = sizeof(v);
	R("IP_HDRINCL get", getsockopt(s, IPPROTO_IP, IP_HDRINCL, &v, &len));
	printf("IP_HDRINCL: %d\n", v);
	memset(&ip, 0, sizeof(ip));
	ip.ip_v = 4;
	ip.ip_hl = 5;
	ip.ip_len = htons(28);
	ip.ip_ttl = 64;
	ip.ip_p = IPPROTO_ICMP;
	ip.ip_dst.s_addr = htonl(INADDR_LOOPBACK);
	memcpy(pkt, &ip, sizeof(ip));
	pkt[27] = 2;			/* seq 2 */
	memset(pkt + 22, 0, 2);
	memcpy(pkt + 22, &(uint16_t){ raw_cksum(pkt + 20, 8) }, 2);
	R("sendto echo hdrincl", sendto(s, pkt, 28, 0, (struct sockaddr *)&sin,
	    sizeof(sin)));
	raw_recv("recv", s);
	ip.ip_v = 6;
	memcpy(pkt, &ip, sizeof(ip));
	R("sendto bad version", sendto(s, pkt, 28, 0, (struct sockaddr *)&sin,
	    sizeof(sin)));
	close(s);

	printf("-- inet6\n");
	s = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	OK("socket icmp6", s >= 0);
	len = sizeof(f6);
	R("ICMP6_FILTER get", getsockopt(s, IPPROTO_ICMPV6, ICMP6_FILTER, &f6,
	    &len));
	printf("echo request: %s\n",
	    ICMP6_FILTER_WILLPASS(ICMP6_ECHO_REQUEST, &f6) ? "pass" : "block");
	R("ICMP6_FILTER short", setsockopt(s, IPPROTO_ICMPV6, ICMP6_FILTER, &f6,
	    8));
	ICMP6_FILTER_SETBLOCK(ICMP6_ECHO_REQUEST, &f6);
	R("ICMP6_FILTER set", setsockopt(s, IPPROTO_ICMPV6, ICMP6_FILTER, &f6,
	    sizeof(f6)));
	v = 4;
	R("IPV6_CHECKSUM on icmp6", setsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM,
	    &v, sizeof(v)));
	close(s);
	s = socket(AF_INET6, SOCK_RAW, 253);
	OK("socket 253", s >= 0);
	v = 3;
	R("IPV6_CHECKSUM odd", setsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM, &v,
	    sizeof(v)));
	v = -2;
	R("IPV6_CHECKSUM -2", setsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM, &v,
	    sizeof(v)));
	v = 2;
	R("IPV6_CHECKSUM 2", setsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM, &v,
	    sizeof(v)));
	len = sizeof(v);
	R("IPV6_CHECKSUM get", getsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM, &v,
	    &len));
	printf("IPV6_CHECKSUM: %d\n", v);
	close(s);

	printf("-- divert\n");
	u = socket(AF_INET, SOCK_DGRAM, 0);
	sin.sin_port = htons(47201);
	R("bind udp", bind(u, (struct sockaddr *)&sin, sizeof(sin)));
	d = socket(AF_INET, SOCK_RAW, IPPROTO_DIVERT);
	OK("socket divert", d >= 0);
	sin.sin_port = htons(47200);
	R("bind divert", bind(d, (struct sockaddr *)&sin, sizeof(sin)));
	len = sizeof(v);
	R("ICMP6_FILTER on divert", getsockopt(d, IPPROTO_ICMPV6, ICMP6_FILTER,
	    &f6, &len));
	sz = raw_udp(pkt, 47201);
	R("reinject out", sendto(d, pkt, sz, 0, (struct sockaddr *)&any,
	    sizeof(any)));
	raw_recv("udp recv", u);
	sin.sin_port = 0;
	R("reinject in", sendto(d, pkt, sz, 0, (struct sockaddr *)&sin,
	    sizeof(sin)));
	raw_recv("udp recv", u);
	sin.sin_addr.s_addr = htonl(0xc0000201);	/* 192.0.2.1: not ours */
	R("reinject in, not local", sendto(d, pkt, sz, 0,
	    (struct sockaddr *)&sin, sizeof(sin)));
	R("reinject short", sendto(d, pkt, 19, 0, (struct sockaddr *)&any,
	    sizeof(any)));
	close(d);
	close(u);
	raw_sysctl_size("net.inet.divert.stats", dmib, 4);
	sz = sizeof(v);
	R("net.inet.divert.recvspace", sysctl(smib, 4, &v, &sz, NULL, 0));
	printf("recvspace: %d\n", v);
	raw_sysctl_size("net.inet6.raw.stats", rmib, 4);

	printf("-- unprivileged\n");
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		if (setuid(1) == -1)
			_exit(1);
		R("raw", socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
		R("raw6", socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6));
		R("divert", socket(AF_INET, SOCK_RAW, IPPROTO_DIVERT));
		R("divert6", socket(AF_INET6, SOCK_RAW, IPPROTO_DIVERT));
		fflush(stdout);
		_exit(0);
	}
	R("wait", waitpid(pid, &st, 0) == pid ? WEXITSTATUS(st) : -1);
}

/*
 * A ruleset transaction that fails at its second rule, in the kernel (pfctl
 * refuses a bad file itself): DIOCXBEGIN, a rule pf takes, one with no source
 * address type (EINVAL), DIOCXROLLBACK, and the active rules counted again.
 */
static void
pfioc_rollback(int fd)
{
	struct pfioc_trans trans;
	struct pfioc_trans_e te;
	struct pfioc_rule pr;

	memset(&trans, 0, sizeof(trans));
	memset(&te, 0, sizeof(te));
	te.type = PF_TRANS_RULESET;
	trans.size = 1;
	trans.esize = sizeof(te);
	trans.array = &te;
	R("DIOCXBEGIN", ioctl(fd, DIOCXBEGIN, &trans));
	memset(&pr, 0, sizeof(pr));
	pr.ticket = te.ticket;
	pr.rule.action = PF_PASS;
	R("DIOCADDRULE good", ioctl(fd, DIOCADDRULE, &pr));
	pr.rule.src.addr.type = PF_ADDR_NONE;
	R("DIOCADDRULE no source type", ioctl(fd, DIOCADDRULE, &pr));
	R("DIOCXROLLBACK", ioctl(fd, DIOCXROLLBACK, &trans));
	memset(&pr, 0, sizeof(pr));
	R("DIOCGETRULES after rollback", ioctl(fd, DIOCGETRULES, &pr));
	printf("rules after rollback: %u\n", pr.nr);
	R("DIOCXEND", ioctl(fd, DIOCXEND, &pr.ticket));
}

/*
 * pf(4)'s ioctl gate and a few of its answers (N8.0b, before pf moves): the
 * device opened read-write and read-only, the status, a rule fetched with
 * the ticket DIOCGETRULES gave and with a ticket no transaction has, a table
 * request with the wrong element size, a command pf does not know, and what
 * a read-only descriptor is refused (pfioctl's FWRITE switch). Run after
 * pf.scn loaded its ruleset, so the rule count is the same on both systems.
 */
static void
t_pfioc(void)
{
	struct pf_status st;
	struct pfioc_rule pr;
	struct pfioc_table io;
	struct pfr_table tbl;
	int fd, rfd, x = 0;

	section("pfioc");
	fd = open("/dev/pf", O_RDWR);
	OK("open /dev/pf rw", fd >= 0);
	memset(&st, 0, sizeof(st));
	R("DIOCGETSTATUS", ioctl(fd, DIOCGETSTATUS, &st));
	printf("status running: %u\n", st.running);
	memset(&pr, 0, sizeof(pr));
	R("DIOCGETRULES", ioctl(fd, DIOCGETRULES, &pr));
	printf("rules: %u\n", pr.nr);
	pr.nr = 0;
	R("DIOCGETRULE first", ioctl(fd, DIOCGETRULE, &pr));
	printf("first rule action: %u\n", pr.rule.action);
	R("DIOCXEND", ioctl(fd, DIOCXEND, &pr.ticket));
	pr.ticket = 0xd1ff7e57;
	R("DIOCGETRULE bad ticket", ioctl(fd, DIOCGETRULE, &pr));
	memset(&io, 0, sizeof(io));
	memset(&tbl, 0, sizeof(tbl));
	strlcpy(tbl.pfrt_name, "difftest", sizeof(tbl.pfrt_name));
	io.pfrio_buffer = &tbl;
	io.pfrio_size = 1;
	io.pfrio_esize = sizeof(tbl) + 1;
	R("DIOCRADDTABLES bad esize", ioctl(fd, DIOCRADDTABLES, &io));
	R("unknown DIOC", ioctl(fd, _IOWR('D', 250, int), &x));
	rfd = open("/dev/pf", O_RDONLY);
	OK("open /dev/pf ro", rfd >= 0);
	R("ro DIOCGETSTATUS", ioctl(rfd, DIOCGETSTATUS, &st));
	R("ro DIOCSTART", ioctl(rfd, DIOCSTART));
	R("ro unknown DIOC", ioctl(rfd, _IOWR('D', 250, int), &x));
	memset(&pr, 0, sizeof(pr));
	pr.action = PF_GET_CLR_CNTR;
	R("ro DIOCGETRULE clear counters", ioctl(rfd, DIOCGETRULE, &pr));
	io.pfrio_esize = sizeof(tbl);
	R("ro DIOCRADDTABLES", ioctl(rfd, DIOCRADDTABLES, &io));
	io.pfrio_flags = PFR_FLAG_DUMMY;
	R("ro DIOCRADDTABLES dummy", ioctl(rfd, DIOCRADDTABLES, &io));
	printf("dummy nadd: %d\n", io.pfrio_nadd);
	close(rfd);
	pfioc_rollback(fd);
	close(fd);
}

/* PF_KEY (pfkeyv2.c): one message under construction, 8-byte units. */
static struct {
	uint64_t b[64];
	size_t len;
} pk;
static uint32_t pk_seq;

static void *
pk_add(size_t n)
{
	char *x = (char *)pk.b + pk.len;

	memset(x, 0, (n + 7) & ~(size_t)7);
	pk.len += (n + 7) & ~(size_t)7;
	return x;
}

static void
pk_begin(uint8_t type, uint8_t satype)
{
	struct sadb_msg *m;

	pk.len = 0;
	m = pk_add(sizeof(*m));
	m->sadb_msg_version = PF_KEY_V2;
	m->sadb_msg_type = type;
	m->sadb_msg_satype = satype;
	m->sadb_msg_seq = ++pk_seq;
	m->sadb_msg_pid = getpid();
}

static void
pk_addr(uint16_t exttype, const char *ip)
{
	struct sadb_address *a;
	struct sockaddr_in *sin;

	a = pk_add(sizeof(*a) + sizeof(*sin));
	a->sadb_address_len = (sizeof(*a) + sizeof(*sin)) / 8;
	a->sadb_address_exttype = exttype;
	sin = (struct sockaddr_in *)(a + 1);
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, ip, &sin->sin_addr);
}

static void
pk_key(uint16_t exttype, int bytes, int fill)
{
	struct sadb_key *k;

	k = pk_add(sizeof(*k) + bytes);
	k->sadb_key_len = (sizeof(*k) + ((bytes + 7) & ~7)) / 8;
	k->sadb_key_exttype = exttype;
	k->sadb_key_bits = bytes * 8;
	memset(k + 1, fill, bytes);
}

/*
 * Reads PF_KEY messages for at most `ms` milliseconds until one of `type`
 * (and of sequence `seq`, unless 0) arrives; its length, or 0 on timeout.
 */
static ssize_t
pk_wait(int s, uint8_t type, uint32_t seq, char *buf, size_t size, int ms)
{
	struct pollfd pfd;
	struct sadb_msg *m = (struct sadb_msg *)buf;
	ssize_t n;

	pfd.fd = s;
	pfd.events = POLLIN;
	while (poll(&pfd, 1, ms) == 1) {
		if ((n = read(s, buf, size)) < (ssize_t)sizeof(*m))
			return 0;
		if (m->sadb_msg_type == type && (seq == 0 || m->sadb_msg_seq == seq))
			return n;
	}
	return 0;
}

/*
 * Sends the message being built; writes the write's error or the reply's
 * errno, as pk_send prints it after the name, into `out`.
 */
static void
pk_result(int s, char *out, size_t size)
{
	struct sadb_msg *m = (struct sadb_msg *)pk.b;
	struct sadb_msg *r;
	char buf[8192];

	m->sadb_msg_len = pk.len / 8;
	if (write(s, pk.b, pk.len) == -1) {
		snprintf(out, size, "-1 %s", ename(errno));
		return;
	}
	if (pk_wait(s, m->sadb_msg_type, m->sadb_msg_seq, buf, sizeof(buf),
	    5000) == 0) {
		snprintf(out, size, "no reply");
		return;
	}
	r = (struct sadb_msg *)buf;
	snprintf(out, size, "reply errno %s", r->sadb_msg_errno == 0 ? "0" :
	    ename(r->sadb_msg_errno));
}

/* Sends the message being built; prints the write's error or the reply's errno. */
static void
pk_send(int s, const char *name)
{
	char out[64];

	pk_result(s, out, sizeof(out));
	printf("%s: %s\n", name, out);
}

/* Finds extension `type` in the message of `n` bytes at `buf`. */
static struct sadb_ext *
pk_ext(char *buf, ssize_t n, uint16_t type)
{
	char *p = buf + sizeof(struct sadb_msg);
	struct sadb_ext *e;

	while (p + sizeof(*e) <= buf + n) {
		e = (struct sadb_ext *)p;
		if (e->sadb_ext_len == 0)
			break;
		if (e->sadb_ext_type == type)
			return e;
		p += e->sadb_ext_len * 8;
	}
	return NULL;
}

/* An ESP SA from 192.0.2.1 to 192.0.2.2, aes and hmac-sha2-256, with SPI `spi`. */
static void
pk_esp_sa(uint8_t type, uint32_t spi, int hard)
{
	struct sadb_sa *sa;
	struct sadb_lifetime *lt;

	pk_begin(type, SADB_SATYPE_ESP);
	sa = pk_add(sizeof(*sa));
	sa->sadb_sa_len = sizeof(*sa) / 8;
	sa->sadb_sa_exttype = SADB_EXT_SA;
	sa->sadb_sa_spi = htonl(spi);
	sa->sadb_sa_state = SADB_SASTATE_MATURE;
	sa->sadb_sa_auth = SADB_X_AALG_SHA2_256;
	sa->sadb_sa_encrypt = SADB_X_EALG_AES;
	if (hard) {
		lt = pk_add(sizeof(*lt));
		lt->sadb_lifetime_len = sizeof(*lt) / 8;
		lt->sadb_lifetime_exttype = SADB_EXT_LIFETIME_HARD;
		lt->sadb_lifetime_addtime = hard;
	}
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	pk_key(SADB_EXT_KEY_AUTH, 32, 0x5a);
	pk_key(SADB_EXT_KEY_ENCRYPT, 16, 0xa5);
}

/*
 * PF_KEY v2 (net/pfkeyv2.c, N8.0b, before IPsec moves): REGISTER for ESP,
 * GETSPI in a fixed range (the SPI printed only as in range or not), ADD of
 * an SA with a 2 s hard lifetime and the SADB_EXPIRE that follows, a second
 * ADD of an SA already there (EEXIST in the reply), the two malformed writes
 * pfkeyv2_parsemessage refuses (EINVAL from write(2)), and FLUSH. Only
 * errnos, types and flags are printed. The duplicate ADD is made first, on
 * an SA of its own without a lifetime (0x3002), and printed after the timed
 * ADD: made after it, a vCPU stalled past the 2 s would find the timed SA
 * gone and its SADB_EXPIRE read and skipped while waiting for that reply.
 */
static void
t_pfkey(void)
{
	struct sadb_spirange *sr;
	struct sadb_sa *sa;
	struct sadb_msg *m;
	char buf[8192], first[64], again[64];
	ssize_t n;
	uint32_t spi;
	int s;

	section("pfkey");
	s = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
	OK("socket PF_KEY", s >= 0);
	if (s == -1)
		return;
	pk_begin(SADB_REGISTER, SADB_SATYPE_ESP);
	pk_send(s, "SADB_REGISTER esp");

	pk_begin(SADB_GETSPI, SADB_SATYPE_ESP);
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	sr = pk_add(sizeof(*sr));
	sr->sadb_spirange_len = sizeof(*sr) / 8;
	sr->sadb_spirange_exttype = SADB_EXT_SPIRANGE;
	sr->sadb_spirange_min = 0x4000;
	sr->sadb_spirange_max = 0x4fff;
	m = (struct sadb_msg *)pk.b;
	m->sadb_msg_len = pk.len / 8;
	if (write(s, pk.b, pk.len) == -1)
		printf("SADB_GETSPI: -1 %s\n", ename(errno));
	else if ((n = pk_wait(s, SADB_GETSPI, m->sadb_msg_seq, buf,
	    sizeof(buf), 5000)) == 0)
		printf("SADB_GETSPI: no reply\n");
	else {
		sa = (struct sadb_sa *)pk_ext(buf, n, SADB_EXT_SA);
		spi = sa == NULL ? 0 : ntohl(sa->sadb_sa_spi);
		printf("SADB_GETSPI: reply errno %s spi %s\n",
		    ((struct sadb_msg *)buf)->sadb_msg_errno == 0 ? "0" :
		    ename(((struct sadb_msg *)buf)->sadb_msg_errno),
		    spi >= 0x4000 && spi <= 0x4fff ? "in range" : "out of range");
	}

	pk_esp_sa(SADB_ADD, 0x3002, 0);
	pk_result(s, first, sizeof(first));
	pk_esp_sa(SADB_ADD, 0x3002, 0);
	pk_result(s, again, sizeof(again));
	pk_esp_sa(SADB_ADD, 0x3001, 2);
	pk_send(s, "SADB_ADD hard 2s");
	if (strcmp(first, "reply errno 0") != 0)
		printf("SADB_ADD 0x3002: %s\n", first);
	printf("SADB_ADD again: %s\n", again);
	if ((n = pk_wait(s, SADB_EXPIRE, 0, buf, sizeof(buf), 10000)) == 0)
		printf("SADB_EXPIRE: none in 10 s\n");
	else {
		sa = (struct sadb_sa *)pk_ext(buf, n, SADB_EXT_SA);
		printf("SADB_EXPIRE: spi %s hard %s\n",
		    sa != NULL && ntohl(sa->sadb_sa_spi) == 0x3001 ? "0x3001" : "other",
		    pk_ext(buf, n, SADB_EXT_LIFETIME_HARD) != NULL ? "yes" : "no");
	}

	pk_begin(SADB_FLUSH, SADB_SATYPE_UNSPEC);
	R("short message", write(s, pk.b, 8));
	m = (struct sadb_msg *)pk.b;
	m->sadb_msg_len = 3;
	R("wrong sadb_msg_len", write(s, pk.b, pk.len));
	pk_send(s, "SADB_FLUSH");
	close(s);
}

/*
 * The device arms of pledge(2)'s ioctl check (kern_pledge.c, pledge_ioctl;
 * N8.0b, before pledge moves): each case in a child with no controlling
 * terminal (the kill's uprintf goes nowhere), its descriptor opened before
 * pledge, the end printed by entry_probe. PTMGET needs "tty" with "rpath"
 * and "wpath"; "pf" allows its listed commands on /dev/pf only; "error"
 * turns the kill into ENOSYS.
 */
static void
pd_ptm(const char *promises, const char *path)
{
	struct ptmget pm;
	int fd;

	fd = open(path, O_RDWR);
	R("pledge", pledge(promises, NULL));
	fflush(stdout);
	R("PTMGET", ioctl(fd, PTMGET, &pm));
	fflush(stdout);
}

static void
pd_tty_only(void)
{
	pd_ptm("stdio tty", PATH_PTMDEV);
}

static void
pd_tty_rw(void)
{
	pd_ptm("stdio rpath wpath tty", PATH_PTMDEV);
}

static void
pd_tty_null(void)
{
	pd_ptm("stdio rpath wpath tty", "/dev/null");
}

static void
pd_pf(const char *promises, const char *path, unsigned long cmd)
{
	struct pfioc_rule pr;
	struct pf_status st;
	int fd;

	fd = open(path, O_RDWR);
	R("pledge", pledge(promises, NULL));
	memset(&st, 0, sizeof(st));
	fflush(stdout);
	R("DIOCGETSTATUS", ioctl(fd, DIOCGETSTATUS, &st));
	fflush(stdout);
	if (cmd != 0) {
		memset(&pr, 0, sizeof(pr));
		R("second ioctl", ioctl(fd, cmd, &pr));
		fflush(stdout);
	}
}

static void
pd_pf_status(void)
{
	pd_pf("stdio pf", "/dev/pf", 0);
}

static void
pd_pf_getrules(void)
{
	pd_pf("stdio pf", "/dev/pf", DIOCGETRULES);
}

static void
pd_pf_null(void)
{
	pd_pf("stdio pf", "/dev/null", 0);
}

static void
pd_pf_error(void)
{
	pd_pf("stdio pf error", "/dev/pf", DIOCGETRULES);
}

static void
pd_nopf(void)
{
	pd_pf("stdio", "/dev/pf", 0);
}

static void
t_pledgedev(void)
{
	section("pledgedev");
	entry_probe("tty without rpath wpath", pd_tty_only);
	entry_probe("tty PTMGET", pd_tty_rw);
	entry_probe("tty PTMGET on /dev/null", pd_tty_null);
	entry_probe("pf DIOCGETSTATUS", pd_pf_status);
	entry_probe("pf DIOCGETRULES", pd_pf_getrules);
	entry_probe("pf on /dev/null", pd_pf_null);
	entry_probe("pf error DIOCGETRULES", pd_pf_error);
	entry_probe("stdio DIOCGETSTATUS", pd_nopf);
}

/*
 * execve(2)'s limits (kern_exec.c, exec_script.c; N8.0b, before exec
 * moves): argv and envp together may hold ARG_MAX bytes with their NULs
 * (one more is E2BIG), an interpreter line must end within MAXINTERP bytes
 * (ENOEXEC), and a script whose interpreter is a script fails (EXEC_INDIR:
 * ENOEXEC). The two ARG_MAX cases run in a child each (the one that
 * succeeds runs `sh -c :`, envp empty); the three script cases call execve
 * in the process itself, since each fails and returns. In an empty,
 * writable directory.
 */
static size_t el_fill;

static void
el_exec(void)
{
	char *argv[5], *envp[] = { NULL };
	char *f;

	if ((f = malloc(el_fill + 1)) == NULL)
		_exit(9);
	memset(f, 'a', el_fill);
	f[el_fill] = '\0';
	argv[0] = "sh";
	argv[1] = "-c";
	argv[2] = ":";
	argv[3] = f;
	argv[4] = NULL;
	fflush(stdout);
	execve("/bin/sh", argv, envp);
	printf("execve: -1 %s\n", ename(errno));
	fflush(stdout);
	_exit(1);
}

static void
t_execlim(void)
{
	char *argv[] = { "x", NULL };
	char *envp[] = { NULL };
	char line[300];

	section("execlim");
	/* "sh", "-c", ":" and the filler, each with its NUL: 9 bytes plus the filler's. */
	el_fill = ARG_MAX - 9;
	in_child("args of exactly ARG_MAX bytes", el_exec);
	el_fill = ARG_MAX - 8;
	in_child("args of ARG_MAX + 1 bytes", el_exec);
	memset(line, 'x', sizeof(line));
	memcpy(line, "#!/bin/", 7);
	line[sizeof(line) - 2] = '\n';
	line[sizeof(line) - 1] = '\0';
	write_file("longinterp", 0755, line);
	R("execve interpreter line past MAXINTERP", execve("longinterp", argv, envp));
	write_file("self", 0755, "#!./self\n");
	R("execve script naming itself", execve("self", argv, envp));
	write_file("inner", 0755, "#!/bin/sh\necho inner\n");
	write_file("outer", 0755, "#!./inner\n");
	R("execve script through a script", execve("outer", argv, envp));
}

/*
 * PF_KEY again (N8.0b2, before IPsec moves): what `t_pfkey` does not send.
 * Only errnos, states, counts and flags are printed.
 */
#ifndef IPSP_DIRECTION_OUT
#define IPSP_DIRECTION_OUT	0x2
#endif

static struct sadb_sa *
pk_sa(uint32_t spi, int replay, int flags)
{
	struct sadb_sa *sa;

	sa = pk_add(sizeof(*sa));
	sa->sadb_sa_len = sizeof(*sa) / 8;
	sa->sadb_sa_exttype = SADB_EXT_SA;
	sa->sadb_sa_spi = htonl(spi);
	sa->sadb_sa_state = SADB_SASTATE_MATURE;
	sa->sadb_sa_auth = SADB_X_AALG_SHA2_256;
	sa->sadb_sa_encrypt = SADB_X_EALG_AES;
	sa->sadb_sa_replay = replay;
	sa->sadb_sa_flags = flags;
	return sa;
}

/* Sends the message being built and reads the reply into `buf`; its errno, or -1. */
static int
pk_call(int s, char *buf, size_t size, ssize_t *np)
{
	struct sadb_msg *m = (struct sadb_msg *)pk.b;
	ssize_t n;

	m->sadb_msg_len = pk.len / 8;
	if (write(s, pk.b, pk.len) == -1)
		return errno;
	if ((n = pk_wait(s, m->sadb_msg_type, m->sadb_msg_seq, buf, size,
	    5000)) == 0)
		return -1;
	if (np != NULL)
		*np = n;
	return ((struct sadb_msg *)buf)->sadb_msg_errno;
}

static const char *
pk_errname(int e)
{
	return e == 0 ? "0" : e == -1 ? "no reply" : ename(e);
}

static void
pk_get(int s, uint32_t spi)
{
	char buf[8192];
	struct sadb_sa *sa;
	struct sadb_lifetime *lt;
	ssize_t n;
	int e;

	pk_begin(SADB_GET, SADB_SATYPE_ESP);
	pk_sa(spi, 0, 0);
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	e = pk_call(s, buf, sizeof(buf), &n);
	printf("SADB_GET 0x%x: %s", spi, pk_errname(e));
	if (e == 0) {
		sa = (struct sadb_sa *)pk_ext(buf, n, SADB_EXT_SA);
		if (sa != NULL)
			printf(" state %d replay %d flags 0x%x", sa->sadb_sa_state,
			    sa->sadb_sa_replay, sa->sadb_sa_flags);
		lt = (struct sadb_lifetime *)pk_ext(buf, n,
		    SADB_EXT_LIFETIME_HARD);
		if (lt != NULL)
			printf(" hard add %llu bytes %llu",
			    (unsigned long long)lt->sadb_lifetime_addtime,
			    (unsigned long long)lt->sadb_lifetime_bytes);
		lt = (struct sadb_lifetime *)pk_ext(buf, n,
		    SADB_EXT_LIFETIME_SOFT);
		if (lt != NULL)
			printf(" soft bytes %llu",
			    (unsigned long long)lt->sadb_lifetime_bytes);
	}
	printf("\n");
}

static void
pk_lifetime(uint16_t exttype, uint64_t bytes, uint64_t add)
{
	struct sadb_lifetime *lt;

	lt = pk_add(sizeof(*lt));
	lt->sadb_lifetime_len = sizeof(*lt) / 8;
	lt->sadb_lifetime_exttype = exttype;
	lt->sadb_lifetime_bytes = bytes;
	lt->sadb_lifetime_addtime = add;
}

static void
pk_update_msg(uint32_t spi, uint64_t hard, int keys)
{
	pk_begin(SADB_UPDATE, SADB_SATYPE_ESP);
	pk_sa(spi, 64, SADB_X_SAFLAGS_TUNNEL);
	pk_lifetime(SADB_EXT_LIFETIME_HARD, hard, 3600);
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	if (keys) {
		pk_key(SADB_EXT_KEY_AUTH, 32, 0x5a);
		pk_key(SADB_EXT_KEY_ENCRYPT, 16, 0xa5);
	}
}

static void
pk_flow(uint8_t type, int plen, const char *peer)
{
	struct sadb_protocol *sp;
	struct in_addr mask;
	char m[INET_ADDRSTRLEN];

	pk_begin(type, SADB_SATYPE_ESP);
	sp = pk_add(sizeof(*sp));
	sp->sadb_protocol_len = sizeof(*sp) / 8;
	sp->sadb_protocol_exttype = SADB_X_EXT_FLOW_TYPE;
	sp->sadb_protocol_proto = SADB_X_FLOW_TYPE_REQUIRE;
	sp->sadb_protocol_direction = IPSP_DIRECTION_OUT;
	mask.s_addr = htonl(0xffffffffu << (32 - plen));
	inet_ntop(AF_INET, &mask, m, sizeof(m));
	pk_addr(SADB_X_EXT_SRC_FLOW, "10.67.0.0");
	pk_addr(SADB_X_EXT_SRC_MASK, m);
	pk_addr(SADB_X_EXT_DST_FLOW, "10.68.0.0");
	pk_addr(SADB_X_EXT_DST_MASK, "255.255.0.0");
	if (peer != NULL)
		pk_addr(SADB_EXT_ADDRESS_DST, peer);
}

static void
pk_flow_send(int s, const char *what, uint8_t type, int plen)
{
	char buf[8192];

	pk_flow(type, plen, type == SADB_X_ADDFLOW ? "192.0.2.9" : NULL);
	printf("%s /%d: %s\n", what, plen,
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
}

/* One byte short of what the dump needs: the errno, and nothing written past it. */
static void
pk_short_dump(const char *name, int op)
{
	int mib[5] = { CTL_NET, PF_KEY, PF_KEY_V2, op, 0 };
	size_t len = 0, i, shortlen;
	unsigned char *p;
	int r, past = 0;

	if (sysctl(mib, 5, NULL, &len, NULL, 0) == -1) {
		printf("%s size: -1 %s\n", name, ename(errno));
		return;
	}
	if (len == 0) {
		printf("%s: empty\n", name);
		return;
	}
	if ((p = malloc(len + 256)) == NULL)
		return;
	memset(p, 0xee, len + 256);
	shortlen = len - 1;
	r = sysctl(mib, 5, p, &shortlen, NULL, 0);
	printf("%s one byte short: %s", name, r == -1 ? ename(errno) : "0");
	for (i = len - 1; i < len + 256; i++)
		past += p[i] != 0xee;
	printf(", past the end %s\n", past ? "written" : "untouched");
	free(p);
}

static void
t_pfkey2(void)
{
	struct sadb_spirange *sr;
	struct sadb_x_policy *pol;
	struct sadb_protocol *sp;
	struct sadb_sa *sa;
	struct sadb_msg *m;
	struct sockaddr_in sin;
	char buf[8192];
	ssize_t n;
	uint32_t spi = 0;
	int s, s2, e, i, count, found;

	section("pfkey2");
	s = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
	s2 = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
	OK("socket PF_KEY", s >= 0 && s2 >= 0);
	if (s == -1 || s2 == -1)
		return;

	/* GET of a mature SA: the replay window and the lifetimes read back. */
	pk_begin(SADB_ADD, SADB_SATYPE_ESP);
	pk_sa(0x3101, 64, SADB_X_SAFLAGS_TUNNEL);
	pk_lifetime(SADB_EXT_LIFETIME_HARD, 1000000, 3600);
	pk_lifetime(SADB_EXT_LIFETIME_SOFT, 900000, 0);
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	pk_key(SADB_EXT_KEY_AUTH, 32, 0x5a);
	pk_key(SADB_EXT_KEY_ENCRYPT, 16, 0xa5);
	printf("SADB_ADD 0x3101 replay 64: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
	pk_get(s, 0x3101);
	pk_get(s, 0x3999);

	/* UPDATE of a larval SA (from GETSPI), then of the mature one. */
	pk_begin(SADB_GETSPI, SADB_SATYPE_ESP);
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	sr = pk_add(sizeof(*sr));
	sr->sadb_spirange_len = sizeof(*sr) / 8;
	sr->sadb_spirange_exttype = SADB_EXT_SPIRANGE;
	sr->sadb_spirange_min = 0x3102;
	sr->sadb_spirange_max = 0x3102;
	e = pk_call(s, buf, sizeof(buf), &n);
	if (e == 0 && (sa = (struct sadb_sa *)pk_ext(buf, n, SADB_EXT_SA)))
		spi = ntohl(sa->sadb_sa_spi);
	printf("SADB_GETSPI 0x3102: %s spi 0x%x\n", pk_errname(e), spi);
	pk_get(s, spi);
	pk_update_msg(spi, 2000000, 1);
	printf("SADB_UPDATE larval: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
	pk_get(s, spi);
	pk_update_msg(spi, 3000000, 0);
	printf("SADB_UPDATE mature: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
	pk_get(s, spi);

	/* DUMP: one message per SA; these two are all there are. */
	pk_begin(SADB_DUMP, SADB_SATYPE_UNSPEC);
	m = (struct sadb_msg *)pk.b;
	m->sadb_msg_len = pk.len / 8;
	found = 0;
	if (write(s, pk.b, pk.len) == -1)
		printf("SADB_DUMP: -1 %s\n", ename(errno));
	else {
		for (count = 0; (n = pk_wait(s, SADB_DUMP, 0, buf, sizeof(buf),
		    500)) != 0; count++) {
			sa = (struct sadb_sa *)pk_ext(buf, n, SADB_EXT_SA);
			if (sa != NULL && (ntohl(sa->sadb_sa_spi) == 0x3101 ||
			    ntohl(sa->sadb_sa_spi) == 0x3102))
				found++;
		}
		printf("SADB_DUMP: %d messages, %d of ours\n", count, found);
	}

	/* PROMISC: the second socket sees the first one's messages. */
	pk_begin(SADB_X_PROMISC, 1);
	printf("SADB_X_PROMISC on: %s\n",
	    pk_errname(pk_call(s2, buf, sizeof(buf), NULL)));
	pk_begin(SADB_REGISTER, SADB_SATYPE_ESP);
	pk_send(s, "SADB_REGISTER seen");
	n = pk_wait(s2, SADB_X_PROMISC, 0, buf, sizeof(buf), 2000);
	m = (struct sadb_msg *)(buf + sizeof(struct sadb_msg));
	printf("promisc copy: %s\n", n >= (ssize_t)(2 * sizeof(*m)) &&
	    m->sadb_msg_type == SADB_REGISTER ? "a REGISTER" : "none");
	pk_begin(SADB_X_PROMISC, 0);
	printf("SADB_X_PROMISC off: %s\n",
	    pk_errname(pk_call(s2, buf, sizeof(buf), NULL)));
	close(s2);

	/* GRPSPIS: 0x3101 bundled with 0x3102, then with a missing one. */
	for (i = 0; i < 2; i++) {
		pk_begin(SADB_X_GRPSPIS, SADB_SATYPE_ESP);
		pk_sa(0x3101, 0, 0);
		sa = pk_sa(i == 0 ? 0x3102 : 0x3999, 0, 0);
		sa->sadb_sa_exttype = SADB_X_EXT_SA2;
		pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
		pk_addr(SADB_X_EXT_DST2, "192.0.2.2");
		sp = pk_add(sizeof(*sp));
		sp->sadb_protocol_len = sizeof(*sp) / 8;
		sp->sadb_protocol_exttype = SADB_X_EXT_SATYPE2;
		sp->sadb_protocol_proto = SADB_SATYPE_ESP;
		printf("SADB_X_GRPSPIS with %s: %s\n", i == 0 ? "ours" : "none",
		    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
	}

	pk_begin(SADB_X_ASKPOLICY, SADB_SATYPE_UNSPEC);
	pol = pk_add(sizeof(*pol));
	pol->sadb_x_policy_len = sizeof(*pol) / 8;
	pol->sadb_x_policy_exttype = SADB_X_EXT_POLICY;
	pol->sadb_x_policy_seq = 0x12345;
	printf("SADB_X_ASKPOLICY unknown: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));

	/* A require flow without an SA: a datagram to it, and the ACQUIRE. */
	pk_flow(SADB_X_ADDFLOW, 16, "192.0.2.9");
	printf("ADDFLOW require: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));
	i = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(9);
	inet_pton(AF_INET, "10.67.0.1", &sin.sin_addr);
	OK("bind", bind(i, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	inet_pton(AF_INET, "10.68.0.1", &sin.sin_addr);
	R("sendto", sendto(i, "x", 1, 0, (struct sockaddr *)&sin, sizeof(sin)));
	printf("SADB_ACQUIRE: %s\n", pk_wait(s, SADB_ACQUIRE, 0, buf,
	    sizeof(buf), 3000) != 0 ? "read" : "none");
	close(i);

	pk_begin(SADB_FLUSH, SADB_SATYPE_UNSPEC);
	pk_send(s, "SADB_FLUSH");
	close(s);
}

/*
 * `difftest syscalls pfkeyflows` (N8.0b2), apart from `pfkey2` so that a
 * difference in one does not hide the other: ADDFLOW and DELFLOW with two
 * flows of one network address, the longer mask first, then the shorter one
 * again and its deletion (whether DELFLOW matches the mask exactly; real
 * OpenBSD decides), and the SPD and SADB sysctl dumps one byte short,
 * with one SA and one flow to dump.
 */
static void
t_pfkeyflows(void)
{
	char buf[8192];
	int s;

	section("pfkeyflows");
	s = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
	OK("socket PF_KEY", s >= 0);
	if (s == -1)
		return;

	pk_begin(SADB_ADD, SADB_SATYPE_ESP);
	pk_sa(0x3101, 64, SADB_X_SAFLAGS_TUNNEL);
	pk_addr(SADB_EXT_ADDRESS_SRC, "192.0.2.1");
	pk_addr(SADB_EXT_ADDRESS_DST, "192.0.2.2");
	pk_key(SADB_EXT_KEY_AUTH, 32, 0x5a);
	pk_key(SADB_EXT_KEY_ENCRYPT, 16, 0xa5);
	printf("SADB_ADD 0x3101: %s\n",
	    pk_errname(pk_call(s, buf, sizeof(buf), NULL)));

	pk_flow_send(s, "ADDFLOW", SADB_X_ADDFLOW, 24);
	pk_flow_send(s, "ADDFLOW", SADB_X_ADDFLOW, 16);
	pk_flow_send(s, "ADDFLOW again", SADB_X_ADDFLOW, 16);
	pk_flow_send(s, "DELFLOW", SADB_X_DELFLOW, 16);
	pk_short_dump("SPD dump", NET_KEY_SPD_DUMP);
	pk_short_dump("SADB dump", NET_KEY_SADB_DUMP);
	pk_flow_send(s, "DELFLOW", SADB_X_DELFLOW, 24);
	pk_flow_send(s, "DELFLOW gone", SADB_X_DELFLOW, 24);

	pk_begin(SADB_FLUSH, SADB_SATYPE_UNSPEC);
	pk_send(s, "SADB_FLUSH");
	close(s);
}

/*
 * `difftest pfkey-sa src dst spi replay authfile enckeyfile [tag|-
 * [aalg ealg flags]]` (N8.0b2, `smoke-esp`, `interop-esp`): SADB_ADD of an
 * ESP tunnel SA with a replay window, the keys as hex digits in two files,
 * and optionally a pf tag (SADB_X_EXT_TAG), which ipsecctl(8) cannot send,
 * and the transforms and the extended sequence number flag, which it cannot
 * set either: `aalg` is sha2-256 (the default) or none (no authentication
 * key is sent, as for the AEAD transforms), `ealg` aes (the default),
 * aes-gcm, aes-gmac or chacha20-poly1305, `flags` esn or -.
 */
static int
pk_hexkey(uint16_t exttype, const char *path)
{
	struct sadb_key *k;
	unsigned char key[64];
	char hex[2 * sizeof(key) + 2];
	unsigned int b;
	ssize_t n;
	int fd, i, len;

	if ((fd = open(path, O_RDONLY)) == -1)
		return -1;
	n = read(fd, hex, sizeof(hex) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	hex[n] = '\0';
	for (len = 0; len < (int)sizeof(key) && sscanf(hex + 2 * len, "%2x",
	    &b) == 1; len++)
		key[len] = b;
	k = pk_add(sizeof(*k) + len);
	k->sadb_key_len = (sizeof(*k) + ((len + 7) & ~7)) / 8;
	k->sadb_key_exttype = exttype;
	k->sadb_key_bits = len * 8;
	for (i = 0; i < len; i++)
		((unsigned char *)(k + 1))[i] = key[i];
	return 0;
}

/* The number of `name` among the transforms' names, or -1. */
static int
pk_alg(const char *name, const char *const *names, const int *values)
{
	int i;

	for (i = 0; names[i] != NULL; i++)
		if (strcmp(name, names[i]) == 0)
			return values[i];
	return -1;
}

static int
pfkey_sa(int argc, char *argv[])
{
	static const char *const anames[] = { "sha2-256", "none", NULL };
	static const int avalues[] = { SADB_X_AALG_SHA2_256, SADB_AALG_NONE };
	static const char *const enames[] = { "aes", "aes-gcm", "aes-gmac",
	    "chacha20-poly1305", NULL };
	static const int evalues[] = { SADB_X_EALG_AES,
	    SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC,
	    SADB_X_EALG_CHACHA20POLY1305 };
	static const char *const fnames[] = { "-", "esn", NULL };
	static const int fvalues[] = { 0, SADB_X_SAFLAGS_ESN };
	struct sadb_sa *sa;
	struct sadb_x_tag *tag;
	char buf[8192];
	size_t len;
	uint32_t spi;
	int s, e, aalg, ealg, flags;

	if (argc != 8 && argc != 9 && argc != 12)
		return 2;
	aalg = pk_alg(argc == 12 ? argv[9] : "sha2-256", anames, avalues);
	ealg = pk_alg(argc == 12 ? argv[10] : "aes", enames, evalues);
	flags = pk_alg(argc == 12 ? argv[11] : "-", fnames, fvalues);
	if (aalg == -1 || ealg == -1 || flags == -1)
		return 2;
	if ((s = socket(PF_KEY, SOCK_RAW, PF_KEY_V2)) == -1) {
		printf("socket PF_KEY: -1 %s\n", ename(errno));
		return 1;
	}
	spi = strtoul(argv[4], NULL, 0);
	pk_begin(SADB_ADD, SADB_SATYPE_ESP);
	sa = pk_sa(spi, atoi(argv[5]), SADB_X_SAFLAGS_TUNNEL | flags);
	sa->sadb_sa_auth = aalg;
	sa->sadb_sa_encrypt = ealg;
	pk_addr(SADB_EXT_ADDRESS_SRC, argv[2]);
	pk_addr(SADB_EXT_ADDRESS_DST, argv[3]);
	if ((aalg != SADB_AALG_NONE &&
	    pk_hexkey(SADB_EXT_KEY_AUTH, argv[6]) == -1) ||
	    pk_hexkey(SADB_EXT_KEY_ENCRYPT, argv[7]) == -1) {
		printf("pfkey-sa: cannot read the keys\n");
		return 1;
	}
	if (argc >= 9 && strcmp(argv[8], "-") != 0) {
		len = strlen(argv[8]) + 1;
		tag = pk_add(sizeof(*tag) + len);
		tag->sadb_x_tag_len = (sizeof(*tag) + ((len + 7) & ~7)) / 8;
		tag->sadb_x_tag_exttype = SADB_X_EXT_TAG;
		tag->sadb_x_tag_taglen = len;
		memcpy(tag + 1, argv[8], len);
	}
	e = pk_call(s, buf, sizeof(buf), NULL);
	printf("pfkey-sa 0x%x: %s\n", spi, pk_errname(e));
	close(s);
	return e != 0;
}

/*
 * unveil(2) (kern_unveil.c and its hooks in vfs_lookup.c; N8.9a, before the
 * code moves). Every case runs in a child, so its unveils end with it. In an
 * empty, writable directory, as root:
 *
 *	d1/ f g sub/ sub/s out -> ../d2/f	d2/ f in -> ../d1/f
 *
 * uv_try prints the four ways of asking for a path: open(2) for reading and
 * for writing, stat(2) and access(2) with X_OK (root's own checks pass, the
 * files being 0755), so EACCES and ENOENT below are unveil's alone.
 */
static void
uv_ok(const char *what, int r)
{
	if (r == -1)
		printf(" %s=%s", what, ename(errno));
	else
		printf(" %s=ok", what);
}

static void
uv_try(const char *path)
{
	struct stat st;
	int fd;

	printf("%s:", path);
	fd = open(path, O_RDONLY);
	uv_ok("r", fd);
	if (fd != -1)
		close(fd);
	fd = open(path, O_WRONLY);
	uv_ok("w", fd);
	if (fd != -1)
		close(fd);
	uv_ok("stat", stat(path, &st));
	uv_ok("x", access(path, X_OK));
	printf("\n");
}

/* The regress's access.c: each permission string against each access(2) mode. */
static void
uv_access(void)
{
	static const char *const perms[] = { "", "r", "w", "x", "c", "rw", "rx",
	    "rc", "wx", "wc", "xc", "rwx", "rwc", "rxc", "wxc", "rwxc" };
	char name[16];
	size_t i;

	R("unveil / rwxc", unveil("/", "rwxc"));
	for (i = 0; i < sizeof(perms) / sizeof(perms[0]); i++) {
		snprintf(name, sizeof(name), "p%s", perms[i]);
		write_file(name, 0755, "");
		if (unveil(name, perms[i]) == -1)
			printf("unveil %s: -1 %s\n", name, ename(errno));
		printf("%s:%s%s%s%s\n", perms[i],
		    access(name, R_OK) == 0 ? "R" : "",
		    access(name, W_OK) == 0 ? "W" : "",
		    access(name, X_OK) == 0 ? "X" : "",
		    access(name, F_OK) == 0 ? "F" : "");
	}
}

/* A directory: what is in it, what is not, and the way up. */
static void
uv_dir(void)
{
	struct statfs sf;

	R("unveil d1 r", unveil("d1", "r"));
	uv_try("d1");
	uv_try("d1/f");
	uv_try("d1/sub/s");
	uv_try("d1/none");
	uv_try("d2");
	uv_try("d2/f");
	uv_try("d2/none");
	uv_try(".");
	uv_try("/");
	uv_try("/etc/passwd");
	uv_try("d1/..");
	uv_try("d1/../d1/f");
	uv_try("d1/../d2/f");
	uv_try("d1/sub/..");
	uv_try("d1/sub/../../d1/g");
	uv_try("d1/f/");
	uv_try("d1//sub/./s");
	uv_try("d1/out");
	uv_try("d2/in");
	R("open O_CREAT in d1", open("d1/new", O_CREAT | O_WRONLY, 0644));
	R("open O_CREAT in d2", open("d2/new", O_CREAT | O_WRONLY, 0644));
	R("mkdir in d1", mkdir("d1/nd", 0755));
	R("unlink in d1", unlink("d1/g"));
	R("unlink in d2", unlink("d2/f"));
	R("rename out of d1", rename("d1/g", "d2/g"));
	R("chdir d2", chdir("d2"));
	R("chdir d1/sub", chdir("d1/sub"));
	uv_try("s");
	uv_try("../f");
	uv_try("../../d2/f");
	uv_try("../..");
	R("statfs of a hidden directory", statfs("/etc", &sf));
}

/* Names: the directory itself stays hidden, a name has its own permissions. */
static void
uv_names(void)
{
	R("unveil d1/f r", unveil("d1/f", "r"));
	uv_try("d1/f");
	uv_try("d1/g");
	uv_try("d1");
	uv_try("d2/in");
	R("unveil d1/f x", unveil("d1/f", "x"));
	uv_try("d1/f");
	R("unveil d1/f rw", unveil("d1/f", "rw"));
	uv_try("d1/f");
	R("unlink without c", unlink("d1/f"));
	R("unveil d1/new c", unveil("d1/new", "c"));
	R("create with c alone", open("d1/new", O_CREAT | O_WRONLY, 0644));
	R("unveil d1/new wc", unveil("d1/new", "wc"));
	OK("create with wc", open("d1/new", O_CREAT | O_WRONLY, 0644) != -1);
	R("read it with wc", open("d1/new", O_RDONLY));
	R("unlink with wc", unlink("d1/new"));
	/* The directory after its name: the name keeps its own permissions. */
	R("unveil d1 r", unveil("d1", "r"));
	uv_try("d1/f");
	uv_try("d1/g");
	uv_try("d1");
	R("unveil d1 empty", unveil("d1", ""));
	uv_try("d1/f");
	uv_try("d1/g");
	uv_try("d1");
	uv_try("d1/sub/s");
}

/* Covers: a directory interposed between two others, and one hidden again. */
static void
uv_covers(void)
{
	R("unveil . r", unveil(".", "r"));
	R("unveil d1/sub/s rw", unveil("d1/sub/s", "rw"));
	uv_try("d1/sub");
	uv_try("d1/sub/s");
	R("unveil d1 rx", unveil("d1", "rx"));
	uv_try("d1/sub");
	uv_try("d1/sub/..");
	uv_try("d1/sub/../..");
	uv_try("d2/f");
	R("unveil d1 empty", unveil("d1", ""));
	uv_try("d1/sub");
	uv_try("d1/sub/s");
	uv_try("d1/g");
	uv_try("d1/..");
}

static void
uv_flags(const char *what)
{
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid(),
	    sizeof(struct kinfo_proc), 1 };
	struct kinfo_proc kp;
	size_t len = sizeof(kp);

	if (sysctl(mib, 6, &kp, &len, NULL, 0) == -1)
		printf("%s: -1 %s\n", what, ename(errno));
	else
		printf("%s:%s%s\n", what,
		    kp.p_eflag & EPROC_UNVEIL ? " unveiled" : "",
		    kp.p_eflag & EPROC_LKUNVEIL ? " locked" : "");
}

/* The arguments, the limits and the lock. */
static void
uv_limits(void)
{
	char name[32];
	int i, r;

	uv_flags("kern.proc before");
	R("unveil bad permission", unveil("d1", "rq"));
	R("unveil five permissions", unveil("d1", "rwxcr"));
	R("unveil empty path", unveil("", "r"));
	R("unveil NULL path", unveil(NULL, "r"));
	R("unveil NULL permissions", unveil("d1", NULL));
	R("unveil in a missing directory", unveil("none/x", "r"));
	R("unveil under a file", unveil("d1/f/x", "r"));
	uv_flags("kern.proc after the errors");
	for (i = 0, r = 0; i < 128 && r == 0; i++) {
		snprintf(name, sizeof(name), "d1/n%03d", i);
		r = unveil(name, "rwc");
	}
	printf("names unveiled: %d\n", r == 0 ? i : i - 1);
	R("unveil a 129th name", unveil("d1/n128", "r"));
	R("unveil the first name again", unveil("d1/n000", "r"));
	R("unveil a directory after 128 names", unveil("d2", "r"));
	uv_flags("kern.proc unveiled");
	R("unveil NULL NULL", unveil(NULL, NULL));
	R("unveil after the lock", unveil("d1", "r"));
	R("unveil bad permission after the lock", unveil("d1", "rq"));
	R("unveil NULL NULL again", unveil(NULL, NULL));
	uv_flags("kern.proc locked");
}

static void
uv_grandchild(void)
{
	uv_try("d1/f");
	uv_try("d1/g");
	uv_try("d2/f");
	R("unveil in the child", unveil("d2", "r"));
	uv_try("d2/f");
	uv_flags("kern.proc of the child");
}

/* fork(2): the child has the parent's unveils, and its lock; its own are its own. */
static void
uv_fork(void)
{
	R("unveil d1/f r", unveil("d1/f", "r"));
	R("unveil d1/sub r", unveil("d1/sub", "r"));
	in_child("child of an unveiled process", uv_grandchild);
	uv_try("d2/f");
	R("unveil NULL NULL", unveil(NULL, NULL));
	in_child("child of a locked process", uv_grandchild);
}

static void
uv_exec(const char *execpromises, const char *perm, const char *file)
{
	char *argv[] = { "cat", (char *)file, NULL };
	char *envp[] = { NULL };

	R("unveil /bin/cat", unveil("/bin/cat", perm));
	R("unveil d1 r", unveil("d1", "r"));
	if (execpromises != NULL)
		R("pledge", pledge("stdio rpath exec", execpromises));
	/* cat(1)'s own message would go to the same place: only its result is printed. */
	close(STDERR_FILENO);
	fflush(stdout);
	execve("/bin/cat", argv, envp);
	printf("execve: -1 %s\n", ename(errno));
	fflush(stdout);
	_exit(9);
}

static void
uv_exec_plain(void)
{
	uv_exec(NULL, "x", "d2/f");
}

static void
uv_exec_rw(void)
{
	uv_exec(NULL, "rw", "d1/f");
}

static void
uv_exec_hidden(void)
{
	uv_exec("stdio rpath", "x", "d2/f");
}

static void
uv_exec_shown(void)
{
	uv_exec("stdio rpath", "x", "d1/f");
}

static void
uv_realpath(void)
{
	char buf[PATH_MAX], *p;

	R("unveil d1 r", unveil("d1", "r"));
	p = realpath("d1/sub/../f", buf);
	printf("realpath d1/sub/../f: %s\n", p == NULL ? ename(errno) :
	    strrchr(p, '/'));
	p = realpath("d2/f", buf);
	printf("realpath d2/f: %s\n", p == NULL ? ename(errno) :
	    strrchr(p, '/'));
	p = realpath("d2/in", buf);
	printf("realpath d2/in: %s\n", p == NULL ? ename(errno) :
	    strrchr(p, '/'));
}

/* A chroot(2)ed process: its root is where the walks up stop. */
static void
uv_chroot(void)
{
	R("chroot d1", chroot("d1"));
	R("chdir /", chdir("/"));
	R("unveil /sub r", unveil("/sub", "r"));
	uv_try("/sub/s");
	uv_try("/sub/..");
	uv_try("/f");
	uv_try("/");
	R("unveil / empty", unveil("/", ""));
	uv_try("/f");
	uv_try("/sub/s");
	uv_try("/..");
}

static void
t_unveil(void)
{
	section("unveil");
	mkdir("d1", 0755);
	mkdir("d1/sub", 0755);
	mkdir("d2", 0755);
	write_file("d1/f", 0755, "d1/f\n");
	write_file("d1/g", 0755, "d1/g\n");
	write_file("d1/sub/s", 0755, "d1/sub/s\n");
	write_file("d2/f", 0755, "d2/f\n");
	symlink("../d2/f", "d1/out");
	symlink("../d1/f", "d2/in");
	in_child("unveil access", uv_access);
	in_child("unveil directory", uv_dir);
	in_child("unveil names", uv_names);
	in_child("unveil covers", uv_covers);
	in_child("unveil limits", uv_limits);
	in_child("unveil fork", uv_fork);
	in_child("unveil exec", uv_exec_plain);
	in_child("unveil exec without x", uv_exec_rw);
	in_child("unveil exec with promises, hidden", uv_exec_hidden);
	in_child("unveil exec with promises, shown", uv_exec_shown);
	in_child("unveil realpath", uv_realpath);
	in_child("unveil chroot", uv_chroot);
}

/*
 * Core dumps (N8.9d): what a process killed by a signal leaves, read back
 * by a reader of core(5) and elf(5). The addresses are the process's own
 * and never printed: each is compared with the one the child recorded in a
 * shared page. A page of a marked mapping is one letter: `m` its marker,
 * `z` zeroes, `x` something else, `-` in a segment but not in the file,
 * `.` in no segment.
 */
#define CR_NAME		"difftest.core"
#define CR_PAGE		4096
#define CR_MARK		0x636f7265206d6172ULL
#define CR_REGPAT(n)	(0x5c00ULL + (n))
#define CR_THREADS	2
#ifndef PF_ISVNODE
#define PF_ISVNODE	0x00100000	/* the kernel's alone in <sys/exec_elf.h> */
#endif

struct cr_range {
	const char *name;
	size_t npages;
	char *addr;
};

enum { CR_HOLE, CR_UNTOUCHED, CR_FORK, CR_CONCEAL, CR_NONE, CR_RONLY,
    CR_FILERO, CR_FILERW, CR_FILECOW, CR_FILESH, CR_FILEEOF, CR_NRANGES };

/* What the child records for its parent, in a page both map. */
static struct cr_shared {
	uint64_t sp, pc, tcb;		/* where it faults */
	uint64_t text, tramp, bss;	/* addresses in each */
	int tid;
	volatile int ready[CR_THREADS];
	struct cr_range r[CR_NRANGES];
} *cr;
static volatile uint64_t cr_bss;

/* `npages` pages of private anonymous memory with a guard on each side. */
static char *
cr_anon(size_t npages, int flags)
{
	char *p;

	p = mmap(NULL, (npages + 2) * CR_PAGE, PROT_NONE,
	    MAP_ANON | MAP_PRIVATE | flags, -1, 0);
	if (p == MAP_FAILED || mprotect(p + CR_PAGE, npages * CR_PAGE,
	    PROT_READ | PROT_WRITE) == -1)
		_exit(3);
	return p + CR_PAGE;
}

static void
cr_mark(char *p, size_t page)
{
	*(volatile uint64_t *)(p + page * CR_PAGE) = CR_MARK;
}

static void
cr_range(int i, const char *name, char *addr, size_t npages)
{
	cr->r[i].name = name;
	cr->r[i].addr = addr;
	cr->r[i].npages = npages;
}

/* `npages` pages of the file `path`, whose every page starts with a mark. */
static char *
cr_map(const char *path, size_t npages, int prot, int flags)
{
	char *p;
	int fd;

	if ((fd = open(path, O_RDWR)) == -1)
		_exit(3);
	p = mmap(NULL, npages * CR_PAGE, prot, flags, fd, 0);
	if (p == MAP_FAILED)
		_exit(3);
	close(fd);
	return p;
}

static void
cr_file(const char *path, size_t npages)
{
	static char page[CR_PAGE];
	uint64_t mark = CR_MARK;
	size_t i;
	int fd;

	memcpy(page, &mark, sizeof(mark));
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	for (i = 0; i < npages; i++)
		if (write(fd, page, sizeof(page)) != sizeof(page))
			printf("%s: write: -1 %s\n", path, ename(errno));
	close(fd);
}

static void
cr_handler(int sig)
{
	(void)sig;
	/* the trampoline's instruction after the call of the handler */
	cr->tramp = (uint64_t)__builtin_return_address(0);
}

/* Faults with every register that a call keeps holding a pattern. */
static void
cr_fault(void)
{
#ifdef __aarch64__
	__asm volatile(
	    "mov x1, sp\n"
	    "str x1, [%0]\n"
	    "adr x1, 1f\n"
	    "str x1, [%0, #8]\n"
	    "mrs x1, tpidr_el0\n"
	    "str x1, [%0, #16]\n"
	    "mov x19, #0x5c13\n"
	    "mov x20, #0x5c14\n"
	    "mov x21, #0x5c15\n"
	    "mov x22, #0x5c16\n"
	    "mov x23, #0x5c17\n"
	    "mov x24, #0x5c18\n"
	    "mov x25, #0x5c19\n"
	    "mov x26, #0x5c1a\n"
	    "mov x27, #0x5c1b\n"
	    "mov x28, #0x5c1c\n"
	    "ins v8.d[0], x20\n"
	    "ins v8.d[1], x21\n"
	    "mov x0, xzr\n"
	    "1: str xzr, [x0]\n"
	    : : "r"(cr)
	    : "x0", "x1", "x19", "x20", "x21", "x22", "x23", "x24", "x25",
	    "x26", "x27", "x28", "v8", "memory");
#else
	*(volatile int *)NULL = 0;
#endif
	_exit(4);
}

static void
cr_segv(void)
{
	size_t i;
	char *p;

	for (i = 1; i < NSIG; i++)
		signal(i, SIG_DFL);
	signal(SIGHUP, SIG_IGN);
	cr->tid = getthrid();
	cr->text = (uint64_t)cr_segv;
	cr->bss = (uint64_t)&cr_bss;
	cr_bss = CR_MARK;
	signal(SIGUSR1, cr_handler);
	raise(SIGUSR1);

	p = cr_anon(8, 0);
	cr_mark(p, 0);
	cr_mark(p, 1);
	cr_mark(p, 4);
	cr_range(CR_HOLE, "holes", p, 8);
	cr_range(CR_UNTOUCHED, "untouched", cr_anon(3, 0), 3);
	p = cr_anon(1, MAP_CONCEAL);
	cr_mark(p, 0);
	cr_range(CR_CONCEAL, "concealed", p, 1);
	p = cr_anon(1, 0);
	cr_mark(p, 0);
	if (mprotect(p, CR_PAGE, PROT_NONE) == -1)
		_exit(3);
	cr_range(CR_NONE, "unreadable", p, 1);
	p = cr_anon(1, 0);
	cr_mark(p, 0);
	if (mprotect(p, CR_PAGE, PROT_READ) == -1)
		_exit(3);
	cr_range(CR_RONLY, "read-only", p, 1);
	p = cr_map("file", 2, PROT_READ, MAP_PRIVATE);
	cr_range(CR_FILERO, "file read-only", p, 2);
	p = cr_map("file", 2, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	cr_range(CR_FILERW, "file private", p, 2);
	p = cr_map("file", 2, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	cr_mark(p, 1);
	cr_range(CR_FILECOW, "file private written", p, 2);
	p = cr_map("file", 2, PROT_READ | PROT_WRITE, MAP_SHARED);
	cr_range(CR_FILESH, "file shared", p, 2);
	p = cr_map("short", 2, PROT_READ | PROT_WRITE, MAP_PRIVATE);
	cr_range(CR_FILEEOF, "file past its end", p, 2);

	for (i = 0; i < CR_NRANGES; i++)
		if (cr->r[i].addr == NULL)
			_exit(3);
	cr_fault();
}

/* Forks a child that may leave a core and runs `fn`: 0, or -1 without a status. */
static int
cr_run(void (*fn)(void), int *status)
{
	struct rlimit lim = { RLIM_INFINITY, RLIM_INFINITY };
	pid_t pid;

	fflush(stdout);
	if ((pid = fork()) == 0) {
		if (setrlimit(RLIMIT_CORE, &lim) == -1)
			_exit(3);
		fn();
		_exit(9);
	}
	return pid == -1 || waitpid(pid, status, 0) != pid ? -1 : 0;
}

/* The same, and prints how it ended. */
static void
cr_child(const char *name, void (*fn)(void))
{
	int status;

	if (cr_run(fn, &status) == -1)
		printf("%s: -1 %s\n", name, ename(errno));
	else if (WIFSIGNALED(status))
		printf("%s: signal %d%s\n", name, WTERMSIG(status),
		    WCOREDUMP(status) ? " (core dumped)" : "");
	else
		printf("%s: exit %d\n", name, WEXITSTATUS(status));
}

/* The type, the mode, the names and the owner of `path`. */
static void
cr_stat(const char *path)
{
	struct stat st;

	if (lstat(path, &st) == -1)
		printf("  %s: -1 %s\n", path, ename(errno));
	else
		printf("  %s: %s %04o nlink %u uid %u%s\n", path,
		    ftype(st.st_mode), (unsigned)(st.st_mode & 07777),
		    (unsigned)st.st_nlink, (unsigned)st.st_uid,
		    st.st_size == 0 ? " empty" : "");
}

/* A core file in memory. */
static struct {
	char *b;
	size_t len;
	Elf64_Ehdr *eh;
	Elf64_Phdr *ph;
	size_t nseg;			/* without the notes' header */
	char what[PATH_MAX + 32];	/* what cr_load says of it */
} cf;

/* Reads the core file `path`: whether its parts are where they should be. */
static int
cr_load(const char *path)
{
	struct stat st;
	size_t i, off, end = 0;
	int fd, ok;

	free(cf.b);
	memset(&cf, 0, sizeof(cf));
	if ((fd = open(path, O_RDONLY)) == -1 || fstat(fd, &st) == -1) {
		snprintf(cf.what, sizeof(cf.what), "%s: -1 %s", path,
		    ename(errno));
		if (fd != -1)
			close(fd);
		return 0;
	}
	cf.len = st.st_size;
	if ((cf.b = malloc(cf.len + 1)) == NULL ||
	    read(fd, cf.b, cf.len) != (ssize_t)cf.len) {
		snprintf(cf.what, sizeof(cf.what), "%s: not read", path);
		close(fd);
		return 0;
	}
	close(fd);
	cf.eh = (Elf64_Ehdr *)cf.b;
	if (cf.len < sizeof(*cf.eh) || !IS_ELF(*cf.eh) ||
	    cf.eh->e_phnum == 0 || cf.eh->e_phoff > cf.len ||
	    cf.eh->e_phnum * sizeof(*cf.ph) > cf.len - cf.eh->e_phoff) {
		snprintf(cf.what, sizeof(cf.what), "%s: not an ELF file", path);
		return 0;
	}
	cf.ph = (Elf64_Phdr *)(cf.b + cf.eh->e_phoff);
	cf.nseg = cf.eh->e_phnum - 1;

	/* the notes' header is the last, their bytes the first */
	off = cf.eh->e_phoff + cf.eh->e_phnum * sizeof(*cf.ph);
	ok = cf.ph[cf.nseg].p_type == PT_NOTE &&
	    cf.ph[cf.nseg].p_offset == off;
	off += cf.ph[cf.nseg].p_filesz;
	for (i = 0; ok && i < cf.nseg; i++) {
		ok = cf.ph[i].p_type == PT_LOAD && cf.ph[i].p_offset == off &&
		    cf.ph[i].p_vaddr >= end && cf.ph[i].p_paddr == 0 &&
		    cf.ph[i].p_filesz <= cf.ph[i].p_memsz &&
		    cf.ph[i].p_align == CR_PAGE;
		off += cf.ph[i].p_filesz;
		end = cf.ph[i].p_vaddr + cf.ph[i].p_memsz;
	}
	ok = ok && off == cf.len;
	snprintf(cf.what, sizeof(cf.what), "layout: %s", ok ? "ok" : "wrong");
	return ok;
}

/* The same, and prints it. */
static int
cr_read(const char *path)
{
	int ok = cr_load(path);

	printf("  %s\n", cf.what);
	return ok;
}

static void
cr_header(void)
{
	Elf64_Phdr *n = &cf.ph[cf.nseg];
	int i;

	printf("  ident:");
	for (i = 0; i < EI_NIDENT; i++)
		printf(" %02x", cf.eh->e_ident[i]);
	printf("\n  type %d machine %d version %d entry %llu phoff %llu "
	    "shoff %llu flags %u\n", cf.eh->e_type, cf.eh->e_machine,
	    cf.eh->e_version, (unsigned long long)cf.eh->e_entry,
	    (unsigned long long)cf.eh->e_phoff,
	    (unsigned long long)cf.eh->e_shoff, cf.eh->e_flags);
	printf("  ehsize %d phentsize %d shentsize %d shnum %d shstrndx %d\n",
	    cf.eh->e_ehsize, cf.eh->e_phentsize, cf.eh->e_shentsize,
	    cf.eh->e_shnum, cf.eh->e_shstrndx);
	printf("  notes: flags %x vaddr %llu memsz %llu align %llu\n",
	    n->p_flags, (unsigned long long)n->p_vaddr,
	    (unsigned long long)n->p_memsz, (unsigned long long)n->p_align);
}

static Elf64_Phdr *
cr_segment(uint64_t addr)
{
	size_t i;

	for (i = 0; i < cf.nseg; i++)
		if (addr >= cf.ph[i].p_vaddr &&
		    addr - cf.ph[i].p_vaddr < cf.ph[i].p_memsz)
			return &cf.ph[i];
	return NULL;
}

/* The file's bytes for `addr`, or NULL. */
static char *
cr_bytes(uint64_t addr)
{
	Elf64_Phdr *ph = cr_segment(addr);

	if (ph == NULL || addr - ph->p_vaddr >= ph->p_filesz)
		return NULL;
	return cf.b + ph->p_offset + (addr - ph->p_vaddr);
}

static void
cr_flags(Elf64_Phdr *ph)
{
	if (ph == NULL)
		printf(" none");
	else
		printf(" %c%c%c%s", ph->p_flags & PF_R ? 'r' : '-',
		    ph->p_flags & PF_W ? 'w' : '-',
		    ph->p_flags & PF_X ? 'x' : '-',
		    ph->p_flags & PF_ISVNODE ? " vnode" : "");
}

static char
cr_page(uint64_t addr)
{
	static const char zero[CR_PAGE];
	uint64_t mark = CR_MARK;
	char *b;

	if (cr_segment(addr) == NULL)
		return '.';
	if ((b = cr_bytes(addr)) == NULL)
		return '-';
	if (memcmp(b, &mark, sizeof(mark)) == 0)
		return 'm';
	return memcmp(b, zero, CR_PAGE) == 0 ? 'z' : 'x';
}

static void
cr_segments(void)
{
	static const uint32_t svc = 0xd4000001;	/* svc #0 */
	uint64_t mark = CR_MARK;
	size_t i, j;
	char *b;

	for (i = 0; i < CR_NRANGES; i++) {
		struct cr_range *r = &cr->r[i];

		printf("  %s: ", r->name);
		for (j = 0; j < r->npages; j++)
			putchar(cr_page((uint64_t)r->addr + j * CR_PAGE));
		cr_flags(cr_segment((uint64_t)r->addr));
		printf("\n");
	}
	printf("  text:");
	cr_flags(cr_segment(cr->text));
	b = cr_bytes(cr->bss);
	printf("\n  bss: %s\n", b != NULL &&
	    memcmp(b, &mark, sizeof(mark)) == 0 ? "ok" : "wrong");
	/* the trampoline, which the process itself cannot read */
	printf("  trampoline:");
	cr_flags(cr_segment(cr->tramp));
	b = cr_bytes(cr->tramp);
#ifdef __aarch64__
	for (i = 0; b != NULL && i < 8; i++)
		if (memcmp(b + i * 4, &svc, 4) == 0)
			break;
	printf(" %s", b != NULL && i < 8 ? "sigreturn" : "no code");
#else
	(void)svc;
#endif
	printf("\n");
}

#ifdef __aarch64__
static void
cr_regs(const struct reg *r)
{
	int n;

	for (n = 19; n <= 28; n++)
		if (r->r_reg[n] != CR_REGPAT(n))
			printf("    x%d differs\n", n);
	printf("    pc %s, sp %s, tpidr %s, mode %llu\n",
	    r->r_pc == cr->pc ? "ok" : "differs",
	    r->r_sp == cr->sp ? "ok" : "differs",
	    r->r_tpidr == cr->tcb ? "ok" : "differs",
	    (unsigned long long)(r->r_spsr & 0xf));
}

static void
cr_fpregs(const struct fpreg *f)
{
	uint64_t v[2];

	memcpy(v, &f->fp_reg[8], sizeof(v));
	printf("    v8 %s\n", v[0] == CR_REGPAT(20) && v[1] == CR_REGPAT(21) ?
	    "ok" : "differs");
}
#endif

/* What cr_notes prints: everything, only each thread's x19, or everything with
 * an effective id that is the real one or 0 printed as that. */
enum { CR_ALL, CR_X19, CR_EITHER };

static void
cr_id(const char *what, uint32_t real, uint32_t effective, uint32_t saved,
    int either)
{
	printf(" %s %u ", what, real);
	if (either && (effective == real || effective == 0))
		printf("(the real or 0)");
	else
		printf("%u", effective);
	printf(" %u", saved);
}

/* Whether the core file read last says that its process had these ids. */
static int
cr_ids_are(uid_t ruid, uid_t euid, uid_t svuid, gid_t rgid, gid_t egid,
    gid_t svgid)
{
	struct elfcore_procinfo pi;
	Elf64_Nhdr nh;
	char *b = cf.b + cf.ph[cf.nseg].p_offset;

	/* the process's is the first note */
	if (cf.ph[cf.nseg].p_filesz < sizeof(nh) + 8 + sizeof(pi))
		return 0;
	memcpy(&nh, b, sizeof(nh));
	memcpy(&pi, b + sizeof(nh) + 8, sizeof(pi));
	return nh.n_type == NT_OPENBSD_PROCINFO && nh.n_namesz == 8 &&
	    nh.n_descsz == sizeof(pi) && pi.cpi_signo == SIGABRT &&
	    pi.cpi_ruid == ruid && pi.cpi_euid == euid &&
	    pi.cpi_svuid == svuid && pi.cpi_rgid == rgid &&
	    pi.cpi_egid == egid && pi.cpi_svgid == svgid;
}

/* The notes. */
static void
cr_notes(int what)
{
	Elf64_Phdr *n = &cf.ph[cf.nseg];
	char *b = cf.b + n->p_offset, *end = b + n->p_filesz, *name, *desc;
	int first = 1;

	while (b < end) {
		Elf64_Nhdr nh;
		struct elfcore_procinfo pi;
		char code[12];
		int thread, tid;

		memcpy(&nh, b, sizeof(nh));
		name = b + sizeof(nh);
		desc = name + (nh.n_namesz + 3) / 4 * 4;
		b = desc + (nh.n_descsz + 3) / 4 * 4;
		if (desc < name || b < desc || b > end) {
			printf("  a note past the end\n");
			return;
		}
		thread = strncmp(name, "OpenBSD@", 8) == 0;
		tid = thread ? atoi(name + 8) : 0;
#ifdef __aarch64__
		if (what == CR_X19) {
			struct reg r;

			if (nh.n_type != NT_OPENBSD_REGS)
				continue;
			memcpy(&r, desc, sizeof(r));
			printf("  thread: x19 %llx%s\n",
			    (unsigned long long)r.r_reg[19],
			    tid == cr->tid ? " (the one that faulted)" : "");
			continue;
		}
#endif
		printf("  note %.8s%s type %u size %u%s\n", name,
		    thread ? "tid" : "", nh.n_type, nh.n_descsz,
		    thread && first && tid != cr->tid ? " not its tid" : "");
		if (thread)
			first = 0;
		switch (nh.n_type) {
		case NT_OPENBSD_PROCINFO:
			memcpy(&pi, desc, sizeof(pi));
			/*
			 * Only a trap writes the code: after abort(3) OpenBSD's
			 * is what the memory of the thread held before it
			 * (OPENBSD_BUGS, row 941).
			 */
			if (pi.cpi_signo == SIGSEGV)
				snprintf(code, sizeof(code), "%u",
				    pi.cpi_sigcode);
			else
				strlcpy(code, "of no trap", sizeof(code));
			printf("    version %u size %u signal %u code %s "
			    "pend %x mask %x ignore %x catch %x\n",
			    pi.cpi_version, pi.cpi_cpisize, pi.cpi_signo,
			    code, pi.cpi_sigpend, pi.cpi_sigmask,
			    pi.cpi_sigignore, pi.cpi_sigcatch);
			printf("    ppid %s",
			    (pid_t)pi.cpi_ppid == getpid() ? "ok" : "differs");
			cr_id("uid", pi.cpi_ruid, pi.cpi_euid,
			    pi.cpi_svuid, what == CR_EITHER);
			cr_id("gid", pi.cpi_rgid, pi.cpi_egid,
			    pi.cpi_svgid, what == CR_EITHER);
			printf(" name %.32s\n", pi.cpi_name);
			printf("    pgrp %s sid %s\n",
			    (pid_t)pi.cpi_pgrp == getpgrp() ? "ok" : "differs",
			    (pid_t)pi.cpi_sid == getsid(0) ? "ok" : "differs");
			break;
		case NT_OPENBSD_AUXV: {
			struct {
				uint32_t au_id;
				uint64_t au_v;
			} a;
			size_t i;

			printf("    ids");
			for (i = 0; i < nh.n_descsz / sizeof(a); i++) {
				memcpy(&a, desc + i * sizeof(a), sizeof(a));
				printf(" %lu", (unsigned long)a.au_id);
				if (a.au_id == 0)
					break;
			}
			printf("\n");
			break;
		}
#ifdef __aarch64__
		case NT_OPENBSD_REGS: {
			struct reg r;

			memcpy(&r, desc, sizeof(r));
			cr_regs(&r);
			break;
		}
		case NT_OPENBSD_FPREGS: {
			struct fpreg f;

			memcpy(&f, desc, sizeof(f));
			cr_fpregs(&f);
			break;
		}
		case NT_OPENBSD_PACMASK: {
			uint64_t m[2];

			memcpy(m, desc, sizeof(m));
			printf("    code %016llx data %016llx\n",
			    (unsigned long long)m[0], (unsigned long long)m[1]);
			break;
		}
#endif
		}
	}
}

#ifdef __aarch64__
static void
cr_spin(void *arg)
{
	int n = (int)(intptr_t)arg;

	__asm volatile(
	    "mov x19, %0\n"
	    "mov w1, #1\n"
	    "str w1, [%1]\n"
	    "1: yield\n"
	    "b 1b\n"
	    : : "r"((uint64_t)0x7000 + n), "r"(&cr->ready[n])
	    : "x1", "x19", "memory");
}

static void
cr_threads(void)
{
	static char tcb[CR_THREADS][256] __aligned(16);
	static pid_t tids[CR_THREADS];
	int i;

	cr->tid = getthrid();
	for (i = 0; i < CR_THREADS; i++) {
		struct __tfork tf;
		char *stk;

		stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
		if (stk == MAP_FAILED)
			_exit(3);
		tf.tf_tcb = tcb[i];
		tf.tf_tid = &tids[i];
		/* inside it, as librthread's: its end is no stack address */
		tf.tf_stack = stk + 65536 - 16;
		if (__tfork_thread(&tf, sizeof(tf), cr_spin,
		    (void *)(intptr_t)i) == -1)
			_exit(3);
		while (cr->ready[i] == 0)
			sched_yield();
	}
	cr_fault();
}
#endif

static void
cr_nolimit(void)
{
	struct rlimit lim = { 0, 0 };

	if (setrlimit(RLIMIT_CORE, &lim) == -1)
		_exit(3);
	abort();
}

static void
cr_pledged(void)
{
	if (pledge("stdio", NULL) == -1)
		_exit(3);
	abort();
}

static void
cr_unveiled(void)
{
	if (unveil("/dev/null", "r") == -1 || unveil(NULL, NULL) == -1)
		_exit(3);
	abort();
}

/* No privilege left: a process that changed its ids. */
static void
cr_setuid(void)
{
	if (setresgid(32767, 32767, 32767) == -1 ||
	    setresuid(32767, 32767, 32767) == -1)
		_exit(3);
	abort();
}

/* Root still, by the effective id alone, and by the real one too. */
static void
cr_seteuid(void)
{
	if (setresuid(32767, 0, 0) == -1)
		_exit(3);
	abort();
}

static void
cr_setsvuid(void)
{
	if (setresuid(0, 0, 32767) == -1)
		_exit(3);
	abort();
}

/* What stood at the core's name before the crash, and what is there after. */
static void
cr_occupied(const char *name, int links)
{
	char b[8];
	int fd;

	cr_child(name, abort);
	cr_stat(CR_NAME);
	if (links) {
		memset(b, 0, sizeof(b));
		if ((fd = open("mine", O_RDONLY)) == -1 ||
		    read(fd, b, sizeof(b) - 1) == -1)
			printf("  mine: -1 %s\n", ename(errno));
		else
			printf("  mine: \"%s\"\n", b);
		if (fd != -1)
			close(fd);
	}
	if (unlink(CR_NAME) == -1 && rmdir(CR_NAME) == -1)
		printf("  not removed: %s\n", ename(errno));
}

static void
cr_put(const char *path, const char *text, mode_t mode)
{
	int fd;

	if ((fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600)) == -1 ||
	    write(fd, text, strlen(text)) == -1 || fchmod(fd, mode) == -1)
		printf("%s: -1 %s\n", path, ename(errno));
	if (fd != -1)
		close(fd);
}

static int
cr_policy(int new)
{
	int mib[2] = { CTL_KERN, KERN_NOSUIDCOREDUMP };
	int old = -1;
	size_t len = sizeof(old);

	if (sysctl(mib, 2, &old, &len, new == -1 ? NULL : &new,
	    new == -1 ? 0 : sizeof(new)) == -1)
		return -1;
	return old;
}

/* The core files of `dir`, whose names have a pid; they are removed. */
static void
cr_bypid(const char *path)
{
	struct dirent *d;
	char file[PATH_MAX];
	int n = 0;
	DIR *dir;

	if ((dir = opendir(path)) == NULL) {
		printf("  %s: -1 %s\n", path, ename(errno));
		return;
	}
	while ((d = readdir(dir)) != NULL) {
		size_t len = strspn(d->d_name, "0123456789");

		if (len == 0 || strcmp(d->d_name + len, ".core") != 0)
			continue;
		snprintf(file, sizeof(file), "%s/%s", path, d->d_name);
		cr_read(file);
		unlink(file);
		n++;
	}
	closedir(dir);
	printf("  %s: %d by pid\n", path, n);
}

static void
cr_setid(void)
{
	char what[64];
	struct stat st;
	int i, old, made, status;

	if ((old = cr_policy(-1)) == -1) {
		printf("nosuidcoredump: -1 %s\n", ename(errno));
		return;
	}
	printf("nosuidcoredump: %d\n", old);
	R("nosuidcoredump = 4", cr_policy(4));
	R("nosuidcoredump = -2", cr_policy(-2));
	made = mkdir("/var/crash", 0770) == 0;

	for (i = 0; i <= 3; i++) {
		if (cr_policy(i) == -1)
			printf("nosuidcoredump = %d: -1 %s\n", i, ename(errno));
		snprintf(what, sizeof(what), "setuid, policy %d", i);
		cr_child(what, cr_setuid);
		cr_stat(CR_NAME);
		cr_stat("/var/crash/" CR_NAME);
		/* which of the two its effective ids are is `crashids`' */
		if (i == 2 && cr_read("/var/crash/" CR_NAME))
			cr_notes(CR_EITHER);
		unlink(CR_NAME);
		unlink("/var/crash/" CR_NAME);
		if (i == 0)
			continue;	/* below, and the section realcore's */
		snprintf(what, sizeof(what),
		    "root by the effective id, policy %d", i);
		cr_child(what, cr_seteuid);
		cr_stat(CR_NAME);
		cr_stat("/var/crash/" CR_NAME);
		unlink(CR_NAME);
		unlink("/var/crash/" CR_NAME);
	}
	/* policy 3 with the program's directory */
	if (mkdir("/var/crash/difftest", 0700) == -1)
		printf("/var/crash/difftest: -1 %s\n", ename(errno));
	cr_child("setuid, policy 3, its directory", cr_setuid);
	cr_bypid("/var/crash/difftest");
	rmdir("/var/crash/difftest");

	/*
	 * policy 0: root's own go where it stands.  Whether the first leaves a
	 * core and whose the file is is the section realcore's; the rest of it
	 * is said here.
	 */
	cr_policy(0);
	if (cr_run(cr_seteuid, &status) == -1 || lstat(CR_NAME, &st) == -1)
		printf("root by the effective id, policy 0: -1 %s\n",
		    ename(errno));
	else
		printf("root by the effective id, policy 0: signal %d, "
		    "%s %04o nlink %u\n",
		    WIFSIGNALED(status) ? WTERMSIG(status) : -1,
		    ftype(st.st_mode), (unsigned)(st.st_mode & 07777),
		    (unsigned)st.st_nlink);
	unlink(CR_NAME);
	cr_child("root with another saved id, policy 0", cr_setsvuid);
	cr_stat(CR_NAME);
	unlink(CR_NAME);

	cr_policy(old);
	if (made)
		rmdir("/var/crash");
	R("nosuidcoredump after", cr_policy(-1));
}

/* What the sections of the core dumps start with. */
static int
cr_init(void)
{
	umask(022);
	/* so that only the policy keeps another user from a core */
	if (chmod(".", 0777) == -1)
		printf("chmod: -1 %s\n", ename(errno));
	cr = mmap(NULL, CR_PAGE, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED,
	    -1, 0);
	if (cr == MAP_FAILED)
		printf("mmap: -1 %s\n", ename(errno));
	return cr != MAP_FAILED;
}

/*
 * Two answers about a process whose ids differ are bugs of OpenBSD's that are
 * not kept (OPENBSD_BUGS, rows 806 and 807).  Each has a section of its
 * own that says one thing: whether the fixed answer, all of it, is what came.
 * So a fix that is lost, whole or in part, says "no" as OpenBSD does, and the
 * expected difference that is no longer one fails the run.  `core` prints the
 * rest of the same two processes.
 */
static void
cr_fixed(const char *what, int policy, int (*fn)(void))
{
	int old, yes;

	if (!cr_init())
		return;
	if ((old = cr_policy(policy)) == -1) {
		printf("nosuidcoredump: -1 %s\n", ename(errno));
		return;
	}
	yes = fn();
	cr_policy(old);
	printf("%s: %s\n", what, yes ? "yes" : "no");
}

static int
cr_fixed_crashids(void)
{
	int made, status, yes;

	made = mkdir("/var/crash", 0770) == 0;
	yes = cr_run(cr_setuid, &status) == 0 && WIFSIGNALED(status) &&
	    WCOREDUMP(status) && cr_load("/var/crash/" CR_NAME) &&
	    cr_ids_are(32767, 32767, 32767, 32767, 32767, 32767);
	unlink("/var/crash/" CR_NAME);
	if (made)
		rmdir("/var/crash");
	return yes;
}

static int
cr_fixed_realcore(void)
{
	struct stat st;
	gid_t rgid, egid, svgid;
	int status, yes;

	yes = getresgid(&rgid, &egid, &svgid) == 0 &&
	    cr_run(cr_seteuid, &status) == 0 && WIFSIGNALED(status) &&
	    WTERMSIG(status) == SIGABRT && WCOREDUMP(status) &&
	    lstat(CR_NAME, &st) == 0 && S_ISREG(st.st_mode) &&
	    (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
	    st.st_uid == 32767 && cr_load(CR_NAME) &&
	    cr_ids_are(32767, 0, 0, rgid, egid, svgid);
	unlink(CR_NAME);
	return yes;
}

static void
t_crashids(void)
{
	section("crashids");
	cr_fixed("a core under /var/crash has its process's effective ids", 2,
	    cr_fixed_crashids);
}

static void
t_realcore(void)
{
	section("realcore");
	cr_fixed("root by the effective id leaves its real user a core", 0,
	    cr_fixed_realcore);
}

static void
t_core(void)
{
	char *shared, *big;

	section("core");
	if (!cr_init())
		return;
	cr_file("file", 2);
	cr_file("short", 1);
	/* the parent keeps it, so the child's memory there is both's */
	shared = cr_anon(4, 0);
	cr_mark(shared, 0);
	cr_mark(shared, 2);
	cr_range(CR_FORK, "the parent's too", shared, 4);

	cr_child("segv", cr_segv);
	cr_stat(CR_NAME);
	if (cr_read(CR_NAME)) {
		cr_header();
		cr_notes(CR_ALL);
		cr_segments();
	}
#ifdef __aarch64__
	/* over the last one, which was longer or shorter */
	cr_child("threads", cr_threads);
	if (cr_read(CR_NAME))
		cr_notes(CR_X19);
#endif
	unlink(CR_NAME);

	cr_child("no limit left", cr_nolimit);
	cr_stat(CR_NAME);
	cr_child("pledged", cr_pledged);
	cr_stat(CR_NAME);
	unlink(CR_NAME);
	cr_child("unveiled", cr_unveiled);
	cr_stat(CR_NAME);
	unlink(CR_NAME);

	cr_put("mine", "mine", 0600);
	if (symlink("mine", CR_NAME) == -1)
		printf("symlink: -1 %s\n", ename(errno));
	cr_occupied("over a symbolic link", 1);
	if (link("mine", CR_NAME) == -1)
		printf("link: -1 %s\n", ename(errno));
	cr_occupied("over a second name", 1);
	if (mkdir(CR_NAME, 0700) == -1)
		printf("mkdir: -1 %s\n", ename(errno));
	cr_occupied("over a directory", 0);
	cr_put(CR_NAME, "theirs", 0644);
	cr_occupied("over a file others may read", 0);
	cr_put(CR_NAME, "theirs", 0600);
	if (chown(CR_NAME, 32767, 0) == -1)
		printf("chown: -1 %s\n", ename(errno));
	cr_occupied("over another user's", 0);
	/* longer than any of these cores */
	big = repeat('x', 1024);
	cr_put(CR_NAME, big, 0600);
	free(big);
	if (truncate(CR_NAME, 64 << 20) == -1)
		printf("truncate: -1 %s\n", ename(errno));
	cr_child("over an older core", abort);
	cr_stat(CR_NAME);
	cr_read(CR_NAME);
	unlink(CR_NAME);

	cr_setid();
	unlink("mine");
	unlink("file");
	unlink("short");
}

/*
 * pledge(2) (kern_pledge.c; N8.9c, before it moves): the promise strings,
 * the reductions, and for each promise a call it allows and the same call
 * without it. A refused call kills the process with SIGABRT, which nothing
 * catches, so each case is a child with no controlling terminal (the kill's
 * uprintf goes nowhere) whose end entry_probe prints; "error" turns the kill
 * into ENOSYS. The files and descriptors a case needs are open before it
 * pledges.
 */
int _libc___pledge_open(const char *, int, ...);
ssize_t _thread_sys_recvmsg(int, struct msghdr *, int);

static const char *pl_promises;

static void
pl_enter(void)
{
	if (pledge(pl_promises, NULL) == -1) {
		printf("pledge \"%s\": -1 %s\n", pl_promises, ename(errno));
		_exit(3);
	}
}

/* One case: `call` under `promises`, which it takes with pl_enter(). */
static void
pl_case(const char *name, const char *promises, void (*call)(void))
{
	char title[128];

	snprintf(title, sizeof(title), "%s, \"%s\"", name, promises);
	pl_promises = promises;
	entry_probe(title, call);
}

/* The same without and with a promise. */
static void
pl_both(const char *name, const char *without, const char *with,
    void (*call)(void))
{
	pl_case(name, without, call);
	pl_case(name, with, call);
}

/* The strings: only pledge(2) and _exit(2) are called once one is taken. */
static void
pl_empty(void)
{
	_exit(pledge("", NULL) == 0 && pledge(NULL, NULL) == 0 ? 0 : 1);
}

static void
pl_strings(void)
{
	char *s;

	R("NULL, NULL", pledge(NULL, NULL));
	R("bad address", pledge((char *)1, NULL));
	R("bad exec address", pledge(NULL, (char *)1));
	R("unknown promise", pledge("stdio nosuch", NULL));
	R("upper case", pledge("STDIO", NULL));
	R("a prefix", pledge("std", NULL));
	R("tmppath", pledge("stdio tmppath", NULL));
	R("a tab between", pledge("stdio\trpath", NULL));
	s = repeat('a', 1023);
	R("1023 bytes", pledge(s, NULL));
	free(s);
	s = repeat('a', 1024);
	R("1024 bytes", pledge(s, NULL));
	free(s);
	/* a bad one of the two: neither is taken */
	R("good, bad exec", pledge("stdio", "nosuch"));
	R("bad, good exec", pledge("nosuch", "stdio"));
	R("still not pledged", access("file", R_OK));
	R("exec promises still free", pledge(NULL, "stdio rpath"));
	R("several and trailing blanks", pledge("stdio   rpath  ", NULL));
	R("the same again", pledge("rpath stdio stdio", NULL));
	R("access", access("file", R_OK));
}

/* The name before the first blank is empty, and no promise. */
static void
pl_blank(void)
{
	R("\" stdio\"", pledge(" stdio", NULL));
}

static void
pl_reduce(void)
{
	R("stdio rpath wpath", pledge("stdio rpath wpath", NULL));
	R("more", pledge("stdio rpath wpath cpath", NULL));
	R("others", pledge("stdio inet", NULL));
	R("error", pledge("stdio rpath error", NULL));
	R("fewer", pledge("stdio rpath", NULL));
	R("back", pledge("stdio rpath wpath", NULL));
	R("exec: stdio rpath", pledge(NULL, "stdio rpath"));
	R("exec: more", pledge(NULL, "stdio rpath proc"));
	R("exec: fewer", pledge(NULL, "stdio"));
	R("exec: back", pledge(NULL, "stdio rpath"));
	/* the first is refused for the second: neither is taken */
	R("fewer, exec more", pledge("stdio", "stdio rpath"));
	R("access", access("file", R_OK));
	R("open for writing", open("file", O_WRONLY));
}

static void
pl_error(void)
{
	R("stdio rpath error", pledge("stdio rpath error", NULL));
	R("open for writing", open("file", O_WRONLY));
	R("socket", socket(AF_INET, SOCK_STREAM, 0));
	R("fork", fork());
	R("kill another", kill(1, 0));
	R("more is what it was", pledge("stdio rpath wpath error", NULL));
	R("open for writing", open("file", O_WRONLY));
	R("access", access("file", R_OK));
	R("without error", pledge("stdio rpath wpath", NULL));
	R("access", access("file", R_OK));
	R("open for writing", open("file", O_WRONLY));
}

/* The calls themselves. */
static void
pl_getpid(void)
{
	pl_enter();
	getpid();
}

static void
pl_open_read(void)
{
	pl_enter();
	OK("open", open("file", O_RDONLY) != -1);
}

static void
pl_open_write(void)
{
	pl_enter();
	OK("open", open("file", O_WRONLY) != -1);
}

static void
pl_open_rdwr(void)
{
	pl_enter();
	OK("open", open("file", O_RDWR) != -1);
}

static void
pl_open_creat(void)
{
	pl_enter();
	OK("open", open("new", O_WRONLY | O_CREAT, 0600) != -1);
}

static void
pl_open_missing(void)
{
	pl_enter();
	R("open", open("missing", O_RDONLY));
}

static void
pl_stat(void)
{
	struct stat st;

	pl_enter();
	R("stat", stat("file", &st));
	R("chdir", chdir("."));
	R("readlink", readlink("file", (char *)&st, 1));
}

static void
pl_names(void)
{
	pl_enter();
	R("mkdir", mkdir("d", 0700));
	R("symlink", symlink("file", "d/l"));
	R("unlink", unlink("d/l"));
	R("rmdir", rmdir("d"));
	R("rename", rename("new", "new2"));
	R("unlink", unlink("new2"));
}

static void
pl_rename(void)
{
	pl_enter();
	R("rename", rename("file", "file"));
}

static void
pl_mkfifo(void)
{
	pl_enter();
	R("mkfifo", mkfifo("fifo", 0600));
}

static void
pl_attr(void)
{
	struct timeval tv[2] = { { 100, 0 }, { 100, 0 } };

	pl_enter();
	R("chmod", chmod("file", 0600));
	R("utimes", utimes("file", tv));
	R("chflags", chflags("file", 0));
}

/* "fattr" gives a file to one's own ids only: EPERM, not the kill. */
static void
pl_chown(void)
{
	pl_enter();
	R("chown to itself", chown("file", geteuid(), getegid()));
	R("chown to nobody", chown("file", (uid_t)-1, (gid_t)-1));
	R("chown to another user", chown("file", 32767, (gid_t)-1));
	R("chown to another group", chown("file", (uid_t)-1, 32767));
}

static void
pl_flock(void)
{
	struct flock fl;
	int fd;

	fd = open("file", O_RDWR);
	pl_enter();
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	R("F_GETLK", fcntl(fd, F_GETLK, &fl));
}

static void
pl_flock2(void)
{
	int fd;

	fd = open("file", O_RDWR);
	pl_enter();
	R("flock", flock(fd, LOCK_EX));
}

static void
pl_setown(void)
{
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1)
		_exit(3);
	pl_enter();
	R("F_GETFL", fcntl(sv[0], F_GETFL) == -1 ? -1 : 0);
	R("F_SETOWN", fcntl(sv[0], F_SETOWN, getpid()));
}

static void
pl_kill(void)
{
	pl_enter();
	R("kill itself", kill(getpid(), 0));
	R("kill its group", kill(0, 0));
	R("kill init", kill(1, 0));
}

static void
pl_fork(void)
{
	pid_t pid;
	int status = -1;

	pl_enter();
	if ((pid = fork()) == 0) {
		R("access in the child", access("file", R_OK));
		_exit(0);
	}
	OK("fork", pid != -1 && waitpid(pid, &status, 0) == pid);
	printf("the child: 0x%x\n", status);
}

static void
pl_exec(void)
{
	pl_enter();
	execl("/bin/cat", "cat", "file", (char *)NULL);
	printf("execl: -1 %s\n", ename(errno));
}

/* cat(1) asks for "stdio rpath". */
static void
pl_exec_less(void)
{
	R("exec promises", pledge(NULL, "stdio"));
	pl_exec();
}

static void
pl_exec_enough(void)
{
	R("exec promises", pledge(NULL, "stdio rpath"));
	pl_exec();
}

static void
pl_exec_none(void)
{
	R("exec promises", pledge(NULL, ""));
	pl_exec();
}

static void
pl_exec_error(void)
{
	R("exec promises", pledge(NULL, "stdio error"));
	pl_exec();
}

static void
pl_ids(void)
{
	pl_enter();
	R("setuid", setuid(geteuid()));
}

static void
pl_rlimit(void)
{
	struct rlimit rl;

	pl_enter();
	R("getrlimit", getrlimit(RLIMIT_CORE, &rl));
	R("setrlimit", setrlimit(RLIMIT_CORE, &rl));
}

static void
pl_time(void)
{
	struct timeval tv;

	pl_enter();
	R("settimeofday nothing", settimeofday(NULL, NULL));
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	R("adjtime", adjtime(&tv, NULL));
}

/* EPERM, not the kill. */
static void
pl_adjtime(void)
{
	struct timeval tv;

	pl_enter();
	R("adjtime read", adjtime(NULL, &tv));
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	R("adjtime", adjtime(&tv, NULL));
}

static void
pl_unveil(void)
{
	pl_enter();
	R("unveil", unveil("file", "r"));
}

static void
pl_protexec(void)
{
	void *a;

	a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	pl_enter();
	R("mprotect read", mprotect(a, 4096, PROT_READ));
	R("mprotect exec", mprotect(a, 4096, PROT_READ | PROT_EXEC));
}

static void
pl_mmapexec(void)
{
	pl_enter();
	R("mmap exec", MAPPED(mmap(NULL, 4096, PROT_READ | PROT_EXEC,
	    MAP_ANON | MAP_PRIVATE, -1, 0)));
}

/* A sysctl's size, or its value for one that is an int. */
static int pl_mib[8], pl_miblen;

static void
pl_sysctl(void)
{
	size_t len = 0;

	pl_enter();
	R("sysctl", sysctl(pl_mib, pl_miblen, NULL, &len, NULL, 0));
}

static void
pl_sysctl_set(void)
{
	char name[] = "x";

	pl_enter();
	R("sysctl", sysctl(pl_mib, pl_miblen, NULL, NULL, name, 1));
}

static void
pl_name(const char *name, const char *without, const char *with, int len,
    int m0, int m1, int m2, int m3, int m4, int m5)
{
	pl_mib[0] = m0;
	pl_mib[1] = m1;
	pl_mib[2] = m2;
	pl_mib[3] = m3;
	pl_mib[4] = m4;
	pl_mib[5] = m5;
	pl_miblen = len;
	if (without != NULL)
		pl_case(name, without, pl_sysctl);
	if (with != NULL)
		pl_case(name, with, pl_sysctl);
}

static void
pl_sysctls(void)
{
	pl_name("kern.ostype", "stdio", NULL, 2, CTL_KERN, KERN_OSTYPE,
	    0, 0, 0, 0);
	pl_name("hw.ncpu", "stdio", NULL, 2, CTL_HW, HW_NCPU, 0, 0, 0, 0);
	pl_name("hw.model", "stdio", NULL, 2, CTL_HW, HW_MODEL, 0, 0, 0, 0);
	pl_name("vm.loadavg", "stdio", NULL, 2, CTL_VM, VM_LOADAVG,
	    0, 0, 0, 0);
	pl_name("kern.proc.pid", "stdio vminfo", "stdio ps", 6, CTL_KERN,
	    KERN_PROC, KERN_PROC_PID, 1, sizeof(struct kinfo_proc), 0);
	pl_name("kern.boottime", "stdio", "stdio vminfo", 2, CTL_KERN,
	    KERN_BOOTTIME, 0, 0, 0, 0);
	pl_name("kern.ccpu", "stdio vminfo", "stdio ps", 2, CTL_KERN,
	    KERN_CCPU, 0, 0, 0, 0);
	pl_name("vm.uvmexp", "stdio ps", "stdio vminfo", 2, CTL_VM,
	    VM_UVMEXP, 0, 0, 0, 0);
	pl_name("kern.somaxconn", "stdio dns", "stdio inet", 2, CTL_KERN,
	    KERN_SOMAXCONN, 0, 0, 0, 0);
	pl_name("kern.rawpartition", "stdio", "stdio disklabel", 2, CTL_KERN,
	    KERN_RAWPARTITION, 0, 0, 0, 0);
	/* getifaddrs(3), route(8) show, if_nameindex(3): their sizes differ */
	pl_mib[6] = 0;
	pl_name("the routing table", "stdio inet", NULL, 7, CTL_NET, PF_ROUTE,
	    0, 0, NET_RT_DUMP, 0);
	pl_name("the interfaces", "stdio unix", NULL, 6, CTL_NET, PF_ROUTE,
	    0, 0, NET_RT_IFLIST, 0);
#ifdef __aarch64__
	pl_name("machdep.id_aa64isar0", "stdio", NULL, 2, CTL_MACHDEP,
	    CPU_ID_AA64ISAR0, 0, 0, 0, 0);
	pl_name("machdep.id_aa64isar1", "stdio", NULL, 2, CTL_MACHDEP,
	    CPU_ID_AA64ISAR1, 0, 0, 0, 0);
	pl_name("machdep.compatible", "stdio", NULL, 2, CTL_MACHDEP,
	    CPU_COMPATIBLE, 0, 0, 0, 0);
#endif
	pl_mib[0] = CTL_KERN;
	pl_mib[1] = KERN_HOSTNAME;
	pl_miblen = 2;
	pl_case("set kern.hostname", "stdio ps vminfo route", pl_sysctl_set);
	pl_case("set kern.hostname", "stdio error", pl_sysctl_set);
}

/* The two above that are allowed, by their answer alone. */
static void
pl_route_sysctl(void)
{
	int mib[7] = { CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0, 0 };
	size_t len = 0;

	pl_enter();
	OK("the routing table", sysctl(mib, 7, NULL, &len, NULL, 0) == 0);
	mib[4] = NET_RT_IFLIST;
	OK("the interfaces", sysctl(mib, 6, NULL, &len, NULL, 0) == 0);
	mib[4] = NET_RT_IFNAMES;
	OK("the interfaces' names", sysctl(mib, 6, NULL, &len, NULL, 0) == 0);
}

/* The sockets. */
static int pl_domain, pl_type, pl_level, pl_opt, pl_get;

static void
pl_socket(void)
{
	pl_enter();
	OK("socket", socket(pl_domain, pl_type, 0) != -1);
}

static void
pl_sock(const char *name, const char *promises, int domain, int type)
{
	pl_domain = domain;
	pl_type = type;
	pl_case(name, promises, pl_socket);
}

static void
pl_sockopt(void)
{
	int s, v = 1;
	socklen_t len = sizeof(v);

	s = socket(pl_domain, pl_type, 0);
	pl_enter();
	if (pl_get)
		OK("getsockopt", getsockopt(s, pl_level, pl_opt, &v, &len) == 0);
	else
		OK("setsockopt", setsockopt(s, pl_level, pl_opt, &v,
		    sizeof(v)) == 0);
}

static void
pl_option(const char *name, const char *promises, int domain, int type,
    int level, int opt)
{
	pl_domain = domain;
	pl_type = type;
	pl_level = level;
	pl_opt = opt;
	pl_case(name, promises, pl_sockopt);
}

static void
pl_sockets(void)
{
	pl_sock("AF_INET", "stdio unix", AF_INET, SOCK_STREAM);
	pl_sock("AF_INET", "stdio inet", AF_INET, SOCK_STREAM);
	pl_sock("AF_INET6", "stdio inet", AF_INET6, SOCK_DGRAM);
	pl_sock("AF_UNIX", "stdio inet", AF_UNIX, SOCK_STREAM);
	pl_sock("AF_UNIX", "stdio unix", AF_UNIX, SOCK_STREAM);
	pl_sock("AF_INET", "stdio dns", AF_INET, SOCK_DGRAM);
	pl_sock("SOCK_DNS", "stdio inet", AF_INET, SOCK_DGRAM | SOCK_DNS);
	pl_sock("SOCK_DNS", "stdio dns", AF_INET, SOCK_DGRAM | SOCK_DNS);
	pl_sock("AF_ROUTE", "stdio inet unix route", AF_ROUTE, SOCK_RAW);

	pl_get = 0;
	pl_option("SO_RCVBUF", "stdio", AF_INET, SOCK_STREAM, SOL_SOCKET,
	    SO_RCVBUF);
	pl_option("SO_KEEPALIVE", "stdio", AF_INET, SOCK_STREAM, SOL_SOCKET,
	    SO_KEEPALIVE);
	pl_option("SO_KEEPALIVE", "stdio dns", AF_INET, SOCK_STREAM,
	    SOL_SOCKET, SO_KEEPALIVE);
	pl_option("SO_KEEPALIVE", "stdio unix", AF_INET, SOCK_STREAM,
	    SOL_SOCKET, SO_KEEPALIVE);
	pl_option("SO_TIMESTAMP", "stdio dns", AF_INET, SOCK_DGRAM,
	    SOL_SOCKET, SO_TIMESTAMP);
	pl_option("SO_RTABLE", "stdio inet", AF_INET, SOCK_STREAM, SOL_SOCKET,
	    SO_RTABLE);
	pl_option("TCP_NODELAY", "stdio", AF_INET, SOCK_STREAM, IPPROTO_TCP,
	    TCP_NODELAY);
	pl_option("TCP_NODELAY on AF_UNIX", "stdio", AF_UNIX, SOCK_STREAM,
	    IPPROTO_TCP, TCP_NODELAY);
	pl_option("TCP_NOPUSH", "stdio unix", AF_INET, SOCK_STREAM,
	    IPPROTO_TCP, TCP_NOPUSH);
	pl_option("TCP_NOPUSH", "stdio inet", AF_INET, SOCK_STREAM,
	    IPPROTO_TCP, TCP_NOPUSH);
	pl_option("TCP_NOPUSH on UDP", "stdio inet", AF_INET, SOCK_DGRAM,
	    IPPROTO_TCP, TCP_NOPUSH);
	pl_option("IP_TOS", "stdio", AF_INET, SOCK_DGRAM, IPPROTO_IP, IP_TOS);
	pl_option("IP_TOS on AF_INET6", "stdio", AF_INET6, SOCK_DGRAM,
	    IPPROTO_IP, IP_TOS);
	pl_option("IP_TTL", "stdio inet", AF_INET, SOCK_DGRAM, IPPROTO_IP,
	    IP_TTL);
	pl_option("IP_RECVIF", "stdio inet", AF_INET, SOCK_DGRAM, IPPROTO_IP,
	    IP_RECVIF);
	pl_option("IP_OPTIONS", "stdio inet", AF_INET, SOCK_DGRAM, IPPROTO_IP,
	    IP_OPTIONS);
	pl_option("IP_MULTICAST_TTL", "stdio inet", AF_INET, SOCK_DGRAM,
	    IPPROTO_IP, IP_MULTICAST_TTL);
	pl_option("IP_MULTICAST_TTL", "stdio inet mcast", AF_INET, SOCK_DGRAM,
	    IPPROTO_IP, IP_MULTICAST_TTL);
	pl_option("IPV6_RECVPKTINFO", "stdio dns", AF_INET6, SOCK_DGRAM,
	    IPPROTO_IPV6, IPV6_RECVPKTINFO);
	pl_option("IPV6_V6ONLY", "stdio dns", AF_INET6, SOCK_DGRAM,
	    IPPROTO_IPV6, IPV6_V6ONLY);
	pl_option("IPV6_V6ONLY", "stdio inet", AF_INET6, SOCK_DGRAM,
	    IPPROTO_IPV6, IPV6_V6ONLY);
	pl_option("IPV6_MULTICAST_LOOP", "stdio inet", AF_INET6, SOCK_DGRAM,
	    IPPROTO_IPV6, IPV6_MULTICAST_LOOP);
	pl_get = 1;
	pl_option("SO_ERROR", "stdio", AF_INET, SOCK_STREAM, SOL_SOCKET,
	    SO_ERROR);
	pl_option("get IP_OPTIONS", "stdio inet", AF_INET, SOCK_DGRAM,
	    IPPROTO_IP, IP_OPTIONS);
}

/* sendto(2) is write(2) without an address. */
static void
pl_sendto(void)
{
	struct sockaddr_un sun;
	int sv[2], s;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "nosock", sizeof(sun.sun_path));
	if ((s = socket(AF_UNIX, SOCK_DGRAM, 0)) == -1 ||
	    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == -1)
		_exit(3);
	pl_enter();
	R("send", send(sv[0], "x", 1, 0));
	R("sendto", sendto(s, "x", 1, 0, (struct sockaddr *)&sun,
	    sizeof(sun)));
}

/* The descriptors: `pl_fd` sent over `pl_sv[0]`, and one received. */
static int pl_sv[2], pl_fd;
static int (*pl_open)(void);

static ssize_t
pl_msg(int s, int fd)
{
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cb;
	struct msghdr m;
	struct cmsghdr *c;
	struct iovec iov;
	char x = 'x';

	memset(&m, 0, sizeof(m));
	memset(&cb, 0, sizeof(cb));
	iov.iov_base = &x;
	iov.iov_len = 1;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = &cb;
	m.msg_controllen = sizeof(cb);
	if (fd == -1)
		return _thread_sys_recvmsg(s, &m, 0);
	c = CMSG_FIRSTHDR(&m);
	c->cmsg_len = CMSG_LEN(sizeof(int));
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(c), &fd, sizeof(fd));
	return sendmsg(s, &m, 0);
}

static int
pl_open_file(void)
{
	return open("file", O_RDONLY);
}

static int
pl_open_dir(void)
{
	return open(".", O_RDONLY);
}

static int
pl_open_null(void)
{
	return open("/dev/null", O_RDWR);
}

static int
pl_open_sock(void)
{
	return socket(AF_INET, SOCK_DGRAM, 0);
}

static int
pl_open_pipe(void)
{
	int p[2];

	return pipe(p) == -1 ? -1 : p[0];
}

static void
pl_pair(void)
{
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pl_sv) == -1 ||
	    (pl_fd = pl_open()) == -1)
		_exit(3);
}

static void
pl_sendfd(void)
{
	pl_pair();
	pl_enter();
	R("sendmsg", pl_msg(pl_sv[0], pl_fd));
}

static void
pl_recvfd(void)
{
	pl_pair();
	if (pl_msg(pl_sv[0], pl_fd) == -1)
		_exit(3);
	pl_enter();
	R("recvmsg", pl_msg(pl_sv[1], -1));
}

static void
pl_rights(void)
{
	static const struct {
		const char *name;
		int (*open)(void);
	} what[] = {
		{ "a file", pl_open_file },
		{ "a device", pl_open_null },
		{ "a socket", pl_open_sock },
		{ "a pipe", pl_open_pipe },
		{ "a directory", pl_open_dir },
	};
	char title[64];
	size_t i;

	pl_open = pl_open_file;
	pl_case("send a file", "stdio recvfd", pl_sendfd);
	pl_case("receive a file", "stdio sendfd", pl_recvfd);
	for (i = 0; i < sizeof(what) / sizeof(what[0]); i++) {
		pl_open = what[i].open;
		snprintf(title, sizeof(title), "send %s", what[i].name);
		pl_case(title, "stdio sendfd", pl_sendfd);
		snprintf(title, sizeof(title), "receive %s", what[i].name);
		pl_case(title, "stdio recvfd", pl_recvfd);
	}
	pl_case("send a directory", "stdio sendfd error", pl_sendfd);
}

/* ioctl(2): `pl_cmd` on the descriptor `pl_open` gives. */
static unsigned long pl_cmd;

static void
pl_ioctl(void)
{
	union {
		int i;
		struct termios t;
		struct winsize w;
		struct ifreq ifr;
		struct ifgroupreq ifg;
		struct disklabel dl;
		char c[1024];
	} u;

	pl_fd = pl_open();
	pl_enter();
	memset(&u, 0, sizeof(u));
	if (pl_cmd == SIOCGIFFLAGS)
		strlcpy(u.ifr.ifr_name, "lo0", sizeof(u.ifr.ifr_name));
	if (pl_cmd == SIOCSIFMTU)
		strlcpy(u.ifr.ifr_name, "nope0", sizeof(u.ifr.ifr_name));
	R("ioctl", ioctl(pl_fd, pl_cmd, &u));
}

static int
pl_open_tty(void)
{
	return tty_pair() == -1 ? -1 : tty_pm.sfd;
}

static int
pl_open_ptc(void)
{
	return tty_pair() == -1 ? -1 : tty_pm.cfd;
}

/*
 * The disk this directory's file system is on, and its raw device. The block
 * device is the whole disk's, since that of a mounted partition is EBUSY.
 */
static int
pl_open_disk(void)
{
	struct statfs sfs;
	size_t n;

	if (statfs(".", &sfs) == -1 || (n = strlen(sfs.f_mntfromname)) == 0)
		return -1;
	sfs.f_mntfromname[n - 1] = 'c';
	return open(sfs.f_mntfromname, O_RDONLY);
}

static int
pl_open_rdisk(void)
{
	struct statfs sfs;
	char path[MNAMELEN + 8];

	if (statfs(".", &sfs) == -1 ||
	    strncmp(sfs.f_mntfromname, "/dev/", 5) != 0)
		return -1;
	snprintf(path, sizeof(path), "/dev/r%s", sfs.f_mntfromname + 5);
	return open(path, O_RDONLY);
}

static int
pl_open_bpf(void)
{
	return open("/dev/bpf", O_RDWR);
}

static void
pl_control(const char *name, const char *promises, int (*opn)(void),
    unsigned long cmd)
{
	pl_open = opn;
	pl_cmd = cmd;
	pl_case(name, promises, pl_ioctl);
}

static void
pl_ioctls(void)
{
	pl_control("FIONREAD", "stdio", pl_open_sock, FIONREAD);
	pl_control("SIOCATMARK on a file", "stdio inet", pl_open_file,
	    SIOCATMARK);
	pl_control("SIOCATMARK on a socket", "stdio", pl_open_sock,
	    SIOCATMARK);
	pl_control("SIOCATMARK on a socket", "stdio inet", pl_open_sock,
	    SIOCATMARK);

	pl_control("TIOCGWINSZ on a terminal", "stdio", pl_open_tty,
	    TIOCGWINSZ);
	pl_control("TIOCGWINSZ on a terminal", "stdio tty", pl_open_tty,
	    TIOCGWINSZ);
	pl_control("TIOCGWINSZ on a file", "stdio tty", pl_open_file,
	    TIOCGWINSZ);
	pl_control("TIOCSWINSZ on a terminal", "stdio tty", pl_open_tty,
	    TIOCSWINSZ);
	pl_control("TIOCSWINSZ on a file", "stdio tty", pl_open_file,
	    TIOCSWINSZ);
	pl_control("TIOCEXCL on a terminal", "stdio tty", pl_open_tty,
	    TIOCEXCL);
	pl_control("TIOCGPGRP on a socket", "stdio tty", pl_open_sock,
	    TIOCGPGRP);
	pl_control("TIOCSPGRP on a terminal", "stdio tty", pl_open_tty,
	    TIOCSPGRP);
	pl_control("TIOCSPGRP on a file", "stdio tty proc", pl_open_file,
	    TIOCSPGRP);
	pl_control("TIOCOUTQ on a terminal", "stdio tty proc", pl_open_tty,
	    TIOCOUTQ);
	pl_control("TIOCUCNTL on a controller", "stdio tty", pl_open_ptc,
	    TIOCUCNTL);
	pl_control("TIOCUCNTL on a controller", "stdio rpath wpath tty",
	    pl_open_ptc, TIOCUCNTL);
	pl_control("TIOCUCNTL on a terminal", "stdio rpath wpath tty",
	    pl_open_tty, TIOCUCNTL);

	pl_control("MTIOCGET on a file", "stdio tape", pl_open_file, MTIOCGET);
	pl_control("MTIOCGET on /dev/null", "stdio", pl_open_null, MTIOCGET);
	pl_control("MTIOCGET on /dev/null", "stdio tape", pl_open_null,
	    MTIOCGET);
	pl_control("MTIOCGET on a terminal", "stdio tape", pl_open_tty,
	    MTIOCGET);

	pl_control("DIOCGDINFO on a disk", "stdio", pl_open_disk, DIOCGDINFO);
	pl_control("DIOCGDINFO on a disk", "stdio disklabel", pl_open_disk,
	    DIOCGDINFO);
	pl_control("DIOCGDINFO on a raw disk", "stdio disklabel",
	    pl_open_rdisk, DIOCGDINFO);
	pl_control("DIOCGDINFO on /dev/null", "stdio disklabel", pl_open_null,
	    DIOCGDINFO);

	pl_control("BIOCGSTATS on /dev/bpf", "stdio", pl_open_bpf, BIOCGSTATS);
	pl_control("BIOCGSTATS on /dev/bpf", "stdio bpf", pl_open_bpf,
	    BIOCGSTATS);
	pl_control("BIOCGSTATS on /dev/null", "stdio bpf", pl_open_null,
	    BIOCGSTATS);
	pl_control("BIOCFLUSH on /dev/bpf", "stdio bpf", pl_open_bpf,
	    BIOCFLUSH);

	pl_control("SIOCGIFFLAGS", "stdio inet", pl_open_sock, SIOCGIFFLAGS);
	pl_control("SIOCGIFFLAGS", "stdio route", pl_open_sock, SIOCGIFFLAGS);
	pl_control("SIOCSIFMTU", "stdio route", pl_open_sock, SIOCSIFMTU);
	pl_control("SIOCSIFMTU", "stdio wroute", pl_open_sock, SIOCSIFMTU);
}

/* __pledge_open(2), libc's alone: the paths a promise opens with no "rpath". */
static const char *pl_path;

static void
pl_pledge_open(void)
{
	int fd;

	pl_enter();
	fd = _libc___pledge_open(pl_path, O_RDONLY);
	OK(pl_path, fd != -1);
	if (fd != -1)
		R("fchmod", fchmod(fd, 0644));
}

static void
pl_pledge_open_veiled(void)
{
	if (unveil("/", "") == -1)
		_exit(3);
	pl_pledge_open();
}

static void
pl_pledge_openw(void)
{
	pl_enter();
	OK(pl_path, _libc___pledge_open(pl_path, O_WRONLY) != -1);
}

static void
pl_well_known(const char *path, const char *promises)
{
	pl_path = path;
	pl_case("__pledge_open", promises, pl_pledge_open);
}

static void
pl_paths(void)
{
	pl_well_known("/dev/null", "stdio");
	pl_path = "/dev/null";
	pl_case("__pledge_open for writing", "stdio", pl_pledge_openw);
	pl_case("__pledge_open unveiled nothing", "stdio",
	    pl_pledge_open_veiled);
	pl_well_known("/etc/hosts", "stdio");
	pl_well_known("/etc/hosts", "stdio error");
	pl_well_known("/etc/hosts", "stdio fattr dns");
	pl_well_known("/etc/hosts", "stdio fattr rpath");
	pl_path = "/etc/hosts";
	pl_case("__pledge_open for writing", "stdio dns", pl_pledge_openw);
	pl_well_known("/etc/group", "stdio dns");
	pl_well_known("/etc/group", "stdio fattr getpw");
	pl_well_known("/etc/pwd.db", "stdio getpw");
	pl_well_known("/etc/spwd.db", "stdio getpw");
	pl_well_known("/etc/spwd.db", "stdio rpath");
	pl_well_known("/etc/spwd.db", "stdio");
	pl_well_known("/etc/passwd", "stdio rpath getpw");
	pl_well_known("/etc/passwd", "stdio rpath getpw error");
	pl_well_known("/etc//hosts", "stdio dns");
	pl_well_known("/usr/share/zoneinfo/nosuch", "stdio");
	pl_well_known("/usr/share/zoneinfo/Asia/..", "stdio");
	pl_well_known("/usr/share/zoneinfo/../../../etc/hosts", "stdio");
	pl_well_known("/usr/share/zoneinfo", "stdio");
	pl_well_known("/dev/tty", "stdio");
}

/*
 * A thread already asleep in recvmsg(2) when the process pledges for the
 * first time, and is then sent a file. Its call began with no promises, and
 * that is what OpenBSD's checks go by: with a path promise the call goes on
 * and is refused, whatever was promised (`pledgeold`: here it is held to the
 * process's promises); without one pledge(2) stops the threads to give the
 * unveils back, which makes the call begin again, with them. The control is
 * the same thread, whose call begins after the pledge(2). Nothing is printed
 * until the thread is done, since a kill would race with it.
 */
static volatile int pl_ready, pl_go, pl_done;

static void
pl_receiver(void *arg)
{
	pl_ready = 1;
	while (!pl_go)
		sched_yield();
	pl_done = pl_msg(pl_sv[1], -1) == 1 ? 1 : 2;
	for (;;)
		sched_yield();
}

static void
pl_receive(int asleep)
{
	static char tcb[1024] __aligned(64);
	static pid_t tid;
	struct __tfork tf;
	char *stk;
	long rv;
	int error, i;

	pl_open = pl_open_file;
	pl_pair();
	stk = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE | MAP_STACK, -1, 0);
	if (stk == MAP_FAILED)
		_exit(3);
	tf.tf_tcb = tcb;
	tf.tf_tid = &tid;
	tf.tf_stack = stk + 65536 - 16;
	if (__tfork_thread(&tf, sizeof(tf), pl_receiver, NULL) == -1)
		_exit(3);
	while (!pl_ready)
		sched_yield();
	pl_go = asleep;
	usleep(300000);
	pl_enter();
	pl_go = 1;
	rv = pl_msg(pl_sv[0], pl_fd);
	error = errno;
	for (i = 0; i < 200 && pl_done == 0; i++)
		usleep(10000);
	errno = error;
	report("sendmsg", rv);
	printf("the thread: %s\n", pl_done == 1 ? "received it" :
	    pl_done == 2 ? "failed" : "still there");
}

static void
pl_first(void)
{
	pl_receive(1);
}

static void
pl_before(void)
{
	pl_receive(0);
}

/*
 * mkfifo(2) with its promise, a section of its own: EmiBSD has no fifofs yet
 * (option FIFO).
 */
static void
t_pledgefifo(void)
{
	section("pledgefifo");
	pl_case("mkfifo", "stdio dpath", pl_mkfifo);
	unlink("fifo");
}

/*
 * The calls older than the first pledge(2) that it covers, a section of their
 * own: OpenBSD kills the process, and does not hear "error" either
 * (OPENBSD_BUGS, 1000).
 */
static void
t_pledgeold(void)
{
	int fd;

	section("pledgeold");
	if ((fd = open("file", O_WRONLY | O_CREAT | O_TRUNC, 0644)) == -1)
		printf("file: -1 %s\n", ename(errno));
	close(fd);
	pl_case("a first pledge under recvmsg", "stdio rpath sendfd recvfd",
	    pl_first);
	pl_case("a first pledge under recvmsg",
	    "stdio rpath sendfd recvfd error", pl_first);
	pl_case("a first pledge under recvmsg", "stdio rpath sendfd error",
	    pl_first);
	unlink("file");
}

static void
t_pledge(void)
{
	int fd;

	section("pledge");
	if ((fd = open("file", O_WRONLY | O_CREAT | O_TRUNC, 0644)) == -1 ||
	    write(fd, "a file\n", 7) != 7)
		printf("file: -1 %s\n", ename(errno));
	close(fd);

	entry_probe("no promise at all", pl_empty);
	entry_probe("the strings", pl_strings);
	entry_probe("a leading blank", pl_blank);
	entry_probe("fewer promises", pl_reduce);
	entry_probe("the error promise", pl_error);

	pl_both("getpid", "rpath", "stdio", pl_getpid);
	pl_both("open for reading", "stdio wpath", "stdio rpath",
	    pl_open_read);
	pl_case("open for reading", "stdio", pl_open_read);
	pl_both("open for writing", "stdio rpath", "stdio wpath",
	    pl_open_write);
	pl_both("open for both", "stdio rpath", "stdio rpath wpath",
	    pl_open_rdwr);
	pl_both("create", "stdio wpath", "stdio wpath cpath", pl_open_creat);
	pl_both("open what is not there", "stdio", "stdio rpath",
	    pl_open_missing);
	pl_both("stat", "stdio wpath cpath", "stdio rpath", pl_stat);
	pl_case("names", "stdio rpath wpath", pl_names);
	pl_case("names", "stdio rpath cpath", pl_names);
	pl_case("rename", "stdio rpath", pl_rename);
	pl_case("rename", "stdio cpath", pl_rename);
	pl_case("mkfifo", "stdio cpath", pl_mkfifo);
	unlink("new");
	pl_case("attributes", "stdio rpath", pl_attr);
	pl_case("attributes", "stdio fattr", pl_attr);
	pl_case("attributes", "stdio rpath fattr", pl_attr);
	pl_both("chown", "stdio rpath fattr", "stdio rpath chown", pl_chown);
	pl_case("chown", "stdio rpath", pl_chown);
	if (chown("file", geteuid(), getegid()) == -1)
		printf("chown: -1 %s\n", ename(errno));
	pl_both("fcntl's lock", "stdio", "stdio flock", pl_flock);
	pl_both("flock", "stdio", "stdio flock", pl_flock2);
	pl_both("F_SETOWN", "stdio", "stdio proc", pl_setown);
	pl_both("kill", "stdio", "stdio proc", pl_kill);
	pl_both("fork", "stdio rpath", "stdio rpath proc", pl_fork);
	pl_both("execve", "stdio rpath", "stdio exec", pl_exec);
	pl_case("execve, promised what it asks", "stdio exec",
	    pl_exec_enough);
	pl_case("execve, promised less", "stdio exec", pl_exec_less);
	pl_case("execve, promised nothing", "stdio exec", pl_exec_none);
	pl_case("execve, promised errors", "stdio exec", pl_exec_error);
	pl_both("setuid", "stdio proc", "stdio id", pl_ids);
	pl_both("setrlimit", "stdio", "stdio proc", pl_rlimit);
	pl_both("the time", "stdio", "stdio settime", pl_time);
	pl_case("adjtime", "stdio", pl_adjtime);
	pl_both("unveil", "stdio rpath", "stdio unveil", pl_unveil);
	pl_both("mprotect", "stdio", "stdio prot_exec", pl_protexec);
	pl_both("mmap", "stdio", "stdio prot_exec", pl_mmapexec);
	pl_sysctls();
	pl_case("routes and interfaces", "stdio route", pl_route_sysctl);
	pl_sockets();
	pl_both("sendto", "stdio", "stdio unix", pl_sendto);
	pl_rights();
	pl_ioctls();
	pl_paths();
	pl_case("a first pledge under recvmsg", "stdio rpath sendfd",
	    pl_first);
	pl_case("a first pledge under recvmsg", "stdio sendfd recvfd",
	    pl_first);
	pl_case("a first pledge before recvmsg", "stdio rpath sendfd recvfd",
	    pl_before);
	unlink("file");
}

/*
 * Pointer authentication (arm64): the kernel draws the five keys (ia, da,
 * ib, db, ga) of a process at execve(2) (arm64/machdep.c:480-485), copies
 * them at fork(2) (vm_machdep.c:79-83) and loads them at each switch
 * (pmap.c:2363-2396). Per key: whether it signs at all (`nop` where the CPU
 * has none, and then nothing more of it); a child of fork(2) and one of
 * vfork(2) compute its parent's signatures again (`equal`); an execve(2) of
 * this program gets others (`new`, against the ones passed in argv). A
 * corrupted signature authenticated, and used, in a child: `bad`, the
 * signal. `DIFFERS` and `SAME` are the failures. No signature is printed.
 *
 * A comparison is of PA_SIGS signatures of a key at once: a signature is a
 * few bits of the pointer (seven, with OpenBSD's address space), so one of
 * two different keys' may well be the same, all of them are not.
 * arm64 only; elsewhere one fixed line.
 */
#ifdef __aarch64__
#define PA_KEYS		5
#define PA_GA		4
#define PA_SIGS		8
#define PA_NARGS	(2 + PA_KEYS * PA_SIGS)
#define PA_MOVERS	4	/* the fewest at once */
#define PA_MOVERS_MAX	64
#define PA_MOVE_MIN	2	/* seconds a mover runs */
#define PA_MOVE_MAX	20	/* and the most, until it has seen two CPUs */
#define PA_MOVED	0x20	/* in its exit status, over the keys that failed */
#define PA_BROKEN	0x40	/* the test itself could not run */

static const char *const pa_names[PA_KEYS] = { "ia", "da", "ib", "db", "ga" };
static const char *pa_self;
static int pa_addr, pa_generic;

struct pa_set {
	uint64_t s[PA_KEYS][PA_SIGS];
};

static uint64_t
pa_ia(uint64_t ptr, uint64_t mod)
{
	register uint64_t x17 __asm("x17") = ptr;
	register uint64_t x16 __asm("x16") = mod;

	__asm volatile("pacia1716" : "+r"(x17) : "r"(x16));
	return x17;
}

static uint64_t
pa_ib(uint64_t ptr, uint64_t mod)
{
	register uint64_t x17 __asm("x17") = ptr;
	register uint64_t x16 __asm("x16") = mod;

	__asm volatile("pacib1716" : "+r"(x17) : "r"(x16));
	return x17;
}

static uint64_t
pa_auth_ia(uint64_t ptr, uint64_t mod)
{
	register uint64_t x17 __asm("x17") = ptr;
	register uint64_t x16 __asm("x16") = mod;

	__asm volatile("autia1716" : "+r"(x17) : "r"(x16));
	return x17;
}

/* These three are undefined on a CPU without the feature: pa_has() first. */
__attribute__((target("+pauth"))) static uint64_t
pa_da(uint64_t ptr, uint64_t mod)
{
	__asm volatile("pacda %0, %1" : "+r"(ptr) : "r"(mod));
	return ptr;
}

__attribute__((target("+pauth"))) static uint64_t
pa_db(uint64_t ptr, uint64_t mod)
{
	__asm volatile("pacdb %0, %1" : "+r"(ptr) : "r"(mod));
	return ptr;
}

__attribute__((target("+pauth"))) static uint64_t
pa_ga(uint64_t val, uint64_t mod)
{
	uint64_t r;

	__asm volatile("pacga %0, %1, %2" : "=r"(r) : "r"(val), "r"(mod));
	return r;
}

static void
pa_init(void)
{
	unsigned long cap = 0;

	if (elf_aux_info(AT_HWCAP, &cap, sizeof(cap)) != 0)
		cap = 0;
	pa_addr = (cap & HWCAP_PACA) != 0;
	pa_generic = (cap & HWCAP_PACG) != 0;
}

static int
pa_has(int k)
{
	return k == PA_GA ? pa_generic : pa_addr;
}

/* What is signed: user addresses and modifiers fixed for every process. */
static uint64_t
pa_ptr(int i)
{
	return 0x0000000123456780ULL + 0x1010 * i;
}

static void
pa_sign(struct pa_set *set)
{
	uint64_t ptr, mod;
	int i;

	memset(set, 0, sizeof(*set));
	for (i = 0; i < PA_SIGS; i++) {
		ptr = pa_ptr(i);
		mod = 0x656d696273640000ULL + i;
		/* hints: a CPU without the keys leaves the pointer */
		set->s[0][i] = pa_ia(ptr, mod);
		set->s[2][i] = pa_ib(ptr, mod);
		if (pa_addr) {
			set->s[1][i] = pa_da(ptr, mod);
			set->s[3][i] = pa_db(ptr, mod);
		}
		if (pa_generic)
			set->s[PA_GA][i] = pa_ga(ptr, mod);
	}
}

/* Whether key k changes what it signs (ga: computes something). */
static int
pa_signs(const struct pa_set *set, int k)
{
	int i;

	if (k != 0 && k != 2 && !pa_has(k))
		return 0;
	for (i = 0; i < PA_SIGS; i++)
		if (set->s[k][i] != (k == PA_GA ? 0 : pa_ptr(i)))
			return 1;
	return 0;
}

/* The keys, a bit each, whose signatures are not all the same in a and b. */
static int
pa_differ(const struct pa_set *a, const struct pa_set *b)
{
	int k, mask = 0;

	for (k = 0; k < PA_KEYS; k++)
		if (memcmp(a->s[k], b->s[k], sizeof(a->s[k])) != 0)
			mask |= 1 << k;
	return mask;
}

/* The exit status of pid, or PA_BROKEN. */
static int
pa_wait(pid_t pid)
{
	int status;

	if (pid == -1 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return PA_BROKEN;
	return WEXITSTATUS(status);
}

static void
pa_report(const char *what, const struct pa_set *mine, int mask, int differ,
    const char *good, const char *bad)
{
	int k;

	if (mask & PA_BROKEN) {
		printf("%s: the child failed\n", what);
		return;
	}
	for (k = 0; k < PA_KEYS; k++)
		if (pa_signs(mine, k))
			printf("%s %s %s\n", what, pa_names[k],
			    ((mask >> k) & 1) == differ ? good : bad);
}

/* The new image of pa_exec_case: argv holds its predecessor's signatures. */
static int
pa_exec(int argc, char *argv[])
{
	struct pa_set old, mine;
	int k, i;

	if (argc != PA_NARGS)
		return PA_BROKEN;
	for (k = 0; k < PA_KEYS; k++)
		for (i = 0; i < PA_SIGS; i++)
			old.s[k][i] = strtoull(argv[2 + k * PA_SIGS + i],
			    NULL, 16);
	pa_init();
	pa_sign(&mine);
	return pa_differ(&old, &mine);
}

static int
pa_exec_case(const struct pa_set *mine)
{
	static char hex[PA_KEYS * PA_SIGS][17];
	char *argv[PA_NARGS + 1];
	pid_t pid;
	int n;

	argv[0] = (char *)pa_self;
	argv[1] = "pauth-exec";
	for (n = 0; n < PA_KEYS * PA_SIGS; n++) {
		snprintf(hex[n], sizeof(hex[n]), "%llx",
		    (unsigned long long)mine->s[n / PA_SIGS][n % PA_SIGS]);
		argv[2 + n] = hex[n];
	}
	argv[PA_NARGS] = NULL;
	if ((pid = fork()) == 0) {
		execvp(argv[0], argv);
		_exit(PA_BROKEN);
	}
	return pa_wait(pid);
}

/* An IA signature with one of its bits turned, authenticated and used. */
static void
pa_bad_probe(void)
{
	static volatile uint64_t word = 1;
	uint64_t sig;

	sig = pa_ia((uint64_t)&word, 7) ^ (1ULL << 54);
	(void)*(volatile uint64_t *)pa_auth_ia(sig, 7);
}

/*
 * One mover, an image of its own, so with keys of its own: at each turn it
 * signs again and compares, and reads the CPU it is on; now and then it
 * sleeps, to be woken where there is room.
 */
static int
pa_mover(void)
{
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid(),
	    sizeof(struct kinfo_proc), 1 };
	struct timespec start, now, nap = { 0, 1000000 };
	struct pa_set mine, again;
	struct kinfo_proc kp;
	uint64_t cpus = 0;
	size_t len;
	int bad = 0, turn;

	pa_init();
	pa_sign(&mine);
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (turn = 1;; turn++) {
		pa_sign(&again);
		bad |= pa_differ(&mine, &again);
		if (turn % 64 != 0)
			continue;
		len = sizeof(kp);
		if (sysctl(mib, 6, &kp, &len, NULL, 0) == -1)
			return PA_BROKEN;
		if (kp.p_cpuid < 64)
			cpus |= 1ULL << kp.p_cpuid;
		if (turn % 4096 == 0)
			nanosleep(&nap, NULL);
		clock_gettime(CLOCK_MONOTONIC, &now);
		now.tv_sec -= start.tv_sec;
		if (now.tv_sec > PA_MOVE_MAX || (now.tv_sec > PA_MOVE_MIN &&
		    (cpus & (cpus - 1)) != 0))
			break;
	}
	return bad | ((cpus & (cpus - 1)) != 0 ? PA_MOVED : 0);
}
#endif

static void
t_pauth(void)
{
#ifdef __aarch64__
	struct pa_set mine, theirs;
	pid_t pid;
	int k;
#endif

	section("pauth");
#ifdef __aarch64__
	pa_init();
	pa_sign(&mine);
	printf("pauth: addr=%d generic=%d\n", pa_addr, pa_generic);
	for (k = 0; k < PA_KEYS; k++)
		printf("%s %s\n", pa_names[k],
		    pa_signs(&mine, k) ? "signs" : "nop");
	fflush(stdout);
	if ((pid = fork()) == 0) {
		pa_sign(&theirs);
		_exit(pa_differ(&mine, &theirs));
	}
	pa_report("fork", &mine, pa_wait(pid), 0, "equal", "DIFFERS");
	fflush(stdout);
	if ((pid = vfork()) == 0) {
		pa_sign(&theirs);
		_exit(pa_differ(&mine, &theirs));
	}
	pa_report("vfork", &mine, pa_wait(pid), 0, "equal", "DIFFERS");
	fflush(stdout);
	pa_report("exec", &mine, pa_exec_case(&mine), 1, "new", "SAME");
	/* and the parent's are what they were */
	pa_sign(&theirs);
	pa_report("parent", &mine, pa_differ(&mine, &theirs), 0, "equal",
	    "DIFFERS");
	if (pa_addr)
		trap_case("bad", pa_bad_probe);
#else
	printf("skipped: arm64 only\n");
#endif
}

#ifdef __aarch64__
/*
 * How many movers: twice the CPUs in use, PA_MOVERS at least. With one per
 * CPU each could stay alone on its own, beside the idle thread, which loads
 * no keys: a load left out would not be seen, nor a mover on two CPUs.
 */
static int
pa_movers(void)
{
	int mib[2] = { CTL_HW, HW_NCPUONLINE };
	int n;
	size_t len = sizeof(n);

	if (sysctl(mib, 2, &n, &len, NULL, 0) == -1 || n < 1)
		return -1;
	if (n > PA_MOVERS_MAX / 2)
		return PA_MOVERS_MAX;
	return 2 * n > PA_MOVERS ? 2 * n : PA_MOVERS;
}
#endif

/*
 * `difftest syscalls pauth move`, the smoke's: more movers at once than
 * CPUs, so a CPU goes from one to another, whose keys it must load.
 */
static void
pauth_move(void)
{
#ifdef __aarch64__
	pid_t pid[PA_MOVERS_MAX];
	int i, n, r = 0;

	section("pauth move");
	if ((n = pa_movers()) == -1) {
		printf("move: hw.ncpuonline: %s\n", ename(errno));
		return;
	}
	for (i = 0; i < n; i++)
		if ((pid[i] = fork()) == 0) {
			execlp(pa_self, pa_self, "pauth-move", (char *)NULL);
			_exit(PA_BROKEN);
		}
	for (i = 0; i < n; i++)
		r |= pa_wait(pid[i]);
	if (r & PA_BROKEN)
		printf("move: a child failed\n");
	else {
		printf("move %s\n", r & ~PA_MOVED ? "DIFFERS" : "equal");
		printf("move cpus %d\n", r & PA_MOVED ? 2 : 1);
	}
#else
	section("pauth move");
	printf("skipped: arm64 only\n");
#endif
}

static const struct {
	const char *name;
	void (*fn)(void);
} sections[] = {
	{ "files", t_files },
	{ "dirs", t_dirs },
	{ "links", t_links },
	{ "fifo", t_fifo },
	{ "perms", t_perms },
	{ "procs", t_procs },
	{ "signals", t_signals },
	{ "script", t_script },
	{ "ipc", t_ipc },
	{ "kqueue", t_kqueue },
	{ "memory", t_memory },
	{ "mmapfile", t_mmapfile },
	{ "sysctl", t_sysctl },
	{ "ostype", t_ostype },
	{ "tty", t_tty },
	{ "tcp", t_tcp },
	{ "udp", t_udp },
	{ "raw", t_raw },
	{ "entry", t_entry },
	{ "traps", t_entry_traps },
	{ "idregs", t_entry_idregs },
	{ "regs", t_entry_regs },
	{ "pfioc", t_pfioc },
	{ "pfkey", t_pfkey },
	{ "pledgedev", t_pledgedev },
	{ "execlim", t_execlim },
	{ "unveil", t_unveil },
	{ "pfkey2", t_pfkey2 },
	{ "pfkeyflows", t_pfkeyflows },
	{ "core", t_core },
	{ "crashids", t_crashids },
	{ "realcore", t_realcore },
	{ "pledge", t_pledge },
	{ "pledgefifo", t_pledgefifo },
	{ "pledgeold", t_pledgeold },
	{ "pauth", t_pauth },
};

/*
 * The probes of section `name` (all of them, in order, for NULL), in the
 * current directory, which must be empty at the start: each section uses
 * the files the ones before it left.
 */
static void
syscalls(const char *name)
{
	size_t i;
	int found = 0;

	for (i = 0; i < sizeof(sections) / sizeof(sections[0]); i++) {
		if (name == NULL || strcmp(name, sections[i].name) == 0) {
			sections[i].fn();
			found = 1;
		}
	}
	if (!found) {
		printf("difftest: no section %s\n", name);
		exit(2);
	}
}

static void
dirents(const char *path)
{
	struct dirent *d;
	DIR *dir;

	if ((dir = opendir(path)) == NULL) {
		printf("%s: -1 %s\n", path, ename(errno));
		return;
	}
	while ((d = readdir(dir)) != NULL)
		printf("%s type=%d ino=#%d\n", d->d_name, d->d_type,
		    ino_label(d->d_fileno));
	closedir(dir);
}

static void
usage(void)
{
	fprintf(stderr, "usage: difftest syscalls [section] | syscalls pauth move | regs-load [sec] | stat path ... | dirents dir |"
	    " truncate path len | utimes path sec |\n"
	    "    pfkey-sa src dst spi replay authfile enckeyfile"
	    " [tag|- [aalg ealg flags]]\n");
	exit(2);
}

int
main(int argc, char *argv[])
{
	struct timeval tv[2];
	struct stat st;
	int i;

	struct rlimit nocore = { 0, 0 };

	setvbuf(stdout, NULL, _IOLBF, 0);
	/* The children killed by signals must not dump core, except in the sections of the core dumps. */
	if (setrlimit(RLIMIT_CORE, &nocore) == -1)
		printf("setrlimit RLIMIT_CORE: -1 %s\n", ename(errno));
	if (argc < 2)
		usage();
	if (strcmp(argv[1], "pfkey-sa") == 0) {
		if ((i = pfkey_sa(argc, argv)) == 2)
			usage();
		return i;
	}
#ifdef __amd64__
	self = argv[0];
	/* the image the regs section executes: this program again */
	if (strcmp(argv[1], "regs-exec") == 0)
		return regs_exec();
	if (strcmp(argv[1], "regs-load") == 0 && argc <= 3) {
		regs_load(argc == 3 ? atoi(argv[2]) : 5);
		return 0;
	}
#endif
#ifdef __aarch64__
	pa_self = argv[0];
	/* the images the pauth section executes: this program again */
	if (strcmp(argv[1], "pauth-exec") == 0)
		return pa_exec(argc, argv);
	if (strcmp(argv[1], "pauth-move") == 0)
		return pa_mover();
#endif
	if (strcmp(argv[1], "syscalls") == 0 && argc == 4 &&
	    strcmp(argv[2], "pauth") == 0 && strcmp(argv[3], "move") == 0)
		pauth_move();
	else if (strcmp(argv[1], "syscalls") == 0 && argc <= 3)
		syscalls(argc == 3 ? argv[2] : NULL);
	else if (strcmp(argv[1], "stat") == 0 && argc > 2) {
		for (i = 2; i < argc; i++)
			show(argv[i]);
	} else if (strcmp(argv[1], "dirents") == 0 && argc == 3)
		dirents(argv[2]);
	else if (strcmp(argv[1], "truncate") == 0 && argc == 4)
		R(argv[2], truncate(argv[2], strtoll(argv[3], NULL, 10)));
	else if (strcmp(argv[1], "utimes") == 0 && argc == 4) {
		tv[0].tv_sec = tv[1].tv_sec = strtoll(argv[3], NULL, 10);
		tv[0].tv_usec = tv[1].tv_usec = 0;
		R(argv[2], utimes(argv[2], tv));
		if (stat(argv[2], &st) == 0)
			printf("%s: atime %lld mtime %lld\n", argv[2],
			    (long long)st.st_atime, (long long)st.st_mtime);
	} else
		usage();
	return 0;
}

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
 * limits: what one user may take of the kernel's memory.
 *
 * EmiBSD's own test program, not OpenBSD code. Run by root, it forks
 * children of an ordinary user id that take all they can:
 *
 * knotes: kqueues full of knotes until kevent(2) answers ENOMEM, which
 * must be at 16 for each of kern.maxfiles. There a knote can still be
 * changed, poll(2) works, a tracked fork(2) succeeds and reports
 * NOTE_TRACKERR, and closing a kqueue makes room.
 *
 * sockets: socketpair(2)s with the largest buffers, written and never
 * read, until a write answers ENOBUFS, which must be near half of the
 * memory of kern.maxclusters. There a write that may wait is refused
 * too, at once, and a read makes room.
 *
 * streams: the same through connections to a listener of another user,
 * who does not read them. They count for the user who writes: the
 * listener's user still accepts, reads and answers, and has a full share.
 *
 * Each time, while the child is at its limit, root and another user do
 * the same operation and succeed. A second child of the first user then
 * takes one of each: the first gave everything back.
 *
 * It has room for some 20,000 knotes, so kern.maxfiles must be 1200 at
 * most (sysctl kern.maxfiles=1000), and for 200 MB in sockets, so
 * kern.maxclusters must be 180000 at most, which amd64's is not.
 *
 * usage: limits
 * prints one line for each part and then "limits: ok", or
 * "limits: FAILED ...", and exits 0 or 1.
 */

#include <sys/types.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UID_A		31001	/* the user who takes everything */
#define UID_B		31002	/* another one */
#define NPIPES		64	/* each kqueue watches both ends: 128 */
#define NKQ		160
#define NPAIRS		100
#define BUFSIZE		(2 * 1024 * 1024)	/* sb_max */
#define CHUNK		65536
#define NFILES		512

static char chunk[CHUNK];
static struct sockaddr_un listener = { .sun_family = AF_UNIX };

static __dead void
failed(const char *fmt, ...)
{
	va_list ap;

	printf("limits: FAILED ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
	_exit(1);
}

static int
kern_int(int name)
{
	int mib[2] = { CTL_KERN, name };
	int v;
	size_t len = sizeof(v);

	if (sysctl(mib, 2, &v, &len, NULL, 0) == -1)
		failed("sysctl kern.%d: %s", name, strerror(errno));
	return v;
}

static int
add(int kq, uintptr_t ident, short filter, u_int fflags)
{
	struct kevent kev;

	EV_SET(&kev, ident, filter, EV_ADD, fflags, 0, NULL);
	return kevent(kq, &kev, 1, NULL, 0, NULL);
}

/* Lets the parent act while this child stays at its limit. */
static void
meet(int in, int out)
{
	char c = 'x';

	if (write(out, &c, 1) != 1 || read(in, &c, 1) != 1)
		failed("the parent is gone");
}

/* One knote and one socketpair written: what everybody else must have. */
static void
one_of_each(const char *who)
{
	char buf[8];
	int kq, sv[2];

	if ((kq = kqueue()) == -1 ||
	    add(kq, SIGUSR1, EVFILT_SIGNAL, 0) == -1)
		failed("%s: a knote: %s", who, strerror(errno));
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1 ||
	    write(sv[0], "passes", 6) != 6 ||
	    read(sv[1], buf, sizeof(buf)) != 6)
		failed("%s: a socketpair: %s", who, strerror(errno));
	close(kq);
	close(sv[0]);
	close(sv[1]);
}

static void
knotes(int in, int out)
{
	int fds[2 * NPIPES], kq[NKQ];
	struct kevent kev;
	struct pollfd pfd;
	struct timespec ts = { 10, 0 };
	int i, j, limit, n, status;
	pid_t pid;

	limit = 16 * kern_int(KERN_MAXFILES);
	for (i = 0; i < NPIPES; i++)
		if (pipe(&fds[2 * i]) == -1)
			failed("pipe: %s", strerror(errno));
	/* The first kqueue watches this process alone. */
	if ((kq[0] = kqueue()) == -1 ||
	    add(kq[0], getpid(), EVFILT_PROC, NOTE_FORK | NOTE_TRACK) == -1)
		failed("the process's knote: %s", strerror(errno));
	n = 1;
	for (i = 1; i < NKQ; i++) {
		if ((kq[i] = kqueue()) == -1)
			failed("kqueue %d: %s", i, strerror(errno));
		for (j = 0; j < 2 * NPIPES; j++, n++)
			if (add(kq[i], fds[j], EVFILT_READ, 0) == -1)
				goto full;
	}
	failed("no limit after %d knotes, %d expected", n, limit);
full:
	if (errno != ENOMEM || n != limit || i < 2)
		failed("knote %d: %s, limit %d", n + 1, strerror(errno),
		    limit);
	if (add(kq[1], fds[0], EVFILT_READ, 0) == -1)
		failed("a change at the limit: %s", strerror(errno));
	pfd.fd = fds[1];
	pfd.events = POLLOUT;
	if (poll(&pfd, 1, 10000) != 1)
		failed("poll at the limit: %s", strerror(errno));

	/* No knote for the child: the fork succeeds and the parent knows. */
	if ((pid = fork()) == -1)
		failed("fork at the limit: %s", strerror(errno));
	if (pid == 0)
		_exit(0);
	if (waitpid(pid, &status, 0) != pid)
		failed("waitpid: %s", strerror(errno));
	if (kevent(kq[0], NULL, 0, &kev, 1, &ts) != 1)
		failed("no event for the tracked fork");
	if (kev.ident != (uintptr_t)getpid() ||
	    kev.fflags != (NOTE_FORK | NOTE_TRACKERR))
		failed("the tracked fork: fflags 0x%x", kev.fflags);

	meet(in, out);

	close(kq[1]);
	if (add(kq[i], fds[j], EVFILT_READ, 0) == -1)
		failed("a knote after a close: %s", strerror(errno));
	printf("limits: knotes ENOMEM past 16 per file ok\n");
}

/*
 * The share counts each CHUNK with its mbuf, and the last chunk of each full
 * buffer is a shorter one in as large a cluster: less than 1/16 of it is not
 * data. The write that passes it is the last.
 */
static void
near_share(long long sent, long long share)
{
	if (sent < share / 16 * 15 || sent > share + CHUNK)
		failed("ENOBUFS after %lld bytes, share %lld", sent, share);
}

static void
sockets(int in, int out)
{
	int sv[NPAIRS][2];
	int bufsize = BUFSIZE, i;
	long long sent = 0, share;
	ssize_t n;

	share = kern_int(KERN_MAXCLUSTERS) * 2048LL / 2;	/* half */
	for (i = 0; i < NPAIRS; i++) {
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0,
		    sv[i]) == -1)
			failed("socketpair %d: %s", i, strerror(errno));
		if (setsockopt(sv[i][0], SOL_SOCKET, SO_SNDBUF, &bufsize,
		    sizeof(bufsize)) == -1 ||
		    setsockopt(sv[i][1], SOL_SOCKET, SO_RCVBUF, &bufsize,
		    sizeof(bufsize)) == -1)
			failed("setsockopt %d: %s", i, strerror(errno));
		while ((n = write(sv[i][0], chunk, sizeof(chunk))) > 0)
			sent += n;
		if (errno != EAGAIN)
			break;
	}
	if (i == NPAIRS)
		failed("no limit after %lld bytes, share %lld", sent, share);
	if (errno != ENOBUFS)
		failed("write: %s", strerror(errno));
	near_share(sent, share);

	/* One that may wait does not: SIGALRM would end the program. */
	if (fcntl(sv[i][0], F_SETFL, 0) == -1)
		failed("fcntl: %s", strerror(errno));
	alarm(30);
	if (write(sv[i][0], chunk, 1) != -1 || errno != ENOBUFS)
		failed("a write that waits: %s", strerror(errno));
	alarm(0);

	meet(in, out);

	/* Its reader ends are non-blocking: EAGAIN once empty. */
	while ((n = read(sv[0][1], chunk, sizeof(chunk))) > 0)
		continue;
	if (write(sv[i][0], "room", 4) != 4)
		failed("a write after a read: %s", strerror(errno));
	printf("limits: sockets ENOBUFS past half the mbufs ok\n");
}

/* The owner of a listener that another user fills with streams. */
static void
victim(int in, int out)
{
	char c;
	int l, s;

	if ((l = socket(AF_UNIX, SOCK_STREAM, 0)) == -1 ||
	    bind(l, (struct sockaddr *)&listener, sizeof(listener)) == -1 ||
	    chmod(listener.sun_path, 0666) == -1 || listen(l, 128) == -1)
		failed("the listener: %s", strerror(errno));
	meet(in, out);

	/* The streams wait unread in this user's sockets, at no cost here. */
	one_of_each("the listener's user");
	if ((s = accept(l, NULL, NULL)) == -1)
		failed("accept: %s", strerror(errno));
	if (read(s, &c, 1) != 1 || write(s, "answer", 6) != 6)
		failed("the listener's end: %s", strerror(errno));
	one_of_each("the listener's user, connected");
	meet(in, out);
}

/* A user who writes to that listener until ENOBUFS. */
static void
flood(int in, int out)
{
	char buf[8];
	int bufsize = BUFSIZE, i, s[NPAIRS], sv[2];
	long long sent = 0;
	ssize_t n;

	for (i = 0; i < NPAIRS; i++) {
		if ((s[i] = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK,
		    0)) == -1 ||
		    setsockopt(s[i], SOL_SOCKET, SO_SNDBUF, &bufsize,
		    sizeof(bufsize)) == -1 ||
		    connect(s[i], (struct sockaddr *)&listener,
		    sizeof(listener)) == -1)
			failed("stream %d: %s", i, strerror(errno));
		while ((n = write(s[i], chunk, sizeof(chunk))) > 0)
			sent += n;
		if (errno != EAGAIN)
			break;
	}
	if (i == NPAIRS)
		failed("no limit to a listener after %lld bytes", sent);
	if (errno != ENOBUFS)
		failed("write to a listener: %s", strerror(errno));
	near_share(sent, kern_int(KERN_MAXCLUSTERS) * 2048LL / 2);
	meet(in, out);

	/* What the listener's user sends still arrives. */
	if (read(s[0], buf, sizeof(buf)) != 6)
		failed("the answer: %s", strerror(errno));
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1)
		failed("socketpair: %s", strerror(errno));
	if (write(sv[0], "x", 1) != -1 || errno != ENOBUFS)
		failed("a write over the share: %s", strerror(errno));
	meet(in, out);

	/* The listener's user has closed: all of it is given back. */
	one_of_each("a user whose streams were closed");
	printf("limits: streams counted for who sends ok\n");
}

static void
ordinary(int in, int out)
{
	one_of_each("another process of a user");
}

struct child {
	pid_t pid;
	int down;	/* lets it go on */
	int up;		/* tells that it waits */
};

/* `f` in a child of user `uid`. */
static void
start(struct child *ch, void (*f)(int, int), uid_t uid)
{
	int down[2], up[2];

	if (pipe(down) == -1 || pipe(up) == -1)
		failed("pipe: %s", strerror(errno));
	fflush(stdout);
	if ((ch->pid = fork()) == -1)
		failed("fork: %s", strerror(errno));
	if (ch->pid == 0) {
		close(down[1]);
		close(up[0]);
		if (setresuid(uid, uid, uid) == -1)
			failed("setresuid: %s", strerror(errno));
		f(down[0], up[1]);
		fflush(stdout);
		_exit(0);
	}
	close(down[0]);
	close(up[1]);
	ch->down = down[1];
	ch->up = up[0];
}

/* Whether the child meets its parent now, or has ended. */
static int
waits(struct child *ch)
{
	char c;

	return read(ch->up, &c, 1) == 1;
}

static void
go(struct child *ch)
{
	if (write(ch->down, "x", 1) != 1)
		failed("the child is gone");
}

static void
finish(struct child *ch)
{
	int status;

	if (waitpid(ch->pid, &status, 0) != ch->pid)
		failed("waitpid: %s", strerror(errno));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		failed("a child: status 0x%x", status);
	close(ch->down);
	close(ch->up);
}

/*
 * `f` in a child of user `uid`. If the child meets its parent, root and
 * another user do their part meanwhile.
 */
static void
run(void (*f)(int, int), uid_t uid)
{
	struct child ch;

	start(&ch, f, uid);
	if (waits(&ch)) {
		one_of_each("root");
		run(ordinary, UID_B);
		go(&ch);
	}
	finish(&ch);
}

/* One user's streams to another's listener. */
static void
strangers(void)
{
	struct child a, b;
	char dir[] = "/tmp/limits.XXXXXXXXXX";

	if (mkdtemp(dir) == NULL || chmod(dir, 0777) == -1)
		failed("%s: %s", dir, strerror(errno));
	snprintf(listener.sun_path, sizeof(listener.sun_path), "%s/s", dir);
	start(&b, victim, UID_B);
	if (!waits(&b))
		failed("no listener");
	start(&a, flood, UID_A);
	if (!waits(&a))
		failed("no streams");
	one_of_each("root");
	go(&b);
	if (!waits(&b))
		failed("the listener's user is gone");
	go(&a);
	if (!waits(&a))
		failed("the streams are gone");
	go(&b);
	finish(&b);
	go(&a);
	finish(&a);
	unlink(listener.sun_path);
	rmdir(dir);
}

int
main(int argc, char *argv[])
{
	struct rlimit rl;

	if (argc != 1) {
		fprintf(stderr, "usage: limits\n");
		return 1;
	}
	if (geteuid() != 0)
		errx(1, "must be run by root");
	rl.rlim_cur = rl.rlim_max = NFILES;
	if (setrlimit(RLIMIT_NOFILE, &rl) == -1)
		err(1, "setrlimit");
	run(knotes, UID_A);
	run(ordinary, UID_A);
	run(sockets, UID_A);
	run(ordinary, UID_A);
	strangers();
	printf("limits: ok\n");
	return 0;
}

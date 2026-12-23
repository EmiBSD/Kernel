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
 * thrtest: __thrsleep(2) and __thrwakeup(2) for `just smoke-thrsleep`.
 *
 * EmiBSD's own test program, not OpenBSD code. It checks the calls'
 * return values (they return their error, errno is untouched), then
 * runs rounds of threads that create and join threads while they fight
 * over one FILE lock: libc's flockfile(3) sleeps in __thrsleep and
 * funlockfile(3) wakes in __thrwakeup when two threads contend, the
 * pattern that killed threaded programs with SIGSYS before the calls
 * were ported. Every check prints one line; the last is
 * "thrtest: all ok" or "thrtest: N failures".
 *
 * As root it then races fork(2) and execve(2) against a setresuid(2)
 * of another thread (docs/OPENBSD_BUGS.md 1022 and 1027), and execve(2)
 * against a pledge(2) that drops "exec" (1044): whoever knows that the
 * call returned must not have an id of root's, or must not run at all.
 * A failure proves the bug. An "ok" says only that no round showed it;
 * the line before it says in how many, at most, the two calls met.
 *
 * usage: thrtest [rounds]   (300 when not given)
 */

#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* libc exports both; their prototypes are in libc's private thread_private.h. */
int	__thrsleep(const volatile void *, clockid_t, const struct timespec *,
	    void *, const int *);
int	__thrwakeup(const volatile void *, int);

#define LOCKED		1	/* _ATOMIC_LOCK_LOCKED on amd64 and arm64 */
#define UNLOCKED	0
#define SHARED		((const volatile void *)-1L)
#define NSLEEPERS	4
#define NWORKERS	4
#define NWRITES		50
#define TRIES		20000	/* 1 ms apart: 20 s before giving up */
#define NDROPS		200	/* rounds of each of the three races */
#define HIT		3	/* a subject's exit: the race was met, held */
#define NOBODY		1000	/* any user but root */
#define IDS		"-ids"	/* what execdrop's new program is asked */
#define PROMISES	"-promises"	/* and execpledge's */
#define SELF		"/usr/bin/thrtest"

static int failures;

static void
check(const char *what, int got, int want)
{
	if (got == want)
		printf("thrtest: %s ok\n", what);
	else {
		printf("thrtest: %s FAILED: %d (%s), want %d (%s)\n", what,
		    got, strerror(got), want, strerror(want));
		failures++;
	}
	fflush(stdout);
}

static void
pause_1ms(void)
{
	struct timespec ts = { 0, 1000000 };

	nanosleep(&ts, NULL);
}

static volatile int chan_one, chan_n;
static volatile int done;
static pthread_mutex_t done_mtx = PTHREAD_MUTEX_INITIALIZER;

struct sleeper {
	pthread_t		 t;
	const volatile void	*ident;
	int			 lock;
	int			 rv;
};

static void *
sleeper(void *arg)
{
	struct sleeper *s = arg;

	s->lock = LOCKED;
	s->rv = __thrsleep(s->ident, CLOCK_REALTIME, NULL, &s->lock, NULL);
	pthread_mutex_lock(&done_mtx);
	done++;
	pthread_mutex_unlock(&done_mtx);
	return NULL;
}

static int
done_count(void)
{
	int n;

	pthread_mutex_lock(&done_mtx);
	n = done;
	pthread_mutex_unlock(&done_mtx);
	return n;
}

static void
start(struct sleeper *s, const volatile void *ident)
{
	s->ident = ident;
	s->rv = -1;
	if (pthread_create(&s->t, NULL, sleeper, s) != 0) {
		printf("thrtest: pthread_create failed\n");
		exit(1);
	}
}

/* __thrwakeup(ident, 1) until it finds a sleeper: 0, or ESRCH after TRIES. */
static int
wake_one(const volatile void *ident)
{
	int i, r = ESRCH;

	for (i = 0; i < TRIES; i++) {
		if ((r = __thrwakeup(ident, 1)) != ESRCH)
			break;
		pause_1ms();
	}
	return r;
}

static void
calls(void)
{
	struct sleeper s[NSLEEPERS];
	struct timespec ts, t0, t1;
	int lock, abort_word, i, r, ok;

	check("thrsleep ident 0 EINVAL",
	    __thrsleep(NULL, CLOCK_REALTIME, NULL, NULL, NULL), EINVAL);
	check("thrwakeup ident 0 EINVAL", __thrwakeup(NULL, 1), EINVAL);
	check("thrwakeup no sleeper ESRCH", __thrwakeup(&chan_one, 1), ESRCH);
	check("thrwakeup -1 no sleeper 0", __thrwakeup(SHARED, 0), 0);

	ts.tv_sec = 0;
	ts.tv_nsec = 1000000000;
	check("thrsleep bad timespec EINVAL",
	    __thrsleep(&chan_one, CLOCK_REALTIME, &ts, NULL, NULL), EINVAL);

	/* a time already passed: the lock is still released */
	lock = LOCKED;
	ts.tv_sec = 0;
	ts.tv_nsec = 0;
	r = __thrsleep(&chan_one, CLOCK_REALTIME, &ts, &lock, NULL);
	check("thrsleep past EWOULDBLOCK", r, EWOULDBLOCK);
	check("thrsleep past unlocks", lock, UNLOCKED);

	/* a real timeout */
	clock_gettime(CLOCK_MONOTONIC, &t0);
	ts = t0;
	ts.tv_nsec += 50000000;
	if (ts.tv_nsec >= 1000000000) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000;
	}
	r = __thrsleep(&chan_one, CLOCK_MONOTONIC, &ts, NULL, NULL);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	check("thrsleep timeout EWOULDBLOCK", r, EWOULDBLOCK);
	ok = t1.tv_sec > ts.tv_sec ||
	    (t1.tv_sec == ts.tv_sec && t1.tv_nsec >= ts.tv_nsec);
	check("thrsleep timeout slept", ok, 1);
	check("thrwakeup after timeout ESRCH", __thrwakeup(&chan_one, 1), ESRCH);

	/* the abort word, read after the unlock */
	lock = LOCKED;
	abort_word = 1;
	r = __thrsleep(&chan_one, CLOCK_REALTIME, NULL, &lock, &abort_word);
	check("thrsleep abort EINTR", r, EINTR);
	check("thrsleep abort unlocks", lock, UNLOCKED);

	/* one sleeper, one wakeup */
	done = 0;
	start(&s[0], &chan_one);
	check("thrwakeup sleeper 0", wake_one(&chan_one), 0);
	pthread_join(s[0].t, NULL);
	check("thrsleep woken 0", s[0].rv, 0);
	check("thrsleep woken unlocked", s[0].lock, UNLOCKED);

	/* NSLEEPERS sleepers woken one at a time */
	done = 0;
	for (i = 0; i < NSLEEPERS; i++)
		start(&s[i], &chan_n);
	for (i = 0, ok = 1; i < NSLEEPERS; i++)
		if (wake_one(&chan_n) != 0)
			ok = 0;
	for (i = 0; i < NSLEEPERS; i++) {
		pthread_join(s[i].t, NULL);
		if (s[i].rv != 0)
			ok = 0;
	}
	check("thrwakeup n=1 each", ok, 1);
	check("thrwakeup n=1 none left ESRCH", __thrwakeup(&chan_n, 1), ESRCH);

	/* ident -1 wakes everyone; it answers 0 whether or not anyone slept */
	done = 0;
	for (i = 0; i < NSLEEPERS; i++)
		start(&s[i], SHARED);
	for (i = 0; i < TRIES && done_count() < NSLEEPERS; i++) {
		if (__thrwakeup(SHARED, 0) != 0)
			break;
		pause_1ms();
	}
	for (i = 0, ok = done_count() == NSLEEPERS; i < NSLEEPERS; i++) {
		pthread_join(s[i].t, NULL);
		if (s[i].rv != 0)
			ok = 0;
	}
	check("thrwakeup -1 broadcast", ok, 1);
}

static FILE *sink;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static long total;

static void *
child(void *arg)
{
	(void)arg;
	flockfile(sink);
	fputs("c", sink);
	funlockfile(sink);
	return NULL;
}

static void *
worker(void *arg)
{
	pthread_t c;
	int i, id = (int)(long)arg;

	for (i = 0; i < NWRITES; i++) {
		flockfile(sink);
		fprintf(sink, "worker %d line %d\n", id, i);
		if (i % 8 == 0)
			sched_yield();	/* hold the lock across a switch */
		funlockfile(sink);
		pthread_mutex_lock(&mtx);
		total++;
		pthread_mutex_unlock(&mtx);
	}
	if (pthread_create(&c, NULL, child, NULL) == 0)
		pthread_join(c, NULL);
	return NULL;
}

static void
stress(int rounds)
{
	pthread_t w[NWORKERS];
	char what[64];
	int r, i;

	if ((sink = fopen("/dev/null", "w")) == NULL) {
		printf("thrtest: /dev/null: %s\n", strerror(errno));
		exit(1);
	}
	for (r = 0; r < rounds; r++) {
		for (i = 0; i < NWORKERS; i++)
			if (pthread_create(&w[i], NULL, worker,
			    (void *)(long)i) != 0) {
				printf("thrtest: round %d: pthread_create failed\n",
				    r);
				exit(1);
			}
		for (i = 0; i < NWORKERS; i++)
			pthread_join(w[i], NULL);
		if ((r + 1) % 100 == 0) {
			printf("thrtest: %d rounds\n", r + 1);
			fflush(stdout);
		}
	}
	fclose(sink);
	snprintf(what, sizeof(what), "stress %d rounds", rounds);
	check(what, total == (long)rounds * NWORKERS * NWRITES, 1);
}

/* Set by dropper() once its process is not root's any more. */
static volatile int dropped;

struct drop {
	int	 spin;		/* how long to wait before the call */
	int	 fd;		/* told when it has returned, or -1 */
	int	 pledge;	/* give up "exec", not root */
};

static void *
dropper(void *arg)
{
	struct drop *d = arg;
	volatile int i;

	for (i = 0; i < d->spin; i++)
		;
	if (d->pledge ? pledge("stdio", NULL) != 0 :
	    setresuid(NOBODY, NOBODY, NOBODY) != 0)
		_exit(2);
	dropped = 1;
	if (d->fd != -1)
		(void)write(d->fd, "d", 1);
	return NULL;
}

static int
has_root(void)
{
	uid_t r, e, s;

	return getresuid(&r, &e, &s) != 0 || r == 0 || e == 0 || s == 0;
}

/* The status pid exits with, HIT when pledge(2) killed it, or -1. */
static int
status_of(pid_t pid)
{
	int status;

	if (pid == -1 || waitpid(pid, &status, 0) != pid)
		return -1;
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT)
		return HIT;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/*
 * A process of root forks while its other thread gives root up. A child
 * whose memory says so must not be root: 1 if one is.
 */
static int
forkdrop_subject(int spin)
{
	struct drop d = { spin, -1, 0 };
	pthread_t t;
	pid_t pid;
	int hit = 0, last, r;

	if (pthread_create(&t, NULL, dropper, &d) != 0)
		return 2;
	do {
		last = dropped;
		if ((pid = fork()) == 0)
			_exit(!dropped ? 0 : has_root() ? 1 : HIT);
		if ((r = status_of(pid)) != 0 && r != HIT)
			return r == 1 ? 1 : 2;
		/* the call returned after this fork(2) began */
		if (r == HIT && !last)
			hit = 1;
	} while (!last);
	pthread_join(t, NULL);
	return hit ? HIT : 0;
}

/*
 * A process of root executes this program, with IDS and the pipe, while
 * its other thread gives root up, or "exec", and then writes to the pipe.
 */
static int
execdrop_subject(int spin, int pledged)
{
	struct drop d = { spin, -1, pledged };
	char fd[16], *argv[] = { SELF, pledged ? PROMISES : IDS, fd, NULL };
	struct rlimit none = { 0, 0 };
	pthread_t t;
	int p[2];

	/* the kill of pledge(2) leaves no core and no line on the terminal */
	if (setrlimit(RLIMIT_CORE, &none) != 0 || setsid() == -1)
		return 2;
	if (pipe2(p, O_NONBLOCK) != 0)
		return 2;
	d.fd = p[1];
	snprintf(fd, sizeof(fd), "%d", p[0]);
	if (pledged && pledge("stdio rpath exec", NULL) != 0)
		return 2;
	if (pthread_create(&t, NULL, dropper, &d) != 0)
		return 2;
	if (dropped)
		return 0;	/* too early: no race */
	execv(SELF, argv);
	return 2;
}

/*
 * The new program: 1 if root was given up before it and it has it, or if
 * "exec" was and it runs.
 */
static int
execdrop_new(int fd, int pledged)
{
	char c;

	if (read(fd, &c, 1) != 1)
		return 0;
	return pledged || has_root() ? 1 : HIT;
}

static void
drops(void)
{
	static const char *names[] = { "forkdrop", "execdrop", "execpledge" };
	char what[64];
	int bad[3] = { 0 }, hit[3] = { 0 }, broken = 0, i, r;
	pid_t pid;

	if (geteuid() != 0) {
		printf("thrtest: the drops skipped: not root\n");
		return;
	}
	for (i = 0; i < 3 * NDROPS; i++) {
		/* the three take turns, each over the same delays */
		int spin = (i / 3 % 50) * 2000;

		if ((pid = fork()) == 0)
			_exit(i % 3 == 0 ? forkdrop_subject(spin) :
			    execdrop_subject(spin, i % 3 == 2));
		r = status_of(pid);
		if (r == 1)
			bad[i % 3]++;
		else if (r == HIT)
			hit[i % 3]++;
		else if (r != 0)
			broken++;
	}
	check("drops ran", broken, 0);
	for (i = 0; i < 3; i++) {
		printf("thrtest: %s met the call in %d rounds at most, %d wrong\n",
		    names[i], bad[i] + hit[i], bad[i]);
		snprintf(what, sizeof(what), "%s %d rounds", names[i], NDROPS);
		check(what, bad[i], 0);
	}
}

int
main(int argc, char *argv[])
{
	int rounds = 300;

	if (argc > 2 && strcmp(argv[1], IDS) == 0)
		return execdrop_new(atoi(argv[2]), 0);
	if (argc > 2 && strcmp(argv[1], PROMISES) == 0)
		return execdrop_new(atoi(argv[2]), 1);
	if (argc > 1)
		rounds = atoi(argv[1]);
	setvbuf(stdout, NULL, _IOLBF, 0);

	calls();
	stress(rounds);
	drops();

	if (failures == 0)
		printf("thrtest: all ok\n");
	else
		printf("thrtest: %d failures\n", failures);
	return failures != 0;
}

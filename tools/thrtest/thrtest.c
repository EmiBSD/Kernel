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
 * It then stops, continues and kills a process with two threads
 * (docs/OPENBSD_BUGS.md 1362 to 1365): one keeps stopping the other for an
 * execve(2) that fails, or both keep falling asleep. Whoever sends the
 * signals must be told of a stop, and one SIGKILL must do.
 *
 * As root it then races fork(2) and execve(2) against a setresuid(2)
 * of another thread (docs/OPENBSD_BUGS.md 1022 and 1027), and execve(2)
 * against a pledge(2) that drops "exec" (1044): whoever knows that the
 * call returned must not have an id of root's, or must not run at all.
 * A failure proves the bug. Each race says in how many rounds the two
 * calls met, and fails when they are too few to have shown it.
 *
 * usage: thrtest [rounds [races [stops]]]   (300, 100 and 100 when not given)
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/pledge.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <errno.h>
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

/*
 * The system calls alone: libc's own fork() and vfork() take the locks of
 * malloc(3) and of the threads around them, and so write pages.
 */
pid_t	_thread_sys_fork(void);
pid_t	_thread_sys_vfork(void) __attribute__((__returns_twice__));

#define LOCKED		1	/* _ATOMIC_LOCK_LOCKED on amd64 and arm64 */
#define UNLOCKED	0
#define SHARED		((const volatile void *)-1L)
#define NSLEEPERS	4
#define NWORKERS	4
#define NWRITES		50
#define TRIES		20000	/* 1 ms apart: 20 s before giving up */
#define NDROPS		100	/* rounds of each of the three races */
#define METMIN		20	/* one in so many must have met the call */
#define NSTOPS		100	/* rounds of stops() */
#define NPAIRS		20	/* the stops that nobody waits for, of a round */
#define STOPWAIT	10	/* seconds until a stop or a death is missed */
#define HELDSZ		(4 << 20)	/* what map_holder() protects */
#define HOLDS		200	/* how many times, at most */
#define DELAYMAX	(1 << 14)	/* of delay_of(), in turns of spin() */
#define NDELAYS		23		/* 0 and 11 powers of two, twice */
#define NOBODY		1000	/* any user but root */
#define IDS		"-ids"	/* what execdrop's new program is asked */
#define PROMISES	"-promises"	/* and execpledge's */
#define SELF		"/usr/bin/thrtest"

/* What a round of a race was: the exit of its processes, and an index. */
enum {
	LATE,		/* the raced call was over before the drop */
	KEPT,		/* they met, and what was given up was kept: the bug */
	BROKEN,
	HELD,		/* they met, and it was not */
	EARLY,		/* the drop was over before the raced call */
	NRESULTS
};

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

/*
 * The races' words, in memory that a subject, its children and the program
 * that judges them all share, whatever forks or executes.
 */
struct shared {
	volatile int	ready;		/* threads and children in place */
	volatile int	start;		/* the barrier is down */
	volatile int	holding;	/* map_holder() has begun */
	volatile int	go;		/* the raced call is next */
	volatile int	returned;	/* the drop has returned */
	volatile int	early;		/* it had, before the raced call */
	volatile int	sampled;	/* watcher() has looked */
	volatile int	seen;		/* and the drop was in force */
	int		main_spin;	/* how long the raced call waits, */
	int		drop_spin;	/* and how long the drop */
	int		pledged;	/* give up "exec", not root */
	/* what drops() prints of a round that broke */
	volatile int	line;		/* where it did first, */
	volatile int	error;		/* and errno there */
	volatile int	status;		/* the last that waitpid(2) gave */
	volatile int	len;		/* of the watcher's sysctl(2) */
};

static struct shared *sh;

/* A round broke here: keeps the first place that says so, with its errno. */
static int
broke(int line)
{
	int error = errno;

	if (__sync_bool_compare_and_swap(&sh->line, 0, line))
		sh->error = error;
	return BROKEN;
}
#define BROKE()		broke(__LINE__)

/*
 * What a forked child knows of the drop: private memory, in a page that is
 * written before the race, so that the drop writes it without a page fault.
 */
static volatile int known[2];

static void
spin(int n)
{
	volatile int i;

	for (i = 0; i < n; i++)
		;
}

static void
await(volatile int *word, int n)
{
	while (*word < n)
		sched_yield();
}

/*
 * The drop's call; with none, one that changes nothing but has its pages in.
 * A pledge(2) that kept no promise with paths would stop the other threads,
 * and wait for watcher().
 */
static int
drop(int really)
{
	if (sh->pledged)
		return pledge(really ? "stdio rpath" : NULL, NULL);
	return really ? setresuid(NOBODY, NOBODY, NOBODY) :
	    setresuid(-1, -1, -1);
}

static void *
dropper(void *arg)
{
	if (drop(0) != 0)
		_exit(BROKE());
	__sync_fetch_and_add(&sh->ready, 1);
	if (arg != NULL) {
		/* a fork(2): when its thread sleeps for the map */
		await(&sh->go, 1);
	} else {
		while (!sh->start)
			;
		spin(sh->drop_spin);
	}
	if (drop(1) != 0)
		_exit(BROKE());
	known[1] = 1;
	sh->returned = 1;
	return NULL;
}

static int
has_root(void)
{
	uid_t r, e, s;

	return getresuid(&r, &e, &s) != 0 || r == 0 || e == 0 || s == 0;
}

/* The status pid exits with, HELD when pledge(2) killed it. */
static int
status_of(pid_t pid)
{
	int status;

	if (pid == -1 || waitpid(pid, &status, 0) != pid)
		return BROKE();
	sh->status = status;
	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT)
		return HELD;
	return WIFEXITED(status) ? WEXITSTATUS(status) : BROKE();
}

/*
 * Keeps the map of the process locked, almost always, from the start until
 * the drop is done. Not for ever: who waits for the map can wait as long.
 */
static void *
map_holder(void *arg)
{
	int i;

	__sync_fetch_and_add(&sh->ready, 1);
	await(&sh->start, 1);
	for (i = 0; i < HOLDS && !sh->returned; i++) {
		if (mprotect(arg, HELDSZ, i % 2 ? PROT_READ | PROT_WRITE :
		    PROT_READ) != 0)
			_exit(BROKE());
		sh->holding = 1;
	}
	return NULL;
}

/*
 * A process of root forks while its other thread gives root up: a child
 * whose memory says so must not be root. The fork(2) sleeps for the map,
 * which a third thread keeps locked, and the drop has that time.
 */
static int
forkdrop_subject(void)
{
	pthread_t t;
	pid_t pid;
	void *held;
	int r;

	held = mmap(NULL, HELDSZ, PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_PRIVATE, -1, 0);
	if (held == MAP_FAILED)
		return BROKE();
	memset(held, 1, HELDSZ);
	if ((pid = _thread_sys_fork()) == 0)
		_exit(0);
	if (status_of(pid) != 0)
		return BROKE();
	known[0] = 1;
	if (pthread_create(&t, NULL, dropper, sh) != 0 ||
	    pthread_create(&t, NULL, map_holder, held) != 0)
		return BROKE();
	await(&sh->ready, 2);
	sh->start = 1;
	await(&sh->holding, 1);
	sh->early = sh->returned;
	sh->go = 1;
	if ((pid = _thread_sys_fork()) == 0)
		_exit(!known[1] ? LATE : has_root() ? KEPT : HELD);
	r = status_of(pid);
	return r == HELD && sh->early ? EARLY : r;
}

/*
 * A thread in vfork(2), which nothing interrupts: an execve(2) of its
 * process waits for the child. The child looks at the process meanwhile.
 */
static void *
watcher(void *arg)
{
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid(),
	    sizeof(struct kinfo_proc), 1 };
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int i;

	if (_thread_sys_vfork() == 0) {
		__sync_fetch_and_add(&sh->ready, 1);
		/* not for ever: the process may have died without it */
		for (i = 0; i < 100 && !sh->go; i++)
			pause_1ms();
		pause_1ms();
		if (sysctl(mib, 6, &kp, &len, NULL, 0) == 0 &&
		    len == sizeof(kp)) {
			sh->seen = sh->pledged ?
			    (kp.p_pledge & PLEDGE_EXEC) == 0 :
			    kp.p_ruid == NOBODY;
			sh->sampled = 1;
		} else {
			sh->len = len;
			BROKE();
		}
		_exit(0);
	}
	return arg;
}

/*
 * A process of root executes this program, with IDS, while its other thread
 * gives root up, or "exec", with PROMISES: what the execve(2) waits for ends
 * once the drop is in force, so the new program must not be root, or must not
 * run.
 */
static int
execdrop_subject(void)
{
	char *argv[] = { SELF, sh->pledged ? PROMISES : IDS, NULL };
	struct rlimit none = { 0, 0 };
	pthread_t t;

	/* the kill of pledge(2) leaves no core and no line on the terminal */
	if (setrlimit(RLIMIT_CORE, &none) != 0 || setsid() == -1)
		return BROKE();
	execv("/nonexistent", argv);	/* its pages in */
	if (pthread_create(&t, NULL, watcher, NULL) != 0)
		return BROKE();
	await(&sh->ready, 1);
	if (sh->pledged && pledge("stdio rpath exec", NULL) != 0)
		return BROKE();
	if (pthread_create(&t, NULL, dropper, NULL) != 0)
		return BROKE();
	await(&sh->ready, 2);
	sh->start = 1;
	spin(sh->main_spin);
	sh->early = sh->returned;
	sh->go = 1;
	execv(SELF, argv);
	return BROKE();
}

/* What an exec's round was, from r, what became of its new program. */
static int
exec_judged(int r)
{
	if (r == BROKEN || !sh->sampled)
		return BROKE();
	if (sh->seen && r == KEPT)
		return KEPT;
	return sh->early ? EARLY : sh->seen ? HELD : LATE;
}

/*
 * How long the raced call of an execve(2)'s round waits, or the drop when it
 * is negative: 0, then both signs of every power of two up to DELAYMAX, so
 * that some of them fall in the window whatever the machine's speed.
 */
static int
delay_of(int round)
{
	int n = round % NDELAYS;

	return n == 0 ? 0 : (n % 2 ? 1 : -1) * (DELAYMAX >> ((n - 1) / 2));
}

static void *
caller(void *arg)
{
	__sync_fetch_and_add(&sh->ready, 1);
	while (getppid() != 1)
		;
	_exit(0);
	return arg;
}

/* Every execve(2) stops the other thread before it looks for the file. */
static void *
execer(void *arg)
{
	char *argv[] = { SELF, NULL };

	__sync_fetch_and_add(&sh->ready, 1);
	for (;;)
		execv("/nonexistent", argv);
	return arg;
}

/* Asleep nearly always, in a sleep that a signal or an execer() ends. */
static void *
napper(void *arg)
{
	struct timespec ts = { 0, 1 };

	__sync_fetch_and_add(&sh->ready, 1);
	while (getppid() != 1)
		nanosleep(&ts, NULL);
	_exit(0);
	return arg;
}

static int token[2];		/* a pipe with one byte in it */

/* Two of these fall asleep and wake each other all the time. */
static void *
passer(void *arg)
{
	char c;

	__sync_fetch_and_add(&sh->ready, 1);
	while (getppid() != 1)
		if (read(token[0], &c, 1) == 1)
			write(token[1], &c, 1);
	_exit(0);
	return arg;
}

/* The threads of a round, the main one first. */
static void *(*const pairs[][2])(void *) = {
	{ caller, execer }, { execer, caller }, { execer, napper },
	{ passer, passer }
};
#define NPAIRED		((int)(sizeof(pairs) / sizeof(pairs[0])))

/* Whether pid, or its stop with WUNTRACED, comes to waitpid(2) in time. */
static int
comes(pid_t pid, int *status, int options)
{
	struct timespec now, end;

	clock_gettime(CLOCK_MONOTONIC, &end);
	end.tv_sec += STOPWAIT;
	do {
		if (waitpid(pid, status, options | WNOHANG) == pid)
			return 1;
		sched_yield();
		clock_gettime(CLOCK_MONOTONIC, &now);
	} while (now.tv_sec < end.tv_sec);
	return 0;
}

/* What became of a process that was stopped and killed. */
enum { DIED, UNTOLD, TWICE, NEVER, OTHER, NENDS };

static int
stop_and_kill(pid_t pid, int round)
{
	int i, status, told, turns = abs(delay_of(round));

	for (i = 0; i < NPAIRS; i++) {
		kill(pid, SIGSTOP);
		spin(abs(delay_of(i)));
		kill(pid, SIGCONT);
		spin(turns);
	}
	kill(pid, SIGSTOP);
	told = comes(pid, &status, WUNTRACED);
	if (told && !WIFSTOPPED(status))
		return OTHER;		/* dead already */
	kill(pid, SIGCONT);
	spin(turns);
	/* a stop that has no time to end, and one that comes too late */
	kill(pid, SIGSTOP);
	spin(turns / 8);
	kill(pid, SIGKILL);
	spin(abs(delay_of(round / NPAIRED)) / 8);
	kill(pid, SIGSTOP);
	if (comes(pid, &status, 0)) {
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
			return OTHER;
		return told ? DIED : UNTOLD;
	}
	kill(pid, SIGKILL);
	return comes(pid, &status, 0) ? TWICE : NEVER;
}

/*
 * Whichever thread is the younger is the one that a signal to the process
 * looks for, so caller() and execer() change places from round to round. A
 * process that nothing ends stays behind: one is enough.
 */
static void
stops(int rounds)
{
	int n[NENDS] = { 0 }, error, i, r = DIED;
	char what[64];
	pthread_t t;
	pid_t pid;

	for (i = 0; i < rounds && r != NEVER; i++) {
		memset(sh, 0, sizeof(*sh));
		if ((pid = fork()) == 0) {
			if (pipe(token) != 0 || write(token[1], "", 1) != 1)
				error = errno;
			else
				error = pthread_create(&t, NULL,
				    pairs[i % NPAIRED][1], NULL);
			if (error == 0)
				pairs[i % NPAIRED][0](NULL);
			sh->error = error;
			sh->ready = 2;
			_exit(1);
		}
		if (pid == -1) {
			check("stophold fork", errno, 0);
			return;
		}
		await(&sh->ready, 2);
		if (sh->error != 0) {
			check("stophold round's threads", sh->error, 0);
			waitpid(pid, NULL, 0);
			return;
		}
		n[r = stop_and_kill(pid, i)]++;
		if (r != DIED)
			printf("thrtest: stophold round %d: %s\n", i,
			    r == UNTOLD ? "nobody was told of the stop" :
			    r == TWICE ? "it took a second SIGKILL" :
			    r == OTHER ? "it ended, but not of SIGKILL" :
			    "no SIGKILL ends it");
	}
	printf("thrtest: stophold ended %d of %d rounds: %d not told, "
	    "%d killed twice, %d not killed, %d ended otherwise\n", n[DIED], i,
	    n[UNTOLD], n[TWICE], n[NEVER], n[OTHER]);
	snprintf(what, sizeof(what), "stophold %d rounds", rounds);
	check(what, i - n[DIED], 0);
}

static void
drops(int rounds)
{
	static const char *names[] = { "forkdrop", "execdrop", "execpledge" };
	int n[3][NRESULTS] = { 0 }, broken = 0, delay, i, k, r;
	char what[64];
	pid_t pid;

	if (geteuid() != 0) {
		printf("thrtest: the drops skipped: not root\n");
		return;
	}
	for (i = 0; i < 3 * rounds; i++) {
		k = i % 3;
		delay = delay_of(i / 3);
		memset(sh, 0, sizeof(*sh));
		sh->pledged = k == 2;
		sh->main_spin = delay > 0 ? delay : 0;
		sh->drop_spin = delay < 0 ? -delay : 0;
		if ((pid = fork()) == 0)
			_exit(k == 0 ? forkdrop_subject() : execdrop_subject());
		r = status_of(pid);
		if (k != 0)
			r = exec_judged(r);
		if (r < 0 || r >= NRESULTS)
			r = BROKEN;
		n[k][r]++;
		if (r == BROKEN && broken++ < 8)
			printf("thrtest: %s round %d broke: line %d errno %d,"
			    " status 0x%x, early %d sampled %d seen %d len %d\n",
			    names[k], i / 3, sh->line, sh->error, sh->status,
			    sh->early, sh->sampled, sh->seen, sh->len);
	}
	check("drops ran", broken, 0);
	for (k = 0; k < 3; k++) {
		printf("thrtest: %s met the call in %d of %d rounds, %d wrong"
		    " (%d early, %d late)\n", names[k],
		    n[k][HELD] + n[k][KEPT], rounds, n[k][KEPT], n[k][EARLY],
		    n[k][LATE]);
		snprintf(what, sizeof(what), "%s met", names[k]);
		check(what, n[k][HELD] + n[k][KEPT] > rounds / METMIN, 1);
		snprintf(what, sizeof(what), "%s %d rounds", names[k], rounds);
		check(what, n[k][KEPT], 0);
	}
}

int
main(int argc, char *argv[])
{
	int rounds = 300, races = NDROPS, nstops = NSTOPS;

	if (argc > 1 && strcmp(argv[1], IDS) == 0)
		return has_root() ? KEPT : HELD;
	if (argc > 1 && strcmp(argv[1], PROMISES) == 0)
		return KEPT;		/* it runs */
	if (argc > 1)
		rounds = atoi(argv[1]);
	if (argc > 2)
		races = atoi(argv[2]);
	if (argc > 3)
		nstops = atoi(argv[3]);
	setvbuf(stdout, NULL, _IOLBF, 0);
	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	if (sh == MAP_FAILED) {
		printf("thrtest: mmap: %s\n", strerror(errno));
		return 1;
	}

	calls();
	stress(rounds);
	stops(nstops);
	drops(races);

	if (failures == 0)
		printf("thrtest: all ok\n");
	else
		printf("thrtest: %d failures\n", failures);
	return failures != 0;
}

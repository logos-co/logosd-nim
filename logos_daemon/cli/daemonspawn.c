/* `logosctl daemon start`'s spawn of logosd (Tier 5; DECISIONS G88's third
   follow-up, G560), in C so the spawn attributes and file actions have the
   platform's exact layout, as the Module Host spawn's (runtime/hostspawn.c).
   posix_spawn only, never fork.

   logosd gets:
   - a session of its own (POSIX_SPAWN_SETSID): no controlling terminal, and
     no signal sent to the shell's process group or session reaches it;
   - fd 0 from /dev/null, and the log on fds 1 and 2;
   - the session directory as its working directory: every path logosd reads
     is absolute, so nothing reads it, but a core file lands there, owner-only,
     and logosd holds no directory of the shell's;
   - the file mask 077: logosd sets its own files' modes, a module's files
     take the mask;
   - no other descriptor: every descriptor of logosctl's from 3 up is made
     close-on-exec first, on every system, then POSIX_SPAWN_CLOEXEC_DEFAULT
     on Darwin and posix_spawn_file_actions_addclosefrom_np(3) on glibc 2.34
     and later close what is left. A pipe of the caller's that logosd held
     would keep a command substitution around logosctl waiting until logosd
     ends;
   - an empty signal mask and the default action for every signal, whatever
     logosctl inherited: an ignored SIGHUP (nohup), SIGINT or SIGQUIT (a
     shell's background job) or SIGTERM would survive the exec and logosd's
     sigwait would never see it, and an ignored SIGCHLD would reap its Module
     Hosts before it waits for them.

   logosctl is one thread when it calls this, so the file mask and, below
   glibc 2.29, the working directory are set around the spawn and put back. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "daemonspawn.h"

#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34))
#define LCN_HAVE_CLOSEFROM 1
#endif

#if (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 29))) || \
    defined(__APPLE__)
#define LCN_HAVE_ADDCHDIR 1
#endif

/* Darwin's flag closes every descriptor no file action names, so fds 1 and 2
   are named by their dup2 and fd 0 by its open. Bionic defines a flag of the
   same name with other semantics and has no addinherit_np. */
#if defined(__APPLE__) && defined(POSIX_SPAWN_CLOEXEC_DEFAULT)
#define LCN_HAVE_CLOEXEC_DEFAULT 1
#endif

static void cloexec_one(int fd) {
  int f = fcntl(fd, F_GETFD);
  if (f >= 0 && !(f & FD_CLOEXEC)) (void)fcntl(fd, F_SETFD, f | FD_CLOEXEC);
}

/* Every open descriptor from 3 up made close-on-exec: those the directory of
   open descriptors lists (Linux /proc/self/fd, Darwin /dev/fd), else each
   number up to the descriptor limit (at most 65536). */
static void cloexec_from_3(void) {
  const char *lists[] = {"/proc/self/fd", "/dev/fd"};
  for (size_t i = 0; i < sizeof lists / sizeof lists[0]; i++) {
    DIR *d = opendir(lists[i]);
    if (d == NULL) continue;
    int own = dirfd(d);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
      char *end = NULL;
      long fd = strtol(e->d_name, &end, 10);
      if (end == e->d_name || *end != '\0' || fd < 3 || fd == own) continue;
      cloexec_one((int)fd);
    }
    closedir(d);
    return;
  }
  long max = sysconf(_SC_OPEN_MAX);
  if (max < 0 || max > 65536) max = 65536;
  for (long fd = 3; fd < max; fd++) cloexec_one((int)fd);
}

int lcn_daemon_spawn(const char *path, char *const argv[], char *const envp[],
                     const char *dir, int log, int *pid_out) {
#ifndef POSIX_SPAWN_SETSID
  (void)path;
  (void)argv;
  (void)envp;
  (void)dir;
  (void)log;
  (void)pid_out;
  return -ENOSYS;
#else
  cloexec_from_3();
  /* A close-on-exec copy above 2, so neither dup2 meets itself (a dup2 onto
     itself would keep close-on-exec, or keep the log where it was). */
  int l = fcntl(log, F_DUPFD_CLOEXEC, 64);
  if (l < 0) return -(errno ? errno : EBADF);
  int r = 0;
  posix_spawn_file_actions_t fa;
  posix_spawnattr_t at;
  if ((r = posix_spawn_file_actions_init(&fa)) != 0) goto out;
  if ((r = posix_spawnattr_init(&at)) != 0) {
    posix_spawn_file_actions_destroy(&fa);
    goto out;
  }
  short flags = POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
#ifdef LCN_HAVE_CLOEXEC_DEFAULT
  flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
  sigset_t empty, dflt;
  sigemptyset(&empty);
  sigfillset(&dflt);
  sigdelset(&dflt, SIGKILL);
  sigdelset(&dflt, SIGSTOP);
  if ((r = posix_spawnattr_setflags(&at, flags)) != 0) goto done;
  if ((r = posix_spawnattr_setsigmask(&at, &empty)) != 0) goto done;
  if ((r = posix_spawnattr_setsigdefault(&at, &dflt)) != 0) goto done;
  if ((r = posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)) != 0)
    goto done;
  if ((r = posix_spawn_file_actions_adddup2(&fa, l, 1)) != 0) goto done;
  if ((r = posix_spawn_file_actions_adddup2(&fa, l, 2)) != 0) goto done;
#ifdef LCN_HAVE_CLOSEFROM
  if ((r = posix_spawn_file_actions_addclosefrom_np(&fa, 3)) != 0) goto done;
#endif
#ifdef LCN_HAVE_ADDCHDIR
  if ((r = posix_spawn_file_actions_addchdir_np(&fa, dir)) != 0) goto done;
#else
  int back = open(".", O_RDONLY | O_CLOEXEC);
  if (back < 0) {
    r = errno ? errno : EBADF;
    goto done;
  }
  if (chdir(dir) != 0) {
    r = errno ? errno : ENOENT;
    close(back);
    goto done;
  }
#endif
  mode_t mask = umask(077);
  pid_t pid = 0;
  r = posix_spawn(&pid, path, &fa, &at, argv, envp);
  umask(mask);
#ifndef LCN_HAVE_ADDCHDIR
  (void)fchdir(back);
  close(back);
#endif
  if (r == 0) *pid_out = (int)pid;
done:
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&at);
out:
  close(l);
  return r == 0 ? 0 : -r;
#endif
}

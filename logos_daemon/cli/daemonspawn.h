/* `logosctl daemon start`'s spawn of logosd: the prototype (daemonspawn.c;
   DECISIONS G560, I147).

   daemonspawn.c includes it, so the definition is checked against it, and
   daemonstart.nim's one declaration takes it with `header:`, so every Nim call
   is compiled against this prototype. */

#ifndef LCN_DAEMONSPAWN_H
#define LCN_DAEMONSPAWN_H

/* Starts `path` with `argv` and `envp` in a session of its own, in the
   directory `dir`, under the file mask 077, fd 0 from /dev/null and `log` on
   fds 1 and 2. On success it returns 0 and writes the child's pid to
   `*pid_out`. On failure it returns a negated errno: -ENOSYS where the
   platform's posix_spawn cannot start a session. */
int lcn_daemon_spawn(const char *path, char *const argv[], char *const envp[],
                     const char *dir, int log, int *pid_out);

#endif

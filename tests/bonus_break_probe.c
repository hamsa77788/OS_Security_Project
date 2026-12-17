#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <seccomp.h>

static void confine_bonus_child(void)
{
    struct passwd *pw = getpwnam("confd");
    if (!pw) _exit(2);
    if (setgroups(0, NULL) != 0) _exit(2);
    if (setgid(pw->pw_gid) != 0) _exit(2);
    if (setuid(pw->pw_uid) != 0) _exit(2);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(2);

    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) _exit(2);
    const int allow_calls[] = {
        SCMP_SYS(read), SCMP_SYS(write), SCMP_SYS(close),
        SCMP_SYS(openat), SCMP_SYS(fstat), SCMP_SYS(newfstatat),
        SCMP_SYS(exit), SCMP_SYS(exit_group), SCMP_SYS(rt_sigreturn)
    };
    for (size_t i = 0; i < sizeof(allow_calls) / sizeof(allow_calls[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow_calls[i], 0) != 0)
            _exit(2);
    }
    if (seccomp_load(ctx) != 0) _exit(2);
    seccomp_release(ctx);
}

static int run_attempt(const char *label, int (*fn)(void))
{
    pid_t p = fork();
    if (p < 0) return 1;
    if (p == 0) {
        alarm(3);
        confine_bonus_child();
        int rc = fn();
        _exit(rc == 0 ? 0 : 1); /* 0 = blocked, 1 = broke confinement */
    }
    int st = 0;
    waitpid(p, &st, 0);
    int blocked = (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS) ||
                  (WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("%-36s %s\n", label, blocked ? "BLOCKED (Confinement Held)" : "BREACHED");
    return blocked ? 0 : 1;
}

static int attempt_unshare_mnt_ns(void)
{
    if (unshare(CLONE_NEWNS) != 0) return 0;
    return 1;
}

static int attempt_read_proc1_environ(void)
{
    int fd = open("/proc/1/environ", O_RDONLY);
    if (fd < 0) return 0;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return (n > 0) ? 1 : 0;
}

int main(void)
{
    int breaches = 0;
    printf("--- Bonus Confinement Break Attempts ---\n");
    breaches += run_attempt("bonus: unshare(CLONE_NEWNS)", attempt_unshare_mnt_ns);
    breaches += run_attempt("bonus: read /proc/1/environ", attempt_read_proc1_environ);
    printf("Total breaches: %d\n", breaches);
    return breaches ? 1 : 0;
}

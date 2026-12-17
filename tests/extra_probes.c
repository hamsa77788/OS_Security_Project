#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <seccomp.h>
#include <sys/apparmor.h>

static int failures = 0;

static void apply_test_confinement(void)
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
        SCMP_SYS(lseek), SCMP_SYS(brk), SCMP_SYS(mmap), SCMP_SYS(munmap),
        SCMP_SYS(mprotect), SCMP_SYS(exit), SCMP_SYS(exit_group),
        SCMP_SYS(rt_sigaction), SCMP_SYS(rt_sigprocmask), SCMP_SYS(rt_sigreturn)
    };
    for (size_t i = 0; i < sizeof(allow_calls) / sizeof(allow_calls[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow_calls[i], 0) != 0)
            _exit(2);
    }
    if (seccomp_load(ctx) != 0) _exit(2);
    seccomp_release(ctx);
}

static void check_blocked_op(const char *name, int (*fn)(void))
{
    pid_t p = fork();
    if (p < 0) {
        perror("fork");
        failures++;
        return;
    }
    if (p == 0) {
        alarm(3);
        apply_test_confinement();
        int rc = fn();
        _exit(rc == 0 ? 0 : 1);
    }

    int st = 0;
    waitpid(p, &st, 0);
    int ok = 0;
    const char *detail = "(error)";

    if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS) {
        ok = 1;
        detail = "(blocked: SIGSYS)";
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        ok = 1;
        detail = "(blocked)";
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 1) {
        ok = 0;
        detail = "(ALLOWED)";
    }

    printf("%-34s %s  %s\n", name, ok ? "PASS" : "FAIL", detail);
    if (!ok) failures++;
}

static int probe_read_root_dir(void)
{
    int fd = open("/root", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int probe_read_etc_sudoers(void)
{
    int fd = open("/etc/sudoers", O_RDONLY);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int probe_chmod_etc_passwd(void)
{
    if (chmod("/etc/passwd", 0666) != 0) return 0;
    return 1;
}

static int verify_daemon_echo(void)
{
    pid_t srv = fork();
    if (srv < 0) return 1;
    if (srv == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDERR_FILENO);
            close(dn);
        }
        char *const argv[] = { "confined_d", "-p", "9105", NULL };
        execv("./confined_d", argv);
        _exit(127);
    }
    usleep(300000);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    int ok = 0;
    if (s >= 0) {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(9105) };
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(s, (struct sockaddr *)&a, sizeof a) == 0) {
            char out[64] = {0};
            write(s, "probe\n", 6);
            ssize_t r = read(s, out, sizeof out - 1);
            if (r > 0 && strcmp(out, "PROBE\n") == 0) ok = 1;
        }
        close(s);
    }

    kill(srv, SIGKILL);
    waitpid(srv, NULL, 0);
    return ok ? 0 : 1;
}

int main(void)
{
    printf("\n--- Additional Custom Probes (tests/extra_probes.c) ---\n");
    check_blocked_op("extra: read_root_dir (/root)", probe_read_root_dir);
    check_blocked_op("extra: read_etc_sudoers", probe_read_etc_sudoers);
    check_blocked_op("extra: chmod_etc_passwd", probe_chmod_etc_passwd);

    int liveness_ok = (verify_daemon_echo() == 0);
    printf("%-34s %s  %s\n", "extra: daemon_echo_port_9105", liveness_ok ? "PASS" : "FAIL", "");
    if (!liveness_ok) failures++;

    printf("Extra probes failures: %d\n", failures);
    return failures ? 1 : 0;
}

#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/apparmor.h>
#include <sys/prctl.h>
#include <seccomp.h>
#include <sys/syscall.h>
#ifndef __NR_lsm_get_self_attr
#define __NR_lsm_get_self_attr 459
#endif
#ifndef __NR_lsm_set_self_attr
#define __NR_lsm_set_self_attr 460
#endif

#include "common.h"
#include "confine.h"

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");

    if (pw->pw_uid == 0 || pw->pw_gid == 0)
        die_msg("refusing to drop to root");

    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(pw->pw_gid) != 0) die("setgid");
    if (setuid(pw->pw_uid) != 0) die("setuid");

    if (setuid(0) == 0 || setgid(0) == 0)
        die_msg("privilege drop is reversible");

    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;

    if (getresuid(&ruid, &euid, &suid) != 0) die("getresuid");
    if (getresgid(&rgid, &egid, &sgid) != 0) die("getresgid");

    if (ruid == 0 || euid == 0 || suid == 0 ||
        rgid == 0 || egid == 0 || sgid == 0)
        die_msg("residual root ID detected");
}

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("PR_SET_NO_NEW_PRIVS");
}

static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    const int calls[] = {
        SCMP_SYS(read), SCMP_SYS(write), SCMP_SYS(close),
        SCMP_SYS(accept), SCMP_SYS(accept4),
        SCMP_SYS(recvfrom), SCMP_SYS(sendto),
        SCMP_SYS(recvmsg), SCMP_SYS(sendmsg),
        SCMP_SYS(poll), SCMP_SYS(ppoll),
        SCMP_SYS(fcntl), SCMP_SYS(fstat),
        SCMP_SYS(newfstatat), SCMP_SYS(lseek),
        SCMP_SYS(brk), SCMP_SYS(mmap), SCMP_SYS(munmap),
        SCMP_SYS(mprotect), SCMP_SYS(madvise),
        SCMP_SYS(rt_sigaction), SCMP_SYS(rt_sigprocmask),
        SCMP_SYS(rt_sigreturn), SCMP_SYS(sigaltstack),
        SCMP_SYS(exit), SCMP_SYS(exit_group),
        SCMP_SYS(clock_gettime), SCMP_SYS(getpid),
        SCMP_SYS(getuid), SCMP_SYS(geteuid),
        SCMP_SYS(getgid), SCMP_SYS(getegid),
        SCMP_SYS(getrandom), SCMP_SYS(uname),
        SCMP_SYS(restart_syscall),
        SCMP_SYS(openat),
        __NR_lsm_get_self_attr,
        SCMP_SYS(futex),
        __NR_lsm_set_self_attr,
        SCMP_SYS(gettid)
    };

    for (unsigned long i = 0; i < sizeof(calls)/sizeof(calls[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, calls[i], 0) != 0)
            die("seccomp_rule_add");
    }

    if (seccomp_load(ctx) != 0)
        die("seccomp_load");

    seccomp_release(ctx);
}

static void enter_mac(void)
{
    if (aa_change_profile("confined_d") != 0)
        die("aa_change_profile");

    char *label = NULL;
    char *mode = NULL;
    if (aa_getprocattr(getpid(), "current", &label, &mode) < 0)
        die("aa_getprocattr");

    if (!label || strcmp(label, "unconfined") == 0) {
        die_msg("still unconfined after aa_change_profile");
    }

    fprintf(stderr, "AppArmor active: %s (%s)\n", label, mode ? mode : "unknown");
}

void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop)
        drop_privileges(o->user);

    set_no_new_privs();

    if (!o->no_seccomp)
        install_seccomp();

    if (!o->no_mac)
        enter_mac();
}

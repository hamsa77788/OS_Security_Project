# Seccomp Syscall Allowlist (`confined_d`)

Default action: `SCMP_ACT_KILL_PROCESS` (any syscall not explicitly allowed terminates the confined process immediately with `SIGSYS`, preventing fallback/error-handling bypasses after confinement).

| Syscall | Reason in `confined_d` |
| --- | --- |
| `read`, `write` | Read incoming TCP client data and write uppercased responses (`ECHO-UPPER`) / stderr logs. |
| `close` | Close accepted client sockets and temporary file descriptors cleanly. |
| `accept`, `accept4` | Accept incoming TCP connections on the pre-bound `127.0.0.1:PORT` socket. |
| `recvfrom`, `sendto`, `recvmsg`, `sendmsg` | Socket I/O operations used by libc/socket routines during connection handling. |
| `poll`, `ppoll` | I/O readiness polling when multiplexing or waiting on sockets. |
| `fcntl`, `fstat`, `newfstatat`, `lseek` | Inspect file descriptor flags/status and perform offset/metadata queries during runtime/NSS lookups. |
| `openat` | Required prior to/during early setup and NSS/attr lookups; restricted by AppArmor MAC policy (`deny /etc/shadow`, `deny /root/**`, `deny /home/**` except daemon binary). |
| `brk`, `mmap`, `munmap`, `mprotect`, `madvise` | Dynamic memory allocation, stack/heap management, and memory protection adjustments by the runtime/allocator. |
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack` | Signal handling setup (`SIGPIPE` handling) and return from signal handlers. |
| `exit`, `exit_group` | Terminate the process or probe child cleanly. |
| `clock_gettime`, `getrandom`, `uname` | Time queries, PRNG/stack canary/ASLR entropy reads, and system metadata queries. |
| `getpid`, `gettid`, `getuid`, `geteuid`, `getgid`, `getegid` | Query process/thread identifiers and confirm non-root user/group credentials. |
| `restart_syscall` | Resume interrupted system calls cleanly after signal handling. |
| `__NR_lsm_get_self_attr` (459), `__NR_lsm_set_self_attr` (460) | Modern Linux LSM kernel interface used by `libapparmor` (`aa_change_profile` and profile attribute inspection). |
| `futex` | Fast userspace locking/synchronization used by glibc and `libapparmor`. |

## Explicitly Excluded / Blocked Syscalls
- Process creation & execution: `execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3` (blocked by seccomp default-deny and AppArmor `deny /** x`).
- Privilege escalation / identity changes: `setuid`, `setreuid`, `setresuid`, `setgid`, `setregid`, `setresgid`, `setgroups` (blocked after privilege drop; `PR_SET_NO_NEW_PRIVS` also blocks setuid-on-exec).
- Dangerous sockets & mounts: `socket` for raw/AF_UNIX/non-stream is blocked by AppArmor and `socket` is not in the post-confinement allowlist; `mount`, `umount2`, `pivot_root`, `ptrace` are blocked.

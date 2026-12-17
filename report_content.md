# Design Report: Multi-Layer Confinement of `confined_d`

**Course:** Operating System Security (Fall 2026) — FCDS, Alexandria University  
**Instructor:** Dr. Saad Darwish | **TA:** Eng. Aly Sewelam  
**Service:** `confined_d` (`127.0.0.1:9000`, `-p PORT`, `ECHO-UPPER`) | **User:** `confd` (`UID 997`, `GID 981`)

## 1. Architecture & Startup Sequence
`confined_d` is a minimal single-process TCP service listening on `127.0.0.1:PORT` (default `9000`, overridable via `-p`). It converts each received line to uppercase (`ECHO-UPPER`), writes logs strictly to `stderr`, and closes on EOF or any line exceeding `1024` bytes without threads or `fork()` after confinement.

Startup follows the exact required order before entering `accept()`:
1. Parse CLI arguments (`-p PORT`, plus harness test/isolation switches only when invoked for testing).
2. Create and bind the listening TCP socket (`127.0.0.1:PORT`) while still `root`.
3. Open required pre-confinement resources before dropping privileges.
4. Drop privileges in strict order: `setgroups(0, NULL)`, `setgid(981)`, `setuid(997)` (checking every return value).
5. Verify irreversibility (`setuid(0)` and `setgid(0)` fail; real, effective, and saved IDs are non-root).
6. Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
7. Install the `libseccomp` allowlist filter with default action `SCMP_ACT_KILL_PROCESS`.
8. Enter AppArmor confinement in `enforce` mode (`policy/usr.local.bin.confined_d`).
9. Enter the `accept()` loop.

## 2. Core Design Questions

### 1. Why must the order be `setgroups`, `setgid`, `setuid`? What breaks otherwise?
`setgroups(0, NULL)` and `setgid(gid)` must run while credential-change capabilities are still held before `setuid(uid)` switches to `confd` (`UID 997`). If `setuid(uid)` runs first, supplementary groups can remain attached (`Groups` non-empty in `/proc/<pid>/status`), breaking least privilege and potentially granting group-based access.

### 2. Why is `NO_NEW_PRIVS` required before an unprivileged seccomp load?
`PR_SET_NO_NEW_PRIVS` (`1`) prevents the process and its descendants from acquiring new privileges across `execve` (such as setuid/setgid binaries or LSM transitions), ensuring privilege boundaries cannot be raised after confinement begins.

### 3. Why bind the socket before dropping privileges?
Binding before dropping privileges allows privileged ports (`< 1024`) when needed and completes socket setup during initialization so the daemon can drop privileges and apply seccomp and AppArmor before accepting client traffic.

### 4. What does each layer stop that the other two do not?
- **Privilege drop (`confd`, empty groups, no saved root):** Removes DAC root/group authority at the credential level even if a syscall or path were reached without MAC/seccomp blocking it.
- **Seccomp (`SCMP_ACT_KILL_PROCESS` allowlist):** Restricts allowed kernel syscalls and terminates (`SIGSYS`) forbidden syscalls like `execve`, `fork`/`clone`, `ptrace`, `mount`, or `chmod`.
- **AppArmor (`confined_d` in `enforce` mode):** Enforces path and network/capability policy under a mandatory label—blocking `/etc/shadow`, `/root/**`, `/home/**`, `capability`, raw/UDP/UNIX sockets, and execution (`deny /** x`) even on syscalls permitted by the allowlist.

### 5. Name one attack that still works against your confined daemon.
A local client permitted to connect to `127.0.0.1:9000` can cause application-level denial of service (for instance by holding a connection open with partial lines or sending high-rate traffic up to the `1024`-byte limit), delaying other clients in a sequential loop without escaping confinement or gaining root.

## 3. MAC Layer vs. DAC + Seccomp Alone
AppArmor enforces mandatory path and network-family restrictions (`deny /etc/shadow`, `deny /root/**`, `deny /home/**`, `deny /** x`, `network inet stream` only) on allowed syscalls such as `openat` or socket calls, where DAC only checks uid/gid/mode bits and seccomp filters syscall numbers rather than filesystem paths or MAC labels.

## 4. Bonus Deliverables

### A. Custom Confinement-Break Probes (`tests/bonus_break_probe.c`)
We added custom probes attempting `unshare(CLONE_NEWNS)` and reading `/proc/1/environ` after confinement; both were blocked (`0` breaches), confirming that namespace creation and sensitive `/proc` reads fail under confinement.

### B. Known Vulnerability Analysis (`CVE-2016-5195` — Dirty COW)
Dirty COW is a kernel copy-on-write race condition (`mm/gup.c`) allowing unprivileged writes to read-only memory mappings. `confined_d` stops post-exploitation privilege escalation via `execve` (`PR_SET_NO_NEW_PRIVS`), blocks disallowed syscalls (`seccomp`), avoids executing external binaries (`deny /** x`), and runs as `confd`; however, a true kernel memory-management bug inside the host kernel itself cannot be prevented purely by userspace/LSM rules without patching the kernel.

### C. Second AppArmor Profile (`policy/usr.bin.curl`)
Unlike `confined_d` (a local TCP server on `127.0.0.1:PORT` that drops from `root` to `confd` and writes only to `stderr`), `/usr/bin/curl` acts as an outbound client needing `ssl_certs` and optional user config/output paths while still enforcing `deny network raw`, `deny capability`, and `deny /** x`.

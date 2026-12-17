// Guard entrypoint: supervises the command and mediates file access.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define NATIVE_ARCH AUDIT_ARCH_X86_64
#define MACHINE "x86_64"
#elif defined(__aarch64__)
#define NATIVE_ARCH AUDIT_ARCH_AARCH64
#define MACHINE "aarch64"
#else
#error "guard supports native x86-64 and aarch64 only"
#endif

#define ARRAY_SIZE(items) (sizeof(items) / sizeof(*(items)))

// ---- State ----

static volatile pid_t child_pid;
static volatile sig_atomic_t child_exited;

// ---- Shared helpers ----

static int in_list(const char *value, const char *const *items, size_t count) {
    for (size_t i = 0; i < count; i++)
        if (!strcmp(value, items[i]))
            return 1;
    return 0;
}

// Reads one integer field from /proc/<pid>/status.
static int proc_status_int(pid_t pid, const char *field, int base) {
    char path[80], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *file = fopen(path, "re");
    if (!file) return -1;
    int value = -1;
    size_t field_len = strlen(field);
    while (fgets(line, sizeof(line), file)) {
        if (strncmp(line, field, field_len))
            continue;
        char *end;
        unsigned long parsed = strtoul(line + field_len, &end, base);
        if (end != line + field_len && parsed <= INT_MAX)
            value = (int)parsed;
        break;
    }
    fclose(file);
    return value;
}

// Checks if pid is the child or one of its descendants.
static int is_guarded_process(pid_t pid) {
    pid_t supervisor = getpid();
    for (int depth = 0; pid > 0 && depth < 1024; depth++) {
        if (pid == child_pid)
            return 1;
        int parent = proc_status_int(pid, "PPid:", 10);
        if (parent == pid)
            return 0;
        if (parent == supervisor)
            return 1;
        pid = parent;
    }
    return 0;
}

static pid_t thread_group(pid_t tid) {
    return proc_status_int(tid, "Tgid:", 10);
}

static int valid_request(int listener, uint64_t id) {
    return ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

// Reads from or writes to the target process memory.
static int copy_target_memory(pid_t pid, uint64_t addr, void *buf, size_t len, int write) {
    char path[80];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, (write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0)
        return errno;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write ?
            pwrite(fd, (char *)buf + done, len - done, (off_t)(addr + done)) :
            pread(fd, (char *)buf + done, len - done, (off_t)(addr + done));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            int error = n < 0 && errno != EIO ? errno : EFAULT;
            close(fd);
            return error;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}

static int read_target_memory(pid_t pid, uint64_t addr, void *buf, size_t len) {
    return copy_target_memory(pid, addr, buf, len, 0);
}

static int write_target_memory(pid_t pid, uint64_t addr, const void *buf, size_t len) {
    return copy_target_memory(pid, addr, (void *)buf, len, 1);
}

// Copies a path string from the target process.
static int read_target_path(pid_t pid, uint64_t addr, char out[4096]) {
    size_t pos = 0;
    while (pos < 4096) {
        size_t n = 256 - ((addr + pos) & 255);
        if (n > 4096 - pos)
            n = 4096 - pos;
        int error = read_target_memory(pid, addr + pos, out + pos, n);
        if (error)
            return error;
        if (memchr(out + pos, 0, n))
            return 0;
        pos += n;
    }
    return ENAMETOOLONG;
}

// Finds the path for an open file descriptor.
static int read_fd_path(int fd, char path[4096]) {
    char link[80];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, 4095);
    if (n < 0)
        return 0;
    path[n] = 0;
    return 1;
}

// Parses /proc/<pid> and returns the part after it.
static const char *proc_path_suffix(const char *path, int *pid) {
    int offset = 0;
    if (sscanf(path, "/proc/%d%n", pid, &offset) != 1)
        return NULL;
    return path + offset;
}

static int is_own_proc(const char *path, pid_t tid) {
    int pid;
    const char *suffix = proc_path_suffix(path, &pid);
    return suffix && pid == thread_group(tid) && (!*suffix || *suffix == '/');
}

static int is_own_exe_path(const char *path, pid_t tid) {
    pid_t group = thread_group(tid);
    char expected[96];
    snprintf(expected, sizeof(expected), "/proc/%d/exe", group);
    if (!strcmp(path, expected))
        return 1;
    snprintf(expected, sizeof(expected), "/proc/%d/task/%d/exe", group, tid);
    return !strcmp(path, expected);
}

// ---- Synthetic ----

// -- CPU info --
static cpu_set_t allowed_cpus;
static size_t allowed_cpus_size;
static char *cpuinfo_text;

static int setup_cpuinfo(void) {
    cpu_set_t available;
    if (sched_getaffinity(0, sizeof(available), &available))
        return -1;
    int count = CPU_COUNT(&available);
    if (!count) return -1;
    const char *limit = getenv("OPENCODE_GUARD_CPUS");
    if (limit) {
        char *end;
        errno = 0;
        long double value = strtold(limit, &end);
        if (*limit < '0' || *limit > '9' || *end || errno || value < 0)
            return -1;
        if (value > 0 && value < count)
            count = (int)value + (value > (int)value);
    }
    CPU_ZERO(&allowed_cpus);
    allowed_cpus_size = ((count + sizeof(unsigned long) * 8 - 1) /
                         (sizeof(unsigned long) * 8)) * sizeof(unsigned long);
    size_t length = (size_t)count * 128 + 1, used = 0;
    cpuinfo_text = malloc(length);
    if (!cpuinfo_text) return -1;
    for (int i = 0; i < count; i++) {
        CPU_SET(i, &allowed_cpus);
        int written = snprintf(cpuinfo_text + used, length - used,
                               "processor\t: %d\nmodel name\t: Sandbox CPU\n"
#ifdef __x86_64__
                               "flags\t\t: sse sse2 pni\n"
#endif
                               "\n", i);
        if (written < 0 || (size_t)written >= length - used) return -1;
        used += (size_t)written;
    }
    return 0;
}

// -- Uname --
static struct utsname sandbox_uname = {.sysname = "Linux",
                                       .nodename = "opencode",
                                       .release = "6.1.0-sandbox",
                                       .version = "#1 SMP",
                                       .machine = MACHINE,
                                       .domainname = "(none)"};

// -- Uptime --
static struct timespec sandbox_start;
static struct timespec sandbox_start_realtime;
static unsigned long long sandbox_start_boot_ticks;
static char uptime_text[128];

static int setup_uptime(void) {
    struct timespec boot;
    if (clock_gettime(CLOCK_MONOTONIC, &sandbox_start) ||
        clock_gettime(CLOCK_REALTIME, &sandbox_start_realtime) ||
        clock_gettime(CLOCK_BOOTTIME, &boot))
        return -1;
    sandbox_start_boot_ticks = (unsigned long long)boot.tv_sec * 100ULL +
                               (unsigned long long)boot.tv_nsec / 10000000ULL;
    return 0;
}

static uint64_t sandbox_uptime_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return 0;
    int64_t seconds = (int64_t)now.tv_sec - (int64_t)sandbox_start.tv_sec;
    int64_t nanoseconds = (int64_t)now.tv_nsec - (int64_t)sandbox_start.tv_nsec;
    int64_t total = seconds * 1000000000LL + nanoseconds;
    return total > 0 ? (uint64_t)total : 0;
}

static const char *uptime_file_text(void) {
    unsigned long long centiseconds = sandbox_uptime_ns() / 10000000ULL;
    unsigned long long count = (unsigned long long)CPU_COUNT(&allowed_cpus);
    if (!count) count = 1;
    unsigned long long idle = centiseconds * count;
    snprintf(uptime_text, sizeof(uptime_text), "%llu.%02llu %llu.%02llu\n",
             centiseconds / 100, centiseconds % 100, idle / 100, idle % 100);
    return uptime_text;
}

// -- /proc/stat --
static char *stat_text;
static size_t stat_text_size;

static const char *stat_file_text(void) {
    unsigned long long ticks = sandbox_uptime_ns() / 10000000ULL;
    int count = CPU_COUNT(&allowed_cpus);
    if (count < 1) count = 1;
    size_t size = (size_t)(count + 2) * 128 + 512;
    if (size > stat_text_size) {
        char *next = realloc(stat_text, size);
        if (!next)
            return NULL;
        stat_text = next;
        stat_text_size = size;
    }
    size_t used = 0;
    unsigned long long total_idle = ticks * (unsigned long long)count;
    int n = snprintf(stat_text, size, "cpu  0 0 0 %llu 0 0 0 0 0 0\n", total_idle);
    if (n < 0 || (size_t)n >= size - used) return NULL;
    used += (size_t)n;
    for (int i = 0; i < count; i++) {
        n = snprintf(stat_text + used, size - used,
                     "cpu%d 0 0 0 %llu 0 0 0 0 0 0\n", i, ticks);
        if (n < 0 || (size_t)n >= size - used) return NULL;
        used += (size_t)n;
    }
    n = snprintf(stat_text + used, size - used,
                 "intr 0\n"
                 "ctxt 0\n"
                 "btime %lld\n"
                 "processes 0\n"
                 "procs_running 1\n"
                 "procs_blocked 0\n"
                 "softirq 0 0 0 0 0 0 0 0 0 0 0\n",
                 (long long)sandbox_start_realtime.tv_sec);
    return n < 0 || (size_t)n >= size - used ? NULL : stat_text;
}

// -- /proc/self/stat --
static char process_stat_text_buf[1024];

static const char *process_stat_text(int opened) {
    char raw[1024];
    ssize_t length = read(opened, raw, sizeof(raw) - 1);
    if (length <= 0)
        return NULL;
    raw[length] = 0;
    char *close = strrchr(raw, ')');
    if (!close)
        return NULL;
    size_t used = (size_t)(close - raw + 1);
    if (used >= sizeof(process_stat_text_buf))
        return NULL;
    memcpy(process_stat_text_buf, raw, used);
    char *save = NULL;
    char *token = strtok_r(close + 1, " \n", &save);
    int field = 3;
    while (token) {
        char number[24];
        const char *value = token;
        if (field == 22) {
            char *end;
            unsigned long long start = strtoull(token, &end, 10);
            if (end == token || *end)
                return NULL;
            start = start > sandbox_start_boot_ticks ?
                    start - sandbox_start_boot_ticks : 0;
            snprintf(number, sizeof(number), "%llu", start);
            value = number;
        } else if (field == 29 || field == 30 || field == 35 || field == 39) {
            value = "0";
        }
        int n = snprintf(process_stat_text_buf + used,
                         sizeof(process_stat_text_buf) - used, " %s", value);
        if (n < 0 || (size_t)n >= sizeof(process_stat_text_buf) - used)
            return NULL;
        used += (size_t)n;
        field++;
        token = strtok_r(NULL, " \n", &save);
    }
    if (field <= 39 || used + 1 >= sizeof(process_stat_text_buf))
        return NULL;
    process_stat_text_buf[used++] = '\n';
    process_stat_text_buf[used] = 0;
    return process_stat_text_buf;
}

// -- /etc/resolv.conf --
static const char *resolv_conf_text = "nameserver 1.1.1.1\n";
static dev_t resolv_device;
static ino_t resolv_inode;
static int resolv_known;

static void setup_resolv_conf(void) {
    const char *dns = getenv("OPENCODE_GUARD_DNS");
    if (dns) resolv_conf_text = dns;
    struct stat info;
    if (!stat("/etc/resolv.conf", &info)) {
        resolv_device = info.st_dev;
        resolv_inode = info.st_ino;
        resolv_known = 1;
    }
}

// -- File content --
static int sealed_memfd(const char *text) {
    int fd = syscall(SYS_memfd_create, "sandbox-info", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    size_t size = strlen(text);
    if (fd < 0 || write(fd, text, size) != (ssize_t)size || lseek(fd, 0, SEEK_SET) ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) {
        int error = errno;
        if (fd >= 0) close(fd);
        errno = error ? error : EIO;
        return -1;
    }
    return fd;
}

static const char *fake_file_text(const char *path, const struct stat *file) {
    if (!strcmp(path, "/proc/uptime"))
        return uptime_file_text();
    if (!strcmp(path, "/proc/stat"))
        return stat_file_text();
    if (!strcmp(path, "/proc/cpuinfo"))
        return cpuinfo_text;
    if ((resolv_known && file->st_dev == resolv_device &&
         file->st_ino == resolv_inode) || !strcmp(path, "/etc/resolv.conf"))
        return resolv_conf_text;
    return NULL;
}

// ---- Seccomp filter ----

static struct sock_filter filter[256];
static size_t filter_len;

static void emit(unsigned code, unsigned k) {
    filter[filter_len++] = (struct sock_filter){code, 0, 0, k};
}

static void emit_jump(unsigned code, unsigned k, unsigned char jt, unsigned char jf) {
    filter[filter_len++] = (struct sock_filter){code, jt, jf, k};
}

static void deny_syscall(int nr) {
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
}

static void broker_syscall(int nr) {
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    emit(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
}

static void open_syscall(int nr, int arg) {
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 4);
    emit(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[arg]));
    emit_jump(BPF_JMP | BPF_JSET | BPF_K, O_PATH, 0, 1);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    emit(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
}

static const int blocked_prctl_ops[] = {
    PR_SET_SECCOMP, PR_GET_SPECULATION_CTRL, PR_SET_SPECULATION_CTRL,
};

static const int denied_syscalls[] = {
    __NR_seccomp, __NR_io_uring_setup, __NR_io_uring_enter,
    __NR_io_uring_register, __NR_ptrace, __NR_process_vm_readv,
    __NR_process_vm_writev, __NR_pidfd_getfd, __NR_open_by_handle_at,
    __NR_name_to_handle_at, __NR_mount, __NR_umount2, __NR_move_mount,
    __NR_open_tree, __NR_fsopen, __NR_fsconfig, __NR_fsmount, __NR_fspick,
    __NR_mount_setattr, __NR_chroot, __NR_pivot_root, __NR_unshare,
    __NR_setns, __NR_bpf, __NR_perf_event_open, __NR_syslog,
#ifdef __NR_statmount
    __NR_statmount,
#endif
#ifdef __NR_listmount
    __NR_listmount,
#endif
    __NR_adjtimex, __NR_clock_adjtime, __NR_userfaultfd,
};

static const int brokered_syscalls[] = {
    __NR_sched_getaffinity,
#ifdef __NR_readlink
    __NR_readlink,
#endif
    __NR_readlinkat,
#ifdef __NR_creat
    __NR_creat,
#endif
    __NR_openat2,
#ifdef __NR_sysinfo
    __NR_sysinfo,
#endif
    __NR_uname,
};

struct open_syscall_rule {
    int nr;
    int arg;
};

static const struct open_syscall_rule open_syscalls[] = {
#ifdef __NR_open
    {__NR_open, 1},
#endif
    {__NR_openat, 2},
};

// Builds the seccomp filter for the workload process.
static void build_filter(void) {
    emit(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
#ifdef __x86_64__
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 5, 0);
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 0, 3);
    emit(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, 243, 0, 1);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#else
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif
    emit(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
#ifdef __x86_64__
    emit_jump(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif
    emit_jump(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0,
              (unsigned char)(1 + 2 * ARRAY_SIZE(blocked_prctl_ops) + 1));
    emit(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    for (size_t i = 0; i < ARRAY_SIZE(blocked_prctl_ops); i++) {
        emit_jump(BPF_JMP | BPF_JEQ | BPF_K, blocked_prctl_ops[i], 0, 1);
        emit(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    }
    emit(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    for (size_t i = 0; i < ARRAY_SIZE(denied_syscalls); i++)
        deny_syscall(denied_syscalls[i]);
    for (size_t i = 0; i < ARRAY_SIZE(brokered_syscalls); i++)
        broker_syscall(brokered_syscalls[i]);
    for (size_t i = 0; i < ARRAY_SIZE(open_syscalls); i++)
        open_syscall(open_syscalls[i].nr, open_syscalls[i].arg);
    emit(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
}

// ---- File access policy ----

static const char *const guarded_proc_files[] = {
    "cmdline", "environ", "statm",
};

static const char *const readable_proc_files[] = {
    "/proc/meminfo",
};

static const unsigned long blocked_fs_types[] = {
    SYSFS_MAGIC, CGROUP_SUPER_MAGIC, CGROUP2_SUPER_MAGIC,
};

static int is_blocked_fs(unsigned long type) {
    for (size_t i = 0; i < ARRAY_SIZE(blocked_fs_types); i++)
        if (type == blocked_fs_types[i])
            return 1;
    return 0;
}

// Checks an opened file and returns the allowed fd or -1.
static int decide_open(int opened, uint64_t flags, pid_t tid) {
    char path[4096];
    struct statfs fs;
    struct stat file;
    int pid = 0;
    if (!read_fd_path(opened, path) || fstatfs(opened, &fs) || fstat(opened, &file))
        goto deny;
    const char *text = fake_file_text(path, &file);
    if (fs.f_type == PROC_SUPER_MAGIC) {
        const char *suffix = proc_path_suffix(path, &pid);
        if (suffix && *suffix == '/' && is_guarded_process(pid)) {
            const char *name = suffix + 1;
            if (!strcmp(name, "stat")) {
                const char *stat = process_stat_text(opened);
                close(opened);
                if (!stat) {
                    errno = EACCES;
                    return -1;
                }
                return sealed_memfd(stat);
            }
            if (in_list(name, guarded_proc_files, ARRAY_SIZE(guarded_proc_files)))
                return opened;
        }
    }
    if (text) {
        close(opened);
        if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_TRUNC | O_CREAT))) {
            errno = EACCES;
            return -1;
        }
        return sealed_memfd(text);
    }
    if (fs.f_type == PROC_SUPER_MAGIC) {
        const char *suffix = proc_path_suffix(path, &pid);
        if (!in_list(path, readable_proc_files, ARRAY_SIZE(readable_proc_files)) &&
            (!S_ISDIR(file.st_mode) ||
             (strcmp(path, "/proc") && !is_own_proc(path, tid) &&
              !(suffix && !*suffix && is_guarded_process(pid)))))
            goto deny;
    } else if (is_blocked_fs(fs.f_type)) {
        goto deny;
    }
    return opened;
deny:
    close(opened);
    errno = EACCES;
    return -1;
}

// ---- Path and open helpers ----

// Replaces /proc/self and /proc/thread-self with real proc paths.
static int translate_proc_self(pid_t tid, char path[4096]) {
    const char *suffix = NULL;
    char root[80], translated[4096];
    if (!strncmp(path, "/proc/self/", 11) || !strcmp(path, "/proc/self")) {
        suffix = path + 10;
        snprintf(root, sizeof(root), "/proc/%d", thread_group(tid));
    } else if (!strncmp(path, "/proc/thread-self/", 18) || !strcmp(path, "/proc/thread-self")) {
        suffix = path + 17;
        snprintf(root, sizeof(root), "/proc/%d/task/%d", thread_group(tid), tid);
    }
    if (!suffix)
        return 0;
    int n = snprintf(translated, sizeof(translated), "%s%s", root, suffix);
    if (n < 0 || n >= (int)sizeof(translated))
        return ENAMETOOLONG;
    memcpy(path, translated, n + 1);
    return 0;
}

// Opens the caller's cwd or dirfd for relative path lookups.
static int open_caller_base(pid_t tid, int dir) {
    char path[80];
    if (dir == AT_FDCWD)
        snprintf(path, sizeof(path), "/proc/%d/cwd", tid);
    else
        snprintf(path, sizeof(path), "/proc/%d/fd/%d", tid, dir);
    return open(path, O_PATH | O_CLOEXEC);
}

// Returns AT_FDCWD for absolute paths, otherwise opens the caller base.
static int resolve_caller_base(pid_t tid, int dir, int absolute) {
    return absolute ? AT_FDCWD : open_caller_base(tid, dir);
}

// Returns the numeric target of /proc/self or /proc/thread-self.
static int read_self_link(const struct seccomp_notif *req, const char *path,
                          uint64_t out, uint64_t size) {
    char result[4096];
    pid_t group = thread_group(req->pid);
    int n = !strcmp(path, "/proc/self") ?
        snprintf(result, sizeof(result), "%d", group) :
        snprintf(result, sizeof(result), "%d/task/%d", group, req->pid);
    size_t count = size < (uint64_t)n ? (size_t)size : (size_t)n;
    int error = write_target_memory(req->pid, out, result, count);
    return error ? -error : (int)count;
}

// Handles readlink and readlinkat syscalls for the target process.
static int emulate_readlink(const struct seccomp_notif *req) {
    int dir = (int)req->data.args[0];
    uint64_t name = req->data.args[1], out = req->data.args[2], size = req->data.args[3];
#ifdef __NR_readlink
    if (req->data.nr == (uint32_t)__NR_readlink) {
        dir = AT_FDCWD;
        name = req->data.args[0];
        out = req->data.args[1];
        size = req->data.args[2];
    }
#endif
    if (!size)
        return -EINVAL;
    char path[4096], result[4096];
    int error = read_target_path(req->pid, name, path);
    if (error)
        return -error;
    if (!strcmp(path, "/proc/self") || !strcmp(path, "/proc/thread-self"))
        return read_self_link(req, path, out, size);
    error = translate_proc_self(req->pid, path);
    if (error)
        return -error;
    int base = resolve_caller_base(req->pid, dir, path[0] == '/');
    if (base < 0 && base != AT_FDCWD)
        return -EBADF;
    int fd = path[0] ? openat(base, path, O_PATH | O_NOFOLLOW | O_CLOEXEC) : dup(base);
    error = errno;
    if (base != AT_FDCWD)
        close(base);
    if (fd < 0)
        return -error;
    struct statfs fs;
    struct stat st;
    ssize_t n = -1;
    if (fstatfs(fd, &fs) || is_blocked_fs(fs.f_type))
        error = EACCES;
    else if (fstat(fd, &st) || !S_ISLNK(st.st_mode))
        error = EINVAL;
    else {
        n = readlinkat(fd, "", result, size < sizeof(result) ? size : sizeof(result));
        error = errno;
    }
    close(fd);
    if (n < 0)
        return -error;
    error = write_target_memory(req->pid, out, result, (size_t)n);
    return error ? -error : (int)n;
}

struct open_request {
    uint64_t path_addr;
    int dirfd;
    struct open_how how;
    int truncate;
    int requested_nonblock;
};

// Reads open/openat/openat2/creat arguments into one open_request.
static int decode_open_request(const struct seccomp_notif *req, struct open_request *out) {
    uint64_t ptr = req->data.args[1];
    int dir = (int)req->data.args[0];
    struct open_how how = {.flags = (unsigned int)req->data.args[2],
                           .mode = (mode_t)req->data.args[3]};
#ifdef __NR_open
    if (req->data.nr == (uint32_t)__NR_open) {
        ptr = req->data.args[0]; dir = AT_FDCWD;
        how.flags = (unsigned int)req->data.args[1]; how.mode = (mode_t)req->data.args[2];
    }
#endif
#ifdef __NR_creat
    if (req->data.nr == (uint32_t)__NR_creat) {
        ptr = req->data.args[0]; dir = AT_FDCWD;
        how.flags = O_CREAT | O_WRONLY | O_TRUNC; how.mode = (mode_t)req->data.args[1];
    }
#endif
    if (req->data.nr == (uint32_t)__NR_openat2) {
        if (req->data.args[3] != sizeof(how))
            return EINVAL;
        int error = read_target_memory(req->pid, req->data.args[2], &how, sizeof(how));
        if (error)
            return error;
    } else {
        how.mode &= 07777;
        if (!(how.flags & O_CREAT) && (how.flags & O_TMPFILE) != O_TMPFILE)
            how.mode = 0;
    }
    out->path_addr = ptr;
    out->dirfd = dir;
    out->how = how;
    return 0;
}

// Validates the request, reads its path, and gets the umask.
static int prepare_open_request(const struct seccomp_notif *req, int listener,
                                struct open_request *open, char path[4096], int *mask) {
    int error = decode_open_request(req, open);
    if (error)
        return error;
    if (open->how.flags & O_PATH)
        return ENOSYS;
    open->requested_nonblock = !!(open->how.flags & O_NONBLOCK);
    error = read_target_path(req->pid, open->path_addr, path);
    if (error)
        return error;
    if (!valid_request(listener, req->id))
        return ESRCH;
    if (!(open->how.resolve & RESOLVE_IN_ROOT) &&
        (error = translate_proc_self(req->pid, path)))
        return error;
    *mask = 077;
    if ((open->how.flags & O_CREAT) || (open->how.flags & O_TMPFILE) == O_TMPFILE) {
        *mask = proc_status_int(req->pid, "Umask:", 8);
        if (*mask < 0)
            return EACCES;
    }
    return 0;
}

// Opens the requested path and checks it with decide_open.
static int open_request_file(const struct seccomp_notif *req, struct open_request *open,
                             const char *path, int mask) {
    struct open_how *how = &open->how;
    int base = resolve_caller_base(req->pid, open->dirfd,
                                   path[0] == '/' && !(how->resolve & RESOLVE_IN_ROOT));
    if (base < 0 && base != AT_FDCWD) {
        errno = EBADF;
        return -1;
    }
    char basepath[4096];
    int own_exe_flags = !how->resolve &&
        !(how->flags & (O_NOFOLLOW | O_CREAT | O_TRUNC)) &&
        (how->flags & O_ACCMODE) == O_RDONLY;
    int own_exe = own_exe_flags &&
        ((base != AT_FDCWD && !strcmp(path, "exe") &&
          read_fd_path(base, basepath) && is_own_proc(basepath, req->pid) &&
          !strchr(basepath + 6, '/')) ||
         (path[0] == '/' && is_own_exe_path(path, req->pid)));
    if (!own_exe)
        how->resolve |= RESOLVE_NO_MAGICLINKS;
    how->flags |= O_NONBLOCK;
    open->truncate = !!(how->flags & O_TRUNC);
    how->flags &= ~O_TRUNC;
    umask(mask);
    int opened = syscall(SYS_openat2, base, path, how, sizeof(*how));
    int error = errno;
    umask(077);
    if (base != AT_FDCWD)
        close(base);
    if (opened < 0) {
        errno = error;
        return -1;
    }
    return decide_open(opened, how->flags | (open->truncate ? O_TRUNC : 0), req->pid);
}

// Applies truncate/nonblock flags and sends the fd to the caller.
static int finish_open(const struct seccomp_notif *req, int listener, int opened,
                       const struct open_request *open) {
    if (!valid_request(listener, req->id))
        return EACCES;
    if (open->truncate && (open->how.flags & O_ACCMODE) != O_RDONLY) {
        struct stat st;
        if (fstat(opened, &st))
            return errno;
        if (S_ISREG(st.st_mode) && ftruncate(opened, 0))
            return errno;
    }
    if (!open->requested_nonblock) {
        int flags = fcntl(opened, F_GETFL);
        if (flags < 0 || fcntl(opened, F_SETFL, flags & ~O_NONBLOCK))
            return errno;
    }
    struct seccomp_notif_addfd add = {
        .id = req->id,
        .flags = SECCOMP_ADDFD_FLAG_SEND,
        .srcfd = opened,
        .newfd_flags = open->how.flags & O_CLOEXEC,
    };
    return ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &add) < 0 ? errno : 0;
}

// Handles open/openat/openat2/creat syscalls for the target process.
static int emulate_open(const struct seccomp_notif *req, int listener) {
    struct open_request open;
    char path[4096];
    int mask;
    int error = prepare_open_request(req, listener, &open, path, &mask);
    if (error)
        return error;
    int opened = open_request_file(req, &open, path, mask);
    if (opened < 0)
        return errno;
    error = finish_open(req, listener, opened, &open);
    close(opened);
    return error;
}

// ---- Syscall handlers ----

static int handle_readlink(const struct seccomp_notif *req,
                           struct seccomp_notif_resp *resp, int listener) {
    (void)listener;
    int result = emulate_readlink(req);
    resp->error = result < 0 ? result : 0;
    resp->val = result < 0 ? 0 : result;
    return 0;
}

static int handle_uname(const struct seccomp_notif *req,
                        struct seccomp_notif_resp *resp, int listener) {
    (void)listener;
    resp->error = -write_target_memory(req->pid, req->data.args[0],
                                       &sandbox_uname, sizeof(sandbox_uname));
    return 0;
}

#ifdef __NR_sysinfo
static int handle_sysinfo(const struct seccomp_notif *req,
                          struct seccomp_notif_resp *resp, int listener) {
    (void)listener;
    struct sysinfo info;
    if (sysinfo(&info)) {
        resp->error = -errno;
        return 0;
    }
    info.uptime = (long)(sandbox_uptime_ns() / 1000000000ULL);
    resp->error = -write_target_memory(req->pid, req->data.args[0], &info, sizeof(info));
    return 0;
}
#endif

static int handle_sched_getaffinity(const struct seccomp_notif *req,
                                    struct seccomp_notif_resp *resp, int listener) {
    (void)listener;
    int pid = (int)req->data.args[0];
    int error = pid < 0 ? ESRCH : 0;
    if (!error && pid != 0 && pid != (int)req->pid &&
        thread_group(pid) != thread_group(req->pid) && !is_guarded_process(pid))
        error = kill(pid, 0) < 0 && errno == ESRCH ? ESRCH : EPERM;
    if (!error && req->data.args[1] < allowed_cpus_size)
        error = EINVAL;
    if (!error)
        error = write_target_memory(req->pid, req->data.args[2],
                                    &allowed_cpus, allowed_cpus_size);
    resp->error = -error;
    if (!error)
        resp->val = allowed_cpus_size;
    return 0;
}

static int handle_open(const struct seccomp_notif *req,
                       struct seccomp_notif_resp *resp, int listener) {
    int error = emulate_open(req, listener);
    if (!error)
        return 1;
    resp->error = -error;
    return 0;
}

struct syscall_handler {
    long nr;
    int (*handle)(const struct seccomp_notif *, struct seccomp_notif_resp *, int);
};

static const struct syscall_handler syscall_handlers[] = {
#ifdef __NR_readlink
    {__NR_readlink, handle_readlink},
#endif
    {__NR_readlinkat, handle_readlink},
    {__NR_uname, handle_uname},
#ifdef __NR_sysinfo
    {__NR_sysinfo, handle_sysinfo},
#endif
    {__NR_sched_getaffinity, handle_sched_getaffinity},
#ifdef __NR_open
    {__NR_open, handle_open},
#endif
#ifdef __NR_creat
    {__NR_creat, handle_open},
#endif
    {__NR_openat, handle_open},
    {__NR_openat2, handle_open},
};

static const struct syscall_handler *find_handler(long nr) {
    for (size_t i = 0; i < ARRAY_SIZE(syscall_handlers); i++)
        if (syscall_handlers[i].nr == nr)
            return &syscall_handlers[i];
    return NULL;
}

// ---- Supervisor loop ----

static void child_exit_signal(int sig) {
    (void)sig;
    child_exited = 1;
}

static void forward_signal(int sig) {
    if (child_pid > 0)
        kill(child_pid, sig);
}

static void stop_child(pid_t child, int *status) {
    kill(child, SIGKILL);
    waitpid(child, status, 0);
}

// Reaps finished children and reports when the main child exited.
static int reap_children(pid_t child, int *status) {
    pid_t reaped;
    while ((reaped = waitpid(-1, status, WNOHANG)) > 0 && reaped != child);
    return reaped == child;
}

// Sends a seccomp reply if the request is still valid.
static void send_response(int listener, uint64_t id,
                          const struct seccomp_notif_resp *resp) {
    if (!valid_request(listener, id))
        return;
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, resp) && errno != ENOENT)
        fprintf(stderr, "guard: reply failed: %s\n", strerror(errno));
}

// Finds and runs the handler for a seccomp notification.
static void handle_notification(const struct seccomp_notif *req,
                                struct seccomp_notif_resp *resp, int listener) {
    const struct syscall_handler *handler = find_handler(req->data.nr);
    if (!handler) {
        resp->error = -ENOSYS;
        send_response(listener, req->id, resp);
        return;
    }
    if (!handler->handle(req, resp, listener))
        send_response(listener, req->id, resp);
}

// Installs the filter, sends the listener, and execs the command.
static void run_child(char **argv, int sync_fd, pid_t supervisor) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != supervisor)
        _exit(125);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        _exit(125);
    struct sock_fprog program = {.len = filter_len, .filter = filter};
    int listener = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                           SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (listener < 0) {
        perror("guard: cannot install filter");
        _exit(125);
    }
    fcntl(listener, F_SETFD, FD_CLOEXEC);
    if (write(sync_fd, &listener, sizeof(listener)) != sizeof(listener))
        _exit(125);
    execvp(argv[1], &argv[1]);
    perror("guard: exec");
    _exit(127);
}

static int receive_listener(int fd) {
    int listener = -1;
    if (read(fd, &listener, sizeof(listener)) != sizeof(listener) || listener < 0)
        return -1;
    return listener;
}

// Handles seccomp notifications until the child exits.
static int supervise(pid_t child, int listener, const struct seccomp_notif_sizes *sizes) {
    struct seccomp_notif *req = calloc(1, sizes->seccomp_notif);
    struct seccomp_notif_resp *resp = calloc(1, sizes->seccomp_notif_resp);
    if (!req || !resp) {
        close(listener);
        stop_child(child, NULL);
        free(req);
        free(resp);
        return 1;
    }
    int status = 0;
    for (;;) {
        if (child_exited) {
            child_exited = 0;
            if (reap_children(child, &status))
                break;
        }
        struct pollfd pending = {.fd = listener, .events = POLLIN};
        int ready = poll(&pending, 1, 200);
        if (ready < 0 && errno != EINTR) {
            stop_child(child, &status);
            break;
        }
        if (ready <= 0 || !(pending.revents & POLLIN))
            continue;
        memset(req, 0, sizes->seccomp_notif);
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, req)) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            perror("guard: receive");
            stop_child(child, &status);
            break;
        }
        memset(resp, 0, sizes->seccomp_notif_resp);
        resp->id = req->id;
        if (!valid_request(listener, req->id))
            continue;
        handle_notification(req, resp, listener);
    }
    close(listener);
    free(req);
    free(resp);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// ---- Main entry ----

int main(int argc, char **argv) {
    if (strcmp(argv[0], "/opt/opencode-sandbox/guard")) {
        fprintf(stderr, "guard: run through opencode-sandbox\n");
        return 1;
    }
    umask(077);
    if (argc < 2) {
        fprintf(stderr, "guard: missing command placeholder\n");
        return 1;
    }
    if (setup_cpuinfo()) {
        fprintf(stderr, "guard: cannot determine CPU resources\n");
        return 1;
    }
    setup_resolv_conf();
    if (setup_uptime()) {
        perror("guard: uptime");
        return 1;
    }
    struct seccomp_notif_sizes sizes;
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes)) {
        perror("guard: seccomp notifications required");
        return 1;
    }
    int sync[2];
    if (pipe2(sync, O_CLOEXEC))
        return 1;
    struct sigaction action = {.sa_handler = child_exit_signal};
    sigemptyset(&action.sa_mask);
    sigaction(SIGCHLD, &action, NULL);
    build_filter();
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)) {
        perror("guard: subreaper");
        return 1;
    }
    pid_t supervisor = getpid();
    pid_t child = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (child < 0)
        return 1;
    if (!child)
        run_child(argv, sync[1], supervisor);
    child_pid = child;
    action.sa_handler = forward_signal;
    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGWINCH};
    for (size_t i = 0; i < ARRAY_SIZE(signals); i++)
        sigaction(signals[i], &action, NULL);
    int listener = receive_listener(sync[0]);
    close(sync[0]);
    close(sync[1]);
    if (listener < 0) {
        stop_child(child, NULL);
        fprintf(stderr, "guard: startup failed\n");
        return 125;
    }
    return supervise(child, listener, &sizes);
}

/* Container entrypoint: broker file content and synthetic system information.
 * Procfs is denied except synthetic records and guarded-tree process data.
 * Requires the launcher's namespaces; not a hardware-anonymity boundary. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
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

/* ---- System-call rules and sandbox identity ---- */

static unsigned long memory_bytes;
static cpu_set_t cpu_mask;
static size_t cpu_mask_size;
static char *cpu_info;
static volatile pid_t target_pid;
static int block_log = -1;
static unsigned long long start_ticks;
static time_t start_seconds;
static int offline;

static int proc_number(pid_t pid, const char *field, int base) {
    char name[80], line[256];
    snprintf(name, sizeof(name), "/proc/%d/status", pid);
    FILE *file = fopen(name, "re");
    if (!file)
        return -1;
    int value = -1;
    while (fgets(line, sizeof(line), file)) {
        if (strncmp(line, field, strlen(field)))
            continue;
        char *end;
        unsigned long parsed = strtoul(line + strlen(field), &end, base);
        if (end != line + strlen(field) && parsed <= INT_MAX)
            value = (int)parsed;
        break;
    }
    fclose(file);
    return value;
}

static unsigned long long clock_ticks(void) {
    struct timespec now;
    clock_gettime(CLOCK_BOOTTIME, &now);
    unsigned long ticks = sysconf(_SC_CLK_TCK);
    return (unsigned long long)now.tv_sec * ticks +
           (unsigned long long)now.tv_nsec * ticks / 1000000000;
}

/* Only the guarded command's process tree may expose process records. */
static int guarded_process(pid_t pid) {
    pid_t supervisor = getpid();
    for (int depth = 0; pid > 0 && depth < 1024; depth++) {
        if (pid == target_pid)
            return 1;
        int parent = proc_number(pid, "PPid:", 10);
        if (parent == pid)
            return 0;
        /* Detached children are reparented to the supervisor. */
        if (parent == supervisor)
            return 1;
        pid = parent;
    }
    return 0;
}

static int available_resources(void) {
    struct sysinfo info;
    cpu_set_t available;
    if (sysinfo(&info) || sched_getaffinity(0, sizeof(available), &available))
        return -1;
    memory_bytes = info.totalram * info.mem_unit;
    int count = CPU_COUNT(&available);
    if (!count)
        return -1;
    const char *limit = getenv("OPENCODE_GUARD_CPUS");
    if (limit) {
        char *end;
        errno = 0;
        long double value = strtold(limit, &end);
        if (*limit < '0' || *limit > '9' || *end || errno || value < 0)
            return -1;
        if (value > 0 && value < count) {
            count = (int)value;
            if (value > count)
                count++;
        }
    }
    CPU_ZERO(&cpu_mask);
    cpu_mask_size = ((count + sizeof(unsigned long) * 8 - 1) /
                     (sizeof(unsigned long) * 8)) * sizeof(unsigned long);
    size_t length = (size_t)count * 128 + 1, used = 0;
    cpu_info = malloc(length);
    if (!cpu_info)
        return -1;
    for (int i = 0; i < count; i++) {
        CPU_SET(i, &cpu_mask);
        used += snprintf(cpu_info + used, length - used,
                         "processor\t: %d\nmodel name\t: Sandbox CPU\n"
#ifdef __x86_64__
                         "flags\t\t: sse sse2 pni\n"
#endif
                         "\n", i);
    }
    return 0;
}

/* Parse runtime memory units without accepting overflow. */
static int parse_memory_limit(void) {
    const char *text = getenv("OPENCODE_GUARD_MEMORY");
    if (!text)
        return 0;
    if (*text < '0' || *text > '9')
        return -1;
    char *end;
    errno = 0;
    long double value = strtold(text, &end);
    if (errno || value < 0)
        return -1;
    while (*end == ' ')
        end++;
    unsigned power = 0;
    if (*end && *end != 'b' && *end != 'B') {
        const char *units = "kKmMgGtTpP", *unit = strchr(units, *end++);
        if (!unit)
            return -1;
        power = (unit - units) / 2 + 1;
    }
    if (*end == 'b' || *end == 'B')
        end++;
    if (*end)
        return -1;
    while (power) {
        value *= 1024;
        power--;
    }
    if (value > ULONG_MAX)
        return -1;
    if (value && value < memory_bytes)
        memory_bytes = (unsigned long)value;
    return 0;
}

/* Read the offline mode. */
static void parse_offline(void) {
    const char *value = getenv("OPENCODE_GUARD_OFFLINE");
    if (value && !strcmp(value, "1"))
        offline = 1;
}

/* Offline verdict for one socket address: 0 allows it, otherwise an errno. */
static int offline_verdict(int family, const uint8_t *b) {
    static const uint8_t zeros[16] = {0};
    if (family == AF_INET6 && !memcmp(b, zeros, 10) &&
        b[10] == 0xFF && b[11] == 0xFF) {
        family = AF_INET;                               /* IPv4-mapped */
        b += 12;
    }
    if (family == AF_INET)
        return b[0] == 127 || b[0] == 10 ||            /* loopback, 10/8 */
               b[0] == 169 ||                          /* link-local */
               (b[0] == 172 && (b[1] & 0xF0) == 0x10) ||   /* 172.16/12 */
               (b[0] == 192 && b[1] == 168) ||         /* 192.168/16 */
               (b[0] == 100 && (b[1] & 0xC0) == 0x40)     /* 100.64/10 */
                   ? 0 : EHOSTUNREACH;
    if (!memcmp(b, zeros, 15) && b[15] < 2)
        return 0;                                       /* :: and ::1 */
    return (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) ||   /* fe80::/10 */
           b[0] == 0xFC || b[0] == 0xFD                 /* fc00::/7 */
               ? 0 : EHOSTUNREACH;
}

/* Ask the guard to check file opens and hide host-only details. */
#define DENY_SYSCALL(n) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
#define BROKER_SYSCALL(n) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##n, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)
/* O_PATH is metadata-only. Inspect scalar flags in-kernel, without a race. */
#define OPEN_SYSCALL(n, arg) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##n, 0, 4), \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[arg])), \
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_PATH, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)

static const struct sock_filter filter[] = {
    /* Only handle calls made for this processor type. */
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
#ifdef __x86_64__
    /* 32-bit Wine sets its TLS before it can run. Allow only that i386
     * setup call; every other i386 syscall stays unavailable. */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 5, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 243, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
#else
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
#endif
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef __x86_64__
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
#endif
    /* Do not let the command replace this filter. */
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 8),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SECCOMP, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_SPECULATION_CTRL, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_SPECULATION_CTRL, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    DENY_SYSCALL(seccomp),
    DENY_SYSCALL(io_uring_setup),
    DENY_SYSCALL(io_uring_enter),
    DENY_SYSCALL(io_uring_register),
    DENY_SYSCALL(ptrace),
    DENY_SYSCALL(process_vm_readv),
    DENY_SYSCALL(process_vm_writev),
    DENY_SYSCALL(pidfd_getfd),
    DENY_SYSCALL(open_by_handle_at),
    DENY_SYSCALL(name_to_handle_at),
    DENY_SYSCALL(mount),
    DENY_SYSCALL(umount2),
    DENY_SYSCALL(move_mount),
    DENY_SYSCALL(open_tree),
    DENY_SYSCALL(fsopen),
    DENY_SYSCALL(fsconfig),
    DENY_SYSCALL(fsmount),
    DENY_SYSCALL(fspick),
    DENY_SYSCALL(mount_setattr),
    DENY_SYSCALL(chroot),
    DENY_SYSCALL(pivot_root),
    DENY_SYSCALL(unshare),
    DENY_SYSCALL(setns),
    DENY_SYSCALL(bpf),
    DENY_SYSCALL(perf_event_open),
    DENY_SYSCALL(syslog),
#ifdef __NR_statmount
    DENY_SYSCALL(statmount),
#endif
#ifdef __NR_listmount
    DENY_SYSCALL(listmount),
#endif
    DENY_SYSCALL(adjtimex),
    DENY_SYSCALL(clock_adjtime),
    DENY_SYSCALL(userfaultfd),
    BROKER_SYSCALL(statfs),
    BROKER_SYSCALL(fstatfs),
    BROKER_SYSCALL(sched_getaffinity),
    BROKER_SYSCALL(getcpu),
    BROKER_SYSCALL(times),
#ifdef __NR_readlink
    BROKER_SYSCALL(readlink),
#endif
    BROKER_SYSCALL(readlinkat),
#ifdef __NR_open
    OPEN_SYSCALL(open, 1),
#endif
#ifdef __NR_creat
    BROKER_SYSCALL(creat),
#endif
    OPEN_SYSCALL(openat, 2),
    BROKER_SYSCALL(openat2),
    BROKER_SYSCALL(uname),
    BROKER_SYSCALL(sysinfo),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};

/* Built at startup when offline mode appends the connection rules. */
static struct sock_filter offline_filter[sizeof(filter) / sizeof(*filter) + 6];

/* ---- Read the command's request and process details ---- */

/* Check that a file request is still current. */
static int valid(int listener, uint64_t id) {
    return ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

/* Copy data to or from the command; return an errno on failure. */
static int target_memory(pid_t pid, uint64_t addr, void *buf, size_t len, int to_target) {
    size_t done = 0;
    while (done < len) {
        struct iovec local = {(char *)buf + done, len - done};
        struct iovec remote = {(void *)(uintptr_t)(addr + done), len - done};
        ssize_t n = syscall(to_target ? SYS_process_vm_writev : SYS_process_vm_readv,
                            pid, &local, 1, &remote, 1, 0);
        if (n < 0 && errno == EINTR)
            continue;
        /* Read arguments when direct memory access is unavailable. */
        if (n < 0 && (errno == EFAULT || errno == EPERM) && !to_target) {
            char name[80];
            snprintf(name, sizeof(name), "/proc/%d/mem", pid);
            int fd = open(name, O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                return errno;
            do {
                n = pread(fd, (char *)buf + done, len - done, (off_t)(addr + done));
            } while (n < 0 && errno == EINTR);
            int error = errno;
            close(fd);
            if (n < 0)
                return error == EIO ? EFAULT : error;
        }
        if (n <= 0)
            return n < 0 ? errno : EFAULT;
        done += (size_t)n;
    }
    return 0;
}

/* Inspect one address argument of a guarded connect, sendto or sendmsg. */
static int check_offline_address(pid_t pid, uint64_t address, uint64_t length) {
    if (!offline || !address || length < 2)
        return 0;
    uint8_t storage[24] = {0};                     /* sockaddr_in6 covers both families */
    if (target_memory(pid, address, storage,
                      length < sizeof(storage) ? length : sizeof(storage), 0))
        return 0;
    uint16_t family;
    memcpy(&family, storage, sizeof(family));
    if (family == AF_INET)
        return offline_verdict(AF_INET, storage + 4);
    if (family == AF_INET6)
        return offline_verdict(AF_INET6, storage + 8);
    return 0;                                      /* unix sockets and netlink */
}

/* Safely copy a file name from the command. */
static int target_path(pid_t pid, uint64_t addr, char out[4096]) {
    size_t pos = 0;
    while (pos < 4096) {
        size_t n = 256 - ((addr + pos) & 255);
        if (n > 4096 - pos)
            n = 4096 - pos;
        int error = target_memory(pid, addr + pos, out + pos, n, 0);
        if (error)
            return error;
        if (memchr(out + pos, 0, n))
            return 0;
        pos += n;
    }
    return ENAMETOOLONG;
}

/* Check the opened file itself, not just the name used to reach it. */
static int fd_path(int fd, char path[4096]) {
    char name[80];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(name, path, 4095);
    if (n < 0)
        return 0;
    path[n] = 0;
    return 1;
}

/* A thread may refer to its thread group through /proc/self. */
static pid_t target_group(pid_t tid) {
    return proc_number(tid, "Tgid:", 10);
}

static int own_proc(const char *path, pid_t tid) {
    char root[80];
    snprintf(root, sizeof(root), "/proc/%d", target_group(tid));
    size_t n = strlen(root);
    return !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

static int check_open(int fd, pid_t tid) {
    struct stat file;
    struct statfs fs;
    if (fstat(fd, &file) || S_ISFIFO(file.st_mode) || fstatfs(fd, &fs))
        return 0;
    if (fs.f_type == PROC_SUPER_MAGIC) {
        char path[4096];
        /* Own process directory listings contain namespace-local PIDs and
         * filenames only. Content opens remain independently checked. */
        if (!fd_path(fd, path))
            return 0;
        int pid = 0, offset = 0;
        if (S_ISDIR(file.st_mode))
            return !strcmp(path, "/proc") || own_proc(path, tid) ||
                (sscanf(path, "/proc/%d%n", &pid, &offset) == 1 &&
                 !path[offset] && guarded_process(pid));
        return sscanf(path, "/proc/%d/%n", &pid, &offset) == 1 && offset &&
               (!strcmp(path + offset, "cmdline") ||
                !strcmp(path + offset, "environ")) && guarded_process(pid);
    }
    return fs.f_type != SYSFS_MAGIC &&
           fs.f_type != CGROUP_SUPER_MAGIC && fs.f_type != CGROUP2_SUPER_MAGIC;
}

/* Synthetic content is immutable, including through mmap and inherited fds. */
static int content_fd(const char *text) {
    int fd = syscall(SYS_memfd_create, "sandbox-info", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0)
        return -1;
    size_t size = strlen(text);
    if (write(fd, text, size) == (ssize_t)size && lseek(fd, 0, SEEK_SET) == 0 &&
        !fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL))
        return fd;
    int error = errno;
    close(fd);
    errno = error ? error : EIO;
    return -1;
}

static int same_file(int fd, const char *name) {
    struct stat a, b;
    return !fstat(fd, &a) && !stat(name, &b) &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

/* Match the resolved object, not the spelling supplied by an untrusted task. */
static int synthetic_file(int opened, uint64_t flags) {
    char path[4096];
    struct statfs fs;
    if (!fd_path(opened, path) || fstatfs(opened, &fs)) {
        close(opened);
        errno = EACCES;
        return -1;
    }
    const char *text = NULL;
    char process[8192];
    char *dynamic = NULL;
    int pid = 0, offset = 0;
    if (fs.f_type == PROC_SUPER_MAGIC &&
        sscanf(path, "/proc/%d/%n", &pid, &offset) == 1 && offset &&
        !strcmp(path + offset, "stat") && guarded_process(pid)) {
        /* Preserve process identity and ownership, not boot time, CPU number,
         * kernel addresses, device identifiers or scheduler metadata. */
        char original[8192];
        ssize_t n = pread(opened, original, sizeof(original) - 1, 0);
        if (n <= 0)
            goto invalid;
        original[n] = 0;
        char *end = strrchr(original, ')');
        if (!end || end[1] != ' ')
            goto invalid;
        size_t used = (size_t)(end - original + 1);
        memcpy(process, original, used);
        char *save = NULL;
        char *part = strtok_r(end + 2, " \n", &save);
        for (int field = 3; field <= 52; field++) {
            if (!part)
                goto invalid;
            const char *value = "0";
            char ticks[32];
            if ((field >= 3 && field <= 6) || field == 14 || field == 15 ||
                field == 20 || field == 23 || field == 24)
                value = part;
            if (field == 18)
                value = "20";
            if (field == 22) {
                unsigned long long actual = strtoull(part, NULL, 10);
                snprintf(ticks, sizeof(ticks), "%llu", actual > start_ticks ? actual - start_ticks : 1);
                value = ticks;
            }
            int count = snprintf(process + used, sizeof(process) - used, " %s", value);
            if (count < 0 || (size_t)count >= sizeof(process) - used)
                goto invalid;
            used += count;
            part = strtok_r(NULL, " \n", &save);
        }
        process[used++] = '\n';
        process[used] = 0;
        text = process;
    }
    else if (fs.f_type == PROC_SUPER_MAGIC &&
             sscanf(path, "/proc/%d/%n", &pid, &offset) == 1 && offset &&
             !strcmp(path + offset, "statm") && guarded_process(pid)) {
        ssize_t n = pread(opened, process, sizeof(process) - 1, 0);
        if (n <= 0)
            goto invalid;
        process[n] = 0;
        unsigned long long size, resident, shared, code, library, data, dirty;
        if (sscanf(process, "%llu %llu %llu %llu %llu %llu %llu",
                   &size, &resident, &shared, &code, &library, &data, &dirty) != 7)
            goto invalid;
        snprintf(process, sizeof(process), "%llu %llu 0 0 0 %llu 0\n",
                 size, resident, data);
        text = process;
    }
    else if (fs.f_type == PROC_SUPER_MAGIC && !strcmp(path, "/proc/cpuinfo"))
        text = cpu_info;
    else if (fs.f_type == PROC_SUPER_MAGIC && !strcmp(path, "/proc/meminfo")) {
        /* Report the guard's memory budget, not current host usage. */
        unsigned long kb = memory_bytes / 1024;
        snprintf(process, sizeof(process),
                 "MemTotal:       %lu kB\n"
                 "MemFree:        %lu kB\n"
                 "MemAvailable:   %lu kB\n"
                 "Buffers:             0 kB\n"
                 "Cached:              0 kB\n"
                 "SwapCached:          0 kB\n"
                 "Active:              0 kB\n"
                 "Inactive:            0 kB\n"
                 "Active(anon):        0 kB\n"
                 "Inactive(anon):      0 kB\n"
                 "Active(file):        0 kB\n"
                 "Inactive(file):      0 kB\n"
                 "Unevictable:         0 kB\n"
                 "Mlocked:             0 kB\n"
                 "SwapTotal:           0 kB\n"
                 "SwapFree:            0 kB\n"
                 "Dirty:               0 kB\n"
                 "Writeback:           0 kB\n"
                 "AnonPages:           0 kB\n"
                 "Mapped:              0 kB\n"
                 "Shmem:               0 kB\n"
                 "KReclaimable:        0 kB\n"
                 "Slab:                0 kB\n"
                 "SReclaimable:        0 kB\n"
                 "SUnreclaim:          0 kB\n"
                 "KernelStack:         0 kB\n"
                 "PageTables:          0 kB\n"
                 "NFS_Unstable:        0 kB\n"
                 "Bounce:              0 kB\n"
                 "WritebackTmp:        0 kB\n"
                 "CommitLimit:    %lu kB\n"
                 "Committed_AS:        0 kB\n"
                 "VmallocTotal:        0 kB\n"
                 "VmallocUsed:         0 kB\n"
                 "VmallocChunk:        0 kB\n"
                 "Percpu:              0 kB\n"
                 "HardwareCorrupted:   0 kB\n"
                 "AnonHugePages:       0 kB\n"
                 "ShmemHugePages:      0 kB\n"
                 "ShmemPmdMapped:      0 kB\n"
                 "FileHugePages:       0 kB\n"
                 "FilePmdMapped:       0 kB\n"
                 "HugePages_Total:     0\n"
                 "HugePages_Free:      0\n"
                 "HugePages_Rsvd:      0\n"
                 "HugePages_Surp:      0\n"
                 "Hugepagesize:     2048 kB\n"
                 "Hugetlb:             0 kB\n"
                 "DirectMap4k:         0 kB\n"
                 "DirectMap2M:         0 kB\n"
                 "DirectMap1G:         0 kB\n",
                 kb, kb, kb, kb);
        text = process;
    }
    else if (fs.f_type == PROC_SUPER_MAGIC && !strcmp(path, "/proc/stat")) {
        /* Boot time is the guard's start, matching sysinfo uptime and the
         * synthetic process start times. CPU time is reported as idle. */
        int cpus = CPU_COUNT(&cpu_mask);
        unsigned long long elapsed = clock_ticks() - start_ticks;
        size_t length = (size_t)(cpus + 1) * 128 + 64;
        dynamic = malloc(length);
        if (!dynamic)
            goto invalid;
        size_t used = 0;
        for (int cpu = -1; cpu < cpus; cpu++) {
            char name[32];
            if (cpu < 0)
                snprintf(name, sizeof(name), "cpu");
            else
                snprintf(name, sizeof(name), "cpu%d", cpu);
            unsigned long long idle = cpu < 0 ? elapsed * cpus : elapsed;
            int count = snprintf(dynamic + used, length - used,
                                 "%s 0 0 0 %llu 0 0 0 0 0 0\n", name, idle);
            if (count < 0 || (size_t)count >= length - used)
                goto invalid;
            used += count;
        }
        int count = snprintf(dynamic + used, length - used,
                             "btime %lld\n", (long long)start_seconds);
        if (count < 0 || (size_t)count >= length - used)
            goto invalid;
        text = dynamic;
    }
    else if (same_file(opened, "/etc/hostname"))
        text = "opencode\n";
    else if (same_file(opened, "/etc/hosts"))
        text = "127.0.0.1 localhost opencode\n::1 localhost ip6-localhost opencode\n";
    else if (same_file(opened, "/etc/resolv.conf"))
        text = "nameserver 1.1.1.1\n";
    else if (same_file(opened, "/etc/machine-id") || same_file(opened, "/var/lib/dbus/machine-id"))
        text = "00000000000000000000000000000000\n";
    if (!text)
        return opened;
    close(opened);
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_TRUNC | O_CREAT))) {
        free(dynamic);
        errno = EACCES;
        return -1;
    }
    int result = content_fd(text);
    free(dynamic);
    return result;
invalid:
    free(dynamic);
    close(opened);
    errno = EACCES;
    return -1;
}

/* ---- Mediating file opens ---- */

static int caller_path(pid_t tid, char path[4096]) {
    const char *suffix = NULL;
    char root[80], translated[4096];
    if (!strncmp(path, "/proc/self/", 11) || !strcmp(path, "/proc/self")) {
        suffix = path + 10;
        snprintf(root, sizeof(root), "/proc/%d", target_group(tid));
    } else if (!strncmp(path, "/proc/thread-self/", 18) || !strcmp(path, "/proc/thread-self")) {
        suffix = path + 17;
        snprintf(root, sizeof(root), "/proc/%d/task/%d", target_group(tid), tid);
    }
    if (!suffix)
        return 0;
    int n = snprintf(translated, sizeof(translated), "%s%s", root, suffix);
    if (n < 0 || n >= (int)sizeof(translated))
        return ENAMETOOLONG;
    memcpy(path, translated, n + 1);
    return 0;
}

static int caller_base(pid_t tid, int dir) {
    char name[80];
    if (dir == AT_FDCWD)
        snprintf(name, sizeof(name), "/proc/%d/cwd", tid);
    else
        snprintf(name, sizeof(name), "/proc/%d/fd/%d", tid, dir);
    return open(name, O_PATH | O_CLOEXEC);
}

static int validate_filesystem(const struct seccomp_notif *req) {
    int fd;
    if (req->data.nr == (uint32_t)__NR_fstatfs) {
        if ((int)req->data.args[0] < 0)
            return EBADF;
        fd = caller_base(req->pid, (int)req->data.args[0]);
        if (fd < 0)
            return EBADF;
    } else {
        char path[4096];
        int error = target_path(req->pid, req->data.args[0], path);
        if (!error)
            error = caller_path(req->pid, path);
        if (error)
            return error;
        int base = path[0] == '/' ? AT_FDCWD : caller_base(req->pid, AT_FDCWD);
        fd = openat(base, path, O_PATH | O_CLOEXEC);
        error = errno;
        if (base != AT_FDCWD)
            close(base);
        if (fd < 0)
            return error;
    }
    close(fd);
    return 0;
}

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
    int error = target_path(req->pid, name, path);
    if (error)
        return -error;
    if (!strcmp(path, "/proc/self") || !strcmp(path, "/proc/thread-self")) {
        int n = !strcmp(path, "/proc/self") ?
            snprintf(result, sizeof(result), "%d", target_group(req->pid)) :
            snprintf(result, sizeof(result), "%d/task/%d", target_group(req->pid), req->pid);
        size_t count = size < (uint64_t)n ? (size_t)size : (size_t)n;
        error = target_memory(req->pid, out, result, count, 1);
        return error ? -error : (int)count;
    }
    /* Readlink must observe the caller's exe/cwd, not the broker's. */
    error = caller_path(req->pid, path);
    if (error)
        return -error;
    int base = AT_FDCWD;
    if (path[0] != '/') {
        base = caller_base(req->pid, dir);
        if (base < 0)
            return -EBADF;
    }
    int fd = path[0] ? openat(base, path, O_PATH | O_NOFOLLOW | O_CLOEXEC) : dup(base);
    error = errno;
    if (base != AT_FDCWD)
        close(base);
    if (fd < 0)
        return -error;
    struct statfs fs;
    struct stat st;
    ssize_t n = -1;
    if (fstatfs(fd, &fs) || fs.f_type == SYSFS_MAGIC ||
        fs.f_type == CGROUP_SUPER_MAGIC || fs.f_type == CGROUP2_SUPER_MAGIC)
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
    error = target_memory(req->pid, out, result, n, 1);
    return error ? -error : (int)n;
}

/* Copy arguments, pin the base, open and check the actual file, then inject it.
 * Return zero once ADDFD has replied to the caller, or an errno to send back. */
static int emulate_open(const struct seccomp_notif *req, int listener) {
    uint64_t ptr = req->data.args[1];
    int dir = (int)req->data.args[0];
    struct open_how how = {.flags = (unsigned int)req->data.args[2],
                           .mode = (mode_t)req->data.args[3]};
#ifdef __NR_open
    if (req->data.nr == (uint32_t)__NR_open) {
        ptr = req->data.args[0];
        dir = AT_FDCWD;
        how.flags = (unsigned int)req->data.args[1];
        how.mode = (mode_t)req->data.args[2];
    }
#endif
#ifdef __NR_creat
    if (req->data.nr == (uint32_t)__NR_creat) {
        ptr = req->data.args[0];
        dir = AT_FDCWD;
        how.flags = O_CREAT | O_WRONLY | O_TRUNC;
        how.mode = (mode_t)req->data.args[1];
    }
#endif
    if (req->data.nr == (uint32_t)__NR_openat2) {
        if (req->data.args[3] != sizeof(how))
            return EINVAL;
        int error = target_memory(req->pid, req->data.args[2], &how, sizeof(how), 0);
        if (error)
            return error;
    } else {
        how.mode &= 07777;
        if (!(how.flags & O_CREAT) && (how.flags & O_TMPFILE) != O_TMPFILE)
            how.mode = 0;
    }
    /* ADDFD cannot transfer O_PATH; pointer-based flags cannot safely CONTINUE.
     * Let callers fall back to open/openat for metadata-only handles. */
    if (how.flags & O_PATH)
        return ENOSYS;
    int requested_nonblock = !!(how.flags & O_NONBLOCK);
    char path[4096];
    int err = target_path(req->pid, ptr, path);
    if (err)
        return err;
    if (!valid(listener, req->id))
        return ESRCH;
    /* /proc/self is relative to the notifying process, not this supervisor. */
    if (!(how.resolve & RESOLVE_IN_ROOT) && (err = caller_path(req->pid, path)))
        return err;
    int mask = 077;
    if ((how.flags & O_CREAT) || (how.flags & O_TMPFILE) == O_TMPFILE) {
        mask = proc_number(req->pid, "Umask:", 8);
        if (mask < 0)
            return EACCES;
    }
    int base = AT_FDCWD;
    /* IN_ROOT uses dirfd even for absolute paths. Pin it before resolving. */
    if (path[0] != '/' || (how.resolve & RESOLVE_IN_ROOT)) {
        base = caller_base(req->pid, dir);
        if (base < 0)
            return EBADF;
    }
    /* No proc magic-link shortcuts, and no FIFO may stall the broker. */
    /* The one magic link allowed is the caller's own executable, needed for
     * executable hashing. Pin its proc directory before following it. Never
     * permit fd/root/cwd links or relax explicit caller resolution flags. */
    char basepath[4096];
    int own_exe = base != AT_FDCWD && !strcmp(path, "exe") &&
        fd_path(base, basepath) && own_proc(basepath, req->pid) &&
        !strchr(basepath + 6, '/') && !how.resolve &&
        !(how.flags & (O_NOFOLLOW | O_CREAT | O_TRUNC)) &&
        (how.flags & O_ACCMODE) == O_RDONLY;
    if (!own_exe)
        how.resolve |= RESOLVE_NO_MAGICLINKS;
    how.flags |= O_NONBLOCK;
    int truncate = !!(how.flags & O_TRUNC);
    how.flags &= ~O_TRUNC;
    umask(mask);
    int opened = syscall(SYS_openat2, base, path, &how, sizeof(how));
    err = errno;
    umask(077);
    if (base != AT_FDCWD)
        close(base);
    if (opened < 0)
        return err;
    opened = synthetic_file(opened, how.flags | (truncate ? O_TRUNC : 0));
    if (opened < 0)
        return errno;
    err = EACCES;
    if (!valid(listener, req->id) || !check_open(opened, req->pid))
        goto done;
    if (truncate && (how.flags & O_ACCMODE) != O_RDONLY) {
        /* O_TRUNC is ignored for FIFOs and terminal devices, and device
         * nodes must not be truncated just because the caller passed it. */
        struct stat st;
        if (fstat(opened, &st)) {
            err = errno;
            goto done;
        }
        if (S_ISREG(st.st_mode) && ftruncate(opened, 0)) {
            err = errno;
            goto done;
        }
    }
    if (!requested_nonblock) {
        int flags = fcntl(opened, F_GETFL);
        if (flags < 0 || fcntl(opened, F_SETFL, flags & ~O_NONBLOCK)) {
            err = errno;
            goto done;
        }
    }
    struct seccomp_notif_addfd add = {
        .id = req->id,
        .flags = SECCOMP_ADDFD_FLAG_SEND,
        .srcfd = opened,
        .newfd_flags = how.flags & O_CLOEXEC,
    };
    err = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &add) < 0 ? errno : 0;
done:
    close(opened);
    return err;
}

/* ---- Start the command and handle its requests ---- */

static volatile sig_atomic_t finished;
static void child_done(int sig) {
    (void)sig;
    finished = 1;
}
static void forward_signal(int sig) {
    if (target_pid > 0)
        kill(target_pid, sig);
}

static void log_blocked(const struct seccomp_notif *req, int error) {
    if (block_log < 0 || (error != EACCES && error != EPERM && error != ELOOP))
        return;
    const char *call = req->data.nr == (uint32_t)__NR_open ? "open" :
                       req->data.nr == (uint32_t)__NR_openat ? "openat" : "openat2";
    char path[4096];
    uint64_t address = req->data.args[req->data.nr == (uint32_t)__NR_open ? 0 : 1];
    if (target_path(req->pid, address, path))
        strcpy(path, "<unreadable>");
    for (char *p = path; *p; p++)
        if ((unsigned char)*p < 32 || (unsigned char)*p == 127)
            *p = '?';
    time_t now = time(NULL);
    struct tm tm;
    char stamp[32];
    gmtime_r(&now, &tm);
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tm);
    dprintf(block_log, "%s: Blocked:%s %s %s\n", stamp, path, call, strerror(error));
}

/* Keep the current log plus five numbered runs. */
#define LOG_BACKUPS 5
static void log_name(const char *path, int index, char out[PATH_MAX]) {
    size_t len = strlen(path);
    if (len > 4 && !strcmp(path + len - 4, ".log"))
        snprintf(out, PATH_MAX, "%.*s.%d.log", (int)(len - 4), path, index);
    else
        snprintf(out, PATH_MAX, "%s.%d", path, index);
}
static void rotate_log(const char *path) {
    char from[PATH_MAX], to[PATH_MAX];
    for (int i = LOG_BACKUPS - 1; i >= 1; i--) {
        log_name(path, i - 1, from);
        log_name(path, i, to);
        rename(from, to);
    }
    log_name(path, 0, to);
    rename(path, to);
}

int main(int argc, char **argv) {
    const char *sandbox = getenv("OPENCODE_SANDBOX");
    if (strcmp(argv[0], "/opt/opencode-sandbox/guard") ||
        !sandbox || strcmp(sandbox, "1")) {
        fprintf(stderr, "guard: run through opencode-sandbox\n");
        return 1;
    }
    umask(077);
    if (argc < 2) {
        fprintf(stderr, "guard: missing command placeholder\n");
        return 1;
    }
    if (available_resources()) {
        fprintf(stderr, "guard: cannot determine available resources\n");
        return 1;
    }
    if (parse_memory_limit()) {
        fprintf(stderr, "guard: invalid OPENCODE_GUARD_MEMORY\n");
        return 1;
    }
    parse_offline();
    start_ticks = clock_ticks();
    start_seconds = time(NULL);
    const char *log_path = getenv("OPENCODE_GUARD_LOG");
    if (log_path && *log_path) {
        rotate_log(log_path);
        block_log = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (block_log < 0) {
            perror("guard: open block log");
            return 1;
        }
    }
    struct seccomp_notif_sizes sizes;
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes)) {
        perror("guard: seccomp notifications required");
        return 1;
    }
    struct seccomp_notif *req = calloc(1, sizes.seccomp_notif);
    struct seccomp_notif_resp *resp = calloc(1, sizes.seccomp_notif_resp);
    if (!req || !resp)
        return 1;
    int sock[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sock))
        return 1;
    /* Both sides inherit the message layout for the one listener transfer. */
    char data = 0, control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {&data, 1};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control,
                         .msg_controllen = sizeof(control)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    struct sigaction action = {.sa_handler = child_done};
    sigemptyset(&action.sa_mask);
    sigaction(SIGCHLD, &action, NULL);
    /* Append the connection rules to the static filter when offline. */
    size_t filter_length = sizeof(filter) / sizeof(filter[0]);
    struct sock_filter *active_filter = (struct sock_filter *)filter;
    if (offline) {
        const struct sock_filter rules[] = {
            BROKER_SYSCALL(connect),
            BROKER_SYSCALL(sendto),
            BROKER_SYSCALL(sendmsg),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        memcpy(offline_filter, filter, (filter_length - 1) * sizeof(*filter));
        memcpy(offline_filter + filter_length - 1, rules, sizeof(rules));
        active_filter = offline_filter;
        filter_length += sizeof(rules) / sizeof(*rules);
    }
    /* Adopt detached Wine servers even when Docker's init is PID 1. */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)) {
        perror("guard: subreaper");
        return 1;
    }
    pid_t supervisor = getpid(), child = fork();
    if (child < 0)
        return 1;
    if (!child) {
        /* The child installs the filter, then starts OpenCode. */
        close(sock[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != supervisor)
            _exit(125);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
            _exit(125);
        struct sock_fprog program = {.len = filter_length,
                                     .filter = active_filter};
        int listener = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
        if (listener < 0) {
            perror("guard: cannot install filter");
            _exit(125);
        }
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &listener, sizeof(listener));
        if (sendmsg(sock[1], &msg, 0) != 1)
            _exit(125);
        close(listener);
        close(sock[1]);
        execvp("opencode", &argv[1]);
        perror("guard: exec");
        _exit(127);
    }
    close(sock[1]);
    target_pid = child;
    action.sa_handler = forward_signal;
    const int signals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGWINCH};
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++)
        sigaction(signals[i], &action, NULL);
    int listener = -1;
    if (recvmsg(sock[0], &msg, MSG_CMSG_CLOEXEC) == 1 &&
        msg.msg_controllen >= CMSG_LEN(sizeof(int)) &&
        c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
        c->cmsg_len == CMSG_LEN(sizeof(int)))
        memcpy(&listener, CMSG_DATA(c), sizeof(listener));
    close(sock[0]);
    if (listener < 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        fprintf(stderr, "guard: startup failed\n");
        return 125;
    }
    struct timespec boot_time;
    clock_gettime(CLOCK_MONOTONIC, &boot_time);
    int status = 0;
    for (;;) {
        if (finished) {
            finished = 0;
            pid_t reaped;
            while ((reaped = waitpid(-1, &status, WNOHANG)) > 0)
                if (reaped == child)
                    break;
            if (reaped == child)
                break;
        }
        struct pollfd pending = {.fd = listener, .events = POLLIN};
        int ready = poll(&pending, 1, 200);
        if (ready < 0 && errno != EINTR) {
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            break;
        }
        if (ready <= 0 || !(pending.revents & POLLIN))
            continue;
        /* Clear old data before reading the next request. */
        memset(req, 0, sizes.seccomp_notif);
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, req)) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            perror("guard: receive");
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            break;
        }
        memset(resp, 0, sizes.seccomp_notif_resp);
        resp->id = req->id;
        if (!valid(listener, req->id))
            continue;
        if (req->data.nr == (uint32_t)__NR_readlinkat
#ifdef __NR_readlink
            || req->data.nr == (uint32_t)__NR_readlink
#endif
        ) {
            int result = emulate_readlink(req);
            if (result < 0)
                resp->error = result;
            else
                resp->val = result;
        } else if (req->data.nr == (uint32_t)__NR_uname) {
            struct utsname info = {.sysname = "Linux",
                                   .nodename = "opencode",
                                   .release = "6.1.0-sandbox",
                                   .version = "#1 SMP",
                                   .machine = MACHINE,
                                   .domainname = "(none)"};
            resp->error = -target_memory(req->pid, req->data.args[0], &info, sizeof(info), 1);
        } else if (req->data.nr == (uint32_t)__NR_sysinfo) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            struct sysinfo info = {.uptime = now.tv_sec - boot_time.tv_sec,
                                   .totalram = memory_bytes,
                                   .freeram = memory_bytes,
                                   .procs = 1,
                                   .mem_unit = 1};
            resp->error = -target_memory(req->pid, req->data.args[0], &info, sizeof(info), 1);
        } else if (req->data.nr == (uint32_t)__NR_sched_getaffinity) {
            /* The ABI returns the kernel mask size, not the supplied size. */
            resp->error = req->data.args[1] < cpu_mask_size ? -EINVAL :
                -target_memory(req->pid, req->data.args[2], &cpu_mask, cpu_mask_size, 1);
            if (!resp->error)
                resp->val = cpu_mask_size;
        } else if (req->data.nr == (uint32_t)__NR_getcpu) {
            unsigned zero = 0;
            for (int i = 0; i < 2 && !resp->error; i++)
                if (req->data.args[i])
                    resp->error = -target_memory(req->pid, req->data.args[i],
                                                 &zero, sizeof(zero), 1);
        } else if (req->data.nr == (uint32_t)__NR_times) {
            struct tms info = {0};
            if (req->data.args[0])
                resp->error = -target_memory(req->pid, req->data.args[0], &info, sizeof(info), 1);
            resp->val = clock_ticks() - start_ticks;
        } else if (req->data.nr == (uint32_t)__NR_connect ||
                   req->data.nr == (uint32_t)__NR_sendto) {
            uint64_t index = req->data.nr == (uint32_t)__NR_connect ? 1 : 4;
            resp->error = -check_offline_address(req->pid, req->data.args[index],
                                                 req->data.args[index + 1]);
        } else if (req->data.nr == (uint32_t)__NR_sendmsg) {
            struct msghdr header;
            resp->error = target_memory(req->pid, req->data.args[1], &header,
                                        sizeof(header), 0)
                             ? 0
                             : -check_offline_address(req->pid,
                                                      (uint64_t)(uintptr_t)header.msg_name,
                                                      header.msg_namelen);
        } else if (req->data.nr == (uint32_t)__NR_statfs ||
                   req->data.nr == (uint32_t)__NR_fstatfs) {
            /* Never query backing storage: capacity, usage, fsid and inode
             * counts fingerprint the host. Report a fixed virtual volume. */
            struct statfs info = {.f_type = TMPFS_MAGIC, .f_bsize = 4096,
                                  .f_blocks = 1048576, .f_bfree = 524288,
                                  .f_bavail = 524288, .f_files = 1048576,
                                  .f_ffree = 524288, .f_namelen = 255,
                                  .f_frsize = 4096};
            int error = validate_filesystem(req);
            resp->error = error ? -error : -target_memory(req->pid, req->data.args[1],
                                                          &info, sizeof(info), 1);
        } else {
            resp->error = -emulate_open(req, listener);
            if (!resp->error)
                continue;
            log_blocked(req, -resp->error);
        }
        if (valid(listener, req->id) &&
            ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, resp) && errno != ENOENT)
            fprintf(stderr, "guard: reply failed: %s\n", strerror(errno));
    }
    close(listener);
    free(req);
    free(resp);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

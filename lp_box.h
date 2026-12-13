#ifndef LP_BOX_H
#define LP_BOX_H

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#if defined(_WIN32) && defined(LPB_BUILD_DLL)
#define LPB_API __declspec(dllexport)
#elif defined(_WIN32) && defined(LPB_USE_DLL)
#define LPB_API __declspec(dllimport)
#else
#define LPB_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef intptr_t lpb_ssize_t;

typedef enum {
        LPB_PERM_NONE = 0,
        LPB_PERM_READ = 1u << 0,
        LPB_PERM_WRITE = 1u << 1,
        LPB_PERM_EXEC = 1u << 2
} lpb_perm_t;

typedef struct {
        const char *path;
        uint32_t perms;
} lpb_rule_t;

typedef enum {
        LPB_OK = 0,
        LPB_ERR_INVALID_ARG,
        LPB_ERR_SPAWN_FAILED,
        LPB_ERR_SANDBOX_SETUP,
        LPB_ERR_TIMEOUT,
        LPB_ERR_OOM_KILLED,
        LPB_ERR_OUTPUT_LIMIT,
        LPB_ERR_CPU_LIMIT,
        LPB_ERR_IO,
        LPB_ERR_SYSTEM
} lpb_err_t;

typedef enum {
        LPB_STDIN = 0,
        LPB_STDOUT = 1,
        LPB_STDERR = 2
} lpb_stream_t;

#define LPB_MAX_RULES 64

typedef enum {
        LPB_ISOLATION_DEFAULT = 0,
        LPB_ISOLATION_NONE,
        LPB_ISOLATION_PIDNS,
        LPB_ISOLATION_PIDNS_PROC,
        LPB_ISOLATION_REQUIRE
} lpb_isolation_t;

typedef enum {
        LPB_NET_NONE = 0,
        LPB_NET_LOOPBACK,
        LPB_NET_HOST
} lpb_net_mode_t;

typedef enum {
        LPB_UNIX_NONE = 0,
        LPB_UNIX_ABSTRACT,
        LPB_UNIX_PATH_UNSAFE
} lpb_unix_mode_t;

enum {
        LPB_OPT_FILE_METADATA = 1u << 0,
        LPB_OPT_CHILD_PROCESSES = 1u << 1,
        LPB_OPT_CAPTURE_STDIN = 1u << 2,
        LPB_OPT_CAPTURE_STDOUT = 1u << 3,
        LPB_OPT_CAPTURE_STDERR = 1u << 4,
        LPB_OPT_INHERIT_STDIO = 1u << 5
};

typedef struct {
        size_t mem_bytes;
        size_t pids;
        size_t file_bytes;
        size_t stdout_bytes;
        size_t stderr_bytes;
        size_t output_bytes;
        uint32_t open_files;
        uint32_t timeout_ms;
        uint32_t cpu_ms;
} lpb_limits_t;

typedef struct {
        const char *exec_path;
        const char *const *argv;
        const char *const *envp;
        const char *work_dir;
        const char *scratch_dir;

        lpb_rule_t rules[LPB_MAX_RULES];
        size_t rule_count;

        uint32_t flags;
        uint8_t isolation;
        uint8_t net_mode;
        uint8_t unix_mode;
        uint8_t _reserved;

        lpb_limits_t limits;
} lpb_config_t;

typedef struct {
        uint32_t landlock_abi;
        bool have_netns;
        bool have_landlock_net;
        bool have_landlock_scope;
        bool have_seccomp_notify;
        bool have_kqueue_track;
        bool have_acl_journal;
} lpb_caps_t;

typedef enum {
        LPB_PRESET_STRICT = 0,
        LPB_PRESET_WORKSPACE,
        LPB_PRESET_NETWORK
} lpb_preset_t;

struct lpb_impl;

typedef struct {
        int exit_code;
        int os_error;
        bool timed_out;
        bool oom_killed;
        bool exited;
        bool signaled;
        int signal;
        bool pidns;
        bool proc_isolated;
        bool appcontainer;
        bool lpac;
        bool output_limit;
        bool cpu_limit;

        struct lpb_impl *_impl;
} lpb_t;

LPB_API void lpb_config_init(lpb_config_t *c);
LPB_API void lpb_config_init_preset(lpb_config_t *c, lpb_preset_t preset);
LPB_API lpb_err_t lpb_config_add_rule(lpb_config_t *c, const char *path,
                                      uint32_t perms);
LPB_API lpb_err_t lpb_executable_path(char *buf, size_t cap);
LPB_API void lpb_caps(lpb_caps_t *caps);

LPB_API const char *lpb_strerror(lpb_err_t err);

LPB_API lpb_err_t lpb_spawn(lpb_t *box, const lpb_config_t *cfg);
LPB_API lpb_err_t lpb_wait(lpb_t *box);
LPB_API lpb_err_t lpb_kill(lpb_t *box);

LPB_API lpb_ssize_t lpb_read(lpb_t *box, lpb_stream_t stream, void *buf,
                             size_t len);
LPB_API lpb_ssize_t lpb_write(lpb_t *box, lpb_stream_t stream,
                              const void *buf, size_t len);
LPB_API lpb_err_t lpb_close(lpb_t *box, lpb_stream_t stream);
LPB_API lpb_err_t lpb_close_stdin(lpb_t *box);
LPB_API intptr_t lpb_fd(const lpb_t *box, lpb_stream_t stream);
LPB_API intptr_t lpb_native_handle(const lpb_t *box, lpb_stream_t stream);
LPB_API lpb_err_t lpb_wait_io(lpb_t *box, int timeout_ms,
                              bool *stdout_ready, bool *stderr_ready);

LPB_API void lpb_destroy(lpb_t *box);

#ifdef __cplusplus
}
#endif

#endif

#ifdef LPB_IMPLEMENTATION

#include <errno.h>
#include <stdlib.h>
#include <string.h>

void lpb_config_init(lpb_config_t *c)
{
        if (!c)
                return;
        memset(c, 0, sizeof(*c));
        c->flags = LPB_OPT_CAPTURE_STDIN | LPB_OPT_CAPTURE_STDOUT |
                   LPB_OPT_CAPTURE_STDERR;
        c->isolation = LPB_ISOLATION_DEFAULT;
        c->net_mode = LPB_NET_NONE;
        c->unix_mode = LPB_UNIX_NONE;
        c->limits.pids = 0;
        c->limits.stdout_bytes = 64u * 1024u * 1024u;
        c->limits.stderr_bytes = 64u * 1024u * 1024u;
        c->limits.output_bytes = 128u * 1024u * 1024u;
        c->limits.cpu_ms = 0;
#ifdef _WIN32
        c->limits.open_files = 0;
#else
        c->limits.open_files = 1024;
#endif
}

void lpb_config_init_preset(lpb_config_t *c, lpb_preset_t preset)
{
        lpb_config_init(c);
        if (!c)
                return;
        if (preset == LPB_PRESET_WORKSPACE) {
                c->flags |= LPB_OPT_FILE_METADATA;
        } else if (preset == LPB_PRESET_NETWORK) {
                c->net_mode = LPB_NET_LOOPBACK;
        }
}

static bool lpb_opt(const lpb_config_t *cfg, uint32_t flag)
{
        return (cfg->flags & flag) != 0;
}

#ifdef __linux__
static bool lpb_want_pidns(const lpb_config_t *cfg)
{
        if (cfg->isolation == LPB_ISOLATION_NONE)
                return false;
        if (cfg->isolation == LPB_ISOLATION_DEFAULT)
                return true;
        return true;
}

static bool lpb_want_proc_isolation(const lpb_config_t *cfg)
{
        if (cfg->isolation == LPB_ISOLATION_DEFAULT)
                return true;
        return cfg->isolation == LPB_ISOLATION_PIDNS_PROC ||
               cfg->isolation == LPB_ISOLATION_REQUIRE;
}
#endif

#if !defined(__linux__)
static bool lpb_isolation_requested(const lpb_config_t *cfg)
{
        return cfg->isolation != LPB_ISOLATION_DEFAULT &&
               cfg->isolation != LPB_ISOLATION_NONE;
}
#endif

static bool lpb_net_enabled(const lpb_config_t *cfg)
{
        return cfg->net_mode != LPB_NET_NONE;
}

static bool lpb_unix_enabled(const lpb_config_t *cfg)
{
        return cfg->unix_mode != LPB_UNIX_NONE;
}

lpb_err_t lpb_config_add_rule(lpb_config_t *c, const char *path, uint32_t perms)
{
        if (!c || !path || !*path)
                return LPB_ERR_INVALID_ARG;
        if (perms & ~(uint32_t)(LPB_PERM_READ | LPB_PERM_WRITE | LPB_PERM_EXEC))
                return LPB_ERR_INVALID_ARG;
        if (c->rule_count >= LPB_MAX_RULES)
                return LPB_ERR_INVALID_ARG;
        c->rules[c->rule_count].path = path;
        c->rules[c->rule_count].perms = perms;
        c->rule_count++;
        return LPB_OK;
}

const char *lpb_strerror(lpb_err_t err)
{
        switch (err) {
        case LPB_OK: return "ok";
        case LPB_ERR_INVALID_ARG: return "invalid argument";
        case LPB_ERR_SPAWN_FAILED: return "spawn failed";
        case LPB_ERR_SANDBOX_SETUP: return "sandbox setup failed";
        case LPB_ERR_TIMEOUT: return "timed out";
        case LPB_ERR_OOM_KILLED: return "killed by oom";
        case LPB_ERR_OUTPUT_LIMIT: return "output limit reached";
        case LPB_ERR_CPU_LIMIT: return "cpu limit reached";
        case LPB_ERR_IO: return "i/o error";
        case LPB_ERR_SYSTEM: return "system error";
        }
        return "unknown error";
}

#ifdef __linux__

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <elf.h>

#if defined(__x86_64__)
#define LPB_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define LPB_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#define LPB_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
#define LPB_AUDIT_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && __riscv_xlen == 64
#define LPB_AUDIT_ARCH AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__)
#define LPB_AUDIT_ARCH AUDIT_ARCH_PPC64LE
#else
#error "lp_box: unsupported Linux architecture for seccomp"
#endif

#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_clone
#define __NR_clone 56
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif

#define LPB_LL_CREATE_RULESET_VERSION (1u << 0)
#define LPB_LL_RULE_PATH_BENEATH 1u

#define LPB_LL_FS_EXECUTE (1ull << 0)
#define LPB_LL_FS_WRITE_FILE (1ull << 1)
#define LPB_LL_FS_READ_FILE (1ull << 2)
#define LPB_LL_FS_READ_DIR (1ull << 3)
#define LPB_LL_FS_REMOVE_DIR (1ull << 4)
#define LPB_LL_FS_REMOVE_FILE (1ull << 5)
#define LPB_LL_FS_MAKE_CHAR (1ull << 6)
#define LPB_LL_FS_MAKE_DIR (1ull << 7)
#define LPB_LL_FS_MAKE_REG (1ull << 8)
#define LPB_LL_FS_MAKE_SOCK (1ull << 9)
#define LPB_LL_FS_MAKE_FIFO (1ull << 10)
#define LPB_LL_FS_MAKE_BLOCK (1ull << 11)
#define LPB_LL_FS_MAKE_SYM (1ull << 12)
#define LPB_LL_FS_REFER (1ull << 13)
#define LPB_LL_FS_TRUNCATE (1ull << 14)

#define LPB_LL_NET_BIND_TCP (1ull << 0)
#define LPB_LL_NET_CONNECT_TCP (1ull << 1)
#define LPB_LL_SCOPE_ABSTRACT_UNIX_SOCKET (1ull << 0)
#define LPB_LL_SCOPE_SIGNAL (1ull << 1)

struct lpb_ll_ruleset_attr {
        uint64_t handled_access_fs;
        uint64_t handled_access_net;
        uint64_t scoped;
};

struct lpb_ll_path_beneath_attr {
        uint64_t allowed_access;
        int32_t parent_fd;
} __attribute__((packed));

struct lpb_impl {
        pid_t pid;
        int pidfd;
        int stdin_w;
        int stdout_r;
        int stderr_r;
        int status_r;
        uint32_t timeout_ms;
        uint64_t start_ms;
        bool waited;
        bool pidns;
        bool proc_isolated;
        bool reaper;
        bool have_cgroup;
        bool cgroup_mem;
        bool cgroup_pids;
        bool cgroup_can_kill;
        char cgroup_path[PATH_MAX];
        bool have_oom_counter;
        uint64_t oom_before;
        size_t max_stdout;
        size_t max_stderr;
        size_t max_output;
        size_t stdout_bytes;
        size_t stderr_bytes;
        size_t output_bytes;
        uint32_t max_cpu_ms;
};

static unsigned lpb_seq;
static int lpb_cgroup_disabled;

static uint64_t lpb_now_ms(void)
{
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int lpb_join(char *dst, size_t cap, const char *dir, const char *name)
{
        size_t dl = strlen(dir), nl = strlen(name);
        if (dl + 1 + nl + 1 > cap) {
                errno = ENAMETOOLONG;
                return -1;
        }
        memcpy(dst, dir, dl);
        dst[dl] = '/';
        memcpy(dst + dl + 1, name, nl + 1);
        return 0;
}

static int lpb_write_file(const char *dir, const char *name, const char *val)
{
        char path[PATH_MAX];
        if (lpb_join(path, sizeof(path), dir, name) < 0)
                return -1;
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0)
                return -1;
        size_t len = strlen(val), off = 0;
        while (off < len) {
                ssize_t w = write(fd, val + off, len - off);
                if (w < 0) {
                        if (errno == EINTR)
                                continue;
                        int e = errno;
                        close(fd);
                        errno = e;
                        return -1;
                }
                off += (size_t)w;
        }
        close(fd);
        return 0;
}

static int lpb_read_u64_file(const char *path, const char *key, uint64_t *out)
{
        FILE *f = fopen(path, "r");
        if (!f)
                return -1;
        char line[256];
        int found = -1;
        size_t klen = strlen(key);
        while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, key, klen) == 0 && line[klen] == ' ') {
                        unsigned long long v;
                        if (sscanf(line + klen + 1, "%llu", &v) == 1) {
                                *out = (uint64_t)v;
                                found = 0;
                        }
                }
        }
        fclose(f);
        return found;
}

static int lpb_cgroup_try(const char *dir, size_t max_mem, size_t max_pids,
                          struct lpb_impl *im, int require_limits)
{
        char ctrl[PATH_MAX];
        if (lpb_join(ctrl, sizeof(ctrl), dir, "cgroup.controllers") == 0) {
                int fd = open(ctrl, O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                        char buf[512];
                        ssize_t r = read(fd, buf, sizeof(buf) - 1);
                        close(fd);
                        if (r > 0) {
                                buf[r] = '\0';
                                char sub[PATH_MAX];
                                if (strstr(buf, "memory") &&
                                    lpb_join(sub, sizeof(sub), dir,
                                             "cgroup.subtree_control") == 0) {
                                        int sf = open(sub, O_WRONLY | O_CLOEXEC);
                                        if (sf >= 0) {
                                                (void)!write(sf, "+memory", 7);
                                                close(sf);
                                        }
                                }
                        }
                }
        }

        char suffix[64];
        snprintf(suffix, sizeof(suffix), "lpb-%ld-%u", (long)getpid(),
                 __sync_fetch_and_add(&lpb_seq, 1));
        char child[PATH_MAX];
        if (lpb_join(child, sizeof(child), dir, suffix) < 0)
                return 1;
        if (mkdir(child, 0755) != 0)
                return 1;

        bool can_kill = false;
        bool mem_ok = false;
        bool pids_ok = false;
        char probe[PATH_MAX];

        if (lpb_join(probe, sizeof(probe), child, "cgroup.kill") == 0 &&
            access(probe, F_OK) == 0)
                can_kill = true;

        if (max_mem > 0) {
                if (lpb_join(probe, sizeof(probe), child, "memory.max") == 0 &&
                    access(probe, F_OK) == 0) {
                        char val[32];
                        snprintf(val, sizeof(val), "%zu", max_mem);
                        if (lpb_write_file(child, "memory.max", val) == 0) {
                                mem_ok = true;
                                (void)lpb_write_file(child, "memory.swap.max", "0");
                                (void)lpb_write_file(child, "memory.oom.group", "1");
                        }
                }
        }

        if (max_pids > 0) {
                if (lpb_join(probe, sizeof(probe), child, "pids.max") == 0 &&
                    access(probe, F_OK) == 0) {
                        char val[32];
                        snprintf(val, sizeof(val), "%zu", max_pids);
                        if (lpb_write_file(child, "pids.max", val) == 0)
                                pids_ok = true;
                }
        }

        if (!can_kill && !mem_ok && !pids_ok) {
                rmdir(child);
                return 1;
        }
        if (require_limits) {
                if ((max_mem > 0 && !mem_ok) || (max_pids > 0 && !pids_ok)) {
                        rmdir(child);
                        return 1;
                }
        }

        strncpy(im->cgroup_path, child, sizeof(im->cgroup_path) - 1);
        im->cgroup_path[sizeof(im->cgroup_path) - 1] = '\0';
        im->have_cgroup = true;
        im->cgroup_mem = mem_ok;
        im->cgroup_pids = pids_ok;
        im->cgroup_can_kill = can_kill;

        uint64_t v;
        char events[PATH_MAX];
        if (lpb_join(events, sizeof(events), child, "memory.events") == 0 &&
            lpb_read_u64_file(events, "oom_kill", &v) == 0) {
                im->oom_before = v;
                im->have_oom_counter = true;
        }
        return 0;
}

static int lpb_cgroup_scan(struct lpb_impl *im, size_t max_mem, size_t max_pids,
                           int require_limits)
{
        char rel[PATH_MAX] = "/";
        FILE *f = fopen("/proc/self/cgroup", "r");
        if (!f)
                return -1;
        char line[PATH_MAX];
        while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "0::", 3) == 0) {
                        char *p = line + 3;
                        size_t len = strcspn(p, "\n");
                        if (len >= sizeof(rel))
                                len = sizeof(rel) - 1;
                        memcpy(rel, p, len);
                        rel[len] = '\0';
                        break;
                }
        }
        fclose(f);

        const char *mnt = "/sys/fs/cgroup";
        char cur[PATH_MAX];
        size_t ml = strlen(mnt), rl = strlen(rel);
        if (ml + rl + 1 > sizeof(cur))
                return -1;
        memcpy(cur, mnt, ml);
        memcpy(cur + ml, rel, rl + 1);

        size_t mlen = strlen(mnt);
        for (;;) {
                if (lpb_cgroup_try(cur, max_mem, max_pids, im, require_limits) == 0)
                        return 0;
                if (strlen(cur) <= mlen)
                        break;
                char *slash = strrchr(cur, '/');
                if (!slash || slash < cur + mlen)
                        break;
                *slash = '\0';
        }

        char alt[PATH_MAX];
        int an = snprintf(alt, sizeof(alt),
                          "%s/user.slice/user-%u.slice/user@%u.service",
                          mnt, (unsigned)getuid(), (unsigned)getuid());
        if (an > 0 && (size_t)an < sizeof(alt) && access(alt, F_OK) == 0) {
                if (lpb_cgroup_try(alt, max_mem, max_pids, im, require_limits) == 0)
                        return 0;
        }
        return -1;
}

static int lpb_cgroup_setup(struct lpb_impl *im, size_t max_mem, size_t max_pids)
{
        if (!max_mem && !max_pids)
                return -1;
        if (__atomic_load_n(&lpb_cgroup_disabled, __ATOMIC_RELAXED)) {
                errno = ENOTSUP;
                return -1;
        }
        if (lpb_cgroup_scan(im, max_mem, max_pids, 1) == 0)
                return 0;
        __atomic_store_n(&lpb_cgroup_disabled, 1, __ATOMIC_RELAXED);
        errno = ENOTSUP;
        return -1;
}

static int lpb_cgroup_add_pid(const char *cgroup, pid_t pid)
{
        char val[32];
        snprintf(val, sizeof(val), "%d", (int)pid);
        return lpb_write_file(cgroup, "cgroup.procs", val);
}

static void lpb_cgroup_kill(const char *cgroup)
{
        (void)lpb_write_file(cgroup, "cgroup.kill", "1");
}

static void lpb_cgroup_cleanup(struct lpb_impl *im)
{
        if (!im->have_cgroup)
                return;
        lpb_cgroup_kill(im->cgroup_path);
        for (int i = 0; i < 50; i++) {
                if (rmdir(im->cgroup_path) == 0)
                        break;
                struct timespec ts = { 0, 1000000 };
                nanosleep(&ts, NULL);
        }
        im->have_cgroup = false;
        im->cgroup_mem = false;
        im->cgroup_pids = false;
        im->cgroup_can_kill = false;
}

static uint64_t lpb_ll_fs_mask(int abi)
{
        uint64_t m = LPB_LL_FS_EXECUTE | LPB_LL_FS_WRITE_FILE | LPB_LL_FS_READ_FILE |
                     LPB_LL_FS_READ_DIR | LPB_LL_FS_REMOVE_DIR | LPB_LL_FS_REMOVE_FILE |
                     LPB_LL_FS_MAKE_CHAR | LPB_LL_FS_MAKE_DIR | LPB_LL_FS_MAKE_REG |
                     LPB_LL_FS_MAKE_SOCK | LPB_LL_FS_MAKE_FIFO | LPB_LL_FS_MAKE_BLOCK |
                     LPB_LL_FS_MAKE_SYM;
        if (abi >= 2)
                m |= LPB_LL_FS_REFER;
        if (abi >= 3)
                m |= LPB_LL_FS_TRUNCATE;
        return m;
}

static uint64_t lpb_ll_perms(uint32_t perms, int abi)
{
        uint64_t a = 0;
        if (perms & LPB_PERM_READ)
                a |= LPB_LL_FS_READ_FILE | LPB_LL_FS_READ_DIR;
        if (perms & LPB_PERM_EXEC)
                a |= LPB_LL_FS_EXECUTE | LPB_LL_FS_READ_FILE;
        if (perms & LPB_PERM_WRITE) {
                a |= LPB_LL_FS_WRITE_FILE | LPB_LL_FS_MAKE_DIR | LPB_LL_FS_MAKE_REG |
                     LPB_LL_FS_MAKE_SOCK | LPB_LL_FS_MAKE_FIFO |
                     LPB_LL_FS_MAKE_SYM | LPB_LL_FS_REMOVE_DIR |
                     LPB_LL_FS_REMOVE_FILE;
                if (abi >= 2)
                        a |= LPB_LL_FS_REFER;
                if (abi >= 3)
                        a |= LPB_LL_FS_TRUNCATE;
        }
        return a;
}

static int lpb_ll_add(int rs, const char *path, uint64_t access, int required)
{
        int fd = open(path, O_PATH | O_CLOEXEC);
        if (fd < 0) {
                if (required) {
                        int e = errno;
                        errno = e;
                        return -1;
                }
                return 0;
        }
        struct lpb_ll_path_beneath_attr attr;
        attr.allowed_access = access;
        attr.parent_fd = (int32_t)fd;
        long r = syscall(__NR_landlock_add_rule, rs, LPB_LL_RULE_PATH_BENEATH, &attr, 0);
        int e = errno;
        close(fd);
        if (r < 0) {
                if (required) {
                        errno = e;
                        return -1;
                }
                return 0;
        }
        return 0;
}

static int lpb_ll_abi(void)
{
        long v = syscall(__NR_landlock_create_ruleset, NULL, 0, LPB_LL_CREATE_RULESET_VERSION);
        if (v < 0)
                return -1;
        return (int)v;
}

static int lpb_ll_shebang(int fd, char *out, size_t cap)
{
        char line[512];
        ssize_t n = pread(fd, line, sizeof(line) - 1, 0);
        if (n <= 2)
                return 0;
        line[n] = '\0';
        char *nl = strchr(line, '\n');
        if (nl)
                *nl = '\0';
        char *p = line + 2;
        while (*p == ' ' || *p == '\t')
                p++;
        if (!*p)
                return 0;
        char *e = p;
        while (*e && *e != ' ' && *e != '\t' && *e != '\r')
                e++;
        size_t len = (size_t)(e - p);
        if (len == 0 || len >= cap)
                return 0;
        memcpy(out, p, len);
        out[len] = '\0';
        return (int)len;
}

static int lpb_ll_elf_interp(int fd, char *out, size_t cap)
{
        unsigned char cls;
        if (pread(fd, &cls, 1, 4) != 1)
                return 0;
        if (cls == 2) {
                Elf64_Ehdr eh;
                if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh))
                        return 0;
                if (eh.e_phnum == 0 || eh.e_phnum > 256 ||
                    eh.e_phentsize < sizeof(Elf64_Phdr))
                        return 0;
                for (unsigned int i = 0; i < eh.e_phnum; i++) {
                        Elf64_Phdr ph;
                        off_t off = (off_t)(eh.e_phoff + (uint64_t)i * eh.e_phentsize);
                        if (pread(fd, &ph, sizeof(ph), off) != (ssize_t)sizeof(ph))
                                return 0;
                        if (ph.p_type == PT_INTERP && ph.p_filesz > 1 && ph.p_filesz < cap) {
                                if (pread(fd, out, (size_t)ph.p_filesz, (off_t)ph.p_offset) !=
                                    (ssize_t)ph.p_filesz)
                                        return 0;
                                out[ph.p_filesz - 1] = '\0';
                                return (int)strlen(out);
                        }
                }
        } else if (cls == 1) {
                Elf32_Ehdr eh;
                if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh))
                        return 0;
                if (eh.e_phnum == 0 || eh.e_phnum > 256 ||
                    eh.e_phentsize < sizeof(Elf32_Phdr))
                        return 0;
                for (unsigned int i = 0; i < eh.e_phnum; i++) {
                        Elf32_Phdr ph;
                        off_t off = (off_t)(eh.e_phoff + (uint32_t)i * eh.e_phentsize);
                        if (pread(fd, &ph, sizeof(ph), off) != (ssize_t)sizeof(ph))
                                return 0;
                        if (ph.p_type == PT_INTERP && ph.p_filesz > 1 && ph.p_filesz < cap) {
                                if (pread(fd, out, (size_t)ph.p_filesz, (off_t)ph.p_offset) !=
                                    (ssize_t)ph.p_filesz)
                                        return 0;
                                out[ph.p_filesz - 1] = '\0';
                                return (int)strlen(out);
                        }
                }
        }
        return 0;
}

static uint64_t lpb_ll_regular_perms(uint64_t a)
{
        return a & (LPB_LL_FS_READ_FILE | LPB_LL_FS_WRITE_FILE |
                    LPB_LL_FS_EXECUTE | LPB_LL_FS_TRUNCATE);
}

static int lpb_ll_resolve_interp(int rs, const char *path, int depth)
{
        if (depth <= 0 || !path || !*path)
                return 0;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
                return 0;
        unsigned char magic[4];
        if (pread(fd, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic)) {
                close(fd);
                return 0;
        }
        char interp[PATH_MAX];
        interp[0] = '\0';
        int have = 0;
        if (magic[0] == '#' && magic[1] == '!')
                have = lpb_ll_shebang(fd, interp, sizeof(interp));
        else if (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F')
                have = lpb_ll_elf_interp(fd, interp, sizeof(interp));
        close(fd);
        if (have <= 0)
                return 0;
        if (lpb_ll_add(rs, interp, LPB_LL_FS_READ_FILE | LPB_LL_FS_EXECUTE, 1) < 0)
                return -1;
        return lpb_ll_resolve_interp(rs, interp, depth - 1);
}

static int lpb_ll_add_exec(int rs, const char *path, int depth)
{
        if (lpb_ll_add(rs, path, LPB_LL_FS_READ_FILE | LPB_LL_FS_EXECUTE, 1) < 0)
                return -1;
        return lpb_ll_resolve_interp(rs, path, depth);
}

#define LPB_LL_MIN_ABI 3

static int lpb_landlock_apply(const lpb_config_t *cfg, int abi)
{
        if (abi < LPB_LL_MIN_ABI) {
                errno = ENOTSUP;
                return -1;
        }
        struct lpb_ll_ruleset_attr ra;
        memset(&ra, 0, sizeof(ra));
        ra.handled_access_fs = lpb_ll_fs_mask(abi);
        size_t sz = 8;
        if (abi >= 4) {
                ra.handled_access_net = lpb_net_enabled(cfg) ? 0 :
                        (LPB_LL_NET_BIND_TCP | LPB_LL_NET_CONNECT_TCP);
                sz = 16;
        }
        if (abi >= 6) {
                ra.scoped = LPB_LL_SCOPE_ABSTRACT_UNIX_SOCKET |
                            LPB_LL_SCOPE_SIGNAL;
                sz = 24;
        }

        int rs = (int)syscall(__NR_landlock_create_ruleset, &ra, sz, 0);
        if (rs < 0)
                return -1;

        static const char *lib_dirs[] = {
                "/lib", "/lib64", "/lib32", "/usr/lib", "/usr/lib64", "/usr/lib32",
                "/usr/local/lib", "/usr/local/lib64"
        };
        static const char *read_files[] = {
                "/etc/ld.so.cache", "/dev/urandom", "/dev/random"
        };
        for (size_t i = 0; i < sizeof(lib_dirs) / sizeof(lib_dirs[0]); i++)
                lpb_ll_add(rs, lib_dirs[i],
                           LPB_LL_FS_READ_FILE | LPB_LL_FS_READ_DIR, 0);
        for (size_t i = 0; i < sizeof(read_files) / sizeof(read_files[0]); i++)
                lpb_ll_add(rs, read_files[i], LPB_LL_FS_READ_FILE, 0);
        lpb_ll_add(rs, "/dev/null", LPB_LL_FS_READ_FILE | LPB_LL_FS_WRITE_FILE, 0);
        lpb_ll_add(rs, "/proc/self", LPB_LL_FS_READ_FILE | LPB_LL_FS_READ_DIR, 0);

        if (lpb_net_enabled(cfg)) {
                static const char *net_dirs[] = { "/etc/ssl", "/etc/pki" };
                static const char *net_files[] = {
                        "/etc/resolv.conf", "/etc/hosts", "/etc/host.conf",
                        "/etc/nsswitch.conf", "/etc/gai.conf", "/etc/services",
                        "/etc/protocols", "/etc/ld.so.conf"
                };
                for (size_t i = 0; i < sizeof(net_dirs) / sizeof(net_dirs[0]); i++)
                        lpb_ll_add(rs, net_dirs[i],
                                   LPB_LL_FS_READ_FILE | LPB_LL_FS_READ_DIR, 0);
                for (size_t i = 0; i < sizeof(net_files) / sizeof(net_files[0]); i++)
                        lpb_ll_add(rs, net_files[i], LPB_LL_FS_READ_FILE, 0);
        }

        if (lpb_ll_add_exec(rs, cfg->exec_path, 4) < 0) {
                int e = errno;
                close(rs);
                errno = e;
                return -1;
        }
        int need_loader_exec = 0;
        for (size_t i = 0; i < cfg->rule_count; i++) {
                const char *rp = cfg->rules[i].path;
                uint32_t perms = cfg->rules[i].perms;
                uint64_t a = lpb_ll_perms(perms, abi);
                struct stat st;
                int is_dir = (rp && stat(rp, &st) == 0 && S_ISDIR(st.st_mode));
                if (!is_dir)
                        a = lpb_ll_regular_perms(a);
                if ((perms & LPB_PERM_EXEC) && is_dir)
                        need_loader_exec = 1;
                if (lpb_ll_add(rs, rp, a, 1) < 0) {
                        int e = errno;
                        close(rs);
                        errno = e;
                        return -1;
                }
                if ((perms & LPB_PERM_EXEC) && !is_dir) {
                        if (lpb_ll_resolve_interp(rs, rp, 4) < 0) {
                                int e = errno;
                                close(rs);
                                errno = e;
                                return -1;
                        }
                }
        }
        if (need_loader_exec) {
                for (size_t i = 0; i < sizeof(lib_dirs) / sizeof(lib_dirs[0]); i++)
                        lpb_ll_add(rs, lib_dirs[i],
                                   LPB_LL_FS_READ_FILE | LPB_LL_FS_READ_DIR |
                                   LPB_LL_FS_EXECUTE, 0);
        }
        if (cfg->scratch_dir && *cfg->scratch_dir) {
                struct stat st;
                uint64_t sa = lpb_ll_perms(LPB_PERM_READ | LPB_PERM_WRITE, abi);
                if (!(stat(cfg->scratch_dir, &st) == 0 && S_ISDIR(st.st_mode)))
                        sa = lpb_ll_regular_perms(sa);
                lpb_ll_add(rs, cfg->scratch_dir, sa, 0);
        }

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
                int e = errno;
                close(rs);
                errno = e;
                return -1;
        }
        if (syscall(__NR_landlock_restrict_self, rs, 0) < 0) {
                int e = errno;
                close(rs);
                errno = e;
                return -1;
        }
        close(rs);
        return 0;
}

#define LPB_SC_MAX 512
static _Thread_local int lpb_sc_overflow;

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define LPB_SC_ARG_LO_OFF 4
#define LPB_SC_ARG_HI_OFF 0
#else
#define LPB_SC_ARG_LO_OFF 0
#define LPB_SC_ARG_HI_OFF 4
#endif

static void lpb_sc_push(struct sock_filter *f, int *n, unsigned short code,
                        unsigned char jt, unsigned char jf, unsigned int k)
{
        if (*n >= LPB_SC_MAX) {
                lpb_sc_overflow = 1;
                return;
        }
        f[*n].code = code;
        f[*n].jt = jt;
        f[*n].jf = jf;
        f[*n].k = k;
        (*n)++;
}

static const int lpb_deny_syscalls[] = {
#ifdef __NR_ptrace
        __NR_ptrace,
#endif
#ifdef __NR_process_vm_readv
        __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
        __NR_process_vm_writev,
#endif
#ifdef __NR_pidfd_getfd
        __NR_pidfd_getfd,
#endif
#ifdef __NR_pidfd_send_signal
        __NR_pidfd_send_signal,
#endif
#ifdef __NR_kcmp
        __NR_kcmp,
#endif
#ifdef __NR_process_madvise
        __NR_process_madvise,
#endif
#ifdef __NR_process_mrelease
        __NR_process_mrelease,
#endif
#ifdef __NR_tkill
        __NR_tkill,
#endif
#ifdef __NR_keyctl
        __NR_keyctl,
#endif
#ifdef __NR_add_key
        __NR_add_key,
#endif
#ifdef __NR_request_key
        __NR_request_key,
#endif
#ifdef __NR_unshare
        __NR_unshare,
#endif
#ifdef __NR_setns
        __NR_setns,
#endif
#ifdef __NR_mount
        __NR_mount,
#endif
#ifdef __NR_umount2
        __NR_umount2,
#endif
#ifdef __NR_pivot_root
        __NR_pivot_root,
#endif
#ifdef __NR_open_tree
        __NR_open_tree,
#endif
#ifdef __NR_move_mount
        __NR_move_mount,
#endif
#ifdef __NR_mount_setattr
        __NR_mount_setattr,
#endif
#ifdef __NR_fsopen
        __NR_fsopen,
#endif
#ifdef __NR_fsconfig
        __NR_fsconfig,
#endif
#ifdef __NR_fsmount
        __NR_fsmount,
#endif
#ifdef __NR_fspick
        __NR_fspick,
#endif
#ifdef __NR_io_uring_setup
        __NR_io_uring_setup,
#endif
#ifdef __NR_io_uring_enter
        __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
        __NR_io_uring_register,
#endif
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
#ifdef __NR_bpf
        __NR_bpf,
#endif
#ifdef __NR_perf_event_open
        __NR_perf_event_open,
#endif
#ifdef __NR_open_by_handle_at
        __NR_open_by_handle_at,
#endif
#ifdef __NR_name_to_handle_at
        __NR_name_to_handle_at,
#endif
#ifdef __NR_personality
        __NR_personality,
#endif
#ifdef __NR_modify_ldt
        __NR_modify_ldt,
#endif
#ifdef __NR_iopl
        __NR_iopl,
#endif
#ifdef __NR_ioperm
        __NR_ioperm,
#endif
#ifdef __NR_mknod
        __NR_mknod,
#endif
#ifdef __NR_mknodat
        __NR_mknodat,
#endif
#ifdef __NR_settimeofday
        __NR_settimeofday,
#endif
#ifdef __NR_clock_settime
        __NR_clock_settime,
#endif
#ifdef __NR_adjtimex
        __NR_adjtimex,
#endif
#ifdef __NR_clock_adjtime
        __NR_clock_adjtime,
#endif
#ifdef __NR_quotactl
        __NR_quotactl,
#endif
#ifdef __NR_fanotify_init
        __NR_fanotify_init,
#endif
#ifdef __NR_shmget
        __NR_shmget,
#endif
#ifdef __NR_shmat
        __NR_shmat,
#endif
#ifdef __NR_shmctl
        __NR_shmctl,
#endif
#ifdef __NR_shmdt
        __NR_shmdt,
#endif
#ifdef __NR_msgget
        __NR_msgget,
#endif
#ifdef __NR_msgsnd
        __NR_msgsnd,
#endif
#ifdef __NR_msgrcv
        __NR_msgrcv,
#endif
#ifdef __NR_msgctl
        __NR_msgctl,
#endif
#ifdef __NR_semget
        __NR_semget,
#endif
#ifdef __NR_semop
        __NR_semop,
#endif
#ifdef __NR_semctl
        __NR_semctl,
#endif
#ifdef __NR_semtimedop
        __NR_semtimedop,
#endif
#ifdef __NR_kexec_load
        __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_init_module
        __NR_init_module,
#endif
#ifdef __NR_finit_module
        __NR_finit_module,
#endif
#ifdef __NR_delete_module
        __NR_delete_module,
#endif
#ifdef __NR_reboot
        __NR_reboot,
#endif
#ifdef __NR_swapon
        __NR_swapon,
#endif
#ifdef __NR_swapoff
        __NR_swapoff,
#endif
#ifdef __NR_sethostname
        __NR_sethostname,
#endif
#ifdef __NR_setdomainname
        __NR_setdomainname,
#endif
#ifdef __NR_acct
        __NR_acct,
#endif
#ifdef __NR_syslog
        __NR_syslog,
#endif
};

static const int lpb_deny_meta_syscalls[] = {
#ifdef __NR_chmod
        __NR_chmod,
#endif
#ifdef __NR_fchmod
        __NR_fchmod,
#endif
#ifdef __NR_fchmodat
        __NR_fchmodat,
#endif
#ifdef __NR_fchmodat2
        __NR_fchmodat2,
#endif
#ifdef __NR_chown
        __NR_chown,
#endif
#ifdef __NR_fchown
        __NR_fchown,
#endif
#ifdef __NR_lchown
        __NR_lchown,
#endif
#ifdef __NR_fchownat
        __NR_fchownat,
#endif
#ifdef __NR_utime
        __NR_utime,
#endif
#ifdef __NR_utimes
        __NR_utimes,
#endif
#ifdef __NR_futimesat
        __NR_futimesat,
#endif
#ifdef __NR_utimensat
        __NR_utimensat,
#endif
#ifdef __NR_setxattr
        __NR_setxattr,
#endif
#ifdef __NR_lsetxattr
        __NR_lsetxattr,
#endif
#ifdef __NR_fsetxattr
        __NR_fsetxattr,
#endif
#ifdef __NR_removexattr
        __NR_removexattr,
#endif
#ifdef __NR_lremovexattr
        __NR_lremovexattr,
#endif
#ifdef __NR_fremovexattr
        __NR_fremovexattr,
#endif
};

static int lpb_seccomp_apply(const lpb_config_t *cfg, bool have_cgroup, bool pidns)
{
        struct sock_filter f[LPB_SC_MAX];
        int n = 0;
        unsigned int deny = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
        uint32_t self = (uint32_t)getpid();
        lpb_sc_overflow = 0;

        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                    offsetof(struct seccomp_data, arch));
        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, LPB_AUDIT_ARCH);
        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                    offsetof(struct seccomp_data, nr));
        lpb_sc_push(f, &n, BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000u);
        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

#ifdef __NR_clone3
        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_clone3);
        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0,
                    SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
#endif

        if (!lpb_net_enabled(cfg) && !lpb_unix_enabled(cfg)) {
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_socket);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
        }
#ifdef __NR_socketpair
        if (!lpb_unix_enabled(cfg)) {
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1,
                            __NR_socketpair);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
        }
#endif
        if (!pidns && !have_cgroup) {
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_setsid);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_setpgid);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
        }
        for (size_t i = 0; i < sizeof(lpb_deny_syscalls) / sizeof(lpb_deny_syscalls[0]); i++) {
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1,
                            (unsigned int)lpb_deny_syscalls[i]);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
        }
        if (!lpb_opt(cfg, LPB_OPT_FILE_METADATA)) {
                for (size_t i = 0;
                     i < sizeof(lpb_deny_meta_syscalls) / sizeof(lpb_deny_meta_syscalls[0]);
                     i++) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1,
                                    (unsigned int)lpb_deny_meta_syscalls[i]);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                }
        }

#ifndef __NR_fork
#define __NR_fork -1
#endif
#ifndef __NR_vfork
#define __NR_vfork -1
#endif
        if (!lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES)) {
                if ((int)__NR_fork >= 0) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1,
                                    __NR_fork);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                }
                if ((int)__NR_vfork >= 0) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1,
                                    __NR_vfork);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                }
        }
#ifdef __NR_clone
        {
                unsigned int mask = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC |
                                    CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET |
                                    CLONE_NEWCGROUP;
                if (lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES)) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 6,
                                    __NR_clone);
                        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                                    offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_HI_OFF);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0);
                        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                                    offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_LO_OFF);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JSET | BPF_K, 1, 0,
                                    mask);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0,
                                    SECCOMP_RET_ALLOW);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                } else {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 7,
                                    __NR_clone);
                        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                                    offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_HI_OFF);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 0);
                        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                                    offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_LO_OFF);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JSET | BPF_K, 2, 0,
                                    mask);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JSET | BPF_K, 0, 1,
                                    CLONE_THREAD);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0,
                                    SECCOMP_RET_ALLOW);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                }
        }
#endif

        if (lpb_net_enabled(cfg) || lpb_unix_enabled(cfg)) {
                int families[3];
                int nf = 0;
                if (lpb_net_enabled(cfg)) {
                        families[nf++] = 2;
                        families[nf++] = 10;
                }
                if (lpb_unix_enabled(cfg))
                        families[nf++] = 1;
                lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0,
                            (unsigned char)(3 + nf), __NR_socket);
                lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                            offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_LO_OFF);
                for (int i = 0; i < nf; i++) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K,
                                    (unsigned char)(nf - i), 0, families[i]);
                }
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0,
                            SECCOMP_RET_ALLOW);
        }

#ifdef __NR_kill
        if (!pidns) {
                const int sigs[] = {
#ifdef __NR_kill
                        __NR_kill,
#endif
#ifdef __NR_tgkill
                        __NR_tgkill,
#endif
#ifdef __NR_rt_sigqueueinfo
                        __NR_rt_sigqueueinfo,
#endif
#ifdef __NR_rt_tgsigqueueinfo
                        __NR_rt_tgsigqueueinfo,
#endif
                };
                for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 4,
                                    (unsigned int)sigs[i]);
                        lpb_sc_push(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                                    offsetof(struct seccomp_data, args[0]) + LPB_SC_ARG_LO_OFF);
                        lpb_sc_push(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, self);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0,
                                    SECCOMP_RET_ALLOW);
                        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, deny);
                }
        }
#endif

        lpb_sc_push(f, &n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

        if (lpb_sc_overflow) {
                lpb_sc_overflow = 0;
                errno = ENOSPC;
                return -1;
        }
        struct sock_fprog prog;
        prog.len = (unsigned short)n;
        prog.filter = f;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) < 0)
                return -1;
        return 0;
}

static int lpb_close_extra_fds(int k1, int k2)
{
        if (k1 > k2) {
                int t = k1;
                k1 = k2;
                k2 = t;
        }
        unsigned int keeps[2];
        int nk = 0;
        if (k1 >= 3)
                keeps[nk++] = (unsigned int)k1;
        if (k2 >= 3 && k2 != k1)
                keeps[nk++] = (unsigned int)k2;

        if (nk == 0) {
                if (syscall(__NR_close_range, 3, ~0u, 0) == 0)
                        return 0;
        } else {
                unsigned int start = 3;
                int ok = 1;
                for (int i = 0; i < nk; i++) {
                        if (keeps[i] > start) {
                                if (syscall(__NR_close_range, start, keeps[i] - 1, 0) < 0)
                                        ok = 0;
                        }
                        start = keeps[i] + 1;
                }
                if (start != 0 && syscall(__NR_close_range, start, ~0u, 0) < 0)
                        ok = 0;
                if (ok)
                        return 0;
        }

        struct rlimit rl;
        unsigned long maxfd = 1ul << 20;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY)
                maxfd = (unsigned long)rl.rlim_max;
        for (unsigned long fd = 3; fd < maxfd; fd++) {
                if ((int)fd == k1 || (int)fd == k2)
                        continue;
                close((int)fd);
        }
        return 0;
}

static int lpb_set_rlimits(const lpb_config_t *cfg, bool cgroup_mem)
{
        struct rlimit rl;
        rl.rlim_cur = 0;
        rl.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &rl);

        if (cfg->limits.mem_bytes && !cgroup_mem) {
                if (getrlimit(RLIMIT_AS, &rl) == 0) {
                        rlim_t want = (rlim_t)cfg->limits.mem_bytes;
                        if (want < rl.rlim_max) {
                                rl.rlim_cur = want;
                                rl.rlim_max = want;
                        } else {
                                rl.rlim_cur = rl.rlim_max;
                        }
                        if (setrlimit(RLIMIT_AS, &rl) < 0)
                                return -1;
                }
        }
        if (cfg->limits.file_bytes) {
                if (getrlimit(RLIMIT_FSIZE, &rl) == 0) {
                        rlim_t want = (rlim_t)cfg->limits.file_bytes;
                        if (want < rl.rlim_max) {
                                rl.rlim_cur = want;
                                rl.rlim_max = want;
                        } else {
                                rl.rlim_cur = rl.rlim_max;
                        }
                        if (setrlimit(RLIMIT_FSIZE, &rl) < 0)
                                return -1;
                }
        }
        if (cfg->limits.open_files) {
                if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
                        rlim_t want = (rlim_t)cfg->limits.open_files;
                        if (want < rl.rlim_max) {
                                rl.rlim_cur = want;
                                rl.rlim_max = want;
                        } else {
                                rl.rlim_cur = rl.rlim_max;
                        }
                        if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
                                return -1;
                }
        }
        if (cfg->limits.cpu_ms) {
                unsigned long secs = ((unsigned long)cfg->limits.cpu_ms + 999ul) / 1000ul;
                if (secs < 1)
                        secs = 1;
                rl.rlim_cur = (rlim_t)secs;
                rl.rlim_max = (rlim_t)(secs + 1);
                if (setrlimit(RLIMIT_CPU, &rl) < 0)
                        return -1;
        } else if (cfg->limits.timeout_ms) {
                unsigned long secs = ((unsigned long)cfg->limits.timeout_ms + 999ul) / 1000ul;
                if (secs < 1)
                        secs = 1;
                rl.rlim_cur = (rlim_t)(secs + 1);
                rl.rlim_max = (rlim_t)(secs + 2);
                if (setrlimit(RLIMIT_CPU, &rl) < 0)
                        return -1;
        }
        return 0;
}

static int lpb_move_fd(int *fd, int target)
{
        if (*fd < 0)
                return -1;
        if (*fd == target) {
                if (fcntl(target, F_SETFD, 0) < 0)
                        return -1;
        } else {
                if (dup2(*fd, target) < 0)
                        return -1;
                close(*fd);
        }
        *fd = -1;
        return 0;
}

static int lpb_dup_devnull(int target, int flags)
{
        int fd = open("/dev/null", flags | O_CLOEXEC);
        if (fd < 0)
                return -1;
        int r = lpb_move_fd(&fd, target);
        return r;
}

static void lpb_kill_tree(struct lpb_impl *im)
{
        if (im->have_cgroup)
                lpb_cgroup_kill(im->cgroup_path);
        if (im->pid > 0) {
#ifdef __NR_pidfd_send_signal
                if (im->pidfd >= 0) {
                        (void)syscall(__NR_pidfd_send_signal, im->pidfd,
                                      SIGKILL, NULL, 0);
                } else
#endif
                {
                        (void)kill(im->pid, SIGKILL);
                }
        }
}

static void lpb_after_wait(lpb_t *box, struct lpb_impl *im)
{
        if (!im->have_cgroup || !im->have_oom_counter)
                return;
        uint64_t now;
        char events[PATH_MAX];
        if (lpb_join(events, sizeof(events), im->cgroup_path, "memory.events") < 0)
                return;
        if (lpb_read_u64_file(events, "oom_kill", &now) == 0 && now > im->oom_before)
                box->oom_killed = true;
}

struct lpb_clone_args {
        uint64_t flags;
        uint64_t pidfd;
        uint64_t child_tid;
        uint64_t parent_tid;
        uint64_t exit_signal;
        uint64_t stack;
        uint64_t stack_size;
        uint64_t tls;
        uint64_t set_tid;
        uint64_t set_tid_size;
        uint64_t cgroup;
};

struct lpb_status {
        uint32_t kind;
        int32_t code;
};

#define LPB_STATUS_EXITED 1u
#define LPB_STATUS_SIGNALED 2u

static int lpb_write_all(int fd, const void *buf, size_t len)
{
        const char *p = (const char *)buf;
        size_t off = 0;
        while (off < len) {
                ssize_t w = write(fd, p + off, len - off);
                if (w < 0) {
                        if (errno == EINTR)
                                continue;
                        return -1;
                }
                off += (size_t)w;
        }
        return 0;
}

static int lpb_write_proc_file(pid_t pid, const char *name, const char *val)
{
        char path[64];
        int n = snprintf(path, sizeof(path), "/proc/%d/%s", (int)pid, name);
        if (n < 0 || (size_t)n >= sizeof(path)) {
                errno = ENAMETOOLONG;
                return -1;
        }
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0)
                return -1;
        int r = lpb_write_all(fd, val, strlen(val));
        int e = errno;
        close(fd);
        errno = e;
        return r;
}

static int lpb_userns_map(pid_t pid)
{
        char buf[64];
        (void)lpb_write_proc_file(pid, "setgroups", "deny");
        snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)getgid());
        if (lpb_write_proc_file(pid, "gid_map", buf) < 0)
                return -1;
        snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)getuid());
        if (lpb_write_proc_file(pid, "uid_map", buf) < 0)
                return -1;
        return 0;
}

static int lpb_mount_proc(void)
{
        if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
                return -1;
        if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
                return -1;
        return 1;
}

static pid_t lpb_clone_pidns(unsigned long flags, int cg_fd, bool *into_cgroup,
                             int *out_err)
{
        struct lpb_clone_args ca;
        long r;
        int e = 0;

        if (cg_fd >= 0) {
                memset(&ca, 0, sizeof(ca));
                ca.flags = flags | CLONE_INTO_CGROUP;
                ca.exit_signal = SIGCHLD;
                ca.cgroup = (uint64_t)cg_fd;
                r = syscall(__NR_clone3, &ca, sizeof(ca));
                if (r >= 0) {
                        if (r > 0)
                                *into_cgroup = true;
                        return (pid_t)r;
                }
                e = errno;
                if (e != EINVAL && e != EPERM && e != ENOSYS && e != EACCES) {
                        *out_err = e;
                        return -1;
                }
        }

        if (e != ENOSYS) {
                memset(&ca, 0, sizeof(ca));
                ca.flags = flags;
                ca.exit_signal = SIGCHLD;
                r = syscall(__NR_clone3, &ca,
                            offsetof(struct lpb_clone_args, cgroup));
                if (r >= 0)
                        return (pid_t)r;
                e = errno;
                if (e != EINVAL && e != EPERM && e != ENOSYS && e != EACCES) {
                        *out_err = e;
                        return -1;
                }
        }

        r = syscall(__NR_clone, flags | SIGCHLD, 0, NULL, NULL, 0);
        if (r >= 0)
                return (pid_t)r;

        *out_err = errno;
        return -1;
}

#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

static int lpb_drop_caps(void)
{
        for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
                if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 &&
                    errno != EPERM && errno != EINVAL)
                        return -1;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0 &&
            errno != EPERM && errno != EINVAL)
                return -1;
        struct __user_cap_header_struct hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.version = _LINUX_CAPABILITY_VERSION_3;
        hdr.pid = 0;
        struct __user_cap_data_struct data[2];
        memset(data, 0, sizeof(data));
        if (syscall(__NR_capset, &hdr, data) < 0)
                return -1;
        return 0;
}

static int lpb_net_loopback_up(void)
{
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0)
                return -1;
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
        if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
                close(fd);
                return -1;
        }
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
                close(fd);
                return -1;
        }
        close(fd);
        return 0;
}

static lpb_err_t lpb_spawn_impl(lpb_t *box, const lpb_config_t *cfg, bool want_pidns,
                                bool *retry_fork)
{
        *retry_fork = false;
        if (!box || !cfg || !cfg->exec_path || !*cfg->exec_path)
                return LPB_ERR_INVALID_ARG;
        if (cfg->rule_count > LPB_MAX_RULES)
                return LPB_ERR_INVALID_ARG;

        memset(box, 0, sizeof(*box));
        box->exit_code = -1;

        struct lpb_impl *im = calloc(1, sizeof(*im));
        if (!im)
                return LPB_ERR_SYSTEM;
        im->pid = -1;
        im->pidfd = -1;
        im->stdin_w = -1;
        im->stdout_r = -1;
        im->stderr_r = -1;
        im->status_r = -1;
        im->max_stdout = cfg->limits.stdout_bytes;
        im->max_stderr = cfg->limits.stderr_bytes;
        im->max_output = cfg->limits.output_bytes;
        im->max_cpu_ms = cfg->limits.cpu_ms;

        int os_err = 0;
        lpb_err_t rv = LPB_ERR_SPAWN_FAILED;
        int cg_fd = -1;
        int in_p[2] = { -1, -1 };
        int out_p[2] = { -1, -1 };
        int err_p[2] = { -1, -1 };
        int errp[2] = { -1, -1 };
        int syncp[2] = { -1, -1 };
        int statusp[2] = { -1, -1 };
        bool pidns = false;
        bool into_cgroup = false;

        size_t max_pids = cfg->limits.pids;
        if (want_pidns && max_pids)
                max_pids += 1;
        if (cfg->limits.mem_bytes || max_pids) {
                if (lpb_cgroup_setup(im, cfg->limits.mem_bytes, max_pids) < 0) {
                        os_err = errno ? errno : ENOTSUP;
                        rv = LPB_ERR_SANDBOX_SETUP;
                        goto fail;
                }
        }
        if (im->have_cgroup)
                cg_fd = open(im->cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

        if (pipe2(in_p, O_CLOEXEC) < 0 || pipe2(out_p, O_CLOEXEC) < 0 ||
            pipe2(err_p, O_CLOEXEC) < 0 || pipe2(errp, O_CLOEXEC) < 0) {
                os_err = errno;
                goto fail;
        }
        if (want_pidns || im->have_cgroup) {
                if (pipe2(syncp, O_CLOEXEC) < 0) {
                        os_err = errno;
                        goto fail;
                }
        }
        if (want_pidns) {
                if (pipe2(statusp, O_CLOEXEC) < 0) {
                        os_err = errno;
                        goto fail;
                }
        }

        uint64_t start = lpb_now_ms();
        pid_t pid;
        if (want_pidns) {
                unsigned long flags = CLONE_NEWUSER | CLONE_NEWPID;
                if (cfg->net_mode == LPB_NET_LOOPBACK)
                        flags |= CLONE_NEWNET;
                if (lpb_want_proc_isolation(cfg))
                        flags |= CLONE_NEWNS;
                int cerr = 0;
                pid = lpb_clone_pidns(flags, cg_fd, &into_cgroup, &cerr);
                if (pid < 0) {
                        os_err = cerr;
                        if (cerr == EPERM || cerr == EINVAL || cerr == ENOSYS ||
                            cerr == EACCES)
                                goto retry;
                        goto fail;
                }
                pidns = true;
        } else {
                pid = fork();
                if (pid < 0) {
                        os_err = errno;
                        goto fail;
                }
        }

        if (pid == 0) {
                bool cgroup_ok = false;
                bool pidns_ok = pidns;
                close(in_p[1]);
                close(out_p[0]);
                close(err_p[0]);
                close(errp[0]);
                close(statusp[0]);
                in_p[1] = out_p[0] = err_p[0] = errp[0] = statusp[0] = -1;
                if (syncp[0] >= 0) {
                        unsigned char b = 0;
                        close(syncp[1]);
                        syncp[1] = -1;
                        if (read(syncp[0], &b, 1) != 1)
                                _exit(127);
                        cgroup_ok = (b & 1) != 0;
                        pidns_ok = (b & 2) != 0;
                        close(syncp[0]);
                        syncp[0] = -1;
                }
                int proc_ok = 0;
                if (pidns_ok && lpb_want_proc_isolation(cfg)) {
                        proc_ok = lpb_mount_proc();
                        if (proc_ok < 0) {
                                uint32_t fail_hdr = 0xffffffffu;
                                (void)lpb_write_all(errp[1], &fail_hdr,
                                                    sizeof(fail_hdr));
                                goto child_fail;
                        }
                }
                if (cfg->net_mode == LPB_NET_LOOPBACK &&
                    lpb_net_loopback_up() < 0) {
                        uint32_t fail_hdr = 0xffffffffu;
                        (void)lpb_write_all(errp[1], &fail_hdr,
                                            sizeof(fail_hdr));
                        goto child_fail;
                }
                uint32_t hdr = (uint32_t)(proc_ok > 0);
                if (lpb_write_all(errp[1], &hdr, sizeof(hdr)) < 0)
                        _exit(127);

                if (setpgid(0, 0) < 0)
                        goto child_fail;
                (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
                if (pidns_ok)
                        (void)prctl(PR_SET_DUMPABLE, 0);
                if (!pidns_ok && getppid() == 1)
                        _exit(127);
                if (cfg->work_dir && chdir(cfg->work_dir) < 0)
                        goto child_fail;

                if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO)) {
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                                if (lpb_move_fd(&in_p[0], 0) < 0)
                                        goto child_fail;
                        } else if (lpb_dup_devnull(0, O_RDONLY) < 0) {
                                goto child_fail;
                        }
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                                if (lpb_move_fd(&out_p[1], 1) < 0)
                                        goto child_fail;
                        } else if (lpb_dup_devnull(1, O_WRONLY) < 0) {
                                goto child_fail;
                        }
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                                if (lpb_move_fd(&err_p[1], 2) < 0)
                                        goto child_fail;
                        } else if (lpb_dup_devnull(2, O_WRONLY) < 0) {
                                goto child_fail;
                        }
                }
                if (in_p[0] >= 0)
                        close(in_p[0]);
                if (out_p[1] >= 0)
                        close(out_p[1]);
                if (err_p[1] >= 0)
                        close(err_p[1]);
                if (lpb_close_extra_fds(errp[1], statusp[1]) < 0)
                        goto child_fail;
                if (lpb_set_rlimits(cfg, cgroup_ok && im->cgroup_mem) < 0)
                        goto child_fail;

                char *argv0[2];
                char *const *argv;
                if (cfg->argv) {
                        argv = (char *const *)cfg->argv;
                } else {
                        argv0[0] = (char *)cfg->exec_path;
                        argv0[1] = NULL;
                        argv = argv0;
                }
                char *empty_env[1] = { NULL };
                char *const *envp = cfg->envp ? (char *const *)cfg->envp : empty_env;

                if (pidns_ok) {
                        pid_t target = fork();
                        if (target < 0)
                                goto child_fail;
                        if (target == 0) {
                                if (statusp[1] >= 0) {
                                        close(statusp[1]);
                                        statusp[1] = -1;
                                }
                                int abi = lpb_ll_abi();
                                if (abi < LPB_LL_MIN_ABI) {
                                        errno = ENOTSUP;
                                        goto child_fail;
                                }
                                if (lpb_landlock_apply(cfg, abi) < 0)
                                        goto child_fail;
                                if (lpb_drop_caps() < 0)
                                        goto child_fail;
                                if (lpb_seccomp_apply(cfg, cgroup_ok,
                                                      pidns_ok) < 0)
                                        goto child_fail;
                                execve(cfg->exec_path, argv, envp);
                                goto child_fail;
                        }
                        if (errp[1] >= 0) {
                                close(errp[1]);
                                errp[1] = -1;
                        }
                        struct lpb_status st;
                        int ws = 0;
                        pid_t r;
                        for (;;) {
                                r = waitpid(-1, &ws, 0);
                                if (r < 0 && errno == EINTR)
                                        continue;
                                if (r == target || r < 0)
                                        break;
                        }
                        memset(&st, 0, sizeof(st));
                        if (r == target && WIFEXITED(ws)) {
                                st.kind = LPB_STATUS_EXITED;
                                st.code = WEXITSTATUS(ws);
                        } else if (r == target && WIFSIGNALED(ws)) {
                                st.kind = LPB_STATUS_SIGNALED;
                                st.code = WTERMSIG(ws);
                        } else {
                                st.kind = LPB_STATUS_EXITED;
                                st.code = 127;
                        }
                        if (statusp[1] >= 0) {
                                (void)lpb_write_all(statusp[1], &st, sizeof(st));
                                close(statusp[1]);
                        }
                        _exit(0);
                }

                {
                        int abi = lpb_ll_abi();
                        if (abi < LPB_LL_MIN_ABI) {
                                errno = ENOTSUP;
                                goto child_fail;
                        }
                        if (lpb_landlock_apply(cfg, abi) < 0)
                                goto child_fail;
                        if (lpb_drop_caps() < 0)
                                goto child_fail;
                }
                if (lpb_seccomp_apply(cfg, cgroup_ok, pidns_ok) < 0)
                        goto child_fail;
                execve(cfg->exec_path, argv, envp);
                goto child_fail;

child_fail:
                {
                        int e = errno;
                        (void)lpb_write_all(errp[1], &e, sizeof(e));
                }
                _exit(127);
        }

        if (in_p[0] >= 0) { close(in_p[0]); in_p[0] = -1; }
        if (out_p[1] >= 0) { close(out_p[1]); out_p[1] = -1; }
        if (err_p[1] >= 0) { close(err_p[1]); err_p[1] = -1; }
        if (errp[1] >= 0) { close(errp[1]); errp[1] = -1; }
        if (syncp[0] >= 0) { close(syncp[0]); syncp[0] = -1; }
        if (statusp[1] >= 0) { close(statusp[1]); statusp[1] = -1; }

        if (pidns) {
                if (lpb_userns_map(pid) < 0) {
                        os_err = errno;
                        (void)kill(pid, SIGKILL);
                        (void)waitpid(pid, NULL, 0);
                        goto retry;
                }
        }

        int cgroup_placed = 0;
        if (im->have_cgroup) {
                if (into_cgroup) {
                        cgroup_placed = 1;
                } else if (lpb_cgroup_add_pid(im->cgroup_path, pid) == 0) {
                        cgroup_placed = 1;
                } else {
                        os_err = errno ? errno : EIO;
                        (void)kill(pid, SIGKILL);
                        (void)waitpid(pid, NULL, 0);
                        lpb_cgroup_cleanup(im);
                        rv = LPB_ERR_SANDBOX_SETUP;
                        goto fail;
                }
        }
        if (syncp[1] >= 0) {
                unsigned char b = (unsigned char)((cgroup_placed ? 1 : 0) |
                                                  (pidns ? 2 : 0));
                (void)lpb_write_all(syncp[1], &b, 1);
                close(syncp[1]);
                syncp[1] = -1;
        }

        uint32_t hdr = 0;
        size_t got = 0;
        while (got < sizeof(hdr)) {
                ssize_t n = read(errp[0], (char *)&hdr + got, sizeof(hdr) - got);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        break;
                }
                if (n == 0)
                        break;
                got += (size_t)n;
        }
        if (got != sizeof(hdr)) {
                os_err = EPROTO;
                if (pid > 0)
                        (void)waitpid(pid, NULL, 0);
                rv = LPB_ERR_SANDBOX_SETUP;
                goto fail;
        }

        int child_errno = 0;
        got = 0;
        while (got < sizeof(child_errno)) {
                ssize_t n = read(errp[0], (char *)&child_errno + got,
                                 sizeof(child_errno) - got);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        break;
                }
                if (n == 0)
                        break;
                got += (size_t)n;
        }
        if (errp[0] >= 0) { close(errp[0]); errp[0] = -1; }

        if (got == sizeof(child_errno)) {
                os_err = child_errno;
                if (pid > 0)
                        (void)waitpid(pid, NULL, 0);
                rv = LPB_ERR_SANDBOX_SETUP;
                goto fail;
        }

        im->pid = pid;
        im->timeout_ms = cfg->limits.timeout_ms;
        im->start_ms = start;
        im->pidns = pidns;
        im->reaper = pidns;
        im->proc_isolated = (hdr & 1) != 0;
        if (statusp[0] >= 0) {
                im->status_r = statusp[0];
                statusp[0] = -1;
        }
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                im->stdin_w = in_p[1];
                in_p[1] = -1;
        }
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                im->stdout_r = out_p[0];
                out_p[0] = -1;
        }
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                im->stderr_r = err_p[0];
                err_p[0] = -1;
        }
        if (in_p[1] >= 0) { close(in_p[1]); in_p[1] = -1; }
        if (out_p[0] >= 0) { close(out_p[0]); out_p[0] = -1; }
        if (err_p[0] >= 0) { close(err_p[0]); err_p[0] = -1; }
        im->pidfd = (int)syscall(__NR_pidfd_open, pid, 0);
        if (cg_fd >= 0) { close(cg_fd); cg_fd = -1; }

        box->_impl = im;
        box->pidns = pidns;
        box->proc_isolated = im->proc_isolated;
        box->os_error = 0;
        return LPB_OK;

retry:
        if (pid > 0) {
                (void)kill(pid, SIGKILL);
                (void)waitpid(pid, NULL, 0);
        }
        if (cg_fd >= 0) close(cg_fd);
        if (in_p[0] >= 0) close(in_p[0]);
        if (in_p[1] >= 0) close(in_p[1]);
        if (out_p[0] >= 0) close(out_p[0]);
        if (out_p[1] >= 0) close(out_p[1]);
        if (err_p[0] >= 0) close(err_p[0]);
        if (err_p[1] >= 0) close(err_p[1]);
        if (errp[0] >= 0) close(errp[0]);
        if (errp[1] >= 0) close(errp[1]);
        if (syncp[0] >= 0) close(syncp[0]);
        if (syncp[1] >= 0) close(syncp[1]);
        if (statusp[0] >= 0) close(statusp[0]);
        if (statusp[1] >= 0) close(statusp[1]);
        lpb_cgroup_cleanup(im);
        free(im);
        memset(box, 0, sizeof(*box));
        box->exit_code = -1;
        box->os_error = os_err;
        *retry_fork = true;
        return LPB_ERR_SPAWN_FAILED;

fail:
        if (cg_fd >= 0) close(cg_fd);
        if (in_p[0] >= 0) close(in_p[0]);
        if (in_p[1] >= 0) close(in_p[1]);
        if (out_p[0] >= 0) close(out_p[0]);
        if (out_p[1] >= 0) close(out_p[1]);
        if (err_p[0] >= 0) close(err_p[0]);
        if (err_p[1] >= 0) close(err_p[1]);
        if (errp[0] >= 0) close(errp[0]);
        if (errp[1] >= 0) close(errp[1]);
        if (syncp[0] >= 0) close(syncp[0]);
        if (syncp[1] >= 0) close(syncp[1]);
        if (statusp[0] >= 0) close(statusp[0]);
        if (statusp[1] >= 0) close(statusp[1]);
        lpb_cgroup_cleanup(im);
        free(im);
        box->os_error = os_err;
        return rv;
}

lpb_err_t lpb_spawn(lpb_t *box, const lpb_config_t *cfg)
{
        if (!box || !cfg || !cfg->exec_path || !*cfg->exec_path)
                return LPB_ERR_INVALID_ARG;
        if (cfg->rule_count > LPB_MAX_RULES)
                return LPB_ERR_INVALID_ARG;

        if (cfg->unix_mode == LPB_UNIX_ABSTRACT) {
                memset(box, 0, sizeof(*box));
                box->exit_code = -1;
                box->os_error = ENOTSUP;
                return LPB_ERR_SANDBOX_SETUP;
        }
        bool want_pidns = lpb_want_pidns(cfg);
        if (lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES) && !want_pidns) {
                memset(box, 0, sizeof(*box));
                box->exit_code = -1;
                box->os_error = ENOTSUP;
                return LPB_ERR_SANDBOX_SETUP;
        }
        if (want_pidns) {
                bool retry = false;
                lpb_err_t r = lpb_spawn_impl(box, cfg, true, &retry);
                if (!retry)
                        return r;
                int os_err = box->os_error ? box->os_error : ENOTSUP;
                memset(box, 0, sizeof(*box));
                box->exit_code = -1;
                box->os_error = os_err;
                return LPB_ERR_SANDBOX_SETUP;
        }
        bool retry = false;
        return lpb_spawn_impl(box, cfg, false, &retry);
}

static int lpb_read_status(struct lpb_impl *im, struct lpb_status *st)
{
        if (im->status_r < 0)
                return -1;
        size_t got = 0;
        while (got < sizeof(*st)) {
                ssize_t n = read(im->status_r, (char *)st + got, sizeof(*st) - got);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        break;
                }
                if (n == 0)
                        break;
                got += (size_t)n;
        }
        close(im->status_r);
        im->status_r = -1;
        return got == sizeof(*st) ? 0 : -1;
}

lpb_err_t lpb_wait(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (im->waited) {
                if (box->output_limit)
                        return LPB_ERR_OUTPUT_LIMIT;
                if (box->cpu_limit)
                        return LPB_ERR_CPU_LIMIT;
                return box->timed_out ? LPB_ERR_TIMEOUT :
                       (box->oom_killed ? LPB_ERR_OOM_KILLED : LPB_OK);
        }

        int status = 0;
        int timed = 0;

        if (im->pidfd >= 0) {
                int timeout = -1;
                if (im->timeout_ms) {
                        uint64_t elapsed = lpb_now_ms() - im->start_ms;
                        int64_t rem = (int64_t)im->timeout_ms - (int64_t)elapsed;
                        timeout = rem <= 0 ? 0 : (int)rem;
                }
                struct pollfd pfd;
                pfd.fd = im->pidfd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int pr;
                do {
                        pr = poll(&pfd, 1, timeout);
                } while (pr < 0 && errno == EINTR);
                if (pr == 0)
                        timed = 1;
        } else {
                for (;;) {
                        pid_t r = waitpid(im->pid, &status, WNOHANG);
                        if (r == im->pid)
                                goto reaped;
                        if (r < 0) {
                                if (errno == EINTR)
                                        continue;
                                box->os_error = errno;
                                return LPB_ERR_SYSTEM;
                        }
                        if (im->timeout_ms) {
                                uint64_t elapsed = lpb_now_ms() - im->start_ms;
                                if (elapsed >= im->timeout_ms) {
                                        timed = 1;
                                        break;
                                }
                        }
                        struct timespec ts = { 0, 1000000 };
                        nanosleep(&ts, NULL);
                }
        }

        if (timed) {
                lpb_kill_tree(im);
                pid_t r;
                do {
                        r = waitpid(im->pid, &status, 0);
                } while (r < 0 && errno == EINTR);
                im->waited = true;
                box->timed_out = true;
                if (im->status_r >= 0) {
                        close(im->status_r);
                        im->status_r = -1;
                }
                if (WIFSIGNALED(status)) {
                        box->signaled = true;
                        box->signal = WTERMSIG(status);
                        box->exit_code = 128 + box->signal;
                } else {
                        box->exited = true;
                        box->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
                }
                lpb_after_wait(box, im);
                return LPB_ERR_TIMEOUT;
        }

        {
                pid_t r;
                do {
                        r = waitpid(im->pid, &status, 0);
                } while (r < 0 && errno == EINTR);
                if (r < 0) {
                        box->os_error = errno;
                        return LPB_ERR_SYSTEM;
                }
        }

reaped:
        im->waited = true;
        {
                struct lpb_status st;
                if (im->reaper && lpb_read_status(im, &st) == 0) {
                        if (st.kind == LPB_STATUS_SIGNALED) {
                                box->signaled = true;
                                box->signal = st.code;
                                box->exit_code = 128 + st.code;
                        } else {
                                box->exited = true;
                                box->exit_code = st.code;
                        }
                } else if (WIFEXITED(status)) {
                        box->exited = true;
                        box->exit_code = WEXITSTATUS(status);
                } else if (WIFSIGNALED(status)) {
                        box->signaled = true;
                        box->signal = WTERMSIG(status);
                        box->exit_code = 128 + box->signal;
                }
        }
        if (im->max_cpu_ms && box->signaled && box->signal == SIGXCPU)
                box->cpu_limit = true;
        lpb_after_wait(box, im);
        if (box->output_limit)
                return LPB_ERR_OUTPUT_LIMIT;
        if (box->cpu_limit)
                return LPB_ERR_CPU_LIMIT;
        if (box->timed_out)
                return LPB_ERR_TIMEOUT;
        return box->oom_killed ? LPB_ERR_OOM_KILLED : LPB_OK;
}

lpb_err_t lpb_kill(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (!im->waited)
                lpb_kill_tree(im);
        return LPB_OK;
}

static int lpb_timeout_left(struct lpb_impl *im)
{
        if (!im->timeout_ms)
                return -1;
        uint64_t elapsed = lpb_now_ms() - im->start_ms;
        if (elapsed >= im->timeout_ms)
                return 0;
        return (int)(im->timeout_ms - elapsed);
}

static int lpb_poll_fd(int fd, short events, int timeout_ms)
{
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r;
        do {
                r = poll(&pfd, 1, timeout_ms);
        } while (r < 0 && errno == EINTR);
        return r;
}

static void lpb_mark_timeout(lpb_t *box)
{
        box->timed_out = true;
        (void)lpb_kill(box);
}

lpb_ssize_t lpb_read(lpb_t *box, lpb_stream_t stream, void *buf, size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDOUT ? im->stdout_r :
                 stream == LPB_STDERR ? im->stderr_r : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        size_t used = stream == LPB_STDOUT ? im->stdout_bytes : im->stderr_bytes;
        size_t cap = stream == LPB_STDOUT ? im->max_stdout : im->max_stderr;
        size_t want = len;
        if (cap) {
                if (used >= cap)
                        want = 0;
                else if (cap - used < want)
                        want = cap - used;
        }
        if (im->max_output) {
                if (im->output_bytes >= im->max_output)
                        want = 0;
                else if (im->max_output - im->output_bytes < want)
                        want = im->max_output - im->output_bytes;
        }
        if (want == 0 && len != 0) {
                box->output_limit = true;
                (void)lpb_kill(box);
                errno = EFBIG;
                return -1;
        }
        int left = lpb_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                lpb_mark_timeout(box);
                errno = ETIMEDOUT;
                return -1;
        }
        int ready = lpb_poll_fd(fd, POLLIN, left);
        if (ready < 0) {
                box->os_error = errno;
                return -1;
        }
        if (ready == 0) {
                lpb_mark_timeout(box);
                errno = ETIMEDOUT;
                return -1;
        }
        ssize_t n;
        do {
                n = read(fd, buf, want);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
                if (stream == LPB_STDOUT)
                        im->stdout_bytes += (size_t)n;
                else
                        im->stderr_bytes += (size_t)n;
                im->output_bytes += (size_t)n;
                if ((cap && (stream == LPB_STDOUT ? im->stdout_bytes :
                             im->stderr_bytes) >= cap) ||
                    (im->max_output && im->output_bytes >= im->max_output)) {
                        box->output_limit = true;
                        (void)lpb_kill(box);
                }
        }
        return (lpb_ssize_t)n;
}

lpb_err_t lpb_wait_io(lpb_t *box, int timeout_ms, bool *stdout_ready,
                      bool *stderr_ready)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (stdout_ready)
                *stdout_ready = false;
        if (stderr_ready)
                *stderr_ready = false;

        struct pollfd pf[2];
        bool *ready[2];
        int n = 0;
        if (im->stdout_r >= 0) {
                pf[n].fd = im->stdout_r;
                pf[n].events = POLLIN;
                pf[n].revents = 0;
                ready[n] = stdout_ready;
                n++;
        }
        if (im->stderr_r >= 0) {
                pf[n].fd = im->stderr_r;
                pf[n].events = POLLIN;
                pf[n].revents = 0;
                ready[n] = stderr_ready;
                n++;
        }
        if (n == 0)
                return LPB_OK;

        int left = lpb_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                lpb_mark_timeout(box);
                return LPB_ERR_TIMEOUT;
        }
        if (im->timeout_ms && (timeout_ms < 0 || timeout_ms > left))
                timeout_ms = left;
        int r;
        do {
                r = poll(pf, (nfds_t)n, timeout_ms < 0 ? -1 : timeout_ms);
        } while (r < 0 && errno == EINTR);
        if (r < 0) {
                box->os_error = errno;
                return LPB_ERR_SYSTEM;
        }
        if (r == 0) {
                if (im->timeout_ms && lpb_timeout_left(im) == 0) {
                        lpb_mark_timeout(box);
                        return LPB_ERR_TIMEOUT;
                }
                return LPB_OK;
        }
        for (int i = 0; i < n; i++) {
                if (pf[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                        if (ready[i])
                                *ready[i] = true;
                }
        }
        return LPB_OK;
}

static ssize_t lpb_write_pipe(int fd, const void *buf, size_t len)
{
        sigset_t block;
        sigset_t old;
        sigset_t pending;
        sigemptyset(&block);
        sigaddset(&block, SIGPIPE);
        int pending_before = 0;
        if (sigpending(&pending) == 0)
                pending_before = sigismember(&pending, SIGPIPE) == 1;
        (void)pthread_sigmask(SIG_BLOCK, &block, &old);
        ssize_t n = write(fd, buf, len);
        int saved = errno;
        if (n < 0 && saved == EPIPE && !pending_before) {
                sigset_t after;
                if (sigpending(&after) == 0 && sigismember(&after, SIGPIPE)) {
                        int sig = 0;
                        (void)sigwait(&block, &sig);
                }
        }
        (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        errno = saved;
        return n;
}

lpb_ssize_t lpb_write(lpb_t *box, lpb_stream_t stream, const void *buf, size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDIN ? im->stdin_w : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        size_t off = 0;
        while (off < len) {
                int left = lpb_timeout_left(im);
                if (im->timeout_ms && left == 0) {
                        lpb_mark_timeout(box);
                        errno = ETIMEDOUT;
                        return -1;
                }
                int ready = lpb_poll_fd(fd, POLLOUT, left);
                if (ready < 0) {
                        box->os_error = errno;
                        return -1;
                }
                if (ready == 0) {
                        lpb_mark_timeout(box);
                        errno = ETIMEDOUT;
                        return -1;
                }
                size_t chunk = len - off;
                if (chunk > 4096)
                        chunk = 4096;
                ssize_t n;
                do {
                        n = lpb_write_pipe(fd, (const char *)buf + off, chunk);
                } while (n < 0 && errno == EINTR);
                if (n < 0)
                        return -1;
                if (n == 0)
                        break;
                off += (size_t)n;
        }
        return (lpb_ssize_t)off;
}

lpb_err_t lpb_close(lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        int *fd = stream == LPB_STDIN ? &im->stdin_w :
                  stream == LPB_STDOUT ? &im->stdout_r :
                  stream == LPB_STDERR ? &im->stderr_r : NULL;
        if (!fd)
                return LPB_ERR_INVALID_ARG;
        if (*fd >= 0) {
                close(*fd);
                *fd = -1;
        }
        return LPB_OK;
}

lpb_err_t lpb_close_stdin(lpb_t *box)
{
        return lpb_close(box, LPB_STDIN);
}

intptr_t lpb_fd(const lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDIN ? im->stdin_w :
                 stream == LPB_STDOUT ? im->stdout_r :
                 stream == LPB_STDERR ? im->stderr_r : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        return (intptr_t)fd;
}

intptr_t lpb_native_handle(const lpb_t *box, lpb_stream_t stream)
{
        return lpb_fd(box, stream);
}

void lpb_destroy(lpb_t *box)
{
        if (!box)
                return;
        struct lpb_impl *im = box->_impl;
        if (im) {
                if (!im->waited && im->pid > 0) {
                        lpb_kill_tree(im);
                        int st;
                        pid_t r;
                        do {
                                r = waitpid(im->pid, &st, 0);
                        } while (r < 0 && errno == EINTR);
                        im->waited = true;
                }
                if (im->pidfd >= 0)
                        close(im->pidfd);
                if (im->stdin_w >= 0)
                        close(im->stdin_w);
                if (im->stdout_r >= 0)
                        close(im->stdout_r);
                if (im->stderr_r >= 0)
                        close(im->stderr_r);
                if (im->status_r >= 0)
                        close(im->status_r);
                lpb_cgroup_cleanup(im);
                free(im);
        }
        memset(box, 0, sizeof(*box));
        box->exit_code = -1;
}

#elif defined(__APPLE__)

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <sys/event.h>
#include <libproc.h>
#include <sys/sysctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);

struct lpb_mac_track {
        pid_t pid;
        uint64_t start;
};

struct lpb_impl {
        pid_t pid;
        int kq;
        int stdin_w;
        int stdout_r;
        int stderr_r;
        uint32_t timeout_ms;
        uint64_t start_ms;
        bool waited;
        size_t max_stdout;
        size_t max_stderr;
        size_t max_output;
        size_t stdout_bytes;
        size_t stderr_bytes;
        size_t output_bytes;
        uint32_t max_cpu_ms;
        struct lpb_mac_track *tracked;
        size_t tracked_count;
        size_t tracked_cap;
        pthread_t monitor;
        bool monitor_started;
        volatile int monitor_stop;
};

static uint64_t lpb_now_ms(void)
{
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

struct lpb_mac_buf {
        char *p;
        size_t len;
        size_t cap;
};

static int lpb_mac_reserve(struct lpb_mac_buf *b, size_t extra)
{
        if (b->len + extra + 1 <= b->cap)
                return 0;
        size_t cap = b->cap ? b->cap : 1024;
        while (cap < b->len + extra + 1) {
                if (cap > SIZE_MAX / 2) {
                        errno = ENOMEM;
                        return -1;
                }
                cap *= 2;
        }
        char *np = realloc(b->p, cap);
        if (!np)
                return -1;
        b->p = np;
        b->cap = cap;
        return 0;
}

static int lpb_mac_addn(struct lpb_mac_buf *b, const char *s, size_t n)
{
        if (lpb_mac_reserve(b, n) < 0)
                return -1;
        memcpy(b->p + b->len, s, n);
        b->len += n;
        b->p[b->len] = '\0';
        return 0;
}

static int lpb_mac_adds(struct lpb_mac_buf *b, const char *s)
{
        return lpb_mac_addn(b, s, strlen(s));
}

static int lpb_mac_printf(struct lpb_mac_buf *b, const char *fmt, ...)
{
        va_list ap, ap2;
        va_start(ap, fmt);
        va_copy(ap2, ap);
        int n = vsnprintf(NULL, 0, fmt, ap);
        va_end(ap);
        if (n < 0) {
                va_end(ap2);
                return -1;
        }
        if (lpb_mac_reserve(b, (size_t)n) < 0) {
                va_end(ap2);
                return -1;
        }
        vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap2);
        va_end(ap2);
        b->len += (size_t)n;
        return 0;
}

static int lpb_mac_quote(struct lpb_mac_buf *b, const char *s)
{
        for (; *s; s++) {
                if (*s == '"' || *s == '\\') {
                        if (lpb_mac_addn(b, "\\", 1) < 0)
                                return -1;
                }
                if (lpb_mac_addn(b, s, 1) < 0)
                        return -1;
        }
        return 0;
}

static int lpb_mac_op(struct lpb_mac_buf *b, const char *op, const char *path,
                      int is_dir)
{
        if (lpb_mac_printf(b, "(allow %s (%s \"", op,
                           is_dir ? "subpath" : "literal") < 0)
                return -1;
        if (lpb_mac_quote(b, path) < 0)
                return -1;
        return lpb_mac_adds(b, "\"))");
}

static int lpb_mac_add_write(struct lpb_mac_buf *b, const lpb_config_t *cfg,
                             const char *path, int is_dir)
{
        if (lpb_opt(cfg, LPB_OPT_FILE_METADATA))
                return lpb_mac_op(b, "file-write*", path, is_dir);
        static const char *ops[] = {
                "file-write-data", "file-write-create", "file-write-unlink"
        };
        for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
                if (lpb_mac_op(b, ops[i], path, is_dir) < 0)
                        return -1;
        }
        return 0;
}

static int lpb_mac_add_exec(struct lpb_mac_buf *b, const char *path, int is_dir,
                            int depth)
{
        if (lpb_mac_op(b, "file-read*", path, is_dir) < 0)
                return -1;
        if (lpb_mac_op(b, "process-exec", path, is_dir) < 0)
                return -1;
        if (lpb_mac_op(b, "file-map-executable", path, is_dir) < 0)
                return -1;
        if (!is_dir && depth > 0 && strcmp(path, "/bin/sh") == 0) {
                static const char *variants[] = { "/bin/bash", "/bin/zsh" };
                for (size_t i = 0; i < sizeof(variants) / sizeof(variants[0]); i++) {
                        char vp[PATH_MAX];
                        if (realpath(variants[i], vp)) {
                                if (lpb_mac_add_exec(b, vp, 0, depth - 1) < 0)
                                        return -1;
                        }
                }
        }
        if (is_dir || depth <= 0)
                return 0;
        int fd = open(path, O_RDONLY);
        if (fd < 0)
                return 0;
        char line[512];
        ssize_t n = read(fd, line, sizeof(line) - 1);
        close(fd);
        if (n < 2)
                return 0;
        line[n] = '\0';
        if (line[0] != '#' || line[1] != '!')
                return 0;
        char *p = line + 2;
        while (*p == ' ' || *p == '\t')
                p++;
        char *e = p;
        while (*e && *e != ' ' && *e != '\t' && *e != '\r' && *e != '\n')
                e++;
        *e = '\0';
        if (*p) {
                char rp[PATH_MAX];
                if (realpath(p, rp)) {
                        if (lpb_mac_add_exec(b, rp, 0, depth - 1) < 0)
                                return -1;
                }
        }
        return 0;
}

static int lpb_mac_resolve(const lpb_config_t *cfg, const char *path, char *out)
{
        char tmp[PATH_MAX * 2];
        const char *p = path;
        if (path[0] != '/' && cfg->work_dir) {
                int n = snprintf(tmp, sizeof(tmp), "%s/%s", cfg->work_dir, path);
                if (n < 0 || (size_t)n >= sizeof(tmp)) {
                        errno = ENAMETOOLONG;
                        return -1;
                }
                p = tmp;
        }
        if (realpath(p, out))
                return 0;
        int e = errno;
        if (access(p, F_OK) == 0) {
                size_t len = strlen(p);
                if (len < PATH_MAX) {
                        memcpy(out, p, len + 1);
                        return 0;
                }
                errno = ENAMETOOLONG;
                return -1;
        }
        errno = e;
        return -1;
}

static int lpb_mac_profile(const lpb_config_t *cfg, char **out, char *errbuf,
                           size_t errcap)
{
        struct lpb_mac_buf b;
        const char *stage = "base";
        const char *badpath = NULL;
        char badbuf[PATH_MAX];
        badbuf[0] = '\0';
        memset(&b, 0, sizeof(b));

        if (lpb_mac_adds(&b, "(version 1)(deny default)") < 0)
                goto fail;
        if (lpb_mac_adds(&b, "(allow file-read-metadata)") < 0)
                goto fail;
        if (lpb_mac_adds(&b,
                "(allow file-read* (literal \"/\") (subpath \"/System\") "
                "(subpath \"/usr/lib\") (subpath \"/usr/share\") "
                "(subpath \"/Library/Apple\") (subpath \"/private/var/db/dyld\") "
                "(literal \"/dev/null\") (literal \"/dev/urandom\") "
                "(literal \"/dev/random\"))") < 0)
                goto fail;
        if (lpb_mac_adds(&b, "(allow file-write-data (literal \"/dev/null\"))") < 0)
                goto fail;
        if (lpb_mac_adds(&b,
                "(allow signal (target self))"
                "(allow signal (target pgrp))"
                "(deny process-info*)(deny mach-priv-task-port)"
                "(deny mach-lookup (global-name \"com.apple.system-task-ports\"))") < 0)
                goto fail;
        if (lpb_mac_adds(&b, lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES) ?
                         "(allow process-fork)" : "(deny process-fork)") < 0)
                goto fail;

        if (lpb_net_enabled(cfg) && lpb_unix_enabled(cfg)) {
                if (lpb_mac_adds(&b, "(allow network*)") < 0)
                        goto fail;
        } else if (lpb_net_enabled(cfg)) {
                if (lpb_mac_adds(&b,
                        "(allow network-outbound (remote ip \"*:*\"))"
                        "(allow network-inbound (local ip \"*:*\"))") < 0)
                        goto fail;
        } else if (lpb_unix_enabled(cfg)) {
                if (lpb_mac_adds(&b,
                        "(allow network-outbound (remote unix-socket))") < 0)
                        goto fail;
        }
        if (lpb_net_enabled(cfg)) {
                static const char *net_files[] = {
                        "/private/etc/resolv.conf", "/private/etc/hosts",
                        "/private/etc/nsswitch.conf", "/private/etc/gai.conf",
                        "/private/etc/services", "/private/etc/protocols"
                };
                stage = "network";
                for (size_t i = 0; i < sizeof(net_files) / sizeof(net_files[0]); i++) {
                        badpath = net_files[i];
                        if (lpb_mac_op(&b, "file-read*", net_files[i], 0) < 0)
                                goto fail;
                }
                badpath = "/private/etc/ssl";
                if (lpb_mac_op(&b, "file-read*", "/private/etc/ssl", 1) < 0)
                        goto fail;
        }

        {
                stage = "cwd";
                char cwd[PATH_MAX];
                int have_cwd = 0;
                if (cfg->work_dir)
                        have_cwd = realpath(cfg->work_dir, cwd) != NULL;
                else
                        have_cwd = getcwd(cwd, sizeof(cwd)) != NULL;
                if (have_cwd) {
                        snprintf(badbuf, sizeof(badbuf), "%s", cwd);
                        badpath = badbuf;
                } else {
                        badpath = cfg->work_dir;
                }
                if (have_cwd && lpb_mac_op(&b, "file-read*", cwd, 0) < 0)
                        goto fail;
        }

        stage = "exec";
        badpath = cfg->exec_path;
        char ep[PATH_MAX];
        if (lpb_mac_resolve(cfg, cfg->exec_path, ep) < 0)
                goto fail;
        struct stat st;
        int ep_dir = stat(ep, &st) == 0 && S_ISDIR(st.st_mode);
        snprintf(badbuf, sizeof(badbuf), "%s", ep);
        badpath = badbuf;
        if (lpb_mac_add_exec(&b, ep, ep_dir, 4) < 0)
                goto fail;

        for (size_t i = 0; i < cfg->rule_count; i++) {
                const char *rp = cfg->rules[i].path;
                uint32_t perms = cfg->rules[i].perms;
                stage = "rule";
                badpath = rp;
                if (!rp) {
                        errno = EINVAL;
                        goto fail;
                }
                char resolved[PATH_MAX];
                if (lpb_mac_resolve(cfg, rp, resolved) < 0)
                        goto fail;
                snprintf(badbuf, sizeof(badbuf), "%s", resolved);
                badpath = badbuf;
                int is_dir = stat(resolved, &st) == 0 && S_ISDIR(st.st_mode);
                if (perms & LPB_PERM_EXEC) {
                        if (lpb_mac_add_exec(&b, resolved, is_dir, 4) < 0)
                                goto fail;
                }
                if (perms & LPB_PERM_READ) {
                        if (lpb_mac_op(&b, "file-read*", resolved, is_dir) < 0)
                                goto fail;
                }
                if (perms & LPB_PERM_WRITE) {
                        if (lpb_mac_op(&b, "file-read*", resolved, is_dir) < 0)
                                goto fail;
                        if (lpb_mac_add_write(&b, cfg, resolved, is_dir) < 0)
                                goto fail;
                }
        }

        if (cfg->scratch_dir && *cfg->scratch_dir) {
                stage = "scratch";
                badpath = cfg->scratch_dir;
                char sp[PATH_MAX];
                if (lpb_mac_resolve(cfg, cfg->scratch_dir, sp) == 0) {
                        snprintf(badbuf, sizeof(badbuf), "%s", sp);
                        badpath = badbuf;
                        int is_dir = stat(sp, &st) == 0 && S_ISDIR(st.st_mode);
                        if (lpb_mac_op(&b, "file-read*", sp, is_dir) < 0 ||
                            lpb_mac_add_write(&b, cfg, sp, is_dir) < 0)
                                goto fail;
                }
        }

        stage = "profile-buffer";
        badpath = NULL;
        if (lpb_mac_reserve(&b, 1) < 0)
                goto fail;
        b.p[b.len] = '\0';
        *out = b.p;
        return 0;

fail:
        {
                int e = errno ? errno : EINVAL;
                if (errbuf && errcap) {
                        if (badpath)
                                snprintf(errbuf, errcap, "%s: %s: %s", stage,
                                         badpath, strerror(e));
                        else
                                snprintf(errbuf, errcap, "%s: %s", stage,
                                         strerror(e));
                }
                free(b.p);
                errno = e;
        }
        return -1;
}

static int lpb_mac_pipe(int p[2])
{
        if (pipe(p) < 0)
                return -1;
        if (fcntl(p[0], F_SETFD, FD_CLOEXEC) < 0 ||
            fcntl(p[1], F_SETFD, FD_CLOEXEC) < 0) {
                int e = errno;
                close(p[0]);
                close(p[1]);
                errno = e;
                return -1;
        }
        return 0;
}

static int lpb_mac_move_fd(int *fd, int target)
{
        if (*fd < 0)
                return -1;
        if (*fd == target) {
                if (fcntl(target, F_SETFD, 0) < 0)
                        return -1;
        } else {
                if (dup2(*fd, target) < 0)
                        return -1;
                close(*fd);
        }
        *fd = -1;
        return 0;
}

static int lpb_mac_devnull(int target, int flags)
{
        int fd = open("/dev/null", flags);
        if (fd < 0)
                return -1;
        return lpb_mac_move_fd(&fd, target);
}

static int lpb_mac_close_extra(int keep)
{
        struct rlimit rl;
        unsigned long maxfd = 1ul << 20;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
            rl.rlim_cur > 0)
                maxfd = (unsigned long)rl.rlim_cur;
        for (unsigned long fd = 3; fd < maxfd; fd++) {
                if ((int)fd == keep)
                        continue;
                close((int)fd);
        }
        return 0;
}

static int lpb_mac_rlimits(const lpb_config_t *cfg)
{
        struct rlimit rl;
        if (cfg->limits.mem_bytes || cfg->limits.pids) {
                errno = ENOTSUP;
                return -1;
        }
        rl.rlim_cur = 0;
        rl.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &rl);
        if (cfg->limits.file_bytes) {
                if (getrlimit(RLIMIT_FSIZE, &rl) == 0) {
                        rlim_t want = (rlim_t)cfg->limits.file_bytes;
                        if (want < rl.rlim_max) {
                                rl.rlim_cur = want;
                                rl.rlim_max = want;
                        } else {
                                rl.rlim_cur = rl.rlim_max;
                        }
                        if (setrlimit(RLIMIT_FSIZE, &rl) < 0)
                                return -1;
                }
        }
        if (cfg->limits.open_files) {
                if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
                        rlim_t want = (rlim_t)cfg->limits.open_files;
                        if (want < rl.rlim_max) {
                                rl.rlim_cur = want;
                                rl.rlim_max = want;
                        } else {
                                rl.rlim_cur = rl.rlim_max;
                        }
                        if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
                                return -1;
                }
        }
        if (cfg->limits.cpu_ms) {
                unsigned long secs = ((unsigned long)cfg->limits.cpu_ms + 999ul) / 1000ul;
                if (secs < 1)
                        secs = 1;
                rl.rlim_cur = (rlim_t)secs;
                rl.rlim_max = (rlim_t)(secs + 1);
                if (setrlimit(RLIMIT_CPU, &rl) < 0)
                        return -1;
        } else if (cfg->limits.timeout_ms) {
                unsigned long secs = ((unsigned long)cfg->limits.timeout_ms + 999ul) / 1000ul;
                if (secs < 1)
                        secs = 1;
                rl.rlim_cur = (rlim_t)(secs + 1);
                rl.rlim_max = (rlim_t)(secs + 2);
                if (setrlimit(RLIMIT_CPU, &rl) < 0)
                        return -1;
        }
        return 0;
}

static uint64_t lpb_mac_proc_start(pid_t pid)
{
        struct proc_bsdinfo bi;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) <= 0)
                return 0;
        return (uint64_t)bi.pbi_start_tvsec * 1000000ull +
               (uint64_t)bi.pbi_start_tvusec;
}

static int lpb_mac_track_add(struct lpb_impl *im, pid_t pid)
{
        if (pid <= 0)
                return 0;
        for (size_t i = 0; i < im->tracked_count; i++) {
                if (im->tracked[i].pid == pid)
                        return 0;
        }
        if (im->tracked_count == im->tracked_cap) {
                size_t cap = im->tracked_cap ? im->tracked_cap * 2 : 16;
                struct lpb_mac_track *next =
                        (struct lpb_mac_track *)realloc(im->tracked,
                                                        cap * sizeof(*next));
                if (!next)
                        return -1;
                im->tracked = next;
                im->tracked_cap = cap;
        }
        im->tracked[im->tracked_count].pid = pid;
        im->tracked[im->tracked_count].start = lpb_mac_proc_start(pid);
        im->tracked_count++;
        if (im->kq >= 0) {
                struct kevent ev;
                EV_SET(&ev, pid, EVFILT_PROC, EV_ADD | EV_ENABLE,
                       NOTE_FORK | NOTE_EXIT, 0, NULL);
                (void)kevent(im->kq, &ev, 1, NULL, 0, NULL);
        }
        return 0;
}

static bool lpb_mac_tracked(const struct lpb_impl *im, pid_t pid)
{
        for (size_t i = 0; i < im->tracked_count; i++) {
                if (im->tracked[i].pid == pid)
                        return true;
        }
        return false;
}

static void lpb_mac_track_remove(struct lpb_impl *im, pid_t pid)
{
        for (size_t i = 0; i < im->tracked_count; i++) {
                if (im->tracked[i].pid == pid) {
                        im->tracked[i] = im->tracked[im->tracked_count - 1];
                        im->tracked_count--;
                        return;
                }
        }
}

static void lpb_mac_track_scan(struct lpb_impl *im)
{
        if (im->pid <= 0)
                return;
        if (lpb_mac_track_add(im, im->pid) < 0)
                return;

        int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
        if (bytes <= 0)
                return;
        pid_t *pids = (pid_t *)malloc((size_t)bytes);
        if (!pids)
                return;
        bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, bytes);
        if (bytes <= 0) {
                free(pids);
                return;
        }
        size_t count = (size_t)bytes / sizeof(pid_t);

        int changed = 1;
        while (changed) {
                changed = 0;
                for (size_t i = 0; i < count; i++) {
                        pid_t pid = pids[i];
                        if (pid <= 0 || lpb_mac_tracked(im, pid))
                                continue;
                        struct proc_bsdinfo bi;
                        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0,
                                         &bi, sizeof(bi)) <= 0)
                                continue;
                        if (!lpb_mac_tracked(im, (pid_t)bi.pbi_ppid))
                                continue;
                        if (lpb_mac_track_add(im, pid) == 0)
                                changed = 1;
                }
        }
        free(pids);
}

static void lpb_mac_kq_drain(struct lpb_impl *im)
{
        if (im->kq < 0)
                return;
        struct kevent ev[32];
        struct timespec zero = { 0, 0 };
        int changed = 0;
        for (;;) {
                int n = kevent(im->kq, NULL, 0, ev, 32, &zero);
                if (n <= 0)
                        break;
                for (int i = 0; i < n; i++) {
                        pid_t pid = (pid_t)ev[i].ident;
                        if (ev[i].fflags & NOTE_EXIT) {
                                lpb_mac_track_remove(im, pid);
                        } else if (ev[i].fflags & (NOTE_FORK | NOTE_CHILD)) {
                                changed = 1;
                        }
                }
        }
        if (changed)
                lpb_mac_track_scan(im);
}

static void *lpb_mac_monitor_main(void *arg)
{
        struct lpb_impl *im = (struct lpb_impl *)arg;
        sigset_t block;
        sigemptyset(&block);
        sigaddset(&block, SIGPIPE);
        (void)pthread_sigmask(SIG_BLOCK, &block, NULL);
        while (!im->monitor_stop) {
                lpb_mac_kq_drain(im);
                struct timespec nap = { 0, 1000000 };
                nanosleep(&nap, NULL);
        }
        lpb_mac_kq_drain(im);
        return NULL;
}

static void lpb_mac_monitor_start(struct lpb_impl *im)
{
        im->monitor_stop = 0;
        if (pthread_create(&im->monitor, NULL, lpb_mac_monitor_main, im) == 0)
                im->monitor_started = true;
}

static void lpb_mac_monitor_stop(struct lpb_impl *im)
{
        if (!im->monitor_started)
                return;
        im->monitor_stop = 1;
        (void)pthread_join(im->monitor, NULL);
        im->monitor_started = false;
}

static bool lpb_mac_track_alive(const struct lpb_mac_track *track)
{
        uint64_t start = lpb_mac_proc_start(track->pid);
        return start != 0 && (track->start == 0 || start == track->start);
}

static void lpb_mac_kill_tracked(struct lpb_impl *im, bool include_root)
{
        lpb_mac_kq_drain(im);
        lpb_mac_track_scan(im);
        for (size_t i = 0; i < im->tracked_count; i++) {
                if (!include_root && im->tracked[i].pid == im->pid)
                        continue;
                if (lpb_mac_track_alive(&im->tracked[i]))
                        (void)kill(im->tracked[i].pid, SIGKILL);
        }
        if (include_root && im->pid > 0)
                (void)kill(im->pid, SIGKILL);
        if (include_root && im->pid > 0)
                (void)kill(-im->pid, SIGKILL);
}

static void lpb_mac_kill_tree(struct lpb_impl *im)
{
        if (im->pid <= 0)
                return;
        lpb_mac_monitor_stop(im);
        bool include_root = !im->waited;
        for (int i = 0; i < 4; i++) {
                lpb_mac_kill_tracked(im, include_root && i == 0);
                include_root = false;
        }
}

lpb_err_t lpb_spawn(lpb_t *box, const lpb_config_t *cfg)
{
        if (!box || !cfg || !cfg->exec_path || !*cfg->exec_path)
                return LPB_ERR_INVALID_ARG;
        if (cfg->rule_count > LPB_MAX_RULES)
                return LPB_ERR_INVALID_ARG;

        memset(box, 0, sizeof(*box));
        box->exit_code = -1;

        if (lpb_isolation_requested(cfg) ||
            cfg->net_mode == LPB_NET_LOOPBACK ||
            cfg->unix_mode == LPB_UNIX_ABSTRACT) {
                box->os_error = ENOTSUP;
                return LPB_ERR_SANDBOX_SETUP;
        }

        char *profile = NULL;
        char perr[256] = { 0 };
        if (lpb_mac_profile(cfg, &profile, perr, sizeof(perr)) < 0) {
                box->os_error = errno;
                if (getenv("LPB_DEBUG") && perr[0])
                        fprintf(stderr, "lpbox(mac): profile: %s\n", perr);
                return LPB_ERR_SANDBOX_SETUP;
        }

        struct lpb_impl *im = calloc(1, sizeof(*im));
        if (!im) {
                free(profile);
                return LPB_ERR_SYSTEM;
        }
        im->pid = -1;
        im->kq = -1;
        im->stdin_w = -1;
        im->stdout_r = -1;
        im->stderr_r = -1;
        im->max_stdout = cfg->limits.stdout_bytes;
        im->max_stderr = cfg->limits.stderr_bytes;
        im->max_output = cfg->limits.output_bytes;
        im->max_cpu_ms = cfg->limits.cpu_ms;

        int in_p[2] = { -1, -1 };
        int out_p[2] = { -1, -1 };
        int err_p[2] = { -1, -1 };
        int errp[2] = { -1, -1 };
        int os_err = 0;
        lpb_err_t rv = LPB_ERR_SPAWN_FAILED;

        if (lpb_mac_pipe(in_p) < 0 || lpb_mac_pipe(out_p) < 0 ||
            lpb_mac_pipe(err_p) < 0 || lpb_mac_pipe(errp) < 0) {
                os_err = errno;
                goto fail;
        }

        uint64_t start = lpb_now_ms();
        pid_t pid = fork();
        if (pid < 0) {
                os_err = errno;
                goto fail;
        }

        if (pid == 0) {
                close(in_p[1]);
                close(out_p[0]);
                close(err_p[0]);
                close(errp[0]);
                in_p[1] = out_p[0] = err_p[0] = errp[0] = -1;

                if (setpgid(0, 0) < 0)
                        goto child_fail;
                if (cfg->work_dir && chdir(cfg->work_dir) < 0)
                        goto child_fail;

                if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO)) {
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                                if (lpb_mac_move_fd(&in_p[0], 0) < 0)
                                        goto child_fail;
                        } else if (lpb_mac_devnull(0, O_RDONLY) < 0) {
                                goto child_fail;
                        }
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                                if (lpb_mac_move_fd(&out_p[1], 1) < 0)
                                        goto child_fail;
                        } else if (lpb_mac_devnull(1, O_WRONLY) < 0) {
                                goto child_fail;
                        }
                        if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                                if (lpb_mac_move_fd(&err_p[1], 2) < 0)
                                        goto child_fail;
                        } else if (lpb_mac_devnull(2, O_WRONLY) < 0) {
                                goto child_fail;
                        }
                }
                if (in_p[0] >= 0)
                        close(in_p[0]);
                if (out_p[1] >= 0)
                        close(out_p[1]);
                if (err_p[1] >= 0)
                        close(err_p[1]);
                (void)lpb_mac_close_extra(errp[1]);
                if (lpb_mac_rlimits(cfg) < 0)
                        goto child_fail;

                char *sberr = NULL;
                if (sandbox_init(profile, 0, &sberr) != 0) {
                        (void)!write(2, "lpbox: sandbox_init: ", 21);
                        if (sberr) {
                                (void)!write(2, sberr, strlen(sberr));
                                sandbox_free_error(sberr);
                        } else {
                                (void)!write(2, "unknown error", 13);
                        }
                        (void)!write(2, "\n", 1);
                        errno = ECANCELED;
                        goto child_fail;
                }

                char *argv0[2];
                char *const *argv;
                if (cfg->argv) {
                        argv = (char *const *)cfg->argv;
                } else {
                        argv0[0] = (char *)cfg->exec_path;
                        argv0[1] = NULL;
                        argv = argv0;
                }
                char *empty_env[1] = { NULL };
                char *const *envp = cfg->envp ? (char *const *)cfg->envp : empty_env;
                execve(cfg->exec_path, argv, envp);
                {
                        int e = errno;
                        if (getenv("LPB_DEBUG")) {
                                const char *es = strerror(e);
                                (void)!write(2, "lpbox(mac): execve: ", 20);
                                (void)!write(2, cfg->exec_path, strlen(cfg->exec_path));
                                (void)!write(2, ": ", 2);
                                (void)!write(2, es, strlen(es));
                                (void)!write(2, "\n", 1);
                        }
                        errno = e;
                }
                goto child_fail;

child_fail:
                {
                        int e = errno;
                        (void)!write(errp[1], &e, sizeof(e));
                }
                _exit(127);
        }

        free(profile);
        profile = NULL;

        if (in_p[0] >= 0) { close(in_p[0]); in_p[0] = -1; }
        if (out_p[1] >= 0) { close(out_p[1]); out_p[1] = -1; }
        if (err_p[1] >= 0) { close(err_p[1]); err_p[1] = -1; }
        if (errp[1] >= 0) { close(errp[1]); errp[1] = -1; }

        int child_errno = 0;
        size_t got = 0;
        while (got < sizeof(child_errno)) {
                ssize_t n = read(errp[0], (char *)&child_errno + got,
                                 sizeof(child_errno) - got);
                if (n < 0) {
                        if (errno == EINTR)
                                continue;
                        break;
                }
                if (n == 0)
                        break;
                got += (size_t)n;
        }
        if (errp[0] >= 0) { close(errp[0]); errp[0] = -1; }

        if (got == sizeof(child_errno)) {
                os_err = child_errno;
                (void)waitpid(pid, NULL, 0);
                rv = LPB_ERR_SANDBOX_SETUP;
                goto fail;
        }

        im->pid = pid;
        im->timeout_ms = cfg->limits.timeout_ms;
        im->start_ms = start;
        im->kq = kqueue();
        if (im->kq >= 0) {
                struct kevent ev;
                EV_SET(&ev, im->pid, EVFILT_PROC, EV_ADD | EV_ENABLE,
                       NOTE_FORK | NOTE_EXIT, 0, NULL);
                (void)kevent(im->kq, &ev, 1, NULL, 0, NULL);
        }
        (void)lpb_mac_track_add(im, im->pid);
        lpb_mac_monitor_start(im);
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                im->stdin_w = in_p[1];
                in_p[1] = -1;
        }
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                im->stdout_r = out_p[0];
                out_p[0] = -1;
        }
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO) && lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                im->stderr_r = err_p[0];
                err_p[0] = -1;
        }
        if (in_p[1] >= 0) { close(in_p[1]); in_p[1] = -1; }
        if (out_p[0] >= 0) { close(out_p[0]); out_p[0] = -1; }
        if (err_p[0] >= 0) { close(err_p[0]); err_p[0] = -1; }

        box->_impl = im;
        box->pidns = false;
        box->proc_isolated = false;
        box->os_error = 0;
        return LPB_OK;

fail:
        free(profile);
        if (in_p[0] >= 0) close(in_p[0]);
        if (in_p[1] >= 0) close(in_p[1]);
        if (out_p[0] >= 0) close(out_p[0]);
        if (out_p[1] >= 0) close(out_p[1]);
        if (err_p[0] >= 0) close(err_p[0]);
        if (err_p[1] >= 0) close(err_p[1]);
        if (errp[0] >= 0) close(errp[0]);
        if (errp[1] >= 0) close(errp[1]);
        free(im);
        box->os_error = os_err;
        return rv;
}

lpb_err_t lpb_wait(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (im->waited) {
                if (box->output_limit)
                        return LPB_ERR_OUTPUT_LIMIT;
                if (box->cpu_limit)
                        return LPB_ERR_CPU_LIMIT;
                if (box->timed_out)
                        return LPB_ERR_TIMEOUT;
                return LPB_OK;
        }

        int status = 0;
        int timed = 0;
        int have_status = 0;
        int kq = kqueue();
        int kq_exited = 0;

        if (kq >= 0) {
                struct kevent ev;
                EV_SET(&ev, im->pid, EVFILT_PROC, EV_ADD | EV_ENABLE,
                       NOTE_EXIT, 0, NULL);
                if (kevent(kq, &ev, 1, NULL, 0, NULL) == 0) {
                        for (;;) {
                                struct timespec ts;
                                struct timespec *tsp = NULL;
                                if (im->timeout_ms) {
                                        uint64_t elapsed = lpb_now_ms() - im->start_ms;
                                        int64_t rem = (int64_t)im->timeout_ms -
                                                      (int64_t)elapsed;
                                        if (rem <= 0) {
                                                timed = 1;
                                                break;
                                        }
                                        ts.tv_sec = (time_t)(rem / 1000);
                                        ts.tv_nsec = (long)((rem % 1000) * 1000000);
                                        tsp = &ts;
                                }
                                struct kevent out;
                                int n = kevent(kq, NULL, 0, &out, 1, tsp);
                                if (n < 0) {
                                        if (errno == EINTR)
                                                continue;
                                        break;
                                }
                                if (n == 0) {
                                        timed = 1;
                                        break;
                                }
                                kq_exited = 1;
                                break;
                        }
                }
                close(kq);
        }

        if (!timed && !kq_exited) {
                for (;;) {
                        pid_t r = waitpid(im->pid, &status, WNOHANG);
                        if (r == im->pid) {
                                have_status = 1;
                                break;
                        }
                        if (r < 0) {
                                if (errno == EINTR)
                                        continue;
                                box->os_error = errno;
                                return LPB_ERR_SYSTEM;
                        }
                        if (im->timeout_ms) {
                                uint64_t elapsed = lpb_now_ms() - im->start_ms;
                                if (elapsed >= im->timeout_ms) {
                                        timed = 1;
                                        break;
                                }
                        }
                        struct timespec nap = { 0, 1000000 };
                        nanosleep(&nap, NULL);
                }
        }

        if (timed) {
                lpb_mac_kill_tree(im);
                pid_t r;
                do {
                        r = waitpid(im->pid, &status, 0);
                } while (r < 0 && errno == EINTR);
                im->waited = true;
                box->timed_out = true;
                if (WIFSIGNALED(status)) {
                        box->signaled = true;
                        box->signal = WTERMSIG(status);
                        box->exit_code = 128 + box->signal;
                } else {
                        box->exited = true;
                        box->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
                }
                return LPB_ERR_TIMEOUT;
        }

        if (!have_status) {
                pid_t r;
                do {
                        r = waitpid(im->pid, &status, 0);
                } while (r < 0 && errno == EINTR);
                if (r < 0) {
                        box->os_error = errno;
                        return LPB_ERR_SYSTEM;
                }
        }

        im->waited = true;
        if (WIFEXITED(status)) {
                box->exited = true;
                box->exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
                box->signaled = true;
                box->signal = WTERMSIG(status);
                box->exit_code = 128 + box->signal;
        }
        if (im->max_cpu_ms && box->signaled && box->signal == SIGXCPU)
                box->cpu_limit = true;
        if (box->output_limit)
                return LPB_ERR_OUTPUT_LIMIT;
        if (box->cpu_limit)
                return LPB_ERR_CPU_LIMIT;
        if (box->timed_out)
                return LPB_ERR_TIMEOUT;
        return LPB_OK;
}

lpb_err_t lpb_kill(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (!im->waited)
                lpb_mac_kill_tree(im);
        return LPB_OK;
}

static int lpb_timeout_left(struct lpb_impl *im)
{
        if (!im->timeout_ms)
                return -1;
        uint64_t elapsed = lpb_now_ms() - im->start_ms;
        if (elapsed >= im->timeout_ms)
                return 0;
        return (int)(im->timeout_ms - elapsed);
}

static int lpb_poll_fd(int fd, short events, int timeout_ms)
{
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r;
        do {
                r = poll(&pfd, 1, timeout_ms);
        } while (r < 0 && errno == EINTR);
        return r;
}

static void lpb_mark_timeout(lpb_t *box)
{
        box->timed_out = true;
        (void)lpb_kill(box);
}

lpb_ssize_t lpb_read(lpb_t *box, lpb_stream_t stream, void *buf, size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDOUT ? im->stdout_r :
                 stream == LPB_STDERR ? im->stderr_r : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        size_t used = stream == LPB_STDOUT ? im->stdout_bytes : im->stderr_bytes;
        size_t cap = stream == LPB_STDOUT ? im->max_stdout : im->max_stderr;
        size_t want = len;
        if (cap) {
                if (used >= cap)
                        want = 0;
                else if (cap - used < want)
                        want = cap - used;
        }
        if (im->max_output) {
                if (im->output_bytes >= im->max_output)
                        want = 0;
                else if (im->max_output - im->output_bytes < want)
                        want = im->max_output - im->output_bytes;
        }
        if (want == 0 && len != 0) {
                box->output_limit = true;
                (void)lpb_kill(box);
                errno = EFBIG;
                return -1;
        }
        int left = lpb_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                lpb_mark_timeout(box);
                errno = ETIMEDOUT;
                return -1;
        }
        int ready = lpb_poll_fd(fd, POLLIN, left);
        if (ready < 0) {
                box->os_error = errno;
                return -1;
        }
        if (ready == 0) {
                lpb_mark_timeout(box);
                errno = ETIMEDOUT;
                return -1;
        }
        ssize_t n;
        do {
                n = read(fd, buf, want);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
                if (stream == LPB_STDOUT)
                        im->stdout_bytes += (size_t)n;
                else
                        im->stderr_bytes += (size_t)n;
                im->output_bytes += (size_t)n;
                if ((cap && (stream == LPB_STDOUT ? im->stdout_bytes :
                             im->stderr_bytes) >= cap) ||
                    (im->max_output && im->output_bytes >= im->max_output)) {
                        box->output_limit = true;
                        (void)lpb_kill(box);
                }
        }
        return (lpb_ssize_t)n;
}

lpb_err_t lpb_wait_io(lpb_t *box, int timeout_ms, bool *stdout_ready,
                      bool *stderr_ready)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (stdout_ready)
                *stdout_ready = false;
        if (stderr_ready)
                *stderr_ready = false;

        struct pollfd pf[2];
        bool *ready[2];
        int n = 0;
        if (im->stdout_r >= 0) {
                pf[n].fd = im->stdout_r;
                pf[n].events = POLLIN;
                pf[n].revents = 0;
                ready[n] = stdout_ready;
                n++;
        }
        if (im->stderr_r >= 0) {
                pf[n].fd = im->stderr_r;
                pf[n].events = POLLIN;
                pf[n].revents = 0;
                ready[n] = stderr_ready;
                n++;
        }
        if (n == 0)
                return LPB_OK;

        int left = lpb_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                lpb_mark_timeout(box);
                return LPB_ERR_TIMEOUT;
        }
        if (im->timeout_ms && (timeout_ms < 0 || timeout_ms > left))
                timeout_ms = left;
        int r;
        do {
                r = poll(pf, (nfds_t)n, timeout_ms < 0 ? -1 : timeout_ms);
        } while (r < 0 && errno == EINTR);
        if (r < 0) {
                box->os_error = errno;
                return LPB_ERR_SYSTEM;
        }
        if (r == 0) {
                if (im->timeout_ms && lpb_timeout_left(im) == 0) {
                        lpb_mark_timeout(box);
                        return LPB_ERR_TIMEOUT;
                }
                return LPB_OK;
        }
        for (int i = 0; i < n; i++) {
                if (pf[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
                        if (ready[i])
                                *ready[i] = true;
                }
        }
        return LPB_OK;
}

static ssize_t lpb_write_pipe(int fd, const void *buf, size_t len)
{
        sigset_t block;
        sigset_t old;
        sigset_t pending;
        sigemptyset(&block);
        sigaddset(&block, SIGPIPE);
        int pending_before = 0;
        if (sigpending(&pending) == 0)
                pending_before = sigismember(&pending, SIGPIPE) == 1;
        (void)pthread_sigmask(SIG_BLOCK, &block, &old);
        ssize_t n = write(fd, buf, len);
        int saved = errno;
        if (n < 0 && saved == EPIPE && !pending_before) {
                sigset_t after;
                if (sigpending(&after) == 0 && sigismember(&after, SIGPIPE)) {
                        int sig = 0;
                        (void)sigwait(&block, &sig);
                }
        }
        (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        errno = saved;
        return n;
}

lpb_ssize_t lpb_write(lpb_t *box, lpb_stream_t stream, const void *buf, size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDIN ? im->stdin_w : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        size_t off = 0;
        while (off < len) {
                int left = lpb_timeout_left(im);
                if (im->timeout_ms && left == 0) {
                        lpb_mark_timeout(box);
                        errno = ETIMEDOUT;
                        return -1;
                }
                int ready = lpb_poll_fd(fd, POLLOUT, left);
                if (ready < 0) {
                        box->os_error = errno;
                        return -1;
                }
                if (ready == 0) {
                        lpb_mark_timeout(box);
                        errno = ETIMEDOUT;
                        return -1;
                }
                size_t chunk = len - off;
                if (chunk > 4096)
                        chunk = 4096;
                ssize_t n;
                do {
                        n = lpb_write_pipe(fd, (const char *)buf + off, chunk);
                } while (n < 0 && errno == EINTR);
                if (n < 0)
                        return -1;
                if (n == 0)
                        break;
                off += (size_t)n;
        }
        return (lpb_ssize_t)off;
}

lpb_err_t lpb_close(lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        int *fd = stream == LPB_STDIN ? &im->stdin_w :
                  stream == LPB_STDOUT ? &im->stdout_r :
                  stream == LPB_STDERR ? &im->stderr_r : NULL;
        if (!fd)
                return LPB_ERR_INVALID_ARG;
        if (*fd >= 0) {
                close(*fd);
                *fd = -1;
        }
        return LPB_OK;
}

lpb_err_t lpb_close_stdin(lpb_t *box)
{
        return lpb_close(box, LPB_STDIN);
}

intptr_t lpb_fd(const lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        int fd = stream == LPB_STDIN ? im->stdin_w :
                 stream == LPB_STDOUT ? im->stdout_r :
                 stream == LPB_STDERR ? im->stderr_r : -1;
        if (fd < 0) {
                errno = EBADF;
                return -1;
        }
        return (intptr_t)fd;
}

intptr_t lpb_native_handle(const lpb_t *box, lpb_stream_t stream)
{
        return lpb_fd(box, stream);
}

void lpb_destroy(lpb_t *box)
{
        if (!box)
                return;
        struct lpb_impl *im = box->_impl;
        if (im) {
                lpb_mac_monitor_stop(im);
                if (!im->waited && im->pid > 0) {
                        lpb_mac_kill_tree(im);
                        int st;
                        pid_t r;
                        do {
                                r = waitpid(im->pid, &st, 0);
                        } while (r < 0 && errno == EINTR);
                        im->waited = true;
                } else if (im->pid > 0) {
                        lpb_mac_kill_tracked(im, false);
                }
                if (im->kq >= 0)
                        close(im->kq);
                free(im->tracked);
                if (im->stdin_w >= 0)
                        close(im->stdin_w);
                if (im->stdout_r >= 0)
                        close(im->stdout_r);
                if (im->stderr_r >= 0)
                        close(im->stderr_r);
                free(im);
        }
        memset(box, 0, sizeof(*box));
        box->exit_code = -1;
}

#elif defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>
#include <combaseapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
#define PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT 0x01
#endif
#ifndef PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY
#define PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY 0x0002000F
#endif
struct lpb_win_change;
struct lpb_impl {
        HANDLE process;
        HANDLE job;
        HANDLE stdin_w;
        HANDLE stdout_r;
        HANDLE stderr_r;
        DWORD pid;
        uint32_t timeout_ms;
        uint64_t start_ms;
        size_t max_mem_bytes;
        size_t max_stdout;
        size_t max_stderr;
        size_t max_output;
        size_t stdout_bytes;
        size_t stderr_bytes;
        size_t output_bytes;
        uint32_t max_cpu_ms;
        bool waited;
        bool timed_out;
        struct lpb_win_change *changes;
        wchar_t profile_name[64];
};

typedef struct {
        wchar_t *exec;
        wchar_t *cwd;
        wchar_t *scratch;
        wchar_t *rule[LPB_MAX_RULES];
        bool rule_dir[LPB_MAX_RULES];
} lpb_win_paths;

typedef struct {
        wchar_t *p;
        size_t len;
        size_t cap;
} lpb_win_wbuf;

typedef struct {
        LPPROC_THREAD_ATTRIBUTE_LIST list;
} lpb_win_attrs;

typedef struct {
        SID_AND_ATTRIBUTES items[2];
        DWORD count;
} lpb_win_caps;

static INIT_ONCE lpb_win_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION lpb_win_lock;
static HANDLE lpb_win_global_mutex;
static int lpb_win_journal_recovered;

static void lpb_win_journal_recover_locked(void);

static BOOL CALLBACK lpb_win_lock_init(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
        (void)once;
        (void)param;
        (void)ctx;
        InitializeCriticalSection(&lpb_win_lock);
        lpb_win_global_mutex = CreateMutexW(NULL, FALSE,
                                            L"Local\\lp_box_acl_mutex");
        return TRUE;
}

static void lpb_win_lock_enter(void)
{
        InitOnceExecuteOnce(&lpb_win_once, lpb_win_lock_init, NULL, NULL);
        EnterCriticalSection(&lpb_win_lock);
        if (lpb_win_global_mutex)
                (void)WaitForSingleObject(lpb_win_global_mutex, INFINITE);
        if (!lpb_win_journal_recovered) {
                lpb_win_journal_recovered = 1;
                lpb_win_journal_recover_locked();
        }
}

static void lpb_win_lock_leave(void)
{
        if (lpb_win_global_mutex)
                (void)ReleaseMutex(lpb_win_global_mutex);
        LeaveCriticalSection(&lpb_win_lock);
}

static int lpb_win_debug_on(void)
{
        static int enabled = -1;
        if (enabled < 0) {
                const char *env = getenv("LPB_DEBUG");
                enabled = env && *env ? 1 : 0;
        }
        return enabled;
}

static void lpb_win_debug_err(const char *what, DWORD err)
{
        if (!lpb_win_debug_on())
                return;
        char *msg = NULL;
        DWORD n = FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER |
                                 FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                                 NULL, err,
                                 MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                 (LPSTR)&msg, 0, NULL);
        if (n && msg) {
                size_t len = strlen(msg);
                while (len > 0) {
                        char c = msg[len - 1];
                        if (c != '\r' && c != '\n' && c != ' ' && c != '\t')
                                break;
                        msg[--len] = '\0';
                }
        }
        fprintf(stderr, "lpbox(win): %s: error %lu%s%s\n", what,
                (unsigned long)err, n && msg && *msg ? ": " : "",
                n && msg ? msg : "");
        if (msg)
                LocalFree(msg);
}

static void lpb_win_debug_w(const char *what, const wchar_t *w)
{
        if (!lpb_win_debug_on() || !w)
                return;
        char buf[PATH_MAX * 2];
        if (WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf), NULL,
                                NULL) > 0)
                fprintf(stderr, "lpbox(win): %s: %s\n", what, buf);
}

static int lpb_win_errno(DWORD err)
{
        switch (err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
                return ENOENT;
        case ERROR_ACCESS_DENIED:
        case ERROR_PRIVILEGE_NOT_HELD:
                return EACCES;
        case ERROR_INVALID_HANDLE:
                return EBADF;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
                return ENOMEM;
        case ERROR_OPERATION_ABORTED:
                return EINTR;
        case ERROR_BROKEN_PIPE:
        case ERROR_PIPE_NOT_CONNECTED:
        case ERROR_NO_DATA:
                return EPIPE;
        case ERROR_INVALID_PARAMETER:
                return EINVAL;
        case ERROR_TIMEOUT:
                return ETIMEDOUT;
        default:
                return EIO;
        }
}

static wchar_t *lpb_win_wcsdup(const wchar_t *s)
{
        if (!s)
                return NULL;
        size_t n = wcslen(s) + 1;
        wchar_t *p = (wchar_t *)malloc(n * sizeof(wchar_t));
        if (!p) {
                errno = ENOMEM;
                return NULL;
        }
        memcpy(p, s, n * sizeof(wchar_t));
        return p;
}

static wchar_t *lpb_win_from_utf8(const char *s)
{
        if (!s) {
                errno = EINVAL;
                return NULL;
        }
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1,
                                    NULL, 0);
        if (n <= 0) {
                errno = EINVAL;
                return NULL;
        }
        wchar_t *w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
        if (!w) {
                errno = ENOMEM;
                return NULL;
        }
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n)) {
                free(w);
                errno = EINVAL;
                return NULL;
        }
        return w;
}

static int lpb_win_is_abs(const wchar_t *p)
{
        return p && (p[0] == L'\\' ||
                     (iswalpha((wint_t)p[0]) && p[1] == L':'));
}

static int lpb_win_full_path(const wchar_t *base, const wchar_t *path,
                             wchar_t *out, size_t cap)
{
        if (!path || !*path) {
                errno = EINVAL;
                return -1;
        }
        wchar_t tmp[PATH_MAX * 2];
        if (!lpb_win_is_abs(path) && base && *base) {
                int n = swprintf(tmp, PATH_MAX * 2, L"%ls\\%ls", base, path);
                if (n < 0 || (size_t)n >= PATH_MAX * 2) {
                        errno = ENAMETOOLONG;
                        return -1;
                }
        } else {
                size_t len = wcslen(path);
                if (len + 1 > PATH_MAX * 2) {
                        errno = ENAMETOOLONG;
                        return -1;
                }
                memcpy(tmp, path, (len + 1) * sizeof(wchar_t));
        }
        DWORD n = GetFullPathNameW(tmp, (DWORD)cap, out, NULL);
        if (n == 0 || n >= cap) {
                errno = ENAMETOOLONG;
                return -1;
        }
        return 0;
}

static wchar_t *lpb_win_alloc_path(const wchar_t *base, const wchar_t *path)
{
        wchar_t *w = (wchar_t *)malloc(PATH_MAX * sizeof(wchar_t));
        if (!w) {
                errno = ENOMEM;
                return NULL;
        }
        if (lpb_win_full_path(base, path, w, PATH_MAX) < 0) {
                free(w);
                return NULL;
        }
        return w;
}

static wchar_t *lpb_win_alloc_path8(const wchar_t *base, const char *path)
{
        wchar_t *w = lpb_win_from_utf8(path);
        if (!w)
                return NULL;
        wchar_t *out = lpb_win_alloc_path(base, w);
        free(w);
        return out;
}

static void lpb_win_paths_free(lpb_win_paths *p)
{
        if (!p)
                return;
        free(p->exec);
        free(p->cwd);
        free(p->scratch);
        for (size_t i = 0; i < LPB_MAX_RULES; i++)
                free(p->rule[i]);
        memset(p, 0, sizeof(*p));
}

static DWORD lpb_win_canonicalize(wchar_t **path)
{
        HANDLE h = CreateFileW(*path, 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                               FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE)
                return GetLastError();
        wchar_t buf[PATH_MAX];
        DWORD n = GetFinalPathNameByHandleW(h, buf, PATH_MAX,
                                            FILE_NAME_NORMALIZED |
                                            VOLUME_NAME_DOS);
        CloseHandle(h);
        if (n == 0 || n >= PATH_MAX)
                return GetLastError();
        const wchar_t *src = buf;
        if (wcsncmp(buf, L"\\\\?\\UNC\\", 8) == 0) {
                src = buf + 6;
        } else if (wcsncmp(buf, L"\\\\?\\", 4) == 0) {
                src = buf + 4;
        }
        wchar_t *copy = lpb_win_wcsdup(src);
        if (!copy)
                return ERROR_NOT_ENOUGH_MEMORY;
        free(*path);
        *path = copy;
        return ERROR_SUCCESS;
}

static DWORD lpb_win_resolve_paths(const lpb_config_t *cfg, lpb_win_paths *p)
{
        memset(p, 0, sizeof(*p));
        if (cfg->work_dir && *cfg->work_dir) {
                p->cwd = lpb_win_alloc_path8(NULL, cfg->work_dir);
                if (!p->cwd)
                        return ERROR_INVALID_PARAMETER;
                DWORD attr = GetFileAttributesW(p->cwd);
                if (attr == INVALID_FILE_ATTRIBUTES)
                        return ERROR_PATH_NOT_FOUND;
                if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
                        return ERROR_DIRECTORY;
        }

        p->exec = lpb_win_alloc_path8(p->cwd, cfg->exec_path);
        if (!p->exec)
                return ERROR_INVALID_PARAMETER;
        DWORD attr = GetFileAttributesW(p->exec);
        if (attr == INVALID_FILE_ATTRIBUTES) {
                wchar_t alt[PATH_MAX];
                int n = swprintf(alt, PATH_MAX, L"%ls.exe", p->exec);
                if (n > 0 && (size_t)n < PATH_MAX &&
                    GetFileAttributesW(alt) != INVALID_FILE_ATTRIBUTES) {
                        wchar_t *copy = lpb_win_wcsdup(alt);
                        if (!copy)
                                return ERROR_NOT_ENOUGH_MEMORY;
                        free(p->exec);
                        p->exec = copy;
                        attr = GetFileAttributesW(p->exec);
                }
        }
        if (attr == INVALID_FILE_ATTRIBUTES)
                return ERROR_FILE_NOT_FOUND;
        if (attr & FILE_ATTRIBUTE_DIRECTORY)
                return ERROR_DIRECTORY;
        DWORD canon = lpb_win_canonicalize(&p->exec);
        if (canon != ERROR_SUCCESS)
                return canon;

        for (size_t i = 0; i < cfg->rule_count; i++) {
                p->rule[i] = lpb_win_alloc_path8(p->cwd, cfg->rules[i].path);
                if (!p->rule[i])
                        return ERROR_INVALID_PARAMETER;
                DWORD ra = GetFileAttributesW(p->rule[i]);
                if (ra == INVALID_FILE_ATTRIBUTES)
                        return ERROR_FILE_NOT_FOUND;
                p->rule_dir[i] = (ra & FILE_ATTRIBUTE_DIRECTORY) != 0;
                canon = lpb_win_canonicalize(&p->rule[i]);
                if (canon != ERROR_SUCCESS)
                        return canon;
        }

        if (cfg->scratch_dir && *cfg->scratch_dir) {
                p->scratch = lpb_win_alloc_path8(p->cwd, cfg->scratch_dir);
                if (!p->scratch)
                        return ERROR_INVALID_PARAMETER;
                DWORD sa = GetFileAttributesW(p->scratch);
                if (sa == INVALID_FILE_ATTRIBUTES)
                        return ERROR_PATH_NOT_FOUND;
                if (!(sa & FILE_ATTRIBUTE_DIRECTORY))
                        return ERROR_DIRECTORY;
        }
        return ERROR_SUCCESS;
}

static int lpb_win_prefix(const wchar_t *path, const wchar_t *dir)
{
        size_t n = wcslen(dir);
        if (n == 0 || _wcsnicmp(path, dir, n) != 0)
                return 0;
        return path[n] == 0 || path[n] == L'\\' || path[n] == L'/';
}

static int lpb_win_system_path(const wchar_t *path)
{
        static const wchar_t *vars[] = {
                L"SystemRoot", L"ProgramFiles", L"ProgramFiles(x86)",
                L"ProgramW6432", L"ProgramData"
        };
        wchar_t buf[PATH_MAX];
        for (size_t i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
                DWORD n = GetEnvironmentVariableW(vars[i], buf, PATH_MAX);
                if (n > 0 && n < PATH_MAX && lpb_win_prefix(path, buf))
                        return 1;
        }
        if (GetSystemDirectoryW(buf, PATH_MAX) > 0 &&
            lpb_win_prefix(path, buf))
                return 1;
        return 0;
}

static void lpb_win_hash_bytes(uint64_t *a, uint64_t *b, const void *data,
                               size_t len)
{
        const unsigned char *p = (const unsigned char *)data;
        for (size_t i = 0; i < len; i++) {
                *a ^= p[i];
                *a *= 1099511628211ull;
                *b ^= p[i];
                *b *= 14029467366897019727ull;
        }
}

static void lpb_win_hash_u32(uint64_t *a, uint64_t *b, uint32_t v)
{
        unsigned char buf[4];
        buf[0] = (unsigned char)(v & 0xff);
        buf[1] = (unsigned char)((v >> 8) & 0xff);
        buf[2] = (unsigned char)((v >> 16) & 0xff);
        buf[3] = (unsigned char)((v >> 24) & 0xff);
        lpb_win_hash_bytes(a, b, buf, sizeof(buf));
}

static void lpb_win_hash_wstr(uint64_t *a, uint64_t *b, const wchar_t *s)
{
        if (!s)
                s = L"";
        lpb_win_hash_bytes(a, b, s, (wcslen(s) + 1) * sizeof(wchar_t));
}

static void lpb_win_hex64(wchar_t *out, uint64_t v)
{
        static const wchar_t hex[] = L"0123456789abcdef";
        for (int i = 15; i >= 0; i--) {
                out[i] = hex[v & 0xf];
                v >>= 4;
        }
        out[16] = 0;
}

static void lpb_win_policy_name(const lpb_config_t *cfg,
                                const lpb_win_paths *p, wchar_t *name)
{
        uint64_t a = 1469598103934665603ull;
        uint64_t b = 1469598103934665603ull ^ 0x9e3779b97f4a7c15ull;
        lpb_win_hash_wstr(&a, &b, L"lp_box_win_v1");
        lpb_win_hash_wstr(&a, &b, p->exec);
        lpb_win_hash_wstr(&a, &b, p->cwd);
        lpb_win_hash_wstr(&a, &b, p->scratch);
        for (size_t i = 0; i < cfg->rule_count; i++) {
                lpb_win_hash_wstr(&a, &b, p->rule[i]);
                lpb_win_hash_u32(&a, &b, cfg->rules[i].perms);
                lpb_win_hash_u32(&a, &b, p->rule_dir[i] ? 1u : 0u);
        }
        lpb_win_hash_u32(&a, &b, lpb_net_enabled(cfg) ? 1u : 0u);
        lpb_win_hash_u32(&a, &b, lpb_unix_enabled(cfg) ? 1u : 0u);
        lpb_win_hash_u32(&a, &b, lpb_opt(cfg, LPB_OPT_FILE_METADATA) ? 1u : 0u);
        lpb_win_hash_u32(&a, &b, lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES) ? 1u : 0u);
        wchar_t h1[17], h2[17];
        lpb_win_hex64(h1, a);
        lpb_win_hex64(h2, b);
        memcpy(name, L"lpbox_", 6 * sizeof(wchar_t));
        memcpy(name + 6, h1, 17 * sizeof(wchar_t));
        memcpy(name + 23, h2, 17 * sizeof(wchar_t));
}

typedef BOOL (WINAPI *lpb_derive_caps_fn)(LPCWSTR, PSID **, DWORD *,
                                           PSID **, DWORD *);

static lpb_derive_caps_fn lpb_win_derive_caps(void)
{
        static lpb_derive_caps_fn fn;
        static int tried;
        if (!tried) {
                tried = 1;
                HMODULE mod = GetModuleHandleW(L"KernelBase.dll");
                if (!mod)
                        mod = LoadLibraryW(L"KernelBase.dll");
                if (mod) {
                        FARPROC proc = GetProcAddress(
                                mod, "DeriveCapabilitySidsFromName");
                        memcpy(&fn, &proc, sizeof(fn));
                }
        }
        return fn;
}

static PSID lpb_win_cap_sid(const wchar_t *name)
{
        PSID *groups = NULL;
        PSID *caps = NULL;
        DWORD group_count = 0;
        DWORD cap_count = 0;
        lpb_derive_caps_fn derive = lpb_win_derive_caps();
        if (!derive) {
                SetLastError(ERROR_PROC_NOT_FOUND);
                return NULL;
        }
        if (!derive(name, &groups, &group_count, &caps, &cap_count))
                return NULL;
        for (DWORD i = 0; i < group_count; i++)
                LocalFree(groups[i]);
        LocalFree(groups);
        PSID out = NULL;
        if (cap_count > 0)
                out = caps[0];
        for (DWORD i = 1; i < cap_count; i++)
                LocalFree(caps[i]);
        LocalFree(caps);
        return out;
}

static int lpb_win_caps_add(lpb_win_caps *c, const wchar_t *name)
{
        PSID sid = lpb_win_cap_sid(name);
        if (!sid)
                return -1;
        c->items[c->count].Sid = sid;
        c->items[c->count].Attributes = SE_GROUP_ENABLED;
        c->count++;
        return 0;
}

static void lpb_win_caps_free(lpb_win_caps *c)
{
        for (DWORD i = 0; i < c->count; i++)
                LocalFree(c->items[i].Sid);
        memset(c, 0, sizeof(*c));
}

static int lpb_win_acl_has(PSECURITY_DESCRIPTOR sd, PSID sid,
                           ACCESS_MASK want)
{
        PACL dacl = NULL;
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted))
                return 0;
        if (!present)
                return 0;
        if (!dacl)
                return 1;
        ACL_SIZE_INFORMATION info;
        if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
                return 0;
        ACCESS_MASK got = 0;
        for (DWORD i = 0; i < info.AceCount; i++) {
                LPVOID p = NULL;
                if (!GetAce(dacl, i, &p) || !p)
                        continue;
                ACE_HEADER *h = (ACE_HEADER *)p;
                if (h->AceType != ACCESS_ALLOWED_ACE_TYPE)
                        continue;
                ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)p;
                if (EqualSid((PSID)&ace->SidStart, sid))
                        got |= ace->Mask;
        }
        return (got & want) == want;
}

static DWORD lpb_win_grant(const wchar_t *path, PSID sid, ACCESS_MASK mask,
                           DWORD inheritance)
{
        PSECURITY_DESCRIPTOR sd = NULL;
        PACL old_dacl = NULL;
        DWORD err = GetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION,
                                          NULL, NULL, &old_dacl, NULL, &sd);
        if (err != ERROR_SUCCESS)
                return err;
        if (lpb_win_acl_has(sd, sid, mask)) {
                LocalFree(sd);
                return ERROR_SUCCESS;
        }
        EXPLICIT_ACCESSW ea;
        memset(&ea, 0, sizeof(ea));
        ea.grfAccessPermissions = mask;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = inheritance;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        ea.Trustee.ptstrName = (LPWSTR)sid;
        PACL new_dacl = NULL;
        err = SetEntriesInAclW(1, &ea, old_dacl, &new_dacl);
        if (err == ERROR_SUCCESS) {
                err = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                            DACL_SECURITY_INFORMATION,
                                            NULL, NULL, new_dacl, NULL);
                LocalFree(new_dacl);
        }
        LocalFree(sd);
        return err;
}

static DWORD lpb_win_label_low(const wchar_t *path, int is_dir)
{
        PSID low = NULL;
        if (!ConvertStringSidToSidW(L"S-1-16-4096", &low))
                return GetLastError();
        DWORD sid_len = GetLengthSid(low);
        DWORD ace_size = (DWORD)(FIELD_OFFSET(SYSTEM_MANDATORY_LABEL_ACE,
                                              SidStart) + sid_len);
        DWORD acl_size = (DWORD)(sizeof(ACL) + ace_size);
        PACL sacl = (PACL)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                    acl_size);
        PSYSTEM_MANDATORY_LABEL_ACE ace =
                (PSYSTEM_MANDATORY_LABEL_ACE)HeapAlloc(
                        GetProcessHeap(), HEAP_ZERO_MEMORY, ace_size);
        if (!sacl || !ace) {
                HeapFree(GetProcessHeap(), 0, sacl);
                HeapFree(GetProcessHeap(), 0, ace);
                LocalFree(low);
                return ERROR_NOT_ENOUGH_MEMORY;
        }
        DWORD err = ERROR_SUCCESS;
        if (!InitializeAcl(sacl, acl_size, ACL_REVISION))
                err = GetLastError();
        if (err == ERROR_SUCCESS) {
                ace->Header.AceType = SYSTEM_MANDATORY_LABEL_ACE_TYPE;
                ace->Header.AceFlags = is_dir ?
                        (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) : 0;
                ace->Header.AceSize = (WORD)ace_size;
                ace->Mask = SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;
                if (!CopySid(sid_len, (PSID)&ace->SidStart, low))
                        err = GetLastError();
        }
        if (err == ERROR_SUCCESS &&
            !AddAce(sacl, ACL_REVISION, 0, ace, ace_size))
                err = GetLastError();
        if (err == ERROR_SUCCESS)
                err = SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT,
                                            LABEL_SECURITY_INFORMATION,
                                            NULL, NULL, NULL, sacl);
        HeapFree(GetProcessHeap(), 0, sacl);
        HeapFree(GetProcessHeap(), 0, ace);
        LocalFree(low);
        return err;
}

typedef struct lpb_win_path_state {
        wchar_t *path;
        unsigned refs;
        SECURITY_INFORMATION info;
        PACL dacl;
        PACL sacl;
        struct lpb_win_path_state *next;
} lpb_win_path_state;

typedef struct lpb_win_change {
        lpb_win_path_state *state;
        struct lpb_win_change *next;
} lpb_win_change;

static uint64_t lpb_win_handle_start(HANDLE h)
{
        FILETIME create, exit, kernel, user;
        if (!GetProcessTimes(h, &create, &exit, &kernel, &user))
                return 0;
        return ((uint64_t)create.dwHighDateTime << 32) |
               (uint64_t)create.dwLowDateTime;
}

static uint64_t lpb_win_self_start(void)
{
        static uint64_t start;
        static int initialized;
        if (!initialized) {
                initialized = 1;
                start = lpb_win_handle_start(GetCurrentProcess());
        }
        return start;
}

static const wchar_t *lpb_win_journal_file(void)
{
        static wchar_t file[PATH_MAX];
        static int initialized;
        if (initialized)
                return file;
        initialized = 1;
        wchar_t base[PATH_MAX];
        DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, PATH_MAX);
        if (n == 0 || n >= PATH_MAX) {
                n = GetTempPathW(PATH_MAX, base);
                if (n == 0 || n >= PATH_MAX)
                        return L"";
        }
        size_t len = wcslen(base);
        if (len + 7 >= PATH_MAX)
                return L"";
        memcpy(base + len, L"\\lp_box", 8 * sizeof(wchar_t));
        (void)CreateDirectoryW(base, NULL);
        len = wcslen(base);
        if (len + 17 >= PATH_MAX)
                return L"";
        memcpy(base + len, L"\\acl-journal.txt", 17 * sizeof(wchar_t));
        wcscpy(file, base);
        return file;
}

static wchar_t *lpb_win_hex_encode(const wchar_t *s)
{
        if (!s)
                return NULL;
        size_t bytes = (wcslen(s) + 1) * sizeof(wchar_t);
        wchar_t *out = (wchar_t *)malloc((bytes * 2 + 1) * sizeof(wchar_t));
        if (!out)
                return NULL;
        static const wchar_t digits[] = L"0123456789abcdef";
        for (size_t i = 0; i < bytes; i++) {
                unsigned char b = ((const unsigned char *)s)[i];
                out[i * 2] = digits[b >> 4];
                out[i * 2 + 1] = digits[b & 0xf];
        }
        out[bytes * 2] = 0;
        return out;
}

static wchar_t *lpb_win_hex_decode(const wchar_t *s)
{
        if (!s)
                return NULL;
        size_t n = wcslen(s);
        if (n == 0 || (n & 1))
                return NULL;
        size_t bytes = n / 2;
        wchar_t *out = (wchar_t *)malloc(bytes + 2);
        if (!out)
                return NULL;
        memset(out, 0, bytes + 2);
        for (size_t i = 0; i < bytes; i++) {
                unsigned int v = 0;
                for (int j = 0; j < 2; j++) {
                        wchar_t c = s[i * 2 + (size_t)j];
                        v <<= 4;
                        if (c >= L'0' && c <= L'9')
                                v |= (unsigned int)(c - L'0');
                        else if (c >= L'a' && c <= L'f')
                                v |= (unsigned int)(c - L'a' + 10);
                        else if (c >= L'A' && c <= L'F')
                                v |= (unsigned int)(c - L'A' + 10);
                        else {
                                free(out);
                                return NULL;
                        }
                }
                ((unsigned char *)out)[i] = (unsigned char)v;
        }
        return out;
}

static wchar_t *lpb_win_sddl_path(const wchar_t *path,
                                  SECURITY_INFORMATION info)
{
        PSECURITY_DESCRIPTOR sd = NULL;
        PSID owner = NULL, group = NULL;
        PACL dacl = NULL, sacl = NULL;
        if (GetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, info,
                                  &owner, &group, &dacl, &sacl, &sd) !=
            ERROR_SUCCESS)
                return NULL;
        LPWSTR text = NULL;
        BOOL ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd, SDDL_REVISION_1, info, &text, NULL);
        LocalFree(sd);
        if (!ok)
                return NULL;
        wchar_t *copy = lpb_win_wcsdup(text);
        LocalFree(text);
        return copy;
}

static wchar_t *lpb_win_sddl_state(const lpb_win_path_state *state)
{
        SECURITY_DESCRIPTOR sd;
        if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION))
                return NULL;
        if ((state->info & DACL_SECURITY_INFORMATION) &&
            !SetSecurityDescriptorDacl(&sd, TRUE, state->dacl, FALSE))
                return NULL;
        if ((state->info & LABEL_SECURITY_INFORMATION) &&
            !SetSecurityDescriptorSacl(&sd, TRUE, state->sacl, FALSE))
                return NULL;
        LPWSTR text = NULL;
        if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    &sd, SDDL_REVISION_1, state->info, &text, NULL))
                return NULL;
        wchar_t *copy = lpb_win_wcsdup(text);
        LocalFree(text);
        return copy;
}

static int lpb_win_journal_append(DWORD pid, uint64_t start, DWORD info,
                                  const wchar_t *path, const wchar_t *orig,
                                  const wchar_t *applied)
{
        const wchar_t *file = lpb_win_journal_file();
        if (!file || !*file)
                return -1;
        wchar_t *ph = lpb_win_hex_encode(path);
        wchar_t *oh = lpb_win_hex_encode(orig ? orig : L"");
        wchar_t *ah = lpb_win_hex_encode(applied ? applied : L"");
        if (!ph || !oh || !ah) {
                free(ph); free(oh); free(ah);
                return -1;
        }
        FILE *f = _wfopen(file, L"a, ccs=UTF-8");
        if (!f) {
                free(ph); free(oh); free(ah);
                return -1;
        }
        int ok = fwprintf(f, L"%lu\t%llu\t%lu\t%ls\t%ls\t%ls\n",
                          (unsigned long)pid, (unsigned long long)start,
                          (unsigned long)info, ph,
                          *oh ? oh : L"-", *ah ? ah : L"-") >= 0;
        if (ok)
                ok = fflush(f) == 0;
        fclose(f);
        free(ph); free(oh); free(ah);
        return ok ? 0 : -1;
}

static wchar_t **lpb_win_journal_lines(size_t *count)
{
        *count = 0;
        const wchar_t *file = lpb_win_journal_file();
        if (!file || !*file)
                return NULL;
        FILE *f = _wfopen(file, L"r, ccs=UTF-8");
        if (!f)
                return NULL;
        size_t cap = 32, n = 0;
        wchar_t **lines = (wchar_t **)calloc(cap, sizeof(*lines));
        wchar_t buf[65536];
        if (!lines) {
                fclose(f);
                return NULL;
        }
        while (fgetws(buf, 65536, f)) {
                size_t len = wcslen(buf);
                if (len && buf[len - 1] == L'\n')
                        buf[--len] = 0;
                if (len && buf[len - 1] == L'\r')
                        buf[--len] = 0;
                wchar_t *copy = lpb_win_wcsdup(buf);
                if (!copy)
                        break;
                if (n == cap) {
                        wchar_t **next = (wchar_t **)realloc(
                                lines, cap * 2 * sizeof(*next));
                        if (!next) {
                                free(copy);
                                break;
                        }
                        lines = next;
                        cap *= 2;
                }
                lines[n++] = copy;
        }
        fclose(f);
        *count = n;
        return lines;
}

static void lpb_win_journal_free_lines(wchar_t **lines, size_t count)
{
        for (size_t i = 0; i < count; i++)
                free(lines[i]);
        free(lines);
}

static int lpb_win_journal_remove(const wchar_t *path, DWORD pid,
                                  uint64_t start)
{
        size_t count = 0;
        wchar_t **lines = lpb_win_journal_lines(&count);
        if (!lines)
                return 0;
        const wchar_t *file = lpb_win_journal_file();
        wchar_t temp[PATH_MAX];
        if (wcslen(file) + 5 >= PATH_MAX) {
                lpb_win_journal_free_lines(lines, count);
                return -1;
        }
        wcscpy(temp, file);
        wcscat(temp, L".tmp");
        FILE *out = _wfopen(temp, L"w, ccs=UTF-8");
        if (!out) {
                lpb_win_journal_free_lines(lines, count);
                return -1;
        }
        int ok = 1;
        for (size_t i = 0; i < count; i++) {
                wchar_t *save = lpb_win_wcsdup(lines[i]);
                wchar_t *line = lines[i];
                wchar_t *t1 = wcschr(line, L'\t');
                if (!t1) { free(save); continue; }
                *t1++ = 0;
                wchar_t *t2 = wcschr(t1, L'\t');
                if (!t2) { free(save); continue; }
                *t2++ = 0;
                wchar_t *t3 = wcschr(t2, L'\t');
                if (!t3) { free(save); continue; }
                *t3++ = 0;
                wchar_t *t4 = wcschr(t3, L'\t');
                if (!t4) { free(save); continue; }
                *t4++ = 0;
                wchar_t *t5 = wcschr(t4, L'\t');
                if (!t5) { free(save); continue; }
                *t5 = 0;
                wchar_t *decoded = lpb_win_hex_decode(t3);
                DWORD lpid = (DWORD)wcstoul(line, NULL, 10);
                uint64_t lstart = (uint64_t)wcstoull(t1, NULL, 10);
                bool match = decoded && _wcsicmp(decoded, path) == 0 &&
                             lpid == pid && lstart == start;
                free(decoded);
                if (!match && fwprintf(out, L"%ls\n", save) < 0)
                        ok = 0;
                free(save);
        }
        if (fflush(out) != 0)
                ok = 0;
        fclose(out);
        if (ok)
                ok = MoveFileExW(temp, file, MOVEFILE_REPLACE_EXISTING |
                                              MOVEFILE_WRITE_THROUGH) != 0;
        if (!ok)
                _wremove(temp);
        lpb_win_journal_free_lines(lines, count);
        return ok ? 0 : -1;
}

static bool lpb_win_pid_alive(DWORD pid, uint64_t start)
{
        if (!pid)
                return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h)
                return false;
        uint64_t actual = lpb_win_handle_start(h);
        CloseHandle(h);
        return actual != 0 && actual == start;
}

static int lpb_win_journal_restore(const wchar_t *path, DWORD info,
                                   const wchar_t *orig)
{
        PSECURITY_DESCRIPTOR sd = NULL;
        if (!orig || !*orig)
                return -1;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    orig, SDDL_REVISION_1, &sd, NULL))
                return -1;
        BOOL ok = SetFileSecurityW((LPWSTR)path, info, sd);
        LocalFree(sd);
        return ok ? 0 : -1;
}

typedef struct {
        wchar_t *path;
        wchar_t *orig;
        wchar_t *applied;
        DWORD pid;
        DWORD info;
        uint64_t start;
        size_t line;
} lpb_win_jrecord;

static int lpb_win_journal_parse(const wchar_t *input, lpb_win_jrecord *rec)
{
        memset(rec, 0, sizeof(*rec));
        wchar_t *copy = lpb_win_wcsdup(input);
        if (!copy)
                return -1;
        wchar_t *t1 = wcschr(copy, L'\t');
        if (!t1) goto fail;
        *t1++ = 0;
        wchar_t *t2 = wcschr(t1, L'\t');
        if (!t2) goto fail;
        *t2++ = 0;
        wchar_t *t3 = wcschr(t2, L'\t');
        if (!t3) goto fail;
        *t3++ = 0;
        wchar_t *t4 = wcschr(t3, L'\t');
        if (!t4) goto fail;
        *t4++ = 0;
        wchar_t *t5 = wcschr(t4, L'\t');
        if (!t5) goto fail;
        *t5++ = 0;
        rec->path = lpb_win_hex_decode(t3);
        rec->orig = lpb_win_hex_decode(t4);
        rec->applied = lpb_win_hex_decode(t5);
        if (!rec->path || !rec->orig || !rec->applied)
                goto fail_rec;
        rec->pid = (DWORD)wcstoul(copy, NULL, 10);
        rec->start = (uint64_t)wcstoull(t1, NULL, 10);
        rec->info = (DWORD)wcstoul(t2, NULL, 10);
        free(copy);
        return 0;
fail_rec:
        free(rec->path);
        free(rec->orig);
        free(rec->applied);
        memset(rec, 0, sizeof(*rec));
fail:
        free(copy);
        return -1;
}

static void lpb_win_journal_recover_locked(void)
{
        size_t count = 0;
        wchar_t **lines = lpb_win_journal_lines(&count);
        if (!lines || count == 0) {
                lpb_win_journal_free_lines(lines, count);
                return;
        }
        const wchar_t *file = lpb_win_journal_file();
        if (!file || !*file) {
                lpb_win_journal_free_lines(lines, count);
                return;
        }
        lpb_win_jrecord *recs = (lpb_win_jrecord *)calloc(
                count, sizeof(*recs));
        unsigned char *drop = (unsigned char *)calloc(count, 1);
        if (!recs || !drop) {
                free(recs);
                free(drop);
                lpb_win_journal_free_lines(lines, count);
                return;
        }
        for (size_t i = 0; i < count; i++) {
                if (lpb_win_journal_parse(lines[i], &recs[i]) < 0)
                        continue;
                recs[i].line = i;
        }
        for (size_t i = 0; i < count; i++) {
                lpb_win_jrecord *r = &recs[i];
                if (!r->path || drop[i])
                        continue;
                bool live = false;
                ssize_t latest = -1;
                for (size_t j = 0; j < count; j++) {
                        lpb_win_jrecord *q = &recs[j];
                        if (!q->path || _wcsicmp(q->path, r->path) != 0)
                                continue;
                        if (lpb_win_pid_alive(q->pid, q->start))
                                live = true;
                        if (q->applied && *q->applied)
                                latest = (ssize_t)j;
                }
                if (!live && latest >= 0) {
                        lpb_win_jrecord *a = &recs[latest];
                        wchar_t *current = lpb_win_sddl_path(
                                a->path, a->info);
                        if (current && _wcsicmp(current, a->applied) == 0)
                                (void)lpb_win_journal_restore(
                                        a->path, a->info, a->orig);
                        free(current);
                }
                if (!live) {
                        for (size_t j = 0; j < count; j++) {
                                if (recs[j].path &&
                                    _wcsicmp(recs[j].path, r->path) == 0)
                                        drop[recs[j].line] = 1;
                        }
                }
        }
        wchar_t temp[PATH_MAX];
        if (wcslen(file) + 5 < PATH_MAX) {
                wcscpy(temp, file);
                wcscat(temp, L".tmp");
                FILE *out = _wfopen(temp, L"w, ccs=UTF-8");
                if (out) {
                        for (size_t i = 0; i < count; i++) {
                                if (!drop[i])
                                        (void)fwprintf(out, L"%ls\n", lines[i]);
                        }
                        (void)fflush(out);
                        fclose(out);
                        if (!MoveFileExW(temp, file,
                                         MOVEFILE_REPLACE_EXISTING |
                                         MOVEFILE_WRITE_THROUGH))
                                _wremove(temp);
                }
        }
        for (size_t i = 0; i < count; i++) {
                free(recs[i].path);
                free(recs[i].orig);
                free(recs[i].applied);
        }
        free(recs);
        free(drop);
        lpb_win_journal_free_lines(lines, count);
}


typedef struct lpb_win_profile_ref {
        wchar_t name[64];
        unsigned refs;
        struct lpb_win_profile_ref *next;
} lpb_win_profile_ref;

static lpb_win_profile_ref *lpb_win_profiles;
static lpb_win_path_state *lpb_win_path_states;

static lpb_win_change *lpb_win_change_find(lpb_win_change *list,
                                           const wchar_t *path)
{
        for (lpb_win_change *c = list; c; c = c->next) {
                if (_wcsicmp(c->state->path, path) == 0)
                        return c;
        }
        return NULL;
}

static lpb_win_path_state *lpb_win_path_find(const wchar_t *path)
{
        for (lpb_win_path_state *state = lpb_win_path_states; state;
             state = state->next) {
                if (_wcsicmp(state->path, path) == 0)
                        return state;
        }
        return NULL;
}

static PACL lpb_win_dup_acl(PACL acl)
{
        if (!acl)
                return NULL;
        ACL_SIZE_INFORMATION info;
        if (!GetAclInformation(acl, &info, sizeof(info), AclSizeInformation))
                return NULL;
        PACL copy = (PACL)LocalAlloc(LPTR, info.AclBytesInUse);
        if (!copy)
                return NULL;
        memcpy(copy, acl, info.AclBytesInUse);
        return copy;
}

static DWORD lpb_win_save_security(const wchar_t *path,
                                   SECURITY_INFORMATION info,
                                   lpb_win_change **list)
{
        lpb_win_change *change = lpb_win_change_find(*list, path);
        if (!change) {
                lpb_win_path_state *state = lpb_win_path_find(path);
                if (!state) {
                        state = (lpb_win_path_state *)calloc(1, sizeof(*state));
                        if (!state)
                                return ERROR_NOT_ENOUGH_MEMORY;
                        state->path = lpb_win_wcsdup(path);
                        if (!state->path) {
                                free(state);
                                return ERROR_NOT_ENOUGH_MEMORY;
                        }
                        state->next = lpb_win_path_states;
                        lpb_win_path_states = state;
                }
                change = (lpb_win_change *)calloc(1, sizeof(*change));
                if (!change)
                        return ERROR_NOT_ENOUGH_MEMORY;
                change->state = state;
                change->next = *list;
                *list = change;
                state->refs++;
        }

        lpb_win_path_state *state = change->state;
        if ((info & DACL_SECURITY_INFORMATION) &&
            !(state->info & DACL_SECURITY_INFORMATION)) {
                PSECURITY_DESCRIPTOR sd = NULL;
                PACL dacl = NULL;
                DWORD err = GetNamedSecurityInfoW(
                        (LPWSTR)path, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL,
                        &sd);
                if (err == ERROR_SUCCESS) {
                        state->dacl = lpb_win_dup_acl(dacl);
                        if (dacl && !state->dacl)
                                err = ERROR_NOT_ENOUGH_MEMORY;
                }
                if (sd)
                        LocalFree(sd);
                if (err != ERROR_SUCCESS)
                        return err;
                state->info |= DACL_SECURITY_INFORMATION;
        }

        if ((info & LABEL_SECURITY_INFORMATION) &&
            !(state->info & LABEL_SECURITY_INFORMATION)) {
                PSECURITY_DESCRIPTOR sd = NULL;
                PACL sacl = NULL;
                DWORD err = GetNamedSecurityInfoW(
                        (LPWSTR)path, SE_FILE_OBJECT,
                        LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl,
                        &sd);
                if (err == ERROR_SUCCESS) {
                        state->sacl = lpb_win_dup_acl(sacl);
                        if (sacl && !state->sacl)
                                err = ERROR_NOT_ENOUGH_MEMORY;
                }
                if (sd)
                        LocalFree(sd);
                if (err != ERROR_SUCCESS)
                        return err;
                state->info |= LABEL_SECURITY_INFORMATION;
        }
        wchar_t *journal_orig = lpb_win_sddl_state(state);
        if (journal_orig) {
                (void)lpb_win_journal_append(GetCurrentProcessId(),
                                             lpb_win_self_start(),
                                             (DWORD)state->info,
                                             state->path, journal_orig, L"");
                free(journal_orig);
        }
        return ERROR_SUCCESS;
}

static void lpb_win_restore_changes(lpb_win_change *change)
{
        if (!change)
                return;
        lpb_win_lock_enter();
        while (change) {
                lpb_win_change *next = change->next;
                lpb_win_path_state *state = change->state;
                if (--state->refs == 0) {
                        if (state->info & DACL_SECURITY_INFORMATION) {
                                (void)SetNamedSecurityInfoW(
                                        (LPWSTR)state->path, SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION, NULL, NULL,
                                        state->dacl, NULL);
                        }
                        if (state->info & LABEL_SECURITY_INFORMATION) {
                                (void)SetNamedSecurityInfoW(
                                        (LPWSTR)state->path, SE_FILE_OBJECT,
                                        LABEL_SECURITY_INFORMATION, NULL, NULL,
                                        NULL, state->sacl);
                        }
                        (void)lpb_win_journal_remove(
                                state->path, GetCurrentProcessId(),
                                lpb_win_self_start());
                        lpb_win_path_state **slot = &lpb_win_path_states;
                        while (*slot && *slot != state)
                                slot = &(*slot)->next;
                        if (*slot)
                                *slot = state->next;
                        if (state->dacl)
                                LocalFree(state->dacl);
                        if (state->sacl)
                                LocalFree(state->sacl);
                        free(state->path);
                        free(state);
                }
                free(change);
                change = next;
        }
        lpb_win_lock_leave();
}

static int lpb_win_profile_acquire_locked(const wchar_t *name)
{
        lpb_win_profile_ref *ref = lpb_win_profiles;
        while (ref) {
                if (_wcsicmp(ref->name, name) == 0) {
                        ref->refs++;
                        return 0;
                }
                ref = ref->next;
        }
        ref = (lpb_win_profile_ref *)calloc(1, sizeof(*ref));
        if (!ref)
                return -1;
        wcsncpy(ref->name, name, 63);
        ref->name[63] = 0;
        ref->refs = 1;
        ref->next = lpb_win_profiles;
        lpb_win_profiles = ref;
        return 0;
}

static void lpb_win_profile_release_locked(const wchar_t *name)
{
        if (!name || !*name)
                return;
        lpb_win_profile_ref **slot = &lpb_win_profiles;
        while (*slot) {
                lpb_win_profile_ref *ref = *slot;
                if (_wcsicmp(ref->name, name) == 0) {
                        if (--ref->refs == 0) {
                                (void)DeleteAppContainerProfile(ref->name);
                                *slot = ref->next;
                                free(ref);
                        }
                        return;
                }
                slot = &ref->next;
        }
}

static void lpb_win_profile_release(const wchar_t *name)
{
        if (!name || !*name)
                return;
        lpb_win_lock_enter();
        lpb_win_profile_release_locked(name);
        lpb_win_lock_leave();
}

static ACCESS_MASK lpb_win_mask(const lpb_config_t *cfg, uint32_t perms,
                                int is_dir)
{
        ACCESS_MASK m = 0;
        if (perms & LPB_PERM_READ)
                m |= FILE_GENERIC_READ;
        if (perms & LPB_PERM_EXEC)
                m |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        if (perms & LPB_PERM_WRITE) {
                if (is_dir) {
                        m |= FILE_GENERIC_READ | FILE_TRAVERSE |
                             FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY |
                             FILE_DELETE_CHILD | DELETE;
                } else {
                        m |= FILE_GENERIC_READ | FILE_WRITE_DATA |
                             FILE_APPEND_DATA | DELETE;
                }
                if (lpb_opt(cfg, LPB_OPT_FILE_METADATA))
                        m |= FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
        }
        if (is_dir && (perms & (LPB_PERM_READ | LPB_PERM_EXEC)))
                m |= FILE_TRAVERSE;
        return m;
}

static lpb_err_t lpb_win_prepare(const lpb_config_t *cfg,
                                 const lpb_win_paths *p, PSID *sid_out,
                                 DWORD *oserr, lpb_win_change **changes_out,
                                 wchar_t profile_name[64])
{
        *sid_out = NULL;
        *oserr = ERROR_SUCCESS;
        *changes_out = NULL;
        profile_name[0] = 0;
        wchar_t name[64];
        lpb_win_policy_name(cfg, p, name);
        lpb_win_debug_w("profile", name);

        lpb_win_lock_enter();
        PSID sid = NULL;
        HRESULT hr = CreateAppContainerProfile(name, L"lp_box",
                                               L"lp_box sandbox", NULL, 0,
                                               &sid);
        if (FAILED(hr)) {
                if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
                        hr = DeriveAppContainerSidFromAppContainerName(name,
                                                                       &sid);
                if (FAILED(hr)) {
                        *oserr = HRESULT_CODE(hr);
                        lpb_win_lock_leave();
                        return LPB_ERR_SANDBOX_SETUP;
                }
        }

        if (lpb_win_profile_acquire_locked(name) < 0) {
                FreeSid(sid);
                *oserr = ERROR_NOT_ENOUGH_MEMORY;
                lpb_win_lock_leave();
                return LPB_ERR_SYSTEM;
        }

        DWORD err = ERROR_SUCCESS;
        if (!lpb_win_system_path(p->exec)) {
                err = lpb_win_save_security(p->exec,
                                            DACL_SECURITY_INFORMATION,
                                            changes_out);
                if (err == ERROR_SUCCESS)
                        err = lpb_win_grant(p->exec, sid,
                                            lpb_win_mask(cfg,
                                                         LPB_PERM_READ |
                                                         LPB_PERM_EXEC, 0),
                                            NO_INHERITANCE);
                if (err == ERROR_SUCCESS) {
                        wchar_t parent[PATH_MAX];
                        size_t len = wcslen(p->exec);
                        if (len < PATH_MAX) {
                                memcpy(parent, p->exec,
                                       (len + 1) * sizeof(wchar_t));
                                wchar_t *slash = wcsrchr(parent, L'\\');
                                if (slash && slash != parent) {
                                        *slash = 0;
                                        if (!lpb_win_system_path(parent)) {
                                                err = lpb_win_save_security(
                                                        parent,
                                                        DACL_SECURITY_INFORMATION,
                                                        changes_out);
                                                if (err == ERROR_SUCCESS)
                                                        err = lpb_win_grant(
                                                                parent, sid,
                                                                FILE_TRAVERSE,
                                                                NO_INHERITANCE);
                                        }
                                }
                        }
                }
        } else {
                lpb_win_debug_w("system-exec", p->exec);
        }
        if (err == ERROR_SUCCESS && p->cwd &&
            !lpb_win_system_path(p->cwd)) {
                err = lpb_win_save_security(p->cwd,
                                            DACL_SECURITY_INFORMATION,
                                            changes_out);
                if (err == ERROR_SUCCESS)
                        err = lpb_win_grant(p->cwd, sid, FILE_TRAVERSE,
                                            NO_INHERITANCE);
        }
        for (size_t i = 0; err == ERROR_SUCCESS && i < cfg->rule_count; i++) {
                uint32_t perms = cfg->rules[i].perms;
                if (perms == 0)
                        continue;
                int is_dir = p->rule_dir[i] ? 1 : 0;
                if (perms & LPB_PERM_WRITE) {
                        if (lpb_win_system_path(p->rule[i])) {
                                err = ERROR_ACCESS_DENIED;
                                break;
                        }
                        err = lpb_win_save_security(
                                p->rule[i],
                                DACL_SECURITY_INFORMATION |
                                LABEL_SECURITY_INFORMATION,
                                changes_out);
                        if (err == ERROR_SUCCESS)
                                err = lpb_win_label_low(p->rule[i], is_dir);
                        if (err == ERROR_SUCCESS) {
                                err = lpb_win_grant(p->rule[i], sid,
                                                    lpb_win_mask(cfg, perms,
                                                                 is_dir),
                                                    is_dir ?
                                                    SUB_CONTAINERS_AND_OBJECTS_INHERIT :
                                                    NO_INHERITANCE);
                        }
                } else if (!lpb_win_system_path(p->rule[i])) {
                        err = lpb_win_save_security(
                                p->rule[i], DACL_SECURITY_INFORMATION,
                                changes_out);
                        if (err == ERROR_SUCCESS)
                                err = lpb_win_grant(
                                        p->rule[i], sid,
                                        lpb_win_mask(cfg, perms, is_dir),
                                        is_dir ?
                                        SUB_CONTAINERS_AND_OBJECTS_INHERIT :
                                        NO_INHERITANCE);
                }
        }
        if (err == ERROR_SUCCESS && p->scratch) {
                if (lpb_win_system_path(p->scratch)) {
                        err = ERROR_ACCESS_DENIED;
                } else {
                        err = lpb_win_save_security(
                                p->scratch,
                                DACL_SECURITY_INFORMATION |
                                LABEL_SECURITY_INFORMATION,
                                changes_out);
                        if (err == ERROR_SUCCESS)
                                err = lpb_win_label_low(p->scratch, 1);
                        if (err == ERROR_SUCCESS) {
                                err = lpb_win_grant(
                                        p->scratch, sid,
                                        lpb_win_mask(cfg,
                                                     LPB_PERM_READ |
                                                     LPB_PERM_WRITE, 1),
                                        SUB_CONTAINERS_AND_OBJECTS_INHERIT);
                        }
                }
        }
        if (err == ERROR_SUCCESS) {
                for (lpb_win_change *c = *changes_out; c; c = c->next) {
                        wchar_t *orig = lpb_win_sddl_state(c->state);
                        wchar_t *applied = lpb_win_sddl_path(
                                c->state->path, c->state->info);
                        if (orig && applied) {
                                (void)lpb_win_journal_append(
                                        GetCurrentProcessId(),
                                        lpb_win_self_start(),
                                        (DWORD)c->state->info,
                                        c->state->path, orig, applied);
                        }
                        free(orig);
                        free(applied);
                }
        }
        lpb_win_lock_leave();

        if (err != ERROR_SUCCESS) {
                lpb_win_profile_release_locked(name);
                if (sid)
                        FreeSid(sid);
                *oserr = err;
                lpb_win_debug_err("prepare", err);
                return LPB_ERR_SANDBOX_SETUP;
        }
        wcsncpy(profile_name, name, 63);
        profile_name[63] = 0;
        *sid_out = sid;
        return LPB_OK;
}

typedef struct {
        wchar_t **v;
        size_t n;
        size_t cap;
} lpb_win_envlist;

static void lpb_win_envlist_free(lpb_win_envlist *l)
{
        for (size_t i = 0; i < l->n; i++)
                free(l->v[i]);
        free(l->v);
        memset(l, 0, sizeof(*l));
}

static int lpb_win_envlist_push(lpb_win_envlist *l, wchar_t *s)
{
        if (l->n == l->cap) {
                size_t cap = l->cap ? l->cap * 2 : 32;
                wchar_t **v = (wchar_t **)realloc(l->v, cap * sizeof(wchar_t *));
                if (!v) {
                        free(s);
                        return -1;
                }
                l->v = v;
                l->cap = cap;
        }
        l->v[l->n++] = s;
        return 0;
}

static int lpb_win_envlist_pair(lpb_win_envlist *l, const wchar_t *name,
                                const wchar_t *value)
{
        size_t nl = wcslen(name);
        size_t vl = wcslen(value);
        if (nl == 0)
                return -1;
        wchar_t *s = (wchar_t *)malloc((nl + vl + 2) * sizeof(wchar_t));
        if (!s)
                return -1;
        memcpy(s, name, nl * sizeof(wchar_t));
        s[nl] = L'=';
        memcpy(s + nl + 1, value, (vl + 1) * sizeof(wchar_t));
        return lpb_win_envlist_push(l, s);
}

static void lpb_win_envlist_remove(lpb_win_envlist *l, const wchar_t *name,
                                   size_t nlen)
{
        for (size_t i = 0; i < l->n; ) {
                const wchar_t *eq = wcschr(l->v[i], L'=');
                if (eq && (size_t)(eq - l->v[i]) == nlen &&
                    _wcsnicmp(l->v[i], name, nlen) == 0) {
                        free(l->v[i]);
                        memmove(&l->v[i], &l->v[i + 1],
                                (l->n - i - 1) * sizeof(wchar_t *));
                        l->n--;
                } else {
                        i++;
                }
        }
}

static int lpb_win_envlist_parent(lpb_win_envlist *l, const wchar_t *name)
{
        DWORD n = GetEnvironmentVariableW(name, NULL, 0);
        if (n == 0)
                return 0;
        wchar_t *v = (wchar_t *)malloc(n * sizeof(wchar_t));
        if (!v)
                return -1;
        DWORD got = GetEnvironmentVariableW(name, v, n);
        if (got == 0 || got >= n) {
                free(v);
                return 0;
        }
        int r = lpb_win_envlist_pair(l, name, v);
        free(v);
        return r;
}

static int lpb_win_envlist_has(const lpb_win_envlist *l,
                               const wchar_t *name)
{
        size_t n = wcslen(name);
        for (size_t i = 0; i < l->n; i++) {
                const wchar_t *eq = wcschr(l->v[i], L'=');
                if (eq && (size_t)(eq - l->v[i]) == n &&
                    _wcsnicmp(l->v[i], name, n) == 0)
                        return 1;
        }
        return 0;
}

static int lpb_win_env_cmp(const void *a, const void *b)
{
        const wchar_t *sa = *(const wchar_t *const *)a;
        const wchar_t *sb = *(const wchar_t *const *)b;
        return _wcsicmp(sa, sb);
}

static wchar_t *lpb_win_env(const char *const *envp, PSID sid, DWORD *err)
{
        *err = ERROR_SUCCESS;
        lpb_win_envlist list;
        memset(&list, 0, sizeof(list));
        wchar_t sysroot[PATH_MAX];
        DWORD syslen = GetEnvironmentVariableW(L"SystemRoot", sysroot,
                                               PATH_MAX);
        if (syslen == 0 || syslen >= PATH_MAX) {
                *err = ERROR_ENVVAR_NOT_FOUND;
                return NULL;
        }

        wchar_t folder[PATH_MAX];
        folder[0] = 0;
        LPWSTR sidstr = NULL;
        LPWSTR appfolder = NULL;
        if (ConvertSidToStringSidW(sid, &sidstr)) {
                HRESULT hr = GetAppContainerFolderPath(sidstr, &appfolder);
                if (SUCCEEDED(hr) && appfolder) {
                        size_t flen = wcslen(appfolder);
                        if (flen < PATH_MAX) {
                                memcpy(folder, appfolder,
                                       (flen + 1) * sizeof(wchar_t));
                        }
                }
                if (appfolder)
                        CoTaskMemFree(appfolder);
                LocalFree(sidstr);
        }
        if (!folder[0]) {
                DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", folder,
                                                  PATH_MAX);
                if (n == 0 || n >= PATH_MAX) {
                        *err = ERROR_ENVVAR_NOT_FOUND;
                        return NULL;
                }
        }

        if (lpb_win_envlist_pair(&list, L"SystemRoot", sysroot) < 0 ||
            lpb_win_envlist_pair(&list, L"windir", sysroot) < 0 ||
            lpb_win_envlist_pair(&list, L"LOCALAPPDATA", folder) < 0)
                goto oom;

        wchar_t temp[PATH_MAX];
        if (swprintf(temp, PATH_MAX, L"%ls\\Temp", folder) < 0)
                goto oom;
        CreateDirectoryW(temp, NULL);
        if (lpb_win_envlist_pair(&list, L"TEMP", temp) < 0 ||
            lpb_win_envlist_pair(&list, L"TMP", temp) < 0)
                goto oom;

        static const wchar_t *optional[] = {
                L"USERPROFILE", L"ProgramData", L"ProgramFiles",
                L"ProgramFiles(x86)", L"ProgramW6432", L"CommonProgramFiles",
                L"CommonProgramFiles(x86)", L"SystemDrive", L"HOMEDRIVE",
                L"HOMEPATH", L"COMSPEC", L"PATHEXT", L"NUMBER_OF_PROCESSORS",
                L"PROCESSOR_ARCHITECTURE"
        };
        for (size_t i = 0; i < sizeof(optional) / sizeof(optional[0]); i++) {
                if (lpb_win_envlist_parent(&list, optional[i]) < 0)
                        goto oom;
        }
        if (lpb_win_envlist_parent(&list, L"PATH") < 0)
                goto oom;
        if (!lpb_win_envlist_has(&list, L"PATH")) {
                wchar_t path[PATH_MAX];
                if (swprintf(path, PATH_MAX,
                             L"%ls\\System32;%ls;%ls\\System32\\Wbem",
                             sysroot, sysroot, sysroot) < 0)
                        goto oom;
                if (lpb_win_envlist_pair(&list, L"PATH", path) < 0)
                        goto oom;
        }
        if (lpb_win_envlist_pair(&list, L"OS", L"Windows_NT") < 0)
                goto oom;

        if (envp) {
                for (size_t i = 0; envp[i]; i++) {
                        if (i >= 4096) {
                                *err = ERROR_INVALID_PARAMETER;
                                goto fail;
                        }
                        wchar_t *w = lpb_win_from_utf8(envp[i]);
                        if (!w) {
                                *err = ERROR_NO_UNICODE_TRANSLATION;
                                goto fail;
                        }
                        wchar_t *eq = wcschr(w, L'=');
                        if (!eq || eq == w) {
                                free(w);
                                *err = ERROR_INVALID_PARAMETER;
                                goto fail;
                        }
                        lpb_win_envlist_remove(&list, w, (size_t)(eq - w));
                        if (lpb_win_envlist_push(&list, w) < 0) {
                                *err = ERROR_NOT_ENOUGH_MEMORY;
                                goto fail;
                        }
                }
        }

        qsort(list.v, list.n, sizeof(wchar_t *), lpb_win_env_cmp);
        size_t total = 2;
        for (size_t i = 0; i < list.n; i++) {
                size_t len = wcslen(list.v[i]) + 1;
                if (total > SIZE_MAX - len) {
                        *err = ERROR_NOT_ENOUGH_MEMORY;
                        goto fail;
                }
                total += len;
        }
        wchar_t *block = (wchar_t *)calloc(total, sizeof(wchar_t));
        if (!block) {
                *err = ERROR_NOT_ENOUGH_MEMORY;
                goto fail;
        }
        size_t off = 0;
        for (size_t i = 0; i < list.n; i++) {
                size_t len = wcslen(list.v[i]);
                memcpy(block + off, list.v[i], len * sizeof(wchar_t));
                off += len;
                block[off++] = 0;
        }
        block[off] = 0;
        lpb_win_envlist_free(&list);
        return block;

oom:
        *err = ERROR_NOT_ENOUGH_MEMORY;
fail:
        lpb_win_envlist_free(&list);
        return NULL;
}

static int lpb_win_wbuf_reserve(lpb_win_wbuf *b, size_t extra)
{
        if (b->len + extra + 1 <= b->cap)
                return 0;
        size_t cap = b->cap ? b->cap : 64;
        while (cap < b->len + extra + 1) {
                if (cap > SIZE_MAX / 2) {
                        errno = ENOMEM;
                        return -1;
                }
                cap *= 2;
        }
        wchar_t *p = (wchar_t *)realloc(b->p, cap * sizeof(wchar_t));
        if (!p) {
                errno = ENOMEM;
                return -1;
        }
        b->p = p;
        b->cap = cap;
        return 0;
}

static int lpb_win_wbuf_addn(lpb_win_wbuf *b, const wchar_t *s, size_t n)
{
        if (lpb_win_wbuf_reserve(b, n) < 0)
                return -1;
        memcpy(b->p + b->len, s, n * sizeof(wchar_t));
        b->len += n;
        b->p[b->len] = 0;
        return 0;
}

static int lpb_win_wbuf_addc(lpb_win_wbuf *b, wchar_t c)
{
        return lpb_win_wbuf_addn(b, &c, 1);
}

static int lpb_win_add_arg(lpb_win_wbuf *b, const wchar_t *arg)
{
        size_t n = wcslen(arg);
        int need_quotes = n == 0;
        for (size_t i = 0; i < n && !need_quotes; i++) {
                if (iswspace((wint_t)arg[i]) || arg[i] == L'"')
                        need_quotes = 1;
        }
        if (!need_quotes)
                return lpb_win_wbuf_addn(b, arg, n);
        size_t backslashes = 0;
        if (lpb_win_wbuf_addc(b, L'"') < 0)
                return -1;
        for (size_t i = 0; i < n; i++) {
                wchar_t c = arg[i];
                if (c == L'\\') {
                        backslashes++;
                        continue;
                }
                if (c == L'"') {
                        for (size_t j = 0; j < backslashes * 2 + 1; j++) {
                                if (lpb_win_wbuf_addc(b, L'\\') < 0)
                                        return -1;
                        }
                        if (lpb_win_wbuf_addc(b, L'"') < 0)
                                return -1;
                } else {
                        for (size_t j = 0; j < backslashes; j++) {
                                if (lpb_win_wbuf_addc(b, L'\\') < 0)
                                        return -1;
                        }
                        if (lpb_win_wbuf_addc(b, c) < 0)
                                return -1;
                }
                backslashes = 0;
        }
        for (size_t j = 0; j < backslashes * 2; j++) {
                if (lpb_win_wbuf_addc(b, L'\\') < 0)
                        return -1;
        }
        return lpb_win_wbuf_addc(b, L'"');
}

static wchar_t *lpb_win_cmdline(const lpb_config_t *cfg,
                                const lpb_win_paths *p, DWORD *err)
{
        *err = ERROR_SUCCESS;
        lpb_win_wbuf b;
        memset(&b, 0, sizeof(b));
        const char *const *argv = cfg->argv;
        if (!argv || !argv[0]) {
                if (lpb_win_add_arg(&b, p->exec) < 0)
                        goto oom;
        } else {
                for (size_t i = 0; argv[i]; i++) {
                        wchar_t *w = lpb_win_from_utf8(argv[i]);
                        if (!w) {
                                *err = ERROR_NO_UNICODE_TRANSLATION;
                                free(b.p);
                                return NULL;
                        }
                        if (i > 0 && lpb_win_wbuf_addc(&b, L' ') < 0) {
                                free(w);
                                goto oom;
                        }
                        if (lpb_win_add_arg(&b, w) < 0) {
                                free(w);
                                goto oom;
                        }
                        free(w);
                }
                if (b.len == 0) {
                        if (lpb_win_add_arg(&b, p->exec) < 0)
                                goto oom;
                }
        }
        if (lpb_win_wbuf_reserve(&b, 0) < 0)
                goto oom;
        b.p[b.len] = 0;
        return b.p;

oom:
        free(b.p);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
}

static HANDLE lpb_win_job_create(const lpb_config_t *cfg, DWORD *err)
{
        *err = ERROR_SUCCESS;
        HANDLE job = CreateJobObjectW(NULL, NULL);
        if (!job) {
                *err = GetLastError();
                return NULL;
        }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
        memset(&li, 0, sizeof(li));
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES)) {
                li.BasicLimitInformation.LimitFlags |=
                        JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                li.BasicLimitInformation.ActiveProcessLimit = 1;
        } else if (cfg->limits.pids) {
                li.BasicLimitInformation.LimitFlags |=
                        JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                li.BasicLimitInformation.ActiveProcessLimit =
                        cfg->limits.pids > 0xffffffffu ? 0xffffffffu :
                        (DWORD)cfg->limits.pids;
        }
        if (cfg->limits.mem_bytes) {
                li.BasicLimitInformation.LimitFlags |=
                        JOB_OBJECT_LIMIT_PROCESS_MEMORY |
                        JOB_OBJECT_LIMIT_JOB_MEMORY;
                li.ProcessMemoryLimit = cfg->limits.mem_bytes;
                li.JobMemoryLimit = cfg->limits.mem_bytes;
        }
        if (cfg->limits.cpu_ms) {
                LONGLONG ticks = (LONGLONG)cfg->limits.cpu_ms * 10000;
                li.BasicLimitInformation.LimitFlags |=
                        JOB_OBJECT_LIMIT_JOB_TIME |
                        JOB_OBJECT_LIMIT_PROCESS_TIME;
                li.BasicLimitInformation.PerJobUserTimeLimit.QuadPart = ticks;
                li.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = ticks;
        }
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                     &li, sizeof(li))) {
                *err = GetLastError();
                CloseHandle(job);
                return NULL;
        }
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
        memset(&ui, 0, sizeof(ui));
        ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES |
                JOB_OBJECT_UILIMIT_READCLIPBOARD |
                JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
                JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                JOB_OBJECT_UILIMIT_GLOBALATOMS |
                JOB_OBJECT_UILIMIT_DESKTOP |
                JOB_OBJECT_UILIMIT_EXITWINDOWS;
        if (!SetInformationJobObject(job, JobObjectBasicUIRestrictions,
                                     &ui, sizeof(ui))) {
                *err = GetLastError();
                CloseHandle(job);
                return NULL;
        }
        return job;
}

static int lpb_win_attrs_alloc(lpb_win_attrs *a, DWORD count)
{
        SIZE_T size = 0;
        SetLastError(0);
        if (!InitializeProcThreadAttributeList(NULL, count, 0, &size) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER)
                return -1;
        if (size == 0)
                return -1;
        a->list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(
                GetProcessHeap(), HEAP_ZERO_MEMORY, size);
        if (!a->list)
                return -1;
        if (!InitializeProcThreadAttributeList(a->list, count, 0, &size)) {
                HeapFree(GetProcessHeap(), 0, a->list);
                a->list = NULL;
                return -1;
        }
        return 0;
}

static void lpb_win_attrs_free(lpb_win_attrs *a)
{
        if (a->list) {
                DeleteProcThreadAttributeList(a->list);
                HeapFree(GetProcessHeap(), 0, a->list);
                a->list = NULL;
        }
}

static int lpb_win_update_attr(lpb_win_attrs *a, DWORD_PTR attr, void *value,
                               SIZE_T size)
{
        return UpdateProcThreadAttribute(a->list, 0, attr, value, size, NULL,
                                         NULL) ? 0 : -1;
}

static int lpb_win_query_token(HANDLE token, TOKEN_INFORMATION_CLASS cls,
                               void **out, DWORD *out_size)
{
        DWORD size = 0;
        SetLastError(0);
        if (!GetTokenInformation(token, cls, NULL, 0, &size) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER)
                return -1;
        if (size == 0)
                return -1;
        void *buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
        if (!buf)
                return -1;
        if (!GetTokenInformation(token, cls, buf, size, &size)) {
                HeapFree(GetProcessHeap(), 0, buf);
                return -1;
        }
        *out = buf;
        *out_size = size;
        return 0;
}

static int lpb_win_check_sddl_access(HANDLE token, const wchar_t *sddl,
                                     int *granted)
{
        PSECURITY_DESCRIPTOR sd = NULL;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, SDDL_REVISION_1, &sd, NULL))
                return -1;
        GENERIC_MAPPING mapping = { 0x1, 0x2, 0x4, 0x7 };
        PRIVILEGE_SET privileges;
        DWORD privileges_len = sizeof(privileges);
        DWORD granted_access = 0;
        BOOL status = FALSE;
        if (!AccessCheck(sd, token, 0x1, &mapping, &privileges,
                         &privileges_len, &granted_access, &status)) {
                LocalFree(sd);
                return -1;
        }
        LocalFree(sd);
        *granted = status != FALSE;
        return 0;
}

static int lpb_win_lpac_state(HANDLE token, PSID expected_sid,
                              DWORD expected_caps, int *probe_granted,
                              int *control_granted, int *is_lpac)
{
        void *buf = NULL;
        DWORD size = 0;
        if (lpb_win_query_token(token, TokenAppContainerSid, &buf, &size) < 0)
                return -1;
        TOKEN_APPCONTAINER_INFORMATION *aci =
                (TOKEN_APPCONTAINER_INFORMATION *)buf;
        int sid_ok = aci->TokenAppContainer &&
                     EqualSid(aci->TokenAppContainer, expected_sid);
        HeapFree(GetProcessHeap(), 0, buf);
        if (!sid_ok) {
                SetLastError(ERROR_ACCESS_DENIED);
                return -1;
        }

        buf = NULL;
        if (lpb_win_query_token(token, TokenCapabilities, &buf, &size) < 0)
                return -1;
        TOKEN_GROUPS *groups = (TOKEN_GROUPS *)buf;
        DWORD count = groups->GroupCount;
        HeapFree(GetProcessHeap(), 0, buf);
        if (count != expected_caps) {
                SetLastError(ERROR_ACCESS_DENIED);
                return -1;
        }

        HANDLE id_token = NULL;
        if (!DuplicateToken(token, SecurityIdentification, &id_token))
                return -1;
        LPWSTR sid_string = NULL;
        if (!ConvertSidToStringSidW(expected_sid, &sid_string)) {
                CloseHandle(id_token);
                return -1;
        }
        wchar_t control[512];
        int n = swprintf(control, 512,
                         L"O:SYG:SYD:(A;;0x1;;;WD)(A;;0x1;;;%ls)", sid_string);
        LocalFree(sid_string);
        if (n < 0) {
                CloseHandle(id_token);
                SetLastError(ERROR_INVALID_PARAMETER);
                return -1;
        }
        int probe = 0;
        int control_ok = 0;
        if (lpb_win_check_sddl_access(id_token,
                                      L"O:SYG:SYD:(A;;0x1;;;WD)(A;;0x1;;;AC)",
                                      &probe) < 0 ||
            lpb_win_check_sddl_access(id_token, control, &control_ok) < 0) {
                CloseHandle(id_token);
                return -1;
        }
        CloseHandle(id_token);
        *probe_granted = probe;
        *control_granted = control_ok;
        *is_lpac = (!probe && control_ok);
        if (lpb_win_debug_on())
                fprintf(stderr, "lpbox(win): lpac-probe=%s control=%s lpac=%s\n",
                        probe ? "granted" : "denied",
                        control_ok ? "granted" : "denied",
                        *is_lpac ? "yes" : "no");
        return 0;
}

static int lpb_win_verify(HANDLE process, HANDLE job, bool lpac,
                          PSID expected_sid, DWORD expected_caps,
                          DWORD *err)
{
        *err = ERROR_SUCCESS;
        HANDLE token = NULL;
        DWORD is_ac = 0;
        DWORD ret = 0;
        if (!OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE,
                              &token)) {
                *err = GetLastError();
                return -1;
        }
        if (!GetTokenInformation(token, TokenIsAppContainer, &is_ac,
                                 sizeof(is_ac), &ret)) {
                *err = GetLastError();
                goto fail;
        }
        if (!is_ac) {
                *err = ERROR_ACCESS_DENIED;
                goto fail;
        }

        DWORD size = 0;
        SetLastError(0);
        if (!GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &size) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
                *err = GetLastError();
                goto fail;
        }
        if (size == 0) {
                *err = ERROR_INVALID_DATA;
                goto fail;
        }
        TOKEN_MANDATORY_LABEL *label =
                (TOKEN_MANDATORY_LABEL *)HeapAlloc(GetProcessHeap(),
                                                   HEAP_ZERO_MEMORY, size);
        if (!label) {
                *err = ERROR_NOT_ENOUGH_MEMORY;
                goto fail;
        }
        if (!GetTokenInformation(token, TokenIntegrityLevel, label, size,
                                 &size)) {
                *err = GetLastError();
                HeapFree(GetProcessHeap(), 0, label);
                goto fail;
        }
        PUCHAR count = GetSidSubAuthorityCount(label->Label.Sid);
        DWORD integrity = 0;
        if (count && *count > 0) {
                DWORD *sub = GetSidSubAuthority(label->Label.Sid,
                                                (DWORD)(*count - 1));
                if (sub)
                        integrity = *sub;
        }
        HeapFree(GetProcessHeap(), 0, label);
        if (integrity != SECURITY_MANDATORY_LOW_RID) {
                *err = ERROR_ACCESS_DENIED;
                goto fail;
        }

        BOOL in_job = FALSE;
        if (!IsProcessInJob(process, job, &in_job)) {
                *err = GetLastError();
                goto fail;
        }
        if (!in_job) {
                if (!AssignProcessToJobObject(job, process)) {
                        *err = GetLastError();
                        goto fail;
                }
                if (!IsProcessInJob(process, job, &in_job) || !in_job) {
                        *err = GetLastError();
                        if (*err == ERROR_SUCCESS)
                                *err = ERROR_ACCESS_DENIED;
                        goto fail;
                }
        }

        int probe_granted = 0;
        int control_granted = 0;
        int is_lpac = 0;
        if (lpb_win_lpac_state(token, expected_sid, expected_caps,
                               &probe_granted, &control_granted,
                               &is_lpac) < 0) {
                *err = GetLastError();
                if (*err == ERROR_SUCCESS)
                        *err = ERROR_ACCESS_DENIED;
                goto fail;
        }
        if (lpac) {
                if (!control_granted || probe_granted || !is_lpac) {
                        *err = ERROR_ACCESS_DENIED;
                        goto fail;
                }
        } else if (!control_granted) {
                *err = ERROR_ACCESS_DENIED;
                goto fail;
        } else if (!probe_granted) {
                lpb_win_debug_err("regular-appcontainer-no-all-app-packages",
                                  ERROR_ACCESS_DENIED);
        }
        CloseHandle(token);
        return 0;

fail:
        if (token)
                CloseHandle(token);
        return -1;
}

static HANDLE lpb_win_nul(int read_side)
{
        SECURITY_ATTRIBUTES sa;
        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        DWORD access = read_side ? GENERIC_READ : GENERIC_WRITE;
        HANDLE h = CreateFileW(L"NUL", access,
                               FILE_SHARE_READ | FILE_SHARE_WRITE |
                               FILE_SHARE_DELETE,
                               &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                               NULL);
        return h == INVALID_HANDLE_VALUE ? NULL : h;
}

static int lpb_win_pipe(HANDLE *child, HANDLE *parent, int child_reads)
{
        SECURITY_ATTRIBUTES sa;
        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE r = NULL;
        HANDLE w = NULL;
        if (!CreatePipe(&r, &w, &sa, 0))
                return -1;
        if (child_reads) {
                *child = r;
                *parent = w;
        } else {
                *child = w;
                *parent = r;
        }
        if (!SetHandleInformation(*parent, HANDLE_FLAG_INHERIT, 0)) {
                DWORD err = GetLastError();
                CloseHandle(r);
                CloseHandle(w);
                *child = NULL;
                *parent = NULL;
                SetLastError(err);
                return -1;
        }
        return 0;
}

static HANDLE lpb_win_dup_std(DWORD which, int read_side)
{
        HANDLE src = GetStdHandle(which);
        if (!src || src == INVALID_HANDLE_VALUE)
                return lpb_win_nul(read_side);
        HANDLE dup = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(),
                             &dup, 0, TRUE, DUPLICATE_SAME_ACCESS))
                return lpb_win_nul(read_side);
        return dup;
}

static void lpb_win_close(HANDLE *h)
{
        if (*h && *h != INVALID_HANDLE_VALUE)
                CloseHandle(*h);
        *h = NULL;
}

static void lpb_win_destroy_impl(struct lpb_impl *im)
{
        if (!im)
                return;
        lpb_win_close(&im->stdin_w);
        lpb_win_close(&im->stdout_r);
        lpb_win_close(&im->stderr_r);
        if (im->process) {
                if (!im->waited && im->job)
                        (void)TerminateJobObject(im->job, 1);
                else if (!im->waited)
                        (void)TerminateProcess(im->process, 1);
                (void)WaitForSingleObject(im->process, 5000);
                lpb_win_close(&im->process);
        }
        lpb_win_close(&im->job);
        lpb_win_restore_changes(im->changes);
        lpb_win_profile_release(im->profile_name);
        free(im);
}

lpb_err_t lpb_spawn(lpb_t *box, const lpb_config_t *cfg)
{
        if (!box || !cfg || !cfg->exec_path || !*cfg->exec_path)
                return LPB_ERR_INVALID_ARG;
        if (cfg->rule_count > LPB_MAX_RULES)
                return LPB_ERR_INVALID_ARG;
        memset(box, 0, sizeof(*box));
        box->exit_code = -1;

        if (lpb_isolation_requested(cfg) ||
            cfg->net_mode == LPB_NET_LOOPBACK ||
            cfg->unix_mode == LPB_UNIX_ABSTRACT) {
                box->os_error = ERROR_NOT_SUPPORTED;
                return LPB_ERR_SANDBOX_SETUP;
        }
        bool effective_lpac = !lpb_opt(cfg, LPB_OPT_CHILD_PROCESSES);
        if (cfg->limits.file_bytes || cfg->limits.open_files) {
                box->os_error = ERROR_NOT_SUPPORTED;
                return LPB_ERR_INVALID_ARG;
        }
        for (size_t i = 0; i < cfg->rule_count; i++) {
                uint32_t perms = cfg->rules[i].perms;
                if (!cfg->rules[i].path ||
                    (perms & ~(uint32_t)(LPB_PERM_READ | LPB_PERM_WRITE |
                                         LPB_PERM_EXEC))) {
                        box->os_error = ERROR_INVALID_PARAMETER;
                        return LPB_ERR_INVALID_ARG;
                }
        }

        lpb_win_paths paths;
        memset(&paths, 0, sizeof(paths));
        DWORD oserr = lpb_win_resolve_paths(cfg, &paths);
        if (oserr != ERROR_SUCCESS) {
                lpb_win_paths_free(&paths);
                box->os_error = oserr;
                return oserr == ERROR_INVALID_PARAMETER ?
                       LPB_ERR_INVALID_ARG : LPB_ERR_SANDBOX_SETUP;
        }

        PSID sid = NULL;
        lpb_win_change *changes = NULL;
        wchar_t profile_name[64];
        lpb_err_t rv = lpb_win_prepare(cfg, &paths, &sid, &oserr, &changes,
                                       profile_name);
        if (rv != LPB_OK) {
                lpb_win_restore_changes(changes);
                lpb_win_paths_free(&paths);
                box->os_error = oserr;
                return rv;
        }

        wchar_t *cmdline = lpb_win_cmdline(cfg, &paths, &oserr);
        if (!cmdline) {
                lpb_win_restore_changes(changes);
                lpb_win_profile_release(profile_name);
                FreeSid(sid);
                lpb_win_paths_free(&paths);
                box->os_error = oserr;
                return LPB_ERR_SYSTEM;
        }
        wchar_t *env = lpb_win_env(cfg->envp, sid, &oserr);
        if (!env) {
                lpb_win_restore_changes(changes);
                lpb_win_profile_release(profile_name);
                free(cmdline);
                FreeSid(sid);
                lpb_win_paths_free(&paths);
                box->os_error = oserr;
                return LPB_ERR_SYSTEM;
        }

        struct lpb_impl *im = (struct lpb_impl *)calloc(1, sizeof(*im));
        if (!im) {
                lpb_win_restore_changes(changes);
                lpb_win_profile_release(profile_name);
                free(env);
                free(cmdline);
                FreeSid(sid);
                lpb_win_paths_free(&paths);
                box->os_error = ERROR_NOT_ENOUGH_MEMORY;
                return LPB_ERR_SYSTEM;
        }
        im->changes = changes;
        changes = NULL;
        wcsncpy(im->profile_name, profile_name, 63);
        im->profile_name[63] = 0;
        im->max_stdout = cfg->limits.stdout_bytes;
        im->max_stderr = cfg->limits.stderr_bytes;
        im->max_output = cfg->limits.output_bytes;
        im->max_cpu_ms = cfg->limits.cpu_ms;

        HANDLE child_in = NULL, parent_in = NULL;
        HANDLE child_out = NULL, parent_out = NULL;
        HANDLE child_err = NULL, parent_err = NULL;
        lpb_win_caps caps;
        memset(&caps, 0, sizeof(caps));
        lpb_win_attrs attrs;
        memset(&attrs, 0, sizeof(attrs));
        PROCESS_INFORMATION pi;
        memset(&pi, 0, sizeof(pi));

        HANDLE job = lpb_win_job_create(cfg, &oserr);
        if (!job) {
                lpb_win_destroy_impl(im);
                free(env);
                free(cmdline);
                FreeSid(sid);
                lpb_win_paths_free(&paths);
                box->os_error = oserr;
                return LPB_ERR_SANDBOX_SETUP;
        }
        im->job = job;
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO)) {
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                        if (lpb_win_pipe(&child_in, &parent_in, 1) < 0)
                                goto spawn_fail;
                } else {
                        child_in = lpb_win_nul(1);
                }
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                        if (lpb_win_pipe(&child_out, &parent_out, 0) < 0)
                                goto spawn_fail;
                } else {
                        child_out = lpb_win_nul(0);
                }
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                        if (lpb_win_pipe(&child_err, &parent_err, 0) < 0)
                                goto spawn_fail;
                } else {
                        child_err = lpb_win_nul(0);
                }
        } else {
                child_in = lpb_win_dup_std(STD_INPUT_HANDLE, 1);
                child_out = lpb_win_dup_std(STD_OUTPUT_HANDLE, 0);
                child_err = lpb_win_dup_std(STD_ERROR_HANDLE, 0);
        }
        if (!child_in || !child_out || !child_err) {
                oserr = GetLastError();
                goto spawn_fail;
        }

        HANDLE inherit_list[3] = { child_in, child_out, child_err };
        if (lpb_net_enabled(cfg)) {
                if (lpb_win_caps_add(&caps, L"internetClient") < 0 ||
                    lpb_win_caps_add(&caps, L"privateNetworkClientServer") < 0) {
                        oserr = GetLastError();
                        lpb_win_caps_free(&caps);
                        goto spawn_fail;
                }
        }

        SECURITY_CAPABILITIES sc;
        memset(&sc, 0, sizeof(sc));
        sc.AppContainerSid = sid;
        sc.Capabilities = caps.count ? caps.items : NULL;
        sc.CapabilityCount = caps.count;
        DWORD lpac_policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
        HANDLE job_list[1] = { job };
        bool use_job_list = true;
        for (;;) {
                DWORD count = 2 + (use_job_list ? 1u : 0u) +
                              (effective_lpac ? 1u : 0u);
                if (lpb_win_attrs_alloc(&attrs, count) < 0) {
                        oserr = GetLastError();
                        goto spawn_fail;
                }
                if (lpb_win_update_attr(&attrs,
                                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                        &sc, sizeof(sc)) < 0) {
                        oserr = GetLastError();
                        lpb_win_attrs_free(&attrs);
                        goto spawn_fail;
                }
                if (lpb_win_update_attr(&attrs,
                                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                        inherit_list,
                                        sizeof(inherit_list)) < 0) {
                        oserr = GetLastError();
                        lpb_win_attrs_free(&attrs);
                        goto spawn_fail;
                }
                if (effective_lpac &&
                    lpb_win_update_attr(&attrs,
                                        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                                        &lpac_policy,
                                        sizeof(lpac_policy)) < 0) {
                        oserr = GetLastError();
                        lpb_win_attrs_free(&attrs);
                        goto spawn_fail;
                }
                if (use_job_list &&
                    lpb_win_update_attr(&attrs, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                        job_list, sizeof(job_list)) < 0) {
                        lpb_win_attrs_free(&attrs);
                        use_job_list = false;
                        continue;
                }
                break;
        }

        STARTUPINFOEXW si;
        memset(&si, 0, sizeof(si));
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = child_in;
        si.StartupInfo.hStdOutput = child_out;
        si.StartupInfo.hStdError = child_err;
        si.lpAttributeList = attrs.list;
        DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED |
                      CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        if (!CreateProcessW(paths.exec, cmdline, NULL, NULL, TRUE, flags, env,
                            paths.cwd, &si.StartupInfo, &pi)) {
                oserr = GetLastError();
                lpb_win_attrs_free(&attrs);
                lpb_win_debug_err("CreateProcessW", oserr);
                goto spawn_fail;
        }
        lpb_win_attrs_free(&attrs);
        lpb_win_close(&child_in);
        lpb_win_close(&child_out);
        lpb_win_close(&child_err);

        if (lpb_win_verify(pi.hProcess, job, effective_lpac, sid,
                           caps.count, &oserr) < 0) {
                lpb_win_debug_err("verify", oserr);
                (void)TerminateJobObject(job, 1);
                (void)WaitForSingleObject(pi.hProcess, 5000);
                goto spawn_fail;
        }
        if (ResumeThread(pi.hThread) == (DWORD)-1) {
                oserr = GetLastError();
                (void)TerminateJobObject(job, 1);
                (void)WaitForSingleObject(pi.hProcess, 5000);
                goto spawn_fail;
        }
        CloseHandle(pi.hThread);
        pi.hThread = NULL;

        im->process = pi.hProcess;
        im->pid = pi.dwProcessId;
        im->timeout_ms = cfg->limits.timeout_ms;
        im->start_ms = GetTickCount64();
        im->max_mem_bytes = cfg->limits.mem_bytes;
        pi.hProcess = NULL;
        im->job = job;
        job = NULL;
        if (!lpb_opt(cfg, LPB_OPT_INHERIT_STDIO)) {
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDIN)) {
                        im->stdin_w = parent_in;
                        parent_in = NULL;
                }
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDOUT)) {
                        im->stdout_r = parent_out;
                        parent_out = NULL;
                }
                if (lpb_opt(cfg, LPB_OPT_CAPTURE_STDERR)) {
                        im->stderr_r = parent_err;
                        parent_err = NULL;
                }
        }

        lpb_win_close(&parent_in);
        lpb_win_close(&parent_out);
        lpb_win_close(&parent_err);
        lpb_win_caps_free(&caps);
        FreeSid(sid);
        free(env);
        free(cmdline);
        lpb_win_paths_free(&paths);
        box->_impl = im;
        box->appcontainer = true;
        box->lpac = effective_lpac;
        box->pidns = false;
        box->proc_isolated = false;
        box->os_error = 0;
        return LPB_OK;

spawn_fail:
        if (oserr == ERROR_SUCCESS)
                oserr = GetLastError();
        lpb_win_close(&child_in);
        lpb_win_close(&child_out);
        lpb_win_close(&child_err);
        lpb_win_close(&parent_in);
        lpb_win_close(&parent_out);
        lpb_win_close(&parent_err);
        lpb_win_attrs_free(&attrs);
        lpb_win_caps_free(&caps);
        if (pi.hThread)
                CloseHandle(pi.hThread);
        if (pi.hProcess)
                CloseHandle(pi.hProcess);
        lpb_win_destroy_impl(im);
        FreeSid(sid);
        free(env);
        free(cmdline);
        lpb_win_paths_free(&paths);
        box->os_error = oserr;
        lpb_win_debug_err("spawn", oserr);
        return LPB_ERR_SANDBOX_SETUP;
}

static int lpb_win_cpu_exceeded(struct lpb_impl *im)
{
        if (!im->max_cpu_ms)
                return 0;
        long long total = 0;
        if (im->job) {
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct;
                if (QueryInformationJobObject(im->job,
                                              JobObjectBasicAccountingInformation,
                                              &acct, sizeof(acct), NULL)) {
                        total = acct.TotalUserTime.QuadPart +
                                acct.TotalKernelTime.QuadPart;
                }
        } else if (im->process) {
                FILETIME create, exit, kernel, user;
                if (GetProcessTimes(im->process, &create, &exit, &kernel,
                                    &user)) {
                        ULARGE_INTEGER k, u;
                        k.LowPart = kernel.dwLowDateTime;
                        k.HighPart = kernel.dwHighDateTime;
                        u.LowPart = user.dwLowDateTime;
                        u.HighPart = user.dwHighDateTime;
                        total = (long long)(k.QuadPart + u.QuadPart);
                }
        }
        return total / 10000 >= (long long)im->max_cpu_ms;
}

lpb_err_t lpb_wait(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (im->waited) {
                if (box->output_limit)
                        return LPB_ERR_OUTPUT_LIMIT;
                if (box->cpu_limit)
                        return LPB_ERR_CPU_LIMIT;
                if (box->timed_out)
                        return LPB_ERR_TIMEOUT;
                if (box->oom_killed)
                        return LPB_ERR_OOM_KILLED;
                return LPB_OK;
        }
        int timed = 0;
        int cpu_hit = 0;
        DWORD wait = WAIT_OBJECT_0;
        if (im->max_cpu_ms) {
                for (;;) {
                        DWORD slice = 25;
                        if (im->timeout_ms) {
                                uint64_t elapsed = GetTickCount64() - im->start_ms;
                                if (elapsed >= im->timeout_ms) {
                                        timed = 1;
                                        break;
                                }
                                uint64_t rem = (uint64_t)im->timeout_ms -
                                               elapsed;
                                if (rem < slice)
                                        slice = (DWORD)rem;
                        }
                        wait = WaitForSingleObject(im->process, slice);
                        if (wait == WAIT_OBJECT_0)
                                break;
                        if (wait == WAIT_TIMEOUT) {
                                if (lpb_win_cpu_exceeded(im)) {
                                        cpu_hit = 1;
                                        break;
                                }
                                continue;
                        }
                        box->os_error = GetLastError();
                        if (box->os_error == ERROR_SUCCESS)
                                box->os_error = ERROR_INVALID_DATA;
                        return LPB_ERR_SYSTEM;
                }
        } else {
                DWORD timeout = INFINITE;
                if (im->timeout_ms) {
                        uint64_t elapsed = GetTickCount64() - im->start_ms;
                        if (elapsed >= im->timeout_ms) {
                                timed = 1;
                        } else {
                                timeout = (DWORD)(im->timeout_ms - elapsed);
                        }
                }
                if (!timed)
                        wait = WaitForSingleObject(im->process, timeout);
                if (timed || wait == WAIT_TIMEOUT)
                        timed = 1;
                else if (wait != WAIT_OBJECT_0) {
                        box->os_error = GetLastError();
                        if (box->os_error == ERROR_SUCCESS)
                                box->os_error = ERROR_INVALID_DATA;
                        return LPB_ERR_SYSTEM;
                }
        }
        if (cpu_hit) {
                if (im->job)
                        (void)TerminateJobObject(im->job, 1);
                else
                        (void)TerminateProcess(im->process, 1);
                (void)WaitForSingleObject(im->process, 5000);
                lpb_win_close(&im->process);
                im->waited = true;
                box->cpu_limit = true;
                box->exit_code = -1;
                return LPB_ERR_CPU_LIMIT;
        }
        if (timed) {
                if (im->job)
                        (void)TerminateJobObject(im->job, 1);
                else
                        (void)TerminateProcess(im->process, 1);
                (void)WaitForSingleObject(im->process, 5000);
                lpb_win_close(&im->process);
                im->waited = true;
                im->timed_out = true;
                box->timed_out = true;
                box->exit_code = -1;
                return LPB_ERR_TIMEOUT;
        }
        if (wait != WAIT_OBJECT_0) {
                box->os_error = GetLastError();
                if (box->os_error == ERROR_SUCCESS)
                        box->os_error = ERROR_INVALID_DATA;
                return LPB_ERR_SYSTEM;
        }
        DWORD code = 0;
        if (!GetExitCodeProcess(im->process, &code)) {
                box->os_error = GetLastError();
                return LPB_ERR_SYSTEM;
        }
        lpb_win_close(&im->process);
        im->waited = true;
        box->exited = true;
        box->exit_code = (int)code;
        box->signaled = code >= 0xC0000000u;
        if (box->signaled)
                box->signal = (int)(code & 0x7fffffffu);
        if (im->max_cpu_ms && im->job) {
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct;
                if (QueryInformationJobObject(im->job,
                                              JobObjectBasicAccountingInformation,
                                              &acct, sizeof(acct), NULL)) {
                        if (acct.TotalUserTime.QuadPart / 10000 >=
                            (LONGLONG)im->max_cpu_ms)
                                box->cpu_limit = true;
                }
        }
        if (box->output_limit)
                return LPB_ERR_OUTPUT_LIMIT;
        if (box->cpu_limit)
                return LPB_ERR_CPU_LIMIT;
        if (box->timed_out)
                return LPB_ERR_TIMEOUT;
        if (im->max_mem_bytes &&
            (code == 0xC000012Du || code == 0xC0000042u ||
             code == 0xC0000017u)) {
                box->oom_killed = true;
                return LPB_ERR_OOM_KILLED;
        }
        return LPB_OK;
}

lpb_err_t lpb_kill(lpb_t *box)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (im->waited)
                return LPB_OK;
        if (im->job) {
                if (!TerminateJobObject(im->job, 1)) {
                        box->os_error = GetLastError();
                        return LPB_ERR_SYSTEM;
                }
        } else if (im->process) {
                if (!TerminateProcess(im->process, 1)) {
                        box->os_error = GetLastError();
                        return LPB_ERR_SYSTEM;
                }
        }
        return LPB_OK;
}

static int lpb_win_timeout_left(struct lpb_impl *im)
{
        if (!im->timeout_ms)
                return -1;
        uint64_t elapsed = GetTickCount64() - im->start_ms;
        if (elapsed >= im->timeout_ms)
                return 0;
        return (int)(im->timeout_ms - elapsed);
}

typedef struct {
        lpb_t *box;
        HANDLE stop;
        HANDLE thread;
        DWORD timeout;
        volatile LONG fired;
} lpb_win_io_watch;

static DWORD WINAPI lpb_win_io_watch_thread(LPVOID p)
{
        lpb_win_io_watch *watch = (lpb_win_io_watch *)p;
        if (WaitForSingleObject(watch->stop, watch->timeout) == WAIT_TIMEOUT) {
                InterlockedExchange((volatile LONG *)&watch->fired, 1);
                (void)lpb_kill(watch->box);
        }
        return 0;
}

static int lpb_win_io_watch_begin(lpb_t *box, lpb_win_io_watch *watch,
                                  int timeout_ms)
{
        memset(watch, 0, sizeof(*watch));
        if (timeout_ms < 0)
                return 0;
        watch->box = box;
        watch->timeout = (DWORD)timeout_ms;
        watch->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!watch->stop)
                return -1;
        watch->thread = CreateThread(NULL, 0, lpb_win_io_watch_thread, watch,
                                     0, NULL);
        if (!watch->thread) {
                CloseHandle(watch->stop);
                watch->stop = NULL;
                return -1;
        }
        return 0;
}

static void lpb_win_io_watch_end(lpb_win_io_watch *watch)
{
        if (!watch->stop)
                return;
        SetEvent(watch->stop);
        WaitForSingleObject(watch->thread, INFINITE);
        CloseHandle(watch->thread);
        CloseHandle(watch->stop);
        watch->stop = NULL;
        watch->thread = NULL;
}

lpb_ssize_t lpb_read(lpb_t *box, lpb_stream_t stream, void *buf, size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        HANDLE h = stream == LPB_STDOUT ? im->stdout_r :
                  stream == LPB_STDERR ? im->stderr_r : NULL;
        if (!h) {
                errno = EBADF;
                return -1;
        }
        size_t used = stream == LPB_STDOUT ? im->stdout_bytes : im->stderr_bytes;
        size_t cap = stream == LPB_STDOUT ? im->max_stdout : im->max_stderr;
        size_t want_size = len;
        if (cap) {
                if (used >= cap)
                        want_size = 0;
                else if (cap - used < want_size)
                        want_size = cap - used;
        }
        if (im->max_output) {
                if (im->output_bytes >= im->max_output)
                        want_size = 0;
                else if (im->max_output - im->output_bytes < want_size)
                        want_size = im->max_output - im->output_bytes;
        }
        if (want_size == 0 && len != 0) {
                box->output_limit = true;
                (void)lpb_kill(box);
                errno = EFBIG;
                return -1;
        }
        DWORD want = want_size > 0xffffffffu ? 0xffffffffu : (DWORD)want_size;
        int left = lpb_win_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                box->timed_out = true;
                (void)lpb_kill(box);
                errno = ETIMEDOUT;
                return -1;
        }
        lpb_win_io_watch watch;
        if (lpb_win_io_watch_begin(box, &watch, left) < 0) {
                errno = EINVAL;
                return -1;
        }
        DWORD got = 0;
        BOOL ok = ReadFile(h, buf, want, &got, NULL);
        lpb_win_io_watch_end(&watch);
        if (watch.fired) {
                box->timed_out = true;
                errno = ETIMEDOUT;
                return -1;
        }
        if (!ok) {
                DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED ||
                    err == ERROR_NO_DATA)
                        return 0;
                errno = lpb_win_errno(err);
                return -1;
        }
        if (got > 0) {
                if (stream == LPB_STDOUT)
                        im->stdout_bytes += got;
                else
                        im->stderr_bytes += got;
                im->output_bytes += got;
                if ((cap && (stream == LPB_STDOUT ? im->stdout_bytes :
                             im->stderr_bytes) >= cap) ||
                    (im->max_output && im->output_bytes >= im->max_output)) {
                        box->output_limit = true;
                        (void)lpb_kill(box);
                }
        }
        return (lpb_ssize_t)got;
}

static void lpb_win_pipe_ready(HANDLE pipe, bool *ready)
{
        if (!pipe || !ready)
                return;
        DWORD available = 0;
        if (PeekNamedPipe(pipe, NULL, 0, NULL, &available, NULL)) {
                if (available > 0)
                        *ready = true;
                return;
        }
        DWORD err = GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED ||
            err == ERROR_NO_DATA)
                *ready = true;
}

lpb_err_t lpb_wait_io(lpb_t *box, int timeout_ms, bool *stdout_ready,
                      bool *stderr_ready)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        if (stdout_ready)
                *stdout_ready = false;
        if (stderr_ready)
                *stderr_ready = false;

        HANDLE handles[2];
        bool *ready[2];
        DWORD n = 0;
        if (im->stdout_r) {
                handles[n] = im->stdout_r;
                ready[n] = stdout_ready;
                n++;
        }
        if (im->stderr_r) {
                handles[n] = im->stderr_r;
                ready[n] = stderr_ready;
                n++;
        }
        if (n == 0)
                return LPB_OK;

        int left = lpb_win_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                box->timed_out = true;
                (void)lpb_kill(box);
                return LPB_ERR_TIMEOUT;
        }
        if (im->timeout_ms && (timeout_ms < 0 || timeout_ms > left))
                timeout_ms = left;
        DWORD wait = WaitForMultipleObjects(n, handles, FALSE,
                timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms);
        if (wait == WAIT_FAILED) {
                box->os_error = (int)GetLastError();
                return LPB_ERR_SYSTEM;
        }
        if (wait == WAIT_TIMEOUT) {
                if (im->timeout_ms && lpb_win_timeout_left(im) == 0) {
                        box->timed_out = true;
                        (void)lpb_kill(box);
                        return LPB_ERR_TIMEOUT;
                }
                return LPB_OK;
        }
        DWORD idx = wait - WAIT_OBJECT_0;
        if (idx < n && ready[idx])
                *ready[idx] = true;

        lpb_win_pipe_ready(im->stdout_r, stdout_ready);
        lpb_win_pipe_ready(im->stderr_r, stderr_ready);
        return LPB_OK;
}

lpb_ssize_t lpb_write(lpb_t *box, lpb_stream_t stream, const void *buf,
                      size_t len)
{
        if (!box || !box->_impl || (!buf && len)) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        HANDLE h = stream == LPB_STDIN ? im->stdin_w : NULL;
        if (!h) {
                errno = EBADF;
                return -1;
        }
        int left = lpb_win_timeout_left(im);
        if (im->timeout_ms && left == 0) {
                box->timed_out = true;
                (void)lpb_kill(box);
                errno = ETIMEDOUT;
                return -1;
        }
        lpb_win_io_watch watch;
        if (lpb_win_io_watch_begin(box, &watch, left) < 0) {
                errno = EINVAL;
                return -1;
        }
        size_t off = 0;
        int failed = 0;
        while (off < len) {
                size_t chunk = len - off;
                if (chunk > 4096)
                        chunk = 4096;
                DWORD wrote = 0;
                if (!WriteFile(h, (const char *)buf + off, (DWORD)chunk,
                               &wrote, NULL)) {
                        if (watch.fired) {
                                box->timed_out = true;
                                errno = ETIMEDOUT;
                                failed = 1;
                                break;
                        }
                        DWORD err = GetLastError();
                        if (err == ERROR_BROKEN_PIPE ||
                            err == ERROR_PIPE_NOT_CONNECTED ||
                            err == ERROR_NO_DATA)
                                errno = EPIPE;
                        else
                                errno = lpb_win_errno(err);
                        failed = 1;
                        break;
                }
                if (wrote == 0)
                        break;
                off += wrote;
        }
        lpb_win_io_watch_end(&watch);
        if (watch.fired) {
                box->timed_out = true;
                errno = ETIMEDOUT;
                return -1;
        }
        return failed ? -1 : (lpb_ssize_t)off;
}

lpb_err_t lpb_close(lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl)
                return LPB_ERR_INVALID_ARG;
        struct lpb_impl *im = box->_impl;
        HANDLE *h = stream == LPB_STDIN ? &im->stdin_w :
                    stream == LPB_STDOUT ? &im->stdout_r :
                    stream == LPB_STDERR ? &im->stderr_r : NULL;
        if (!h)
                return LPB_ERR_INVALID_ARG;
        lpb_win_close(h);
        return LPB_OK;
}

lpb_err_t lpb_close_stdin(lpb_t *box)
{
        return lpb_close(box, LPB_STDIN);
}

intptr_t lpb_fd(const lpb_t *box, lpb_stream_t stream)
{
        (void)box;
        (void)stream;
        errno = ENOTSUP;
        return -1;
}

intptr_t lpb_native_handle(const lpb_t *box, lpb_stream_t stream)
{
        if (!box || !box->_impl) {
                errno = EINVAL;
                return -1;
        }
        struct lpb_impl *im = box->_impl;
        HANDLE h = stream == LPB_STDIN ? im->stdin_w :
                   stream == LPB_STDOUT ? im->stdout_r :
                   stream == LPB_STDERR ? im->stderr_r : NULL;
        if (!h) {
                errno = EBADF;
                return -1;
        }
        return (intptr_t)h;
}

void lpb_destroy(lpb_t *box)
{
        if (!box)
                return;
        struct lpb_impl *im = box->_impl;
        if (im) {
                lpb_win_destroy_impl(im);
        }
        memset(box, 0, sizeof(*box));
        box->exit_code = -1;
}

#else

lpb_err_t lpb_spawn(lpb_t *box, const lpb_config_t *cfg)
{
        (void)cfg;
        if (box) {
                memset(box, 0, sizeof(*box));
                box->exit_code = -1;
                box->os_error = ENOSYS;
        }
        return LPB_ERR_SYSTEM;
}

lpb_err_t lpb_wait(lpb_t *box)
{
        (void)box;
        errno = ENOSYS;
        return LPB_ERR_SYSTEM;
}

lpb_err_t lpb_kill(lpb_t *box)
{
        (void)box;
        errno = ENOSYS;
        return LPB_ERR_SYSTEM;
}

lpb_ssize_t lpb_read(lpb_t *box, lpb_stream_t stream, void *buf, size_t len)
{
        (void)box;
        (void)stream;
        (void)buf;
        (void)len;
        errno = ENOSYS;
        return -1;
}

lpb_ssize_t lpb_write(lpb_t *box, lpb_stream_t stream, const void *buf, size_t len)
{
        (void)box;
        (void)stream;
        (void)buf;
        (void)len;
        errno = ENOSYS;
        return -1;
}

lpb_err_t lpb_close(lpb_t *box, lpb_stream_t stream)
{
        (void)box;
        (void)stream;
        errno = ENOSYS;
        return LPB_ERR_SYSTEM;
}

lpb_err_t lpb_close_stdin(lpb_t *box)
{
        (void)box;
        errno = ENOSYS;
        return LPB_ERR_SYSTEM;
}

intptr_t lpb_fd(const lpb_t *box, lpb_stream_t stream)
{
        (void)box;
        (void)stream;
        errno = ENOSYS;
        return -1;
}

intptr_t lpb_native_handle(const lpb_t *box, lpb_stream_t stream)
{
        (void)box;
        (void)stream;
        errno = ENOSYS;
        return -1;
}

lpb_err_t lpb_wait_io(lpb_t *box, int timeout_ms, bool *stdout_ready,
                      bool *stderr_ready)
{
        (void)box;
        (void)timeout_ms;
        if (stdout_ready)
                *stdout_ready = false;
        if (stderr_ready)
                *stderr_ready = false;
        errno = ENOSYS;
        return LPB_ERR_SYSTEM;
}

void lpb_destroy(lpb_t *box)
{
        if (box) {
                memset(box, 0, sizeof(*box));
                box->exit_code = -1;
        }
}

#endif

lpb_err_t lpb_executable_path(char *buf, size_t cap)
{
        if (!buf || cap == 0) {
                errno = EINVAL;
                return LPB_ERR_INVALID_ARG;
        }
#if defined(__linux__)
        char tmp[PATH_MAX];
        ssize_t n = readlink("/proc/self/exe", tmp, sizeof(tmp) - 1);
        if (n < 0)
                return LPB_ERR_SYSTEM;
        if ((size_t)n >= sizeof(tmp) - 1) {
                errno = ENAMETOOLONG;
                return LPB_ERR_INVALID_ARG;
        }
        tmp[n] = '\0';
        size_t len = (size_t)n;
        if (len + 1 > cap) {
                errno = ENAMETOOLONG;
                return LPB_ERR_INVALID_ARG;
        }
        memcpy(buf, tmp, len + 1);
        return LPB_OK;
#elif defined(__APPLE__)
        char tmp[PATH_MAX];
        uint32_t size = (uint32_t)sizeof(tmp);
        if (_NSGetExecutablePath(tmp, &size) != 0) {
                errno = (size > sizeof(tmp)) ? ENAMETOOLONG : EIO;
                return (size > sizeof(tmp)) ?
                        LPB_ERR_INVALID_ARG : LPB_ERR_SYSTEM;
        }
        char resolved[PATH_MAX];
        const char *path = realpath(tmp, resolved) ? resolved : tmp;
        size_t len = strlen(path);
        if (len + 1 > cap) {
                errno = ENAMETOOLONG;
                return LPB_ERR_INVALID_ARG;
        }
        memcpy(buf, path, len + 1);
        return LPB_OK;
#elif defined(_WIN32)
        DWORD size = 256;
        wchar_t *wide = NULL;
        for (;;) {
                wchar_t *next = (wchar_t *)realloc(wide,
                                                   (size_t)size * sizeof(wchar_t));
                if (!next) {
                        free(wide);
                        errno = ENOMEM;
                        return LPB_ERR_SYSTEM;
                }
                wide = next;
                DWORD n = GetModuleFileNameW(NULL, wide, size);
                if (n == 0) {
                        free(wide);
                        errno = EIO;
                        return LPB_ERR_SYSTEM;
                }
                if (n < size - 1) {
                        wide[n] = L'\0';
                        break;
                }
                if (size > (1u << 20)) {
                        free(wide);
                        errno = ENAMETOOLONG;
                        return LPB_ERR_INVALID_ARG;
                }
                size *= 2;
        }
        int n = WideCharToMultiByte(CP_UTF8, 0, wide, -1, buf, (int)cap,
                                    NULL, NULL);
        free(wide);
        if (n <= 0) {
                errno = ENAMETOOLONG;
                return LPB_ERR_INVALID_ARG;
        }
        return LPB_OK;
#else
        (void)buf;
        (void)cap;
        errno = ENOTSUP;
        return LPB_ERR_SANDBOX_SETUP;
#endif
}

void lpb_caps(lpb_caps_t *caps)
{
        if (!caps)
                return;
        memset(caps, 0, sizeof(*caps));
#if defined(__linux__)
        int abi = lpb_ll_abi();
        caps->landlock_abi = abi > 0 ? (uint32_t)abi : 0;
        caps->have_netns = true;
        caps->have_landlock_net = abi >= 4;
        caps->have_landlock_scope = abi >= 6;
        caps->have_seccomp_notify = false;
#elif defined(__APPLE__)
        caps->have_kqueue_track = true;
#elif defined(_WIN32)
        caps->have_acl_journal = true;
#endif
}

#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <strings.h>

#ifndef SEQMGR_HOST_TEST
#include <sys/sysctl.h>
#endif
#include <sys/time.h>
#include <sys/types.h>
#ifndef SEQMGR_HOST_TEST
#include <sys/user.h>
#endif
#include <time.h>
#include <unistd.h>

#ifdef SEQMGR_HOST_TEST
#include "../tests/platform.h"
#else
#include <ps5/kernel.h>
#include <ps5/klog.h>
#endif

#include "icon_data.h"
#include "web_ui.h"

#define LISTEN_PORT 8787
#define ELFLDR_PORT 9021
#ifndef DATA_DIR
#define DATA_DIR "/data/seqmgr"
#define PLDMGR_DIR "/data/pldmgr"
#endif
#define SEQ_FILE DATA_DIR "/sequences.txt"
#define RULES_FILE DATA_DIR "/rules.txt"
#define BOOT_FILE DATA_DIR "/boot_loaded.txt"
#define LOG_FILE DATA_DIR "/seqmgr.log"
#define PLDMGR_PAYLOADS PLDMGR_DIR "/payloads"

#define MAX_PAYLOADS 128
#define MAX_STEPS 16
#define MAX_SEQS 24
#define MAX_BOOT_LOADED 64
#define MAX_RULES 32
#define MAX_RULE_KEYS 12

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);
int sceKernelLoadStartModule(const char *, size_t, const void *, uint32_t, void *, int *);
int sceUserServiceGetForegroundUser(int *user);
int sceSystemServiceLaunchApp(const char *title_id, const char **argv, void *param);

typedef struct {
    char slot[128];
    char name[96];
    char version[48];
    char filename[128];
    char hooks[64];
    char icon_key[72];
    char elf_path[256];
    int loaded, attempted;
    struct stat file;
} PayloadInfo;

typedef struct {
    int is_req; /* 0 = mutex group, 1 = req (keys[0] requires keys[1]) */
    char name[64];
    char keys[MAX_RULE_KEYS][48];
    int key_count;
} ConflictRule;

typedef struct {
    char slot[128];
    int delay_ms;
} SeqStep;

typedef struct {
    char id[48];
    char name[96];
    SeqStep steps[MAX_STEPS];
    int step_count;
} Sequence;

static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static bool config_ok = true, boot_ok = true;
static unsigned revision = 1;
static char csrf_token[33];
/* Only the serial HTTP dispatcher mutates configuration or the hook cache.
 * The worker owns a private catalog and uses immutable rules while busy.
 * state_lock protects the shared boot ledger. run_status_lock owns the run lifecycle. */
static bool valid_id(const char *s) {
    return *s && strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == strlen(s);
}
static bool valid_tid(const char *s) {
    return strlen(s) == 9 && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 9 &&
           strncmp(s, "SEQM", 4) && strncmp(s, "NPXS", 4);
}
static bool number(const char *s, int min, int max, int *v) {
    if (!s || !*s || strspn(s, "0123456789") != strlen(s))
        return false;
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || *end || n < min || n > max)
        return false;
    *v = (int)n;
    return true;
}
typedef struct {
    char *data;
    size_t cap, len;
    bool bad;
} Writer;
static void append(Writer *w, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void append(Writer *w, const char *fmt, ...) {
    if (w->bad || w->len >= w->cap) {
        w->bad = true;
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(w->data + w->len, w->cap - w->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= w->cap - w->len) {
        w->bad = true;
        return;
    }
    w->len += (size_t)n;
}
static bool printable(const char *s) {
    for (; *s; s++)
        if ((unsigned char)*s < 32 || *s == 127)
            return false;
    return true;
}
static bool record_line(char *line, size_t cap, FILE *f) {
    size_t n = strlen(line);
    if (!n || (line[n - 1] != '\n' && (!feof(f) || n == cap - 1)))
        return false;
    while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        line[--n] = 0;
    return printable(line);
}

static Sequence sequences[MAX_SEQS];
static int sequence_count = 0;

static ConflictRule rules[MAX_RULES];
static int rule_count = 0;

static char boot_loaded[MAX_BOOT_LOADED][128];
static int boot_loaded_count = 0;
static long long current_boot_id = 0;

/* ── Logging & Notifications ───────────────────────────────────────────── */

static void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void log_msg(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    klog_printf("[SeqMgr] %s\n", msg);

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    struct stat st;
    if (stat(LOG_FILE, &st) == 0 && st.st_size > 512 * 1024)
        rename(LOG_FILE, LOG_FILE ".previous");
    FILE *f = fopen(LOG_FILE, "a");
    if (f) {
        fprintf(f, "[%s] %s\n", ts, msg);
        fclose(f);
    }
}

static void send_notify(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void send_notify(const char *fmt, ...) {
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    log_msg("NOTIFY: %s", msg);
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    strncpy(req.message, msg, sizeof(req.message) - 1);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* ── Helpers ───────────────────────────────────────────────────────────── */

static int ensure_dir(const char *path) {
    struct stat st;
    if (mkdir(path, 0755) == 0)
        return 0;
    return errno == EEXIST && !lstat(path, &st) && S_ISDIR(st.st_mode) ? 0 : -1;
}
static int write_file_atomic(const char *path, const void *data, size_t len) {
    char tmp[384];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return -1;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return -1;
    const uint8_t *p = data;
    bool ok = true;
    while (len) {
        ssize_t wr = write(fd, p, len);
        if (wr < 0 && errno == EINTR)
            continue;
        if (wr <= 0) {
            ok = false;
            break;
        }
        p += wr;
        len -= (size_t)wr;
    }
    if (ok && !strncmp(path, "/user/app/", 10) && fchmod(fd, 0644) < 0)
        ok = false;
    if (ok && fsync(fd) < 0)
        ok = false;
    if (close(fd) < 0)
        ok = false;
    if (!ok || rename(tmp, path) < 0) {
        unlink(tmp);
        return -1;
    }
    char *slash = strrchr(tmp, '/');
    if (slash) {
        *slash = 0;
        int dir = open(tmp, O_RDONLY);
        if (dir >= 0) {
            (void)fsync(dir);
            close(dir);
        }
    }
    return 0;
}
static int save_writer(Writer *w, const char *path) {
    int ret = w->bad ? -1 : write_file_atomic(path, w->data, w->len);
    free(w->data);
    return ret;
}
static Writer writer(size_t size) {
    char *p = calloc(1, size);
    return (Writer){p, size, 0, !p};
}

static void str_lower(char *dst, size_t sz, const char *src) {
    size_t i = 0;
    for (; src[i] && i + 1 < sz; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

static long long get_boot_id(void) {
    struct timeval tv;
    size_t len = sizeof(tv);
    memset(&tv, 0, sizeof(tv));
    if (sysctlbyname("kern.boottime", &tv, &len, NULL, 0) == 0 && tv.tv_sec > 0) {
        return (long long)tv.tv_sec;
    }
    return 0;
}

static int tcp_probe(const char *ip, int port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 || fd >= FD_SETSIZE) {
        close(fd);
        return 0;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int up = 0;
    if (rc == 0) {
        up = 1;
    } else if (errno == EINPROGRESS) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        if (select(fd + 1, NULL, &wfds, NULL, &tv) > 0) {
            int err = 0;
            socklen_t elen = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
                up = 1;
        }
    }
    close(fd);
    return up;
}

/* ── AppInstUtil Shortcut Installer ────────────────────────────────────── */

static struct {
    int (*exists)(const char *, uint8_t *);
    int (*install_all)(void *);
    int (*uninstall)(const char *);
} appinst;

static int foreground_user(int *user) {
    *user = -1;
    if (sceUserServiceGetForegroundUser(user) == 0 && *user > 0)
        return 0;
    int h = sceKernelLoadStartModule("/system/common/lib/libSceUserService.sprx", 0, NULL, 0, NULL, NULL);
    if (h < 0)
        return -1;
    int (*init)(void *) = (void *)kernel_dynlib_resolve(-1, (uint32_t)h, "j3YMu1MVNNo");
    uint32_t priority = 0x100;
    if (!init || init(&priority) < 0)
        return -1;
    return sceUserServiceGetForegroundUser(user) == 0 && *user > 0 ? 0 : -1;
}
static int appinst_open(void) {
    static int state = 1;
    if (state != 1)
        return state;
    static const char *libs[] = {"libSceIpmi.sprx",          "libSceSsl.sprx",    "libSceHttp2.sprx",
                                 "libSceSystemService.sprx", "libSceNetCtl.sprx", "libSceUserService.sprx",
                                 "libSceAppInstUtil.sprx"};
    uint32_t h[7];
    for (int i = 0; i < 7; i++) {
        char path[96];
        snprintf(path, sizeof(path), "/system/common/lib/%s", libs[i]);
        int handle = sceKernelLoadStartModule(path, 0, 0, 0, 0, 0);
        if (handle < 0)
            return state = -1;
        h[i] = (uint32_t)handle;
    }

    int (*netctl_init)(void) = (void *)kernel_dynlib_resolve(-1, h[4], "gky0+oaNM4k");
    int (*init)(void) = (void *)kernel_dynlib_resolve(-1, h[6], "540lotO7oHE");
    appinst.exists = (void *)kernel_dynlib_resolve(-1, h[6], "kUT4RpxclMQ");
    appinst.install_all = (void *)kernel_dynlib_resolve(-1, h[6], "+scQA5stvjs");
    appinst.uninstall = (void *)kernel_dynlib_resolve(-1, h[6], "B7N5N4H8q2Y"); /* optional */
    if (!netctl_init || !init || !appinst.exists || !appinst.install_all) {
        return state = -2;
    }
    int user;
    int urc = foreground_user(&user), nrc = netctl_init();
    if (urc < 0 || nrc < 0) {
        log_msg("Tile service init unavailable (%d, %d)", urc, nrc);
        return state = -3;
    }
    return state = init() == 0 ? 0 : -4;
}

/* ── Process Scan & Safeguards ─────────────────────────────────────────── */

typedef struct {
    int pid;
    long long pages;
    char name[64];
} Proc;
typedef struct {
    int count;
    Proc items[512];
} Snapshot;
#ifndef SEQMGR_HOST_TEST
_Static_assert(sizeof(struct kinfo_proc) == KINFO_PROC_SIZE, "SDK process layout mismatch");
#endif
static bool parse_snapshot(Snapshot *s, const unsigned char *buf, size_t size) {
    s->count = 0;
    const size_t min_sz = offsetof(struct kinfo_proc, ki_comm) + sizeof(((struct kinfo_proc *)0)->ki_comm);
    while (size >= min_sz) {
        int rec_sz = 0;
        memcpy(&rec_sz, buf, sizeof rec_sz);
        if (rec_sz < (int)min_sz || (size_t)rec_sz > size || s->count >= 512)
            return false;
        struct kinfo_proc k;
        memset(&k, 0, sizeof k);
        memcpy(&k, buf, (size_t)rec_sz < sizeof k ? (size_t)rec_sz : sizeof k);
        if (!memchr(k.ki_comm, 0, sizeof k.ki_comm))
            return false;
        Proc *p = &s->items[s->count++];
        p->pid = k.ki_pid;
        p->pages = k.ki_rssize;
        snprintf(p->name, sizeof p->name, "%s", k.ki_comm);
        size -= (size_t)rec_sz;
        buf += (size_t)rec_sz;
    }
    return s->count > 0;
}
static Snapshot *snapshot(void) {
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    for (int i = 0; i < 3; i++) {
        size_t n = 0;
        if (sysctl(mib, 4, NULL, &n, NULL, 0) || !n || n > 4 * 1024 * 1024)
            return NULL;
        size_t cap = n + n / 4 + 4096;
        n = cap;
        unsigned char *buf = malloc(n);
        if (!buf)
            return NULL;
        if (sysctl(mib, 4, buf, &n, NULL, 0)) {
            int err = errno;
            free(buf);
            if (err == ENOMEM)
                continue;
            return NULL;
        }
        Snapshot *s = malloc(sizeof *s);
        bool ok = s && n <= cap && parse_snapshot(s, buf, n);
        free(buf);
        if (ok)
            return s;
        free(s);
        return NULL;
    }
    return NULL;
}
/* Don't pass an unverified output structure to sceKernelGetAppInfo.
   A possible title is enough to block. Never signal a process. */
static const char *game_block(const Snapshot *s) {
    if (!s || !s->count)
        return "Unknown process layout or incomplete scan";
    for (int i = 0; i < s->count; i++) {
        const char *n = s->items[i].name;
        if ((valid_tid(n) && strspn(n + 4, "0123456789") == 5) || !strncasecmp(n, "eboot", 5) ||
            !strncmp(n, "PPSA", 4) || !strncmp(n, "CUSA", 4) || !strncmp(n, "FAKE", 4) ||
            !strncmp(n, "PPSH", 4))
            return n;
    }
    return "";
}
static void identity(char out[128], const char *slot) {
    const char *p = strchr(slot, '/');
    str_lower(out, 128, p ? p + 1 : slot);
    char *at = strchr(out, '@');
    if (at)
        *at = 0;
    size_t n = strlen(out);
    if (n > 4 && !strcmp(out + n - 4, ".elf"))
        out[n - 4] = 0;
    for (char *c = out; *c; c++)
        if (*c == '_')
            *c = '-';
}
static bool same_payload(const char *a, const char *b) {
    char x[128], y[128];
    identity(x, a);
    identity(y, b);
    return *x && *y && !strcmp(x, y);
}
static void load_boot_state(void) {
    boot_loaded_count = 0;
    current_boot_id = get_boot_id();
    boot_ok = current_boot_id != 0;
    if (!boot_ok)
        return;
    FILE *f = fopen(BOOT_FILE, "r");
    if (!f) {
        boot_ok = errno == ENOENT;
        return;
    }
    char line[192];
    long long saved = 0;
    char extra;
    if (!fgets(line, sizeof line, f) || !record_line(line, sizeof line, f) ||
        sscanf(line, "boottime=%lld%c", &saved, &extra) != 1)
        boot_ok = false;
    if (saved == current_boot_id)
        while (fgets(line, sizeof line, f)) {
            if (!record_line(line, sizeof line, f) || !*line || strlen(line) >= 128 ||
                boot_loaded_count >= MAX_BOOT_LOADED) {
                boot_ok = false;
                break;
            }
            strcpy(boot_loaded[boot_loaded_count++], line);
        }
    if (ferror(f))
        boot_ok = false;
    fclose(f);
}
static bool boot_contains_locked(const char *slot) {
    for (int i = 0; i < boot_loaded_count; i++)
        if (same_payload(boot_loaded[i], slot))
            return true;
    return false;
}
static bool in_boot_loaded(const char *slot) {
    pthread_mutex_lock(&state_lock);
    bool hit = boot_contains_locked(slot);
    pthread_mutex_unlock(&state_lock);
    return hit;
}
/* Reserve BEFORE transfer. Uncertain attempts block retries, never prove readiness. */
static int reserve_attempt(const char *slot) {
    Writer w = writer(64 + MAX_BOOT_LOADED * 128);
    pthread_mutex_lock(&state_lock);
    if (!boot_ok || boot_loaded_count == MAX_BOOT_LOADED || boot_contains_locked(slot)) {
        pthread_mutex_unlock(&state_lock);
        free(w.data);
        return -1;
    }
    strcpy(boot_loaded[boot_loaded_count++], slot);
    append(&w, "boottime=%lld\n", current_boot_id);
    for (int i = 0; i < boot_loaded_count; i++)
        append(&w, "%s\n", boot_loaded[i]);
    pthread_mutex_unlock(&state_lock);
    if (!save_writer(&w, BOOT_FILE))
        return 0;
    pthread_mutex_lock(&state_lock);
    boot_loaded_count--;
    boot_ok = false;
    pthread_mutex_unlock(&state_lock);
    return -1;
}

static int is_payload_active(const char *slot, const char *filename, const Snapshot *snap) {
    if (!snap)
        return 0;

    char low[258];
    snprintf(low, sizeof(low), "%s %s", slot, filename);
    str_lower(low, sizeof(low), low);

    /* Open ports alone do not identify a service. */

    /* Process name checks */
    static const struct {
        const char *key;
        const char *proc;
    } proc_map[] = {
        {"neoenabler", "neo-manager"},  {"shadowmount", "ShadowMount"}, {"kraken", "kraken"},
        {"kstuff", "kstuff"},           {"ftpsrv", "ftpsrv"},           {"nanodns", "nanoDNS"},
        {"elfldr", "elfldr"},           {"ps5upload", "ps5upload"},     {"vicetuner", "ViceTuner"},
        {"cheatrunner", "CheatRunner"}, {"nexhen", "nexHEN"},           {"ps5-guard", "ps5-guard"},
        {"lpz", "lpz_framegen"},        {"klogsrv", "klogsrv"},         {"prosperomgr", "ProsperoMgr"},
        {"orbit-store", "orbit_store"}, {"seqmgr", "seqmgr"},
    };
    for (size_t m = 0; m < sizeof(proc_map) / sizeof(proc_map[0]); m++) {
        if (strstr(low, proc_map[m].key)) {
            char p_low[64];
            str_lower(p_low, sizeof(p_low), proc_map[m].proc);
            for (int i = 0; i < snap->count; i++) {
                char c_low[64];
                str_lower(c_low, sizeof c_low, snap->items[i].name);
                if (strstr(c_low, p_low))
                    return 1;
            }
        }
    }
    char wanted[128];
    identity(wanted, slot);
    for (int i = 0; i < snap->count; i++)
        if (same_payload(wanted, snap->items[i].name) || same_payload(filename, snap->items[i].name))
            return 1;
    return 0;
}

/* Hook hints from the first 2 MiB. A missing hint does not prove compatibility. */

/* Main-thread-only cache. Workers use a private catalog copy. */
typedef struct {
    char path[256];
    struct timespec mtime;
    off_t size;
    ino_t ino;
    char hooks[64];
} HookCacheEntry;
static HookCacheEntry hook_cache[MAX_PAYLOADS];
static unsigned hook_cursor;

static int buf_contains(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || len < nlen)
        return 0;
    for (size_t i = 0; i <= len - nlen; i++) {
        if (buf[i] == (uint8_t)needle[0] && memcmp(buf + i, needle, nlen) == 0)
            return 1;
    }
    return 0;
}

static int scan_elf_hooks(const char *elf_path, const struct stat *st, char *out, size_t osz) {
    for (int i = 0; i < MAX_PAYLOADS; i++) {
        HookCacheEntry *h = &hook_cache[i];
        if (!strcmp(h->path, elf_path) && h->mtime.tv_sec == st->st_mtim.tv_sec &&
            h->mtime.tv_nsec == st->st_mtim.tv_nsec && h->size == st->st_size && h->ino == st->st_ino) {
            snprintf(out, osz, "%s", hook_cache[i].hooks);
            return 0;
        }
    }

    FILE *f = fopen(elf_path, "rb");
    if (!f)
        return -1;
    size_t cap = st->st_size > 2 * 1024 * 1024 ? 2 * 1024 * 1024 : (size_t)st->st_size;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t rd = fread(buf, 1, cap, f);
    fclose(f);
    if (rd != cap) {
        free(buf);
        return -1;
    }

    int fg = buf_contains(buf, rd, "sceVideoOutSubmitFlip") || buf_contains(buf, rd, "PPSA38500") ||
             buf_contains(buf, rd, "CSettingsManager");
    int mnt = buf_contains(buf, rd, "nmount") || buf_contains(buf, rd, "mount.lnk") ||
              buf_contains(buf, rd, "pfsmnt");
    int sc = buf_contains(buf, rd, "SceShellCore");
    int kern = buf_contains(buf, rd, "kstuff") || buf_contains(buf, rd, "kern_proc");
    free(buf);

    Writer tags = {out, osz, 0, false};
    if (fg)
        append(&tags, "fg");
    if (mnt)
        append(&tags, "%smount", tags.len ? "," : "");
    if (sc)
        append(&tags, "%sshellcore", tags.len ? "," : "");
    if (kern)
        append(&tags, "%skernel", tags.len ? "," : "");
    if (tags.bad)
        return -1;

    HookCacheEntry *h = &hook_cache[hook_cursor++ % MAX_PAYLOADS];
    strcpy(h->path, elf_path);
    h->mtime = st->st_mtim;
    h->size = st->st_size;
    h->ino = st->st_ino;
    strcpy(h->hooks, out);
    return 0;
}

/* ── Payload Manager Discovery ─────────────────────────────────────────── */

static void lookup_repo_meta(const char *slot, char *name_out, size_t nsz, char *ver_out, size_t vsz,
                             char *ikey_out, size_t iksz) {
    name_out[0] = '\0';
    ver_out[0] = '\0';
    if (ikey_out && iksz)
        ikey_out[0] = '\0';
    if (strncmp(slot, "repo/", 5) != 0)
        return;
    const char *at = strrchr(slot, '@');
    if (!at || strlen(at + 1) < 4)
        return;
    char id[64];
    size_t idlen = (size_t)(at - (slot + 5));
    if (idlen >= sizeof(id))
        idlen = sizeof(id) - 1;
    memcpy(id, slot + 5, idlen);
    id[idlen] = '\0';

    char cache_path[256];
    snprintf(cache_path, sizeof(cache_path), "%s/repo_cache_%s.json", PLDMGR_DIR, at + 1);
    FILE *f = fopen(cache_path, "rb");
    if (!f)
        return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 256 * 1024) {
        fclose(f);
        return;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    buf[rd] = '\0';
    fclose(f);

    char pat[80];
    snprintf(pat, sizeof(pat), "\"id\":\"%s\"", id);
    char *hit = strstr(buf, pat);
    if (!hit) {
        snprintf(pat, sizeof(pat), "\"id\": \"%s\"", id);
        hit = strstr(buf, pat);
    }
    if (hit) {
        char *nm = strstr(hit, "\"name\"");
        if (nm && nm - hit < 300) {
            char *q1 = strchr(nm + 6, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && (size_t)(q2 - q1 - 1) < nsz) {
                memcpy(name_out, q1 + 1, (size_t)(q2 - q1 - 1));
                name_out[q2 - q1 - 1] = '\0';
            }
        }
        char *vr = strstr(hit, "\"version\"");
        if (vr && vr - hit < 500) {
            char *q1 = strchr(vr + 9, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && (size_t)(q2 - q1 - 1) < vsz) {
                memcpy(ver_out, q1 + 1, (size_t)(q2 - q1 - 1));
                ver_out[q2 - q1 - 1] = '\0';
            }
        }
        if (ikey_out && iksz) {
            char *next_id = strstr(hit + 4, "\"id\"");
            char *ik = strstr(hit, "\"icon_key\"");
            if (ik && (!next_id || ik < next_id) && ik - hit < 8192) {
                char *q1 = strchr(ik + 10, '"');
                char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
                if (q1 && q2 && (size_t)(q2 - q1 - 1) < iksz) {
                    memcpy(ikey_out, q1 + 1, (size_t)(q2 - q1 - 1));
                    ikey_out[q2 - q1 - 1] = '\0';
                }
            }
        }
    }
    free(buf);
}

static bool valid_slot(const char *slot) {
    const char *p = !strncmp(slot, "repo/", 5) ? slot + 5 : !strncmp(slot, "local/", 6) ? slot + 6 : NULL;
    return p && *p && *p != '.' && *p != '@' && !strpbrk(p, "/\\,|\r\n") && printable(p) &&
           strlen(slot) < 128;
}
typedef struct {
    PayloadInfo p[MAX_PAYLOADS];
    int n;
    bool incomplete;
} Catalog;
static PayloadInfo *lookup(Catalog *cat, const char *slot) {
    for (int i = 0; i < cat->n; i++)
        if (!strcmp(cat->p[i].slot, slot))
            return &cat->p[i];
    return NULL;
}
static void scan_pldmgr_payloads(Catalog *cat, const Snapshot *snap) {
    memset(cat, 0, sizeof *cat);
    const char *roots[] = {"repo", "local"};
    for (int r = 0; r < 2; r++) {
        char root[256];
        snprintf(root, sizeof root, "%s/%s", PLDMGR_PAYLOADS, roots[r]);
        struct stat parent;
        if (lstat(root, &parent)) {
            if (errno != ENOENT)
                cat->incomplete = true;
            continue;
        }
        if (!S_ISDIR(parent.st_mode)) {
            cat->incomplete = true;
            continue;
        }
        DIR *d = opendir(root);
        if (!d) {
            if (errno != ENOENT)
                cat->incomplete = true;
            continue;
        }
        for (;;) {
            errno = 0;
            struct dirent *ent = readdir(d);
            if (!ent) {
                if (errno)
                    cat->incomplete = true;
                break;
            }
            if (ent->d_name[0] == '.')
                continue;
            PayloadInfo p = {0};
            char sub[256];
            struct stat st;
            if (snprintf(p.slot, sizeof p.slot, "%s/%s", roots[r], ent->d_name) >= (int)sizeof p.slot ||
                !valid_slot(p.slot) ||
                snprintf(sub, sizeof sub, "%s/%s", PLDMGR_PAYLOADS, p.slot) >= (int)sizeof sub ||
                lstat(sub, &st) || S_ISLNK(st.st_mode)) {
                log_msg("Catalog skipped %s/%s (invalid slot or symlink)", roots[r], ent->d_name);
                continue;
            }
            if (!S_ISDIR(st.st_mode))
                continue;
            DIR *sd = opendir(sub);
            if (!sd) {
                log_msg("Catalog skipped %s (opendir errno=%d)", p.slot, errno);
                continue;
            }
            int files = 0;
            for (;;) {
                errno = 0;
                struct dirent *fe = readdir(sd);
                if (!fe) {
                    if (errno)
                        log_msg("Catalog partial %s (readdir errno=%d)", p.slot, errno);
                    break;
                }
                size_t len = strlen(fe->d_name);
                if (len <= 4 || strcmp(fe->d_name + len - 4, ".elf"))
                    continue;
                if (++files > 1 || len >= sizeof p.filename || !printable(fe->d_name) ||
                    snprintf(p.elf_path, sizeof p.elf_path, "%s/%s", sub, fe->d_name) >=
                        (int)sizeof p.elf_path ||
                    lstat(p.elf_path, &p.file) || !S_ISREG(p.file.st_mode) || p.file.st_size < 64 ||
                    p.file.st_size > 128 * 1024 * 1024) {
                    log_msg("Catalog skipped %s (%s, files=%d)", p.slot, fe->d_name, files);
                    files = 2;
                    break;
                }
                strcpy(p.filename, fe->d_name);
            }
            closedir(sd);
            if (files != 1)
                continue;
            if (cat->n >= MAX_PAYLOADS) {
                cat->incomplete = true;
                continue;
            }
            if (scan_elf_hooks(p.elf_path, &p.file, p.hooks, sizeof p.hooks)) {
                log_msg("Catalog skipped %s (hook scan failed)", p.slot);
                continue;
            }
            lookup_repo_meta(p.slot, p.name, sizeof p.name, p.version, sizeof p.version, p.icon_key,
                             sizeof p.icon_key);
            if (!p.name[0])
                snprintf(p.name, sizeof p.name, "%s", ent->d_name);
            p.loaded = is_payload_active(p.slot, p.filename, snap);
            p.attempted = in_boot_loaded(p.slot);
            cat->p[cat->n++] = p;
        }
        closedir(d);
    }
}

/* ── Sequence Persistence ──────────────────────────────────────────────── */

static int save_sequences(void) {
    Writer w = writer(1 + MAX_SEQS * 2500);
    for (int i = 0; i < sequence_count; i++) {
        const Sequence *q = &sequences[i];
        append(&w, "seq|%s|%s|||", q->id, q->name);
        for (int j = 0; j < q->step_count; j++)
            append(&w, "%s%s@%d", j ? "," : "", q->steps[j].slot, q->steps[j].delay_ms);
        append(&w, "\n");
    }
    return save_writer(&w, SEQ_FILE);
}

static void seed_defaults(void) {
    sequence_count = 0;
    Sequence *q = &sequences[sequence_count++];
    memset(q, 0, sizeof(*q));
    snprintf(q->id, sizeof(q->id), "ps4-pro");
    snprintf(q->name, sizeof(q->name), "PS4 Pro Mode (NeoEnabler)");
    snprintf(q->steps[0].slot, sizeof(q->steps[0].slot), "repo/ps-patch-system@e8cce5d1");
    q->steps[0].delay_ms = 0;
    snprintf(q->steps[1].slot, sizeof(q->steps[1].slot), "!2000");
    q->steps[1].delay_ms = 0;
    snprintf(q->steps[2].slot, sizeof(q->steps[2].slot), "repo/neoenabler@e8cce5d1");
    q->steps[2].delay_ms = 0;
    q->step_count = 3;

    q = &sequences[sequence_count++];
    memset(q, 0, sizeof(*q));
    snprintf(q->id, sizeof(q->id), "kraken");
    snprintf(q->name, sizeof(q->name), "Kraken Mount");
    snprintf(q->steps[0].slot, sizeof(q->steps[0].slot), "repo/kraken-mount@9f36d9ff");
    q->steps[0].delay_ms = 1000;
    q->step_count = 1;

    q = &sequences[sequence_count++];
    memset(q, 0, sizeof(*q));
    snprintf(q->id, sizeof(q->id), "vicetuner");
    snprintf(q->name, sizeof(q->name), "ViceTuner (GTA)");
    snprintf(q->steps[0].slot, sizeof(q->steps[0].slot), "repo/vicetuner@9f36d9ff");
    q->steps[0].delay_ms = 1000;
    q->step_count = 1;

    if (save_sequences())
        config_ok = false;
}

static bool valid_slot_syntax(const char *s) {
    int ms;
    if (*s == '!')
        return number(s + 1, 100, 60000, &ms);
    if (!strncmp(s, "launch:", 7))
        return valid_tid(s + 7);
    return valid_slot(s);
}
static void load_sequences(void) {
    FILE *f = fopen(SEQ_FILE, "r");
    if (!f) {
        if (errno == ENOENT)
            seed_defaults();
        else
            config_ok = false;
        return;
    }
    sequence_count = 0;
    char line[2501];
    while (fgets(line, sizeof line, f)) {
        if (!record_line(line, sizeof line, f) || strncmp(line, "seq|", 4) || sequence_count >= MAX_SEQS)
            goto invalid;
        char *p = line + 4, *id = strsep(&p, "|"), *name = strsep(&p, "|");
        (void)strsep(&p, "|");
        if (!p || !valid_id(id) || strlen(id) >= 48 || !*name || strlen(name) >= 96)
            goto invalid;
        if (strchr(p, '|'))
            (void)strsep(&p, "|");
        for (int k = 0; k < sequence_count; k++)
            if (!strcmp(sequences[k].id, id))
                goto invalid;
        Sequence q = {0};
        strcpy(q.id, id);
        strcpy(q.name, name);
        while (*p) {
            char *slot = strsep(&p, ","), *at = strrchr(slot, '@');
            int ms;
            if (!at || (p && !*p) || q.step_count == MAX_STEPS)
                goto invalid;
            *at++ = 0;
            if (!valid_slot_syntax(slot) || strlen(slot) >= 128 || !number(at, 0, 60000, &ms))
                goto invalid;
            SeqStep *s = &q.steps[q.step_count++];
            strcpy(s->slot, slot);
            s->delay_ms = ms;
            if (!p)
                break;
        }
        sequences[sequence_count++] = q;
    }
    if (ferror(f))
        goto invalid;
    fclose(f);
    return;
invalid:
    config_ok = false;
    fclose(f);
    log_msg("Invalid sequence file. Edits and runs locked.");
}
static int save_rules(void) {
    Writer w = writer(1 + MAX_RULES * 650);
    for (int i = 0; i < rule_count; i++) {
        ConflictRule *r = &rules[i];
        append(&w, "%s|%s|", r->is_req ? "req" : "mutex", r->name);
        for (int k = 0; k < r->key_count; k++)
            append(&w, "%s%s", k ? "," : "", r->keys[k]);
        append(&w, "\n");
    }
    return save_writer(&w, RULES_FILE);
}

static void mandatory_rules(void) {
    rule_count = 0;
    rules[rule_count++] = (ConflictRule){0, "Mounters", {"shadowmount", "kraken"}, 2};
    rules[rule_count++] = (ConflictRule){0, "HEN / Kstuff", {"kstuff", "nexhen", "onionhen", "etahen"}, 4};
    rules[rule_count++] =
        (ConflictRule){0, "GTA / FrameGen", {"vicetuner", "ps5-mvfg", "lpz-framegen", "vicefx"}, 4};
    rules[rule_count++] = (ConflictRule){1, "NeoEnabler prereq", {"neoenabler", "ps-patch-system"}, 2};
}
#define BUILTINS 4
static bool rule_key(const char *key, const char *slot) {
    char id[128];
    identity(id, slot);
    if (!strcmp(key, "shadowmount") || !strcmp(key, "kraken") || !strcmp(key, "kstuff"))
        return strstr(id, key) != NULL;
    return !strcmp(id, key);
}
static bool member(const ConflictRule *r, const char *slot) {
    for (int i = 0; i < r->key_count; i++)
        if (rule_key(r->keys[i], slot))
            return true;
    return false;
}
static bool parse_keys(ConflictRule *r, char *s) {
    r->key_count = 0;
    while (s) {
        char *k = strsep(&s, ",");
        while (*k == ' ')
            k++;
        size_t n = strlen(k);
        while (n && k[n - 1] == ' ')
            k[--n] = 0;
        if (!n || n >= 48 || strpbrk(k, "|/@") || r->key_count == MAX_RULE_KEYS)
            return false;
        char id[128];
        identity(id, k);
        if (!*id)
            return false;
        for (int i = 0; i < r->key_count; i++)
            if (!strcmp(id, r->keys[i]))
                return false;
        strcpy(r->keys[r->key_count++], id);
    }
    return r->key_count >= 2 && (!r->is_req || r->key_count == 2);
}
static bool rules_ok(void) {
    for (int i = 0; i < rule_count; i++)
        if (rules[i].is_req) {
            const char *closure[MAX_RULES + 1] = {rules[i].keys[0]};
            int n = 1;
            for (int j = 0; j < n; j++)
                for (int k = 0; k < rule_count; k++) {
                    ConflictRule *r = &rules[k];
                    if (!r->is_req || !rule_key(r->keys[0], closure[j]))
                        continue;
                    if (!strcmp(closure[0], r->keys[1]))
                        return false;
                    int l = 0;
                    while (l < n && strcmp(closure[l], r->keys[1]))
                        l++;
                    if (l == n)
                        closure[n++] = r->keys[1];
                }
            for (int k = 0; k < rule_count; k++)
                if (!rules[k].is_req) {
                    int hits = 0;
                    for (int j = 0; j < n; j++)
                        if (member(&rules[k], closure[j]) && ++hits > 1)
                            return false;
                }
        }
    return true;
}
static void load_rules(void) {
    mandatory_rules();
    FILE *f = fopen(RULES_FILE, "r");
    if (!f) {
        if (errno != ENOENT || save_rules())
            config_ok = false;
        return;
    }
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        if (!record_line(line, sizeof line, f))
            goto bad;
        char *p = line, *kind = strsep(&p, "|"), *name = strsep(&p, "|");
        ConflictRule r = {0};
        if (!p || !*name || strlen(name) >= 64 || (strcmp(kind, "req") && strcmp(kind, "mutex")))
            goto bad;
        r.is_req = !strcmp(kind, "req");
        strcpy(r.name, name);
        if (!parse_keys(&r, p))
            goto bad;
        bool duplicate = false;
        for (int j = 0; j < BUILTINS; j++)
            if (!strcmp(rules[j].name, name) && rules[j].is_req == r.is_req) {
                duplicate = true;
                for (int k = 0; k < r.key_count; k++)
                    if (!member(&rules[j], r.keys[k]))
                        duplicate = false;
            }
        if (!duplicate) {
            if (rule_count == MAX_RULES)
                goto bad;
            rules[rule_count++] = r;
        }
    }
    if (ferror(f) || !rules_ok())
        goto bad;
    fclose(f);
    return;
bad:
    config_ok = false;
    fclose(f);
    log_msg("Rules invalid. Edits and runs locked.");
}

typedef struct {
    char tid[16];
    char name[96];
} GameInfo;

#define MAX_GAMES 128

static bool copy_json_str_after(const char *p, char *out, size_t cap) {
    if (!p || !cap)
        return false;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != ':')
        return false;
    p++;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != '"')
        return false;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1])
            p++;
        if (n + 1 >= cap)
            return false;
        out[n++] = *p++;
    }
    if (*p != '"' || n == 0)
        return false;
    out[n] = '\0';
    return true;
}

static bool extract_lang_title(const char *loc, const char *lang, char *out, size_t cap) {
    if (!loc || !lang || !*lang)
        return false;
    char key[40];
    snprintf(key, sizeof key, "\"%s\"", lang);
    const char *p = strstr(loc, key);
    if (!p)
        return false;
    p += strlen(key);
    while (*p && isspace((unsigned char)*p))
        p++;
    if (*p != ':')
        return false;
    const char *obj = strchr(p + 1, '{');
    const char *end = obj ? strchr(obj + 1, '}') : NULL;
    const char *tn = obj ? strstr(obj + 1, "\"titleName\"") : NULL;
    if (!tn || (end && tn > end))
        return false;
    return copy_json_str_after(tn + 11, out, cap);
}

static void extract_param_title(const char *buf, char *out, size_t cap) {
    const char *loc = strstr(buf, "\"localizedParameters\"");
    if (loc) {
        if (extract_lang_title(loc, "en-US", out, cap))
            return;
        if (extract_lang_title(loc, "en-GB", out, cap))
            return;
        const char *dl = strstr(loc, "\"defaultLanguage\"");
        char def_lang[32];
        if (dl && copy_json_str_after(dl + 17, def_lang, sizeof def_lang) &&
            extract_lang_title(loc, def_lang, out, cap))
            return;
    }
    const char *tn = strstr(buf, "\"titleName\"");
    if (tn)
        copy_json_str_after(tn + 11, out, cap);
}

static int scan_installed_games(GameInfo *out, int max_out) {
    int count = 0;
    const char *dirs[2] = {"/user/app", "/user/appmeta"};
    for (int di = 0; di < 2; di++) {
        DIR *d = opendir(dirs[di]);
        if (!d)
            continue;
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && count < max_out) {
            if (ent->d_name[0] == '.')
                continue;
            if (strncmp(ent->d_name, "SEQM", 4) == 0 || strncmp(ent->d_name, "NPXS", 4) == 0)
                continue;
            if (!valid_tid(ent->d_name))
                continue;
            int dup = 0;
            for (int j = 0; j < count; j++) {
                if (strcmp(out[j].tid, ent->d_name) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (dup)
                continue;
            char ppath[256];
            if (di == 0)
                snprintf(ppath, sizeof(ppath), "/user/app/%s/sce_sys/param.json", ent->d_name);
            else
                snprintf(ppath, sizeof(ppath), "/user/appmeta/%s/param.json", ent->d_name);
            FILE *f = fopen(ppath, "rb");
            if (!f)
                continue;
            char buf[8192];
            size_t rd = fread(buf, 1, sizeof(buf) - 1, f);
            fclose(f);
            buf[rd] = '\0';
            GameInfo *g = &out[count++];
            snprintf(g->tid, sizeof(g->tid), "%s", ent->d_name);
            snprintf(g->name, sizeof(g->name), "%s", ent->d_name);
            extract_param_title(buf, g->name, sizeof(g->name));
        }
        closedir(d);
    }
    return count;
}

typedef struct {
    uint32_t size, user, opt;
    uint64_t report;
    uint32_t flag;
} LaunchParam;
_Static_assert(sizeof(LaunchParam) == 32 && offsetof(LaunchParam, report) == 16, "launch parameter layout");
static int launch_game_tid(const char *tid) {
    if (!valid_tid(tid))
        return -1;
    LaunchParam param = {0};
    int user = -1;
    int rc = foreground_user(&user);
    if (rc == 0 && user > 0) {
        param.size = sizeof(param);
        param.user = (uint32_t)user;
        const char *argv[] = {NULL};
        rc = sceSystemServiceLaunchApp(tid, argv, &param);
    } else if (rc == 0) {
        rc = -1;
    }
    log_msg("Launch game %s (user=%d): rc=0x%08x", tid, user, (unsigned)rc);
    return rc;
}

static bool installed(const char *tid) {
    if (!valid_tid(tid))
        return false;
    GameInfo *g = calloc(MAX_GAMES, sizeof *g);
    if (!g)
        return false;
    int n = scan_installed_games(g, MAX_GAMES);
    bool hit = false;
    for (int j = 0; j < n; j++)
        if (!strcmp(g[j].tid, tid))
            hit = true;
    free(g);
    return hit;
}
static bool payload_step(const char *s) { return *s != '!' && strncmp(s, "launch:", 7); }
static bool hook_overlap(const PayloadInfo *, const PayloadInfo *);
static const char *validate_plan(const Sequence *q, Catalog *cat, bool run) {
    bool action = false;
    for (int i = 0; i < q->step_count; i++) {
        const SeqStep *s = &q->steps[i];
        const char *slot = s->slot;
        int ms;
        if (s->delay_ms < 0 || s->delay_ms > 60000)
            return "Delay out of range";
        if (*slot == '!') {
            if (!number(slot + 1, 100, 60000, &ms) || s->delay_ms)
                return "Delay must be 100–60000 ms";
            continue;
        }
        action = true;
        if (!strncmp(slot, "launch:", 7)) {
            if (i + 1 != q->step_count || s->delay_ms)
                return "Only one game may launch, as the final step";
            if (!valid_tid(slot + 7) || (cat && !installed(slot + 7)))
                return "Choose an installed game";
            continue;
        }
        if (!valid_slot(slot))
            return "Invalid payload identifier";
        PayloadInfo *p = cat ? lookup(cat, slot) : NULL;
        if (cat && !p)
            return "A payload is missing. Refresh the catalog";
        if (p && p->attempted && !p->loaded && run)
            return "Earlier transfer unconfirmed. Retry blocked for this boot";
        char id[128];
        identity(id, slot);
        char fn[128] = {0};
        if (p)
            identity(fn, p->filename);
        if (strstr(id, "elfldr") || strstr(fn, "elfldr") || strstr(id, "seqmgr") || strstr(fn, "seqmgr"))
            return "The active loader and sequencer cannot be replaced";
        for (int j = 0; j < i; j++) {
            const char *prev = q->steps[j].slot;
            if (!payload_step(prev))
                continue;
            PayloadInfo *other = cat ? lookup(cat, prev) : NULL;
            if (same_payload(prev, slot) || (p && other && same_payload(p->filename, other->filename)))
                return "Duplicate payload or alias";
            if (p && other && hook_overlap(p, other))
                return "Overlapping kernel, ShellCore, VideoOut or mount signals";
        }
        for (int k = 0; k < rule_count; k++) {
            ConflictRule *r = &rules[k];
            bool need = r->is_req && (rule_key(r->keys[0], slot) || (*fn && rule_key(r->keys[0], fn)));
            bool excluded = !r->is_req && (member(r, slot) || (*fn && member(r, fn)));
            if (!need && !excluded)
                continue;
            for (int j = 0; j < i; j++) {
                const char *t = q->steps[j].slot;
                if (!payload_step(t))
                    continue;
                PayloadInfo *o = cat ? lookup(cat, t) : NULL;
                if (need && (rule_key(r->keys[1], t) || (o && rule_key(r->keys[1], o->filename))))
                    need = false;
                if (excluded && (member(r, t) || (o && member(r, o->filename))))
                    return "Mutually exclusive payloads";
            }
            if (need)
                return "Missing prerequisite. Add it before its dependent";
        }
    }
    return run && !action ? "Add a payload or game first" : NULL;
}

static Sequence *find_seq(const char *id) {
    for (int i = 0; i < sequence_count; i++) {
        if (strcmp(sequences[i].id, id) == 0)
            return &sequences[i];
    }
    return NULL;
}

/* ── Payload Sending & Sequence Execution ──────────────────────────────── */

static bool same_file(const PayloadInfo *p) {
    struct stat s;
    return !lstat(p->elf_path, &s) && S_ISREG(s.st_mode) && s.st_dev == p->file.st_dev &&
           s.st_ino == p->file.st_ino && s.st_size == p->file.st_size &&
           s.st_mtim.tv_sec == p->file.st_mtim.tv_sec && s.st_mtim.tv_nsec == p->file.st_mtim.tv_nsec;
}
static bool elf_header(const uint8_t *b) {
    return !memcmp(b, "\177ELF\002\001\001", 7) && (b[16] == 2 || b[16] == 3) && !b[17] && b[18] == 62 &&
           !b[19];
}
static bool valid_file(const PayloadInfo *p) {
    if (!same_file(p))
        return false;
    FILE *f = fopen(p->elf_path, "rb");
    if (!f)
        return false;
    uint8_t h[64];
    bool ok = fread(h, 1, sizeof h, f) == sizeof h && elf_header(h);
    fclose(f);
    return ok;
}
#ifndef SEQMGR_HOST_TEST
static bool cancelled(void);
static int send_elf_to_elfldr(const PayloadInfo *p) {
    if (!same_file(p))
        return -1;
    FILE *f = fopen(p->elf_path, "rb");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END)) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz <= 0 || sz > 128 * 1024 * 1024) {
        fclose(f);
        return -1;
    }
    if (sz != p->file.st_size || fseek(f, 0, SEEK_SET)) {
        fclose(f);
        return -1;
    }
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (rd != (size_t)sz || rd < 64 || !elf_header(buf) || !same_file(p) || cancelled()) {
        free(buf);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        free(buf);
        return -1;
    }
    struct timeval limit = {3, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit)) {
        close(fd);
        free(buf);
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(ELFLDR_PORT);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        free(buf);
        return -1;
    }

    size_t sent = 0;
    while (sent < (size_t)sz) {
        if (cancelled()) {
            close(fd);
            free(buf);
            return -1;
        }
        ssize_t n = send(fd, buf + sent, (size_t)sz - sent, 0);
        if (n <= 0) {
            close(fd);
            free(buf);
            return -1;
        }
        sent += (size_t)n;
    }
    close(fd);
    free(buf);
    return 0;
}
#else
static int send_elf_to_elfldr(const PayloadInfo *p) {
    (void)p;
    return -1;
}
#endif
typedef struct {
    unsigned id;
    bool busy, abort_requested;
    char state[24], seq_name[96], detail[256];
    int step, total, remaining;
} RunStatus;
static pthread_mutex_t run_status_lock = PTHREAD_MUTEX_INITIALIZER;
static RunStatus status = {.state = "idle"};
static RunStatus get_status(void) {
    pthread_mutex_lock(&run_status_lock);
    RunStatus r = status;
    pthread_mutex_unlock(&run_status_lock);
    return r;
}
static bool cancelled(void) { return get_status().abort_requested; }
static void progress(const char *phase, const char *detail, int step, int ms) {
    pthread_mutex_lock(&run_status_lock);
    snprintf(status.state, sizeof status.state, "%s", phase);
    snprintf(status.detail, sizeof status.detail, "%s", detail);
    status.step = step;
    status.remaining = ms;
    pthread_mutex_unlock(&run_status_lock);
}
static bool wait_run(int ms, const char *phase, const char *detail, int step) {
    while (ms > 0) {
        progress(phase, detail, step, ms);
        if (cancelled())
            return false;
        int chunk = ms > 100 ? 100 : ms;
        usleep((useconds_t)chunk * 1000U);
        ms -= chunk;
    }
    return !cancelled();
}
static bool request_abort(unsigned id) {
    pthread_mutex_lock(&run_status_lock);
    bool ok = status.busy && status.id == id && strcmp(status.state, "launching");
    if (ok)
        status.abort_requested = true;
    pthread_mutex_unlock(&run_status_lock);
    return ok;
}
static void finish_run(const char *state, const char *detail) {
    pthread_mutex_lock(&run_status_lock);
    snprintf(status.state, sizeof status.state, "%s", state);
    snprintf(status.detail, sizeof status.detail, "%s", detail);
    status.remaining = 0;
    status.busy = false;
    pthread_mutex_unlock(&run_status_lock);
}
static bool hook_overlap(const PayloadInfo *a, const PayloadInfo *b) {
    const char *groups[] = {"fg", "mount", "shellcore", "kernel"};
    for (size_t i = 0; i < 4; i++)
        if (strstr(a->hooks, groups[i]) && strstr(b->hooks, groups[i]))
            return true;
    return false;
}
static bool mutex_hit(const PayloadInfo *a, const char *other) {
    for (int k = 0; k < rule_count; k++) {
        ConflictRule *r = &rules[k];
        if (!r->is_req && (member(r, a->slot) || member(r, a->filename)) && member(r, other))
            return true;
    }
    return false;
}
static bool history_conflict(const PayloadInfo *p) {
    bool conflict = false;
    pthread_mutex_lock(&state_lock);
    for (int k = 0; k < boot_loaded_count; k++)
        if (mutex_hit(p, boot_loaded[k])) {
            conflict = true;
            break;
        }
    pthread_mutex_unlock(&state_lock);
    return conflict;
}
static const char *runtime_guard(const Sequence *q, Catalog *cat, const Snapshot *s, int start) {
    if (!s)
        return "Process scan unavailable";
    if (*game_block(s))
        return "Possible active game. Close it first";
    if (cat->incomplete)
        return "Incomplete or ambiguous payload catalog";
    for (int i = start; i < q->step_count; i++) {
        const char *slot = q->steps[i].slot;
        if (!payload_step(slot))
            continue;
        PayloadInfo *p = lookup(cat, slot);
        if (!p || !valid_file(p))
            return "Missing, changed or malformed ELF";
        bool live = is_payload_active(slot, p->filename, s);
        if (!live && p->loaded)
            return "Active service changed. Review the plan";
        if (in_boot_loaded(slot) && !live)
            return "Earlier attempt unconfirmed. Review before retrying";
        if (live)
            continue;
        if (history_conflict(p))
            return "Conflicting boot history";
        for (int j = 0; j < s->count; j++)
            if (mutex_hit(p, s->items[j].name))
                return "Conflicting process is running";
        for (int j = 0; j < cat->n; j++) {
            PayloadInfo *b = &cat->p[j];
            if (p == b)
                continue;
            if (!(is_payload_active(b->slot, b->filename, s) || in_boot_loaded(b->slot)))
                continue;
            if (same_payload(slot, b->slot) || same_payload(p->filename, b->filename) ||
                mutex_hit(p, b->slot) || mutex_hit(p, b->filename) || hook_overlap(p, b))
                return "Conflict with an active or previously attempted payload";
        }
        for (int j = 0; j < i; j++) {
            PayloadInfo *prev = lookup(cat, q->steps[j].slot);
            if (prev && hook_overlap(p, prev))
                return "Overlapping kernel, ShellCore, VideoOut or mount signals";
        }
    }
    return NULL;
}
static bool ready_prereqs(const PayloadInfo *p, const Snapshot *s, const Catalog *cat) {
    for (int k = 0; k < rule_count; k++) {
        ConflictRule *r = &rules[k];
        if (!r->is_req || (!rule_key(r->keys[0], p->slot) && !rule_key(r->keys[0], p->filename)))
            continue;
        bool found = false;
        for (int j = 0; j < cat->n; j++) {
            const PayloadInfo *a = &cat->p[j];
            if ((rule_key(r->keys[1], a->slot) || rule_key(r->keys[1], a->filename)) &&
                is_payload_active(a->slot, a->filename, s))
                found = true;
        }
        if (!found)
            return false;
    }
    return true;
}

typedef struct {
    Sequence q;
    Catalog catalog;
} Work;
static bool pending(const Work *w, int i) {
    for (int j = i + 1; j < w->q.step_count; j++) {
        const char *s = w->q.steps[j].slot;
        if (*s == '!')
            continue;
        if (!strncmp(s, "launch:", 7))
            return true;
        for (int k = 0; k < w->catalog.n; k++)
            if (!strcmp(w->catalog.p[k].slot, s) && !w->catalog.p[k].loaded)
                return true;
    }
    return false;
}
static void *run_worker_thread(void *arg) {
    Work *w = arg;
    Sequence *q = &w->q;
    Catalog *cat = &w->catalog;
    const char *failure = NULL;
    int sent = 0, skipped = 0;
    bool launched = false;
    Snapshot *snap = NULL;
    if (!wait_run(3000, "countdown", "Starting sequence", 0))
        goto end;
    for (int i = 0; i < q->step_count; i++) {
        const SeqStep *st = &q->steps[i];
        const char *slot = st->slot;
        if (cancelled())
            goto end;
        if (*slot == '!') {
            int ms = 0;
            if (!number(slot + 1, 100, 60000, &ms)) {
                failure = "Invalid delay";
                goto end;
            }
            if (pending(w, i) && !wait_run(ms, "waiting", "Delaying next action", i + 1))
                goto end;
            continue;
        }
        bool launch = !strncmp(slot, "launch:", 7);
        if (launch && !wait_run(3000, "pending", "Game launch pending", i + 1))
            goto end;
        progress("running", "Checking current state", i + 1, 0);
        snap = snapshot();
        failure = runtime_guard(q, cat, snap, i);
        if (failure || cancelled())
            goto end;
        if (launch) {
            if (!installed(slot + 7)) {
                failure = "Game no longer available";
                goto end;
            }
            free(snap);
            snap = snapshot();
            if (*game_block(snap)) {
                failure = "Game state changed before launch";
                goto end;
            }
            pthread_mutex_lock(&run_status_lock);
            bool abort = status.abort_requested;
            if (!abort)
                strcpy(status.state, "launching");
            pthread_mutex_unlock(&run_status_lock);
            if (abort)
                goto end;
            if (launch_game_tid(slot + 7) < 0)
                failure = "Launch request failed";
            else
                launched = true;
            goto end;
        }
        PayloadInfo *p = lookup(cat, slot);
        if (!p) {
            failure = "Missing payload";
            goto end;
        }
        if (is_payload_active(slot, p->filename, snap)) {
            skipped++;
            free(snap);
            snap = NULL;
            continue;
        }
        if (!ready_prereqs(p, snap, cat)) {
            failure = "Prerequisite not confirmed running";
            goto end;
        }
        free(snap);
        snap = NULL;
        progress("running", p->name, i + 1, 0);
        if (cancelled())
            goto end;
        if (reserve_attempt(slot)) {
            failure = "Cannot reserve boot history";
            goto end;
        }
        if (cancelled() || send_elf_to_elfldr(p)) {
            failure = "Transfer incomplete or uncertain. Retry blocked";
            goto end;
        }
        sent++;
        if (st->delay_ms && pending(w, i) && !wait_run(st->delay_ms, "waiting", "Post-step delay", i + 1))
            goto end;
    }
end:
    free(snap);
    free(w);
    bool aborted = cancelled() && !launched;
    char msg[256];
    snprintf(msg, sizeof msg, "%s · %d sent (unverified), %d skipped",
             failure    ? failure
             : aborted  ? "Aborted"
             : launched ? "Launch requested"
                        : "Plan finished",
             sent, skipped);
    log_msg("%s", msg);
    finish_run(failure    ? "failed"
               : aborted  ? "aborted"
               : launched ? "requested"
               : sent     ? "sent"
                          : "done",
               msg);
    return NULL;
}
static const char *start_sequence_async(const Sequence *q, unsigned *id) {
    if (get_status().busy)
        return "Another sequence is running";
    pthread_mutex_lock(&state_lock);
    bool ok = boot_ok;
    pthread_mutex_unlock(&state_lock);
    if (!config_ok || !ok)
        return "Configuration or boot identity unavailable";
    Work *w = calloc(1, sizeof *w);
    if (!w)
        return "Out of memory";
    w->q = *q;
    Snapshot *snap = snapshot();
    scan_pldmgr_payloads(&w->catalog, snap);
    const char *err = validate_plan(q, &w->catalog, true);
    if (!err)
        err = runtime_guard(q, &w->catalog, snap, 0);
    if (!err && !strncmp(q->steps[q->step_count - 1].slot, "launch:", 7)) {
        int user;
        if (foreground_user(&user))
            err = "Foreground user unavailable";
    }
    free(snap);
    int needed = 0;
    for (int i = 0; i < q->step_count; i++)
        if (payload_step(q->steps[i].slot))
            needed++;
    if (!err && needed && !tcp_probe("127.0.0.1", ELFLDR_PORT, 300))
        err = "Loader unavailable";
    pthread_mutex_lock(&state_lock);
    if (!err && needed > MAX_BOOT_LOADED - boot_loaded_count)
        err = "Boot history full";
    pthread_mutex_unlock(&state_lock);
    if (err) {
        free(w);
        return err;
    }
    pthread_mutex_lock(&run_status_lock);
    *id = status.id + 1;
    status = (RunStatus){
        .id = *id, .busy = true, .state = "countdown", .total = q->step_count, .remaining = 3000};
    strcpy(status.seq_name, q->name);
    pthread_mutex_unlock(&run_status_lock);
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, run_worker_thread, w);
    if (rc) {
        free(w);
        finish_run("failed", "Worker creation failed");
        return "Worker creation failed";
    }
    pthread_detach(thread);
    return NULL;
}

/* ── HTTP Server & JSON Builder ────────────────────────────────────────── */

static bool decode(char *out, size_t cap, const char *p, size_t len) {
    size_t n = 0;
    while (len) {
        unsigned char c = (unsigned char)*p++;
        len--;
        if (c == '%') {
            if (len < 2 || !isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]))
                return false;
            char h[3] = {p[0], p[1], 0};
            c = (unsigned char)strtol(h, NULL, 16);
            len -= 2;
            p += 2;
        } else if (c == '+')
            c = ' ';
        if (c < 32 || c == 127 || n + 1 >= cap)
            return false;
        out[n++] = (char)c;
    }
    out[n] = 0;
    return true;
}
static bool field(const char *body, const char *key, char *out, size_t cap) {
    *out = 0;
    bool found = false;
    size_t kn = strlen(key);
    for (const char *p = body; p && *p;) {
        size_t n = strcspn(p, "&");
        if (n > kn && p[kn] == '=' && !memcmp(p, key, kn)) {
            if (found || !decode(out, cap, p + kn + 1, n - kn - 1))
                return false;
            found = true;
        }
        p += n;
        if (*p)
            p++;
    }
    return found;
}

static void json_esc(char *dst, size_t dsz, const char *src) {
    size_t i = 0;
    for (; *src && i + 2 < dsz; src++) {
        unsigned char c = (unsigned char)*src;
        if (c == '"' || c == '\\') {
            dst[i++] = '\\';
            dst[i++] = (char)c;
        } else if (c == '\n') {
            dst[i++] = '\\';
            dst[i++] = 'n';
        } else if (c == '\r') { /* skip */
        } else if (c < 0x20) {
            dst[i++] = ' ';
        } else
            dst[i++] = (char)c;
    }
    dst[i] = '\0';
}

static void handle_client(int fd);
#include "lan.h"

static bool send_all(int fd, const char *s, size_t n) {
    while (n) {
        ssize_t wr = http_write(fd, s, n);
        if (wr < 0 && errno == EINTR)
            continue;
        if (wr <= 0)
            return false;
        n -= (size_t)wr;
        s += wr;
    }
    return true;
}
static void send_http_headers(int fd, int code, const char *ctype, const char *body, size_t len,
                              const char *extra) {
    char h[1024];
    int n =
        snprintf(h, sizeof h,
                 "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: "
                 "no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nX-Content-Type-Options: "
                 "nosniff\r\nX-Frame-Options: "
                 "DENY\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri "
                 "'none'; script-src 'self'; style-src 'unsafe-inline'; object-src 'none'; form-action "
                 "'self'; img-src 'self' data:\r\n%s\r\n",
                 code, code < 300 ? "OK" : "Error", ctype, len, extra);
    if (n > 0 && (size_t)n < sizeof h && send_all(fd, h, (size_t)n))
        send_all(fd, body, len);
}
static void send_http(int fd, int code, const char *ctype, const char *body, size_t len) {
    send_http_headers(fd, code, ctype, body, len, "");
}
static void reply(int fd, int code, const char *s) {
    send_http(fd, code, "application/json; charset=utf-8", s, strlen(s));
}
static void error_reply(int fd, int code, const char *reason) {
    char msg[512], esc[460];
    json_esc(esc, sizeof esc, reason);
    snprintf(msg, sizeof msg, "{\"error\":\"%s\"}", esc);
    reply(fd, code, msg);
}
#include "payload_cfg.h"
static bool build_state_json_for(Writer *w, bool include_pair_code) {
    Catalog *cat = calloc(1, sizeof *cat);
    GameInfo *games = calloc(MAX_GAMES, sizeof *games);
    if (!cat || !games) {
        free(cat);
        free(games);
        return false;
    }
    Snapshot *snap = snapshot();
    scan_pldmgr_payloads(cat, snap);
    PayloadInfo *catalog = cat->p;
    int cat_n = cat->n;
    char game[96];
    snprintf(game, sizeof game, "%s", game_block(snap));
    free(snap);
    int elf_up = tcp_probe("127.0.0.1", ELFLDR_PORT, 150);

    char log_tail[2048] = "";
    FILE *lf = fopen(LOG_FILE, "r");
    if (lf) {
        fseek(lf, 0, SEEK_END);
        long lsz = ftell(lf);
        long off = lsz > 1800 ? lsz - 1800 : 0;
        fseek(lf, off, SEEK_SET);
        size_t r = fread(log_tail, 1, sizeof(log_tail) - 1, lf);
        log_tail[r] = '\0';
        fclose(lf);
    }

    char esc_game[128], esc_log[4096];
    json_esc(esc_game, sizeof(esc_game), game);
    json_esc(esc_log, sizeof(esc_log), log_tail);

    pthread_mutex_lock(&state_lock);
    int loaded_cnt = boot_loaded_count;
    bool history_ok = boot_ok;
    pthread_mutex_unlock(&state_lock);
    const char *pcode = (include_pair_code && lan.listener >= 0) ? lan.pair_code : "";
    append(w,
           "{\"revision\":%u,\"config_ok\":%s,\"history_ok\":%s,\"catalog_ok\":%s,\"elfldr_up\":%s,"
           "\"pair_code\":\"%s\",\"running_game\":\"%s\",\"loaded_count\":%d,\"log\":\"%s\",\"payloads\":[",
           revision, config_ok ? "true" : "false", history_ok ? "true" : "false",
           cat->incomplete ? "false" : "true", elf_up ? "true" : "false", pcode, esc_game, loaded_cnt, esc_log);
    for (int i = 0; i < cat_n; i++) {
        char es[256], en[192], ev[96], ef[256], eh[96], eik[160];
        json_esc(es, sizeof(es), catalog[i].slot);
        json_esc(en, sizeof(en), catalog[i].name);
        json_esc(ev, sizeof(ev), catalog[i].version);
        json_esc(ef, sizeof(ef), catalog[i].filename);
        json_esc(eh, sizeof(eh), catalog[i].hooks);
        json_esc(eik, sizeof(eik), catalog[i].icon_key);
        append(w,
               "%s{\"slot\":\"%s\",\"name\":\"%s\",\"version\":\"%s\",\"filename\":\"%s\",\"hooks\":\"%s\","
               "\"icon_key\":\"%s\",\"loaded\":%s,\"attempted\":%s}",
               i ? "," : "", es, en, ev, ef, eh, eik, catalog[i].loaded ? "true" : "false",
               catalog[i].attempted ? "true" : "false");
    }

    append(w, "],\"games\":[");
    int game_n = scan_installed_games(games, MAX_GAMES);
    for (int g = 0; g < game_n; g++) {
        char gt[32], gn[192];
        json_esc(gt, sizeof(gt), games[g].tid);
        json_esc(gn, sizeof(gn), games[g].name);
        append(w, "%s{\"tid\":\"%s\",\"name\":\"%s\"}", g > 0 ? "," : "", gt, gn);
    }

    append(w, "],\"rules\":[");
    for (int r = 0; r < rule_count; r++) {
        ConflictRule *cr = &rules[r];
        char rn[128];
        json_esc(rn, sizeof(rn), cr->name);
        append(w, "%s{\"kind\":\"%s\",\"name\":\"%s\",\"keys\":[", r > 0 ? "," : "",
               cr->is_req ? "req" : "mutex", rn);
        for (int k = 0; k < cr->key_count; k++) {
            char rk[96];
            json_esc(rk, sizeof(rk), cr->keys[k]);
            append(w, "%s\"%s\"", k > 0 ? "," : "", rk);
        }
        append(w, "]}");
    }

    append(w, "],\"sequences\":[");
    for (int i = 0; i < sequence_count; i++) {
        Sequence *q = &sequences[i];
        char ei[96], en[192];
        json_esc(ei, sizeof(ei), q->id);
        json_esc(en, sizeof(en), q->name);
        const char *reason = validate_plan(q, cat, true);
        append(w,
               "%s{\"id\":\"%s\",\"name\":\"%s\",\"problem\":\"%s\",\"steps\":[",
               i ? "," : "", ei, en, reason ? reason : "");
        for (int s = 0; s < q->step_count; s++) {
            char es[256];
            json_esc(es, sizeof(es), q->steps[s].slot);
            append(w, "%s{\"slot\":\"%s\",\"delay_ms\":%d}", s > 0 ? "," : "", es, q->steps[s].delay_ms);
        }
        append(w, "]}");
    }
    append(w, "]");
    payload_cfg_list_json(w);
    append(w, "}");
    free(cat);
    free(games);
    return !w->bad;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

static size_t b64_decode(const char *src, size_t slen, uint8_t *dst, size_t dmax) {
    size_t di = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '=')
            break;
        int v = b64_val(c);
        if (v < 0)
            continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (di < dmax)
                dst[di++] = (uint8_t)((acc >> bits) & 0xff);
        }
    }
    return di;
}

static int serve_repo_icon(int cfd, const char *repo, const char *key) {
    if (!repo[0] || !key[0])
        return 0;
    for (const char *p = repo; *p; p++)
        if (!isalnum((unsigned char)*p))
            return 0;
    for (const char *p = key; *p; p++)
        if (!isalnum((unsigned char)*p))
            return 0;

    char prefix[40];
    snprintf(prefix, sizeof(prefix), "repo_icons_%s", repo);
    DIR *d = opendir(PLDMGR_DIR);
    if (!d)
        return 0;
    char fpath[320] = "";
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (strncmp(ent->d_name, prefix, strlen(prefix)) == 0 && nlen > 5 &&
            strcmp(ent->d_name + nlen - 5, ".json") == 0) {
            snprintf(fpath, sizeof(fpath), "%s/%s", PLDMGR_DIR, ent->d_name);
            break;
        }
    }
    closedir(d);
    if (!fpath[0])
        return 0;

    FILE *f = fopen(fpath, "rb");
    if (!f)
        return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 2 * 1024 * 1024) {
        fclose(f);
        return 0;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return 0;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    buf[rd] = '\0';
    fclose(f);

    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    char *hit = strstr(buf, pat);
    if (!hit) {
        free(buf);
        return 0;
    }
    char *data_uri = strstr(hit + strlen(pat), "data:image/");
    if (!data_uri || data_uri - (hit + strlen(pat)) > 32) {
        free(buf);
        return 0;
    }
    const char *ctype = "image/png";
    if (strncmp(data_uri + 11, "jpeg", 4) == 0 || strncmp(data_uri + 11, "jpg", 3) == 0)
        ctype = "image/jpeg";
    else if (strncmp(data_uri + 11, "webp", 4) == 0)
        ctype = "image/webp";
    else if (strncmp(data_uri + 11, "png", 3)) {
        free(buf);
        return 0;
    }
    char *b64 = strstr(data_uri, "base64,");
    if (!b64) {
        free(buf);
        return 0;
    }
    b64 += 7;
    char *qend = strchr(b64, '"');
    if (!qend) {
        free(buf);
        return 0;
    }
    size_t b64_len = (size_t)(qend - b64);
    uint8_t *img = malloc((b64_len * 3) / 4 + 16);
    if (!img) {
        free(buf);
        return 0;
    }
    size_t img_len = b64_decode(b64, b64_len, img, (b64_len * 3) / 4 + 16);
    free(buf);
    if (img_len < 12 || (strcmp(ctype, "image/png") == 0 && memcmp(img, "\211PNG\r\n\032\n", 8)) ||
        (!strcmp(ctype, "image/jpeg") && (img[0] != 255 || img[1] != 216)) ||
        (!strcmp(ctype, "image/webp") && (memcmp(img, "RIFF", 4) || memcmp(img + 8, "WEBP", 4)))) {
        free(img);
        return 0;
    }
    send_http(cfd, 200, ctype, (const char *)img, img_len);
    free(img);
    return 1;
}

static bool build_state_json(Writer *w) { return build_state_json_for(w, false); }

static void status_reply(int fd) {
    RunStatus r = get_status();
    char name[196], detail[520], buf[1024];
    json_esc(name, sizeof name, r.seq_name);
    json_esc(detail, sizeof detail, r.detail);
    snprintf(buf, sizeof buf,
             "{\"id\":%u,\"busy\":%s,\"state\":\"%s\",\"seq_name\":\"%s\",\"step\":%d,\"total\":%d,"
             "\"detail\":\"%s\",\"remaining\":%d,\"aborting\":%s}",
             r.id, r.busy ? "true" : "false", r.state, name, r.step, r.total, detail, r.remaining,
             r.abort_requested ? "true" : "false");
    reply(fd, 200, buf);
}
static bool index_field(const char *body, const char *key, int min, int max, int *v) {
    char x[16];
    return field(body, key, x, sizeof x) && number(x, min, max, v);
}
static bool good_name(const char *s) { return *s && s[strspn(s, " ")] && !strchr(s, '|') && printable(s); }
static const char *edit_rule(const char *path, const char *body) {
    int idx = rule_count;
    bool add = !strcmp(path, "/api/rule/add");
    ConflictRule old = {0};
    if (add) {
        char kind[10], keys[600];
        ConflictRule r = {0};
        if (rule_count >= MAX_RULES || !field(body, "kind", kind, sizeof kind) ||
            (strcmp(kind, "req") && strcmp(kind, "mutex")) || !field(body, "name", r.name, sizeof r.name) ||
            !good_name(r.name) || !field(body, "keys", keys, sizeof keys))
            return "Invalid or oversized rule";
        r.is_req = !strcmp(kind, "req");
        if (!parse_keys(&r, keys))
            return "Pick distinct payloads. Prerequisites require two";
        for (int i = 0; i < rule_count; i++)
            if (!strcasecmp(r.name, rules[i].name))
                return "Rule name already in use";
        rules[rule_count++] = r;
        if (!rules_ok()) {
            rule_count--;
            return "Circular or conflicting prerequisites";
        }
    } else if (!strcmp(path, "/api/rule/del")) {
        if (!index_field(body, "idx", BUILTINS, rule_count - 1, &idx))
            return "Unknown or mandatory rule";
        old = rules[idx];
        rule_count--;
        memmove(&rules[idx], &rules[idx + 1], (size_t)(rule_count - idx) * sizeof old);
    } else
        return "Unknown rule operation";
    if (save_rules()) {
        if (add)
            rule_count--;
        else {
            memmove(&rules[idx + 1], &rules[idx], (size_t)(rule_count - idx) * sizeof old);
            rules[idx] = old;
            rule_count++;
        }
        return "Rule save failed. Previous version retained";
    }
    return NULL;
}
static const char *edit_sequence(const char *path, const char *body, char id[48]) {
    if (!strcmp(path, "/api/seq/create")) {
        Sequence q = {0};
        if (sequence_count >= MAX_SEQS || !field(body, "name", q.name, sizeof q.name) || !good_name(q.name))
            return "Invalid name or sequence limit reached";
        do {
            snprintf(q.id, sizeof q.id, "seq-%08x%08x", arc4random(), arc4random());
        } while (find_seq(q.id));
        sequences[sequence_count++] = q;
        if (save_sequences()) {
            sequence_count--;
            return "Could not save sequence";
        }
        strcpy(id, q.id);
        return NULL;
    }
    Sequence *orig = find_seq(id);
    if (!orig)
        return "Unknown sequence";
    Sequence q = *orig;
    int idx;
    if (!strcmp(path, "/api/seq/delete")) {
        size_t n = (size_t)(sequences + sequence_count - orig - 1) * sizeof q;
        memmove(orig, orig + 1, n);
        sequence_count--;
        if (save_sequences()) {
            memmove(orig + 1, orig, n);
            *orig = q;
            sequence_count++;
            return "Delete failed";
        }
        return NULL;
    }
    bool deleting = !strcmp(path, "/api/seq/step/del");
    if (!strcmp(path, "/api/seq/step/add")) {
        if (q.step_count >= MAX_STEPS)
            return "Maximum of 16 steps";
        SeqStep step = {0};
        if (!field(body, "slot", step.slot, sizeof step.slot) ||
            !index_field(body, "delay", 0, 60000, &step.delay_ms))
            return "Invalid step";
        q.steps[q.step_count++] = step;
    } else if (deleting || !strcmp(path, "/api/seq/step/move")) {
        if (!index_field(body, "idx", 0, q.step_count - 1, &idx))
            return "Invalid step index";
        if (deleting) {
            q.step_count--;
            memmove(q.steps + idx, q.steps + idx + 1, (size_t)(q.step_count - idx) * sizeof(SeqStep));
        } else {
            char dir[4];
            if (!field(body, "dir", dir, sizeof dir) || (strcmp(dir, "-1") && strcmp(dir, "1")))
                return "Invalid direction";
            int target = idx + (*dir == '-' ? -1 : 1);
            if (target < 0 || target >= q.step_count)
                return "Cannot move further";
            SeqStep temp = q.steps[target];
            q.steps[target] = q.steps[idx];
            q.steps[idx] = temp;
        }
    } else
        return "Unknown sequence operation";
    Catalog *cat = calloc(1, sizeof *cat);
    if (!cat)
        return "Out of memory";
    Snapshot *s = snapshot();
    scan_pldmgr_payloads(cat, s);
    free(s);
    const char *prior = validate_plan(orig, cat, false);
    const char *reason = validate_plan(&q, cat, false);
    free(cat);
    if (reason && !(deleting && prior))
        return reason;
    Sequence old = *orig;
    *orig = q;
    if (save_sequences()) {
        *orig = old;
        return "Write failed. Previous sequence retained";
    }
    return NULL;
}
static void mutate(int fd, const char *path, const char *body) {
    if (!strcmp(path, "/api/run/abort")) {
        int id;
        if (!index_field(body, "run_id", 1, INT_MAX, &id) || !request_abort((unsigned)id)) {
            error_reply(fd, 409, "Run ended or changed");
            return;
        }
        reply(fd, 200, "{\"ok\":true}");
        return;
    }
    int rev;
    if (!config_ok || get_status().busy) {
        error_reply(fd, 409, "Read-only during a run or configuration error");
        return;
    }
    if (!index_field(body, "revision", 1, INT_MAX, &rev) || (unsigned)rev != revision) {
        error_reply(fd, 409, "State changed. Refresh and try again");
        return;
    }
    char id[48] = {0};
    const char *err = NULL;
    if (!strncmp(path, "/api/rule/", 10))
        err = edit_rule(path, body);
    else if (!strcmp(path, "/api/cfg/save"))
        err = payload_cfg_save(body);
    else {
        if (strcmp(path, "/api/seq/create") && (!field(body, "id", id, sizeof id) || !valid_id(id))) {
            error_reply(fd, 400, "Invalid ID");
            return;
        }
        if (!strcmp(path, "/api/run")) {
            Sequence *q = find_seq(id);
            unsigned run = 0;
            err = q ? start_sequence_async(q, &run) : "Unknown sequence";
            if (err)
                error_reply(fd, 409, err);
            else {
                char buf[64];
                snprintf(buf, sizeof buf, "{\"run_id\":%u}", run);
                reply(fd, 202, buf);
            }
            return;
        }
        err = edit_sequence(path, body, id);
    }
    if (err) {
        error_reply(fd, 409, err);
        return;
    }
    revision++;
    char buf[128];
    snprintf(buf, sizeof buf, "{\"ok\":true,\"id\":\"%s\"}", id);
    reply(fd, 200, buf);
}
typedef struct {
    char method[8], path[512];
    char *body;
    const char *cookies, *csrf;
    bool remote, login_header;
} Request;
#if !defined(SEQMGR_HOST_TEST) || defined(SEQMGR_TEST_LAN)
#include "browser_auth.h"
#endif
static int read_request(int fd, char *buf, size_t cap, Request *req) {
    size_t n = 0, header = 0;
    int length = -1;
    bool host = false, origin = false, denied = false;
    const char *expected_host = "127.0.0.1:8787", *expected_origin = "http://127.0.0.1:8787";
#if !defined(SEQMGR_HOST_TEST) || defined(SEQMGR_TEST_LAN)
    req->remote = fd == lan.peer && lan.established;
    if (req->remote) {
        expected_host = lan.host;
        expected_origin = lan.origin;
    }
#endif
    double deadline = 0;
    for (;;) {
        struct timeval tv;
        if (gettimeofday(&tv, NULL))
            return 500;
        double now = (double)tv.tv_sec + (double)tv.tv_usec / 1000000;
        if (!n)
            deadline = now + 1.5;
        if (now >= deadline)
            return 408;
        if (n >= cap - 1)
            return 413;
        ssize_t got = http_read(fd, buf + n, cap - 1 - n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return 400;
        if (memchr(buf + n, 0, (size_t)got))
            return 400;
        n += (size_t)got;
        buf[n] = 0;
        if (!header) {
            char *end = strstr(buf, "\r\n\r\n");
            if (!end)
                continue;
            header = (size_t)(end - buf) + 4;
            req->body = buf + header;
            char *line = strstr(buf, "\r\n");
            *line = 0;
            if (!printable(buf))
                return 400;
            char version[12], extra;
            if (sscanf(buf, "%7s %511s %11s %c", req->method, req->path, version, &extra) != 3 ||
                (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0")))
                return 400;
            char *p = line + 2;
            while (p < end) {
                char *q = strstr(p, "\r\n");
                if (!q || q > end)
                    return 400;
                *q = 0;
                if (strpbrk(p, "\r\n"))
                    return 400;
                char *v = strchr(p, ':');
                if (!v || v == p)
                    return 400;
                *v++ = 0;
                if (strpbrk(p, " \t\r\n"))
                    return 400;
                while (*v == ' ' || *v == '\t')
                    v++;
                if (!strcasecmp(p, "Host")) {
                    if (host || strcmp(v, expected_host))
                        denied = true;
                    host = true;
                } else if (!strcasecmp(p, "Origin")) {
                    if (origin || strcmp(v, expected_origin))
                        denied = true;
                    origin = true;
                } else if (!strcasecmp(p, "X-Seqmgr")) {
                    if (req->csrf || !*v)
                        denied = true;
                    req->csrf = v;
                } else if (!strcasecmp(p, "Cookie")) {
                    if (req->cookies)
                        return 400;
                    req->cookies = v;
                } else if (!strcasecmp(p, "X-Seqmgr-Login")) {
                    if (req->login_header || strcmp(v, "1"))
                        denied = true;
                    req->login_header = true;
                } else if (!strcasecmp(p, "Content-Length")) {
                    if (length >= 0 || !number(v, 0, 4096, &length))
                        return 400;
                } else if (!strcasecmp(p, "Transfer-Encoding"))
                    return 400;
                p = q + 2;
            }
            if (!host)
                denied = true;
            if (!strcmp(req->method, "POST")) {
                if (!origin)
                    denied = true;
                if (req->remote) {
                    if (!strncmp(req->path, "/api/login?", 11))
                        return 400;
                    if (!strcmp(req->path, "/api/login") && !req->login_header)
                        denied = true;
                } else if (!req->csrf || !*csrf_token || strcmp(req->csrf, csrf_token))
                    denied = true;
                if (length < 0)
                    return denied ? 403 : 411;
            } else if (strcmp(req->method, "GET") || length > 0)
                return 405;
            if (length < 0)
                length = 0;
            if (header + (size_t)length >= cap)
                return 413;
        }
        if (n >= header + (size_t)length)
            /* Consume the bounded body before rejecting the request. Closing over an
               unread TLS record can reset the connection before the error is sent. */
            return n == header + (size_t)length ? (denied ? 403 : 0) : 400;
    }
}
static void handle_client(int fd) {
    struct timeval limit = {0, 500000};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit))
        return;
    char buf[12288];
    Request req = {0};
    int rc = read_request(fd, buf, sizeof buf, &req);
    if (rc) {
        error_reply(fd, rc, "Invalid or incomplete request");
        goto clear_request;
    }
    char *path = req.path, *query = strchr(path, '?');
    if (query)
        *query++ = 0;
    else
        query = "";
#if !defined(SEQMGR_HOST_TEST) || defined(SEQMGR_TEST_LAN)
    if (req.remote && (!lan_current() || !browser_authorize(fd, &req)))
        goto clear_request;
#endif
    if (!strcmp(req.method, "POST")) {
        mutate(fd, path, req.body);
        goto clear_request;
    }
    if (!strcmp(path, "/"))
        send_http(fd, 200, "text/html; charset=utf-8", WEB_UI_HTML, sizeof WEB_UI_HTML - 1);
    else if (!strcmp(path, "/app.js"))
        send_http(fd, 200, "text/javascript; charset=utf-8", WEB_UI_JS, sizeof WEB_UI_JS - 1);
    else if (!strcmp(path, "/icon.png") || !strcmp(path, "/favicon.ico"))
        send_http(fd, 200, "image/png", (const char *)ICON0_PNG, sizeof ICON0_PNG);
    else if (!strcmp(path, "/mutex.png"))
        send_http(fd, 200, "image/png", (const char *)MUTEX_PNG, sizeof MUTEX_PNG);
    else if (!strcmp(path, "/req.png"))
        send_http(fd, 200, "image/png", (const char *)REQ_PNG, sizeof REQ_PNG);
    else if (!strcmp(path, "/api/session")) {
        char s[64];
        snprintf(s, sizeof s, "{\"session\":\"%s\"}", csrf_token);
        reply(fd, 200, s);
    } else if (!strcmp(path, "/api/icon")) {
        char repo[32], key[80];
        if (!field(query, "repo", repo, sizeof repo) || !field(query, "key", key, sizeof key) ||
            !serve_repo_icon(fd, repo, key))
            error_reply(fd, 404, "Icon unavailable");
    } else if (!strcmp(path, "/api/run/status"))
        status_reply(fd);
    else if (!strcmp(path, "/api/cfg")) {
        char cid[32];
        if (!field(query, "id", cid, sizeof cid))
            error_reply(fd, 400, "Missing config id");
        else
            payload_cfg_read(fd, cid);
    } else if (!strcmp(path, "/api/state")) {
        Writer w = writer(320 * 1024);
        if (build_state_json_for(&w, !req.remote))
            reply(fd, 200, w.data);
        else
            error_reply(fd, 500, "Cannot build complete state");
        free(w.data);
    } else
        error_reply(fd, 404, "Unknown read operation");
clear_request:
#if !defined(SEQMGR_HOST_TEST) || defined(SEQMGR_TEST_LAN)
    if (req.remote)
        mbedtls_platform_zeroize(buf, sizeof buf);
#endif
    return;
}
#ifndef SEQMGR_HOST_TEST
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) || listen(fd, 16)) {
        close(fd);
        return 1;
    }
    if (ensure_dir(DATA_DIR)) {
        close(fd);
        return 1;
    }
    for (int i = 0; i < 4; i++)
        snprintf(csrf_token + i * 8, 9, "%08x", arc4random());
    load_boot_state();
    load_rules();
    load_sequences();
    if (appinst_open() == 0) {
        uint8_t exists = 0;
        struct stat st;
        if (appinst.exists("SEQM00001", &exists) == 0 && !exists &&
            !stat("/user/app/SEQM00001/sce_sys/param.json", &st)) {
            int irc = appinst.install_all(NULL);
            log_msg("Re-registered SEQM00001: rc=%d", irc);
        }
    }
    log_msg("SDK firmware report %08x. Process record size %zu", kernel_get_fw_version(),
            sizeof(struct kinfo_proc));
    bool remote = fd < FD_SETSIZE && lan_start();
    if (remote)
        send_notify("SEQMGR ready · Pairing code: %s", lan.pair_code);
    else
        send_notify("SEQMGR ready on http://127.0.0.1:8787/ · Console only");
    serve_clients(fd);
    return 0;
}
#endif

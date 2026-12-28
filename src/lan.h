#pragma once
/* Called only by the HTTP dispatcher. Never wrap or forward other sockets. */
#if defined(SEQMGR_HOST_TEST) && !defined(SEQMGR_TEST_LAN)
#define http_read(fd, p, len) recv((fd), (p), (len), 0)
#define http_write(fd, p, len) send((fd), (p), (len), 0)
#else
#ifdef SEQMGR_TEST_LAN
#undef socket /* host dispatcher test binds only ephemeral loopback sockets */
#endif
#include <mbedtls/ssl.h>
#include <mbedtls/platform_util.h>

#define LAN_PORT 8788
#include <mbedtls/sha256.h>
#include <mbedtls/constant_time.h>
#define LAN_KEY DATA_DIR "/https.bin"
enum { HANDSHAKE_MS = 3000 };
typedef struct {
    char cookie[65], csrf[33];
    int64_t expires;
} BrowserSession;
typedef struct {
    struct in_addr address;
    char host[32], origin[48], pair_code[8];
    unsigned char verifier[32];
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    BrowserSession sessions[4];
    int64_t retry_at;
    unsigned failures;
    int listener, peer;
    bool established, want_write;
    int64_t until;
    struct stat key_meta;
    mbedtls_ssl_config config;
    mbedtls_ssl_context ssl;
} Lan;

static Lan lan = {.listener = -1, .peer = -1};

static int64_t lan_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int lan_random(void *unused, unsigned char *out, size_t n) {
    (void)unused;
    arc4random_buf(out, n);
    return 0;
}

static int lan_send(void *ctx, const unsigned char *buf, size_t n) {
    Lan *l = ctx;
    ssize_t rc = send(l->peer, buf, n, 0);
    if (rc > 0)
        return (int)rc;
    if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int lan_recv(void *ctx, unsigned char *buf, size_t n) {
    Lan *l = ctx;
    ssize_t rc = recv(l->peer, buf, n, 0);
    if (rc >= 0)
        return (int)rc;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        return MBEDTLS_ERR_SSL_WANT_READ;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static void lan_drop(void) {
    if (lan.peer < 0)
        return;
    if (lan.established)
        (void)mbedtls_ssl_close_notify(&lan.ssl);
    mbedtls_ssl_free(&lan.ssl);
    close(lan.peer);
    lan.peer = -1;
    lan.established = lan.want_write = false;
}

static void lan_stop(void) {
    lan_drop();
    if (lan.listener >= 0)
        close(lan.listener);
    lan.listener = -1;
    mbedtls_ssl_config_free(&lan.config);
    mbedtls_x509_crt_free(&lan.cert);
    mbedtls_pk_free(&lan.key);
    mbedtls_platform_zeroize(lan.verifier, sizeof lan.verifier);
    mbedtls_platform_zeroize(lan.pair_code, sizeof lan.pair_code);
    mbedtls_platform_zeroize(lan.sessions, sizeof lan.sessions);
}

static bool lan_nonblock(int fd, bool enable) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, enable ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0;
}

static bool lan_configure(void) {
    unsigned char blob[4096] = {0};
    int fd = open(LAN_KEY, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 && !(st.st_mode & 0077) &&
              st.st_size > 44 && st.st_size <= (off_t)sizeof blob &&
              read(fd, blob, sizeof blob) == st.st_size;
    close(fd);
    size_t cert_len = ((size_t)blob[40] << 8) | blob[41], key_len = ((size_t)blob[42] << 8) | blob[43];
    if (!ok || memcmp(blob, "SQH1", 4) || !cert_len || !key_len ||
        44 + cert_len + key_len != (size_t)st.st_size)
        goto invalid;
    memcpy(&lan.address.s_addr, blob + 4, 4);
#ifdef SEQMGR_TEST_LAN
    if (lan.address.s_addr != htonl(INADDR_LOOPBACK))
        goto invalid;
#else
    if (!(blob[4] == 10 || (blob[4] == 172 && blob[5] >= 16 && blob[5] < 32) ||
          (blob[4] == 192 && blob[5] == 168)))
        goto invalid;
#endif
    memcpy(lan.verifier, blob + 8, sizeof lan.verifier);
    mbedtls_ssl_config_init(&lan.config);
    mbedtls_pk_init(&lan.key);
    mbedtls_x509_crt_init(&lan.cert);
    if (mbedtls_x509_crt_parse_der(&lan.cert, blob + 44, cert_len) ||
        mbedtls_pk_parse_key(&lan.key, blob + 44 + cert_len, key_len, NULL, 0, lan_random, NULL) ||
        mbedtls_pk_check_pair(&lan.cert.pk, &lan.key, lan_random, NULL))
        goto invalid;
    const mbedtls_x509_buf *san = &lan.cert.subject_alt_names.buf;
    if (san->tag != (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_IP_ADDRESS) || san->len != 4 ||
        memcmp(san->p, blob + 4, 4))
        goto invalid;
    if (mbedtls_ssl_config_defaults(&lan.config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT))
        goto invalid;
    mbedtls_ssl_conf_rng(&lan.config, lan_random, NULL);
    mbedtls_ssl_conf_min_tls_version(&lan.config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&lan.config, MBEDTLS_SSL_VERSION_TLS1_2);
    if (mbedtls_ssl_conf_own_cert(&lan.config, &lan.cert, &lan.key))
        goto invalid;
    lan.key_meta = st;
    mbedtls_platform_zeroize(blob, sizeof blob);
    return true;
invalid:
    mbedtls_platform_zeroize(blob, sizeof blob);
    return false;
}
/* No LAN listener is opened until a valid HTTPS bundle has been loaded. */
static bool lan_start(void) {
    if (!lan_configure() || lan_now() < 0)
        goto fail;
    lan.listener = socket(AF_INET, SOCK_STREAM, 0);
    if (lan.listener < 0 || lan.listener >= FD_SETSIZE || !lan_nonblock(lan.listener, true))
        goto fail;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
#ifdef SEQMGR_TEST_LAN
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
#else
    address.sin_addr = lan.address;
    address.sin_port = htons(LAN_PORT);
#endif
    int yes = 1;
    setsockopt(lan.listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(lan.listener, (struct sockaddr *)&address, sizeof address) || listen(lan.listener, 16))
        goto fail;
    socklen_t n = sizeof address;
    char ip[INET_ADDRSTRLEN];
    if (getsockname(lan.listener, (struct sockaddr *)&address, &n) ||
        !inet_ntop(AF_INET, &address.sin_addr, ip, sizeof ip))
        goto fail;
    snprintf(lan.host, sizeof lan.host, "%s:%u", ip, (unsigned)ntohs(address.sin_port));
    snprintf(lan.origin, sizeof lan.origin, "https://%s", lan.host);
    snprintf(lan.pair_code, sizeof lan.pair_code, "%06u", (unsigned)arc4random_uniform(1000000));
    return true;
fail:
    lan_stop();
    return false;
}

/* Losing the private file or replacing it revokes this listener.
 * Key changes never silently authorize a new peer during a running session. */
static bool lan_current(void) {
    struct stat st;
    const struct stat *old = &lan.key_meta;
    return lstat(LAN_KEY, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 && !(st.st_mode & 0077) &&
           st.st_uid == old->st_uid && st.st_dev == old->st_dev && st.st_ino == old->st_ino &&
           st.st_size == old->st_size && st.st_mtim.tv_sec == old->st_mtim.tv_sec &&
           st.st_mtim.tv_nsec == old->st_mtim.tv_nsec;
}

/* A slow or anonymous peer never occupies the HTTP dispatcher. Keep one
 * bounded nonblocking handshake and give the console listener priority. */
static int next_client(int local) {
    if (lan.listener < 0)
        return accept(local, NULL, NULL);
    for (;;) {
        if (!lan_current()) {
            lan_stop();
            return accept(local, NULL, NULL);
        }
        int64_t now = lan_now();
        if (now < 0) {
            lan_stop();
            return -1;
        }
        if (lan.peer >= 0 && now >= lan.until)
            lan_drop();
        bool pending = lan.peer >= 0;
        int watch = pending ? lan.peer : lan.listener;
        fd_set r, w;
        FD_ZERO(&r);
        FD_ZERO(&w);
        FD_SET(local, &r);
        if (pending && lan.want_write)
            FD_SET(watch, &w);
        else
            FD_SET(watch, &r);
        int64_t ms = pending ? lan.until - now : 1000;
        struct timeval tv = {(time_t)(ms / 1000), (suseconds_t)((ms % 1000) * 1000)};
        int n = select((local > watch ? local : watch) + 1, &r, &w, NULL, &tv);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            lan_stop();
            return -1;
        }
        if (!n)
            continue;
        if (FD_ISSET(local, &r))
            return accept(local, NULL, NULL);
        if (!pending) {
            int fd = accept(lan.listener, NULL, NULL);
            if (fd < 0)
                continue;
            if (fd >= FD_SETSIZE || !lan_nonblock(fd, true)) {
                close(fd);
                continue;
            }
            lan.peer = fd;
            lan.until = lan_now() + HANDSHAKE_MS;
            mbedtls_ssl_init(&lan.ssl);
            if (mbedtls_ssl_setup(&lan.ssl, &lan.config)) {
                lan_drop();
                continue;
            }
            mbedtls_ssl_set_bio(&lan.ssl, &lan, lan_send, lan_recv, NULL);
        }
        int rc = mbedtls_ssl_handshake(&lan.ssl);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            lan.want_write = rc == MBEDTLS_ERR_SSL_WANT_WRITE;
            continue;
        }
        if (rc || !lan_current() || !lan_nonblock(lan.peer, false)) {
            lan_drop();
            continue;
        }
        lan.established = true;
        return lan.peer;
    }
}

static ssize_t http_read(int fd, char *p, size_t len) {
    if (fd != lan.peer)
        return recv(fd, p, len, 0);
    if (!lan.established) {
        errno = EACCES;
        return -1;
    }
    int rc = mbedtls_ssl_read(&lan.ssl, (unsigned char *)p, len);
    if (rc < 0) {
        errno = EIO;
        return -1;
    }
    return rc;
}
static ssize_t http_write(int fd, const char *p, size_t len) {
    if (fd != lan.peer)
        return send(fd, p, len, 0);
    if (!lan.established) {
        errno = EACCES;
        return -1;
    }
    if (len > MBEDTLS_SSL_OUT_CONTENT_LEN)
        len = MBEDTLS_SSL_OUT_CONTENT_LEN;
    int rc = mbedtls_ssl_write(&lan.ssl, (const unsigned char *)p, len);
    if (rc < 0) {
        errno = EIO;
        return -1;
    }
    return rc;
}
static void serve_clients(int local) {
    for (;;) {
        int client = next_client(local);
        if (client < 0) {
            if (errno != EINTR)
                usleep(100000);
            continue;
        }
        handle_client(client);
        if (client == lan.peer)
            lan_drop();
        else
            close(client);
    }
}
#endif

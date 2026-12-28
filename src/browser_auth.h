#pragma once
#include "unlock.h"

#define SESSION_COOKIE "__Host-seqmgr="
#define COOKIE_FLAGS "; Path=/; Secure; HttpOnly; SameSite=Strict"
#ifdef SEQMGR_TEST_LAN
#define SESSION_LIFETIME_MS 10000
#else
#define SESSION_LIFETIME_MS (4LL * 60 * 60 * 1000)
#endif

static void token_hex(char *out, size_t bytes) {
    static const char digits[] = "0123456789abcdef";
    unsigned char tmp[32];
    arc4random_buf(tmp, bytes);
    for (size_t i = 0; i < bytes; i++) {
        out[i * 2] = digits[tmp[i] >> 4];
        out[i * 2 + 1] = digits[tmp[i] & 15];
    }
    out[bytes * 2] = 0;
    mbedtls_platform_zeroize(tmp, sizeof tmp);
}

/* Only the serial HTTP dispatcher touches this fixed-size session table. */
static BrowserSession *browser_session(const char *cookies, int64_t now) {
    const size_t prefix = sizeof SESSION_COOKIE - 1;
    const char *id = NULL;
    if (now < 0)
        return NULL;
    for (const char *p = cookies; p && *p;) {
        while (*p == ' ' || *p == '\t')
            p++;
        size_t n = strcspn(p, ";");
        if (n >= prefix && !memcmp(p, SESSION_COOKIE, prefix)) {
            if (id || n != prefix + 64)
                return NULL;
            id = p + prefix;
        }
        p += n;
        if (*p)
            p++;
    }
    if (!id)
        return NULL;
    for (size_t i = 0; i < sizeof lan.sessions / sizeof lan.sessions[0]; i++) {
        BrowserSession *s = &lan.sessions[i];
        if (s->expires <= now) {
            mbedtls_platform_zeroize(s, sizeof *s);
            continue;
        }
        if (!mbedtls_ct_memcmp(s->cookie, id, 64))
            return s;
    }
    return NULL;
}
static void browser_login(int fd, Request *req, BrowserSession *prev, int64_t now) {
    if (now < 0 || now < lan.retry_at) {
        error_reply(fd, 429, "Wait before retrying");
        return;
    }
    unsigned char actual[32] = {0};
    size_t n = strlen(req->body);
    bool pair_ok = n == 6 && lan.pair_code[0] && !mbedtls_ct_memcmp(lan.pair_code, req->body, 6);
    bool key_ok = n >= 32 && n <= 96 && !mbedtls_sha256((const unsigned char *)req->body, n, actual, 0) &&
                  !mbedtls_ct_memcmp(lan.verifier, actual, sizeof actual);
    bool ok = pair_ok || key_ok;
    mbedtls_platform_zeroize(actual, sizeof actual);
    mbedtls_platform_zeroize(req->body, n);
    if (!ok) {
        if (lan.failures < 8)
            lan.failures++;
        if (lan.failures >= 3)
            lan.retry_at = now + (1000LL << (lan.failures - 3));
        error_reply(fd, 401, "Invalid key");
        return;
    }
    lan.failures = 0;
    lan.retry_at = 0;
    BrowserSession *s = prev ? prev : &lan.sessions[0];
    if (!prev)
        for (size_t i = 1; i < sizeof lan.sessions / sizeof lan.sessions[0]; i++)
            if (lan.sessions[i].expires < s->expires)
                s = &lan.sessions[i];
    token_hex(s->cookie, 32);
    token_hex(s->csrf, 16);
    s->expires = now + SESSION_LIFETIME_MS;
    char cookie[200];
    snprintf(cookie, sizeof cookie, "Set-Cookie: " SESSION_COOKIE "%s" COOKIE_FLAGS "\r\n", s->cookie);
    send_http_headers(fd, 200, "application/json", "{}", 2, cookie);
    mbedtls_platform_zeroize(cookie, sizeof cookie);
}

/* Return true only for authenticated requests that may use the original dispatcher. */
static bool browser_authorize(int fd, Request *req) {
    int64_t now = lan_now();
    BrowserSession *s = browser_session(req->cookies, now);
    bool post = !strcmp(req->method, "POST");
    if (post && !strcmp(req->path, "/api/login")) {
        browser_login(fd, req, s, now);
        return false;
    }
    if (!post && !strcmp(req->path, "/unlock.js")) {
        send_http(fd, 200, "text/javascript; charset=utf-8", UNLOCK_JS, sizeof UNLOCK_JS - 1);
        return false;
    }
    if (!post && (!strcmp(req->path, "/icon.png") || !strcmp(req->path, "/favicon.ico"))) {
        return true;
    }
    if (!s) {
        if (!post && (!strcmp(req->path, "/") || !strcmp(req->path, "/run")))
            send_http(fd, 200, "text/html; charset=utf-8", UNLOCK_HTML, sizeof UNLOCK_HTML - 1);
        else
            error_reply(fd, 401, "Unlock SEQMGR first");
        return false;
    }
    if (!post && !strcmp(req->path, "/api/session")) {
        char msg[96];
        snprintf(msg, sizeof msg, "{\"session\":\"%s\"}", s->csrf);
        reply(fd, 200, msg);
        return false;
    }
    if (post) {
        if (!req->csrf || strlen(req->csrf) != 32 || mbedtls_ct_memcmp(req->csrf, s->csrf, 32)) {
            error_reply(fd, 403, "Session changed. Refresh first");
            return false;
        }
        if (!strcmp(req->path, "/api/logout")) {
            mbedtls_platform_zeroize(s, sizeof *s);
            send_http_headers(fd, 200, "application/json", "{}", 2,
                              "Set-Cookie: " SESSION_COOKIE "; Max-Age=0" COOKIE_FLAGS "\r\n");
            return false;
        }
    }
    return true;
}

#pragma once
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
    const char *id;
    const char *name;
    const char *path;
} PayloadCfgDef;

static const PayloadCfgDef PAYLOAD_CFG_DEFS[] = {
    {"nexhen", "nexHEN", "/data/nexHEN/config.ini"},
    {"vicetuner", "ViceTuner", "/data/vicetuner/config.txt"},
    {"shadowmount", "ShadowMountPlus", "/data/shadowmount/config.ini"},
    {"ps5guard", "PS5 Guard", "/data/ps5guard/guard.ini"},
    {"nanodns", "nanoDNS", "/data/nanodns/nanodns.ini"},
    {"krakenmount", "Kraken Mount", "/data/krakenmount/config.toml"},
};

static const PayloadCfgDef *find_cfg_def(const char *id) {
    if (!id || !id[0]) return NULL;
    for (size_t i = 0; i < sizeof(PAYLOAD_CFG_DEFS) / sizeof(PAYLOAD_CFG_DEFS[0]); i++) {
        if (strcmp(PAYLOAD_CFG_DEFS[i].id, id) == 0) return &PAYLOAD_CFG_DEFS[i];
    }
    return NULL;
}

static bool cfg_exists_reg(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= 64 * 1024;
}

static bool cfg_is_secret_key(const char *k) {
    char low[64];
    size_t i = 0;
    for (; k[i] && i + 1 < sizeof(low); i++) low[i] = (char)tolower((unsigned char)k[i]);
    low[i] = 0;
    return strstr(low, "password") || strstr(low, "api_key") || strstr(low, "secret") || strstr(low, "token");
}

static const char *cfg_detect_kind(const char *k, const char *v) {
    if (cfg_is_secret_key(k)) return "secret";
    if (!strcmp(v, "true") || !strcmp(v, "false") || !strcmp(v, "on") || !strcmp(v, "off")) return "bool";
    if (*v) {
        const char *p = (*v == '-' || *v == '+') ? v + 1 : v;
        if (*p && strspn(p, "0123456789") == strlen(p)) return "int";
    }
    return "text";
}

static void cfg_trim(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
        s[--len] = 0;
    size_t off = 0;
    while (s[off] == ' ' || s[off] == '\t') off++;
    if (off > 0) memmove(s, s + off, len - off + 1);
}

static void payload_cfg_list_json(Writer *w) {
    append(w, ",\"configs\":[");
    bool first = true;
    for (size_t i = 0; i < sizeof(PAYLOAD_CFG_DEFS) / sizeof(PAYLOAD_CFG_DEFS[0]); i++) {
        const PayloadCfgDef *d = &PAYLOAD_CFG_DEFS[i];
        if (!cfg_exists_reg(d->path)) continue;
        char ei[32], en[64], ep[128];
        json_esc(ei, sizeof ei, d->id);
        json_esc(en, sizeof en, d->name);
        json_esc(ep, sizeof ep, d->path);
        append(w, "%s{\"id\":\"%s\",\"name\":\"%s\",\"path\":\"%s\"}", first ? "" : ",", ei, en, ep);
        first = false;
    }
    append(w, "]");
}

static void payload_cfg_read(int fd, const char *id) {
    const PayloadCfgDef *d = find_cfg_def(id);
    if (!d || !cfg_exists_reg(d->path)) {
        error_reply(fd, 404, "Config not found");
        return;
    }
    FILE *f = fopen(d->path, "rb");
    if (!f) {
        error_reply(fd, 500, "Cannot open config");
        return;
    }
    char *raw = calloc(1, 65536);
    if (!raw) {
        fclose(f);
        error_reply(fd, 500, "Out of memory");
        return;
    }
    size_t rd = fread(raw, 1, 65535, f);
    fclose(f);
    raw[rd] = 0;

    Writer w = writer(128 * 1024);
    char ei[32], en[64], ep[128];
    json_esc(ei, sizeof ei, d->id);
    json_esc(en, sizeof en, d->name);
    json_esc(ep, sizeof ep, d->path);
    append(&w, "{\"id\":\"%s\",\"name\":\"%s\",\"path\":\"%s\",\"entries\":[", ei, en, ep);

    char section[64] = "general";
    char desc[384] = "";
    bool first = true;
    int idx = 0;
    char *cur = raw;
    while (cur && *cur) {
        char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur) : strlen(cur);
        char line[1024];
        if (llen >= sizeof(line)) llen = sizeof(line) - 1;
        memcpy(line, cur, llen);
        line[llen] = 0;
        cfg_trim(line);
        if (!line[0]) {
            desc[0] = 0;
        } else if (line[0] == ';' || line[0] == '#') {
            char *c = line + 1;
            while (*c == ';' || *c == '#' || *c == ' ' || *c == '\t' || *c == '=') c++;
            if (*c && strcmp(c, "==========================================") != 0) {
                if (desc[0]) {
                    size_t dl = strlen(desc);
                    if (dl + 2 < sizeof(desc)) { desc[dl++] = ' '; desc[dl] = 0; }
                }
                strncat(desc, c, sizeof(desc) - strlen(desc) - 1);
            }
        } else {
            size_t sl = strlen(line);
            if (line[0] == '[' && line[sl - 1] == ']' && sl > 2) {
                size_t cp = sl - 2;
                if (cp >= sizeof(section)) cp = sizeof(section) - 1;
                memcpy(section, line + 1, cp);
                section[cp] = 0;
                cfg_trim(section);
                desc[0] = 0;
            } else {
                char *eq = strchr(line, '=');
                if (eq) {
                    *eq = 0;
                    char key[96], val[512];
                    snprintf(key, sizeof key, "%s", line);
                    snprintf(val, sizeof val, "%s", eq + 1);
                    cfg_trim(key);
                    cfg_trim(val);
                    if (key[0]) {
                        const char *kind = cfg_detect_kind(key, val);
                        bool sec = !strcmp(kind, "secret");
                        char es[128], ek[192], ev[1024], ed[768];
                        json_esc(es, sizeof es, section);
                        json_esc(ek, sizeof ek, key);
                        json_esc(ev, sizeof ev, sec ? "" : val);
                        json_esc(ed, sizeof ed, desc);
                        append(&w, "%s{\"idx\":%d,\"section\":\"%s\",\"key\":\"%s\",\"val\":\"%s\",\"kind\":\"%s\",\"desc\":\"%s\"}",
                               first ? "" : ",", idx, es, ek, ev, kind, ed);
                        first = false;
                    }
                }
                desc[0] = 0;
            }
        }
        idx++;
        cur = nl ? nl + 1 : NULL;
    }
    append(&w, "]}");
    free(raw);
    if (w.bad)
        error_reply(fd, 500, "Config response too large");
    else
        reply(fd, 200, w.data);
    free(w.data);
}

static const char *payload_cfg_save(const char *body) {
    char id[32];
    if (!field(body, "id", id, sizeof id)) return "Missing config id";
    const PayloadCfgDef *d = find_cfg_def(id);
    if (!d || !cfg_exists_reg(d->path)) return "Config not found";

    FILE *f = fopen(d->path, "rb");
    if (!f) return "Cannot read config";
    char *raw = calloc(1, 65536);
    if (!raw) { fclose(f); return "Out of memory"; }
    size_t rd = fread(raw, 1, 65535, f);
    fclose(f);
    raw[rd] = 0;

    char bak[256];
    snprintf(bak, sizeof bak, "%s.bak", d->path);
    struct stat bst;
    if (lstat(bak, &bst) != 0) {
        (void)write_file_atomic(bak, raw, rd);
    }

    Writer out = writer(128 * 1024);
    int idx = 0;
    char *cur = raw;
    while (cur && (*cur || cur == raw)) {
        char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur) : strlen(cur);
        if (!nl && llen == 0) break;
        char orig[1024], work[1024];
        if (llen >= sizeof(orig)) llen = sizeof(orig) - 1;
        memcpy(orig, cur, llen);
        orig[llen] = 0;
        if (llen > 0 && orig[llen - 1] == '\r') orig[llen - 1] = 0;
        snprintf(work, sizeof work, "%s", orig);
        cfg_trim(work);

        char lkey[24], new_val[512];
        snprintf(lkey, sizeof lkey, "L%d", idx);
        char *eq = (work[0] && work[0] != ';' && work[0] != '#' && work[0] != '[') ? strchr(orig, '=') : NULL;
        if (eq && field(body, lkey, new_val, sizeof new_val)) {
            if (strpbrk(new_val, "\r\n")) {
                free(raw);
                free(out.data);
                return "Invalid newline in value";
            }
            char ktrim[96];
            size_t klen = (size_t)(eq - orig);
            if (klen >= sizeof(ktrim)) klen = sizeof(ktrim) - 1;
            memcpy(ktrim, orig, klen);
            ktrim[klen] = 0;
            cfg_trim(ktrim);
            if (cfg_is_secret_key(ktrim) && !new_val[0]) {
                append(&out, "%s\n", orig);
            } else {
                append(&out, "%.*s= %s\n", (int)(eq - orig), orig, new_val);
            }
        } else {
            append(&out, "%s\n", orig);
        }
        idx++;
        cur = nl ? nl + 1 : NULL;
    }
    free(raw);
    if (out.bad) {
        free(out.data);
        return "Config too large";
    }
    bool wrc = write_file_atomic(d->path, out.data, out.len);
    free(out.data);
    if (!wrc) return "Failed to save config";
    log_msg("Updated payload config: %s (%s)", d->name, d->path);
    return NULL;
}

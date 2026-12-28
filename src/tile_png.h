#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "icon_data.h"

static void png_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t png_crc32(const uint8_t *buf, size_t len) {
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return ~c;
}

static const uint8_t *tile_glyph5x7(char c) {
    static const uint8_t space[7] = {0,0,0,0,0,0,0};
    static const uint8_t digits[10][7] = {
        {0x0E,0x11,0x13,0x15,0x19,0x11,0x0E}, /* 0 */
        {0x04,0x0C,0x04,0x04,0x04,0x04,0x0E}, /* 1 */
        {0x0E,0x11,0x01,0x06,0x08,0x10,0x1F}, /* 2 */
        {0x1F,0x02,0x04,0x06,0x01,0x11,0x0E}, /* 3 */
        {0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}, /* 4 */
        {0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E}, /* 5 */
        {0x06,0x08,0x10,0x1E,0x11,0x11,0x0E}, /* 6 */
        {0x1F,0x01,0x02,0x04,0x08,0x08,0x08}, /* 7 */
        {0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E}, /* 8 */
        {0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C}, /* 9 */
    };
    static const uint8_t alpha[26][7] = {
        {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}, /* A */
        {0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}, /* B */
        {0x0E,0x11,0x10,0x10,0x10,0x11,0x0E}, /* C */
        {0x1C,0x12,0x11,0x11,0x11,0x12,0x1C}, /* D */
        {0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}, /* E */
        {0x1F,0x10,0x10,0x1E,0x10,0x10,0x10}, /* F */
        {0x0E,0x11,0x10,0x17,0x11,0x11,0x0F}, /* G */
        {0x11,0x11,0x11,0x1F,0x11,0x11,0x11}, /* H */
        {0x0E,0x04,0x04,0x04,0x04,0x04,0x0E}, /* I */
        {0x07,0x02,0x02,0x02,0x02,0x12,0x0C}, /* J */
        {0x11,0x12,0x14,0x18,0x14,0x12,0x11}, /* K */
        {0x10,0x10,0x10,0x10,0x10,0x10,0x1F}, /* L */
        {0x11,0x1B,0x15,0x15,0x11,0x11,0x11}, /* M */
        {0x11,0x19,0x15,0x13,0x11,0x11,0x11}, /* N */
        {0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}, /* O */
        {0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}, /* P */
        {0x0E,0x11,0x11,0x11,0x15,0x12,0x0D}, /* Q */
        {0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}, /* R */
        {0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}, /* S */
        {0x1F,0x04,0x04,0x04,0x04,0x04,0x04}, /* T */
        {0x11,0x11,0x11,0x11,0x11,0x11,0x0E}, /* U */
        {0x11,0x11,0x11,0x11,0x11,0x0A,0x04}, /* V */
        {0x11,0x11,0x11,0x15,0x15,0x1B,0x11}, /* W */
        {0x11,0x11,0x0A,0x04,0x0A,0x11,0x11}, /* X */
        {0x11,0x11,0x0A,0x04,0x04,0x04,0x04}, /* Y */
        {0x1F,0x01,0x02,0x04,0x08,0x10,0x1F}, /* Z */
    };
    static const uint8_t dash[7]  = {0x00,0x00,0x00,0x1F,0x00,0x00,0x00};
    static const uint8_t plus[7]  = {0x00,0x04,0x04,0x1F,0x04,0x04,0x00};
    static const uint8_t dot[7]   = {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C};
    static const uint8_t slash[7] = {0x01,0x02,0x02,0x04,0x08,0x08,0x10};
    static const uint8_t under[7] = {0x00,0x00,0x00,0x00,0x00,0x00,0x1F};
    static const uint8_t colon[7] = {0x00,0x0C,0x0C,0x00,0x0C,0x0C,0x00};
    if (c >= '0' && c <= '9') return digits[c - '0'];
    if (c >= 'A' && c <= 'Z') return alpha[c - 'A'];
    if (c == '-') return dash;
    if (c == '+') return plus;
    if (c == '.') return dot;
    if (c == '/') return slash;
    if (c == '_') return under;
    if (c == ':') return colon;
    return space;
}

static void tile_neon_color(int x, uint8_t *r, uint8_t *g, uint8_t *b) {
    /* Horizontal gradient matching logo: cyan (#22d3ee) -> indigo (#6366f1) -> pink-purple (#e879f9) */
    int t = (x * 255) / 255;
    if (t < 128) {
        int u = t * 2;
        *r = (uint8_t)(34 + ((99 - 34) * u) / 255);
        *g = (uint8_t)(211 + ((102 - 211) * u) / 255);
        *b = (uint8_t)(238 + ((241 - 238) * u) / 255);
    } else {
        int u = (t - 128) * 2;
        *r = (uint8_t)(99 + ((232 - 99) * u) / 255);
        *g = (uint8_t)(102 + ((121 - 102) * u) / 255);
        *b = (uint8_t)(241 + ((249 - 241) * u) / 255);
    }
}

static void tile_blend_px(uint8_t *rgb, int x, int y, uint8_t cr, uint8_t cg, uint8_t cb, int alpha255) {
    if (x < 0 || x >= 256 || y < 0 || y >= 256) return;
    uint8_t *p = rgb + (y * 256 + x) * 3;
    int nr = p[0] + ((cr - p[0]) * alpha255) / 255;
    int ng = p[1] + ((cg - p[1]) * alpha255) / 255;
    int nb = p[2] + ((cb - p[2]) * alpha255) / 255;
    p[0] = (uint8_t)(nr > 255 ? 255 : nr);
    p[1] = (uint8_t)(ng > 255 ? 255 : ng);
    p[2] = (uint8_t)(nb > 255 ? 255 : nb);
}

static int build_labeled_tile_png(const char *label, uint8_t **out_png, size_t *out_len) {
    _Static_assert(sizeof TILE_BASE_RGB == 256 * 256 * 3, "tile size");
    *out_png = NULL; *out_len = 0;
    uint8_t *rgb = malloc(256 * 256 * 3);
    if (!rgb) return -1;
    memcpy(rgb, TILE_BASE_RGB, 256 * 256 * 3);

    char txt[10];
    int n = 0;
    if (label) {
        for (const char *p = label; *p && n < 9; p++) {
            unsigned char uc = (unsigned char)*p;
            if (uc >= ' ' && uc <= '~') txt[n++] = (char)toupper(uc);
        }
    }
    while (n > 0 && txt[n - 1] == ' ') n--;
    txt[n] = '\0';

    if (n > 0) {
        int scale = 4;
        int pitch = 24;
        int total_w = n * pitch - 4;
        int x0 = (256 - total_w) / 2;
        int y0 = 216;

        /* Pass 1: soft neon glow */
        for (int ci = 0; ci < n; ci++) {
            const uint8_t *g = tile_glyph5x7(txt[ci]);
            int cx = x0 + ci * pitch;
            for (int row = 0; row < 7; row++) {
                for (int col = 0; col < 5; col++) {
                    if (!(g[row] & (1 << (4 - col)))) continue;
                    for (int sy = 0; sy < scale; sy++) {
                        for (int sx = 0; sx < scale; sx++) {
                            int px = cx + col * scale + sx;
                            int py = y0 + row * scale + sy;
                            uint8_t cr, cg, cb;
                            tile_neon_color(px, &cr, &cg, &cb);
                            for (int dy = -2; dy <= 2; dy++) {
                                for (int dx = -2; dx <= 2; dx++) {
                                    int d2 = dx * dx + dy * dy;
                                    if (d2 > 0 && d2 <= 4) {
                                        tile_blend_px(rgb, px + dx, py + dy, cr, cg, cb, d2 <= 1 ? 65 : 28);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        /* Pass 2: crisp neon foreground */
        for (int ci = 0; ci < n; ci++) {
            const uint8_t *g = tile_glyph5x7(txt[ci]);
            int cx = x0 + ci * pitch;
            for (int row = 0; row < 7; row++) {
                for (int col = 0; col < 5; col++) {
                    if (!(g[row] & (1 << (4 - col)))) continue;
                    for (int sy = 0; sy < scale; sy++) {
                        for (int sx = 0; sx < scale; sx++) {
                            int px = cx + col * scale + sx;
                            int py = y0 + row * scale + sy;
                            uint8_t cr, cg, cb;
                            tile_neon_color(px, &cr, &cg, &cb);
                            tile_blend_px(rgb, px, py, cr, cg, cb, 255);
                        }
                    }
                }
            }
        }
    }

    /* Encode 256x256 RGB PNG with stored DEFLATE blocks */
    const size_t raw_row = 1 + 256 * 3; /* filter byte 0 + RGB */
    const size_t raw_sz = 256 * raw_row; /* 196,864 bytes */
    const size_t num_blocks = (raw_sz + 65534) / 65535;
    const size_t idat_data_sz = 2 + raw_sz + num_blocks * 5 + 4;
    const size_t png_sz = 8 + (12 + 13) + (12 + idat_data_sz) + 12;

    uint8_t *png = malloc(png_sz);
    if (!png) { free(rgb); return -1; }

    size_t pos = 0;
    static const uint8_t sig[8] = {0x89,'P','N','G','\r','\n',0x1a,'\n'};
    memcpy(png + pos, sig, 8); pos += 8;

    /* IHDR */
    png_put_be32(png + pos, 13); pos += 4;
    size_t ihdr_start = pos;
    memcpy(png + pos, "IHDR", 4); pos += 4;
    png_put_be32(png + pos, 256); pos += 4;
    png_put_be32(png + pos, 256); pos += 4;
    png[pos++] = 8; /* bit depth */
    png[pos++] = 2; /* color type RGB */
    png[pos++] = 0; /* compression */
    png[pos++] = 0; /* filter */
    png[pos++] = 0; /* interlace */
    png_put_be32(png + pos, png_crc32(png + ihdr_start, 4 + 13)); pos += 4;

    /* IDAT */
    png_put_be32(png + pos, (uint32_t)idat_data_sz); pos += 4;
    size_t idat_start = pos;
    memcpy(png + pos, "IDAT", 4); pos += 4;
    png[pos++] = 0x78; /* zlib CMF */
    png[pos++] = 0x01; /* zlib FLG */

    uint32_t s1 = 1, s2 = 0;
    size_t rem = raw_sz;
    size_t row = 0, col_in_row = 0;
    while (rem > 0) {
        size_t bsz = rem > 65535 ? 65535 : rem;
        int is_last = (bsz == rem) ? 1 : 0;
        png[pos++] = (uint8_t)is_last;
        png[pos++] = (uint8_t)(bsz & 0xff);
        png[pos++] = (uint8_t)((bsz >> 8) & 0xff);
        png[pos++] = (uint8_t)(~bsz & 0xff);
        png[pos++] = (uint8_t)((~bsz >> 8) & 0xff);
        for (size_t k = 0; k < bsz; k++) {
            uint8_t b;
            if (col_in_row == 0) {
                b = 0; /* filter None */
            } else {
                b = rgb[row * 256 * 3 + (col_in_row - 1)];
            }
            png[pos++] = b;
            s1 = (s1 + b) % 65521u;
            s2 = (s2 + s1) % 65521u;
            col_in_row++;
            if (col_in_row == raw_row) { col_in_row = 0; row++; }
        }
        rem -= bsz;
    }
    uint32_t adler = (s2 << 16) | s1;
    png_put_be32(png + pos, adler); pos += 4;
    png_put_be32(png + pos, png_crc32(png + idat_start, 4 + idat_data_sz)); pos += 4;

    /* IEND */
    png_put_be32(png + pos, 0); pos += 4;
    memcpy(png + pos, "IEND", 4); pos += 4;
    png_put_be32(png + pos, png_crc32(png + pos - 4, 4)); pos += 4;

    free(rgb);
    if (pos != png_sz || row != 256 || col_in_row != 0) { free(png); return -1; }
    *out_png = png;
    *out_len = pos;
    return 0;
}

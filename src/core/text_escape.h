/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

/* Text that comes from outside (a slot label, a serial or the USB serial string of a device, a file name) must not reach
 * a terminal or a log file with its control characters, because an escape sequence or a line break in it could change
 * what a person reads. This header is not installed. */

#include <cstdint>
#include <cstdio>
#include <string>

namespace tectrosigner {

/* The characters that change the direction of the text or have no width, so that they can hide or reorder text. */
inline bool is_invisible(uint32_t cp) {
    return (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp == 0x200e || cp == 0x200f ||
           cp == 0x061c || (cp >= 0x200b && cp <= 0x200d) || cp == 0x2060 || cp == 0xfeff;
}

/**
 * Returns the text with every control character written as \xNN: the bytes below 0x20 (also the line break and the
 * tab), 0x7f, the C1 controls U+0080 to U+009F, and every byte that is not part of a valid UTF-8 character. The
 * backslash is written as two backslashes, so a text that contains \x0a stays different from a line break. The
 * bidirectional controls (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C) and the zero width characters
 * (U+200B to U+200D, U+2060, U+FEFF) are written as \u{XXXX}. Printable ASCII and other valid UTF-8 text stay as they
 * are.
 */
inline std::string escape_control(const std::string &text) {
    std::string out;
    out.reserve(text.size());
    auto put = [&](unsigned char b) {
        char buf[8];
        std::snprintf(buf, sizeof buf, "\\x%02x", static_cast<unsigned>(b));
        out += buf;
    };
    const size_t n = text.size();
    size_t i = 0;
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c < 0x20 || c == 0x7f) {
            put(c);
            i++;
        } else if (c == '\\') {
            out += "\\\\"; /* the backslash itself, so that the escaped text is unambiguous */
            i++;
        } else if (c < 0x80) {
            out += static_cast<char>(c);
            i++;
        } else {
            /* a multi byte UTF-8 character: its length, and the first byte must not be an overlong start */
            size_t len = 0;
            uint32_t cp = 0;
            if (c >= 0xc2 && c <= 0xdf) {
                len = 2;
                cp = c & 0x1f;
            } else if (c >= 0xe0 && c <= 0xef) {
                len = 3;
                cp = c & 0x0f;
            } else if (c >= 0xf0 && c <= 0xf4) {
                len = 4;
                cp = c & 0x07;
            }
            bool valid = len != 0 && i + len <= n;
            for (size_t k = 1; valid && k < len; k++) {
                const unsigned char cc = static_cast<unsigned char>(text[i + k]);
                if ((cc & 0xc0) != 0x80) {
                    valid = false;
                } else {
                    cp = (cp << 6) | (cc & 0x3f);
                }
            }
            if (valid && ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10ffff)) ||
                          (cp >= 0xd800 && cp <= 0xdfff))) {
                valid = false; /* overlong, too large or a surrogate */
            }
            if (valid && cp >= 0x80 && cp <= 0x9f) {
                valid = false; /* a C1 control, which some terminals act on */
            }
            if (!valid) {
                if (len >= 2 && i + len <= n && cp >= 0x80 && cp <= 0x9f) {
                    for (size_t k = 0; k < len; k++) {
                        put(static_cast<unsigned char>(text[i + k]));
                    }
                    i += len;
                } else {
                    put(c);
                    i++;
                }
            } else if (is_invisible(cp)) {
                char buf[16];
                std::snprintf(buf, sizeof buf, "\\u{%04X}", static_cast<unsigned>(cp));
                out += buf;
                i += len;
            } else {
                out.append(text, i, len);
                i += len;
            }
        }
    }
    return out;
}

}  // namespace tectrosigner

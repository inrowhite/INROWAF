/* Only a negative filter. The caller owns the two immutable tables.
 * Return 0 for excluded, 1 for a candidate, -1 for invalid arguments. */
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

EXPORT int inrowaf_scan_abi(void) { return 1; }

EXPORT int inrowaf_scan_v1(const unsigned char *p, size_t n,
                           const uint8_t *fold, size_t fold_len,
                           const uint32_t *suffix, size_t suffix_len) {
    if (!p || !fold || !suffix || fold_len != 256 || suffix_len != 16384)
        return -1;
    unsigned prev = 0, a = 0, b = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned c = fold[p[i]];
        if (!c || c >= 128) return 1;
        unsigned mark = suffix[b * 128u + c];
        if (mark && (mark == 1 || mark == 256u + a ||
                     mark == 65536u + prev * 128u + a)) return 1;
        prev = a;
        a = b;
        b = c;
    }
    return 0;
}

#ifndef HASH_TO_CURVE_SHIM_H
#define HASH_TO_CURVE_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Write a compressed or uncompressed SEC 1 point. Return zero on failure.
size_t h2c_hash(unsigned curve_bits, const uint8_t *dst, size_t dst_len,
                const uint8_t *msg, size_t msg_len, bool compressed,
                uint8_t *out, size_t out_len);

#endif

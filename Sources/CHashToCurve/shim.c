#include "shim.h"
#include <CCryptoBoringSSL_ec.h>

size_t h2c_hash(unsigned curve_bits, const uint8_t *dst, size_t dst_len,
                const uint8_t *msg, size_t msg_len, bool compressed,
                uint8_t *out, size_t out_len) {
    if (!dst || !dst_len || (!msg && msg_len) || !out) {
        return 0;
    }

    const EC_GROUP *group;
    int (*hash)(const EC_GROUP *, EC_POINT *, const uint8_t *, size_t,
                const uint8_t *, size_t);
    switch (curve_bits) {
        case 256:
            group = EC_group_p256();
            hash = EC_hash_to_curve_p256_xmd_sha256_sswu;
            break;
        case 384:
            group = EC_group_p384();
            hash = EC_hash_to_curve_p384_xmd_sha384_sswu;
            break;
        default:
            return 0;
    }

    // The named groups are static BoringSSL objects. Only the point is owned.
    EC_POINT *point = EC_POINT_new(group);
    if (!point) {
        return 0;
    }

    size_t written = 0;
    if (hash(group, point, dst, dst_len, msg, msg_len)) {
        point_conversion_form_t form = compressed ? POINT_CONVERSION_COMPRESSED
                                                  : POINT_CONVERSION_UNCOMPRESSED;
        written = EC_POINT_point2oct(group, point, form, out, out_len, NULL);
    }
    EC_POINT_free(point);
    return written;
}

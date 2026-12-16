# hash-to-curve-swift

Hash a message to a NIST curve point with an [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380.html#section-8.2) random-oracle suite. The same inputs always produce the same public point. Hashing does not give you a private key.

| Curve | Suite | Compressed bytes | Raw bytes |
| --- | --- | ---: | ---: |
| `.p256` (default) | `P256_XMD:SHA-256_SSWU_RO_` | 33 | 64 |
| `.p384` | `P384_XMD:SHA-384_SSWU_RO_` | 49 | 96 |

Both suites wrap the native BoringSSL hash-to-curve functions bundled with Swift Crypto.

## Point bytes

```swift
import Foundation
import hash_to_curve

let msg = Data("abc".utf8)
let dst = Data("Example-v1-P384_XMD:SHA-384_SSWU_RO_".utf8)
let compressed = try hashToCurve(dst: dst, msg: msg, curve: .p384)
let raw = try hashToCurve(dst: dst, msg: msg, curve: .p384, compressed: false)
```

Choose a nonempty domain separation tag (`dst`) unique to your protocol and suite, following [RFC 9380 §3.1](https://www.rfc-editor.org/rfc/rfc9380.html#section-3.1). The `curve` argument selects the suite. Omitting it keeps the original P-256 behavior.

- Compressed points contain a `0x02` or `0x03` prefix followed by `X`.
- With `compressed: false`, the result is `X || Y`. Both coordinates are fixed-width, big-endian values with leading zeros preserved.
- For uncompressed ANSI X9.63 bytes, use `Data([0x04]) + raw`.

## Apple Security.framework

On Apple platforms, use the same inputs to import the point as a public `SecKey` with [SecKeyCreateWithData](https://developer.apple.com/documentation/security/seckeycreatewithdata%28_%3A_%3A_%3A%29).

```swift
import Security

let publicKey = try hashToCurveSecKey(dst: dst, msg: msg, curve: .p384)
```

The helper adds the X9.63 prefix for you. It does not create a keypair or write to the keychain.

For ECDH with the Secure Enclave, generate a **separate private key** on the same curve using [SecKeyCreateRandomKey](https://developer.apple.com/documentation/security/seckeycreaterandomkey%28_%3A_%3A%29) and `kSecAttrTokenIDSecureEnclave`. [Apple DTS reports P-384 support via SecKey](https://developer.apple.com/forums/thread/862377). Handle key generation errors on the target device.

## Tests

Run `swift test` to check both encodings against [RFC 9380 Appendix J](https://www.rfc-editor.org/rfc/rfc9380.html#appendix-J), including empty messages. On Apple platforms the tests also verify the key class, curve size and X9.63 bytes exported by Security.framework.

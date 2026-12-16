import CHashToCurve
import Foundation

#if canImport(Security)
import Security
#endif

public enum HashToCurveError: Error {
    case underlyingCryptoError
}

/// RFC 9380 random-oracle suites for the NIST prime curves.
public enum HashToCurveSuite: Int, CaseIterable, Sendable {
    /// P256_XMD:SHA-256_SSWU_RO_
    case p256 = 256
    /// P384_XMD:SHA-384_SSWU_RO_
    case p384 = 384

    fileprivate func encodedPoint(dst: Data, msg: Data, compressed: Bool) throws -> Data {
        let coordinateSize = (rawValue + 7) / 8
        let size = 1 + (compressed ? coordinateSize : 2 * coordinateSize)
        var point = Data(count: size)
        let written = point.withUnsafeMutableBytes { output in
            dst.withUnsafeBytes { tag in
                msg.withUnsafeBytes { message in
                    h2c_hash(
                        UInt32(rawValue),
                        tag.bindMemory(to: UInt8.self).baseAddress, tag.count,
                        message.bindMemory(to: UInt8.self).baseAddress, message.count,
                        compressed, output.bindMemory(to: UInt8.self).baseAddress, output.count
                    )
                }
            }
        }
        guard written == size else { throw HashToCurveError.underlyingCryptoError }
        return point
    }
}

/// Hashes a message to P-256, preserving the original API.
public func hashToCurve(dst: Data, msg: Data, compressed: Bool = true) throws -> Data {
    try hashToCurve(dst: dst, msg: msg, curve: .p256, compressed: compressed)
}

/// Hashes a message to a curve point using a nonempty, protocol-specific domain separation tag.
/// Returns a compressed SEC 1 point by default. With `compressed: false`, returns fixed-width
/// big-endian `X || Y` without the uncompressed point prefix.
public func hashToCurve(
    dst: Data, msg: Data, curve: HashToCurveSuite, compressed: Bool = true
) throws -> Data {
    let point = try curve.encodedPoint(dst: dst, msg: msg, compressed: compressed)
    return compressed ? point : Data(point.dropFirst())
}

#if canImport(Security)
/// Imports the hashed point as a Security.framework public key.
/// This creates neither a private key nor a Secure Enclave keypair.
public func hashToCurveSecKey(
    dst: Data, msg: Data, curve: HashToCurveSuite = .p256
) throws -> SecKey {
    let x963 = try curve.encodedPoint(dst: dst, msg: msg, compressed: false)
    let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass: kSecAttrKeyClassPublic,
        kSecAttrKeySizeInBits: curve.rawValue,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateWithData(x963 as CFData, attributes as CFDictionary, &error) else {
        if let error { throw error.takeRetainedValue() }
        throw HashToCurveError.underlyingCryptoError
    }
    return key
}
#endif

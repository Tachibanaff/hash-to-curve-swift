import Foundation
import XCTest
import hash_to_curve

#if canImport(Security)
import Security
#endif

final class HashToCurveTests: XCTestCase {
    func testOriginalAPIPreservesLeadingZero() throws {
        // Cross-checked with @noble/curves. The first byte of X must stay at the front.
        let dst = Data("QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_".utf8)
        let msg = Data("padding-327".utf8)
        let x = "00cd96bda012cff86f5b2424439a630dfaae60747d67ea907758eb3a5399a2f8"
        let y = "22459c7b77cfff5f23bc7eaea7c354e15e428bdc0c7ee4c733213b8f1dccb40c"
        XCTAssertEqual(try hashToCurve(dst: dst, msg: msg).hex, "02" + x)
        XCTAssertEqual(try hashToCurve(dst: dst, msg: msg, compressed: false).hex, x + y)
    }

    func testRejectsEmptyDomainTag() {
        for curve in HashToCurveSuite.allCases {
            XCTAssertThrowsError(try hashToCurve(dst: Data(), msg: Data(), curve: curve))
        }
    }

    func testOversizeDomainTagAndBinaryMessage() throws {
        // RFC 9380 Section 5.3.3. Expected value verified with @noble/curves.
        let point = try hashToCurve(
            dst: Data(repeating: 0x61, count: 256), msg: Data([0, 1, 255]), curve: .p384
        )
        XCTAssertEqual(
            point.hex,
            "0261432b65aa0e8ba5dedf2cec8c0069987d151de7dde527efa3e41652e60a2d9fe62d19dd7b0bc742050f9a3603b8dd73"
        )
    }

    #if canImport(Security)
    func testSecurityPublicKeyRoundTrip() throws {
        for curve in HashToCurveSuite.allCases {
            let dst = Data("test-public-key-\(curve.rawValue)".utf8)
            let msg = Data("abc".utf8)
            let key = try hashToCurveSecKey(dst: dst, msg: msg, curve: curve)
            let attributes = try XCTUnwrap(SecKeyCopyAttributes(key) as? [CFString: Any])
            XCTAssertEqual(attributes[kSecAttrKeyClass] as? String, kSecAttrKeyClassPublic as String)
            XCTAssertEqual(attributes[kSecAttrKeySizeInBits] as? Int, curve.rawValue)
            let raw = try hashToCurve(dst: dst, msg: msg, curve: curve, compressed: false)
            let x963 = try XCTUnwrap(SecKeyCopyExternalRepresentation(key, nil) as Data?)
            XCTAssertEqual(x963, Data([0x04]) + raw)
        }
    }
    #endif

    // RFC 9380, Appendix J.1.1
    func testP256Vectors() throws {
        try checkVectors(.p256, dst: "QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_", points: [
            (
                "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
                "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415"
            ),
            (
                "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
                "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e"
            ),
            (
                "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
                "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3"
            ),
            (
                "4be61ee205094282ba8a2042bcb48d88dfbb609301c49aa8b078533dc65a0b5d",
                "98f8df449a072c4721d241a3b1236d3caccba603f916ca680f4539d2bfb3c29e"
            ),
            (
                "457ae2981f70ca85d8e24c308b14db22f3e3862c5ea0f652ca38b5e49cd64bc5",
                "ecb9f0eadc9aeed232dabc53235368c1394c78de05dd96893eefa62b0f4757dc"
            ),
        ])
    }

    // RFC 9380, Appendix J.2.1
    func testP384Vectors() throws {
        try checkVectors(.p384, dst: "QUUX-V01-CS02-with-P384_XMD:SHA-384_SSWU_RO_", points: [
            (
                "eb9fe1b4f4e14e7140803c1d99d0a93cd823d2b024040f9c067a8eca1f5a2eeac9ad604973527a356f3fa3aeff0e4d83",
                "0c21708cff382b7f4643c07b105c2eaec2cead93a917d825601e63c8f21f6abd9abc22c93c2bed6f235954b25048bb1a"
            ),
            (
                "e02fc1a5f44a7519419dd314e29863f30df55a514da2d655775a81d413003c4d4e7fd59af0826dfaad4200ac6f60abe1",
                "01f638d04d98677d65bef99aef1a12a70a4cbb9270ec55248c04530d8bc1f8f90f8a6a859a7c1f1ddccedf8f96d675f6"
            ),
            (
                "bdecc1c1d870624965f19505be50459d363c71a699a496ab672f9a5d6b78676400926fbceee6fcd1780fe86e62b2aa89",
                "57cf1f99b5ee00f3c201139b3bfe4dd30a653193778d89a0accc5e0f47e46e4e4b85a0595da29c9494c1814acafe183c"
            ),
            (
                "03c3a9f401b78c6c36a52f07eeee0ec1289f178adf78448f43a3850e0456f5dd7f7633dd31676d990eda32882ab486c0",
                "cc183d0d7bdfd0a3af05f50e16a3f2de4abbc523215bf57c848d5ea662482b8c1f43dc453a93b94a8026db58f3f5d878"
            ),
            (
                "7b18d210b1f090ac701f65f606f6ca18fb8d081e3bc6cbd937c5604325f1cdea4c15c10a54ef303aabf2ea58bd9947a4",
                "ea857285a33abb516732915c353c75c576bf82ccc96adb63c094dde580021eddeafd91f8c0bfee6f636528f3d0c47fd2"
            ),
        ])
    }

    private func checkVectors(
        _ curve: HashToCurveSuite, dst: String, points: [(x: String, y: String)],
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        let messages = [
            "", "abc", "abcdef0123456789",
            "q128_" + String(repeating: "q", count: 128),
            "a512_" + String(repeating: "a", count: 512),
        ]
        XCTAssertEqual(messages.count, points.count, file: file, line: line)
        let tag = Data(dst.utf8)
        for (message, point) in zip(messages, points) {
            let msg = Data(message.utf8)
            let label = "\(curve), message length \(msg.count)"
            let raw = try hashToCurve(dst: tag, msg: msg, curve: curve, compressed: false)
            XCTAssertEqual(raw.hex, point.x + point.y, label, file: file, line: line)
            let compressed = try hashToCurve(dst: tag, msg: msg, curve: curve)
            let odd = try XCTUnwrap(point.y.last?.hexDigitValue) % 2 == 1
            XCTAssertEqual(compressed.hex, (odd ? "03" : "02") + point.x, label, file: file, line: line)
        }
    }
}

private extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

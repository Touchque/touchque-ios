//
//  Fixtures.swift
//  The shared test files the server and the other SDKs check too, in
//  `fixtures/` next to Package.swift, or one directory up. A missing file
//  fails the test that reads it: the file is what the test checks.
//

import Foundation
import XCTest

enum Fixtures {
    static func json(_ name: String, file: StaticString = #filePath, line: UInt = #line) throws -> [String: Any] {
        let package = URL(fileURLWithPath: #filePath) // <package>/Tests/TouchqueTests/Fixtures.swift
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let candidates = [package, package.deletingLastPathComponent()].map { $0.appendingPathComponent("fixtures/\(name)") }
        let url = try XCTUnwrap(candidates.first { FileManager.default.fileExists(atPath: $0.path) },
                                "fixtures/\(name) not found in \(candidates.map(\.path))", file: file, line: line)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any], file: file, line: line)
    }
}

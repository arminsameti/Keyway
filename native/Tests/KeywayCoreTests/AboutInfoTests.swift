import XCTest
@testable import KeywayCore

final class AboutInfoTests: XCTestCase {
    private func engine(_ name: String, active: String) -> EngineInfo {
        EngineInfo(name: name.lowercased(), displayName: name, installed: [], active: active, version: "", latest: nil,
                   updateAvailable: false, checkedAt: nil, checkError: nil, protocols: [])
    }

    func testDetailsListTheAppSystemAndInstalledEngines() {
        let text = AboutInfo.details(version: "0.8.0", system: "Version 15.1 (arm64)",
                                     engines: [engine("Xray core", active: "v25.10.15"), engine("sing-box", active: "")])
        XCTAssertEqual(text, "Keyway 0.8.0\nmacOS Version 15.1 (arm64)\nXray core v25.10.15")
    }

    func testReleaseNotesLinkToThatReleaseOrTheList() {
        XCTAssertEqual(AboutInfo.releaseNotes(version: "0.8.0").absoluteString,
                       "https://github.com/arminsameti/Keyway/releases/tag/v0.8.0")
        XCTAssertEqual(AboutInfo.releaseNotes(version: "dev").absoluteString,
                       "https://github.com/arminsameti/Keyway/releases")
    }
}

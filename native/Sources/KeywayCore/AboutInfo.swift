import Foundation

/// What the About window links to and copies into bug reports.
public enum AboutInfo {
    public static let website = URL(string: "https://arminsameti.github.io/Keyway/")!
    public static let repository = URL(string: "https://github.com/arminsameti/Keyway")!
    public static let newIssue = repository.appendingPathComponent("issues/new/choose")

    /// Notes for this release; a build without an x.y.z version gets the list.
    public static func releaseNotes(version: String) -> URL {
        let releases = repository.appendingPathComponent("releases")
        let numbered = version.range(of: #"^\d+\.\d+\.\d+$"#, options: .regularExpression) != nil
        return numbered ? releases.appendingPathComponent("tag/v\(version)") : releases
    }

    /// App, system and installed engine versions. No servers or settings.
    public static func details(version: String, system: String, engines: [EngineInfo]) -> String {
        let installed = engines.filter { !$0.active.isEmpty }.map { "\($0.displayName) \($0.active)" }
        return (["Keyway \(version)", "macOS \(system)"] + installed).joined(separator: "\n")
    }
}

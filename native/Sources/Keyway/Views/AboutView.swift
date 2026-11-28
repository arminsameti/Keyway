import AppKit
import SwiftUI
import KeywayCore

/// The About window: version, project links, engines and license.
struct AboutView: View {
    @Environment(AppModel.self) private var model
    @State private var copied = false

    /// "dev" when run outside the app bundle.
    private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"

    var body: some View {
        VStack(spacing: 14) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 88, height: 88)
                .accessibilityHidden(true)
            VStack(spacing: 3) {
                Text("Keyway").font(.system(size: 22, weight: .bold))
                Text("Version \(version)").font(.system(size: 12)).foregroundStyle(Palette.secondary).textSelection(.enabled)
            }
            Text("A native macOS proxy client with proxy chaining.")
                .font(.system(size: 13)).multilineTextAlignment(.center)
            HStack(spacing: 14) {
                Link("Website", destination: AboutInfo.website)
                Link("GitHub", destination: AboutInfo.repository)
                Link("Release Notes", destination: AboutInfo.releaseNotes(version: version))
                Link("Report an Issue", destination: AboutInfo.newIssue)
            }
            .font(.system(size: 12))
            if !model.engines.isEmpty {
                // The backend leaves Tor out until the user turns it on.
                Text("Works with \(model.engines.map(\.displayName).formatted(.list(type: .and))). Engines are downloaded separately and have their own licenses.")
                    .font(.system(size: 11)).foregroundStyle(Palette.secondary)
                    .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            }
            Button(copied ? "Copied" : "Copy Version Details", action: copy)
            Text("MIT License").font(.system(size: 11)).foregroundStyle(Palette.secondary)
        }
        .padding(24)
        .frame(width: 380)
        .tint(Palette.accent)
    }

    private func copy() {
        #if arch(arm64)
        let arch = "arm64"
        #else
        let arch = "x86_64"
        #endif
        let system = "\(ProcessInfo.processInfo.operatingSystemVersionString) (\(arch))"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(AboutInfo.details(version: version, system: system, engines: model.engines), forType: .string)
        copied = true
    }
}

import AppKit

struct Snapshot: Decodable {
    let state: String
    let at: UInt64

    static func display(_ data: Data?, now: UInt64) -> (String, String) {
        guard let data, let s = try? JSONDecoder().decode(Self.self, from: data),
              s.at <= now, now - s.at <= 15 else { return ("questionmark.circle", "unknown") }
        switch s.state {
        case "up": return ("lock.shield.fill", s.state)
        case "connecting", "retrying", "reloading": return ("arrow.triangle.2.circlepath", s.state)
        case "down", "unconfigured", "denied": return ("shield.slash", s.state)
        default: return ("questionmark.circle", "unknown")
        }
    }
}

@MainActor final class Tray: NSObject, NSApplicationDelegate {
    private var item: NSStatusItem?
    private var previous = ""
    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        update()
        let timer = Timer(timeInterval: 5, target: self, selector: #selector(update), userInfo: nil, repeats: true)
        timer.tolerance = 1
        RunLoop.main.add(timer, forMode: .common)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(update), name: NSWorkspace.didWakeNotification, object: nil)
    }
    @objc private func update() {
        let file = URL(fileURLWithPath: "/private/var/run/io.github.kimjooyoon.wtn-vpn.json")
        let (symbol, state) = Snapshot.display(try? Data(contentsOf: file), now: UInt64(Date().timeIntervalSince1970))
        guard state != previous, let button = item?.button else { return }
        previous = state
        let label = "WTN VPN · " + state
        button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
        button.image?.isTemplate = true
        button.toolTip = label
        button.isEnabled = false
    }
}

if CommandLine.arguments.dropFirst() == ["--self-test"] {
    let sample = Data(#"{"at":100,"state":"up"}"#.utf8)
    precondition(Snapshot.display(sample, now: 115).1 == "up")
    precondition(Snapshot.display(sample, now: 116).1 == "unknown")
    precondition(Snapshot.display(sample, now: 99).1 == "unknown")
    precondition(Snapshot.display(nil, now: 100).1 == "unknown")
    print(#"{"tray":"ok"}"#)
} else {
    let app = NSApplication.shared
    let tray = Tray()
    app.setActivationPolicy(.accessory)
    app.delegate = tray
    app.run()
}

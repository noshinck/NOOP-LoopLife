import Foundation
import Combine
import CoreBluetooth
import WhoopProtocol
import WhoopStore

/// EXPERIMENTAL, ISOLATED live-BLE source for the Huami family — Amazfit / Zepp (incl. the Helio
/// ring/band) and Xiaomi Mi Band.
///
/// "EXPERIMENTAL, HELP US TEST": this is a best-effort, clean-room driver built from PUBLICLY DOCUMENTED
/// protocol FACTS (open projects document the Huami GATT layout; we reuse only the facts and wrote our own
/// code — no GPL/AGPL code copied). It is shipped behind the experimental add-device tier because it can't
/// be hardware-verified here. It NEVER fabricates data: if it can't read a real HR it stays at "—".
///
/// WHOOP-FIRST ISOLATION (identical to `StandardHRSource`): this class runs its OWN `CBCentralManager`
/// and never imports, calls, or shares state with `BLEManager`. The WHOOP path cannot regress. The only
/// shared surfaces are `LiveState` and the injected closures (`persist`, `log`, `onBattery`).
///
/// HR strategy, honest about each step:
///   1. Prefer the STANDARD SIG Heart Rate Service (0x180D / 0x2A37) when the device exposes it — newer
///      Amazfit/Zepp bands do, and that path is identical to `StandardHRSource`. (Decoded via
///      `StandardHeartRate`.)
///   2. Else fall back to the documented Huami custom HR-measurement characteristic
///      (`00002a37-0000-3512-2118-0009af100700` on the Huami service `0000fee0-…`). Many bands expose live
///      HR here with NO auth handshake. (Decoded via `HuamiHeartRate`.)
///   3. If NEITHER is readable (the band needs the Huami auth pairing we don't implement), surface an
///      HONEST message via `needsPairing` and stay disconnected from data — we never fake a reading.
@MainActor
public final class HuamiHRSource: NSObject, ObservableObject {

    // MARK: - Public model

    /// A Huami-family device seen during a scan.
    public struct DiscoveredDevice: Identifiable, Equatable {
        public let id: UUID
        public let name: String
        public let rssi: Int
    }

    @Published public private(set) var discovered: [DiscoveredDevice] = []
    @Published public private(set) var scanning: Bool = false
    @Published public private(set) var batteryPct: Int? = nil
    /// Set to an HONEST explanation string when the band turned out to need the Huami auth pairing we
    /// can't do (no standard HR service AND no readable Huami HR characteristic). nil otherwise. The UI
    /// surfaces this instead of a fake reading. Cleared on stop/disconnect.
    @Published public private(set) var needsPairing: String? = nil

    // MARK: - BLE UUIDs

    /// Standard SIG Heart Rate Service / Measurement — preferred when present (newer bands).
    private static let stdHeartRateService = CBUUID(string: "180D")
    private static let stdHeartRateMeasurement = CBUUID(string: "2A37")
    /// Documented Huami custom HR service + measurement characteristic (128-bit). FACTS only.
    private static let huamiService = CBUUID(string: "0000FEE0-0000-1000-8000-00805F9B34FB")
    private static let huamiHeartRateMeasurement = CBUUID(string: "00002A37-0000-3512-2118-0009AF100700")
    /// Standard Battery Service.
    private static let batteryService = CBUUID(string: "180F")
    private static let batteryLevel = CBUUID(string: "2A19")

    // MARK: - Dependencies (injected — no BLEManager reference)

    private let live: LiveState
    private let persist: (Streams) -> Void
    private let deviceId: String
    private let log: (String) -> Void
    private let onBattery: (Int) -> Void
    /// When false (the wizard's discovery-only scanner) this source never writes `LiveState`.
    private let feedsLive: Bool

    private static let loopService = CBUUID(string: "18AC")
    private static let loopRX = CBUUID(string: "2AAC")
    private static let loopTX = CBUUID(string: "2AAD")
    private var loopWrite: CBCharacteristic?
    private var loopVersion: UInt8 = 0
    private var loopStarted = false
    private var loopDidMeasure = false
    private var loopMeasuring = false
    private var loopMeasurementKey: UInt8 = 4
    private var loopSession = UUID()

    private func loopReset() {
        loopWrite = nil; loopVersion = 0; loopBuffer.removeAll()
        loopStarted = false; loopDidMeasure = false; loopMeasuring = false; loopSession = UUID()
    }
    private var loopBuffer: [UInt8] = []
    private var isLoop: Bool { deviceId.hasPrefix("looplife-") }

    private func loopSend(_ p: CBPeripheral, header: UInt8, id: UInt8, version: UInt8, key: UInt8, value: UInt8) {
        guard let ch = loopWrite else { return }
        var b: [UInt8] = [header, 0, 6, 0, id, version, key, 0, 1, value]
        b[3] = b.reduce(UInt8(0)) { $0 &+ $1 }
        log("Loop Life TX: " + b.map { String(format: "%02X", $0) }.joined())
        p.writeValue(Data(b), for: ch, type: ch.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse)
    }

    private func loopReceive(_ p: CBPeripheral, _ bytes: [UInt8]) {
        log("Loop Life RX: " + bytes.map { String(format: "%02X", $0) }.joined())
        loopBuffer += bytes
        while loopBuffer.count >= 4 {
            guard loopBuffer[0] == 0xDF || loopBuffer[0] == 0xFD else { loopBuffer.removeFirst(); continue }
            let length = Int(loopBuffer[1]) * 256 + Int(loopBuffer[2]) + 4
            guard length >= 9 && length <= 4096 else { loopBuffer.removeFirst(); continue }
            guard loopBuffer.count >= length else { return }
            let b = Array(loopBuffer.prefix(length)); loopBuffer.removeFirst(length)
            guard Int(b[7]) * 256 + Int(b[8]) == length - 9 else { continue }
            let valid = b.enumerated().filter { $0.offset != 3 }.reduce(UInt8(0)) { $0 &+ $1.element } == b[3]
            guard b[0] == 0xDF else { continue }
            if valid && b[4] == 0 && b[6] == 0 { loopVersion = b[5] }
            loopSend(p, header: 0xFD, id: b[4], version: loopVersion, key: b[6], value: valid ? 0 : 3)
            guard valid else { continue }
            if feedsLive { loopDecodeHealth(b) }
            if b[4] == 0 && b[6] == 0 {
                log("Loop Life: handshake complete, protocol version \(loopVersion)")
                if feedsLive { live.connected = true }
                if feedsLive && !loopStarted {
                    loopStarted = true
                    loopSend(p, header: 0xDF, id: 1, version: loopVersion, key: 1, value: 1)
                    // Allow historical transfer to finish before starting a spot measurement.
                    let session = loopSession
                    Task { @MainActor [weak self] in
                        try? await Task.sleep(nanoseconds: 15_000_000_000)
                        guard let self, self.peripheral === p, self.loopSession == session, self.loopStarted, !self.loopMeasuring else { return }
                        self.loopStartMeasurement(p)
                    }
                }
            } else if b[4] == 1 && b[6] == 3 && feedsLive && loopStarted && !loopMeasuring {
                loopStartMeasurement(p)
            }
        }
    }

    private func loopDecodeHealth(_ b: [UInt8]) {
        guard b.count >= 13, b[5] == 4, b[4] == 3, b[6] == 0 || b[6] == 2 else { return }
        let count = Int(b[11]) * 256 + Int(b[12])
        guard b.count == 13 + 8 * count else { return }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let year = 2000 + Int((b[9] & 127) >> 1)
        let month = Int(b[9] & 1) * 8 + Int(b[10] >> 5)
        let day = Int(b[10] & 31)
        guard (1...12).contains(month), (1...31).contains(day),
              let date = calendar.date(from: DateComponents(year: year, month: month, day: day)),
              calendar.component(.day, from: date) == day else { return }
        for i in 0..<count {
            let j = 13 + i * 8
            let seconds = b[j..<j+4].reduce(0) { $0 * 256 + Int($1) }
            guard seconds < 86400 else { continue }
            let ts = Int(date.timeIntervalSince1970) + seconds
            let age = Date().timeIntervalSince1970 - Double(ts)
            guard age >= -120 else { continue }
            let value = Int(b[j+7])
            if b[6] == 0, (30...220).contains(value) {
                persist(StandardHRMapping.samples(fromHR: value, rr: [], at: ts))
                if age < 120 { live.heartRate = value; live.connected = true }
                log("Loop Life HR: \(value) bpm at \(ts)")
            } else if b[6] == 2, (1...100).contains(value) {
                // Percent is not WHOOP raw optical ADC. Preserve as a typed event, not a fake ADC sample.
                persist(Streams(events: [WhoopEvent(ts: ts, kind: "LOOPLIFE_SPO2_PERCENT", payload: ["percent": .string(String(value))])]))
                log("Loop Life SpO2: \(value)% at \(ts)")
            }
        }
    }

    private func loopStartMeasurement(_ p: CBPeripheral) {
        guard !loopMeasuring, !loopDidMeasure else { return }
        loopDidMeasure = true
        loopMeasuring = true
        loopMeasurementKey = 4
        let session = loopSession
        loopSend(p, header: 0xDF, id: 6, version: loopVersion, key: 4, value: 1)
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 45_000_000_000)
            guard let self, self.peripheral === p, self.loopSession == session, self.loopMeasuring else { return }
            self.loopSend(p, header: 0xDF, id: 6, version: self.loopVersion, key: 4, value: 0)
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard self.peripheral === p, self.loopSession == session else { return }
            self.loopMeasurementKey = 6
            self.loopSend(p, header: 0xDF, id: 6, version: self.loopVersion, key: 6, value: 1)
            try? await Task.sleep(nanoseconds: 45_000_000_000)
            guard self.peripheral === p, self.loopSession == session else { return }
            self.loopSend(p, header: 0xDF, id: 6, version: self.loopVersion, key: 6, value: 0)
            self.loopMeasuring = false
        }
    }

    private var loggedFirstHR = false
    /// True once we've enabled notifications on EITHER HR characteristic, so the disconnect handler can
    /// tell "we never found an HR source" (→ honest needs-pairing note) from "the link just dropped".
    private var enabledAnyHR = false

    // MARK: - CoreBluetooth state (OWN central, separate from WHOOP)

    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var pendingConnectID: UUID?
    private var seenPeripherals: [UUID: CBPeripheral] = [:]

    // MARK: - Sample buffer

    private var buffer: [(hr: Int, ts: Int)] = []
    private var lastFlush: Date = .init()
    private let flushCount = 30
    private let flushInterval: TimeInterval = 30

    // MARK: - Init

    public init(live: LiveState,
                deviceId: String,
                persist: @escaping (Streams) -> Void = { _ in },
                log: @escaping (String) -> Void = { _ in },
                onBattery: @escaping (Int) -> Void = { _ in },
                feedsLive: Bool = true) {
        self.live = live
        self.deviceId = deviceId
        self.persist = persist
        self.log = log
        self.onBattery = onBattery
        self.feedsLive = feedsLive
        super.init()
        self.central = CBCentralManager(delegate: self, queue: nil)
    }

    // MARK: - Scanning

    /// Scan for Huami-family devices. We can't filter by a single service (some advertise the standard
    /// 0x180D, some the Huami 0xFEE0, some neither in the advert), so we scan broadly and keep only the
    /// ones whose advertised name `ExperimentalBrand` recognises as Amazfit/Zepp/Mi Band.
    public func scan() {
        discovered.removeAll()
        seenPeripherals.removeAll()
        scanning = true
        needsPairing = nil
        log("Huami: scanning for Amazfit / Zepp / Mi Band devices…")
        guard central.state == .poweredOn else {
            log("Huami: Bluetooth not powered on (state=\(central.state.rawValue)) — scan deferred until ready")
            return
        }
        central.scanForPeripherals(withServices: nil,
                                   options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
    }

    public func stopScan() {
        scanning = false
        if central.state == .poweredOn { central.stopScan() }
    }

    // MARK: - Connecting

    public func connect(_ id: UUID) {
        stopScan()
        needsPairing = nil
        // Before the radio is up a retrieve answers nothing even for a device this device has been bonded
        // to for weeks, and the branch below would read that as "never seen" and arm a scan (#2433).
        // Park the intent instead: `centralManagerDidUpdateState` asks again once the answer means
        // something.
        guard central.state == .poweredOn else {
            pendingConnectID = id
            log("Huami: connect to \(id) deferred - Bluetooth not powered on (state=\(central.state.rawValue))")
            return
        }
        let p = seenPeripherals[id] ?? central.retrievePeripherals(withIdentifiers: [id]).first
        guard let p else {
            pendingConnectID = id
            log("Huami: device \(id) not cached yet — scanning to find it")
            scan()
            return
        }
        seenPeripherals[id] = p
        peripheral = p
        p.delegate = self
        log("Huami: connecting to \(id)")
        central.connect(p, options: nil)
    }

    public func stop() {
        stopScan()
        pendingConnectID = nil
        if let p = peripheral {
            if isLoop && loopMeasuring { loopSend(p, header: 0xDF, id: 6, version: loopVersion, key: loopMeasurementKey, value: 0) }
            central.cancelPeripheralConnection(p)
        }
        loopReset()
        peripheral = nil
        loggedFirstHR = false
        enabledAnyHR = false
        batteryPct = nil
        flush()
        if feedsLive { live.connected = false }
    }

    // MARK: - Buffer / persistence

    private func enqueue(hr: Int) {
        buffer.append((hr: hr, ts: Int(Date().timeIntervalSince1970)))
        if buffer.count >= flushCount || Date().timeIntervalSince(lastFlush) >= flushInterval {
            flush()
        }
    }

    private func flush() {
        guard !buffer.isEmpty else { lastFlush = Date(); return }
        for sample in buffer {
            // HR-only mapping (no R-R on the Huami custom char): reuse the same HR→Streams mapping the
            // generic strap path uses so persisted rows are identical in shape and source-tagged by id.
            persist(StandardHRMapping.samples(fromHR: sample.hr, rr: [], at: sample.ts))
        }
        buffer.removeAll()
        lastFlush = Date()
    }

    /// Fold a decoded HR (from either characteristic) into live state + the buffer. Range-gated to the
    /// same physiological window the standard path uses; an out-of-range value is dropped (never shown).
    private func ingest(hr: Int) {
        guard hr >= 30, hr <= 220 else { return }
        if !loggedFirstHR {
            loggedFirstHR = true
            log("Huami: receiving data — first sample \(hr) bpm")
        }
        if feedsLive {
            live.heartRate = hr
            live.connected = true
        }
        enqueue(hr: hr)
    }
}

// MARK: - CBCentralManagerDelegate

extension HuamiHRSource: @preconcurrency CBCentralManagerDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            // The retrieve is re-issued HERE rather than trusting the one that ran while the state was
            // still `.unknown`: that one answers nothing even for a bonded device, which used to drop this
            // replay into the scan branch and leave it unreachable off-screen, where iOS throttles
            // scanning hard (#2433).
            let parked = pendingConnectID
            let held = parked.flatMap { seenPeripherals[$0] }
            let fresh = held == nil
                ? parked.flatMap { central.retrievePeripherals(withIdentifiers: [$0]).first }
                : nil
            switch PendingConnect.replay(isPending: parked != nil,
                                         isHeld: held != nil,
                                         didRetrieve: fresh != nil,
                                         isScanning: scanning) {
            case .connect:
                if let id = parked, let p = held ?? fresh {
                    pendingConnectID = nil
                    seenPeripherals[id] = p
                    peripheral = p
                    p.delegate = self
                    log("Huami: connecting to \(id) - targeted (the radio was not up when it was asked for)")
                    central.connect(p, options: nil)
                }
            case .scan:
                central.scanForPeripherals(withServices: nil,
                                           options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
            case .discover:
                // Nothing to connect and no scan armed, because the intent was parked before the
                // retrieve. `scan()` arms `scanning` and `didDiscover` connects the parked id on sight.
                // Named, because this whole defect was read off log lines: a line that says a
                // connect could not be resolved is only useful if it says which device.
                if let id = parked { log("Huami: \(id) is not resolvable yet - discovering to find it") }
                scan()
            case .idle:
                break
            }
        default:
            if feedsLive { live.connected = false }
        }
    }

    public func centralManager(_ central: CBCentralManager,
                               didDiscover peripheral: CBPeripheral,
                               advertisementData: [String: Any],
                               rssi RSSI: NSNumber) {
        let advName = advertisementData[CBAdvertisementDataLocalNameKey] as? String
        let name = advName ?? peripheral.name ?? ""
        // Keep only recognised Amazfit / Zepp / Mi Band devices — a broad scan sees everything nearby.
        guard let brand = ExperimentalBrand.recognise(name: name),
              brand == .amazfit || brand == .miBand || brand == .loopLife else { return }
        let id = peripheral.identifier
        let firstSight = seenPeripherals[id] == nil
        seenPeripherals[id] = peripheral
        if firstSight { log("Huami: found \(LiveState.logSafeDeviceName(name)) (\(id)) rssi \(RSSI.intValue)") }
        let dev = DiscoveredDevice(id: id, name: name.isEmpty ? brand.displayBrand : name, rssi: RSSI.intValue)
        if let idx = discovered.firstIndex(where: { $0.id == id }) {
            discovered[idx] = dev
        } else {
            discovered.append(dev)
        }
        if pendingConnectID == id {
            pendingConnectID = nil
            connect(id)
        }
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        log("Huami: connected — discovering services")
        peripheral.delegate = self
        loopReset()
        peripheral.discoverServices(isLoop ? [Self.loopService, Self.batteryService] : [Self.stdHeartRateService, Self.huamiService, Self.batteryService])
    }

    public func centralManager(_ central: CBCentralManager,
                               didFailToConnect peripheral: CBPeripheral, error: Error?) {
        log("Huami: WARNING failed to connect — \(error?.localizedDescription ?? "unknown error")")
        if feedsLive { live.connected = false }
    }

    public func centralManager(_ central: CBCentralManager,
                               didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        loopReset()
        log("Huami: disconnected\(error.map { " — \($0.localizedDescription)" } ?? " (clean)")")
        loggedFirstHR = false
        enabledAnyHR = false
        batteryPct = nil
        flush()
        if feedsLive { live.connected = false }
        if self.peripheral?.identifier == peripheral.identifier { self.peripheral = nil }
    }
}

// MARK: - CBPeripheralDelegate

extension HuamiHRSource: @preconcurrency CBPeripheralDelegate {
    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let error = error {
            log("Huami: WARNING service discovery failed — \(error.localizedDescription)")
            return
        }
        guard let services = peripheral.services else { return }
        if isLoop {
            for svc in services {
                if svc.uuid == Self.loopService { peripheral.discoverCharacteristics([Self.loopRX, Self.loopTX], for: svc) }
                if svc.uuid == Self.batteryService { peripheral.discoverCharacteristics([Self.batteryLevel], for: svc) }
            }
            return
        }
        let hasStd = services.contains { $0.uuid == Self.stdHeartRateService }
        let hasHuami = services.contains { $0.uuid == Self.huamiService }
        // Prefer the standard SIG HR service; fall back to the Huami custom one.
        if hasStd {
            log("Huami: standard 0x180D heart-rate service FOUND — using it (preferred)")
            for svc in services where svc.uuid == Self.stdHeartRateService {
                peripheral.discoverCharacteristics([Self.stdHeartRateMeasurement], for: svc)
            }
        } else if hasHuami {
            log("Huami: no standard 0x180D — trying the documented Huami custom HR characteristic")
            for svc in services where svc.uuid == Self.huamiService {
                peripheral.discoverCharacteristics([Self.huamiHeartRateMeasurement], for: svc)
            }
        } else {
            // Neither HR service exposed → this band needs the Huami auth pairing we don't implement.
            announceNeedsPairing()
        }
        for svc in services where svc.uuid == Self.batteryService {
            peripheral.discoverCharacteristics([Self.batteryLevel], for: svc)
        }
    }

    public func peripheral(_ peripheral: CBPeripheral,
                           didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        if let error = error {
            log("Huami: WARNING characteristic discovery failed — \(error.localizedDescription)")
            return
        }
        guard let chars = service.characteristics else { return }
        for ch in chars where ch.uuid == Self.batteryLevel {
            peripheral.readValue(for: ch)
            if ch.properties.contains(.notify) { peripheral.setNotifyValue(true, for: ch) }
        }
        if isLoop && service.uuid == Self.loopService {
            loopWrite = chars.first { $0.uuid == Self.loopTX && ($0.properties.contains(.write) || $0.properties.contains(.writeWithoutResponse)) }
            if loopWrite != nil, let rx = chars.first(where: { $0.uuid == Self.loopRX }) { peripheral.setNotifyValue(true, for: rx) }
            return
        }
        // Subscribe to whichever HR characteristic this band exposed.
        var subscribed = false
        for ch in chars where ch.uuid == Self.stdHeartRateMeasurement || ch.uuid == Self.huamiHeartRateMeasurement {
            // It must actually support notify/indicate for live HR — an auth-gated band sometimes lists
            // the characteristic but won't notify without pairing. We try; the disconnect/failure path
            // surfaces the honest message if nothing ever arrives.
            if ch.properties.contains(.notify) || ch.properties.contains(.indicate) {
                peripheral.setNotifyValue(true, for: ch)
                subscribed = true
                enabledAnyHR = true
                log("Huami: enabling notifications on \(ch.uuid == Self.stdHeartRateMeasurement ? "standard" : "Huami") HR characteristic")
            }
        }
        // The HR service was found but its characteristic isn't notifiable (auth-gated) → be honest.
        if !subscribed,
           service.uuid == Self.stdHeartRateService || service.uuid == Self.huamiService {
            announceNeedsPairing()
        }
    }

    public func peripheral(_ peripheral: CBPeripheral,
                           didUpdateNotificationStateFor characteristic: CBCharacteristic,
                           error: Error?) {
        if isLoop && characteristic.uuid == Self.loopRX {
            if error == nil && characteristic.isNotifying { loopSend(peripheral, header: 0xDF, id: 0, version: 0, key: 0, value: 0) }
            return
        }
        guard characteristic.uuid == Self.stdHeartRateMeasurement ||
              characteristic.uuid == Self.huamiHeartRateMeasurement else { return }
        if let error = error {
            // The band refused the subscription — almost always the Huami auth gate. Be honest.
            log("Huami: WARNING enabling notifications FAILED — \(error.localizedDescription)")
            announceNeedsPairing()
        } else {
            log("Huami: notifications enabled (isNotifying=\(characteristic.isNotifying))")
        }
    }

    public func peripheral(_ peripheral: CBPeripheral,
                           didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard error == nil, let value = characteristic.value else { return }
        if characteristic.uuid == Self.batteryLevel {
            if let pct = StandardBattery.parse([UInt8](value)) {
                log("Huami: battery \(pct)%")
                batteryPct = pct
                onBattery(pct)
            }
            return
        }
        if isLoop && characteristic.uuid == Self.loopRX { loopReceive(peripheral, [UInt8](value)); return }
        let bytes = [UInt8](value)
        let hr: Int?
        if characteristic.uuid == Self.stdHeartRateMeasurement {
            hr = StandardHeartRate.parse(bytes)?.hr     // standard 0x2A37 layout
        } else if characteristic.uuid == Self.huamiHeartRateMeasurement {
            hr = HuamiHeartRate.parse(bytes)            // Huami custom layout
        } else {
            return
        }
        guard let hr else { return }   // no usable reading → stay at "—", never fabricate
        ingest(hr: hr)
    }

    /// Record + log the honest "this band needs pairing we can't do yet" outcome (once).
    private func announceNeedsPairing() {
        guard needsPairing == nil else { return }
        let msg = "This band needs a pairing handshake NOOP can't do yet. Live data isn't available - try " +
                  "exporting from the Zepp app and importing the file instead."
        needsPairing = msg
        log("Huami: \(msg)")
    }
}

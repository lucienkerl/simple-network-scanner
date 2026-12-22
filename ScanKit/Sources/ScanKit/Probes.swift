import Foundation
import Darwin

// MARK: Bonjour und UPnP

struct BonjourInfo {
    var host: String?
    var services: Set<String> = []
    var txt: [String: [String: String]] = [:]
    var instances: [String: String] = [:]
}

enum Multicast {
    static let types = ["_esphomelib._tcp", "_wled._tcp", "_shelly._tcp", "_http._tcp", "_https._tcp", "_hap._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp",
                        "_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp", "_smb._tcp", "_ssh._tcp", "_workstation._tcp", "_googlecast._tcp",
                        "_apple-mobdev2._tcp", "_rdlink._tcp", "_hue._tcp", "_home-assistant._tcp", "_mqtt._tcp", "_matter._tcp", "_sonos._tcp", "_axis-video._tcp", "_adisk._tcp"]

    static func bonjour(_ link: MulticastLink, seconds: Double, cancel: CancelFlag) -> [IPv4: BonjourInfo] {
        let group = IPv4("224.0.0.251")!
        func ask(_ questions: [(DNSName, UInt16)]) {
            for start in stride(from: 0, to: questions.count, by: 9) {
                link.send(DNSMessage.query(Array(questions[start..<min(start + 9, questions.count)]), unicastReply: true), to: group, port: 5353)
            }
        }
        let browse = types.map { (DNSName($0 + ".local"), DNSMessage.ptr) }
        var hosts: [DNSName: Set<IPv4>] = [:], targets: [DNSName: DNSName] = [:], instances: [DNSName: IPv4] = [:], texts: [DNSName: [String: String]] = [:]
        let begin = now()
        var step = 0
        while now() - begin < seconds, !cancel.isCancelled {
            let elapsed = now() - begin
            if step == 0 || (step == 1 && elapsed > 0.8) || (step == 2 && elapsed > 2) { ask(browse); step += 1 }
            else if (step == 3 && elapsed > 2.6) || (step == 4 && elapsed > 3.4) {
                // Fehlende Details gezielt nachfragen.
                ask(instances.keys.filter { targets[$0] == nil }.flatMap { [($0, DNSMessage.srv), ($0, DNSMessage.txt)] })
                ask(Set(targets.values).filter { hosts[$0] == nil }.map { ($0, DNSMessage.a) })
                step += 1
            }
            for (data, from) in link.receive(timeout: 0.1) {
                for record in DNSMessage.parse(data) {
                    switch record.value {
                    case .a(let ip): hosts[record.name, default: []].insert(ip)
                    case .ptr(let name): if name.service != nil { instances[name] = instances[name] ?? from }
                    case .srv(let host, _): targets[record.name] = host; instances[record.name] = instances[record.name] ?? from
                    case .txt(let pairs): texts[record.name] = pairs
                    case .other: break
                    }
                }
            }
        }
        var result: [IPv4: BonjourInfo] = [:]
        for (instance, from) in instances {
            guard let service = instance.service else { continue }
            // Repeater antworten stellvertretend, deshalb zählt der A-Eintrag mehr als der Absender.
            let addresses = targets[instance].flatMap { hosts[$0] } ?? [from]
            for ip in addresses {
                result[ip, default: BonjourInfo()].services.insert(service)
                result[ip]!.instances[service] = instance.labels.first
                if let text = texts[instance] { result[ip]!.txt[service] = text }
            }
        }
        for (host, addresses) in hosts { for ip in addresses { result[ip, default: BonjourInfo()].host = host.labels.first } }
        return result
    }

    /// Liefert die Beschreibungs-URL je Gerät. Fremde Adressen in LOCATION werden verworfen.
    static func ssdp(_ link: MulticastLink, seconds: Double, cancel: CancelFlag) -> [IPv4: URL] {
        var result: [IPv4: URL] = [:], sent = 0
        let begin = now()
        while now() - begin < seconds, !cancel.isCancelled {
            if sent < 2, now() - begin >= Double(sent) * 0.7 {
                for target in ["ssdp:all", "upnp:rootdevice"] {
                    let text = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: \(target)\r\n\r\n"
                    link.send(Array(text.utf8), to: IPv4("239.255.255.250")!, port: 1900)
                }
                sent += 1
            }
            for (data, from) in link.receive(timeout: 0.1) {
                for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) where line.lowercased().hasPrefix("location:") {
                    let value = line.dropFirst(9).trimmingCharacters(in: .whitespaces)
                    if let url = URL(string: value), url.scheme == "http", url.host() == from.description { result[from] = result[from] ?? url }
                }
            }
        }
        return result
    }
}

// MARK: Einzelne Geräte

enum NetBIOS {
    static let request: [UInt8] = [0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4B] + [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]

    static func parse(_ d: [UInt8]) -> (name: String, mac: String?)? {
        guard d.count > 57 else { return nil }
        let count = Int(d[56])
        guard d.count >= 57 + count * 18 else { return nil }
        var name: String?
        for i in 0..<count {
            let start = 57 + i * 18
            if name == nil, d[start + 15] == 0, d[start + 16] & 0x80 == 0 { // eindeutiger Name, Workstation-Dienst
                name = String(decoding: d[start..<start + 15], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines.union(.controlCharacters))
            }
        }
        guard let name, !name.isEmpty else { return nil }
        let m = 57 + count * 18
        let bytes = m + 6 <= d.count ? d[m..<m + 6] : []
        let mac = bytes.contains { $0 != 0 } ? bytes.map { String(format: "%02X", $0) }.joined(separator: ":") : nil
        return (name, mac)
    }
}

enum Modbus {
    struct Identity: Equatable { var vendor: String?; var product: String?; var revision: String? }

    /// Nur lesend: „Read Device Identification“ (Funktion 43/14). Eine Ablehnung bestätigt Modbus trotzdem.
    static func parse(_ d: [UInt8]) -> Identity? {
        guard d.count >= 9, d[2] == 0, d[3] == 0 else { return nil }
        if d[7] & 0x80 != 0 { return Identity() }
        guard d[7] == 0x2B, d.count >= 14, d[8] == 0x0E else { return nil }
        var identity = Identity(), i = 14
        for _ in 0..<d[13] {
            guard i + 2 <= d.count, i + 2 + Int(d[i + 1]) <= d.count else { break }
            let text = String(decoding: d[(i + 2)..<(i + 2 + Int(d[i + 1]))], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines.union(.controlCharacters))
            switch d[i] { case 0: identity.vendor = text; case 1: identity.product = text; case 2: identity.revision = text; default: break }
            i += 2 + Int(d[i + 1])
        }
        return identity
    }

    static func identify(_ ip: IPv4, port: UInt16, interface: UInt32?) -> Identity? {
        guard let session = TCPSession(ip, port, interface: interface, timeout: 2) else { return nil }
        var answered = false
        for unit: UInt8 in [1, 255] {
            let reply = session.exchange([0, unit, 0, 0, 0, 5, unit, 0x2B, 0x0E, 1, 0], timeout: 1.5) { $0.count >= 6 && $0.count >= 6 + (Int($0[4]) << 8 | Int($0[5])) }
            if let identity = parse(reply) { answered = true; if identity.vendor != nil || identity.product != nil { return identity } }
        }
        for unit: UInt8 in [1, 126] {
            guard let session = TCPSession(ip, port, interface: interface, timeout: 2) else { break }
            let reply = session.exchange([0, unit, 0, 0, 0, 6, unit, 3, 0x9C, 0x40, 0, 52], timeout: 1.5) { $0.count >= 6 && $0.count >= 6 + (Int($0[4]) << 8 | Int($0[5])) }
            if let identity = sunSpec(reply) { return identity }
            if reply.count >= 9, reply[7] & 0x7F == 3 { answered = true }
        }
        return answered ? Identity() : nil
    }

    /// Wechselrichter und Zähler nach SunSpec nennen Hersteller und Modell ab Register 40000. Nur lesend (Funktion 3).
    static func sunSpec(_ d: [UInt8]) -> Identity? {
        guard d.count >= 9 + 104, d[7] == 3, Array(d[9..<13]) == Array("SunS".utf8) else { return nil }
        func text(_ from: Int, _ count: Int) -> String? {
            let t = String(decoding: d[(9 + from)..<(9 + from + count)].prefix { $0 != 0 }, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines.union(.controlCharacters))
            return t.isEmpty ? nil : t
        }
        return Identity(vendor: text(8, 32), product: text(40, 32), revision: text(88, 16))
    }
}

struct WebPage { var scheme: String; var status: Int; var title: String?; var server: String?; var body: String; var certificate: String? = nil }

final class WebProbe: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private var response: HTTPURLResponse?, data = Data(), certificate: String?

    static func fetch(_ url: URL, timeout: Double = 3) -> WebPage? { WebProbe().load(url, timeout) }

    private func load(_ url: URL, _ timeout: Double) -> WebPage? {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 1
        config.connectionProxyDictionary = [:]
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        session.dataTask(with: url).resume()
        _ = done.wait(timeout: .now() + timeout + 2)
        session.invalidateAndCancel()
        guard let response else { return nil }
        let body = String(decoding: data, as: UTF8.self)
        return WebPage(scheme: response.url?.scheme ?? url.scheme ?? "http", status: response.statusCode, title: WebProbe.title(body), server: response.value(forHTTPHeaderField: "Server"), body: body, certificate: certificate)
    }

    static func title(_ html: String) -> String? {
        guard let match = html.range(of: #"<title[^>]*>[^<]*"#, options: [.regularExpression, .caseInsensitive]) else { return nil }
        var text = String(html[match]); text = String(text[text.index(after: text.firstIndex(of: ">")!)...])
        for (entity, plain) in ["&amp;": "&", "&nbsp;": " ", "&#39;": "'", "&quot;": "\"", "&ndash;": "–", "&reg;": "®", "&trade;": "™"] { text = text.replacingOccurrences(of: entity, with: plain) }
        text = text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return text.isEmpty ? nil : String(text.prefix(80))
    }

    // Geräte im lokalen Netz haben fast immer selbst signierte Zertifikate. Es werden nur öffentliche Startseiten gelesen, keine Zugangsdaten gesendet.
    func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust {
            certificate = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first.flatMap { SecCertificateCopySubjectSummary($0) as String? }
            completionHandler(.useCredential, URLCredential(trust: trust)) } else { completionHandler(.performDefaultHandling, nil) }
    }
    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse, newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(newRequest.url?.host() == task.originalRequest?.url?.host() ? newRequest : nil)
    }
    func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive r: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        response = r as? HTTPURLResponse
        completionHandler(.allow)
    }
    func urlSession(_ s: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        data.append(chunk)
        if data.count > 131_072 { dataTask.cancel() }
    }
    func urlSession(_ s: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if response == nil { response = task.response as? HTTPURLResponse }
        done.signal()
    }
}

enum UPnP {
    struct Description { var name: String?; var maker: String?; var model: String? }
    static func parse(_ xml: String) -> Description {
        func tag(_ name: String) -> String? {
            guard let open = xml.range(of: "<\(name)>"), let close = xml.range(of: "</\(name)>", range: open.upperBound..<xml.endIndex) else { return nil }
            let text = xml[open.upperBound..<close.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "&amp;", with: "&")
            return text.isEmpty ? nil : String(text.prefix(80))
        }
        return Description(name: tag("friendlyName"), maker: tag("manufacturer"), model: tag("modelName"))
    }
}

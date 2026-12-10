import Foundation

public enum DaemonDecoding {
    public static func health(_ data: Data) throws -> DaemonHealth {
        try decoder.decode(DaemonHealth.self, from: data)
    }

    public static func approvals(_ data: Data) throws -> [Approval] {
        try decoder.decode(ApprovalsDocument.self, from: data).approvals
    }

    public static func sessions(_ data: Data) throws -> [SandboxSession] {
        try decoder.decode(SessionsDocument.self, from: data).sessions
    }

    public static func decisions(_ data: Data) throws -> [DecisionEvent] {
        try decoder.decode(DecisionsDocument.self, from: data).decisions
    }

    public static func stats(_ data: Data) throws -> StatsDocument {
        try decoder.decode(StatsDocument.self, from: data)
    }

    public static func setup(_ data: Data) throws -> SetupReport {
        try decoder.decode(SetupReport.self, from: data)
    }

    public static func runResponse(_ data: Data) throws -> StartRunResponse {
        try decoder.decode(StartRunResponse.self, from: data)
    }

    /// The `error` field of a non-2xx body, sentence-cased, or nil.
    public static func errorMessage(_ data: Data) -> String? {
        (try? decoder.decode(ErrorBody.self, from: data)).map { DisplayText.sentence($0.error) }
    }

    /// `/v1/stats?since=` for local midnight of `now`, as RFC3339 UTC.
    public static func statsPath(since now: Date, calendar: Calendar = .current) -> String {
        let midnight = calendar.startOfDay(for: now)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return "/v1/stats?since=" + formatter.string(from: midnight)
    }

    private struct ErrorBody: Decodable {
        var error: String
    }

    /// Parse one SSE `data:` payload. The daemon tags each event `audit` or `approval`.
    public static func feedItem(_ data: Data) throws -> FeedItem {
        let envelope = try decoder.decode(WireEnvelope.self, from: data)
        switch envelope.type {
        case "audit":
            guard let event = envelope.event else {
                throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "audit event missing"))
            }
            return .audit(event)
        case "approval":
            guard let approval = envelope.approval else {
                throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "approval missing"))
            }
            return .approval(approval)
        default:
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "unknown event \(envelope.type)"))
        }
    }

    public static func feedItems(fromSSE text: String) throws -> [FeedItem] {
        var items: [FeedItem] = []
        for line in text.split(whereSeparator: \.isNewline) {
            guard line.hasPrefix("data:") else { continue }
            let payload = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
            if payload.isEmpty || payload == "[DONE]" { continue }
            items.append(try feedItem(Data(payload.utf8)))
        }
        return items
    }

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        return decoder
    }()

    private struct WireEnvelope: Decodable {
        var type: String
        var event: DecisionEvent?
        var approval: Approval?
    }
}

public enum DaemonHTTP {
    public static func request(method: String, path: String, body: Data?) -> Data {
        var text = "\(method) \(path) HTTP/1.1\r\nHost: exeat\r\nConnection: close\r\nAccept: application/json\r\n"
        if let body, !body.isEmpty {
            text += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n\r\n"
            var data = Data(text.utf8)
            data.append(body)
            return data
        }
        text += "\r\n"
        return Data(text.utf8)
    }

    public static func splitResponse(_ data: Data) -> (status: Int, body: Data) {
        let separator = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: separator) else {
            return (0, data)
        }
        let head = String(decoding: data[..<range.lowerBound], as: UTF8.self)
        let status = head.split(separator: " ").dropFirst().first.flatMap { Int($0) } ?? 0
        let body = data[range.upperBound...]
        return (status, Data(body))
    }
}

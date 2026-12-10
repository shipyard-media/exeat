import Darwin
import ExeatClient
import Foundation

struct UnixSocketDaemon {
    var path: String

    func get<T: Decodable>(_ path: String, as type: T.Type) async throws -> T {
        let data = try await send(method: "GET", path: path, body: nil)
        return try JSONDecoder().decode(type, from: data)
    }

    func send(method: String, path: String, body: Data?) async throws -> Data {
        let split = try await sendRaw(method: method, path: path, body: body)
        guard (200..<300).contains(split.status) else {
            throw URLError(.badServerResponse)
        }
        return split.body
    }

    /// Status and body, whatever the status. Used where the daemon's error
    /// text is shown to the user (starting and stopping a run).
    func sendRaw(method: String, path: String, body: Data?) async throws -> (status: Int, body: Data) {
        let request = DaemonHTTP.request(method: method, path: path, body: body)
        let raw = try await Self.exchange(socketPath: self.path, request: request)
        return DaemonHTTP.splitResponse(raw)
    }

    private static func exchange(socketPath: String, request: Data) async throws -> Data {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw URLError(.cannotConnectToHost) }
        defer { close(fd) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = socketPath.utf8CString
        guard bytes.count <= 104 else { throw URLError(.badURL) }
        withUnsafeMutablePointer(to: &address.sun_path) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: bytes.count) { raw in
                for (index, byte) in bytes.enumerated() {
                    raw[index] = byte
                }
            }
        }
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { raw in
                Darwin.connect(fd, raw, length)
            }
        }
        guard connected == 0 else { throw URLError(.cannotConnectToHost) }
        try request.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var sent = 0
            while sent < buffer.count {
                let n = Darwin.write(fd, base.advanced(by: sent), buffer.count - sent)
                if n <= 0 { throw URLError(.networkConnectionLost) }
                sent += n
            }
        }
        var response = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!, $0.count) }
            if n == 0 { break }
            if n < 0 { throw URLError(.networkConnectionLost) }
            response.append(chunk, count: n)
        }
        return response
    }
}

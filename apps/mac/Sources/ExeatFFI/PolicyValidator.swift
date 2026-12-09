import CExeat
import Foundation

public enum PolicyValidationError: Error, CustomStringConvertible {
    case rejected(String)
    case buffer

    public var description: String {
        switch self {
        case .rejected(let message):
            return message
        case .buffer:
            return "policy summary did not fit"
        }
    }
}

/// Links the exeat C ABI. Used only to check a policy file. Live approvals
/// go through the daemon socket.
public enum ExeatPolicyCheck {
    public static func summary(yaml: String) throws -> String {
        try yaml.withCString { pointer in
            var error = [CChar](repeating: 0, count: 512)
            let handle = exeat_policy_parse(pointer, yaml.utf8.count, &error, error.count)
            guard let handle else {
                throw PolicyValidationError.rejected(String(cString: error))
            }
            defer { exeat_policy_free(handle) }
            var buffer = [CChar](repeating: 0, count: 4096)
            let rc = exeat_policy_summary(handle, &buffer, buffer.count)
            if rc == 0 {
                return String(cString: buffer)
            }
            if rc > 0 {
                buffer = [CChar](repeating: 0, count: Int(rc))
                let again = exeat_policy_summary(handle, &buffer, buffer.count)
                guard again == 0 else { throw PolicyValidationError.buffer }
                return String(cString: buffer)
            }
            throw PolicyValidationError.buffer
        }
    }

    public static func decide(yaml: String, requestJSON: String) throws -> String {
        try yaml.withCString { pointer in
            var error = [CChar](repeating: 0, count: 512)
            let handle = exeat_policy_parse(pointer, yaml.utf8.count, &error, error.count)
            guard let handle else {
                throw PolicyValidationError.rejected(String(cString: error))
            }
            defer { exeat_policy_free(handle) }
            return try requestJSON.withCString { request in
                var buffer = [CChar](repeating: 0, count: 4096)
                let rc = exeat_decide_network(handle, request, requestJSON.utf8.count, &buffer, buffer.count)
                guard rc == 0 else { throw PolicyValidationError.buffer }
                return String(cString: buffer)
            }
        }
    }
}

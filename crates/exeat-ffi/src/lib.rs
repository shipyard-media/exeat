//! C ABI over [`exeat_core`]. JSON in, JSON out. No secrets cross this boundary.
//!
//! The functions are the ones a Swift app links for offline policy checks.
//! The live inbox stays on the daemon's Unix socket.

use exeat_core::{decide_network, load_policy_str, NetworkRequest, Policy, Session, NAME};
use serde::Deserialize;
use std::ffi::c_char;
use std::os::raw::c_int;
use std::ptr;

/// Opaque policy handle. The Swift side never looks inside it.
#[allow(non_camel_case_types)]
pub enum exeat_policy {}

struct PolicyHandle {
    policy: Policy,
    session: Session,
}

#[derive(Deserialize)]
struct HeaderIn {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct NetworkIn {
    destination_host: String,
    #[serde(default = "port_443")]
    destination_port: u16,
    #[serde(default = "method_get")]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    host_header: Option<String>,
    #[serde(default)]
    headers: Vec<HeaderIn>,
}

fn port_443() -> u16 {
    443
}

fn method_get() -> String {
    "GET".into()
}

/// Parse and validate a policy YAML document.
///
/// Returns an opaque handle on success. Returns NULL on failure and writes a
/// NUL-terminated message into `err` when that buffer is non-empty.
///
/// # Safety
/// `yaml` must point at `yaml_len` bytes. `err` may be NULL. The returned
/// pointer is freed with [`exeat_policy_free`].
#[no_mangle]
pub unsafe extern "C" fn exeat_policy_parse(
    yaml: *const c_char,
    yaml_len: usize,
    err: *mut c_char,
    err_len: usize,
) -> *mut exeat_policy {
    let bytes = if yaml.is_null() {
        write_err(err, err_len, "yaml pointer is null");
        return ptr::null_mut();
    } else {
        std::slice::from_raw_parts(yaml as *const u8, yaml_len)
    };
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            write_err(err, err_len, "policy is not utf-8");
            return ptr::null_mut();
        }
    };
    let policy = match load_policy_str(text) {
        Ok(policy) => policy,
        Err(error) => {
            write_err(err, err_len, &error.message);
            return ptr::null_mut();
        }
    };
    let session = match Session::materialize(&policy, "ffi") {
        Ok(session) => session,
        Err(error) => {
            write_err(err, err_len, &error.message);
            return ptr::null_mut();
        }
    };
    let handle = Box::new(PolicyHandle { policy, session });
    Box::into_raw(handle) as *mut exeat_policy
}

/// Release a handle from [`exeat_policy_parse`]. NULL is a no-op.
///
/// # Safety
/// `policy` must be NULL or a pointer returned by [`exeat_policy_parse`] that
/// has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn exeat_policy_free(policy: *mut exeat_policy) {
    if !policy.is_null() {
        drop(Box::from_raw(policy as *mut PolicyHandle));
    }
}

/// Write a JSON summary of a validated policy into `out`.
///
/// Returns 0 on success. Returns the required buffer size (including the NUL)
/// when `out` is NULL or too small. Returns -1 on a bad pointer.
///
/// # Safety
/// `policy` must be a live handle. `out` must have room for `out_len` bytes
/// when it is non-NULL.
#[no_mangle]
pub unsafe extern "C" fn exeat_policy_summary(
    policy: *const exeat_policy,
    out: *mut c_char,
    out_len: usize,
) -> c_int {
    let Some(handle) = handle_ref(policy) else {
        return -1;
    };
    let agents: Vec<&str> = handle.policy.agents.keys().map(String::as_str).collect();
    let summary = serde_json::json!({
        "name": NAME,
        "version": handle.policy.version,
        "hosts": handle.policy.hosts.len(),
        "secrets": handle.policy.secrets.len(),
        "commands": handle.policy.commands.len(),
        "agents": agents,
    });
    write_json(out, out_len, &summary.to_string())
}

/// Decide one network request. `request_json` is a JSON object with
/// `destination_host`, `destination_port`, `method`, `path`, `host_header`,
/// and `headers` (`[{name, value}]`). The response JSON is a decision and
/// never contains a real secret. This library has no secrets to insert.
///
/// Return values match [`exeat_policy_summary`].
///
/// # Safety
/// Pointers follow the same rules as [`exeat_policy_summary`]. `request_json`
/// points at `request_len` bytes and does not need to be NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn exeat_decide_network(
    policy: *const exeat_policy,
    request_json: *const c_char,
    request_len: usize,
    out: *mut c_char,
    out_len: usize,
) -> c_int {
    let Some(handle) = handle_ref(policy) else {
        return -1;
    };
    if request_json.is_null() {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(request_json as *const u8, request_len);
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return -1,
    };
    let parsed: NetworkIn = match serde_json::from_str(text) {
        Ok(parsed) => parsed,
        Err(_) => return -1,
    };
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|header| (header.name.to_ascii_lowercase(), header.value.clone()))
        .collect();
    let decision = decide_network(
        &handle.policy,
        &handle.session,
        &NetworkRequest {
            destination_host: &parsed.destination_host,
            destination_port: parsed.destination_port,
            method: &parsed.method,
            path: &parsed.path,
            host_header: parsed.host_header.as_deref(),
            headers: &headers,
        },
    );
    let Ok(json) = serde_json::to_string(&decision) else {
        return -1;
    };
    write_json(out, out_len, &json)
}

unsafe fn handle_ref<'a>(policy: *const exeat_policy) -> Option<&'a PolicyHandle> {
    if policy.is_null() {
        None
    } else {
        Some(&*(policy as *const PolicyHandle))
    }
}

fn write_json(out: *mut c_char, out_len: usize, json: &str) -> c_int {
    let need = json.len().saturating_add(1);
    let Ok(need_i) = c_int::try_from(need) else {
        return -1;
    };
    if out.is_null() || out_len < need {
        return need_i;
    }
    unsafe {
        ptr::copy_nonoverlapping(json.as_ptr(), out as *mut u8, json.len());
        *out.add(json.len()) = 0;
    }
    0
}

fn write_err(err: *mut c_char, err_len: usize, message: &str) {
    if err.is_null() || err_len == 0 {
        return;
    }
    let n = message.len().min(err_len - 1);
    unsafe {
        ptr::copy_nonoverlapping(message.as_ptr(), err as *mut u8, n);
        *err.add(n) = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn parse(yaml: &str) -> *mut exeat_policy {
        let mut err = [0u8; 512];
        unsafe {
            exeat_policy_parse(
                yaml.as_ptr() as *const c_char,
                yaml.len(),
                err.as_mut_ptr() as *mut c_char,
                err.len(),
            )
        }
    }

    #[test]
    fn bad_policy_is_rejected_without_a_handle() {
        let mut err = [0u8; 256];
        let yaml = b"version: 99\n";
        let handle = unsafe {
            exeat_policy_parse(
                yaml.as_ptr() as *const c_char,
                yaml.len(),
                err.as_mut_ptr() as *mut c_char,
                err.len(),
            )
        };
        assert!(handle.is_null());
        let message = unsafe { CStr::from_ptr(err.as_ptr() as *const c_char) };
        assert!(message.to_string_lossy().contains("version"));
    }

    #[test]
    fn summary_and_decide_round_trip() {
        // The demo policy says nothing of unlisted sites, so exeat asks about them (#81). This one turns them away.
        let yaml = format!(
            "{}\nunlisted_sites: deny\n",
            include_str!("../../../policies/demo.yaml")
        );
        let handle = parse(&yaml);
        assert!(!handle.is_null());
        let mut out = [0u8; 1024];
        let rc =
            unsafe { exeat_policy_summary(handle, out.as_mut_ptr() as *mut c_char, out.len()) };
        assert_eq!(rc, 0);
        let summary = unsafe { CStr::from_ptr(out.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        assert!(summary.contains("\"name\":\"exeat\""));
        assert!(summary.contains("demo") || summary.contains("hosts"));

        let request = br#"{"destination_host":"example.com","destination_port":443,"method":"CONNECT","path":""}"#;
        let rc = unsafe {
            exeat_decide_network(
                handle,
                request.as_ptr() as *const c_char,
                request.len(),
                out.as_mut_ptr() as *mut c_char,
                out.len(),
            )
        };
        assert_eq!(rc, 0);
        let decision = unsafe { CStr::from_ptr(out.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        assert!(decision.contains("\"action\":\"deny\""));
        assert!(!decision.contains("demo-real"));

        let tiny = unsafe {
            exeat_decide_network(
                handle,
                request.as_ptr() as *const c_char,
                request.len(),
                out.as_mut_ptr() as *mut c_char,
                4,
            )
        };
        assert!(tiny > 4);

        unsafe { exeat_policy_free(handle) };
        unsafe { exeat_policy_free(std::ptr::null_mut()) };
    }

    #[test]
    fn injection_plan_names_the_secret_and_not_a_value() {
        let yaml = include_str!("../../../policies/demo.yaml");
        let handle = parse(yaml);
        let request = br#"{"destination_host":"api.demo.exeat.test","destination_port":443,"method":"GET","path":"/v1/ping","headers":[{"name":"Authorization","value":"Bearer exeat-placeholder-demo"}]}"#;
        let mut out = [0u8; 2048];
        let rc = unsafe {
            exeat_decide_network(
                handle,
                request.as_ptr() as *const c_char,
                request.len(),
                out.as_mut_ptr() as *mut c_char,
                out.len(),
            )
        };
        assert_eq!(rc, 0);
        let decision = unsafe { CStr::from_ptr(out.as_ptr() as *const c_char) }
            .to_string_lossy()
            .into_owned();
        assert!(decision.contains("\"action\":\"allow\""));
        assert!(decision.contains("\"secret_id\":\"demo\""));
        assert!(!decision.contains("demo-real-key"));
        unsafe { exeat_policy_free(handle) };
    }
}

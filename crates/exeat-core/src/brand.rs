//! The product name lives here and only here. Rename the project by changing
//! [`NAME`] and rebuilding. Pronounced EK-see-at: Latin for "let him go out",
//! the permission slip that lets a student leave the school grounds.

/// Product name. Every binary, path, placeholder prefix, and env var is derived
/// from this constant.
pub const NAME: &str = "exeat";

pub fn placeholder_prefix() -> String {
    format!("{NAME}-placeholder-")
}

pub fn env_prefix() -> String {
    NAME.to_ascii_uppercase()
}

pub fn session_env_key() -> String {
    format!("{}_SESSION", env_prefix())
}

pub fn control_env_key() -> String {
    format!("{}_CONTROL", env_prefix())
}

pub fn socket_file_name() -> String {
    format!("{NAME}.sock")
}

pub fn state_dir_name() -> String {
    format!(".{NAME}")
}

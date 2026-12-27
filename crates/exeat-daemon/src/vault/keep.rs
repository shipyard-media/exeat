//! Where saved secrets are kept: Apple's Keychain on a Mac, and nowhere on
//! anything else. Tests keep them in memory.

/// One saved item is one opaque blob under an id. It holds the value and
/// where it may be used, so neither can be changed without the other.
pub trait Keep: Send + Sync {
    /// Whether something can be saved here at all.
    fn can_save(&self) -> bool;
    /// None when there is no such item any more.
    fn read(&self, id: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String>;
    fn write(&self, id: &str, blob: &[u8]) -> Result<(), String>;
    fn remove(&self, id: &str) -> Result<(), String>;
}

/// This build saves in a test Keychain and never in the person's own. Which
/// of the two it is was settled when it was built: no setting, variable or
/// file changes it, so nothing a command or an agent can reach does.
pub const TEST_KEYCHAIN: bool = cfg!(feature = "test-keychain");

#[cfg(all(feature = "test-keychain", not(debug_assertions)))]
compile_error!("test-keychain is for test copies: build without --release");

/// The Keychain file of a test build: in the state directory, made by whoever
/// runs the test. A missing one, or a link to some other, is refused. There
/// is no falling back to the login keychain.
#[cfg(any(test, all(target_os = "macos", feature = "test-keychain")))]
fn test_file(state_dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let path = state_dir.join("test.keychain-db");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => Ok(path),
        _ => Err(format!(
            "this test build only saves in {}, and there is no such Keychain",
            path.display()
        )),
    }
}

/// The keep for this build. `state_dir` tells test copies apart.
pub fn default_keep(state_dir: &std::path::Path) -> Box<dyn Keep> {
    #[cfg(any(test, feature = "test-harness"))]
    {
        Box::new(memory::Memory::of(state_dir))
    }
    #[cfg(all(target_os = "macos", not(any(test, feature = "test-harness"))))]
    {
        Box::new(keychain::Keychain::of(state_dir))
    }
    #[cfg(all(not(target_os = "macos"), not(any(test, feature = "test-harness"))))]
    {
        let _ = state_dir;
        Box::new(Nowhere)
    }
}

/// Not a Mac: a secret can be used once, and isn't saved.
#[cfg(all(not(target_os = "macos"), not(any(test, feature = "test-harness"))))]
struct Nowhere;

#[cfg(all(not(target_os = "macos"), not(any(test, feature = "test-harness"))))]
impl Keep for Nowhere {
    fn can_save(&self) -> bool {
        false
    }
    fn read(&self, _: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
        Ok(None)
    }
    fn write(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err("there is no Keychain on this computer".into())
    }
    fn remove(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

/// The person's login keychain. Items belong to the program that saved them:
/// macOS asks before any other program may read one. The calls go through
/// Security.framework and not the `security` command, which would need the
/// value on its command line.
#[cfg(target_os = "macos")]
pub mod keychain {
    use super::Keep;
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework::os::macos::passwords::find_generic_password;
    use std::path::Path;
    use zeroize::Zeroizing;

    /// What Keychain Access lists the items under.
    pub const SERVICE: &str = "Kip Passwords and Keys";
    const NOT_FOUND: i32 = -25300;

    /// Where this build looks and saves. The calls below are the same for
    /// both, so a test build tries the ones people's builds use.
    #[cfg(not(feature = "test-keychain"))]
    pub struct Keychain;

    #[cfg(not(feature = "test-keychain"))]
    impl Keychain {
        pub fn of(_: &Path) -> Self {
            Self
        }
        fn is_there(&self) -> bool {
            true
        }
        /// None is every keychain the person has: usually only the login one.
        fn look_in(&self) -> Result<Option<SecKeychain>, String> {
            Ok(None)
        }
        fn save_in(&self) -> Result<SecKeychain, String> {
            SecKeychain::default().map_err(said_no)
        }
    }

    #[cfg(feature = "test-keychain")]
    pub struct Keychain(std::path::PathBuf);

    #[cfg(feature = "test-keychain")]
    impl Keychain {
        pub fn of(state_dir: &Path) -> Self {
            Self(state_dir.to_path_buf())
        }
        fn is_there(&self) -> bool {
            super::test_file(&self.0).is_ok()
        }
        fn look_in(&self) -> Result<Option<SecKeychain>, String> {
            self.save_in().map(Some)
        }
        fn save_in(&self) -> Result<SecKeychain, String> {
            SecKeychain::open(super::test_file(&self.0)?).map_err(said_no)
        }
    }

    fn said_no(err: security_framework::base::Error) -> String {
        format!("Keychain said no: {err}")
    }

    /// Runs `call` with macOS's own dialogs off: nobody may be at the Mac to
    /// answer one, and it would name a program people don't know. A locked
    /// keychain, or an item saved by a build signed by someone else, is an
    /// error instead.
    fn quietly<T>(call: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let _quiet = SecKeychain::disable_user_interaction()
            .map_err(|err| format!("Keychain isn't available: {err}"))?;
        call()
    }

    impl Keychain {
        /// The item and its value, or None when it isn't there.
        fn find(&self, id: &str) -> Result<Option<Found>, String> {
            let only = self.look_in()?;
            match find_generic_password(only.as_ref().map(std::slice::from_ref), SERVICE, id) {
                Ok(found) => Ok(Some(found)),
                Err(err) if err.code() == NOT_FOUND => Ok(None),
                Err(err) => Err(said_no(err)),
            }
        }
    }

    type Found = (
        security_framework::os::macos::passwords::SecKeychainItemPassword,
        security_framework::os::macos::keychain_item::SecKeychainItem,
    );

    impl Keep for Keychain {
        fn can_save(&self) -> bool {
            self.is_there()
        }
        fn read(&self, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
            quietly(|| {
                let found = self.find(id)?;
                Ok(found.map(|(value, _)| Zeroizing::new(value.to_vec())))
            })
        }
        fn write(&self, id: &str, blob: &[u8]) -> Result<(), String> {
            quietly(|| match self.find(id)? {
                Some((_, mut item)) => item.set_password(blob).map_err(said_no),
                None => self
                    .save_in()?
                    .add_generic_password(SERVICE, id, blob)
                    .map_err(said_no),
            })
        }
        fn remove(&self, id: &str) -> Result<(), String> {
            quietly(|| {
                let Some((_, item)) = self.find(id)? else {
                    return Ok(());
                };
                // It doesn't say whether that worked, so look.
                item.delete();
                match self.find(id)? {
                    Some(_) => Err("Keychain didn't remove it".into()),
                    None => Ok(()),
                }
            })
        }
    }
}

/// Stands in for the Keychain in tests. Kept per state directory, so a
/// daemon started again in the same one finds what it saved.
#[cfg(any(test, feature = "test-harness"))]
pub mod memory {
    use super::Keep;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    type Items = Mutex<BTreeMap<(PathBuf, String), Vec<u8>>>;

    fn items() -> &'static Items {
        static ITEMS: OnceLock<Items> = OnceLock::new();
        ITEMS.get_or_init(Items::default)
    }

    fn locked() -> &'static Mutex<std::collections::BTreeSet<PathBuf>> {
        static LOCKED: OnceLock<Mutex<std::collections::BTreeSet<PathBuf>>> = OnceLock::new();
        LOCKED.get_or_init(Default::default)
    }

    /// Makes the keep of `dir` refuse, as a locked keychain does.
    pub fn set_locked(dir: &Path, on: bool) {
        let mut set = locked().lock().unwrap_or_else(|e| e.into_inner());
        if on {
            set.insert(dir.to_path_buf());
        } else {
            set.remove(dir);
        }
    }

    pub struct Memory(PathBuf);

    impl Memory {
        pub fn of(dir: &Path) -> Self {
            Self(dir.to_path_buf())
        }
        fn key(&self, id: &str) -> (PathBuf, String) {
            (self.0.clone(), id.to_string())
        }
        fn open(&self) -> Result<(), String> {
            if locked()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&self.0)
            {
                return Err("Keychain is locked".into());
            }
            Ok(())
        }
    }

    impl Keep for Memory {
        fn can_save(&self) -> bool {
            true
        }
        fn read(&self, id: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
            self.open()?;
            let items = items().lock().unwrap_or_else(|e| e.into_inner());
            Ok(items.get(&self.key(id)).cloned().map(Into::into))
        }
        fn write(&self, id: &str, blob: &[u8]) -> Result<(), String> {
            self.open()?;
            items()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(self.key(id), blob.to_vec());
            Ok(())
        }
        fn remove(&self, id: &str) -> Result<(), String> {
            self.open()?;
            items()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.key(id));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_build_only_takes_a_keychain_made_for_it() {
        let dir = std::env::temp_dir().join(format!("exeat-test-keychain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.keychain-db");
        assert!(test_file(&dir).is_err(), "none made: nothing is saved");
        std::fs::create_dir(&file).unwrap();
        assert!(test_file(&dir).is_err());
        std::fs::remove_dir(&file).unwrap();
        let own = dir.join("login.keychain-db");
        std::fs::write(&own, "").unwrap();
        std::os::unix::fs::symlink(&own, &file).unwrap();
        assert!(test_file(&dir).is_err(), "a link to the person's own");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "").unwrap();
        assert_eq!(test_file(&dir).unwrap(), file);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What people get can't be the test build: nothing turns it on by
    /// itself, and nothing that makes a release asks for it.
    #[test]
    fn nothing_that_ships_turns_the_test_keychain_on() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut asked = Vec::new();
        for dir in [".github/workflows", "scripts", "packaging"] {
            for entry in std::fs::read_dir(root.join(dir)).into_iter().flatten() {
                let path = entry.unwrap().path();
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if text.contains("test-keychain") || text.contains("--all-features") {
                    asked.push(path);
                }
            }
        }
        assert!(asked.is_empty(), "{asked:?}");
        for entry in std::fs::read_dir(root.join("crates")).unwrap() {
            let path = entry.unwrap().path().join("Cargo.toml");
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            for line in text.lines().filter(|l| l.contains("test-keychain")) {
                let named = line.starts_with('#')
                    || line == "test-keychain = []"
                    || line == "test-keychain = [\"exeat-daemon/test-keychain\"]";
                assert!(named, "{}: {line}", path.display());
            }
        }
        assert_eq!(TEST_KEYCHAIN, cfg!(feature = "test-keychain"));
    }
}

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

/// The keep for this build. `state_dir` tells test copies apart.
pub fn default_keep(state_dir: &std::path::Path) -> Box<dyn Keep> {
    #[cfg(any(test, feature = "test-harness"))]
    {
        Box::new(memory::Memory::of(state_dir))
    }
    #[cfg(all(target_os = "macos", not(any(test, feature = "test-harness"))))]
    {
        let _ = state_dir;
        Box::new(keychain::Keychain)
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
    use security_framework::passwords::{
        delete_generic_password, generic_password, set_generic_password, PasswordOptions,
    };

    /// What Keychain Access lists the items under.
    pub const SERVICE: &str = "Kip Passwords and Keys";
    const NOT_FOUND: i32 = -25300;

    pub struct Keychain;

    /// Runs `call` with macOS's own dialogs off: nobody may be at the Mac to
    /// answer one, and it would name a program people don't know. A locked
    /// keychain, or an item saved by a build signed by someone else, is an
    /// error instead.
    fn quietly<T>(
        call: impl FnOnce() -> security_framework::base::Result<T>,
    ) -> Result<Option<T>, String> {
        let _quiet = SecKeychain::disable_user_interaction()
            .map_err(|err| format!("Keychain isn't available: {err}"))?;
        match call() {
            Ok(value) => Ok(Some(value)),
            Err(err) if err.code() == NOT_FOUND => Ok(None),
            Err(err) => Err(format!("Keychain said no: {err}")),
        }
    }

    impl Keep for Keychain {
        fn can_save(&self) -> bool {
            true
        }
        fn read(&self, id: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
            quietly(|| generic_password(PasswordOptions::new_generic_password(SERVICE, id)))
                .map(|found| found.map(zeroize::Zeroizing::new))
        }
        fn write(&self, id: &str, blob: &[u8]) -> Result<(), String> {
            quietly(|| set_generic_password(SERVICE, id, blob)).map(|_| ())
        }
        fn remove(&self, id: &str) -> Result<(), String> {
            quietly(|| delete_generic_password(SERVICE, id)).map(|_| ())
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

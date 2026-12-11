//! Which sandbox the current connection belongs to.
//!
//! Set only from a source address that matched exactly one recorded
//! container address. A thread that never set it reports nothing, which
//! is not the same as "the sandbox started most recently".

use std::cell::RefCell;

thread_local! {
    static SANDBOX: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn current() -> Option<String> {
    SANDBOX.with(|slot| slot.borrow().clone())
}

pub fn set(id: Option<String>) {
    SANDBOX.with(|slot| *slot.borrow_mut() = id);
}

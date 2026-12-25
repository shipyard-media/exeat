//! Which sandbox the current connection belongs to.
//!
//! Set only from a source address that matched exactly one recorded
//! container address. A thread that never set it reports nothing, which
//! is not the same as "the sandbox started most recently".

use std::cell::{Cell, RefCell};

thread_local! {
    static SANDBOX: RefCell<Option<String>> = const { RefCell::new(None) };
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

pub fn current() -> Option<String> {
    SANDBOX.with(|slot| slot.borrow().clone())
}

pub fn set(id: Option<String>) {
    SANDBOX.with(|slot| *slot.borrow_mut() = id);
}

/// Whether the current connection asked not to raise a question for its site.
pub fn quiet() -> bool {
    QUIET.with(Cell::get)
}

pub fn set_quiet(quiet: bool) {
    QUIET.with(|slot| slot.set(quiet));
}

//! Ignored until a Mac with Apple container is available.
//!
//! ```sh
//! container system start
//! EXEAT_APPLE_INTEGRATION=1 cargo test -p exeat-daemon --test apple_integration -- --ignored --nocapture
//! ```

#[test]
#[ignore]
fn apple_container_containment() {
    let facts = exeat_daemon::current_facts();
    if std::env::var("EXEAT_APPLE_INTEGRATION").ok().as_deref() != Some("1") {
        panic!(
            "set EXEAT_APPLE_INTEGRATION=1 after `container system start`. {}",
            exeat_daemon::install_hint()
        );
    }
    if !facts.apple_ready() {
        panic!(
            "Apple container is not ready ({}). {}",
            facts.apple_gap(),
            exeat_daemon::install_hint()
        );
    }
    exeat_daemon::backend::apple::run_containment_checks().expect("apple containment");
}

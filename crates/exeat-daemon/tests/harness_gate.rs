//! The in-process harness is a feature, not part of a normal build.

#[cfg(not(feature = "test-harness"))]
#[test]
fn a_normal_build_does_not_enable_the_test_harness() {
    assert!(
        option_env!("CARGO_FEATURE_TEST_HARNESS").is_none(),
        "test-harness must be off unless the feature is requested"
    );
}

#[cfg(feature = "test-harness")]
#[test]
fn the_feature_exposes_the_harness_and_the_upstream_override() {
    let _ = exeat_daemon::harness::start_in;
    let _ = exeat_daemon::egress::set_upstream_for_tests;
}

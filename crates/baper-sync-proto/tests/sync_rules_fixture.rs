//! The shared sync-path fixture (`fixtures/sync-rules-cases.json`) is the truth for which
//! paths sync. A byte-identical copy lives in the Baper desktop repo
//! (`crates/baper-core/tests/fixtures/sync-rules-cases.json`), tested against `SyncFilter`.
//! When this test fails, fix the implementation, not the fixture (or change both copies).

use baper_sync_proto::rules::{is_always_excluded, SyncRules};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    version: u32,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    path: String,
    always_excluded: bool,
    default_sync: bool,
    with_ai: bool,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("../fixtures/sync-rules-cases.json")).expect("fixture parses")
}

#[test]
fn implementation_matches_every_shared_case() {
    let fx = fixture();
    assert_eq!(fx.version, 1, "fixture format changed: update this test");
    assert!(!fx.cases.is_empty());

    let default_rules = SyncRules::default();
    let mut ai_rules = SyncRules::default();
    ai_rules.include_ai = true;
    let mut failures = Vec::new();
    for c in &fx.cases {
        let got = (
            is_always_excluded(&c.path),
            default_rules.should_sync(&c.path, None),
            ai_rules.should_sync(&c.path, None),
        );
        let want = (c.always_excluded, c.default_sync, c.with_ai);
        if got != want {
            failures
                .push(format!("{}: (always_excluded, default_sync, with_ai) = {got:?}, fixture says {want:?}", c.path));
        }
    }
    assert!(failures.is_empty(), "sync rules disagree with the shared fixture:\n{}", failures.join("\n"));
}

#[test]
fn fixture_is_internally_consistent() {
    for c in fixture().cases {
        if c.always_excluded {
            assert!(!c.default_sync && !c.with_ai, "{}: always excluded but marked as syncing", c.path);
        }
        if c.default_sync {
            assert!(c.with_ai, "{}: syncs by default but not with include_ai", c.path);
        }
    }
}

//! Engine behaviour: timeout handling (partial output) and caching.

use scythe::engine::{execute_command, execute_command_timeout, Engine};

#[tokio::test]
async fn timeout_keeps_partial_output() {
    // Finding #2: output printed before the kill must survive the timeout.
    let e = Engine::new();
    let r = execute_command_timeout(&e, "echo early; sleep 5", false, 1).await;
    assert!(r.timed_out, "expected a timeout");
    assert!(
        r.stdout.contains("early"),
        "partial stdout was discarded: {:?}",
        r.stdout
    );
    assert!(
        r.partial_results,
        "partial_results should be set on a timeout with output"
    );
    assert!(
        r.success,
        "a timeout with output counts as success (upstream parity)"
    );
}

#[tokio::test]
async fn timeout_bounds_a_backgrounded_child() {
    // Regression: a shell that exits while a backgrounded descendant inherits
    // and holds the stdout pipe must not keep the call alive past the timeout.
    use std::time::Instant;
    let e = Engine::new();
    let t = Instant::now();
    let r = execute_command_timeout(&e, "echo hi; sleep 30 &", false, 1).await;
    let elapsed = t.elapsed().as_secs_f64();
    assert!(
        elapsed < 10.0,
        "call ran {elapsed:.1}s; the 1s timeout did not bound the backgrounded child"
    );
    assert!(r.timed_out);
    assert!(
        r.stdout.contains("hi"),
        "partial output before the bound: {:?}",
        r.stdout
    );
}

#[tokio::test]
async fn timeout_with_no_output_is_failure() {
    let e = Engine::new();
    let r = execute_command_timeout(&e, "sleep 5", false, 1).await;
    assert!(r.timed_out);
    assert!(!r.partial_results);
    assert!(!r.success);
    assert!(r.stdout.is_empty());
}

#[tokio::test]
async fn success_is_cached_and_served() {
    let e = Engine::new();
    // Nanosecond timestamp: a re-run would differ, so identical output on the
    // second call proves it came from the cache, not a fresh process.
    let cmd = "date +%s%N";
    let first = execute_command(&e, cmd, true).await;
    let second = execute_command(&e, cmd, true).await;
    assert!(first.success);
    assert_eq!(
        first.stdout, second.stdout,
        "second call should be the cached result"
    );
    assert_eq!(e.cache.stats()["hits"], 1);
}

#[tokio::test]
async fn failure_is_not_cached() {
    let e = Engine::new();
    let r = execute_command(&e, "exit 3", true).await;
    assert!(!r.success);
    assert_eq!(r.return_code, 3);
    assert_eq!(e.cache.stats()["size"], 0);
}

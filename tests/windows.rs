//! Exercises the Windows FFI on a real system (CI runner or developer PC).
#![cfg(windows)]

use network_toolbox::capture::{Driver, Engine, State};
use network_toolbox::platform;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn adapters_and_system_settings_can_be_read() {
    let adapters = platform::adapters().expect("adapter enumeration");
    for a in &adapters {
        println!("{a:#?}");
        assert!(a.id.starts_with('{') && a.id.ends_with('}'), "{}", a.id);
        assert!(!a.name.is_empty());
        if let (Some(start), Some(end)) = (a.lease_obtained, a.lease_expires) {
            assert!(end > start, "lease ends before it starts");
        }
    }
    println!("duplex by adapter: {:?}", platform::duplex());
    println!("reduced motion: {}", platform::prefers_reduced_motion());
    assert!(!platform::is_packaged());
}

/// Passes with or without Npcap; with it, a capture must actually open.
#[test]
fn capture_driver_loads_or_explains_why_not() {
    let driver = match Driver::detect() {
        Ok(driver) => driver,
        Err(reason) => {
            println!("no capture driver: {reason}");
            assert!(reason.contains("Npcap") || reason.contains("wpcap"));
            return;
        }
    };
    println!("driver: {}", driver.version);
    let adapters = platform::adapters().expect("adapter enumeration");
    let Some(adapter) = adapters.iter().find(|a| a.up) else {
        println!("no connected adapter to open");
        return;
    };
    let mut engine = Engine::new(Arc::new(|| {}));
    engine.start(&driver, &adapter.id, network_toolbox::capture::DISCOVERY);
    let deadline = Instant::now() + Duration::from_secs(10);
    while engine.state(&adapter.id) == Some(&State::Opening) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        engine.poll();
    }
    assert_eq!(engine.state(&adapter.id), Some(&State::Listening));
}

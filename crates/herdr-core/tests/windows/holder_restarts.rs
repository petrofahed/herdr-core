use super::*;

#[test]
fn recasing_a_unicode_pipe_extension_keeps_its_holder_across_restart() {
    let s = Session::new();
    let config = "config/herdr-core/config.toml";
    let write_socket = |extension| {
        s.file(config, &format!("socket = '\\\\.\\pipe\\hc-{}.{extension}'\n", s.name));
    };
    std::fs::create_dir_all(s.root.join("config/herdr-core")).unwrap();
    write_socket("É");
    let terminal = s.bg(&["ping", "-n", "120", "127.0.0.1"]);
    let program = s.json(&["get", &terminal])["pid"].as_u64().unwrap();
    let before = s.json(&["server", "status"]);
    assert!(before["holder"]["pid"].is_u64());

    write_socket("é");
    s.json(&["server", "restart"]);
    let after = s.json(&["server", "status"]);
    assert_ne!(before["pid"], after["pid"]);
    assert_eq!(before["holder"]["pid"], after["holder"]["pid"]);
    let state = s.json(&["get", &terminal]);
    assert_eq!(state["state"], "live", "{state}");
    assert_eq!(state["pid"].as_u64(), Some(program));
    assert!(alive(program));
}

#[test]
#[ignore = "requires the v0.1.22 Windows binary in HC_OLD_BIN"]
fn upgrade_from_v0_1_22_keeps_a_live_windows_terminal() {
    let old = std::env::var_os("HC_OLD_BIN").expect("set HC_OLD_BIN to the v0.1.22 Windows binary");
    let s = Session::new();
    let exe = installed(&s);
    std::fs::copy(old, &exe).unwrap();
    let version = hc_at(&s, &exe, &["--version"]);
    assert!(version.status.success() && String::from_utf8_lossy(&version.stdout).contains("0.1.22"), "{version:?}");
    let run = hc_at(&s, &exe, &["run", "--bg", "ping", "-n", "120", "127.0.0.1"]);
    assert!(run.status.success(), "{run:?}");
    let spawned: Value = serde_json::from_slice(&run.stdout).unwrap();
    let terminal = spawned["address"].as_str().unwrap();
    let program = s.json(&["get", terminal])["pid"].as_u64().unwrap();
    let before = s.json(&["server", "status"]);
    let holder = before["holder"]["pid"].as_u64().unwrap();
    let registry = s.root.join("state/herdr-core").join(&s.name).join("terminals.json");
    wait_until("v0.1.22 registry records the terminal without a holder PID map", || {
        std::fs::read(&registry).ok().and_then(|data| serde_json::from_slice::<Value>(&data).ok()).is_some_and(|reg| {
            reg.get("holder_pids").is_none()
                && reg["terminals"].as_object().is_some_and(|terms| {
                    terms.values().any(|term| term["pid"].as_u64() == Some(program) && term["holder"].is_string())
                })
        })
    });

    let new = release(&s.root.join("new"), "upgrade-from-v0.1.22");
    let update = hc_at(&s, &exe, &["update", "--from", new.to_str().unwrap()]);
    assert!(update.status.success(), "{update:?}");
    assert!(marked(&exe, "upgrade-from-v0.1.22"));
    assert_ne!(before["pid"], s.json(&["server", "status"])["pid"]);
    let after = s.json(&["get", terminal]);
    assert_eq!(after["state"], "live", "{after}");
    assert_eq!(after["pid"].as_u64(), Some(program));
    assert!(alive(program) && alive(holder));
}

#[test]
fn custom_pipes_with_the_same_stem_keep_both_sessions_across_restarts() {
    let sessions = [Session::new(), Session::new()];
    for (session, suffix) in sessions.iter().zip(["one", "two"]) {
        let socket = format!(r"\\.\pipe\hc-{}.{}", sessions[0].name, suffix);
        std::fs::create_dir_all(session.root.join("config/herdr-core")).unwrap();
        session.file("config/herdr-core/config.toml", &format!("socket = '{socket}'\n"));
        session.json(&["server", "start"]);
    }
    let terminals = sessions.each_ref().map(|session| {
        let terminal = session.bg(&["ping", "-n", "120", "127.0.0.1"]);
        let program = session.json(&["get", &terminal])["pid"].as_u64().unwrap();
        let holder = session.json(&["server", "status"])["holder"]["pid"].as_u64().unwrap();
        (terminal, program, holder)
    });
    assert_ne!(terminals[0].2, terminals[1].2);

    for restarting in &sessions {
        let before = restarting.json(&["server", "status"])["pid"].clone();
        restarting.json(&["server", "restart"]);
        assert_ne!(restarting.json(&["server", "status"])["pid"], before);
        for (session, (terminal, program, holder)) in sessions.iter().zip(&terminals) {
            let state = session.json(&["get", terminal]);
            assert_eq!(state["state"], "live", "{}: {state}", session.name);
            assert_eq!(state["pid"].as_u64(), Some(*program), "{}: {state}", session.name);
            assert!(alive(*program));
            let status = session.json(&["server", "status"]);
            assert_eq!(status["holder"]["pid"].as_u64(), Some(*holder), "{}: {status}", session.name);
        }
    }
}

//! Isolated acceptance probe: pair over OHTTP, approve over private local IPC.
//! Arguments are the local endpoint and loopback relay URL. Never prints credentials.
use aih::{
    client::{self, Target},
    relay_client::{Creds, Dial},
};
use serde_json::{json, Value};
fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    anyhow::ensure!(
        (3..=4).contains(&args.len()),
        "usage: gateway_pair_probe <local-endpoint> <relay-http-url> [console-pids]"
    );
    let target = Target::parse(&args[1]);
    let rt = tokio::runtime::Runtime::new()?;
    let link: Value = rt.block_on(client::get_json(&target, "/api/access-link?kind=web"))?;
    let uri = link["uri"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("gateway did not issue a pairing link"))?;
    let code = uri
        .split(['#', '?', '&'])
        .find_map(|v| v.strip_prefix("s="))
        .and_then(aih_ohttp::unhex)
        .ok_or_else(|| anyhow::anyhow!("invalid pairing code"))?;
    let dial = std::sync::Arc::new(Dial::new(Creds {
        profile: None,
        base: args[2].clone(),
        id: aih_ohttp::Keys::derive(&code).id(),
        secret: code,
        store: None,
    }));
    let (status, body) = dial.post(
        "/api/pair/request",
        &[("content-type", "application/json")],
        br#"{"name":"windows-relay-probe","platform":"Windows","user_agent":"acceptance"}"#,
    )?;
    anyhow::ensure!(status == 200, "pair request returned {status}");
    let started: Value = serde_json::from_slice(&body)?;
    let (status, _) = dial.get("/api/herd")?;
    anyhow::ensure!(status != 200, "pending credential accessed the herd");
    // The mobile flow keeps a sealed SSE wait open while the human approves.
    // A successful request after approval alone does not exercise delivery.
    let (events_tx, events_rx) = std::sync::mpsc::channel();
    let waiting = dial.clone();
    let wait_path = format!("/api/pair/wait?id={}", started["pair_id"].as_str().unwrap());
    let waiter = std::thread::spawn(move || {
        let result = waiting.stream(&wait_path, |frame| {
            let text = String::from_utf8_lossy(&frame);
            for line in text.lines() {
                if let Some(event) = line.strip_prefix("event:") {
                    let _ = events_tx.send(event.trim().to_owned());
                }
            }
        });
        result.map_err(|e| e.to_string())
    });
    anyhow::ensure!(
        events_rx.recv_timeout(std::time::Duration::from_secs(15))? == "pending",
        "missing pending SSE event"
    );
    let approved: Value = rt.block_on(client::post_json_value(
        &target,
        "/api/pair/approve",
        &json!({"pair_id":started["pair_id"],"pin":started["pin"]}),
    ))?;
    anyhow::ensure!(approved["ok"] == true, "pair approval failed");
    anyhow::ensure!(
        events_rx.recv_timeout(std::time::Duration::from_secs(15))? == "approved",
        "missing approved SSE event"
    );
    anyhow::ensure!(
        waiter.join().unwrap().map_err(anyhow::Error::msg)? == 200,
        "pair wait failed"
    );
    println!("PASS live OHTTP approval SSE delivered and closed");
    let (status, body) = dial.get("/api/herd")?;
    anyhow::ensure!(status == 200, "approved request returned {status}");
    let herd: Value = serde_json::from_slice(&body)?;
    anyhow::ensure!(herd["api"].is_string(), "missing wire contract");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let dashboard = dial.clone();
    std::thread::spawn(move || {
        let _ = dashboard.stream("/api/processes", |frame| {
            let text = String::from_utf8_lossy(&frame);
            if text.lines().any(|line| line.trim() == "event: tty_list") {
                if let Some(data) = text.lines().find_map(|line| line.strip_prefix("data: ")) {
                    if let Ok(list) = serde_json::from_str::<Value>(data) {
                        let _ = ready_tx.send(list);
                    }
                }
            }
        });
    });
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(15))
        .map_err(|_| {
            anyhow::anyhow!(
                "approved dashboard never received tty_list; mobile remains on pairing screen"
            )
        })?;
    println!("PASS approved mobile dashboard receives tty_list");
    if let Some(pids) = args.get(3) {
        for pid in pids.split(',') {
            external_console(&dial, &ready_rx, pid.parse()?)?;
        }
        println!("PASS remote console capture/input/streaming through paired OHTTP");
        return Ok(());
    }
    let (status, body) = dial.post(
        "/api/panes",
        &[("content-type", "application/json")],
        br#"{"rows":24,"cols":80}"#,
    )?;
    anyhow::ensure!(status == 200, "mobile pane creation failed");
    let pane: Value = serde_json::from_slice(&body)?;
    let tty = pane["tty"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing pane id"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let list =
            ready_rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))?;
        if list.as_array().is_some_and(|items| {
            items
                .iter()
                .any(|p| same_tty(&p["tty"], tty) && p["terminal_type"] == "aih")
        }) {
            break;
        }
    }
    println!("PASS newly created shell appears in mobile dashboard");
    mobile_terminal(&dial, tty)?;
    let (status, _) = dial.post(&format!("/api/tty/{tty}/kill"), &[], b"")?;
    anyhow::ensure!(status == 200, "mobile pane termination failed");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let list =
            ready_rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))?;
        if list
            .as_array()
            .is_some_and(|items| !items.iter().any(|p| same_tty(&p["tty"], tty)))
        {
            break;
        }
    }
    println!("PASS terminated shell removed from mobile dashboard");
    println!("PASS OHTTP pairing, pending-credential denial, approval and encrypted herd request");
    Ok(())
}

fn mobile_terminal(dial: &std::sync::Arc<Dial>, tty: &str) -> anyhow::Result<()> {
    use aih_sshwire::{Attach, Event};
    let path = format!("/api/ssh/mobile-probe-{}", std::process::id());
    let mut attach = Attach::new();
    attach.open("xterm-256color", 80, 24, Some(tty));
    let (status, _) = dial.post(
        &path,
        &[("content-type", "application/octet-stream")],
        &attach.take_outbound(),
    )?;
    anyhow::ensure!(
        (200..300).contains(&status),
        "mobile SSH open failed: {status}"
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let read = dial.clone();
    let read_path = path.clone();
    std::thread::spawn(move || {
        let mut decoder = Attach::new();
        let _ = read.stream(&read_path, |chunk| {
            for event in decoder.consume(&chunk) {
                if let Event::Data(bytes) = event {
                    let _ = tx.send(bytes);
                }
            }
        });
    });
    attach.input(b"Write-Output ('mobile-' + 'terminal-ok')\r");
    let (status, _) = dial.post(
        &path,
        &[("content-type", "application/octet-stream")],
        &attach.take_outbound(),
    )?;
    anyhow::ensure!((200..300).contains(&status), "mobile SSH input failed");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut screen = vt100::Parser::new(24, 80, 0);
    loop {
        let bytes =
            rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))?;
        screen.process(&bytes);
        if screen.screen().contents().contains("mobile-terminal-ok") {
            break;
        }
    }
    attach.close();
    let (status, _) = dial.post(
        &path,
        &[("content-type", "application/octet-stream")],
        &attach.take_outbound(),
    )?;
    anyhow::ensure!((200..300).contains(&status), "mobile SSH detach failed");
    println!("PASS mobile SSH protocol opens PowerShell, executes input and renders output");
    Ok(())
}

fn same_tty(value: &Value, tty: &str) -> bool {
    value
        .as_str()
        .is_some_and(|v| v.trim_start_matches("/dev/") == tty.trim_start_matches("/dev/"))
}

fn external_console(
    dial: &std::sync::Arc<Dial>,
    frames: &std::sync::mpsc::Receiver<Value>,
    pid: u32,
) -> anyhow::Result<()> {
    let (status, body) = dial.get("/api/terminals")?;
    anyhow::ensure!(status == 200, "terminal discovery failed: {status}");
    let terminals: Vec<Value> = serde_json::from_slice(&body)?;
    let terminal = terminals
        .iter()
        .find(|t| {
            t["processes"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["pid"].as_u64() == Some(pid as u64)))
        })
        .ok_or_else(|| anyhow::anyhow!("fixture PID {pid} missing from remote discovery"))?;
    let tty = terminal["tty"]
        .as_str()
        .unwrap()
        .trim_start_matches("/dev/");
    let path = format!("/api/tty/{tty}");
    let (status, body) = dial.get(&path)?;
    anyhow::ensure!(status == 200, "remote screen failed: {status}");
    let screen: Value = serde_json::from_slice(&body)?;
    anyhow::ensure!(
        screen["screen"]
            .as_str()
            .is_some_and(|s| s.contains("AIH_SHELL_EXIT")),
        "wrong initial fixture screen"
    );
    let marker = format!("relay-console-{pid}");
    let body = serde_json::to_vec(&json!({"command":marker}))?;
    let (status, _) = dial.post(
        &format!("{path}/command"),
        &[("content-type", "application/json")],
        &body,
    )?;
    anyhow::ensure!(status == 200, "remote input failed: {status}");
    let expected = format!("AIH_ECHO:{marker}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let list =
            frames.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))?;
        if list.as_array().is_some_and(|ps| {
            ps.iter().any(|p| {
                same_tty(&p["tty"], tty)
                    && p["screen_full"] == true
                    && p["screen"].as_str().is_some_and(|s| s.contains(&expected))
            })
        }) {
            break;
        }
    }
    let (status, body) = dial.get(&path)?;
    anyhow::ensure!(
        status == 200
            && serde_json::from_slice::<Value>(&body)?["screen"]
                .as_str()
                .is_some_and(|s| s.contains(&expected)),
        "remote command did not reach fixture"
    );
    println!("PASS existing console {pid}: remote discovery, input, capture and live screen SSE");
    Ok(())
}

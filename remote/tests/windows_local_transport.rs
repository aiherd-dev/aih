#![cfg(windows)]

#[tokio::test]
async fn named_pipe_clients_and_servers_refuse_nonlocal_names() {
    for path in [
        r"\\remote\pipe\aih",
        r"\\.\pipe\",
        r"\\.\pipe\a\b",
        r"C:\aih",
        r"\\.\pipe\a/b",
    ] {
        assert!(
            aih::local_transport::Listener::bind(path).is_err(),
            "{path}"
        );
        let error = aih::local_transport::connect(path).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{path}");
    }
}

#[test]
fn named_pipe_servers_accept_local_case_insensitive_namespace() {
    // Unique private endpoints, no gateway, configuration or relay is started.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    let name = format!(r"\\.\PIPE\aiherd-transport-unit-{}", std::process::id());
    assert!(aih::local_transport::Listener::bind(&name).is_ok());
}

#[tokio::test]
async fn named_pipe_clients_wait_for_a_busy_instance_handoff() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    let name = format!(
        r"\\.\pipe\aiherd-transport-busy-unit-{}",
        std::process::id()
    );
    let first = ServerOptions::new()
        .first_pipe_instance(true)
        .max_instances(2)
        .create(&name)
        .unwrap();
    let occupied = ClientOptions::new().open(&name).unwrap();
    first.connect().await.unwrap();
    let client_name = name.clone();
    let waiting = tokio::spawn(async move { aih::local_transport::connect(&client_name).await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !waiting.is_finished(),
        "Busy endpoint must wait for the next instance"
    );
    let second = ServerOptions::new().max_instances(2).create(&name).unwrap();
    let connected = tokio::time::timeout(std::time::Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    second.connect().await.unwrap();
    drop((connected, occupied, first, second));
}

#[tokio::test]
async fn desktop_clients_reject_same_user_fake_service_pipes() {
    let name = format!(
        r"\\.\pipe\aiherd-service-TransportFake-{}",
        std::process::id()
    );
    // No SCM service exists. Sharing a SID cannot make this a service endpoint.
    let _listener = aih::local_transport::Listener::bind(&name).unwrap();
    let error = aih::local_transport::connect(&name).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn configured_guardian_suffix_does_not_trust_a_desktop_server() {
    let base = format!(
        r"\\.\pipe\aiherd-service-TransportGuardianFake-{}",
        std::process::id()
    );
    let path = format!("{base}-ssh-guardian");
    let previous = std::env::var_os("AIHERD_DESKTOP_SERVICE_PIPE");
    std::env::set_var("AIHERD_DESKTOP_SERVICE_PIPE", &base);
    let _listener = aih::local_transport::Listener::bind(&path).unwrap();
    let result = aih::local_transport::connect(&path).await;
    match previous {
        Some(value) => std::env::set_var("AIHERD_DESKTOP_SERVICE_PIPE", value),
        None => std::env::remove_var("AIHERD_DESKTOP_SERVICE_PIPE"),
    }
    let error = result.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

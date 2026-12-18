//! End-to-end IPC test: start the daemon (unprivileged mode) on a temporary
//! socket and drive it through `wireman_core::ipc::Client`.

#![cfg(unix)]

use std::time::{Duration, Instant};

use wireman_core::ipc::{Client, ClientError, Request, Response, Settings, TunnelState};
use wireman_core::{OvpnConfig, Profile, ProfileKind, WgConfig, WgInterface, WgPeer};
use wireman_daemon::Options;

fn wg_profile() -> Profile {
    let peer = wireman_core::keys::public_key(&wireman_core::keys::generate_private_key()).unwrap();
    Profile::new(
        "Office WG",
        ProfileKind::WireGuard(WgConfig {
            interface: WgInterface {
                private_key: wireman_core::keys::generate_private_key(),
                addresses: vec!["10.0.0.2/32".parse().unwrap()],
                ..Default::default()
            },
            peers: vec![WgPeer {
                public_key: peer,
                endpoint: Some("192.0.2.10:51820".into()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: Some(25),
                ..Default::default()
            }],
        }),
    )
}

#[test]
fn ipc_round_trip_unprivileged() {
    let dir = std::env::temp_dir().join(format!("wm-ipc-{}", wireman_core::new_profile_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("d.sock").display().to_string();
    let opts = Options {
        data_dir: Some(dir.join("data")),
        socket: Some(sock.clone()),
        force_unprivileged: true,
        ..Default::default()
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let daemon = std::thread::spawn(move || {
        wireman_daemon::run_blocking(opts, async move {
            let _ = stop_rx.await;
        })
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut c = loop {
        match Client::connect_to(&sock) {
            Ok(c) => break c,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("daemon did not start: {e}"),
        }
    };

    // Hello / capabilities.
    match c.hello().unwrap() {
        Response::Hello { version, capabilities, .. } => {
            assert_eq!(version, wireman_core::ipc::PROTOCOL_VERSION);
            assert!(!capabilities.privileged);
            assert!(!capabilities.scripts_allowed);
        }
        r => panic!("unexpected {r:?}"),
    }

    // CRUD.
    assert!(c.list().unwrap().is_empty());
    let wg = wg_profile();
    let wg_id = c.save(wg.clone()).unwrap();
    assert_eq!(wg_id, wg.id);
    let ov = Profile::new(
        "Work VPN",
        ProfileKind::OpenVpn(OvpnConfig {
            config: "client\ndev tun\nremote vpn.example.org 1194 udp\nauth-user-pass\n".into(),
            username: Some("alice".into()),
            password: Some("hunter2".into()),
            ..Default::default()
        }),
    );
    let ov_id = c.save(ov).unwrap();
    let list = c.list().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name, "Office WG");
    assert_eq!(list[1].endpoint.as_deref(), Some("vpn.example.org:1194 (udp)"));

    assert_eq!(c.get(&wg_id).unwrap(), wg, "WireGuard profile returned intact");
    let got = c.get(&ov_id).unwrap();
    let ProfileKind::OpenVpn(o) = &got.kind else { panic!() };
    assert!(o.password.is_none(), "password must be redacted");
    assert_eq!(o.username.as_deref(), Some("alice"));

    // Invalid profile is rejected with a message.
    let mut bad = wg_profile();
    if let ProfileKind::WireGuard(w) = &mut bad.kind {
        w.interface.private_key = "garbage".into();
    }
    match c.save(bad) {
        Err(ClientError::Daemon(m)) => assert!(m.contains("private key"), "{m}"),
        r => panic!("expected error, got {r:?}"),
    }

    // Connect fails cleanly without privileges.
    match c.simple(&Request::Connect { id: wg_id.clone() }) {
        Err(ClientError::Daemon(m)) => assert!(m.contains("lacks privileges"), "{m}"),
        r => panic!("expected privilege error, got {r:?}"),
    }

    // Status lists every profile, all disconnected.
    let st = c.status().unwrap();
    assert_eq!(st.len(), 2);
    assert!(st.iter().all(|s| s.state == TunnelState::Disconnected));

    // Settings round trip.
    // `openvpn_path` reports the binary detected on this machine, if any.
    let settings = |c: &mut Client| Settings { openvpn_path: None, ..c.settings().unwrap() };
    let mut s = settings(&mut c);
    assert_eq!(s, Settings::default());
    s.kill_switch = true;
    s.bypass.domains = vec!["example.com".into()];
    c.simple(&Request::SetSettings { settings: s.clone() }).unwrap();
    assert_eq!(settings(&mut c), s);
    let mut bad = s.clone();
    bad.bypass_refresh_secs = 1;
    assert!(c.simple(&Request::SetSettings { settings: bad }).is_err());

    // Credentials stored for the OpenVPN profile (still redacted on read).
    c.simple(&Request::SetCredentials {
        id: ov_id.clone(),
        username: Some("bob".into()),
        password: Some("pw".into()),
        key_password: None,
        save: true,
    })
    .unwrap();
    let got = c.get(&ov_id).unwrap();
    let ProfileKind::OpenVpn(o) = &got.kind else { panic!() };
    assert_eq!(o.username.as_deref(), Some("bob"));
    assert!(o.password.is_none());

    // Logs.
    let lines = c.logs(None, 50).unwrap();
    assert!(lines.iter().any(|l| l.contains("starting")) || lines.is_empty());
    assert!(c.logs(Some(wg_id.clone()), 10).unwrap().is_empty());

    // Delete.
    c.simple(&Request::DeleteProfile { id: wg_id.clone() }).unwrap();
    assert!(c.get(&wg_id).is_err());
    assert_eq!(c.list().unwrap().len(), 1);

    // Malformed request gets an error response and the connection survives.
    {
        use std::io::{BufRead, BufReader, Write};
        let mut raw = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        raw.write_all(b"{\"cmd\":\"nope\"}\n{\"cmd\":\"list_profiles\"}\n").unwrap();
        let mut r = BufReader::new(raw.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("\"res\":\"error\""), "{line}");
        line.clear();
        r.read_line(&mut line).unwrap();
        assert!(line.contains("\"res\":\"profiles\""), "{line}");
    }

    // A second client concurrently.
    let mut c2 = Client::connect_to(&sock).unwrap();
    assert_eq!(c2.list().unwrap().len(), 1);
    drop(c2);

    // Data persisted on disk with private permissions.
    {
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join("data").join("profiles").join(format!("{ov_id}.json"));
        assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);
    }

    drop(c);
    stop_tx.send(()).unwrap();
    daemon.join().unwrap().unwrap();
    assert!(!std::path::Path::new(&sock).exists(), "socket removed on shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Start a test daemon; returns the socket path, its stop sender and thread.
#[allow(clippy::type_complexity)]
fn start(
    dir: &std::path::Path,
    untrusted: bool,
) -> (String, tokio::sync::oneshot::Sender<()>, std::thread::JoinHandle<Result<(), String>>) {
    let sock = dir.join(if untrusted { "u.sock" } else { "t.sock" }).display().to_string();
    let opts = Options {
        data_dir: Some(dir.join("data")),
        socket: Some(sock.clone()),
        force_unprivileged: true,
        force_untrusted_clients: untrusted,
        ..Default::default()
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let t = std::thread::spawn(move || {
        wireman_daemon::run_blocking(opts, async move {
            let _ = stop_rx.await;
        })
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while Client::connect_to(&sock).is_err() {
        assert!(Instant::now() < deadline, "daemon did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    (sock, stop_tx, t)
}

#[test]
fn untrusted_clients_cannot_read_keys_or_change_anything() {
    let dir = std::env::temp_dir().join(format!("wm-ipc-{}", wireman_core::new_profile_id()));
    std::fs::create_dir_all(&dir).unwrap();

    // A trusted client stores a WireGuard and an OpenVPN profile.
    let (sock, stop, t) = start(&dir, false);
    let mut c = Client::connect_to(&sock).unwrap();
    let wg = wg_profile();
    let wg_id = c.save(wg.clone()).unwrap();
    let ov_id = c
        .save(Profile::new(
            "Work VPN",
            ProfileKind::OpenVpn(OvpnConfig {
                config: "client\ndev tun\nremote vpn.example.org 1194 udp\nauth-user-pass\n<ca>\nCA-PEM\n</ca>\n<key>\nKEY-PEM\n</key>\n"
                    .into(),
                username: Some("alice".into()),
                password: Some("hunter2".into()),
                ..Default::default()
            }),
        ))
        .unwrap();
    drop(c);
    stop.send(()).unwrap();
    t.join().unwrap().unwrap();

    // The same data, served to an untrusted client.
    let (sock, stop, t) = start(&dir, true);
    let mut c = Client::connect_to(&sock).unwrap();
    assert_eq!(c.list().unwrap().len(), 2, "listing is allowed");
    assert_eq!(c.status().unwrap().len(), 2, "status is allowed");
    assert!(c.settings().is_ok(), "reading settings is allowed");

    let ProfileKind::WireGuard(w) = c.get(&wg_id).unwrap().kind else { panic!() };
    assert!(w.interface.private_key.is_empty(), "WireGuard private key hidden");
    assert!(w.peers.iter().all(|p| p.preshared_key.is_none()));
    let ProfileKind::OpenVpn(o) = c.get(&ov_id).unwrap().kind else { panic!() };
    assert!(o.username.is_none() && o.password.is_none());
    assert!(o.config.contains("CA-PEM") && !o.config.contains("KEY-PEM"), "{}", o.config);

    let refused = |r: Result<(), ClientError>| match r {
        Err(ClientError::Daemon(m)) => assert!(m.starts_with("not allowed"), "{m}"),
        r => panic!("expected refusal, got {r:?}"),
    };
    refused(c.save(wg.clone()).map(|_| ()));
    refused(c.simple(&Request::DeleteProfile { id: wg_id.clone() }));
    refused(c.simple(&Request::SetSettings { settings: Settings::default() }));
    refused(c.simple(&Request::Logs { id: None, max: 10 }));
    refused(c.simple(&Request::SetCredentials {
        id: ov_id.clone(),
        username: Some("mallory".into()),
        password: Some("x".into()),
        key_password: None,
        save: true,
    }));
    assert_eq!(c.list().unwrap().len(), 2, "nothing was deleted");
    drop(c);
    stop.send(()).unwrap();
    t.join().unwrap().unwrap();

    // And the stored secrets are untouched for a trusted client.
    let (sock, stop, t) = start(&dir, false);
    let mut c = Client::connect_to(&sock).unwrap();
    assert_eq!(c.get(&wg_id).unwrap(), wg);
    let ProfileKind::OpenVpn(o) = c.get(&ov_id).unwrap().kind else { panic!() };
    assert_eq!(o.username.as_deref(), Some("alice"));
    assert!(o.config.contains("KEY-PEM"));
    drop(c);
    stop.send(()).unwrap();
    t.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

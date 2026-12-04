// Added by the CortenDesk Server project on 2026-11-03, based on PR #1 by
// vk2amv. See CHANGES.md. This file is part of a modified version of
// rustdesk-server, distributed under the AGPL-3.0 like the original.

//! Wire-level registration and routing tests against isolated hbbs/hbbr processes.
use hbb_common::{
    bytes::Bytes,
    bytes_codec::BytesCodec,
    futures_util::{SinkExt, StreamExt},
    protobuf::Message as _,
    rendezvous_proto::*,
    tcp::Encrypt,
    tokio::{
        self,
        net::{TcpStream, UdpSocket},
        time::{sleep, timeout},
    },
    tokio_util::codec::Framed,
    AddrMangle,
};
use sodiumoxide::crypto::{box_, secretbox, sign};
use std::{
    net::{TcpListener, UdpSocket as StdUdp},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tungstenite::{client::IntoClientRequest, Message};
type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Server {
    child: Child,
    _dir: tempfile::TempDir,
    port: u16,
    key: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn free_port() -> u16 {
    loop {
        let main = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = main.local_addr().unwrap().port();
        if port < 1024 || port > 65000 {
            continue;
        }
        if let (Ok(_), Ok(_), Ok(_), Ok(_)) = (
            TcpListener::bind(("127.0.0.1", port - 1)),
            TcpListener::bind(("127.0.0.1", port + 1)),
            TcpListener::bind(("127.0.0.1", port + 2)),
            StdUdp::bind(("127.0.0.1", port)),
        ) {
            return port;
        }
    }
}
impl Server {
    async fn start() -> Self {
        Self::start_with_proxy("127.0.0.0/8,::1/128").await
    }
    async fn start_with_proxy(proxies: &str) -> Self {
        Self::start_with(proxies, &[], &[]).await
    }
    async fn start_with(proxies: &str, args: &[&str], envs: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_hbbs"))
            .current_dir(dir.path())
            .args([
                "-p",
                &port.to_string(),
                "-k",
                "_",
                "--trusted-proxies",
                proxies,
            ])
            .args(args)
            .envs(envs.iter().copied())
            .env_remove("TRUSTED_PROXIES")
            .env_remove("DB_URL")
            .env("TEST_HBBS", "no")
            .env("RUST_LOG", "info")
            .env("TOKIO_WORKER_THREADS", "2")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            _dir: dir,
            port,
            key: String::new(),
        };
        for _ in 0..100 {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "hbbs exited during startup"
            );
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                if let Ok(key) = std::fs::read_to_string(server._dir.path().join("id_ed25519.pub"))
                {
                    server.key = key.trim().to_owned();
                    return server;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("hbbs failed to start");
    }
    async fn ws(&self) -> Ws {
        self.ws_ip("203.0.113.55").await
    }
    async fn ws_ip(&self, ip: &str) -> Ws {
        let mut request = format!("ws://127.0.0.1:{}/ws/id", self.port + 2)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("X-Forwarded-For", ip.parse().unwrap());
        connect_async(request).await.unwrap().0
    }
    async fn online(&self, ids: &[&str]) -> Vec<u8> {
        let mut ws = self.ws().await;
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            peers: ids.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        });
        send(&mut ws, msg).await;
        recv(&mut ws).await.online_response().states.to_vec()
    }
}
fn registration(id: &str, uuid: &[u8]) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(RegisterPk {
        id: id.to_owned(),
        uuid: uuid.to_vec().into(),
        pk: vec![7; 32].into(),
        ..Default::default()
    });
    msg
}
async fn send(ws: &mut Ws, msg: RendezvousMessage) {
    ws.send(Message::Binary(msg.write_to_bytes().unwrap().into()))
        .await
        .unwrap();
}
async fn recv(ws: &mut Ws) -> RendezvousMessage {
    timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await.expect("WS response").expect("WS read") {
                Message::Binary(bytes) if bytes.is_empty() => {
                    ws.send(Message::Binary(vec![].into())).await.unwrap();
                }
                Message::Binary(bytes) => {
                    return RendezvousMessage::parse_from_bytes(&bytes).unwrap()
                }
                other => panic!("unexpected frame {other:?}"),
            }
        }
    })
    .await
    .expect("response deadline")
}
async fn register(ws: &mut Ws, id: &str) {
    send(ws, registration(id, id.as_bytes())).await;
    let msg = recv(ws).await;
    assert_eq!(
        msg.register_pk_response().result.enum_value(),
        Ok(register_pk_response::Result::OK)
    );
    assert_eq!(msg.register_pk_response().keep_alive, 20);
}
fn punch(id: &str, key: &str) -> RendezvousMessage {
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: id.to_owned(),
        licence_key: key.to_owned(),
        version: "1.4.9".to_owned(),
        ..Default::default()
    });
    msg
}

#[tokio::test]
async fn shared_ip_repeated_routing_reconnect_and_rejected_identity() {
    let server = Server::start().await;
    let mut a = server.ws().await;
    let mut b = server.ws().await;
    register(&mut a, "123456701").await;
    register(&mut b, "123456702").await;
    assert_eq!(server.online(&["123456701", "123456702"]).await, vec![0xc0]);
    let mut rejected = server.ws().await;
    send(&mut rejected, registration("123456701", b"wrong-uuid")).await;
    assert_eq!(
        recv(&mut rejected)
            .await
            .register_pk_response()
            .result
            .enum_value(),
        Ok(register_pk_response::Result::UUID_MISMATCH)
    );
    // Recoverable rejection permits the same client to register its new ID.
    register(&mut rejected, "123456703").await;
    for target in ["123456701", "123456702", "123456701"] {
        let mut initiator = server.ws().await;
        send(&mut initiator, punch(target, &server.key)).await;
        let target_ws = if target == "123456701" {
            &mut a
        } else {
            &mut b
        };
        let forwarded = recv(target_ws).await;
        assert!(forwarded.has_punch_hole());
        assert_eq!(forwarded.punch_hole().controlled_context.conn_audit_ref, "cd1/punch");
        assert_eq!(
            forwarded.punch_hole().nat_type.enum_value(),
            Ok(NatType::SYMMETRIC)
        );
        let correlation = forwarded.punch_hole().socket_addr.clone();
        assert_ne!(AddrMangle::decode(&correlation).port(), 0);
        let mut responder = server.ws().await;
        let mut response = RendezvousMessage::new();
        response.set_relay_response(RelayResponse {
            socket_addr: correlation,
            uuid: target.to_owned(),
            ..Default::default()
        });
        send(&mut responder, response).await;
        assert_eq!(recv(&mut initiator).await.relay_response().uuid, target);
    }
    let mut replacement = server.ws().await;
    register(&mut replacement, "123456701").await;
    // Read the old connection's Close, then check cleanup did not remove the new owner.
    let _ = timeout(Duration::from_secs(2), a.next()).await.unwrap();
    drop(a);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(server.online(&["123456701"]).await, vec![0x80]);
    let mut initiator = server.ws().await;
    send(&mut initiator, punch("123456701", &server.key)).await;
    assert!(recv(&mut replacement).await.has_punch_hole());
    replacement.close(None).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert_eq!(server.online(&["123456701", "123456702"]).await, vec![0x40]);
}

#[tokio::test]
async fn heartbeat_echo_keeps_idle_registration_alive_and_silent_peer_expires() {
    let server = Server::start().await;
    let mut live = server.ws().await;
    let mut silent = server.ws().await;
    register(&mut live, "123456710").await;
    register(&mut silent, "123456711").await;
    let start = Instant::now();
    let mut beats = 0;
    while start.elapsed() < Duration::from_secs(35) {
        match timeout(Duration::from_secs(12), live.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Binary(bytes) => {
                assert!(bytes.is_empty());
                live.send(Message::Binary(vec![].into())).await.unwrap();
                beats += 1;
            }
            frame => panic!("heartbeat frame {frame:?}"),
        }
    }
    assert!(beats >= 3);
    assert_eq!(server.online(&["123456710", "123456711"]).await, vec![0x80]);
    let mut initiator = server.ws().await;
    send(&mut initiator, punch("123456710", &server.key)).await;
    assert!(recv(&mut live).await.has_punch_hole());
}

#[tokio::test]
async fn native_udp_presence_survives_stream_disconnect_and_untrusted_headers_are_ignored() {
    let server = Server::start_with_proxy("192.0.2.0/24").await;
    let mut ws = server.ws_ip("2001:db8::55").await;
    register(&mut ws, "123456720").await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(
        &registration("123456720", b"123456720")
            .write_to_bytes()
            .unwrap(),
        ("127.0.0.1", server.port),
    )
    .await
    .unwrap();
    let mut buf = [0; 1024];
    let (n, _) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        RendezvousMessage::parse_from_bytes(&buf[..n])
            .unwrap()
            .register_pk_response()
            .result
            .enum_value(),
        Ok(register_pk_response::Result::OK)
    );
    // A UDP heartbeat cannot divert delivery away from a still-active stream.
    let mut initiator = server.ws().await;
    send(&mut initiator, punch("123456720", &server.key)).await;
    let forwarded = recv(&mut ws).await;
    assert!(AddrMangle::decode(&forwarded.punch_hole().socket_addr)
        .ip()
        .is_loopback());
    ws.close(None).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert_eq!(server.online(&["123456720"]).await, vec![0x80]);
    send(&mut initiator, punch("123456720", &server.key)).await;
    let (n, _) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(RendezvousMessage::parse_from_bytes(&buf[..n])
        .unwrap()
        .has_punch_hole());
}

struct Native {
    framed: Framed<TcpStream, BytesCodec>,
    cipher: Option<Encrypt>,
}
impl Native {
    async fn connect(server: &Server, encrypted: bool) -> Self {
        let stream = TcpStream::connect(("127.0.0.1", server.port))
            .await
            .unwrap();
        let mut framed = Framed::new(stream, BytesCodec::new());
        let offer = framed.next().await.unwrap().unwrap();
        let mut cipher = None;
        if encrypted {
            let message = RendezvousMessage::parse_from_bytes(&offer).unwrap();
            let key = base64::decode(&server.key).unwrap();
            let public = sign::PublicKey::from_slice(&key).unwrap();
            let ephemeral = sign::verify(&message.key_exchange().keys[0], &public).unwrap();
            let ephemeral = box_::PublicKey::from_slice(&ephemeral).unwrap();
            let (pk, sk) = box_::gen_keypair();
            let symmetric = secretbox::gen_key();
            let sealed = box_::seal(&symmetric.0, &box_::Nonce([0; 24]), &ephemeral, &sk);
            let mut msg = RendezvousMessage::new();
            msg.set_key_exchange(KeyExchange {
                keys: vec![pk.0.to_vec().into(), sealed.into()],
                ..Default::default()
            });
            framed
                .send(Bytes::from(msg.write_to_bytes().unwrap()))
                .await
                .unwrap();
            cipher = Some(Encrypt::new(symmetric));
        }
        Self { framed, cipher }
    }
    async fn send(&mut self, msg: RendezvousMessage) {
        let bytes = msg.write_to_bytes().unwrap();
        let bytes = match self.cipher.as_mut() {
            Some(cipher) => cipher.enc(&bytes),
            None => bytes,
        };
        self.framed.send(bytes.into()).await.unwrap();
    }
    async fn raw(&mut self) -> Vec<u8> {
        let mut bytes = timeout(Duration::from_secs(12), self.framed.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(cipher) = self.cipher.as_mut() {
            cipher.dec(&mut bytes).unwrap();
        }
        bytes.to_vec()
    }
    async fn recv(&mut self) -> RendezvousMessage {
        loop {
            let bytes = self.raw().await;
            if bytes.is_empty() {
                // RustDesk's stream heartbeat reply bypasses signalling encryption.
                self.framed.send(Bytes::new()).await.unwrap();
            } else {
                return RendezvousMessage::parse_from_bytes(&bytes).unwrap();
            }
        }
    }
}

#[tokio::test]
async fn native_registration_encryption_heartbeat_and_ws_routing() {
    let server = Server::start().await;
    for encrypted in [false, true] {
        let id = if encrypted { "123456731" } else { "123456730" };
        let mut native = Native::connect(&server, encrypted).await;
        native.send(registration(id, id.as_bytes())).await;
        assert_eq!(
            native
                .recv()
                .await
                .register_pk_response()
                .result
                .enum_value(),
            Ok(register_pk_response::Result::OK)
        );
        let mut initiator = server.ws().await;
        send(&mut initiator, punch(id, &server.key)).await;
        let forwarded = native.recv().await;
        assert!(forwarded.has_punch_hole());
        // Confirm the native cipher remains synchronized across heartbeat replies.
        assert!(native.raw().await.is_empty());
        native.framed.send(Bytes::new()).await.unwrap();
        send(&mut initiator, punch(id, &server.key)).await;
        assert!(native.recv().await.has_punch_hole());
        // An encrypted native initiator can also reach a registered WS device.
        let mut ws_target = server.ws().await;
        let target = if encrypted { "123456733" } else { "123456732" };
        register(&mut ws_target, target).await;
        native.send(punch(target, &server.key)).await;
        let request = recv(&mut ws_target).await;
        assert_eq!(
            request.punch_hole().nat_type.enum_value(),
            Ok(NatType::SYMMETRIC)
        );
        let mut responder = server.ws().await;
        let mut response = RendezvousMessage::new();
        response.set_relay_response(RelayResponse {
            socket_addr: request.punch_hole().socket_addr.clone(),
            uuid: target.into(),
            ..Default::default()
        });
        send(&mut responder, response).await;
        assert_eq!(native.recv().await.relay_response().uuid, target);
    }
}

#[tokio::test]
async fn two_initiators_on_same_forwarded_ipv6_receive_only_their_responses() {
    let server = Server::start().await;
    let mut target = server.ws_ip("2001:db8::25").await;
    register(&mut target, "123456740").await;
    let mut first = server.ws_ip("2001:db8::25").await;
    let mut second = server.ws_ip("2001:db8::25").await;
    send(&mut first, punch("123456740", &server.key)).await;
    let a = recv(&mut target).await.punch_hole().socket_addr.clone();
    send(&mut second, punch("123456740", &server.key)).await;
    let b = recv(&mut target).await.punch_hole().socket_addr.clone();
    assert_ne!(a, b);
    assert_eq!(AddrMangle::decode(&a).ip().to_string(), "2001:db8::25");
    for (addr, uuid) in [(b, "second"), (a, "first")] {
        let mut responder = server.ws().await;
        let mut response = RendezvousMessage::new();
        response.set_relay_response(RelayResponse {
            socket_addr: addr,
            uuid: uuid.into(),
            ..Default::default()
        });
        send(&mut responder, response).await;
    }
    assert_eq!(recv(&mut first).await.relay_response().uuid, "first");
    assert_eq!(recv(&mut second).await.relay_response().uuid, "second");
}

#[tokio::test]
async fn persistence_failure_returns_server_error_without_claiming_identity() {
    use sqlx::Connection as _;
    let server = Server::start().await;
    let path = server._dir.path().join("db_v2.sqlite3");
    let mut db = sqlx::SqliteConnection::connect(path.to_str().unwrap())
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER reject_test_insert BEFORE INSERT ON peer BEGIN SELECT RAISE(FAIL, 'test persistence failure'); END")
        .execute(&mut db).await.unwrap();
    let mut ws = server.ws().await;
    send(&mut ws, registration("123456750", b"failed-identity")).await;
    assert_eq!(
        recv(&mut ws)
            .await
            .register_pk_response()
            .result
            .enum_value(),
        Ok(register_pk_response::Result::SERVER_ERROR)
    );
    assert_eq!(server.online(&["123456750"]).await, vec![0]);
    sqlx::query("DROP TRIGGER reject_test_insert")
        .execute(&mut db)
        .await
        .unwrap();
    // A failed insert must not reserve the UUID or mark the peer online.
    register(&mut ws, "123456750").await;
    assert_eq!(server.online(&["123456750"]).await, vec![0x80]);
}

#[tokio::test]
async fn relay_preserves_messages_for_native_ws_and_mixed_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_hbbr"))
        .current_dir(dir.path())
        .args(["-p", &port.to_string(), "-k", "relay-test-key"])
        .env("RUST_LOG", "info")
        .env("TOKIO_WORKER_THREADS", "2")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        _dir: dir,
        port,
        key: "relay-test-key".into(),
    };
    for _ in 0..100 {
        assert!(
            server.child.try_wait().unwrap().is_none(),
            "hbbr exited during startup"
        );
        if connect_async(format!("ws://127.0.0.1:{}/ws/relay", port + 2))
            .await
            .is_ok()
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    // hbbr reserves native loopback connections for its management interface.
    // Connect through this machine's non-loopback address to exercise relay data.
    let host = local_ip_address::local_ip().expect("local interface for relay test");
    assert!(
        !host.is_loopback(),
        "relay integration test needs a non-loopback local interface"
    );
    enum Relay {
        Native(Framed<TcpStream, BytesCodec>),
        Ws(Ws),
    }
    impl Relay {
        async fn open(host: std::net::IpAddr, port: u16, ws: bool) -> Self {
            if ws {
                Self::Ws(
                    connect_async(format!(
                        "ws://{}/ws/relay",
                        std::net::SocketAddr::new(host, port + 2)
                    ))
                    .await
                    .unwrap()
                    .0,
                )
            } else {
                Self::Native(Framed::new(
                    TcpStream::connect((host, port)).await.unwrap(),
                    BytesCodec::new(),
                ))
            }
        }
        async fn send(&mut self, bytes: Vec<u8>) {
            match self {
                Self::Native(stream) => stream.send(bytes.into()).await.unwrap(),
                Self::Ws(stream) => stream.send(Message::Binary(bytes.into())).await.unwrap(),
            }
        }
        async fn recv(&mut self) -> Vec<u8> {
            timeout(Duration::from_secs(5), async {
                match self {
                    Self::Native(stream) => stream.next().await.unwrap().unwrap().to_vec(),
                    Self::Ws(stream) => match stream.next().await.unwrap().unwrap() {
                        Message::Binary(bytes) => bytes.to_vec(),
                        other => panic!("relay frame {other:?}"),
                    },
                }
            })
            .await
            .expect("relay data deadline")
        }
    }
    for (index, (a_ws, b_ws)) in [(false, false), (true, true), (false, true), (true, false)]
        .into_iter()
        .enumerate()
    {
        let mut a = Relay::open(host, port, a_ws).await;
        let mut b = Relay::open(host, port, b_ws).await;
        let mut request = RendezvousMessage::new();
        request.set_request_relay(RequestRelay {
            id: "123456760".into(),
            uuid: format!("pair-{index}"),
            licence_key: server.key.clone(),
            ..Default::default()
        });
        a.send(request.write_to_bytes().unwrap()).await;
        // Ensure A is in the waiting map before B arrives.
        sleep(Duration::from_millis(50)).await;
        b.send(request.write_to_bytes().unwrap()).await;
        for size in [1, 63, 64, 16384, 100000] {
            let payload = vec![0x5a; size];
            a.send(payload.clone()).await;
            assert_eq!(b.recv().await, payload, "A->B modes {a_ws}/{b_ws}");
            let payload = vec![0xa5; size + 3];
            b.send(payload.clone()).await;
            assert_eq!(a.recv().await, payload, "B->A modes {a_ws}/{b_ws}");
        }
    }
}

#[tokio::test]
async fn ws_relay_request_is_tagged_and_each_request_gets_one_reply() {
    let server = Server::start().await;
    let mut device = server.ws_ip("198.51.100.30").await;
    register(&mut device, "123456770").await;
    let mut controller = server.ws_ip("198.51.100.31").await;
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(RequestRelay {
        id: "123456770".into(),
        uuid: "relay-uuid".into(),
        licence_key: server.key.clone(),
        ..Default::default()
    });
    send(&mut controller, msg).await;
    let forwarded = recv(&mut device).await;
    assert!(forwarded.has_request_relay());
    assert_eq!(forwarded.request_relay().controlled_context.conn_audit_ref, "cd1/relay");
    let correlation = forwarded.request_relay().socket_addr.clone();
    assert_eq!(
        AddrMangle::decode(&correlation).ip().to_string(),
        "198.51.100.31"
    );
    // Two answers; the controller asked once, so it gets one.
    for uuid in ["first", "second"] {
        let mut responder = server.ws().await;
        let mut response = RendezvousMessage::new();
        response.set_relay_response(RelayResponse {
            socket_addr: correlation.clone(),
            uuid: uuid.into(),
            ..Default::default()
        });
        send(&mut responder, response).await;
    }
    // Two connections race; whichever is handled first is the one delivered.
    let got = recv(&mut controller).await.relay_response().uuid.clone();
    assert!(got == "first" || got == "second", "{got}");
    let extra = timeout(Duration::from_millis(500), async {
        loop {
            match controller.next().await {
                Some(Ok(Message::Binary(b))) if b.is_empty() => continue,
                other => return other,
            }
        }
    })
    .await;
    assert!(extra.is_err(), "an unrequested reply got through: {extra:?}");
}

/// A relay request carrying the controller's token, permission overrides and
/// audit context, all of which hbbs must keep from the device.
fn relay_request_with_overrides(target: &str, key: &str) -> RendezvousMessage {
    let mut request = RequestRelay {
        id: target.to_owned(),
        uuid: "override-uuid".into(),
        relay_server: "relay.example".into(),
        licence_key: key.to_owned(),
        token: "controller-access-token".into(),
        ..Default::default()
    };
    // Every permission bit, as a controller granting itself all of them would.
    let permissions = request.control_permissions.mut_or_insert_default();
    permissions.permissions = u64::MAX;
    let context = request.controlled_context.mut_or_insert_default();
    context.conn_audit_ref = "forged".into();
    let mut msg = RendezvousMessage::new();
    msg.set_request_relay(request);
    msg
}

fn assert_stripped(forwarded: &RendezvousMessage, path: &str) {
    assert!(forwarded.has_request_relay(), "{path}: {forwarded:?}");
    let rr = forwarded.request_relay();
    assert!(rr.token.is_empty(), "{path}: token forwarded");
    assert!(rr.control_permissions.is_none(), "{path}: permissions");
    assert_eq!(rr.controlled_context.conn_audit_ref, "cd1/relay", "{path}");
    assert_eq!(rr.uuid, "override-uuid", "{path}");
    assert_eq!(rr.relay_server, "relay.example", "{path}");
}

/// On every way a request can arrive and leave (WebSocket, plain and
/// encrypted TCP), the device gets the relay request without the controller's
/// token and permissions, and with hbbs's own context.
#[tokio::test]
async fn relay_request_reaches_the_device_without_controller_overrides() {
    let server = Server::start().await;
    let mut ws_device = server.ws_ip("198.51.100.40").await;
    register(&mut ws_device, "123456780").await;
    let mut native_device = Native::connect(&server, true).await;
    native_device
        .send(registration("123456781", b"123456781"))
        .await;
    assert_eq!(
        native_device
            .recv()
            .await
            .register_pk_response()
            .result
            .enum_value(),
        Ok(register_pk_response::Result::OK)
    );

    let mut ws_controller = server.ws_ip("198.51.100.41").await;
    send(
        &mut ws_controller,
        relay_request_with_overrides("123456780", &server.key),
    )
    .await;
    assert_stripped(&recv(&mut ws_device).await, "WS to WS");
    send(
        &mut ws_controller,
        relay_request_with_overrides("123456781", &server.key),
    )
    .await;
    assert_stripped(&native_device.recv().await, "WS to TCP");

    for encrypted in [false, true] {
        let mut controller = Native::connect(&server, encrypted).await;
        controller
            .send(relay_request_with_overrides("123456780", &server.key))
            .await;
        assert_stripped(&recv(&mut ws_device).await, "TCP to WS");
        controller
            .send(relay_request_with_overrides("123456781", &server.key))
            .await;
        assert_stripped(&native_device.recv().await, "TCP to TCP");
    }
}

async fn udp_exchange(udp: &UdpSocket, port: u16, msg: RendezvousMessage) -> Option<RendezvousMessage> {
    udp.send_to(&msg.write_to_bytes().unwrap(), ("127.0.0.1", port))
        .await
        .unwrap();
    let mut buf = [0; 1024];
    match timeout(Duration::from_millis(500), udp.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap()),
        _ => None,
    }
}

/// Peer IDs over 253 bytes are refused on every path an ID comes in by
/// (issue #5): RegisterPk over WebSocket and UDP, RegisterPeer over UDP and
/// punch hole requests.
#[tokio::test]
async fn ids_over_253_bytes_are_refused() {
    let server = Server::start().await;
    let longest = "7".repeat(253);
    let too_long = "8".repeat(254);
    let mut ws = server.ws().await;
    send(&mut ws, registration(&too_long, b"uuid-too-long")).await;
    assert_eq!(
        recv(&mut ws).await.register_pk_response().result.enum_value(),
        Ok(register_pk_response::Result::UUID_MISMATCH)
    );
    register(&mut ws, &longest).await;

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_reply = |msg: RendezvousMessage| udp_exchange(&udp, server.port, msg);
    let reply = udp_reply(registration(&too_long, b"uuid-too-long")).await.unwrap();
    assert_eq!(
        reply.register_pk_response().result.enum_value(),
        Ok(register_pk_response::Result::UUID_MISMATCH)
    );
    let register_peer = |id: &str| {
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer(RegisterPeer {
            id: id.to_owned(),
            ..Default::default()
        });
        msg
    };
    assert!(udp_reply(register_peer(&too_long)).await.is_none());
    assert!(udp_reply(register_peer(&longest)).await.unwrap().has_register_peer_response());

    let mut initiator = server.ws().await;
    send(&mut initiator, punch(&too_long, &server.key)).await;
    assert_eq!(
        recv(&mut initiator).await.punch_hole_response().failure.enum_value(),
        Ok(punch_hole_response::Failure::ID_NOT_EXIST)
    );
    let mut initiator = server.ws().await;
    send(&mut initiator, punch(&longest, &server.key)).await;
    assert!(recv(&mut ws).await.has_punch_hole());
}

/// Write, under `ws`, the start of a masked binary frame that announces
/// `announced` bytes, and `sent` of them. A server without a limit waits for
/// the rest.
async fn partial_ws_frame(ws: &mut Ws, announced: u64, sent: usize) -> &mut TcpStream {
    use hbb_common::tokio::io::AsyncWriteExt;
    let tokio_tungstenite::MaybeTlsStream::Plain(sock) = ws.get_mut() else {
        panic!("plain socket")
    };
    let mut frame = vec![0x82, 0xff];
    frame.extend_from_slice(&announced.to_be_bytes());
    frame.extend_from_slice(&[1, 2, 3, 4]);
    frame.resize(frame.len() + sent, 0);
    let _ = sock.write_all(&frame).await;
    sock
}

/// Signalling messages over 1 MiB close the connection, on WebSocket and TCP;
/// a large online request still fits (issue #7).
#[tokio::test]
async fn signalling_messages_over_1_mib_are_refused() {
    use hbb_common::tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = Server::start().await;
    // 40000 IDs, about 560 KB.
    let ids: Vec<String> = (0..40_000).map(|i| format!("{:09}", 100_000_000 + i)).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(server.online(&ids).await.len(), 5_000);

    // The start of a 2 MiB WebSocket frame.
    let mut ws = server.ws().await;
    let sock = partial_ws_frame(&mut ws, 2 << 20, 64 << 10).await;
    let closed = timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 1024];
        while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "oversized WebSocket message");

    let mut tcp = TcpStream::connect(("127.0.0.1", server.port)).await.unwrap();
    tcp.write_all(&((((1u32 << 20) + 1) << 2) | 3).to_le_bytes())
        .await
        .unwrap();
    let closed = timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; 1024];
        while let Ok(n) = tcp.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "oversized TCP frame");
}

/// The per-IP limits on new IDs and on registrations in a row are settings
/// (issue #12): here 3 IDs, from the command line, and 6 registrations, from
/// the environment.
#[tokio::test]
async fn per_ip_registration_limits_are_configurable() {
    let server = Server::start_with(
        "127.0.0.0/8,::1/128",
        &["--max-new-ids-per-ip", "3"],
        &[("MAX_REGISTER_BURST_PER_IP", "6")],
    )
    .await;
    let result = |msg: RendezvousMessage| msg.register_pk_response().result.enum_value();
    // One connection per registration, as a device holds one per ID.
    let mut held = Vec::new();
    for id in ["123456731", "123456732", "123456733"] {
        let mut ws = server.ws().await;
        register(&mut ws, id).await;
        held.push(ws);
    }
    // A fourth new ID from the same IP is refused...
    let mut ws = server.ws().await;
    send(&mut ws, registration("123456734", b"123456734")).await;
    assert_eq!(result(recv(&mut ws).await), Ok(register_pk_response::Result::TOO_FREQUENT));
    // ...while known IDs still register, up to 6 registrations in a row.
    for id in ["123456731", "123456732"] {
        let mut ws = server.ws().await;
        register(&mut ws, id).await;
        held.push(ws);
    }
    let mut ws = server.ws().await;
    send(&mut ws, registration("123456733", b"123456733")).await;
    assert_eq!(result(recv(&mut ws).await), Ok(register_pk_response::Result::TOO_FREQUENT));
    // Another IP has its own count.
    let mut other = server.ws_ip("203.0.113.56").await;
    register(&mut other, "123456734").await;
}

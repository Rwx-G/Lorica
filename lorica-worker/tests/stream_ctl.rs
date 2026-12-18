// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The stream control channel and the stream sockets against a real
//! kernel (Story 12.2 Lot A, Story 12.5 Lot A). Linux only.

use std::io::{IoSlice, IoSliceMut, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::time::Duration;

use lorica_worker::fd_passing::StreamProto;
use lorica_worker::stream_ctl::{
    chunk_sockets, create_seqpacket_pair, recv_msg, send_msg, DrainedEntry, StreamCtlError,
    StreamCtlMsg, StreamSocket, ATTACH_MAX_SOCKETS,
};
use lorica_worker::stream_sockets::{
    bind_range, bind_tcp_stream_listener, bind_udp_group, BindFailureKind,
};
use lorica_worker::transfer::TransferChannel;
use nix::fcntl::{fcntl, FcntlArg, FdFlag};
use nix::sys::socket::{
    self, getsockopt, sockopt, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage,
    UnixAddr,
};
use nix::sys::stat::fstat;
use socket2::{Domain, SockRef, Socket, Type};

const STREAM_ID: &str = "6f1c1a52-5b0e-4f7e-9a51-1a7c5a1b2c3d";

/// Inode of the open file description behind `fd`.
fn inode(fd: impl AsFd) -> u64 {
    fstat(fd).expect("fstat").st_ino
}

/// How many descriptors of this process refer to socket inode `ino`.
fn open_fds_on(ino: u64) -> usize {
    let target = format!("socket:[{ino}]");
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .filter_map(|e| e.ok())
        .filter(|e| {
            std::fs::read_link(e.path())
                .map(|l| l.to_string_lossy() == target)
                .unwrap_or(false)
        })
        .count()
}

fn plain_socket(domain: Domain, ty: Type) -> OwnedFd {
    OwnedFd::from(Socket::new(domain, ty, None).expect("socket"))
}

/// A base port where `count` consecutive ports are free for TCP and UDP
/// on every address, IPv4 and IPv6 alike.
fn free_ports(count: u16) -> u16 {
    'search: for _ in 0..64 {
        let probe = TcpListener::bind("127.0.0.1:0").expect("probe");
        let base = probe.local_addr().unwrap().port();
        drop(probe);
        if base > u16::MAX - count {
            continue;
        }
        for port in base..base + count {
            for ty in [Type::STREAM, Type::DGRAM] {
                let s = Socket::new(Domain::IPV6, ty, None).unwrap();
                s.set_only_v6(false).unwrap();
                let addr: SocketAddr = (IpAddr::from([0u16; 8]), port).into();
                if s.bind(&addr.into()).is_err() {
                    continue 'search;
                }
            }
        }
        return base;
    }
    panic!("no run of {count} free ports found");
}

fn v6_unspecified(port: u16) -> SocketAddr {
    SocketAddr::new("::".parse().unwrap(), port)
}

fn sa(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), port)
}

#[test]
fn attach_round_trips_a_real_listener_that_still_accepts() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let listener = bind_tcp_stream_listener(sa("127.0.0.1", 0)).unwrap();
    let local = SockRef::from(&listener)
        .local_addr()
        .unwrap()
        .as_socket()
        .unwrap();
    let ino = inode(&listener);

    let msg = StreamCtlMsg::Attach {
        seq: 41,
        stream_id: STREAM_ID.into(),
        bind_gen: 7,
        sockets: vec![StreamSocket {
            proto: StreamProto::Tcp,
            addr: local,
            fd: listener,
        }],
    };
    send_msg(&sup, &msg).unwrap();

    let StreamCtlMsg::Attach {
        seq,
        stream_id,
        bind_gen,
        mut sockets,
    } = recv_msg(&wrk).unwrap()
    else {
        panic!("expected attach");
    };
    assert_eq!((seq, stream_id.as_str(), bind_gen), (41, STREAM_ID, 7));
    assert_eq!(sockets.len(), 1);
    let received = sockets.pop().unwrap();
    assert_eq!(received.proto, StreamProto::Tcp);
    assert_eq!(received.addr, local);
    assert_eq!(inode(&received.fd), ino, "same socket, fresh descriptor");
    let flags = FdFlag::from_bits_truncate(fcntl(&received.fd, FcntlArg::F_GETFD).unwrap());
    assert!(flags.contains(FdFlag::FD_CLOEXEC), "MSG_CMSG_CLOEXEC");

    // Drop the sender's copy: the received descriptor alone serves.
    drop(msg);
    let worker_listener = TcpListener::from(received.fd);
    let mut client = TcpStream::connect(local).unwrap();
    let (mut served, _) = worker_listener.accept().unwrap();
    client.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    served.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");

    // The answer travels back on the same pair.
    send_msg(&wrk, &StreamCtlMsg::Ack { seq: 41, count: 1 }).unwrap();
    assert!(matches!(
        recv_msg(&sup).unwrap(),
        StreamCtlMsg::Ack { seq: 41, count: 1 }
    ));
}

#[test]
fn a_1024_socket_binding_round_trips_in_32_fd_chunks() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let sockets: Vec<StreamSocket> = (0..1024u16)
        .map(|i| StreamSocket {
            proto: StreamProto::Udp,
            addr: SocketAddr::new("::".parse().unwrap(), 20_000 + i),
            fd: plain_socket(Domain::IPV6, Type::DGRAM),
        })
        .collect();
    let inodes: Vec<u64> = sockets.iter().map(|s| inode(&s.fd)).collect();

    let chunks = chunk_sockets(sockets);
    assert_eq!(chunks.len(), 1024 / ATTACH_MAX_SOCKETS);
    let mut seen = 0usize;
    for (seq, chunk) in chunks.into_iter().enumerate() {
        assert_eq!(chunk.len(), ATTACH_MAX_SOCKETS);
        let msg = StreamCtlMsg::Attach {
            seq: seq as u64,
            stream_id: STREAM_ID.into(),
            bind_gen: 3,
            sockets: chunk,
        };
        // Stop-and-wait: one message in flight, as the supervisor does.
        send_msg(&sup, &msg).unwrap();
        let StreamCtlMsg::Attach {
            seq: got_seq,
            sockets,
            ..
        } = recv_msg(&wrk).unwrap()
        else {
            panic!("expected attach");
        };
        assert_eq!(got_seq, seq as u64);
        for s in &sockets {
            assert_eq!(s.addr.port(), 20_000 + seen as u16, "order kept");
            assert_eq!(inode(&s.fd), inodes[seen]);
            seen += 1;
        }
    }
    assert_eq!(seen, 1024);
}

#[test]
fn chunking_keeps_order_and_a_short_tail() {
    let sockets: Vec<StreamSocket> = (0..70u16)
        .map(|i| StreamSocket {
            proto: StreamProto::Tcp,
            addr: sa("127.0.0.1", 1 + i),
            fd: plain_socket(Domain::IPV4, Type::STREAM),
        })
        .collect();
    let chunks = chunk_sockets(sockets);
    let sizes: Vec<usize> = chunks.iter().map(Vec::len).collect();
    assert_eq!(
        sizes,
        [
            ATTACH_MAX_SOCKETS,
            ATTACH_MAX_SOCKETS,
            70 - 2 * ATTACH_MAX_SOCKETS
        ]
    );
    let ports: Vec<u16> = chunks.iter().flatten().map(|s| s.addr.port()).collect();
    assert_eq!(ports, (1..=70).collect::<Vec<u16>>());
    assert!(chunk_sockets(Vec::new()).is_empty());
}

#[test]
fn send_refuses_an_attach_past_the_fd_ceiling_or_empty() {
    let (sup, _wrk) = create_seqpacket_pair().unwrap();
    for count in [0, ATTACH_MAX_SOCKETS + 1] {
        let msg = StreamCtlMsg::Attach {
            seq: 1,
            stream_id: STREAM_ID.into(),
            bind_gen: 1,
            sockets: (0..count)
                .map(|_| StreamSocket {
                    proto: StreamProto::Tcp,
                    addr: sa("127.0.0.1", 1),
                    fd: plain_socket(Domain::IPV4, Type::STREAM),
                })
                .collect(),
        };
        assert!(matches!(
            send_msg(&sup, &msg),
            Err(StreamCtlError::Invalid(_))
        ));
    }
}

/// Send a hand-built payload with `fds` attached, bypassing the encoder.
fn send_raw(sock: &OwnedFd, payload: &[u8], fds: &[RawFd]) {
    let iov = [IoSlice::new(payload)];
    let rights = [ControlMessage::ScmRights(fds)];
    let cmsgs: &[ControlMessage<'_>] = if fds.is_empty() { &[] } else { &rights };
    socket::sendmsg::<UnixAddr>(sock.as_raw_fd(), &iov, cmsgs, MsgFlags::empty(), None)
        .expect("raw sendmsg");
}

#[test]
fn a_truncated_payload_closes_every_received_fd() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let passed = plain_socket(Domain::IPV4, Type::STREAM);
    let ino = inode(&passed);
    assert_eq!(open_fds_on(ino), 1);

    let oversized = vec![b'a'; 9000];
    send_raw(&sup, &oversized, &[passed.as_raw_fd()]);
    assert!(matches!(recv_msg(&wrk), Err(StreamCtlError::Truncated)));
    assert_eq!(open_fds_on(ino), 1, "the received copy was closed");
}

#[test]
fn too_many_fds_truncate_the_control_data_and_close_what_arrived() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let passed: Vec<OwnedFd> = (0..ATTACH_MAX_SOCKETS + 1)
        .map(|_| plain_socket(Domain::IPV4, Type::STREAM))
        .collect();
    let inodes: Vec<u64> = passed.iter().map(inode).collect();
    let raw: Vec<RawFd> = passed.iter().map(AsRawFd::as_raw_fd).collect();

    send_raw(&sup, b"attach 1 s1 1", &raw);
    let got = recv_msg(&wrk);
    assert!(matches!(got, Err(StreamCtlError::Truncated)), "{got:?}");
    for ino in inodes {
        assert_eq!(open_fds_on(ino), 1);
    }
}

#[test]
fn a_count_mismatch_closes_every_received_fd() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let passed = plain_socket(Domain::IPV4, Type::STREAM);
    let ino = inode(&passed);

    // Two socket tokens, one fd.
    send_raw(
        &sup,
        b"attach 1 s1 2 stream:tcp:2:127.0.0.1:1 stream:tcp:2:127.0.0.1:2",
        &[passed.as_raw_fd()],
    );
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 1, tokens: 2 })
    ));
    assert_eq!(open_fds_on(ino), 1);

    // An fd on a message that carries none.
    send_raw(&sup, b"refresh 2 drain_ms=10", &[passed.as_raw_fd()]);
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 1, tokens: 0 })
    ));
    assert_eq!(open_fds_on(ino), 1);

    // A socket token whose bind_gen is not the header's.
    send_raw(
        &sup,
        b"attach 3 s1 2 stream:tcp:9:127.0.0.1:1",
        &[passed.as_raw_fd()],
    );
    assert!(matches!(recv_msg(&wrk), Err(StreamCtlError::Malformed(_))));
    assert_eq!(open_fds_on(ino), 1);

    // The channel survives bad messages.
    send_msg(
        &sup,
        &StreamCtlMsg::Refresh {
            seq: 4,
            drain_ms: 5,
        },
    )
    .unwrap();
    assert!(matches!(
        recv_msg(&wrk).unwrap(),
        StreamCtlMsg::Refresh {
            seq: 4,
            drain_ms: 5
        }
    ));
}

#[test]
fn a_closed_peer_reads_as_closed() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    drop(sup);
    assert!(matches!(recv_msg(&wrk), Err(StreamCtlError::Closed)));
    assert!(matches!(
        send_msg(&wrk, &StreamCtlMsg::Ack { seq: 1, count: 0 }),
        Err(StreamCtlError::Send(_))
    ));
}

#[test]
fn tcp_a_second_bind_on_the_same_port_is_address_in_use() {
    let port = free_ports(1);
    let _first = bind_tcp_stream_listener(sa("127.0.0.1", port)).unwrap();
    let err = bind_tcp_stream_listener(sa("127.0.0.1", port)).unwrap_err();
    assert_eq!(err.kind, BindFailureKind::AddressInUse);
    assert_eq!(err.proto, StreamProto::Tcp);
    assert_eq!(err.addr.port(), port);
    assert!(
        err.source.to_string().contains("os error 98"),
        "{}",
        err.source
    );

    // A foreign holder is refused the same way: SO_REUSEPORT is off.
    let port = free_ports(1);
    let _squatter = TcpListener::bind(sa("127.0.0.1", port)).unwrap();
    let err = bind_tcp_stream_listener(sa("127.0.0.1", port)).unwrap_err();
    assert_eq!(err.kind, BindFailureKind::AddressInUse);
}

#[test]
fn udp_a_group_of_four_binds_and_a_plain_fifth_socket_is_refused() {
    let port = free_ports(1);
    let addr = sa("127.0.0.1", port);
    let group = bind_udp_group(addr, 4).unwrap();
    assert_eq!(group.len(), 4);
    for fd in &group {
        let local = SockRef::from(fd).local_addr().unwrap().as_socket().unwrap();
        assert_eq!(local, addr);
        assert!(SockRef::from(fd).reuse_port().unwrap());
    }
    let err = UdpSocket::bind(addr).unwrap_err();
    assert_eq!(
        BindFailureKind::from_io_error(&err),
        BindFailureKind::AddressInUse
    );
}

#[test]
fn ipv6_unspecified_is_dual_stack_and_refuses_ipv4_on_its_port_tcp() {
    let port = free_ports(1);
    let dual = bind_tcp_stream_listener(v6_unspecified(port)).unwrap();
    assert!(
        !SockRef::from(&dual).only_v6().unwrap(),
        "[::] is dual stack"
    );
    for ip in ["0.0.0.0", "127.0.0.1"] {
        let err = bind_tcp_stream_listener(sa(ip, port)).unwrap_err();
        assert_eq!(err.kind, BindFailureKind::AddressInUse, "{ip}");
    }
    // And an IPv4 client reaches the dual-stack listener.
    let listener = TcpListener::from(dual);
    let _client = TcpStream::connect(sa("127.0.0.1", port)).unwrap();
    let (_, peer) = listener.accept().unwrap();
    assert!(peer.is_ipv6(), "IPv4 peers arrive IPv4-mapped: {peer}");
}

#[test]
fn ipv6_unspecified_udp_group_refuses_a_plain_ipv4_socket() {
    let port = free_ports(1);
    let group = bind_udp_group(v6_unspecified(port), 2).unwrap();
    for fd in &group {
        assert!(!SockRef::from(fd).only_v6().unwrap());
    }
    for ip in ["0.0.0.0", "127.0.0.1"] {
        let err = UdpSocket::bind(sa(ip, port)).unwrap_err();
        assert_eq!(
            BindFailureKind::from_io_error(&err),
            BindFailureKind::AddressInUse,
            "{ip}"
        );
    }
}

/// The kernel is no backstop between two same-user `SO_REUSEPORT` UDP
/// sockets: a second group on the port is admitted, on `0.0.0.0`,
/// `127.0.0.1` or the very same address, and joins or shadows the first.
/// Only the supervisor's own registry can refuse a second UDP binding on a
/// port this node already serves. Pinned so that fact cannot be forgotten.
#[test]
fn udp_reuseport_groups_of_one_user_are_not_refused_by_the_kernel() {
    let port = free_ports(1);
    let _dual = bind_udp_group(v6_unspecified(port), 2).unwrap();
    for addr in [
        sa("0.0.0.0", port),
        sa("127.0.0.1", port),
        v6_unspecified(port),
    ] {
        assert!(bind_udp_group(addr, 2).is_ok(), "{addr} was refused");
    }
}

#[test]
fn ipv6_literal_is_v6_only_and_coexists_with_ipv4_loopback() {
    for proto in [StreamProto::Tcp, StreamProto::Udp] {
        let port = free_ports(1);
        let v6_fds = match proto {
            StreamProto::Tcp => vec![bind_tcp_stream_listener(sa("::1", port)).unwrap()],
            StreamProto::Udp => bind_udp_group(sa("::1", port), 2).unwrap(),
        };
        for fd in &v6_fds {
            assert!(SockRef::from(fd).only_v6().unwrap(), "{proto} [::1]");
        }
        let v4_fds = match proto {
            StreamProto::Tcp => vec![bind_tcp_stream_listener(sa("127.0.0.1", port)).unwrap()],
            StreamProto::Udp => bind_udp_group(sa("127.0.0.1", port), 2).unwrap(),
        };
        assert!(!v4_fds.is_empty());
    }
}

#[test]
fn ipv6_only_is_set_explicitly_whatever_the_default() {
    // Every IPv6 socket the module creates carries an explicit value, so
    // the outcome is the rule's and never `net.ipv6.bindv6only`'s.
    let port = free_ports(1);
    let dual = bind_tcp_stream_listener(v6_unspecified(port)).unwrap();
    let literal = bind_tcp_stream_listener(sa("::1", free_ports(1))).unwrap();
    assert!(!SockRef::from(&dual).only_v6().unwrap());
    assert!(SockRef::from(&literal).only_v6().unwrap());
    let udp_dual = bind_udp_group(v6_unspecified(port), 1).unwrap();
    assert!(!SockRef::from(&udp_dual[0]).only_v6().unwrap());
}

#[test]
fn bind_range_is_all_or_nothing_and_names_the_failing_port() {
    for proto in [StreamProto::Tcp, StreamProto::Udp] {
        let base = free_ports(3);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let blocker: Box<dyn std::any::Any> = match proto {
            StreamProto::Tcp => Box::new(TcpListener::bind((ip, base + 1)).unwrap()),
            StreamProto::Udp => Box::new(UdpSocket::bind((ip, base + 1)).unwrap()),
        };
        let err = bind_range(proto, ip, base..=base + 2, 2).unwrap_err();
        assert_eq!(err.addr.port(), base + 1, "{proto}");
        assert_eq!(err.kind, BindFailureKind::AddressInUse);
        drop(blocker);

        // The port bound before the failure was released.
        let range = bind_range(proto, ip, base..=base + 2, 2).unwrap();
        let expected = match proto {
            StreamProto::Tcp => 1,
            StreamProto::Udp => 2,
        };
        assert_eq!(range.len(), 3);
        for (i, port) in range.iter().enumerate() {
            assert_eq!(port.addr, SocketAddr::new(ip, base + i as u16));
            assert_eq!(port.sockets.len(), expected);
        }
    }
}

fn memfd(name: &std::ffi::CStr) -> OwnedFd {
    nix::sys::memfd::memfd_create(name, nix::sys::memfd::MFdFlags::MFD_CLOEXEC)
        .expect("memfd_create")
}

#[test]
fn caps_round_trips_a_region_memfd_the_worker_can_read() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let region = memfd(c"lorica-stream-caps-it");
    let mut file = std::fs::File::from(region.try_clone().unwrap());
    file.write_all(b"LORICASC").unwrap();
    let ino = inode(&region);

    send_msg(
        &sup,
        &StreamCtlMsg::Caps {
            seq: 12,
            stream_id: STREAM_ID.into(),
            caps_gen: 3,
            slot: 5,
            region,
        },
    )
    .unwrap();
    let StreamCtlMsg::Caps {
        seq,
        stream_id,
        caps_gen,
        slot,
        region,
    } = recv_msg(&wrk).unwrap()
    else {
        panic!("expected caps");
    };
    assert_eq!(
        (seq, stream_id.as_str(), caps_gen, slot),
        (12, STREAM_ID, 3, 5)
    );
    assert_eq!(inode(&region), ino, "same memfd, fresh descriptor");
    let flags = FdFlag::from_bits_truncate(fcntl(&region, FcntlArg::F_GETFD).unwrap());
    assert!(flags.contains(FdFlag::FD_CLOEXEC), "MSG_CMSG_CLOEXEC");
    let mut received = std::fs::File::from(region);
    received.seek(SeekFrom::Start(0)).unwrap();
    let mut magic = [0u8; 8];
    received.read_exact(&mut magic).unwrap();
    assert_eq!(&magic, b"LORICASC");
}

/// How many descriptors of this process refer to the memfd named `name`
/// (each test names its own).
fn open_fds_on_memfd(name: &str) -> usize {
    let target = format!("/memfd:{name} ");
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .filter_map(|e| e.ok())
        .filter(|e| {
            std::fs::read_link(e.path()).is_ok_and(|l| {
                let link = l.to_string_lossy();
                link.starts_with(&target) || link == target.trim_end()
            })
        })
        .count()
}

#[test]
fn a_caps_with_a_wrong_fd_count_closes_what_arrived() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let first = memfd(c"lorica-caps-first");
    let second = memfd(c"lorica-caps-second");

    send_raw(
        &sup,
        b"caps 1 s1 2 slot=0 stream-caps:2",
        &[first.as_raw_fd(), second.as_raw_fd()],
    );
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 2, tokens: 1 })
    ));
    send_raw(&sup, b"caps 2 s1 2 slot=0 stream-caps:2", &[]);
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 0, tokens: 1 })
    ));
    // A token whose generation is not the header's.
    send_raw(
        &sup,
        b"caps 3 s1 2 slot=0 stream-caps:9",
        &[first.as_raw_fd()],
    );
    assert!(matches!(recv_msg(&wrk), Err(StreamCtlError::Malformed(_))));
    for name in ["lorica-caps-first", "lorica-caps-second"] {
        assert_eq!(
            open_fds_on_memfd(name),
            1,
            "a received copy of {name} leaked"
        );
    }
}

#[test]
fn transfer_hands_the_worker_a_channel_end_that_still_reaches_its_pair() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let (ours, theirs) = TransferChannel::pair().unwrap();
    let ino = inode(&theirs);

    send_msg(
        &sup,
        &StreamCtlMsg::Transfer {
            seq: 21,
            slot: 2,
            timeout_ms: 1_500,
            channel: theirs.into_fd(),
        },
    )
    .unwrap();
    assert_eq!(open_fds_on(ino), 0, "in flight, the sender's copy closed");
    let StreamCtlMsg::Transfer {
        seq,
        slot,
        timeout_ms,
        channel,
    } = recv_msg(&wrk).unwrap()
    else {
        panic!("expected transfer");
    };
    assert_eq!((seq, slot, timeout_ms), (21, 2, 1_500));
    assert_eq!(inode(&channel), ino, "same socket, fresh descriptor");
    assert_eq!(open_fds_on(ino), 1, "the received copy is the only one");
    let flags = FdFlag::from_bits_truncate(fcntl(&channel, FcntlArg::F_GETFD).unwrap());
    assert!(flags.contains(FdFlag::FD_CLOEXEC), "MSG_CMSG_CLOEXEC");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let channel = TransferChannel::from(channel);
    ours.send_frame(b"hello", &[], deadline).unwrap();
    assert_eq!(channel.recv_frame(64, 2, deadline).unwrap().bytes, b"hello");
}

#[test]
fn a_transfer_with_a_wrong_fd_count_closes_what_arrived() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let first = memfd(c"lorica-xfer-first");
    let second = memfd(c"lorica-xfer-second");

    send_raw(
        &sup,
        b"transfer 1 slot=0 timeout_ms=1000 stream-xfer",
        &[first.as_raw_fd(), second.as_raw_fd()],
    );
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 2, tokens: 1 })
    ));
    send_raw(&sup, b"transfer 2 slot=0 timeout_ms=1000 stream-xfer", &[]);
    assert!(matches!(
        recv_msg(&wrk),
        Err(StreamCtlError::FdCountMismatch { fds: 0, tokens: 1 })
    ));
    for name in ["lorica-xfer-first", "lorica-xfer-second"] {
        assert_eq!(
            open_fds_on_memfd(name),
            1,
            "a received copy of {name} leaked"
        );
    }
}

#[test]
fn a_drain_report_carries_what_each_stream_transferred() {
    let (sup, wrk) = create_seqpacket_pair().unwrap();
    let entries = vec![
        DrainedEntry {
            stream_id: STREAM_ID.into(),
            closed: 1,
            finished: 2,
            transferred: 3,
            slot_overflow: 4,
        },
        DrainedEntry {
            stream_id: "s2".into(),
            closed: 0,
            finished: 0,
            transferred: u64::MAX,
            slot_overflow: u64::MAX,
        },
    ];
    send_msg(
        &wrk,
        &StreamCtlMsg::Drained {
            seq: 4,
            entries: entries.clone(),
        },
    )
    .unwrap();
    let StreamCtlMsg::Drained { seq, entries: got } = recv_msg(&sup).unwrap() else {
        panic!("expected drained");
    };
    assert_eq!((seq, got), (4, entries));
}

/// Receive one datagram on `fd` and return the destination address the
/// kernel reported in `IP_PKTINFO` or `IPV6_PKTINFO`, if any.
fn destination_of_next_datagram(fd: &OwnedFd) -> Option<IpAddr> {
    let mut buf = [0u8; 64];
    let mut iov = [IoSliceMut::new(&mut buf)];
    let mut cmsg = nix::cmsg_space!(nix::libc::in6_pktinfo, nix::libc::in_pktinfo);
    let msg = socket::recvmsg::<SockaddrStorage>(
        fd.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::empty(),
    )
    .expect("recvmsg");
    let mut destination = None;
    for c in msg.cmsgs().expect("cmsgs") {
        match c {
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                destination = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    info.ipi_addr.s_addr,
                ))));
            }
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                destination = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
            }
            _ => {}
        }
    }
    destination
}

/// Send one datagram to `to` from an unconnected socket and read it back
/// on the single slot of `group`.
fn send_and_read_destination(group: &[OwnedFd], to: SocketAddr) -> Option<IpAddr> {
    let slot = &group[0];
    socket2::SockRef::from(slot)
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let client = UdpSocket::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
    client.send_to(b"q", to).unwrap();
    destination_of_next_datagram(slot)
}

/// Story 12.5 D-g: the IPv4 wildcard reports the address a client sent
/// to, here `127.0.0.2`, not the one the routing table would pick.
#[test]
fn ipv4_wildcard_reports_the_destination_of_each_datagram() {
    let port = free_ports(1);
    let group = bind_udp_group(sa("0.0.0.0", port), 1).unwrap();
    assert!(getsockopt(&group[0], sockopt::Ipv4PacketInfo).unwrap());
    assert_eq!(
        send_and_read_destination(&group, sa("127.0.0.2", port)),
        Some(IpAddr::from([127, 0, 0, 2]))
    );
}

/// Story 12.5 D-g's assumption, pinned: on a dual-stack `[::]` socket,
/// `IPV6_RECVPKTINFO` alone reports an IPv4 datagram's destination,
/// IPv4-mapped, so no `IP_PKTINFO` is needed on it.
#[test]
fn ipv6_wildcard_reports_the_ipv4_destination_of_an_ipv4_datagram() {
    let port = free_ports(1);
    let group = bind_udp_group(v6_unspecified(port), 1).unwrap();
    assert!(getsockopt(&group[0], sockopt::Ipv6RecvPacketInfo).unwrap());
    let destination = send_and_read_destination(&group, sa("127.0.0.2", port))
        .expect("an IPV6_PKTINFO for an IPv4 datagram");
    assert_eq!(destination.to_canonical(), IpAddr::from([127, 0, 0, 2]));
}

#[test]
fn a_specific_listen_address_asks_for_no_destination() {
    let v4 = bind_udp_group(sa("127.0.0.1", free_ports(1)), 1).unwrap();
    assert!(!getsockopt(&v4[0], sockopt::Ipv4PacketInfo).unwrap());
    let v6 = bind_udp_group(sa("::1", free_ports(1)), 1).unwrap();
    assert!(!getsockopt(&v6[0], sockopt::Ipv6RecvPacketInfo).unwrap());
    assert_eq!(
        send_and_read_destination(
            &v4,
            socket2::SockRef::from(&v4[0])
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
        ),
        None
    );
}

#[test]
fn an_address_not_on_the_host_is_address_not_available() {
    // 192.0.2.10 is TEST-NET-1 (RFC 5737), never configured on a host.
    let err = bind_tcp_stream_listener(sa("192.0.2.10", 5432)).unwrap_err();
    assert_eq!(err.kind, BindFailureKind::AddressNotAvailable);
    let err = bind_udp_group(sa("192.0.2.10", 5432), 2).unwrap_err();
    assert_eq!(err.kind, BindFailureKind::AddressNotAvailable);
}

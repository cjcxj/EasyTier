use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::sync::{Mutex as TokioMutex, Notify, mpsc};

use crate::{
    config::{P2pPolicyFlags, PeerId},
    connectivity::{
        hole_punch::udp::{
            SelectPunchListener, SelectPunchListenerResponse, SendPunchPacketBothEasySym,
            SendPunchPacketBothEasySymResponse, SendPunchPacketCone, SendPunchPacketEasySym,
            SendPunchPacketHardSym, SendPunchPacketHardSymResponse, UdpHolePunchInbound,
            UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchServer,
            UdpHolePunchSignalError, UdpHolePunchSignaling, UdpHolePunchTransportSink, UdpNatType,
            UdpPunchAcceptor, UdpPunchCandidate, UdpPunchClientMethod, UdpPunchListener,
            UdpPunchSocket, UdpResolvedPublicAddr, UdpSymPunchLock, collect_udp_punch_tasks,
            connector::{UdpHolePunchConnectorData, UdpHolePunchConnectorParts},
            effective_nat_type,
        },
        stun::{STEP_PROBE_PORT, StunInfoProvider},
        transport::ConnectedUdpSession,
    },
    foundation::task::ExternalTaskSignal,
    proto::common::{NatType, PeerFeatureFlag, StunInfo},
    socket::{
        ListenerConnectionCounter,
        udp::{UdpBindOptions, UdpSessionLayer, UdpSessionSocket, VirtualUdpSocket},
    },
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NatSide {
    Sym,
    Cone,
}

#[derive(Clone)]
enum SymPortAllocator {
    Step { step: i32, base_port: u16 },
    Preserve { offset: i32 },
    Block { min_port: u16, max_port: u16 },
}

#[derive(Clone)]
enum SymEgressStrategy {
    Fixed(Ipv4Addr),
    DestinationRotating {
        /// Maps destination IP -> egress IP. Allows modeling CGNAT pools where STUN
        /// servers observe `.9, .10` while the Cone peer is reached from an unsampled `.13`.
        per_dst_ip: BTreeMap<Ipv4Addr, Ipv4Addr>,
        fallback_ip: Ipv4Addr,
    },
}

type SimSocketSender = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

struct SimRouterState {
    cone_public_ip: Ipv4Addr,
    sym_egress: SymEgressStrategy,
    sym_allocator: SymPortAllocator,
    sym_next_step_seq: u16,
    sym_next_block_offset: u16,
    /// `(sym_local_port, dst_public_addr) -> sym_mapped_public_addr`
    sym_mappings: BTreeMap<(u16, SocketAddr), SocketAddr>,
    /// `(sym_mapped_public_addr, expected_remote_public_addr) -> sym_local_port`
    sym_reverse: BTreeMap<(SocketAddr, SocketAddr), u16>,
    /// `(cone_local_port) -> cone_mapped_public_addr`
    cone_mappings: BTreeMap<u16, SocketAddr>,
    /// `cone_mapped_public_addr -> cone_local_port`
    cone_reverse: BTreeMap<SocketAddr, u16>,
    /// `(cone_mapped_public_addr, remote_public_addr)` opened by Cone outbound traffic
    cone_allowed_remotes: BTreeSet<(SocketAddr, SocketAddr)>,
    /// Local sockets registered by `(side, local_port)`
    sockets: BTreeMap<(NatSide, u16), SimSocketSender>,
}

struct SimFabric {
    state: StdMutex<SimRouterState>,
    next_ephemeral_sym: AtomicU16,
    next_ephemeral_cone: AtomicU16,
}

impl SimFabric {
    fn new(
        cone_public_ip: Ipv4Addr,
        sym_egress: SymEgressStrategy,
        sym_allocator: SymPortAllocator,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(SimRouterState {
                cone_public_ip,
                sym_egress,
                sym_allocator,
                sym_next_step_seq: 0,
                sym_next_block_offset: 0,
                sym_mappings: BTreeMap::new(),
                sym_reverse: BTreeMap::new(),
                cone_mappings: BTreeMap::new(),
                cone_reverse: BTreeMap::new(),
                cone_allowed_remotes: BTreeSet::new(),
                sockets: BTreeMap::new(),
            }),
            next_ephemeral_sym: AtomicU16::new(41000),
            next_ephemeral_cone: AtomicU16::new(21000),
        })
    }

    fn bind_socket(
        self: &Arc<Self>,
        side: NatSide,
        requested_port: Option<u16>,
    ) -> anyhow::Result<Arc<SimSocket>> {
        let mut guard = self.state.lock().unwrap();
        let port = match requested_port.filter(|&p| p > 0) {
            Some(p) => {
                if guard.sockets.contains_key(&(side, p)) {
                    anyhow::bail!("simulated port {p} already in use");
                }
                p
            }
            None => loop {
                let candidate = match side {
                    NatSide::Sym => self.next_ephemeral_sym.fetch_add(1, Ordering::Relaxed),
                    NatSide::Cone => self.next_ephemeral_cone.fetch_add(1, Ordering::Relaxed),
                };
                if candidate > 0 && !guard.sockets.contains_key(&(side, candidate)) {
                    break candidate;
                }
            },
        };

        let (tx, rx) = mpsc::unbounded_channel();
        guard.sockets.insert((side, port), tx);
        let local_ip = match side {
            NatSide::Sym => Ipv4Addr::new(10, 0, 1, 2),
            NatSide::Cone => Ipv4Addr::new(10, 0, 2, 2),
        };
        Ok(Arc::new(SimSocket {
            side,
            local_addr: SocketAddr::V4(SocketAddrV4::new(local_ip, port)),
            fabric: self.clone(),
            rx: TokioMutex::new(rx),
        }))
    }

    fn resolve_cone_public_addr(&self, local_port: u16) -> SocketAddr {
        let mut guard = self.state.lock().unwrap();
        if let Some(&mapped) = guard.cone_mappings.get(&local_port) {
            return mapped;
        }
        let mapped = SocketAddr::V4(SocketAddrV4::new(guard.cone_public_ip, local_port));
        guard.cone_mappings.insert(local_port, mapped);
        guard.cone_reverse.insert(mapped, local_port);
        mapped
    }

    fn resolve_sym_mapping_for_dst(&self, local_port: u16, dst: SocketAddr) -> SocketAddr {
        let mut guard = self.state.lock().unwrap();
        Self::get_or_alloc_sym_mapping(&mut guard, local_port, dst)
    }

    fn get_or_alloc_sym_mapping(
        state: &mut SimRouterState,
        local_port: u16,
        dst: SocketAddr,
    ) -> SocketAddr {
        if let Some(&mapped) = state.sym_mappings.get(&(local_port, dst)) {
            return mapped;
        }

        let dst_v4 = match dst.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let pub_ip = match &state.sym_egress {
            SymEgressStrategy::Fixed(ip) => *ip,
            SymEgressStrategy::DestinationRotating {
                per_dst_ip,
                fallback_ip,
            } => per_dst_ip.get(&dst_v4).copied().unwrap_or(*fallback_ip),
        };

        let mapped_port = match &state.sym_allocator {
            SymPortAllocator::Step { step, base_port } => {
                let seq = state.sym_next_step_seq;
                state.sym_next_step_seq = state.sym_next_step_seq.saturating_add(1);
                let p = i32::from(*base_port) + i32::from(seq) * *step;
                p.clamp(1024, 65535) as u16
            }
            SymPortAllocator::Preserve { offset } => {
                let p = i32::from(local_port) + *offset;
                p.clamp(1024, 65535) as u16
            }
            SymPortAllocator::Block { min_port, max_port } => {
                let span = (*max_port)
                    .saturating_sub(*min_port)
                    .saturating_add(1)
                    .max(1);
                let idx = state.sym_next_block_offset % span;
                state.sym_next_block_offset = state.sym_next_block_offset.wrapping_add(1);
                *min_port + idx
            }
        };

        let mapped = SocketAddr::V4(SocketAddrV4::new(pub_ip, mapped_port));
        state.sym_mappings.insert((local_port, dst), mapped);
        state.sym_reverse.insert((mapped, dst), local_port);
        mapped
    }

    fn send_datagram(&self, side: NatSide, local_port: u16, data: &[u8], dst: SocketAddr) {
        let mut guard = self.state.lock().unwrap();
        match side {
            NatSide::Sym => {
                let src_pub = Self::get_or_alloc_sym_mapping(&mut guard, local_port, dst);
                if let Some(&cone_local_port) = guard.cone_reverse.get(&dst)
                    && guard.cone_allowed_remotes.contains(&(dst, src_pub))
                    && let Some(tx) = guard.sockets.get(&(NatSide::Cone, cone_local_port))
                {
                    let _ = tx.send((data.to_vec(), src_pub));
                }
            }
            NatSide::Cone => {
                let src_pub = if let Some(&mapped) = guard.cone_mappings.get(&local_port) {
                    mapped
                } else {
                    let mapped =
                        SocketAddr::V4(SocketAddrV4::new(guard.cone_public_ip, local_port));
                    guard.cone_mappings.insert(local_port, mapped);
                    guard.cone_reverse.insert(mapped, local_port);
                    mapped
                };
                guard.cone_allowed_remotes.insert((src_pub, dst));

                // Strict NAT4 filtering: deliver ONLY if Sym already created a mapping for
                // `(mapped == dst, expected_remote == src_pub)`.
                if let Some(&sym_local_port) = guard.sym_reverse.get(&(dst, src_pub))
                    && let Some(tx) = guard.sockets.get(&(NatSide::Sym, sym_local_port))
                {
                    let _ = tx.send((data.to_vec(), src_pub));
                }
            }
        }
    }
}

struct SimSocket {
    side: NatSide,
    local_addr: SocketAddr,
    fabric: Arc<SimFabric>,
    rx: TokioMutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
}

#[async_trait]
impl VirtualUdpSocket for SimSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.fabric
            .send_datagram(self.side, self.local_addr.port(), data, addr);
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        let Some((packet, addr)) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sim socket closed",
            ));
        };
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Ok((len, addr))
    }
}

struct SimAcceptor {
    layer: Arc<UdpSessionLayer<SimSocket>>,
}

#[async_trait]
impl UdpPunchAcceptor for SimAcceptor {
    async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket> {
        let session = self.layer.accept().await?;
        let remote = session.peer_addr()?;
        Ok(UdpPunchSocket::new(session, remote, self.layer.clone()))
    }
}

#[derive(Debug)]
struct SimConnCounter {
    layer: std::sync::Weak<UdpSessionLayer<SimSocket>>,
}

impl ListenerConnectionCounter for SimConnCounter {
    fn get(&self) -> Option<u32> {
        Some(
            self.layer
                .upgrade()
                .map(|layer| layer.active_session_count() as u32)
                .unwrap_or(0),
        )
    }
}

struct SimRuntime {
    side: NatSide,
    fabric: Arc<SimFabric>,
    connect_timeout: Duration,
}

impl SimRuntime {
    fn new(side: NatSide, fabric: Arc<SimFabric>) -> Arc<Self> {
        Arc::new(Self {
            side,
            fabric,
            connect_timeout: Duration::from_millis(250),
        })
    }
}

#[async_trait]
impl UdpHolePunchRuntime for SimRuntime {
    type Socket = SimSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let requested_port = options.local_addr.map(|a| a.port()).filter(|&p| p > 0);
        self.fabric.bind_socket(self.side, requested_port)
    }

    async fn resolve_udp_public_addr(
        &self,
        socket: Arc<Self::Socket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        let local_port = socket.local_addr()?.port();
        let mapped_addr = match self.side {
            NatSide::Cone => self.fabric.resolve_cone_public_addr(local_port),
            NatSide::Sym => self.fabric.resolve_sym_mapping_for_dst(
                local_port,
                SocketAddr::from(([198, 51, 100, 1], 3478)),
            ),
        };
        Ok(UdpResolvedPublicAddr {
            mapped_addr,
            port_mapping_lease: None,
        })
    }

    async fn create_listener(
        &self,
        _prefer_port_mapping: bool,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        let socket = self.fabric.bind_socket(self.side, None)?;
        let mapped_addr = self
            .resolve_udp_public_addr(socket.clone())
            .await?
            .mapped_addr;
        let layer = Arc::new(UdpSessionLayer::new(socket.clone()));
        let hole_punch_observers = layer.hole_punch_observers();
        let conn_counter = Arc::new(SimConnCounter {
            layer: Arc::downgrade(&layer),
        });
        let acceptor = Box::new(SimAcceptor { layer });
        Ok(UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr,
            conn_counter,
            acceptor,
            port_mapping_lease: None,
        })
    }

    async fn create_port_bound_listener(
        &self,
        port: u16,
    ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        let socket = self.fabric.bind_socket(self.side, Some(port))?;
        let mapped_addr = self
            .resolve_udp_public_addr(socket.clone())
            .await?
            .mapped_addr;
        let layer = Arc::new(UdpSessionLayer::new(socket.clone()));
        let hole_punch_observers = layer.hole_punch_observers();
        let conn_counter = Arc::new(SimConnCounter {
            layer: Arc::downgrade(&layer),
        });
        let acceptor = Box::new(SimAcceptor { layer });
        Ok(UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr,
            conn_counter,
            acceptor,
            port_mapping_lease: None,
        })
    }

    async fn connect_with_socket(
        &self,
        socket: Arc<Self::Socket>,
        remote: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket> {
        let layer = Arc::new(UdpSessionLayer::new(socket));
        let session = tokio::time::timeout(self.connect_timeout, layer.connect(remote))
            .await
            .map_err(|_| anyhow::anyhow!("sim connect timeout"))??;
        Ok(UdpPunchSocket::new(session, remote, layer))
    }
}

#[derive(Default)]
struct SimTransportSink {
    client_count: AtomicUsize,
    server_count: AtomicUsize,
    notify: Notify,
}

#[async_trait]
impl UdpHolePunchTransportSink for SimTransportSink {
    async fn add_client_transport(
        &self,
        _connected: ConnectedUdpSession,
        _requested_url: url::Url,
    ) -> anyhow::Result<()> {
        self.client_count.fetch_add(1, Ordering::Relaxed);
        self.notify.notify_waiters();
        Ok(())
    }

    async fn add_server_transport(
        &self,
        _connected: ConnectedUdpSession,
        _requested_url: url::Url,
    ) -> anyhow::Result<()> {
        self.server_count.fetch_add(1, Ordering::Relaxed);
        self.notify.notify_waiters();
        Ok(())
    }
}

struct SimStunProvider {
    stun_info: StunInfo,
    fabric: Arc<SimFabric>,
    anchor_dst: SocketAddr,
}

#[async_trait]
impl StunInfoProvider for SimStunProvider {
    fn get_stun_info(&self) -> StunInfo {
        self.stun_info.clone()
    }

    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        let port = if local_port > 0 { local_port } else { 55000 };
        Ok(self
            .fabric
            .resolve_sym_mapping_for_dst(port, self.anchor_dst))
    }

    async fn get_tcp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
        unreachable!()
    }

    fn update_stun_info(&self) {}
}

struct DirectServerSignaling<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    server: Arc<UdpHolePunchServer<R, T>>,
    cone_calls: AtomicU32,
    hard_sym_calls: AtomicU32,
}

#[async_trait]
impl<R, T> UdpHolePunchSignaling for DirectServerSignaling<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    async fn select_punch_listener(
        &self,
        _dst_peer_id: PeerId,
        request: SelectPunchListener,
    ) -> Result<SelectPunchListenerResponse, UdpHolePunchSignalError> {
        self.server.select_punch_listener(request).await
    }

    async fn send_punch_packet_cone(
        &self,
        _dst_peer_id: PeerId,
        request: SendPunchPacketCone,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.cone_calls.fetch_add(1, Ordering::Relaxed);
        self.server.send_punch_packet_cone(request).await
    }

    async fn send_punch_packet_hard_sym(
        &self,
        _dst_peer_id: PeerId,
        request: SendPunchPacketHardSym,
    ) -> Result<SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
        self.hard_sym_calls.fetch_add(1, Ordering::Relaxed);
        self.server.send_punch_packet_hard_sym(request).await
    }

    async fn send_punch_packet_easy_sym(
        &self,
        _dst_peer_id: PeerId,
        request: SendPunchPacketEasySym,
    ) -> Result<(), UdpHolePunchSignalError> {
        self.server.send_punch_packet_easy_sym(request).await
    }

    async fn send_punch_packet_both_easy_sym(
        &self,
        _dst_peer_id: PeerId,
        request: SendPunchPacketBothEasySym,
    ) -> Result<SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError> {
        self.server.send_punch_packet_both_easy_sym(request).await
    }
}

struct SimPeerSource {
    my_peer_id: PeerId,
    demand: Arc<ExternalTaskSignal>,
}

#[async_trait]
impl UdpHolePunchPeerSource for SimPeerSource {
    fn local_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        P2pPolicyFlags::default()
    }

    async fn candidates(&self) -> Vec<UdpPunchCandidate> {
        Vec::new()
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        self.demand.clone()
    }

    fn is_local_virtual_ip(&self, _ip: &IpAddr) -> bool {
        false
    }

    async fn is_easytier_managed_ipv6(&self, _ip: &Ipv6Addr) -> bool {
        false
    }
}

async fn setup_pair(
    cone_public_ip: Ipv4Addr,
    sym_egress: SymEgressStrategy,
    sym_allocator: SymPortAllocator,
    sym_stun_info: StunInfo,
) -> (
    Arc<SimFabric>,
    Arc<UdpHolePunchServer<SimRuntime, SimTransportSink>>,
    Arc<SimTransportSink>,
    Arc<DirectServerSignaling<SimRuntime, SimTransportSink>>,
    Arc<SimRuntime>,
    Arc<SimStunProvider>,
) {
    let fabric = SimFabric::new(cone_public_ip, sym_egress, sym_allocator);
    let cone_runtime = SimRuntime::new(NatSide::Cone, fabric.clone());
    let sym_runtime = SimRuntime::new(NatSide::Sym, fabric.clone());
    let cone_sink = Arc::new(SimTransportSink::default());

    let cone_stun = Arc::new(SimStunProvider {
        stun_info: StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            public_ip: vec![cone_public_ip.to_string()],
            ..Default::default()
        },
        fabric: fabric.clone(),
        anchor_dst: SocketAddr::from(([198, 51, 100, 1], 3478)),
    });
    let sym_stun = Arc::new(SimStunProvider {
        stun_info: sym_stun_info,
        fabric: fabric.clone(),
        anchor_dst: SocketAddr::from(([198, 51, 100, 200], 3478)),
    });

    let server = Arc::new(UdpHolePunchServer::new(
        cone_runtime,
        cone_stun,
        cone_sink.clone(),
        UdpSymPunchLock::default(),
    ));
    server.start().await;

    let signaling = Arc::new(DirectServerSignaling {
        server: server.clone(),
        cone_calls: AtomicU32::new(0),
        hard_sym_calls: AtomicU32::new(0),
    });

    (fabric, server, cone_sink, signaling, sym_runtime, sym_stun)
}

async fn run_sym_task(
    sym_runtime: Arc<SimRuntime>,
    signaling: Arc<DirectServerSignaling<SimRuntime, SimTransportSink>>,
    sym_stun: Arc<SimStunProvider>,
) -> Arc<SimTransportSink> {
    let info = sym_stun.get_stun_info();
    let my_nat_type: UdpNatType = effective_nat_type(&info).into();
    let tasks = collect_udp_punch_tasks(
        1,
        my_nat_type,
        P2pPolicyFlags::default(),
        vec![UdpPunchCandidate {
            peer_id: 2,
            udp_nat_type: NatType::PortRestricted,
            feature_flag: Some(PeerFeatureFlag::default()),
            has_direct_connection: false,
            has_recent_traffic: false,
        }],
        |_| false,
    );
    assert_eq!(tasks.len(), 1);
    assert_eq!(
        tasks[0]
            .my_nat_type
            .get_punch_hole_method(tasks[0].dst_nat_type, false),
        UdpPunchClientMethod::SymToCone
    );

    let client_sink = Arc::new(SimTransportSink::default());
    let parts = Arc::new(UdpHolePunchConnectorParts {
        peer_source: Arc::new(SimPeerSource {
            my_peer_id: 1,
            demand: Arc::new(ExternalTaskSignal::new()),
        }),
        signaling,
        transport_sink: client_sink.clone(),
        runtime: sym_runtime,
        stun: sym_stun,
        sym_punch_lock: UdpSymPunchLock::default(),
        try_cone_before_sym: AtomicBool::new(false),
    });
    let connector = UdpHolePunchConnectorData::new(parts);
    tokio::time::timeout(
        Duration::from_secs(30),
        connector.sym_to_cone(tasks.into_iter().next().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    client_sink
}

#[tokio::test]
async fn nat34_sim_destination_rotating_cgnat_with_unsampled_egress_connects() {
    let cone_ip = Ipv4Addr::new(198, 51, 100, 1);
    let stun1_ip = Ipv4Addr::new(198, 51, 100, 200);
    let stun2_ip = Ipv4Addr::new(198, 51, 100, 201);
    let sampled_1 = Ipv4Addr::new(203, 0, 113, 9);
    let sampled_2 = Ipv4Addr::new(203, 0, 113, 10);
    let unsampled_cone_egress = Ipv4Addr::new(203, 0, 113, 13);

    let mut per_dst_ip = BTreeMap::new();
    per_dst_ip.insert(stun1_ip, sampled_1);
    per_dst_ip.insert(stun2_ip, sampled_2);
    per_dst_ip.insert(cone_ip, unsampled_cone_egress);

    let (_fabric, server, cone_sink, signaling, sym_runtime, sym_stun) = setup_pair(
        cone_ip,
        SymEgressStrategy::DestinationRotating {
            per_dst_ip,
            fallback_ip: sampled_1,
        },
        SymPortAllocator::Block {
            min_port: 44000,
            max_port: 44040,
        },
        StunInfo {
            udp_nat_type: NatType::Symmetric as i32,
            public_ip: vec![sampled_1.to_string(), sampled_2.to_string()],
            egress_pool_cidr: Some("203.0.113.8/29".to_string()),
            port_block_min: Some(44000),
            port_block_max: Some(44040),
            local_probe_base_port: Some(STEP_PROBE_PORT as u32),
            ..Default::default()
        },
    )
    .await;

    let client_sink = run_sym_task(sym_runtime, signaling, sym_stun).await;
    assert_eq!(client_sink.client_count.load(Ordering::Relaxed), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while cone_sink.server_count.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn nat34_sim_monotonic_port_step_punches_deterministically() {
    let cone_ip = Ipv4Addr::new(198, 51, 100, 1);
    let sym_ip = Ipv4Addr::new(203, 0, 113, 20);
    let (_fabric, server, cone_sink, signaling, sym_runtime, sym_stun) = setup_pair(
        cone_ip,
        SymEgressStrategy::Fixed(sym_ip),
        SymPortAllocator::Step {
            step: 118,
            base_port: 41000,
        },
        StunInfo {
            udp_nat_type: NatType::Symmetric as i32,
            public_ip: vec![sym_ip.to_string()],
            port_step: Some(118),
            port_block_min: Some(41000),
            port_block_max: Some(41354),
            local_probe_base_port: Some(STEP_PROBE_PORT as u32),
            ..Default::default()
        },
    )
    .await;

    let client_sink = run_sym_task(sym_runtime, signaling, sym_stun).await;
    assert_eq!(client_sink.client_count.load(Ordering::Relaxed), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while cone_sink.server_count.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn nat34_sim_port_preserve_punches_in_first_round() {
    let cone_ip = Ipv4Addr::new(198, 51, 100, 1);
    let sym_ip = Ipv4Addr::new(203, 0, 113, 30);
    let (_fabric, server, cone_sink, signaling, sym_runtime, sym_stun) = setup_pair(
        cone_ip,
        SymEgressStrategy::Fixed(sym_ip),
        SymPortAllocator::Preserve { offset: 1000 },
        StunInfo {
            udp_nat_type: NatType::Symmetric as i32,
            public_ip: vec![sym_ip.to_string()],
            port_preserve: Some(true),
            port_preserve_offset: Some(1000),
            local_probe_base_port: Some(STEP_PROBE_PORT as u32),
            ..Default::default()
        },
    )
    .await;

    let client_sink = run_sym_task(sym_runtime, signaling, sym_stun).await;
    assert_eq!(client_sink.client_count.load(Ordering::Relaxed), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while cone_sink.server_count.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn nat34_sim_narrow_pba_block_punches_without_blind_scan() {
    let cone_ip = Ipv4Addr::new(198, 51, 100, 1);
    let sym_ip = Ipv4Addr::new(203, 0, 113, 40);
    let (_fabric, server, cone_sink, signaling, sym_runtime, sym_stun) = setup_pair(
        cone_ip,
        SymEgressStrategy::Fixed(sym_ip),
        SymPortAllocator::Block {
            min_port: 48000,
            max_port: 48120,
        },
        StunInfo {
            udp_nat_type: NatType::Symmetric as i32,
            public_ip: vec![sym_ip.to_string()],
            port_block_min: Some(48000),
            port_block_max: Some(48120),
            local_probe_base_port: Some(STEP_PROBE_PORT as u32),
            ..Default::default()
        },
    )
    .await;

    let client_sink = run_sym_task(sym_runtime, signaling, sym_stun).await;
    assert_eq!(client_sink.client_count.load(Ordering::Relaxed), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while cone_sink.server_count.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn nat34_sim_misdetected_cone_escalates_to_sym_and_connects() {
    let cone_ip = Ipv4Addr::new(198, 51, 100, 1);
    let sym_ip = Ipv4Addr::new(203, 0, 113, 50);
    let (_fabric, server, cone_sink, signaling, sym_runtime, sym_stun) = setup_pair(
        cone_ip,
        SymEgressStrategy::Fixed(sym_ip),
        SymPortAllocator::Step {
            step: 1,
            base_port: 41000,
        },
        StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            public_ip: vec![sym_ip.to_string()],
            port_step: Some(1),
            port_block_min: Some(41000),
            port_block_max: Some(41354),
            local_probe_base_port: Some(STEP_PROBE_PORT as u32),
            ..Default::default()
        },
    )
    .await;

    let info = sym_stun.get_stun_info();
    let my_nat_type: UdpNatType = effective_nat_type(&info).into();
    let tasks = collect_udp_punch_tasks(
        1,
        my_nat_type,
        P2pPolicyFlags::default(),
        vec![UdpPunchCandidate {
            peer_id: 2,
            udp_nat_type: NatType::PortRestricted,
            feature_flag: Some(PeerFeatureFlag::default()),
            has_direct_connection: false,
            has_recent_traffic: false,
        }],
        |_| false,
    );
    assert_eq!(tasks.len(), 1);
    assert_eq!(
        tasks[0]
            .my_nat_type
            .get_punch_hole_method(tasks[0].dst_nat_type, false),
        UdpPunchClientMethod::ConeToCone
    );
    let client_sink = Arc::new(SimTransportSink::default());
    let peer_source = Arc::new(SimPeerSource {
        my_peer_id: 1,
        demand: Arc::new(ExternalTaskSignal::new()),
    });
    let parts = Arc::new(UdpHolePunchConnectorParts {
        peer_source,
        signaling: signaling.clone(),
        transport_sink: client_sink.clone(),
        runtime: sym_runtime,
        stun: sym_stun,
        sym_punch_lock: UdpSymPunchLock::default(),
        try_cone_before_sym: AtomicBool::new(true),
    });
    let connector = UdpHolePunchConnectorData::new(parts);
    let task_info = tasks.into_iter().next().unwrap();

    tokio::time::timeout(Duration::from_secs(20), connector.cone_to_cone(task_info))
        .await
        .unwrap()
        .unwrap();

    assert!(signaling.cone_calls.load(Ordering::Relaxed) >= 2);
    assert!(signaling.hard_sym_calls.load(Ordering::Relaxed) >= 1);
    assert_eq!(client_sink.client_count.load(Ordering::Relaxed), 1);
    assert_eq!(cone_sink.server_count.load(Ordering::Relaxed), 1);
    server.stop().await;
}

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::{
    config::P2pPolicyFlags,
    connectivity::stun::pool_hosts,
    proto::common::{NatType, PeerFeatureFlag, StunInfo},
    socket::udp::VirtualUdpSocket,
};

use super::{
    UdpNatType, UdpPunchCandidate, UdpPunchClientMethod, collect_udp_punch_tasks,
    effective_nat_type, server::send_symmetric_hole_punch_packet_with_plan, spray::build_spray_plan,
};

struct RotatingEgressSocket {
    expected: Arc<Mutex<Vec<SocketAddr>>>,
    sent: Mutex<Vec<SocketAddr>>,
    hits: AtomicUsize,
}

#[async_trait]
impl VirtualUdpSocket for RotatingEgressSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:40000".parse().unwrap())
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.sent.lock().await.push(addr);
        if self.expected.lock().await.contains(&addr) {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        Ok(data.len())
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn rotating_egress_nat4_reaches_cone_through_real_decision_and_spray_path() {
    let info = StunInfo {
        udp_nat_type: NatType::PortRestricted as i32,
        public_ip: vec!["198.51.100.8".to_owned()],
        egress_pool_cidr: Some("198.51.100.8/29".to_owned()),
        port_step: Some(118),
        port_block_min: Some(41000),
        port_block_max: Some(50794),
        local_probe_base_port: Some(30000),
        ..Default::default()
    };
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

    let pool = pool_hosts(info.egress_pool_cidr.as_deref().unwrap()).unwrap();
    let mut expected = Vec::new();
    for index in 0..84usize {
        expected.push(SocketAddr::new(
            pool[index % pool.len()].into(),
            41000 + 118 * index as u16,
        ));
    }
    let socket = Arc::new(RotatingEgressSocket {
        expected: Arc::new(Mutex::new(expected)),
        sent: Mutex::new(Vec::new()),
        hits: AtomicUsize::new(0),
    });
    let cold_ports = [1000, 1001, 1002, 1003];
    let plan = build_spray_plan(&[pool[0]], Some(&info), 0, 0, 600, &cold_ports);

    send_symmetric_hole_punch_packet_with_plan(&plan, socket.clone(), 77)
        .await
        .unwrap();

    assert!(socket.hits.load(Ordering::Relaxed) > 0);
    assert_eq!(socket.sent.lock().await.len(), 600 * 3);
}

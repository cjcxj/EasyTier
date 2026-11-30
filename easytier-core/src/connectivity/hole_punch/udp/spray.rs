use std::{net::Ipv4Addr, time::Duration};

#[allow(unused_imports)]
use crate::{
    connectivity::stun::{PortPattern, STEP_PROBE_PORT, pool_hosts, predicted_ports},
    foundation::time::Instant,
    proto::common::StunInfo,
};

pub const HOT_IPS_PER_ROUND: usize = 4;
pub const COLD_SPRAY_FLOOR: usize = 128;
pub const MIN_SLOT_PACE: Duration = Duration::from_millis(2);

pub struct SprayPlan {
    pub hot_ips: Vec<Ipv4Addr>,
    pub hot_ports: Vec<u16>,
    pub cold_ips: Vec<Ipv4Addr>,
    pub cold_ports: Vec<u16>,
    pub cold_start: usize,
    pub max_packets: usize,
    pub cold_budget: usize,
}

pub fn build_spray_plan(
    observed_ips: &[Ipv4Addr],
    _stun_info: Option<&StunInfo>,
    _round: u32,
    port_index: usize,
    max_packets: usize,
    shuffled_ports: &[u16],
) -> SprayPlan {
    SprayPlan {
        hot_ips: Vec::new(),
        hot_ports: Vec::new(),
        cold_ips: observed_ips.to_vec(),
        cold_ports: shuffled_ports.to_vec(),
        cold_start: port_index,
        max_packets,
        cold_budget: max_packets,
    }
}

pub struct SprayPacer {
    next_slot: Instant,
}

impl SprayPacer {
    pub fn new() -> Self {
        Self {
            next_slot: Instant::now(),
        }
    }

    pub async fn wait_turn(&mut self) {
        let now = Instant::now();
        if now >= self.next_slot {
            self.next_slot = now + MIN_SLOT_PACE;
            return;
        }
        let debt = self.next_slot.saturating_duration_since(now);
        crate::foundation::time::sleep(debt.max(MIN_SLOT_PACE)).await;
        self.next_slot = Instant::now() + MIN_SLOT_PACE;
    }
}

impl Default for SprayPacer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stun_info() -> StunInfo {
        StunInfo {
            egress_pool_cidr: Some("198.51.100.8/29".to_owned()),
            port_step: Some(118),
            port_block_min: Some(41000),
            port_block_max: Some(41354),
            local_probe_base_port: Some(30000),
            ..Default::default()
        }
    }

    #[test]
    fn plan_expands_pool_and_keeps_four_hot_ips() {
        let observed = [Ipv4Addr::new(198, 51, 100, 9)];
        let ports = [1000, 1001, 1002];
        let plan = build_spray_plan(&observed, Some(&stun_info()), 0, 1, 600, &ports);

        assert_eq!(plan.hot_ips.len(), HOT_IPS_PER_ROUND);
        assert_eq!(plan.hot_ips[0], observed[0]);
        assert_eq!(plan.cold_ips.len(), 8);
        assert_eq!(plan.cold_ports, ports);
        assert_eq!(plan.cold_start, 1);
    }

    #[test]
    fn plan_uses_directed_ports_and_reserves_cold_floor() {
        let observed = [Ipv4Addr::new(198, 51, 100, 9)];
        let ports = [1000, 1001, 1002];
        let plan = build_spray_plan(&observed, Some(&stun_info()), 0, 0, 600, &ports);

        assert_eq!(plan.hot_ports, vec![41000, 41118, 41236]);
        assert_eq!(plan.cold_budget, COLD_SPRAY_FLOOR);
    }

    #[test]
    fn plan_expands_cold_budget_and_narrows_cold_ips_in_later_rounds() {
        let observed = [
            Ipv4Addr::new(198, 51, 100, 8),
            Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(198, 51, 100, 10),
            Ipv4Addr::new(198, 51, 100, 11),
            Ipv4Addr::new(198, 51, 100, 12),
            Ipv4Addr::new(198, 51, 100, 13),
            Ipv4Addr::new(198, 51, 100, 14),
            Ipv4Addr::new(198, 51, 100, 15),
        ];
        let ports = [1000, 1001, 1002];
        let first = build_spray_plan(&observed, Some(&stun_info()), 0, 0, 600, &ports);
        let later = build_spray_plan(&observed, Some(&stun_info()), 2, 0, 600, &ports);

        assert_eq!(first.cold_budget, COLD_SPRAY_FLOOR);
        assert_eq!(later.cold_budget, COLD_SPRAY_FLOOR * 4);
        assert!(later.cold_ips.len() < first.cold_ips.len());
    }

    #[test]
    fn pool_hosts_rejects_oversized_spray_pools() {
        assert!(pool_hosts("198.51.100.0/20").is_none());
        assert_eq!(pool_hosts("198.51.100.1/32").unwrap().len(), 1);
    }

    #[test]
    fn predicted_ports_aligns_pba_without_step() {
        let pattern = PortPattern {
            block_min: 42000,
            block_max: 42010,
            local_base_port: STEP_PROBE_PORT,
            ..Default::default()
        };
        assert_eq!(
            predicted_ports(&pattern, STEP_PROBE_PORT, 3),
            vec![42000, 42001, 42002]
        );
    }
}

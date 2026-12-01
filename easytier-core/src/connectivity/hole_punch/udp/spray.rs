use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::{
    connectivity::stun::{
        MAX_PORT_BLOCK_SPAN, POOL_MAX_HOSTS, PortPattern, STEP_PROBE_PORT, covering_pool,
        parse_pool_cidr, predicted_ports,
    },
    foundation::time::Instant,
    proto::common::StunInfo,
};

pub const HARD_SYM_SOCKET_COUNT: usize = 84;
pub const HOT_IPS_PER_ROUND: usize = 4;
pub const COLD_SPRAY_FLOOR: usize = 128;
pub const DEFAULT_SYMMETRIC_SPRAY: usize = 1024;
pub const DEFAULT_PUNCH_PPS: usize = 1500;
pub const MIN_SLOT_PACE: Duration = Duration::from_millis(2);
const MAX_PACING_LAG: Duration = Duration::from_millis(50);
const SLOT_PACE: Duration = Duration::from_nanos(1_000_000_000 / DEFAULT_PUNCH_PPS as u64);

pub struct SprayPlan {
    pub targeted_ips: Vec<Ipv4Addr>,
    pub targeted_ports: Vec<u16>,
    pub targeted_budget: usize,
    pub hot_ips: Vec<Ipv4Addr>,
    pub hot_ports: Vec<u16>,
    pub hot_budget: usize,
    pub cold_ips: Vec<Ipv4Addr>,
    pub cold_ports: Vec<u16>,
    pub cold_start: usize,
    pub cold_budget: usize,
    pub port_vec_len: usize,
    pub max_packets: usize,
}

fn usable_public_ip(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

fn ip_in_cidr(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = !0u32 << (32 - prefix_len);
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

pub fn hot_window(ips: &[Ipv4Addr], round: u32, limit: usize) -> Vec<Ipv4Addr> {
    let limit = if limit == 0 || limit > HOT_IPS_PER_ROUND {
        HOT_IPS_PER_ROUND
    } else {
        limit
    };
    if ips.len() <= limit {
        return ips.to_vec();
    }
    let start = (round as usize * limit) % ips.len();
    (0..limit)
        .map(|index| ips[(start + index) % ips.len()])
        .collect()
}

pub fn expand_pool_cold_ips(
    observed: &[Ipv4Addr],
    pool: Option<(Ipv4Addr, u8)>,
    round: u32,
    limit: usize,
) -> Vec<Ipv4Addr> {
    let Some((network, prefix_len)) = pool else {
        return Vec::new();
    };
    if !(20..=32).contains(&prefix_len) {
        return Vec::new();
    }

    let total = 1usize << (32 - prefix_len);
    let window = total.min(limit.clamp(1, HOT_IPS_PER_ROUND));
    let observed_set = observed.iter().copied().collect::<BTreeSet<_>>();
    let sampled_seed = observed
        .iter()
        .copied()
        .find(|&ip| ip_in_cidr(ip, network, prefix_len))
        .unwrap_or(network);
    let pool_base = u32::from(network) & !((total as u32) - 1);
    let block = if total > window && round > 0 {
        let blocks = total / window;
        pool_base + (((round as usize - 1) % blocks) * window) as u32
    } else {
        u32::from(sampled_seed) & !((window as u32) - 1)
    };

    (0..window)
        .map(|offset| Ipv4Addr::from(block + offset as u32))
        .filter(|ip| !observed_set.contains(ip))
        .collect()
}

pub fn align_pba_bounds(min_port: u16, max_port: u16) -> (u16, u16) {
    let mut low = u32::from(min_port).saturating_sub(32);
    let mut high = u32::from(max_port) + 128;
    for block_size in [256u32, 512, 1024] {
        let block_low = (u32::from(min_port) / block_size) * block_size;
        let block_high = block_low + block_size - 1;
        if u32::from(max_port) <= block_high {
            low = low.min(block_low);
            high = high.max(block_high);
            break;
        }
    }
    (low.max(1024) as u16, high.min(65535) as u16)
}

pub fn plan_targeted_ports(info: &StunInfo, round: u32) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |port: i64| {
        if (1..=u16::MAX as i64).contains(&port) {
            let port = port as u16;
            if seen.insert(port) {
                ports.push(port);
            }
        }
    };

    let local_base = info
        .local_probe_base_port
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port > 0)
        .unwrap_or(STEP_PROBE_PORT);

    if info.port_preserve == Some(true) {
        let pattern = PortPattern {
            port_preserve: true,
            port_preserve_offset: info.port_preserve_offset.unwrap_or(0),
            ..Default::default()
        };
        for port in predicted_ports(&pattern, local_base, HARD_SYM_SOCKET_COUNT) {
            push(i64::from(port));
        }
    }

    if let Some(step) = info.port_step.filter(|&step| step != 0) {
        let block_base = if step > 0 {
            info.port_block_min
        } else {
            info.port_block_max
        }
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port > 0);
        let detected_base = if step > 0 {
            info.min_port
        } else {
            info.max_port
        };
        let detected_base = u16::try_from(detected_base).ok().filter(|&port| port > 0);
        let base = block_base.or(detected_base);
        if let Some(base) = base {
            let pattern = PortPattern {
                port_step: step,
                block_min: base,
                block_max: base,
                ..Default::default()
            };
            for port in predicted_ports(&pattern, local_base, HARD_SYM_SOCKET_COUNT) {
                push(i64::from(port));
            }
        }
    }

    let block_base = info
        .min_port
        .max(info.port_block_min.unwrap_or(0))
        .min(u16::MAX as u32) as u16;
    let block_base = if block_base > 0 {
        block_base
    } else {
        local_base
    };
    for index in 0..HARD_SYM_SOCKET_COUNT {
        push(i64::from(block_base) + 20 + index as i64);
    }

    if let (Some(min_port), Some(max_port)) = (info.port_block_min, info.port_block_max)
        && let (Ok(min_port), Ok(max_port)) = (u16::try_from(min_port), u16::try_from(max_port))
        && max_port > min_port
        && max_port - min_port <= MAX_PORT_BLOCK_SPAN
    {
        let (low, high) = align_pba_bounds(min_port, max_port);
        if high >= low {
            let span = usize::from(high - low) + 1;
            let stride = if span > 384 { (span / 256).max(1) } else { 1 };
            let mut port = usize::from(low) + round as usize % stride;
            while port <= usize::from(high) {
                push(port as i64);
                port += stride;
            }
        }
    }

    ports
}

fn take_wrapping(values: &[u16], start: usize, count: usize) -> Vec<u16> {
    if values.is_empty() || count == 0 {
        return Vec::new();
    }
    let start = start % values.len();
    (0..count)
        .map(|index| values[(start + index) % values.len()])
        .collect()
}

pub fn build_spray_plan(
    observed_ips: &[Ipv4Addr],
    stun_info: Option<&StunInfo>,
    round: u32,
    port_index: usize,
    max_packets: usize,
    shuffled_ports: &[u16],
) -> SprayPlan {
    let mut observed = Vec::new();
    let mut seen = BTreeSet::new();
    for &ip in observed_ips.iter().take(POOL_MAX_HOSTS) {
        if usable_public_ip(ip) && seen.insert(ip) {
            observed.push(ip);
        }
    }
    if let Some(info) = stun_info {
        for raw in info.public_ip.iter().take(POOL_MAX_HOSTS) {
            if let Ok(ip) = raw.parse::<Ipv4Addr>()
                && usable_public_ip(ip)
                && seen.insert(ip)
            {
                observed.push(ip);
            }
        }
    }
    observed.truncate(POOL_MAX_HOSTS);

    let pool = stun_info
        .and_then(|info| info.egress_pool_cidr.as_deref())
        .and_then(parse_pool_cidr)
        .or_else(|| covering_pool(&observed));
    let hot_ips = hot_window(&observed, round, HOT_IPS_PER_ROUND);
    let cold_ips = expand_pool_cold_ips(&observed, pool, round, HOT_IPS_PER_ROUND);
    let mut targeted_ips = hot_ips.clone();
    let mut targeted_seen = targeted_ips.iter().copied().collect::<BTreeSet<_>>();
    for ip in &cold_ips {
        if targeted_seen.insert(*ip) {
            targeted_ips.push(*ip);
        }
    }
    let targeted_ports = stun_info
        .map(|info| plan_targeted_ports(info, round))
        .unwrap_or_default();

    let mut cold_budget = if cold_ips.is_empty() || max_packets == 0 {
        0
    } else {
        cold_ips
            .len()
            .saturating_mul(COLD_SPRAY_FLOOR)
            .min((max_packets / 4).max(1))
    };
    let remaining = max_packets.saturating_sub(cold_budget);
    let targeted_budget = targeted_ports
        .len()
        .saturating_mul(targeted_ips.len())
        .min(remaining);
    let mut hot_budget = remaining.saturating_sub(targeted_budget);
    if hot_ips.is_empty() {
        hot_budget = 0;
        cold_budget = max_packets.saturating_sub(targeted_budget);
    }

    let hot_start = if shuffled_ports.is_empty() {
        0
    } else {
        port_index % shuffled_ports.len()
    };
    let hot_port_count = if hot_ips.is_empty() {
        0
    } else {
        hot_budget
            .div_ceil(hot_ips.len())
            .min(DEFAULT_SYMMETRIC_SPRAY)
            .min(shuffled_ports.len())
    };
    let hot_ports = take_wrapping(shuffled_ports, hot_start, hot_port_count);
    hot_budget = hot_budget.min(hot_ports.len().saturating_mul(hot_ips.len()));

    let cold_start = if shuffled_ports.is_empty() {
        0
    } else {
        (hot_start + hot_ports.len()) % shuffled_ports.len()
    };
    let cold_port_count = if cold_ips.is_empty() {
        0
    } else {
        cold_budget
            .div_ceil(cold_ips.len())
            .min(COLD_SPRAY_FLOOR)
            .min(shuffled_ports.len())
    };
    let cold_ports = take_wrapping(shuffled_ports, cold_start, cold_port_count);
    cold_budget = cold_budget.min(cold_ports.len().saturating_mul(cold_ips.len()));

    SprayPlan {
        targeted_ips,
        targeted_ports,
        targeted_budget,
        hot_ips,
        hot_ports,
        hot_budget,
        cold_ips,
        cold_ports,
        cold_start,
        cold_budget,
        port_vec_len: shuffled_ports.len(),
        max_packets,
    }
}

/// Clones share one slot budget so concurrent peers cannot multiply the probe rate.
#[derive(Clone)]
pub struct SprayPacer {
    next_slot: Arc<Mutex<Instant>>,
}

impl SprayPacer {
    pub fn new() -> Self {
        Self {
            next_slot: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub async fn wait_turn(&self) {
        let now = Instant::now();
        let slot = {
            let mut next_slot = self.next_slot.lock().unwrap();
            // Keep overslept slots as debt so coarse OS timers do not lower the
            // average rate, but cap catch-up bursts to a bounded lag.
            let floor = now.checked_sub(MAX_PACING_LAG).unwrap_or(now);
            if *next_slot < floor {
                *next_slot = floor;
            }
            let slot = *next_slot;
            *next_slot = slot + SLOT_PACE;
            slot
        };
        let debt = slot.saturating_duration_since(now);
        if debt > MIN_SLOT_PACE {
            crate::foundation::time::sleep(debt).await;
        }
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
    use crate::connectivity::stun::pool_hosts;

    fn stun_info() -> StunInfo {
        StunInfo {
            min_port: 41000,
            max_port: 41354,
            egress_pool_cidr: Some("198.51.100.8/29".to_owned()),
            port_step: Some(118),
            port_block_min: Some(41000),
            port_block_max: Some(41354),
            local_probe_base_port: Some(30000),
            ..Default::default()
        }
    }

    #[test]
    fn plan_expands_pool_and_rotates_cold_window() {
        let observed = [Ipv4Addr::new(198, 51, 100, 9)];
        let ports = [1000, 1001, 1002];
        let plan = build_spray_plan(&observed, Some(&stun_info()), 0, 1, 600, &ports);

        assert_eq!(plan.hot_ips, observed);
        assert_eq!(
            plan.cold_ips,
            vec![
                Ipv4Addr::new(198, 51, 100, 8),
                Ipv4Addr::new(198, 51, 100, 10),
                Ipv4Addr::new(198, 51, 100, 11),
            ]
        );
        assert!(plan.targeted_ips.contains(&plan.cold_ips[2]));
        assert_eq!(plan.cold_ports, vec![1001, 1002, 1000]);
    }

    #[test]
    fn plan_uses_directed_ports_and_bounds_cold_budget() {
        let observed = [Ipv4Addr::new(198, 51, 100, 9)];
        let ports = [1000, 1001, 1002];
        let plan = build_spray_plan(&observed, Some(&stun_info()), 0, 0, 600, &ports);

        assert!(plan.targeted_ports.contains(&41000));
        assert!(plan.targeted_ports.contains(&41118));
        assert!(plan.targeted_ports.contains(&41020));
        assert!(plan.cold_budget > 0);
        assert!(plan.cold_budget <= 600 / 4);
        assert!(plan.targeted_budget + plan.hot_budget + plan.cold_budget <= plan.max_packets);
    }

    #[test]
    fn hot_window_and_pool_cold_ips_rotate_across_rounds() {
        let ips = [
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 3),
            Ipv4Addr::new(198, 51, 100, 4),
            Ipv4Addr::new(198, 51, 100, 5),
            Ipv4Addr::new(198, 51, 100, 6),
        ];
        assert_eq!(hot_window(&ips, 0, 4), ips[..4]);
        assert_eq!(hot_window(&ips, 1, 4), vec![ips[4], ips[5], ips[0], ips[1]]);

        let observed = [Ipv4Addr::new(198, 51, 100, 1)];
        let pool = Some((Ipv4Addr::new(198, 51, 100, 0), 29));
        let first = expand_pool_cold_ips(&observed, pool, 0, 4);
        let second = expand_pool_cold_ips(&observed, pool, 1, 4);
        let third = expand_pool_cold_ips(&observed, pool, 2, 4);
        assert_eq!(first, second);
        assert_eq!(
            third,
            vec![
                Ipv4Addr::new(198, 51, 100, 4),
                Ipv4Addr::new(198, 51, 100, 5),
                Ipv4Addr::new(198, 51, 100, 6),
                Ipv4Addr::new(198, 51, 100, 7),
            ]
        );
    }

    #[test]
    fn pba_bounds_alignment_matches_block_boundaries() {
        assert_eq!(align_pba_bounds(40010, 40080), (39936, 40208));
        assert_eq!(align_pba_bounds(40000, 40200), (39936, 40447));
        assert_eq!(align_pba_bounds(1000, 1050), (1024, 1178));
        assert_eq!(align_pba_bounds(65450, 65500), (65280, 65535));
    }

    #[test]
    fn targeted_ports_cover_preserve_step_and_pba() {
        let info = StunInfo {
            min_port: 41000,
            port_step: Some(118),
            port_preserve: Some(true),
            port_preserve_offset: Some(1000),
            local_probe_base_port: Some(30000),
            port_block_min: Some(45000),
            port_block_max: Some(45040),
            ..Default::default()
        };
        let ports = plan_targeted_ports(&info, 0);
        assert!(ports.contains(&31000));
        assert!(ports.contains(&31083));
        assert!(ports.contains(&45000));
        assert!(ports.contains(&45118));
        assert!(ports.contains(&45020));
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

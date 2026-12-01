//! NAT3/NAT4 egress pool inference and port allocator pattern measurement.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::task::JoinSet;

use crate::socket::{
    IpVersion, SocketContext,
    udp::{VirtualUdpSocket, VirtualUdpSocketFactory},
};

use super::client::{stun_udp_bind_options, udp_bind_request};

/// Maximum host count of an announced NAT egress pool (`/26` = 64 addresses).
pub const POOL_MAX_HOSTS: usize = 64;

/// Default number of fresh UDP bindings opened to measure port step & PBA block.
pub const DEFAULT_STEP_SAMPLES: usize = 4;

/// Base local source port for contiguous allocator probes and symmetric spray sockets.
pub const STEP_PROBE_PORT: u16 = 30000;

/// Maximum span (`max_port - min_port`) accepted as a tight PBA block.
pub const MAX_PORT_BLOCK_SPAN: u16 = 2048;

/// Maximum resolved IPv4 STUN destinations queried during wide egress observation.
pub const MAX_EGRESS_OBSERVE_SERVERS: usize = 24;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortPattern {
    pub port_step: i32,
    pub port_preserve: bool,
    pub port_preserve_offset: i32,
    pub block_min: u16,
    pub block_max: u16,
    pub local_base_port: u16,
    pub sample_ports: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocationSample {
    pub idx: usize,
    pub local_port: u16,
    pub mapped_port: u16,
    pub exact: bool,
}

fn bits_of(mut n: usize) -> u8 {
    let mut bits = 0u8;
    while n > 1 {
        n >>= 1;
        bits += 1;
    }
    bits
}

/// Computes the tightest IPv4 prefix (at most `POOL_MAX_HOSTS` = `/26`) covering the
/// largest cluster of observed egress IPv4 addresses.
///
/// Outlier addresses (e.g. a distant cross-ISP STUN observation) cannot pull the prefix
/// wider than `/26`, while tight `/29`..`/26` carrier CGNAT pools are reliably captured.
pub fn covering_pool(ips: &[Ipv4Addr]) -> Option<(Ipv4Addr, u8)> {
    let mut deduped = Vec::with_capacity(ips.len());
    let mut seen = BTreeSet::new();
    for &ip in ips {
        if seen.insert(ip) {
            deduped.push(ip);
        }
    }
    if deduped.len() < 2 {
        return None;
    }

    let min_ones = 32u8.saturating_sub(bits_of(POOL_MAX_HOSTS));
    let mut best_members = 1usize;
    let mut best_ones = 0u8;
    let mut best_base = 0u32;

    for ones in (min_ones..=32).rev() {
        let mask = if ones == 0 {
            0u32
        } else {
            !0u32 << (32 - ones)
        };
        let mut counts = BTreeMap::<u32, usize>::new();
        for &ip in &deduped {
            *counts.entry(u32::from(ip) & mask).or_insert(0) += 1;
        }
        let mut top_base = 0u32;
        let mut top_count = 0usize;
        for (base, count) in counts {
            if count > top_count || (count == top_count && base < top_base) {
                top_base = base;
                top_count = count;
            }
        }
        if top_count > best_members {
            best_members = top_count;
            best_ones = ones;
            best_base = top_base;
        }
    }

    if best_ones == 0 {
        None
    } else {
        Some((Ipv4Addr::from(best_base), best_ones))
    }
}

pub fn covering_pool_str(ips: &[Ipv4Addr]) -> Option<String> {
    covering_pool(ips).map(|(net, prefix)| format!("{net}/{prefix}"))
}

/// Parses an IPv4 CIDR string into `(masked_network_ip, prefix_len)` when the prefix
/// is within the bounded egress-pool range (`/20`..=`/32`).
pub fn parse_pool_cidr(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_str, len_str) = raw.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix_len: u8 = len_str.trim().parse().ok()?;
    if !(20..=32).contains(&prefix_len) {
        return None;
    }
    let mask = !0u32 << (32 - prefix_len);
    Some((Ipv4Addr::from(u32::from(ip) & mask), prefix_len))
}

pub fn pool_hosts(raw: &str) -> Option<Vec<Ipv4Addr>> {
    let (network, prefix_len) = parse_pool_cidr(raw)?;
    if prefix_len < 26 {
        return None;
    }
    let host_count = 1u32 << (32 - prefix_len);
    let base = u32::from(network);
    Some(
        (0..host_count)
            .map(|offset| Ipv4Addr::from(base + offset))
            .collect(),
    )
}

pub fn predicted_ports(
    pattern: &PortPattern,
    local_base_port: u16,
    count: usize,
) -> Vec<u16> {
    if count == 0 {
        return Vec::new();
    }

    let mut ports = Vec::with_capacity(count);
    if pattern.port_preserve {
        let base = i64::from(local_base_port) + i64::from(pattern.port_preserve_offset);
        for index in 0..count {
            let port = base + index as i64;
            if (1..=u16::MAX as i64).contains(&port) {
                ports.push(port as u16);
            }
        }
        return ports;
    }

    if pattern.port_step != 0
        && pattern.block_min > 0
        && pattern.block_max >= pattern.block_min
    {
        let base = if pattern.port_step > 0 {
            i64::from(pattern.block_min)
        } else {
            i64::from(pattern.block_max)
        };
        for index in 0..count {
            let port = base + i64::from(pattern.port_step) * index as i64;
            if (1..=u16::MAX as i64).contains(&port) {
                ports.push(port as u16);
            }
        }
        return ports;
    }

    if pattern.block_min > 0 && pattern.block_max >= pattern.block_min {
        let available = usize::from(pattern.block_max - pattern.block_min) + 1;
        for offset in 0..count.min(available) {
            ports.push(pattern.block_min + offset as u16);
        }
    }
    ports
}

/// Orders observed public IPv4 addresses with `primary` first, then `/16`-local
/// addresses, then any remaining distant addresses, deduplicating all entries.
pub fn prioritize_observed_ips<I>(primary: Option<Ipv4Addr>, ips: I) -> Vec<Ipv4Addr>
where
    I: IntoIterator<Item = Ipv4Addr>,
{
    let mut deduped = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(p) = primary {
        seen.insert(p);
        deduped.push(p);
    }
    for ip in ips {
        if seen.insert(ip) {
            deduped.push(ip);
        }
    }
    let Some(primary) = primary else {
        return deduped;
    };
    if deduped.len() <= 2 {
        return deduped;
    }

    let p16 = u32::from(primary) & 0xFFFF_0000;
    let mut same = Vec::with_capacity(deduped.len());
    let mut other = Vec::with_capacity(deduped.len());
    for ip in deduped.into_iter().skip(1) {
        if (u32::from(ip) & 0xFFFF_0000) == p16 {
            same.push(ip);
        } else {
            other.push(ip);
        }
    }

    let mut out = Vec::with_capacity(1 + same.len() + other.len());
    out.push(primary);
    out.extend(same);
    out.extend(other);
    out
}

/// Infers `port_step`, `port_preserve` (+ offset), and tight PBA port bounds from
/// multi-socket STUN allocation samples.
pub fn analyze_samples(samples: &[AllocationSample]) -> PortPattern {
    let mut ordered = samples.to_vec();
    ordered.sort_by_key(|sample| sample.idx);

    let exact_valid: Vec<AllocationSample> = ordered
        .iter()
        .copied()
        .filter(|sample| sample.exact)
        .collect();
    let valid = if exact_valid.len() >= 3 {
        exact_valid
    } else {
        ordered
    };
    if valid.len() < 3 {
        return PortPattern::default();
    }

    let mut ports = Vec::with_capacity(valid.len());
    let mut offsets = Vec::with_capacity(valid.len());
    let mut min_p = u16::MAX;
    let mut max_p = 0u16;
    for sample in &valid {
        ports.push(sample.mapped_port);
        offsets.push(i32::from(sample.mapped_port) - i32::from(sample.local_port));
        min_p = min_p.min(sample.mapped_port);
        max_p = max_p.max(sample.mapped_port);
    }

    let local_base_port = valid
        .iter()
        .find(|sample| sample.idx == 0)
        .map(|sample| sample.local_port)
        .unwrap_or(valid[0].local_port);

    let mut pat = PortPattern {
        local_base_port,
        sample_ports: ports,
        ..Default::default()
    };
    if max_p.saturating_sub(min_p) <= MAX_PORT_BLOCK_SPAN && min_p > 0 {
        pat.block_min = min_p;
        pat.block_max = max_p;
    }

    let mut sorted_off = offsets.clone();
    sorted_off.sort_unstable();
    let med_off = sorted_off[sorted_off.len() / 2];
    let preserve_hits = offsets
        .iter()
        .filter(|&&off| (off - med_off).abs() <= 2)
        .count();
    if preserve_hits * 3 >= offsets.len() * 2 {
        pat.port_preserve = true;
        pat.port_preserve_offset = med_off;
    }

    let mut deltas = Vec::new();
    for pair in valid.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        let idx_diff = curr.idx.saturating_sub(prev.idx);
        if idx_diff == 0 {
            continue;
        }
        let port_diff = i32::from(curr.mapped_port) - i32::from(prev.mapped_port);
        deltas.push(port_diff / idx_diff as i32);
    }

    if deltas.len() >= 2 {
        let mut sorted = deltas.clone();
        sorted.sort_unstable();
        let med = sorted[sorted.len() / 2];
        if med != 0 && med.abs() <= 4096 {
            let med_abs = med.abs();
            let same = deltas
                .iter()
                .filter(|&&d| {
                    (d > 0) == (med > 0) && d.abs() >= med_abs / 4 && d.abs() <= med_abs * 4
                })
                .count();
            if same * 3 >= deltas.len() * 2 {
                pat.port_step = med;
            }
        }
    }

    pat
}

async fn probe_sample<R: VirtualUdpSocketFactory>(
    runtime: Arc<R>,
    socket_context: SocketContext,
    dst: SocketAddr,
    target_port: u16,
    per_probe_timeout: Duration,
) -> Option<(u16, u16, bool)> {
    let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), target_port);
    let (socket, exact_requested) = match runtime
        .bind_udp(stun_udp_bind_options(
            socket_context.clone(),
            IpVersion::V4,
            target_addr,
        ))
        .await
    {
        Ok(socket) => (socket, true),
        Err(_) => {
            let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            let socket = runtime
                .bind_udp(stun_udp_bind_options(
                    socket_context,
                    IpVersion::V4,
                    fallback,
                ))
                .await
                .ok()?;
            (socket, false)
        }
    };

    let actual_local = socket.local_addr().ok()?.port();
    let resp = crate::foundation::time::timeout(per_probe_timeout, udp_bind_request(socket, dst))
        .await
        .ok()?
        .ok()?;
    let mapped = resp.mapped_socket_addr?.port();
    Some((
        actual_local,
        mapped,
        exact_requested && actual_local == target_port,
    ))
}

/// Probes `samples` fresh UDP bindings against `dst` using `VirtualUdpSocketFactory`
/// to measure `PortPattern`. If `seed` is `(local_port, mapped_port)` with
/// `local_port == STEP_PROBE_PORT`, it reuses index 0 without colliding on port 30000.
pub async fn measure_port_pattern<R: VirtualUdpSocketFactory>(
    runtime: &Arc<R>,
    socket_context: &SocketContext,
    dst: SocketAddr,
    samples: usize,
    per_probe_timeout: Duration,
    seed: Option<(u16, u16)>,
) -> PortPattern {
    if samples < 3 {
        return PortPattern::default();
    }

    let mut collected = Vec::with_capacity(samples);
    let mut start_idx = 0usize;
    if let Some((seed_local, seed_mapped)) = seed
        && seed_local == STEP_PROBE_PORT
        && seed_mapped > 0
    {
        collected.push(AllocationSample {
            idx: 0,
            local_port: seed_local,
            mapped_port: seed_mapped,
            exact: true,
        });
        start_idx = 1;
    }

    let mut tasks = JoinSet::new();
    for idx in start_idx..samples {
        let runtime = runtime.clone();
        let context = socket_context.clone();
        let target_port = STEP_PROBE_PORT.saturating_add(idx as u16);
        tasks.spawn(async move {
            probe_sample(runtime, context, dst, target_port, per_probe_timeout)
                .await
                .map(|(local_port, mapped_port, exact)| AllocationSample {
                    idx,
                    local_port,
                    mapped_port,
                    exact,
                })
        });
    }

    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(sample)) = res {
            collected.push(sample);
        }
    }

    analyze_samples(&collected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covering_pool_ignores_outliers_and_picks_densest_block() {
        let ips = vec![
            Ipv4Addr::new(223, 104, 77, 183),
            Ipv4Addr::new(223, 104, 68, 177),
            Ipv4Addr::new(223, 104, 68, 179),
            Ipv4Addr::new(223, 104, 68, 183),
        ];
        assert_eq!(
            covering_pool(&ips),
            Some((Ipv4Addr::new(223, 104, 68, 176), 29))
        );
    }

    #[test]
    fn covering_pool_caps_at_slash_26_and_needs_two_distinct_ips() {
        assert_eq!(covering_pool(&[Ipv4Addr::new(198, 51, 100, 1)]), None);
        assert_eq!(
            covering_pool(&[
                Ipv4Addr::new(198, 51, 100, 1),
                Ipv4Addr::new(203, 0, 113, 1),
            ]),
            None
        );
        let slash26 = vec![
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 62),
        ];
        assert_eq!(
            covering_pool(&slash26),
            Some((Ipv4Addr::new(198, 51, 100, 0), 26))
        );
    }

    #[test]
    fn prioritize_observed_ips_keeps_primary_then_slash16() {
        let primary = Ipv4Addr::new(223, 104, 77, 183);
        let list = prioritize_observed_ips(
            Some(primary),
            [
                Ipv4Addr::new(111, 206, 174, 2),
                Ipv4Addr::new(223, 104, 68, 179),
                primary,
                Ipv4Addr::new(223, 104, 68, 177),
            ],
        );
        assert_eq!(
            list,
            vec![
                Ipv4Addr::new(223, 104, 77, 183),
                Ipv4Addr::new(223, 104, 68, 179),
                Ipv4Addr::new(223, 104, 68, 177),
                Ipv4Addr::new(111, 206, 174, 2),
            ]
        );
    }

    #[test]
    fn analyze_samples_detects_monotonic_port_step_and_pba() {
        let samples = vec![
            AllocationSample {
                idx: 0,
                local_port: 30000,
                mapped_port: 41000,
                exact: true,
            },
            AllocationSample {
                idx: 1,
                local_port: 30001,
                mapped_port: 41118,
                exact: true,
            },
            AllocationSample {
                idx: 2,
                local_port: 30002,
                mapped_port: 41236,
                exact: true,
            },
            AllocationSample {
                idx: 3,
                local_port: 30003,
                mapped_port: 41354,
                exact: true,
            },
        ];
        let pat = analyze_samples(&samples);
        assert_eq!(pat.port_step, 118);
        assert!(!pat.port_preserve);
        assert_eq!(pat.block_min, 41000);
        assert_eq!(pat.block_max, 41354);
        assert_eq!(pat.local_base_port, 30000);
    }

    #[test]
    fn analyze_samples_detects_port_preserve_with_constant_offset() {
        let samples = vec![
            AllocationSample {
                idx: 0,
                local_port: 30000,
                mapped_port: 31000,
                exact: true,
            },
            AllocationSample {
                idx: 1,
                local_port: 30001,
                mapped_port: 31001,
                exact: true,
            },
            AllocationSample {
                idx: 2,
                local_port: 30002,
                mapped_port: 31002,
                exact: true,
            },
            AllocationSample {
                idx: 3,
                local_port: 30003,
                mapped_port: 31003,
                exact: true,
            },
        ];
        let pat = analyze_samples(&samples);
        assert!(pat.port_preserve);
        assert_eq!(pat.port_preserve_offset, 1000);
        assert_eq!(pat.port_step, 1);
    }

    #[test]
    fn analyze_samples_rejects_erratic_steps() {
        let samples = vec![
            AllocationSample {
                idx: 0,
                local_port: 30000,
                mapped_port: 50000,
                exact: true,
            },
            AllocationSample {
                idx: 1,
                local_port: 30001,
                mapped_port: 22000,
                exact: true,
            },
            AllocationSample {
                idx: 2,
                local_port: 30002,
                mapped_port: 61000,
                exact: true,
            },
            AllocationSample {
                idx: 3,
                local_port: 30003,
                mapped_port: 18000,
                exact: true,
            },
        ];
        let pat = analyze_samples(&samples);
        assert_eq!(pat.port_step, 0);
        assert!(!pat.port_preserve);
        assert_eq!(pat.block_min, 0);
        assert_eq!(pat.block_max, 0);
    }

    #[test]
    fn pool_hosts_expands_bounded_ipv4_pool_in_network_order() {
        assert_eq!(
            pool_hosts("198.51.100.9/29"),
            Some(
                [
                    Ipv4Addr::new(198, 51, 100, 8),
                    Ipv4Addr::new(198, 51, 100, 9),
                    Ipv4Addr::new(198, 51, 100, 10),
                    Ipv4Addr::new(198, 51, 100, 11),
                    Ipv4Addr::new(198, 51, 100, 12),
                    Ipv4Addr::new(198, 51, 100, 13),
                    Ipv4Addr::new(198, 51, 100, 14),
                    Ipv4Addr::new(198, 51, 100, 15),
                ]
                .into_iter()
                .collect()
            )
        );
        assert_eq!(pool_hosts("198.51.100.0/19"), None);
        assert_eq!(pool_hosts("not-a-pool"), None);
    }

    #[test]
    fn predicted_ports_uses_port_preserve_offset() {
        let pattern = PortPattern {
            port_preserve: true,
            port_preserve_offset: 1000,
            ..Default::default()
        };
        assert_eq!(
            predicted_ports(&pattern, 30000, 3),
            vec![31000, 31001, 31002]
        );
    }

    #[test]
    fn predicted_ports_uses_step_and_pba_base_in_both_directions() {
        let incremental = PortPattern {
            port_step: 118,
            block_min: 41000,
            block_max: 41354,
            ..Default::default()
        };
        assert_eq!(
            predicted_ports(&incremental, 30000, 3),
            vec![41000, 41118, 41236]
        );

        let decremental = PortPattern {
            port_step: -118,
            ..incremental
        };
        assert_eq!(
            predicted_ports(&decremental, 30000, 3),
            vec![41354, 41236, 41118]
        );
    }
}

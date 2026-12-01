use std::{collections::BTreeSet, net::Ipv4Addr};

use crate::{
    config::PeerId,
    connectivity::stun::parse_pool_cidr,
    proto::common::{NatType, StunInfo},
};

pub const BLACKLIST_TIMEOUT_SEC: u64 = 3600;

/// Uses observed egress rotation to correct a peer's self-reported NAT class.
pub fn effective_nat_type(info: &StunInfo) -> NatType {
    let reported = NatType::try_from(info.udp_nat_type).unwrap_or(NatType::Unknown);
    let has_rotating_pool = info
        .egress_pool_cidr
        .as_deref()
        .and_then(parse_pool_cidr)
        .is_some_and(|(_, prefix_len)| prefix_len < 32);
    let public_ipv4s = info
        .public_ip
        .iter()
        .filter_map(|raw| raw.parse::<Ipv4Addr>().ok())
        .collect::<BTreeSet<_>>();

    if has_rotating_pool || public_ipv4s.len() >= 2 {
        NatType::Symmetric
    } else {
        reported
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UdpPunchClientMethod {
    None,
    ConeToCone,
    SymToCone,
    EasySymToEasySym,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UdpNatType {
    Unknown,
    Open(NatType),
    Cone(NatType),
    EasySymmetric(NatType, bool),
    HardSymmetric(NatType),
}

impl From<NatType> for UdpNatType {
    fn from(nat_type: NatType) -> Self {
        match nat_type {
            NatType::Unknown => UdpNatType::Unknown,
            NatType::OpenInternet => UdpNatType::Open(nat_type),
            NatType::NoPat | NatType::FullCone | NatType::Restricted | NatType::PortRestricted => {
                UdpNatType::Cone(nat_type)
            }
            NatType::Symmetric | NatType::SymUdpFirewall => UdpNatType::HardSymmetric(nat_type),
            NatType::SymmetricEasyInc => UdpNatType::EasySymmetric(nat_type, true),
            NatType::SymmetricEasyDec => UdpNatType::EasySymmetric(nat_type, false),
        }
    }
}

impl From<UdpNatType> for NatType {
    fn from(val: UdpNatType) -> Self {
        match val {
            UdpNatType::Unknown => NatType::Unknown,
            UdpNatType::Open(nat_type) => nat_type,
            UdpNatType::Cone(nat_type) => nat_type,
            UdpNatType::EasySymmetric(nat_type, _) => nat_type,
            UdpNatType::HardSymmetric(nat_type) => nat_type,
        }
    }
}

impl UdpNatType {
    pub fn is_open(&self) -> bool {
        matches!(self, UdpNatType::Open(_))
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, UdpNatType::Unknown)
    }

    pub fn is_sym(&self) -> bool {
        self.is_hard_sym() || self.is_easy_sym()
    }

    pub fn is_hard_sym(&self) -> bool {
        matches!(self, UdpNatType::HardSymmetric(_))
    }

    pub fn is_easy_sym(&self) -> bool {
        matches!(self, UdpNatType::EasySymmetric(_, _))
    }

    pub fn is_cone(&self) -> bool {
        matches!(self, UdpNatType::Cone(_))
    }

    pub fn get_inc_of_easy_sym(&self) -> Option<bool> {
        match self {
            UdpNatType::EasySymmetric(_, inc) => Some(*inc),
            _ => None,
        }
    }

    pub fn get_punch_hole_method(
        &self,
        other: Self,
        disable_sym_hole_punching: bool,
    ) -> UdpPunchClientMethod {
        if disable_sym_hole_punching && self.is_sym() {
            if other.is_sym() {
                return UdpPunchClientMethod::None;
            } else {
                return UdpPunchClientMethod::ConeToCone;
            }
        }

        if other.is_unknown() {
            if self.is_sym() {
                return UdpPunchClientMethod::SymToCone;
            } else {
                return UdpPunchClientMethod::ConeToCone;
            }
        }

        if self.is_unknown() {
            if other.is_sym() && !disable_sym_hole_punching {
                return UdpPunchClientMethod::SymToCone;
            } else {
                return UdpPunchClientMethod::ConeToCone;
            }
        }

        if self.is_open() || other.is_open() {
            return UdpPunchClientMethod::None;
        }

        if self.is_cone() {
            if other.is_sym() {
                UdpPunchClientMethod::None
            } else {
                UdpPunchClientMethod::ConeToCone
            }
        } else if self.is_easy_sym() {
            if other.is_hard_sym() {
                UdpPunchClientMethod::None
            } else if other.is_easy_sym() {
                UdpPunchClientMethod::EasySymToEasySym
            } else {
                UdpPunchClientMethod::SymToCone
            }
        } else if self.is_hard_sym() {
            if other.is_sym() {
                UdpPunchClientMethod::None
            } else {
                UdpPunchClientMethod::SymToCone
            }
        } else {
            unreachable!("invalid nat type");
        }
    }

    pub fn can_punch_hole_as_client(
        &self,
        other: Self,
        my_peer_id: PeerId,
        dst_peer_id: PeerId,
        disable_sym_hole_punching: bool,
    ) -> bool {
        match self.get_punch_hole_method(other, disable_sym_hole_punching) {
            UdpPunchClientMethod::None => false,
            UdpPunchClientMethod::ConeToCone | UdpPunchClientMethod::SymToCone => true,
            UdpPunchClientMethod::EasySymToEasySym => my_peer_id < dst_peer_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nat(nat_type: NatType) -> UdpNatType {
        nat_type.into()
    }

    #[test]
    fn nat_type_classification_matches_proto_values() {
        assert_eq!(nat(NatType::Unknown), UdpNatType::Unknown);
        assert_eq!(
            nat(NatType::OpenInternet),
            UdpNatType::Open(NatType::OpenInternet)
        );
        assert_eq!(nat(NatType::FullCone), UdpNatType::Cone(NatType::FullCone));
        assert_eq!(
            nat(NatType::Symmetric),
            UdpNatType::HardSymmetric(NatType::Symmetric)
        );
        assert_eq!(
            nat(NatType::SymmetricEasyInc),
            UdpNatType::EasySymmetric(NatType::SymmetricEasyInc, true)
        );
        assert_eq!(
            nat(NatType::SymmetricEasyDec),
            UdpNatType::EasySymmetric(NatType::SymmetricEasyDec, false)
        );
    }

    #[test]
    fn peer_with_egress_pool_is_treated_as_hard_symmetric() {
        let info = StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            egress_pool_cidr: Some("198.51.100.0/29".to_owned()),
            ..Default::default()
        };

        assert_eq!(effective_nat_type(&info), NatType::Symmetric);
    }

    #[test]
    fn peer_with_two_public_ipv4_is_treated_as_hard_symmetric() {
        let info = StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            public_ip: vec!["198.51.100.9".to_owned(), "198.51.100.10".to_owned()],
            ..Default::default()
        };

        assert_eq!(effective_nat_type(&info), NatType::Symmetric);
    }

    #[test]
    fn duplicate_public_ipv4_and_ipv6_do_not_imply_rotating_egress() {
        let info = StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            public_ip: vec![
                "198.51.100.9".to_owned(),
                "198.51.100.9".to_owned(),
                "2001:db8::1".to_owned(),
            ],
            ..Default::default()
        };

        assert_eq!(effective_nat_type(&info), NatType::PortRestricted);
    }

    #[test]
    fn invalid_egress_pool_does_not_imply_rotating_egress() {
        let info = StunInfo {
            udp_nat_type: NatType::PortRestricted as i32,
            egress_pool_cidr: Some("198.51.100.0/19".to_owned()),
            ..Default::default()
        };

        assert_eq!(effective_nat_type(&info), NatType::PortRestricted);
    }

    #[test]
    fn unknown_local_nat_still_attempts_punching_a_symmetric_peer() {
        assert_eq!(
            nat(NatType::Unknown).get_punch_hole_method(nat(NatType::Symmetric), false),
            UdpPunchClientMethod::SymToCone
        );
    }

    #[test]
    fn disabled_symmetric_punching_treats_unknown_to_symmetric_as_cone() {
        assert_eq!(
            nat(NatType::Unknown).get_punch_hole_method(nat(NatType::Symmetric), true),
            UdpPunchClientMethod::ConeToCone
        );
    }

    #[test]
    fn punch_method_preserves_current_nat_matrix() {
        let cone = nat(NatType::FullCone);
        let hard_sym = nat(NatType::Symmetric);
        let easy_sym = nat(NatType::SymmetricEasyInc);
        let open = nat(NatType::OpenInternet);
        let unknown = nat(NatType::Unknown);

        assert_eq!(
            cone.get_punch_hole_method(cone, false),
            UdpPunchClientMethod::ConeToCone
        );
        assert_eq!(
            hard_sym.get_punch_hole_method(cone, false),
            UdpPunchClientMethod::SymToCone
        );
        assert_eq!(
            cone.get_punch_hole_method(hard_sym, false),
            UdpPunchClientMethod::None
        );
        assert_eq!(
            easy_sym.get_punch_hole_method(easy_sym, false),
            UdpPunchClientMethod::EasySymToEasySym
        );
        assert_eq!(
            easy_sym.get_punch_hole_method(hard_sym, false),
            UdpPunchClientMethod::None
        );
        assert_eq!(
            hard_sym.get_punch_hole_method(unknown, false),
            UdpPunchClientMethod::SymToCone
        );
        assert_eq!(
            unknown.get_punch_hole_method(hard_sym, false),
            UdpPunchClientMethod::SymToCone
        );
        assert_eq!(
            open.get_punch_hole_method(cone, false),
            UdpPunchClientMethod::None
        );
    }

    #[test]
    fn disabled_symmetric_punching_keeps_existing_fallback() {
        let cone = nat(NatType::FullCone);
        let hard_sym = nat(NatType::Symmetric);
        let easy_sym = nat(NatType::SymmetricEasyInc);

        assert_eq!(
            hard_sym.get_punch_hole_method(cone, true),
            UdpPunchClientMethod::ConeToCone
        );
        assert_eq!(
            hard_sym.get_punch_hole_method(easy_sym, true),
            UdpPunchClientMethod::None
        );
    }

    #[test]
    fn easy_sym_to_easy_sym_uses_lower_peer_id_as_client() {
        let easy_sym = nat(NatType::SymmetricEasyInc);

        assert!(easy_sym.can_punch_hole_as_client(easy_sym, 1, 2, false));
        assert!(!easy_sym.can_punch_hole_as_client(easy_sym, 2, 1, false));
    }
}

//! Parsing and normalization of network exclusions.

use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(value: &str) -> Result<Self> {
        let (address, prefix) = value.split_once('/').context("missing CIDR prefix")?;

        let address: IpAddr = address.parse().context("invalid IP address")?;

        // `parse` alone would take "+0", which excludes everything.
        ensure!(
            prefix.bytes().all(|b| b.is_ascii_digit()),
            "invalid CIDR prefix"
        );
        let prefix: u8 = prefix.parse().context("invalid CIDR prefix")?;

        // Normalize the address to the network boundary.
        let address = match address {
            IpAddr::V4(ip) => {
                ensure!(prefix <= 32, "IPv4 prefix exceeds 32");

                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };

                IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
            }
            IpAddr::V6(ip) => {
                ensure!(prefix <= 128, "IPv6 prefix exceeds 128");

                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };

                IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
            }
        };

        Ok(Self { address, prefix })
    }
}

pub use netleash_common::MAX_SUBNETS;

/// Validate and normalize the entire list before applying exclusions.
/// Duplicate networks are removed while preserving input order.
pub fn parse_subnets(values: &[String]) -> Result<Vec<Subnet>> {
    let mut seen = HashSet::new();
    let mut subnets = Vec::new();

    for value in values {
        let subnet = Subnet::parse(value).with_context(|| format!("invalid subnet: {value}"))?;

        if seen.insert(subnet) {
            ensure!(
                subnets.len() < MAX_SUBNETS,
                "too many subnet exclusions (maximum {MAX_SUBNETS})"
            );

            subnets.push(subnet);
        }
    }

    Ok(subnets)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_maximum_subnets() {
        let values: Vec<String> = (0..MAX_SUBNETS).map(|i| format!("10.0.0.{i}/32")).collect();

        assert_eq!(parse_subnets(&values).unwrap().len(), MAX_SUBNETS);
    }

    #[test]
    fn rejects_too_many_subnets() {
        let mut values: Vec<String> = (0..MAX_SUBNETS).map(|i| format!("10.0.0.{i}/32")).collect();

        values.push("10.0.1.0/32".into());

        assert!(parse_subnets(&values).is_err());
    }

    #[test]
    fn duplicates_do_not_count_towards_limit() {
        let values = vec!["192.168.0.0/16".to_string(); MAX_SUBNETS + 1];

        assert_eq!(parse_subnets(&values).unwrap().len(), 1);
    }

    #[test]
    fn removes_duplicate_subnets() {
        let values = vec![
            "192.168.2.11/16".into(),
            "192.168.0.0/16".into(),
            "10.0.0.0/8".into(),
            "192.168.10.159/16".into(),
            "fd00::1234/64".into(),
            "fd00::/64".into(),
        ];

        let expected = vec![
            Subnet::parse("192.168.0.0/16").unwrap(),
            Subnet::parse("10.0.0.0/8").unwrap(),
            Subnet::parse("fd00::/64").unwrap(),
        ];

        assert_eq!(parse_subnets(&values).unwrap(), expected);
    }

    #[test]
    fn accepts_empty_subnet_list() {
        assert!(parse_subnets(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_partially_invalid_subnet_list() {
        let values = vec![
            "192.168.0.0/16".into(),
            "invalid".into(),
            "10.0.0.0/8".into(),
        ];

        assert!(parse_subnets(&values).is_err());
    }
    #[test]
    fn normalizes_ipv4_subnets() {
        for (input, expected, prefix) in [
            ("192.168.10.159/24", "192.168.10.0", 24),
            ("192.168.2.11/16", "192.168.0.0", 16),
            ("10.42.1.5/8", "10.0.0.0", 8),
            ("172.20.1.5/12", "172.16.0.0", 12),
            ("192.168.2.11/32", "192.168.2.11", 32),
            ("192.168.2.11/0", "0.0.0.0", 0),
        ] {
            let subnet = Subnet::parse(input).unwrap();
            assert_eq!(subnet.address, expected.parse::<IpAddr>().unwrap());
            assert_eq!(subnet.prefix, prefix);
        }
    }

    #[test]
    fn normalizes_ipv6_subnets() {
        for (input, expected, prefix) in [
            ("fd00::1234/64", "fd00::", 64),
            ("fd00::1234/128", "fd00::1234", 128),
            ("fd00::1234/0", "::", 0),
        ] {
            let subnet = Subnet::parse(input).unwrap();
            assert_eq!(subnet.address, expected.parse::<IpAddr>().unwrap());
            assert_eq!(subnet.prefix, prefix);
        }
    }

    #[test]
    fn rejects_invalid_subnets() {
        for input in [
            "",
            "abc",
            "192.168.1.1",
            "192.168.1.1/33",
            "192.168.1.1/-1",
            "192.168.1.1/+0",
            "192.168.1.1/",
            "192.168.1.1/24/16",
            "192.168.256.1/24",
            "fd00::/129",
            "fd00::/abc",
        ] {
            assert!(Subnet::parse(input).is_err(), "{input}");
        }
    }
}

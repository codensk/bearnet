use crate::error::{Error, Result};
use rusqlite::Transaction;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpamConfig {
    first_v4: u32,
    last_v4: u32,
    first_v6: u128,
    last_v6: u128,
}

impl IpamConfig {
    pub fn new(ipv4: &str, ipv6: &str) -> Result<Self> {
        let (ipv4, ipv4_prefix) = split_cidr(ipv4)?;
        let (ipv6, ipv6_prefix) = split_cidr(ipv6)?;
        let ipv4: Ipv4Addr = ipv4.parse().map_err(|_| Error::InvalidAddressPool)?;
        let ipv6: Ipv6Addr = ipv6.parse().map_err(|_| Error::InvalidAddressPool)?;
        if ipv4_prefix > 32 || ipv6_prefix > 128 {
            return Err(Error::InvalidAddressPool);
        }
        let ipv4_mask = if ipv4_prefix == 0 {
            0
        } else {
            u32::MAX << (32 - ipv4_prefix)
        };
        let ipv6_mask = if ipv6_prefix == 0 {
            0
        } else {
            u128::MAX << (128 - ipv6_prefix)
        };
        let ipv4_base = u32::from(ipv4) & ipv4_mask;
        let ipv6_base = u128::from(ipv6) & ipv6_mask;
        if u32::from(ipv4) != ipv4_base || u128::from(ipv6) != ipv6_base {
            return Err(Error::InvalidAddressPool);
        }
        let last_v4 = ipv4_base | !ipv4_mask;
        let last_v6 = ipv6_base | !ipv6_mask;
        let first_v4 = ipv4_base.checked_add(2).ok_or(Error::InvalidAddressPool)?;
        let first_v6 = ipv6_base.checked_add(2).ok_or(Error::InvalidAddressPool)?;
        if first_v4 > last_v4 || first_v6 > last_v6 {
            return Err(Error::InvalidAddressPool);
        }
        Ok(Self {
            first_v4,
            last_v4,
            first_v6,
            last_v6,
        })
    }

    pub fn first_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.first_v4)
    }

    pub fn first_ipv6(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.first_v6)
    }

    pub(crate) fn allocate(&self, transaction: &Transaction<'_>) -> Result<Vec<IpAddr>> {
        let mut statement = transaction.prepare(
            "SELECT tunnel_ipv4, tunnel_ipv6 FROM profiles \
             WHERE revoked_at IS NULL AND tunnel_ipv4 IS NOT NULL AND tunnel_ipv6 IS NOT NULL",
        )?;
        let assigned = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let assigned_v4 = assigned
            .iter()
            .map(|(address, _)| address.as_str())
            .collect::<HashSet<_>>();
        let assigned_v6 = assigned
            .iter()
            .map(|(_, address)| address.as_str())
            .collect::<HashSet<_>>();
        let ipv4 = first_available_v4(self.first_v4, self.last_v4, &assigned_v4)?;
        let ipv6 = first_available_v6(self.first_v6, self.last_v6, &assigned_v6)?;
        Ok(vec![IpAddr::V4(ipv4), IpAddr::V6(ipv6)])
    }
}

impl Default for IpamConfig {
    fn default() -> Self {
        Self::new("10.10.0.0/16", "fd00:10::/64").expect("default tunnel pools are valid")
    }
}

fn split_cidr(value: &str) -> Result<(&str, u8)> {
    let (address, prefix) = value.split_once('/').ok_or(Error::InvalidAddressPool)?;
    if prefix.contains('/') {
        return Err(Error::InvalidAddressPool);
    }
    let prefix = prefix.parse().map_err(|_| Error::InvalidAddressPool)?;
    Ok((address, prefix))
}

fn first_available_v4(first: u32, last: u32, assigned: &HashSet<&str>) -> Result<Ipv4Addr> {
    let mut candidate = first;
    loop {
        let address = Ipv4Addr::from(candidate);
        if !assigned.contains(address.to_string().as_str()) {
            return Ok(address);
        }
        if candidate == last {
            return Err(Error::AddressPoolExhausted);
        }
        candidate += 1;
    }
}

fn first_available_v6(first: u128, last: u128, assigned: &HashSet<&str>) -> Result<Ipv6Addr> {
    let mut candidate = first;
    loop {
        let address = Ipv6Addr::from(candidate);
        if !assigned.contains(address.to_string().as_str()) {
            return Ok(address);
        }
        if candidate == last {
            return Err(Error::AddressPoolExhausted);
        }
        candidate += 1;
    }
}

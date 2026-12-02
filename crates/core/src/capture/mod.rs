//! Traffic capture: in-process TUN for this host, nftables gateway for LAN
//! clients. Validation lives here so settings writers share it.

use std::net::IpAddr;

use crate::models::{GatewayConfig, TunConfig};

pub fn validate_tun_config(cfg: &TunConfig) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.device_name.trim().is_empty() {
        return Err("tun2socks device_name is required".into());
    }
    if cfg.tun_address.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_address must be an IP address".into());
    }
    if cfg.tun_gateway.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_gateway must be an IP address".into());
    }
    if cfg.tun_netmask.parse::<IpAddr>().is_err() {
        return Err("tun2socks tun_netmask must be a dotted netmask".into());
    }
    for d in &cfg.dns_servers {
        if d.parse::<IpAddr>().is_err() {
            return Err(format!("tun2socks dns_servers contains invalid IP {d:?}"));
        }
    }
    for c in &cfg.bypass_cidrs {
        if c.parse::<ipnet::IpNet>().is_err() {
            return Err(format!("tun2socks bypass_cidrs contains invalid CIDR {c:?}"));
        }
    }
    Ok(())
}

pub fn validate_gateway_config(cfg: &GatewayConfig, mgmt_port: u16) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    if cfg.intercept_ports.is_empty() {
        return Err("gateway intercept_ports must list at least one port".into());
    }
    for p in &cfg.intercept_ports {
        if *p == 0 {
            return Err(format!("gateway intercept_ports contains invalid port {p}"));
        }
        // Redirecting the management port would lock the operator out.
        if *p == mgmt_port {
            return Err(format!("gateway intercept_ports must not include the management port {p}"));
        }
    }
    for (name, list) in [("client_cidrs", &cfg.client_cidrs), ("bypass_cidrs", &cfg.bypass_cidrs), ("exempt_clients", &cfg.exempt_clients)] {
        for c in list {
            if c.parse::<ipnet::IpNet>().is_err() && c.parse::<IpAddr>().is_err() {
                return Err(format!("gateway {name} contains invalid CIDR {c:?}"));
            }
        }
    }
    if cfg.masquerade && cfg.wan_interface.is_empty() {
        return Err("gateway masquerade needs wan_interface set".into());
    }
    Ok(())
}

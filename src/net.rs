//! 本机网卡枚举、地址选项构造与二维码 0/1 矩阵生成。
//! @author kongweiguang
//!
//! 物理私网 IPv4 优先展示，虚拟/容器/VPN 网卡靠后，回环兜底，并显式提供 `0.0.0.0`
//! 全接口选项；二维码按 `kerminal-plugin-protocol` 契约输出无静区 `0`/`1` 方阵。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Serialize;

use crate::{
    config::{LOOPBACK_IPV4, WILDCARD_IPV4},
    error::{AppError, AppResult, ErrorKind},
    l10n::{Key, Locale},
};

/// 可绑定的本机网卡地址。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenAddress {
    pub ip: IpAddr,
    pub label: String,
}

/// 绑定地址下拉选项（与宿主 `Input.select_options` 协议匹配）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AddressOption {
    pub label: String,
    pub value: String,
}

/// 运行期 HTTP 直链平铺列表项。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HttpUrlItem {
    pub ip: String,
    pub url: String,
    pub group: String,
    pub hint: String,
}

/// 运行期 TFTP / Echo 端点平铺列表项。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EndpointItem {
    pub ip: String,
    pub endpoint: String,
    pub group: String,
    pub hint: String,
}

/// 常见虚拟、容器与 VPN 网卡名称关键词（小写）。
const VIRTUAL_INTERFACE_MARKERS: &[&str] = &[
    "vethernet",
    "wsl",
    "hyper-v",
    "docker",
    "tailscale",
    "wireguard",
    "zerotier",
    "vmnet",
    "vmware",
    "vbox",
    "virtual",
    "tun",
    "tap",
    "utun",
    "bridge",
    "br-",
    "veth",
];

/// 枚举本机可用地址并按「私网物理 IPv4 > 私网虚拟 IPv4 > 其他 IPv4 > IPv6 > 回环」排序。
pub fn list_addresses() -> Vec<ListenAddress> {
    let mut result = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            let ip = iface.ip();
            if ip.is_loopback()
                || ip.is_unspecified()
                || result
                    .iter()
                    .any(|existing: &ListenAddress| existing.ip == ip)
            {
                continue;
            }
            result.push(ListenAddress {
                ip,
                label: iface.name,
            });
        }
    }
    result.sort_by_key(order_key);
    result.push(ListenAddress {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        label: "loopback".to_owned(),
    });
    result
}

/// 生成下拉框使用的监听地址选项列表，尾部追加显式 `0.0.0.0` 全网卡选项。
pub fn build_address_options(addresses: &[ListenAddress]) -> Vec<AddressOption> {
    let locale = Locale::detect();
    let mut options: Vec<AddressOption> = addresses
        .iter()
        .map(|addr| {
            let label = match addr.ip {
                IpAddr::V4(v4) if v4.is_loopback() => {
                    locale.text(Key::AddressOptionLoopback).to_owned()
                }
                _ if !addr.label.is_empty() && addr.label != "loopback" => {
                    format!("{} · {}", addr.ip, addr.label)
                }
                _ => addr.ip.to_string(),
            };
            AddressOption {
                label,
                value: addr.ip.to_string(),
            }
        })
        .collect();
    options.push(AddressOption {
        label: locale.text(Key::AddressOptionAllInterfaces).to_owned(),
        value: WILDCARD_IPV4.to_owned(),
    });
    options
}

/// 默认推荐监听地址：优先物理私网 IPv4，找不到时回落 `127.0.0.1`。
pub fn default_bind_ip(addresses: &[ListenAddress]) -> String {
    addresses
        .first()
        .map(|a| a.ip.to_string())
        .unwrap_or_else(|| LOOPBACK_IPV4.to_owned())
}

/// 校验并解析监听 IP：仅允许当前本机地址、回环地址或显式 `0.0.0.0` / `::`。
pub fn validate_bind_ip(raw: &str, local_addresses: &[ListenAddress]) -> AppResult<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid));
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| AppError::new(ErrorKind::Input, Key::ErrorAddressInvalid))?;
    if ip.is_unspecified()
        || ip.is_loopback()
        || local_addresses.iter().any(|candidate| candidate.ip == ip)
    {
        return Ok(ip);
    }
    Err(AppError::new(ErrorKind::Input, Key::ErrorAddressNotLocal))
}

/// 解析端口字符串：空字符串或 `"0"` 均视为 `0`（自动分配临时端口）。
pub fn parse_port_str(raw: &str) -> AppResult<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u16>()
        .map_err(|_| AppError::new(ErrorKind::Input, Key::ErrorPortInvalid))
}

/// 根据实际绑定地址展开可供外部访问的具体 IP 列表。
///
/// 绑定 `0.0.0.0` 时列出本机全部真实 IPv4（局域网在前、回环在后）；绑定单地址时只返回该地址。
pub fn concrete_ips_for_bound(
    bound: SocketAddr,
    addresses: &[ListenAddress],
) -> Vec<(IpAddr, String)> {
    if bound.ip().is_unspecified() {
        let mut items = Vec::new();
        for addr in addresses {
            let match_family = matches!(
                (bound.ip(), addr.ip),
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
            );
            if match_family
                && !addr.ip.is_unspecified()
                && !items.iter().any(|(ip, _)| *ip == addr.ip)
            {
                items.push((addr.ip, addr.label.clone()));
            }
        }
        let loopback = match bound.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        if !items.iter().any(|(ip, _)| *ip == loopback) {
            items.push((loopback, "loopback".to_owned()));
        }
        items
    } else {
        let label = addresses
            .iter()
            .find(|a| a.ip == bound.ip())
            .map(|a| a.label.clone())
            .unwrap_or_else(|| {
                if bound.ip().is_loopback() {
                    "loopback".to_owned()
                } else {
                    String::new()
                }
            });
        vec![(bound.ip(), label)]
    }
}

/// 构造 HTTP 直链列表项（含 `http://ip:port/`、`group` 与网卡 `hint`）。
pub fn build_http_url_items(bound: SocketAddr, addresses: &[ListenAddress]) -> Vec<HttpUrlItem> {
    let locale = Locale::detect();
    concrete_ips_for_bound(bound, addresses)
        .into_iter()
        .map(|(ip, label)| {
            let group = if ip.is_loopback() {
                locale.text(Key::GroupLocal)
            } else {
                locale.text(Key::GroupLan)
            }
            .to_owned();
            let hint = if ip.is_loopback() {
                locale.text(Key::ActiveIpLoopback).to_owned()
            } else if !label.is_empty() && label != "loopback" {
                label
            } else {
                String::new()
            };
            HttpUrlItem {
                ip: ip.to_string(),
                url: format_http_url(ip, bound.port()),
                group,
                hint,
            }
        })
        .collect()
}

/// 构造 TFTP / Echo 端点列表项（`ip:port` 或 `[ipv6]:port`）。
pub fn build_endpoint_items(bound: SocketAddr, addresses: &[ListenAddress]) -> Vec<EndpointItem> {
    let locale = Locale::detect();
    concrete_ips_for_bound(bound, addresses)
        .into_iter()
        .map(|(ip, label)| {
            let group = if ip.is_loopback() {
                locale.text(Key::GroupLocal)
            } else {
                locale.text(Key::GroupLan)
            }
            .to_owned();
            let hint = if ip.is_loopback() {
                locale.text(Key::ActiveIpLoopback).to_owned()
            } else if !label.is_empty() && label != "loopback" {
                label
            } else {
                String::new()
            };
            EndpointItem {
                ip: ip.to_string(),
                endpoint: format_host_port(ip, bound.port()),
                group,
                hint,
            }
        })
        .collect()
}

/// 构造 FTP 直链列表项（含 `ftp://ip:port/`、`group` 与网卡 `hint`）。
pub fn build_ftp_url_items(bound: SocketAddr, addresses: &[ListenAddress]) -> Vec<HttpUrlItem> {
    let locale = Locale::detect();
    concrete_ips_for_bound(bound, addresses)
        .into_iter()
        .map(|(ip, label)| {
            let group = if ip.is_loopback() {
                locale.text(Key::GroupLocal)
            } else {
                locale.text(Key::GroupLan)
            }
            .to_owned();
            let hint = if ip.is_loopback() {
                locale.text(Key::ActiveIpLoopback).to_owned()
            } else if !label.is_empty() && label != "loopback" {
                label
            } else {
                String::new()
            };
            HttpUrlItem {
                ip: ip.to_string(),
                url: format_ftp_url(ip, bound.port()),
                group,
                hint,
            }
        })
        .collect()
}

/// 按 IPv4/IPv6 语法安全格式化 `http://host:port/` 基准 URL。
pub fn format_http_url(ip: IpAddr, port: u16) -> String {
    format!("http://{}/", format_host_port(ip, port))
}

/// 按 IPv4/IPv6 语法安全格式化 `ftp://host:port/` 基准 URL。
pub fn format_ftp_url(ip: IpAddr, port: u16) -> String {
    format!("ftp://{}/", format_host_port(ip, port))
}

/// 按 IPv4/IPv6 语法格式化 `host:port`。
pub fn format_host_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// 生成符合 Kerminal 宿主协议的无静区 `0`/`1` 二维码方阵。
///
/// 宿主 `validate_qr_matrix` 严格校验方阵仅含 `'0'` 和 `'1'` 且边长为 `21 + 4n`（21..=177），
/// 静区由宿主原生绘制时补齐。
pub fn encode_qr_matrix(content: &str) -> Option<String> {
    let code = qrcode::QrCode::new(content.as_bytes()).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let mut matrix = String::with_capacity(width * (width + 1));
    for (row_idx, row) in colors.chunks(width).enumerate() {
        if row_idx > 0 {
            matrix.push('\n');
        }
        for color in row {
            matrix.push(match color {
                qrcode::Color::Dark => '1',
                qrcode::Color::Light => '0',
            });
        }
    }
    Some(matrix)
}

fn is_virtual_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_INTERFACE_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn order_key(address: &ListenAddress) -> (u8, u8) {
    (
        rank(address.ip),
        u8::from(is_virtual_interface(&address.label)),
    )
}

fn rank(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) if v4.is_private() => 0,
        IpAddr::V4(v4) if v4.is_link_local() => 3,
        IpAddr::V4(_) => 1,
        IpAddr::V6(v6) if v6.is_loopback() => 5,
        IpAddr::V6(v6) if is_unique_local(&v6) => 2,
        IpAddr::V6(_) => 4,
    }
}

fn is_unique_local(address: &Ipv6Addr) -> bool {
    address.octets()[0] & 0xfe == 0xfc
}

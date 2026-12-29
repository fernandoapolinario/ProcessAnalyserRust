use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS};

const TYPE_LOOPBACK: u32 = 24;
const TYPE_TUNNEL: u32 = 131;

pub struct Adapter {
    pub luid: u64,
    pub name: String,
    pub link_bps: f64,
    pub sent: u64,
    pub received: u64,
}

/// Percorre os adaptadores de rede. Retorna falso se o Windows não os informar.
fn for_each_adapter(mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH)) -> bool {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 32u32 << 10;
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        size = (buffer.len() * 8) as u32;
        let first: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
        // SAFETY: a lista encadeada aponta para dentro do buffer, vivo durante toda a visita.
        unsafe {
            match GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(first), &mut size) {
                0 => {
                    let mut current = first.cast_const();
                    while let Some(adapter) = current.as_ref() {
                        visit(adapter);
                        current = adapter.Next;
                    }
                    return true;
                }
                111 => size += 8 << 10, // ERROR_BUFFER_OVERFLOW
                _ => return false,
            }
        }
    }
    false
}

/// Adaptador principal: ativo e com gateway. Sem gateway não há rede externa para analisar.
pub fn main_adapter() -> Option<Adapter> {
    let mut best: Option<Adapter> = None;
    for_each_adapter(|a| {
        if a.OperStatus != IfOperStatusUp
            || matches!(a.IfType, TYPE_LOOPBACK | TYPE_TUNNEL)
            || a.FirstGatewayAddress.is_null()
        {
            return;
        }
        let Some((sent, received)) = octets(a.Luid) else { return };
        if best.as_ref().is_none_or(|b| received > b.received) {
            best = Some(Adapter {
                luid: unsafe { a.Luid.Value },
                name: unsafe { a.FriendlyName.to_string() }.unwrap_or_default(),
                // O valor máximo significa "desconhecida".
                link_bps: if a.TransmitLinkSpeed == u64::MAX { 0.0 } else { a.TransmitLinkSpeed as f64 },
                sent,
                received,
            });
        }
    });
    best
}

fn octets(luid: NET_LUID_LH) -> Option<(u64, u64)> {
    let mut row = MIB_IF_ROW2 { InterfaceLuid: luid, ..Default::default() };
    // SAFETY: a estrutura está zerada, exceto pelo LUID, como a função exige.
    (unsafe { GetIfEntry2(&mut row) }.0 == 0).then_some((row.OutOctets, row.InOctets))
}

/// Endereços desta máquina, ou nada se a consulta falhar.
pub fn local_addresses() -> Option<HashSet<IpAddr>> {
    let mut result = HashSet::new();
    for_each_adapter(|a| {
        let mut current = a.FirstUnicastAddress.cast_const();
        // SAFETY: lista encadeada fornecida pelo Windows, dentro do mesmo buffer.
        while let Some(unicast) = unsafe { current.as_ref() } {
            result.extend(unsafe { ip_of(&unicast.Address) });
            current = unicast.Next;
        }
    })
    .then_some(result)
}

/// Endereço sem o scope id, para comparar com os que vêm do ETW.
unsafe fn ip_of(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    unsafe {
        match address.lpSockaddr.as_ref()?.sa_family {
            AF_INET => {
                let v4 = address.lpSockaddr.cast::<SOCKADDR_IN>().read_unaligned();
                Some(Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()).into())
            }
            AF_INET6 => {
                let v6 = address.lpSockaddr.cast::<SOCKADDR_IN6>().read_unaligned();
                Some(Ipv6Addr::from(v6.sin6_addr.u.Byte).into())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_include_loopback() {
        assert!(local_addresses().unwrap().contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
}

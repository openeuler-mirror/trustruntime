use agentsandbox_config::ContainerId;
use agentsandbox_proxy::{PolicyKeyResolver, Protocol, ResolverOutput};
use agentsandbox_security::{EbpfLoader, NET_PROTOCOL_TCP};
use std::net::SocketAddr;
use std::sync::Arc;

/// Creates a proxy crate `PolicyKeyResolver` callback backed by eBPF
/// cgroup_lookup_map（ctx 注册期透传上下文——本回调不消费，忽略）。
pub fn create_ebpf_resolver(loader: Arc<EbpfLoader>) -> PolicyKeyResolver {
    Arc::new(
        move |source: SocketAddr,
              target: SocketAddr,
              _protocol: Protocol,
              _ctx: Option<&(dyn std::any::Any + Send + Sync)>|
              -> Option<ResolverOutput> {
            let key = build_flow_key(source, target)?;
            let cgroup_id = loader.lookup_cgroup_by_flow(&key)?;
            Some(ResolverOutput {
                key: ContainerId::new(cgroup_id).as_key(),
                flow_info: vec![],
            })
        },
    )
}

/// Wrapper type for external consumers that need a named struct.
pub struct BpfFlowResolver {
    pub loader: Arc<EbpfLoader>,
}

impl BpfFlowResolver {
    pub fn new(loader: Arc<EbpfLoader>) -> Self {
        Self { loader }
    }

    /// Converts to a PolicyKeyResolver callback.
    pub fn into_resolver(self) -> PolicyKeyResolver {
        create_ebpf_resolver(self.loader)
    }
}

/// Constructs a security::FlowKey from two SocketAddrs (IPv4/IPv6 compatible).
fn build_flow_key(
    source: SocketAddr,
    target: SocketAddr,
) -> Option<agentsandbox_security::FlowKey> {
    match (source, target) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            Some(agentsandbox_security::FlowKey::from_ipv4(
                src.ip().octets(),
                src.port(),
                dst.ip().octets(),
                dst.port(),
                NET_PROTOCOL_TCP,
            ))
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            Some(agentsandbox_security::FlowKey::from_ipv6(
                src.ip().octets(),
                src.port(),
                dst.ip().octets(),
                dst.port(),
                NET_PROTOCOL_TCP,
            ))
        }
        _ => None,
    }
}

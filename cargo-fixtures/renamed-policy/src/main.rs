use std::net::Ipv4Addr;

use alias_provider::ClientIp;
use safe::{Sensitive, Redactable};

type Amount = u64;

#[derive(serde::Serialize, Clone, Sensitive)]
struct RenamedPolicies {
    #[sensitive(safe::Secret)]
    amount: Amount,
    #[sensitive(safe::IpAddress)]
    address: ClientIp,
    #[sensitive(::safe::IpAddress)]
    v4: Ipv4Addr,
}

fn main() {
    let redacted = RenamedPolicies {
        amount: 42,
        address: "192.0.2.7".parse().unwrap(),
        v4: "192.0.2.8".parse().unwrap(),
    }
    .to_redacted()
    .json();
    assert_eq!(redacted["amount"], "[REDACTED]");
    assert_eq!(redacted["address"], "0.0.0.7");
    assert_eq!(redacted["v4"], "0.0.0.8");
}

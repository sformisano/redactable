use std::{collections::HashMap, net::IpAddr};

use redactable::{
    IpAddress, PolicyApplicable, PolicyApplicableRef,
    __private::PolicyMapper,
    apply_policy, apply_policy_ref,
};

type IpMap = HashMap<IpAddr, String>;

fn consuming_free_function(value: IpMap) {
    let _ = apply_policy::<IpAddress, _>(value);
}

fn reference_free_function(value: &IpMap) {
    let _ = apply_policy_ref::<IpAddress, _>(value);
}

fn consuming_direct_method(value: HashMap<redactable::BypassRedaction<IpAddr>, String>) {
    let _ = PolicyApplicable::<IpAddress>::apply_policy(value, &PolicyMapper);
}

fn reference_direct_method(value: &HashMap<redactable::BypassRedaction<IpAddr>, String>) {
    let _ = PolicyApplicableRef::<IpAddress>::apply_policy_ref(value, &PolicyMapper);
}

fn main() {}

//! Producer containers forward the selected mode without reconstructing the collection.
use super::{
    Redactable, RedactedValue,
    projection::{Child, Mode, compact, snapshot},
};
use crate::PublicMapKey;
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fmt,
};

macro_rules! sequence {
    (($($g:ident),+) $container:ty) => {
        impl<$($g),+> Redactable for $container where T: Redactable {
            fn __redactable_text(&self) -> Result<String, fmt::Error> { compact(self) }
            fn to_redacted(&self) -> RedactedValue { snapshot(self) }
            fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
                s.collect_seq(self.iter().map(|v| Child(v, mode)))
            }
        }
    }
}
sequence!((T) Vec<T>);
sequence!((T) VecDeque<T>);
sequence!((T) BTreeSet<T>);
sequence!((T, H) HashSet<T, H>);
sequence!((T) & [T]);
sequence!((T) &mut [T]);
sequence!((T) Box<[T]>);
sequence!((T) std::rc::Rc<[T]>);
sequence!((T) std::sync::Arc<[T]>);

impl<T: Redactable, const N: usize> Redactable for [T; N] {
    fn __redactable_text(&self) -> Result<String, fmt::Error> {
        compact(self)
    }

    fn to_redacted(&self) -> RedactedValue {
        snapshot(self)
    }
    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter().map(|v| Child(v, mode)))
    }
}

impl<T: Redactable, E: Redactable> Redactable for Result<T, E> {
    fn __redactable_text(&self) -> Result<String, fmt::Error> {
        compact(self)
    }

    fn to_redacted(&self) -> RedactedValue {
        snapshot(self)
    }
    fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
        self.as_ref()
            .map(|v| Child(v, mode))
            .map_err(|v| Child(v, mode))
            .serialize(s)
    }
}

macro_rules! tuple {
    ($($t:ident: $n:tt),+) => {
        impl<$($t: Redactable),+> Redactable for ($($t,)+) {
            fn __redactable_text(&self) -> Result<String, fmt::Error> { compact(self) }
            fn to_redacted(&self) -> RedactedValue { snapshot(self) }
            fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
                ($(Child(&self.$n, mode),)+).serialize(s)
            }
        }
    }
}
tuple!(A:0);
tuple!(A:0,B:1);
tuple!(A:0,B:1,C:2);
tuple!(A:0,B:1,C:2,D:3);

fn key_string<K: Serialize, E: serde::ser::Error>(k: &K) -> Result<String, E> {
    use serde_json::Value;
    match serde_json::to_value(k) {
        Ok(Value::String(t)) => Ok(t),
        Ok(Value::Number(n)) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
        Ok(Value::Bool(b)) => Ok(b.to_string()),
        _ => Err(E::custom("unsupported diagnostic key")),
    }
}

macro_rules! map {
    (($($g:ident),+) $map:ty) => {
        impl<$($g),+> Redactable for $map
        where
            T: Redactable,
            K: PublicMapKey + Serialize,
        {
            fn __redactable_text(&self) -> Result<String, fmt::Error> { compact(self) }
            fn to_redacted(&self) -> RedactedValue { snapshot(self) }
            fn __serialize_redacted<S: Serializer>(&self, s: S, mode: Mode) -> Result<S::Ok, S::Error> {
                let mut out = s.serialize_map(Some(self.len()))?;
                #[cfg(feature = "mask-map-keys")]
                for (i, (k, v)) in self.iter().enumerate() {
                    key_string::<_, S::Error>(k)?;
                    out.serialize_entry(&format!("[REDACTED-KEY-{i}]"), &Child(v, mode))?;
                }
                #[cfg(not(feature = "mask-map-keys"))]
                {
                    let mut seen = HashSet::new();
                    for (k, v) in self {
                        let key = key_string::<_, S::Error>(k)?;
                        if !seen.insert(key.clone()) {
                            return Err(serde::ser::Error::custom("duplicate diagnostic key"));
                        }
                        out.serialize_entry(&key, &Child(v, mode))?;
                    }
                }
                out.end()
            }
        }
    }
}
map!((K, T) BTreeMap<K, T>);
map!((K, T, H) HashMap<K, T, H>);

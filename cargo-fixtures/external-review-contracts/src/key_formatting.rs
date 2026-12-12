use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    fmt::{Debug, Formatter, Result as FmtResult},
    sync::atomic::Ordering,
};

use redactable::{Secret, SensitiveDisplay};

use crate::{ALTERNATE_KEY_DEBUGS, COMPACT_KEY_DEBUGS, non_clone::NonCloneBuildHasher};

#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlagKey;

impl Debug for FlagKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        if formatter.alternate() {
            ALTERNATE_KEY_DEBUGS.fetch_add(1, Ordering::SeqCst);
            formatter.write_str("AlternateKey")
        } else {
            COMPACT_KEY_DEBUGS.fetch_add(1, Ordering::SeqCst);
            formatter.write_str("CompactKey")
        }
    }
}

#[derive(SensitiveDisplay)]
#[error("{records:?}")]
pub struct CompactMap {
    #[sensitive(Secret)]
    pub records: BTreeMap<FlagKey, String>,
}

#[derive(SensitiveDisplay)]
#[error("{records:#?}")]
pub struct AlternateMap {
    #[sensitive(Secret)]
    pub records: BTreeMap<FlagKey, String>,
}

#[derive(SensitiveDisplay)]
#[error("{records:?}")]
pub struct NestedCompactBTreeMap {
    #[sensitive(Secret)]
    pub records: Option<Vec<BTreeMap<FlagKey, String>>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:#?}")]
pub struct NestedAlternateBTreeMap {
    #[sensitive(Secret)]
    pub records: Option<Vec<BTreeMap<FlagKey, String>>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:?}")]
pub struct BoxedCompactBTreeMap {
    #[sensitive(Secret)]
    pub records: Box<BTreeMap<FlagKey, String>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:#?}")]
pub struct BoxedAlternateBTreeMap {
    #[sensitive(Secret)]
    pub records: Box<BTreeMap<FlagKey, String>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:?}")]
pub struct NestedCompactHashMap {
    #[sensitive(Secret)]
    pub records: Option<Vec<HashMap<FlagKey, String, NonCloneBuildHasher>>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:#?}")]
pub struct NestedAlternateHashMap {
    #[sensitive(Secret)]
    pub records: Option<Vec<HashMap<FlagKey, String, NonCloneBuildHasher>>>,
}

#[derive(SensitiveDisplay)]
#[error("{records:?}")]
pub struct NestedBorrowedBTreeMap {
    #[sensitive(Secret)]
    pub records: Option<Vec<BTreeMap<FlagKey, RefCell<String>>>>,
}

pub fn exercise() {
    use redactable::Redactable;
    let tree = || BTreeMap::from([(FlagKey, "private".to_owned())]);
    let hash = || {
        let mut map = HashMap::with_hasher(NonCloneBuildHasher);
        map.insert(FlagKey, "private".to_owned());
        Some(vec![map])
    };
    let borrowed = NestedBorrowedBTreeMap {
        records: Some(vec![BTreeMap::from([(
            FlagKey,
            RefCell::new("private".to_owned()),
        )])]),
    };
    let _guard = borrowed.records.as_ref().unwrap()[0][&FlagKey].borrow_mut();
    for output in [
        NestedCompactBTreeMap {
            records: Some(vec![tree()]),
        }
        .to_redacted(),
        NestedAlternateBTreeMap {
            records: Some(vec![tree()]),
        }
        .to_redacted(),
        BoxedCompactBTreeMap {
            records: Box::new(tree()),
        }
        .to_redacted(),
        BoxedAlternateBTreeMap {
            records: Box::new(tree()),
        }
        .to_redacted(),
        NestedCompactHashMap { records: hash() }.to_redacted(),
        NestedAlternateHashMap { records: hash() }.to_redacted(),
        borrowed.to_redacted(),
    ] {
        assert_eq!(output.text(), r#""[REDACTED]""#);
    }
}

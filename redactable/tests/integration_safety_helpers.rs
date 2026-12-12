//! Item-call limits and JSON shape assertion boundaries.

use std::{cell::RefCell, num::NonZeroUsize};

use redactable::{BypassDisplayRedaction, Redactable, RedactedList, RedactedValue};
use serde_json::{Value, json};

struct Item<'a> {
    index: usize,
    calls: &'a RefCell<Vec<usize>>,
    panic_if_called: bool,
}

impl Redactable for Item<'_> {
    fn to_redacted(&self) -> RedactedValue {
        assert!(!self.panic_if_called, "omitted producer must never run");
        self.calls.borrow_mut().push(self.index);
        if self.index.is_multiple_of(2) {
            BypassDisplayRedaction(format!("item{}", self.index)).to_redacted()
        } else {
            #[derive(redactable::Sensitive)]
            struct Row {
                #[not_sensitive]
                index: usize,
            }
            Row { index: self.index }.to_redacted()
        }
    }
}

fn selected_json(value: &impl Redactable) -> Value {
    value.to_redacted().json()
}

#[test]
fn list_invokes_included_items_once_in_order_and_never_omitted_items() {
    let calls = RefCell::new(Vec::new());
    let items: Vec<_> = (0..5)
        .map(|index| Item {
            index,
            calls: &calls,
            panic_if_called: index >= 2,
        })
        .collect();
    let list = RedactedList::new(&items, NonZeroUsize::new(2).unwrap());
    assert!(calls.borrow().is_empty());
    assert_eq!(
        selected_json(&list),
        json!({"items":[{"message":"item0"},{"index":1}],"omitted":3})
    );
    assert_eq!(*calls.borrow(), [0, 1]);
}

#[test]
fn list_limits_cover_empty_exact_overlarge_and_maximum() {
    for len in [0, 1, 2, 3] {
        for limit in [1, 2, 3, usize::MAX] {
            let calls = RefCell::new(Vec::new());
            let items: Vec<_> = (0..len)
                .map(|index| Item {
                    index,
                    calls: &calls,
                    panic_if_called: false,
                })
                .collect();
            let included = len.min(limit);
            let expected_items: Vec<_> = (0..included)
                .map(|index| {
                    if index % 2 == 0 {
                        // A text item follows `json()`: `{"message": text}`.
                        json!({"message": format!("item{index}")})
                    } else {
                        json!({"index":index})
                    }
                })
                .collect();
            assert_eq!(
                selected_json(&RedactedList::new(
                    &items,
                    NonZeroUsize::new(limit).unwrap()
                )),
                json!({"items":expected_items,"omitted":len-included})
            );
            assert_eq!(*calls.borrow(), (0..included).collect::<Vec<_>>());
        }
    }
    let empty_summary = [BypassDisplayRedaction(String::new())];
    assert_eq!(
        selected_json(&RedactedList::new(
            &empty_summary,
            NonZeroUsize::new(1).unwrap()
        )),
        json!({"items":[{"message":""}],"omitted":0})
    );
}

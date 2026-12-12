use redactable::{Redactable, Sensitive};
use serde::{Serialize, Serializer};
use serde_json::json;
use std::fmt;

#[test]
fn failures_discard_partial_output() {
    #[derive(redactable::NotSensitive)]
    struct Bad;
    impl Serialize for Bad {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("raw-error"))
        }
    }
    impl fmt::Display for Bad {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("partial-canary")?;
            Err(fmt::Error)
        }
    }
    #[derive(Sensitive)]
    struct Record {
        #[not_sensitive]
        first: &'static str,
        #[not_sensitive]
        bad: Bad,
    }
    let x = Record {
        first: "public",
        bad: Bad,
    };
    assert_eq!(x.to_redacted().json(), json!("[REDACTED]"));
    assert_eq!(x.to_redacted().text(), "[REDACTED]");
    assert_eq!(x.redact_as_json(), json!("[REDACTED]"));
    assert_eq!(x.redact_as_string(), "[REDACTED]");
    assert_eq!(format!("{x:?}"), "[REDACTED]");
    for output in [
        Bad.to_redacted(),
        redactable::BypassJsonRedaction(&Bad).to_redacted(),
    ] {
        assert_eq!(output.text(), "[REDACTED]");
        assert_eq!(output.json(), json!("[REDACTED]"));
    }
    assert_eq!(
        redactable::BypassDisplayRedaction(Bad).to_redacted().text(),
        "[REDACTED]"
    );
    {
        let mut bytes = vec![];
        redactable::__private::projection::buffered(&x, &mut bytes);
        assert_eq!(bytes, br#""[REDACTED]""#);
    }
}

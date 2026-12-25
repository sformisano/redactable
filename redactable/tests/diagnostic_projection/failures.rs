use redactable::{Redactable, Sensitive, SensitiveDisplay};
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
    impl fmt::Debug for Bad {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(self, f)
        }
    }

    #[derive(redactable::NotSensitiveDisplay)]
    struct DeclaredDisplay;
    impl fmt::Display for DeclaredDisplay {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(&Bad, f)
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

    #[derive(SensitiveDisplay)]
    #[error("child {0}")]
    struct Broken(#[not_sensitive] Bad);
    #[derive(Sensitive)]
    struct Wrapped(Broken);
    #[derive(Serialize, Sensitive)]
    #[serde(transparent)]
    struct Transparent<T: Redactable> {
        inner: T,
    }
    #[derive(SensitiveDisplay)]
    #[error("parent {0}")]
    struct Report<T: Redactable>(T);

    let direct = Report(Broken(Bad));
    let boxed = Report(Box::new(Broken(Bad)));
    let wrapped = Report(Wrapped(Broken(Bad)));
    let transparent = Report(Transparent { inner: Broken(Bad) });
    let bad_record = Report(x);
    let failing_record = || Record {
        first: "public",
        bad: Bad,
    };
    let sequence = Report(vec![failing_record()]);
    let array = Report([failing_record()]);
    let tuple = Report((failing_record(),));
    let result = Report(Ok::<_, ()>(failing_record()));
    for report in [
        &direct as &dyn Redactable,
        &boxed,
        &wrapped,
        &transparent,
        &bad_record,
        &sequence,
        &array,
        &tuple,
        &result,
        &Report(Bad),
        &Report(DeclaredDisplay),
        &Report(redactable::BypassDisplayRedaction(Bad)),
        &Report(redactable::BypassDebugRedaction(Bad)),
        &Report(redactable::BypassJsonRedaction(&Bad)),
    ] {
        assert_eq!(report.redact_as_string(), "[REDACTED]");
        assert_eq!(report.redact_as_json(), json!({"message":"[REDACTED]"}));
    }
}

use redactable::{SensitiveDisplay, SensitiveDual, Redactable};
use std::fmt;

#[derive(Clone, serde::Serialize)]
struct RefOnly;

impl fmt::Display for &RefOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("public")
    }
}

impl fmt::Debug for &RefOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("public debug")
    }
}

#[derive(Clone, serde::Serialize)]
struct DisplayOnly;
impl fmt::Display for DisplayOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("display")
    }
}
impl fmt::Debug for &DisplayOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("borrowed debug")
    }
}

#[derive(Clone, Debug, serde::Serialize)]
struct DebugOnly;
impl fmt::Display for &DebugOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("borrowed display")
    }
}

#[derive(SensitiveDisplay)]
#[error("{value}")]
struct Display<T> where for<'a> &'a T: fmt::Display {
    #[not_sensitive]
    value: T,
}

#[derive(SensitiveDisplay)]
#[error("{0:?}")]
struct Debug<T>(#[not_sensitive] T) where for<'a> &'a T: fmt::Debug;

#[derive(SensitiveDisplay)]
enum Both<T> where for<'a> &'a T: fmt::Display + fmt::Debug {
    #[error("{value} {value:?}")]
    Named { #[not_sensitive] value: T },
    #[error("{0:?} {0}")]
    Tuple(#[not_sensitive] T),
}

#[derive(SensitiveDisplay)]
#[error("{value} {value:?}")]
struct NamedDisplayFirst<T> where for<'a> &'a T: fmt::Display + fmt::Debug {
    #[not_sensitive]
    value: T,
}

#[derive(SensitiveDisplay)]
#[error("{value:?} {value}")]
struct NamedDebugFirst<T> where for<'a> &'a T: fmt::Display + fmt::Debug {
    #[not_sensitive]
    value: T,
}

#[derive(SensitiveDisplay)]
#[error("{0} {0:?}")]
struct TupleDisplayFirst<T>(#[not_sensitive] T) where for<'a> &'a T: fmt::Display + fmt::Debug;

#[derive(SensitiveDisplay)]
#[error("{0:?} {0}")]
struct TupleDebugFirst<T>(#[not_sensitive] T) where for<'a> &'a T: fmt::Display + fmt::Debug;

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("{value} {value:?}")]
struct Dual<T:serde::Serialize> where for<'a> &'a T: fmt::Display + fmt::Debug {
    #[not_sensitive]
    value: T,
}

#[derive(Clone, serde::Serialize, SensitiveDual)]
#[error("{value:?} {value}")]
struct DualDebugFirst<T:serde::Serialize> where for<'a> &'a T: fmt::Display + fmt::Debug {
    #[not_sensitive]
    value: T,
}

#[derive(SensitiveDisplay)]
#[error("{value}")]
struct Override<T> where for<'a> &'a T: fmt::Display {
    #[not_sensitive]

    value: T,
}

fn main() {
    assert_eq!(format!("{:?}", Display { value: 7 }), "7");
    assert_eq!(format!("{:?}", Debug(7)), "7");
    assert_eq!(format!("{:?}", Both::Named { value: 7 }), "7 7");
    assert_eq!(format!("{:?}", Both::Tuple(7)), "7 7");
    assert_eq!(format!("{:?}", NamedDisplayFirst { value: 7 }), "7 7");
    assert_eq!(format!("{:?}", NamedDebugFirst { value: 7 }), "7 7");
    assert_eq!(format!("{:?}", TupleDisplayFirst(7)), "7 7");
    assert_eq!(format!("{:?}", TupleDebugFirst(7)), "7 7");
    assert_eq!(format!("{:?}", Dual { value: 7 }), "7 7");
    assert_eq!(format!("{:?}", DualDebugFirst { value: 7 }), "7 7");
    let _ = NamedDisplayFirst { value: 7 }.to_redacted();
    let _ = NamedDebugFirst { value: 7 }.to_redacted();
    let _ = TupleDisplayFirst(7).to_redacted();
    let _ = TupleDebugFirst(7).to_redacted();
    let _ = Dual { value: 7 }.to_redacted();
    let _ = DualDebugFirst { value: 7 }.to_redacted();
    assert_eq!(format!("{:?}", Override { value: RefOnly }), "public");
    let _ = Override { value: RefOnly }.to_redacted();
}

# Redactable

`redactable` is a redaction library for Rust. It lets you mark sensitive data in
your structs and enums and produce redacted values for logging and telemetry.
Redaction is not tied to any logging framework.

## Contents

- [Getting started](#getting-started)
- [Design principles](#design-principles)
- [How Sensitive works](#how-sensitive-works)
- [How SensitiveDisplay works](#how-sensitivedisplay-works)
- [When you need both: SensitiveDual](#when-you-need-both-sensitivedual)
- [NotSensitive and NotSensitiveDisplay](#notsensitive-and-notsensitivedisplay)
- [Wrapper types](#wrapper-types)
- [Integrations](#integrations)
- [Logging safety](#logging-safety)
- [Choosing what to use](#choosing-what-to-use)
- [Policies and reference](#policies-and-reference)

## Getting started

Which derive to use depends on what you need back: a structured value or
formatted text.

Use `Sensitive` when you want to keep working with the original type.
`.redact()` turns a `User` into a `User` with its sensitive fields redacted.
You can then serialize that value or pass it to another part of your application.

Use `SensitiveDisplay` when you need text, such as an error message or a log line.
You write a template, and the derive formats its fields with redaction applied.
`.redacted_display()` gives you a view you can format directly or turn into a
`String` with `.to_string()`.

If you need both, [SensitiveDual](#when-you-need-both-sensitivedual) combines the
two derives. The [choosing guide](#choosing-what-to-use) also covers non-sensitive
types and logging adapters.

### Quick examples

These examples use the 0.18 series and require Rust 1.97 or later.
The structured example also uses Serde to make the redacted value serializable:

```toml
[dependencies]
redactable = "0.18"
serde = { version = "1", features = ["derive"] }
```

**Structured** (`Sensitive`), with a redacted copy:

The email examples model restricted support logs whose operators use a mailbox
prefix and domain to correlate delivery failures. That application permits both
fragments. Use `Secret` where those fragments have no diagnostic purpose.

`.redact()` consumes its input. Clone first when you want to keep the original,
as this example does:

```rust
use redactable::{Email, Redactable, Sensitive};

#[derive(Clone, Sensitive, serde::Serialize)]
struct User {
    #[not_sensitive]
    name: String,
    #[sensitive(Email)]
    email: String,
}

let user = User { name: "alice".into(), email: "alice@example.com".into() };
let redacted = user.clone().redact();
assert_eq!(redacted.name, "alice");
assert_eq!(redacted.email, "al***@example.com");
```

**Formatted text** (`SensitiveDisplay`):

```rust
use redactable::{RedactableWithFormatter, Secret, SensitiveDisplay};

#[derive(SensitiveDisplay)]
enum AuthError {
    #[error("login failed for {user} with {password}")]
    InvalidCredentials {
        #[not_sensitive]
        user: String,
        #[sensitive(Secret)]
        password: String,
    },
}

let err = AuthError::InvalidCredentials {
    user: "alice".into(),
    password: "hunter2".into(),
};
assert_eq!(
    err.redacted_display().to_string(),
    "login failed for alice with [REDACTED]"
);
```

## Design principles

The library follows three principles:

1. **You decide what each field may reveal.** Apply a policy with
   `#[sensitive(Policy)]`, or declare a public field with `#[not_sensitive]`.
   A nested type can make those decisions for its own fields by deriving redaction.
2. **Traversal is automatic.** An `Option<User>` delegates to its `User`, and a
   `Vec<User>` visits each user. You do not write the traversal yourself.
3. **Both paths use the same annotations.** The policy on a field means the same
   thing whether you need a redacted value or formatted text.

A plain `String` does not tell the compiler whether it holds a password or a
public message. That is why raw fields need an explicit decision.
An undecided primitive field fails to compile when structural traversal or a template references it.

### Choose what diagnostics retain

Start with the output's audience and purpose. Restricted operator diagnostics
need useful names, IDs, branches, titles, labels, paths, messages, counts, and
relevant review content to explain work. Public outputs may need another view.

Mask concrete credentials, unnecessary personal data, and values covered by a
stated domain confidentiality rule. A field is not secret merely because it is
`String`, free-form, caller-supplied, internal, or stored in a private repository.
The possibility of an embedded secret does not justify masking the whole field.
Redactable applies your declared policies; it does not detect secrets in content.

Use `Secret` for credentials unless a documented diagnostic need justifies a
retained fragment. Other partial policies also need that disclosure decision.
Keep nested types' policies intact. A public declaration skips them, so review
the entire representation before choosing passthrough.

Use a typed diagnostic view when the original representation cannot retain
useful context with the required protection. Output limits control volume
separately from confidentiality; report omitted counts or size limits clearly.
Keep original business values for operations and raw serialization that need them.

### What redaction protects

Redaction applies when you use a redacted API or a generated logging integration.
Accessing `user.email` still gives you the original field. Serializing `user`
directly still gives you the original data, too: APIs and databases often need it.
For redacted serialization, redact the value first or use `.to_redacted().json()`.

A policy can preserve part of a value, such as an email domain or token suffix.
Choose a policy that reveals only what your logs should contain.
Generated `Debug` keeps its production redaction in tests and with the `testing`
feature enabled.

There are differences between traversal, generated `Debug`, and individual
logging adapters. The sections below show their output; the
[reference](docs/reference.md) covers ownership, borrowing, and type restrictions.

## How Sensitive works

`Sensitive` walks a struct or enum field by field and returns a value of the same type.
Producing its JSON through `ToRedacted` requires `Clone + Serialize`.
The containing type must not implement
[`Drop`](docs/reference.md#types-that-implement-drop).

Each field tells it what to do:

| Field | What happens |
|---|---|
| `#[sensitive(Policy)]` | Apply the policy to the value, including through supported containers |
| `#[not_sensitive]` | Keep the whole field unchanged, including any nested sensitive data |
| A nested type deriving `Sensitive` | Walk that type's fields and apply its annotations |
| A supported container such as `Option<T>` or `Vec<T>` | Delegate to its contents, which must also declare redaction behavior |
| `serde_json::Value`, including through nested containers | Apply `#[sensitive(Secret)]` where the field supports that policy, or `#[not_sensitive]` for a wholly public field. See [JSON payloads](#json-payloads-need-an-output-view) for a private tuple. |
| An undecided scalar or string field | Compile error |

For example, `Address` below declares what to do with its fields. `Account`
does not, so the `account` field makes this example fail to compile:

```rust,compile_fail
use redactable::{Secret, Sensitive};

#[derive(Clone, Sensitive, serde::Serialize)]
struct Address {
    #[not_sensitive]
    city: String,
}

#[derive(Clone, Debug, serde::Serialize)]
struct Account {  // Does NOT derive Sensitive
    password: String,
}

#[derive(Clone, Sensitive, serde::Serialize)]
struct User {
    address: Address,       // ✅ container, walks into it
    #[not_sensitive]
    name: String,           // ✅ explicitly public, unchanged
    #[sensitive(Secret)]
    api_key: String,        // ✅ annotated leaf, policy applied (redacted)
    account: Account,       // ❌ ERROR: Account does not declare Redactable behavior
}
```

### How nested values compose

The traversal code uses `RedactableWithMapper` to work with different types
through one interface. Containers delegate to their contents; standard leaves
such as `String` and `u32` provide a no-op implementation.

That low-level implementation is not a decision about sensitivity. The derive
also requires `Redactable` on unannotated fields, so a raw `String` still needs a
policy or `#[not_sensitive]`.

Here is what that means for nested values. An explicitly public `Option<String>`
stays unchanged, while an `Option<Inner>` lets `Inner` redact its own secret:

```rust
use redactable::{Redactable, Secret, Sensitive};

#[derive(Clone, Sensitive, serde::Serialize)]
struct Inner {
    #[sensitive(Secret)]
    secret: String,
}

#[derive(Clone, Sensitive, serde::Serialize)]
struct Outer {
    #[not_sensitive]
    name: String,                   // explicitly public, unchanged
    #[not_sensitive]
    age: u32,                       // explicitly public, unchanged
    #[not_sensitive]
    maybe_string: Option<String>,   // explicit passthrough of the whole option
    maybe_inner: Option<Inner>,     // Option delegates; Inner is walked and redacted
    #[sensitive(Secret)]
    secret: Option<String>,         // #[sensitive(Secret)] applies through the Option
}

let outer = Outer {
    name: "alice".into(),
    age: 30,
    maybe_string: Some("visible".into()),
    maybe_inner: Some(Inner { secret: "hidden".into() }),
    secret: Some("also_hidden".into()),
};
let redacted = outer.redact();

assert_eq!(redacted.name, "alice");                               // unchanged
assert_eq!(redacted.age, 30);                                     // unchanged
assert_eq!(redacted.maybe_string, Some("visible".into()));        // unchanged
assert_eq!(redacted.maybe_inner.unwrap().secret, "[REDACTED]");   // walked and redacted
assert_eq!(redacted.secret, Some("[REDACTED]".into()));           // policy applied
```

### Map keys and values

`Sensitive` and `SensitiveDual` keep the keys of a traversed `HashMap` or
`BTreeMap`. The key type must implement `PublicMapKey`, even when a field
policy masks the values. Ordinary string and integer keys already qualify.
For a custom key whose entire representation is public, derive `NotSensitive`
on the key type. This keeps the policy on the values independent.

```rust
use std::collections::BTreeMap;
use redactable::{NotSensitive, Redactable, Secret, Sensitive};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, NotSensitive, serde::Serialize)]
enum Service { Search }

#[derive(Clone, Sensitive, serde::Serialize)]
struct Credentials {
    #[sensitive(Secret)]
    tokens: BTreeMap<Service, String>,
}

let credentials = Credentials {
    tokens: BTreeMap::from([(Service::Search, String::from("example-search-token"))]),
};
assert_eq!(credentials.redact().tokens[&Service::Search], "[REDACTED]");
```

A raw `serde_json::Value` key, an undeclared custom key, or a key derived only
as `Sensitive` needs a different representation. For confidential keys, move
the key into a field of a typed diagnostic entry so its own policy can run.
Use `BypassRedaction<K>` for a foreign key whose complete output is public.
The [map-key reference](docs/reference.md#map-key-output) covers wrappers,
generic bounds, and optional masking of JSON object keys.

### JSON payloads need an output view

A field of type `serde_json::Value` needs an explicit declaration in
`Sensitive` and `SensitiveDual`. The same rule applies to aliases and JSON
values inside containers. On a bare JSON value or a field such as
`Option<Vec<serde_json::Value>>`, `#[sensitive(Secret)]` replaces each JSON
value with the string `"[REDACTED]"`. Choose `#[not_sensitive]` only when the
whole field is public.

Applying `Secret` to an entire `(Value, Value)` field fails to compile.
For a private pair of JSON values, use a tuple struct and mark each
element. Serde keeps the same two-element array shape. The examples below
use `serde_json = "1"` as a direct dependency.

```rust
use redactable::{Secret, Sensitive, ToRedacted};
use serde_json::{Value, json};

#[derive(Clone, Sensitive, serde::Serialize)]
struct PayloadPair(#[sensitive(Secret)] Value, #[sensitive(Secret)] Value);

let pair = PayloadPair(json!({"token": "example-token"}), json!(42));
assert_eq!(pair.to_redacted().json(), json!(["[REDACTED]", "[REDACTED]"]));
```

For useful diagnostics, select known fields into a typed view with their own
policies. Keep the raw payload for business use. The view keeps the review title and
request ID while masking the access token.

```rust
use redactable::{Secret, Sensitive, ToRedacted};
use serde::Serialize;
use serde_json::json;

#[derive(Clone, Sensitive, Serialize)]
struct Event {
    #[not_sensitive]
    request_id: String,
    #[sensitive(Secret)]
    payload: serde_json::Value,
}

#[derive(Clone, Sensitive, Serialize)]
struct ReviewDiagnostic {
    #[not_sensitive]
    request_id: String,
    #[not_sensitive]
    title: String,
    #[sensitive(Secret)]
    access_token: String,
}

let event = Event {
    request_id: "review-42".into(),
    payload: json!({"title": "Improve routing", "access_token": "example-access-token"}),
};
assert_eq!(event.to_redacted().json()["payload"], "[REDACTED]");
assert!(!format!("{event:?}").contains("example-access-token"));

let view = ReviewDiagnostic {
    request_id: event.request_id.clone(),
    title: event.payload["title"].as_str().unwrap().to_owned(),
    access_token: event.payload["access_token"].as_str().unwrap().to_owned(),
};
assert_eq!(view.to_redacted().json(), json!({
    "request_id": "review-42", "title": "Improve routing", "access_token": "[REDACTED]"
}));
assert!(!format!("{view:?}").contains("example-access-token"));
assert_eq!(event.payload["access_token"], "example-access-token");
```

Send the view through the selected logging adapter. Declaring the raw payload
`#[not_sensitive]` would publish future fields as well as the current ones. The
[reference](docs/reference.md#generated-debug-and-ordinary-display)
describes the separate `Debug` and traversal contracts.

### What if a field has no redaction declaration?

For a raw leaf, choose a policy or `#[not_sensitive]`. For a type containing its
own fields, the choice depends on whether you own the type:

- **Local types:** derive `Sensitive` on the type so it participates in traversal:

  ```rust
  use redactable::Sensitive;

  #[derive(Clone, Sensitive, serde::Serialize)]
  struct Account { /* ... */ }  // now implements RedactableWithMapper
  ```

- **Foreign types:** if the whole field is public, use `#[not_sensitive]`.
  This configuration publishes its allowed timeout range.

  ```rust
  use redactable::{Redactable, Sensitive};
  use std::ops::RangeInclusive;

  #[derive(Clone, Sensitive, serde::Serialize)]
  struct Config {
      #[not_sensitive]
      timeout_seconds: RangeInclusive<u64>,
  }
  let config = Config { timeout_seconds: 1..=30 };
  assert_eq!(config.redact().timeout_seconds, 1..=30);
  ```

  `#[not_sensitive]` is the declaration for a non-sensitive foreign field. When the foreign value is sensitive, [Wrapper types for foreign types](#foreign-types) shows the `SensitiveValue<T, P>` route.

### The `#[sensitive(Policy)]` attribute

`#[sensitive(Policy)]` tells the derive how to transform a field. The policy
also applies through supported containers. For example, `#[sensitive(Secret)]`
on a credential of type `Vec<u8>` replaces each byte with zero and retains its length.

- `#[sensitive(Secret)]` on scalars: replaces the value with a default (0, false, `'*'`)
- `#[sensitive(Secret)]` on strings: replaces with `"[REDACTED]"`
- `#[sensitive(Policy)]` on strings: applies the policy's redaction rules

```rust
use redactable::{Email, Redactable, Secret, Sensitive};

#[derive(Clone, Sensitive, serde::Serialize)]
struct Login {
    #[not_sensitive]
    username: String,           // explicitly public, unchanged
    #[sensitive(Secret)]
    password: String,           // redacted to "[REDACTED]"
    #[sensitive(Email)]
    email: String,              // redacted to "al***@example.com"
    #[not_sensitive]
    attempts: u32,              // retained for diagnosing retries
}

let login = Login {
    username: "alice".into(),
    password: "example-password".into(),
    email: "alice@example.com".into(),
    attempts: 3,
};
let diagnostic = login.clone().redact();
assert_eq!(diagnostic.attempts, 3);
assert_eq!(diagnostic.password, "[REDACTED]");
assert_eq!(login.password, "example-password");
```

`#[sensitive(Secret)]` accepts both bare primitive names such as `u32` and qualified standard-library paths such as `std::primitive::u32`.

### Generic fields

A generic type must state the redaction requirements of its fields. The compiler
checks the definition even if you never call `.redact()` or log a value.

For an unannotated `value: T`, require `T: Redactable`:

```rust
use redactable::{Redactable, Secret, Sensitive, SensitiveValue, ToRedacted};

#[derive(Clone, Sensitive, serde::Serialize)]
struct Envelope<T: Redactable> {
    value: T,
}

let event = Envelope {
    value: SensitiveValue::<String, Secret>::from("hidden".to_owned()),
};
assert!(!format!("{event:?}").contains("hidden"));
assert!(!event.to_redacted().text().contains("hidden"));
```

Removing that bound rejects the definition itself:

```compile_fail
use redactable::Sensitive;

#[derive(Clone, Sensitive, serde::Serialize)]
struct Envelope<T> {
    value: T,
}

fn main() {}
```

Bounds apply to the complete field type. A `std::marker::PhantomData<T>` field
does not require `T: Redactable`.

### How the Sensitive macro processes each field

```mermaid
flowchart TD
    F["For each field"] --> A{"Annotated with<br/>#[sensitive(Policy)]?"}
    A -- Yes --> T{"Field type?"}
    T -- "String-like<br/>(String, Cow, Option&lt;String&gt;, etc.)" --> B["Apply text redaction policy<br/>e.g. Email becomes al***@example.com"]
    T -- "JSON payload (serde_json::Value)" --> J["Mask the entire JSON value"]
    T -- "Scalar<br/>(only #[sensitive(Secret)])" --> C["Replace with default<br/>u32 becomes 0, bool becomes false"]
    T -- "Typed IP address<br/>(only #[sensitive(IpAddress)])" --> C2["Apply the IP policy<br/>keeps the last IPv4 octet or IPv6 segment"]
    A -- No --> D{"Annotated with<br/>#[not_sensitive]?"}
    D -- Yes --> E["Preserve field<br/>ordinary output bounds still apply"]
    D -- No --> G{"Declares<br/>Redactable?"}
    G -- "Yes, declared type" --> I["Use declared traversal"]
    G -- "Yes, supported container<br/>with declared contents" --> I
    G -- No --> K["Compile error"]
```

## How SensitiveDisplay works

`SensitiveDisplay` starts from a template. It formats only the fields the template
references; omitted fields never appear in that text.

This is useful for errors. An error can hold a connection, a retry context, and
credentials, while its message includes just a redacted account name.

The derive implements `RedactableWithFormatter` and formats by reference.
The generated text/secret path needs no `Clone`. Some policy projections have
extra requirements, described in the [reference](docs/reference.md#supported-types).

- A policy redacts a field before formatting it.
- `#[not_sensitive]` uses the field's ordinary `Display` or `Debug` implementation.
- A nested type can supply its own declared redacted formatting.
- A raw field referenced without a declaration produces a compile error.

In this example, `InnerError` supplies its own redacted text. `ExternalContext`
only implements ordinary `Display`, so the `ctx` field makes compilation fail:

```rust,compile_fail
use redactable::{RedactableWithFormatter, Secret, SensitiveDisplay};
use std::fmt::{Display, Formatter, Result as FmtResult};

#[derive(SensitiveDisplay)]
enum InnerError {
    #[error("db password {password}")]
    Database {
        #[sensitive(Secret)]
        password: String,
    },
}

struct ExternalContext;  // Does NOT derive SensitiveDisplay
impl Display for ExternalContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("external")
    }
}

#[derive(SensitiveDisplay)]
enum AppError {
    #[error("user {name} (attempt {count})")]
    UserError {
        #[not_sensitive]
        name: String,              // ✅ explicitly public text
        #[not_sensitive]
        count: u32,                // ✅ explicitly public count
    },

    #[error("auth: {password}")]
    AuthFailed {
        #[sensitive(Secret)]
        password: String,          // ✅ annotated, becomes "[REDACTED]"
    },

    #[error("caused by: {source}")]
    Nested {
        source: InnerError,        // ✅ nested type, redacted via RedactableWithFormatter
    },

    #[error("context: {ctx}")]
    WithContext {
        ctx: ExternalContext,      // ❌ ERROR: missing declared redacted formatting
    },
}

let err = AppError::UserError { name: "alice".into(), count: 3 };
assert_eq!(err.redacted_display().to_string(), "user alice (attempt 3)"); // scalars unchanged

let err = AppError::AuthFailed { password: "hunter2".into() };
assert_eq!(err.redacted_display().to_string(), "auth: [REDACTED]"); // policy applied

let err = AppError::Nested {
    source: InnerError::Database { password: "secret".into() },
};
assert_eq!(
    err.redacted_display().to_string(),
    "caused by: db password [REDACTED]"
); // nested redaction
```

### Template syntax

The display template comes from one of two sources:

**`#[error("...")]` attribute** (thiserror-style):

```rust
use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
enum ApiError {
    #[error("auth failed for {user}")]
    AuthFailed { #[not_sensitive] user: String },
}
```

**Doc comment** (same syntax as `displaydoc`, but parsed by the macro itself):

```rust
use redactable::SensitiveDisplay;

#[derive(SensitiveDisplay)]
enum ApiError {
    /// auth failed for {user}
    AuthFailed { #[not_sensitive] user: String },
}
```

Both support named placeholders (`{field_name}`), positional placeholders (`{0}`, `{1}`), and debug formatting (`{field:?}`).

An unannotated field with declared redacted formatting uses that formatting for
`{field:?}`. A `#[not_sensitive]` field uses ordinary `Debug`, including string
quotes and escaping. Use `{field}` for public text without those quotes.

Positional placeholders must be contiguous from `0`; `{1}` without `{0}` is
rejected. Dynamic width or precision, such as `{value:.*}`, and non-Display or
Debug specifiers, such as `{value:x}`, are also rejected.

### Why referenced fields need a declaration

Being able to format a value does not tell the compiler whether it is safe to
include. Standard strings and scalars provide the low-level formatting machinery,
but referenced raw fields still need a policy or `#[not_sensitive]`.
Containers pass that requirement on to their contents.

Constant templates and omitted fields need no declaration. `SensitiveDual` also
checks every structural field, including fields its template omits.
See the [manual formatter contract](docs/reference.md#manual-formatters) for
handwritten implementations.

For public fields, the declaration makes the intended output explicit:

```rust
use redactable::{RedactableWithFormatter, SensitiveDisplay};

#[derive(SensitiveDisplay)]
enum Event {
    #[error("user {name} (age {age}, active: {active})")]
    UserInfo {
        #[not_sensitive]
        name: String,       // formats as "alice"
        #[not_sensitive]
        age: u32,           // formats as "30"
        #[not_sensitive]
        active: bool,       // formats as "true"
    },
}

let event = Event::UserInfo { name: "alice".into(), age: 30, active: true };
assert_eq!(
    event.redacted_display().to_string(),
    "user alice (age 30, active: true)"
);
```

### What if a field has no redacted formatter?

If a referenced field has no declared redacted formatter, compilation fails.
For raw leaves, choose a policy or `#[not_sensitive]`. For other types:

- **Local types:** derive `SensitiveDisplay` on the type so it participates in redacted formatting:

  ```rust
  use redactable::SensitiveDisplay;

  #[derive(SensitiveDisplay)]
  enum DatabaseError {
      #[error("connection failed: {detail}")]
      Connection { #[not_sensitive] detail: String },
  }
  // Now DatabaseError implements RedactableWithFormatter
  ```

- **Foreign types:** if the field is public, use `#[not_sensitive]` to render
  its ordinary `Display`. This error includes the standard I/O error kind.

  ```rust
  use redactable::{RedactableWithFormatter, SensitiveDisplay};
  use std::io::ErrorKind;

  #[derive(SensitiveDisplay)]
  enum AppError {
      #[error("upstream: {kind}")]
      Upstream {
          #[not_sensitive]
          kind: ErrorKind,
      },
  }
  let error = AppError::Upstream { kind: ErrorKind::TimedOut };
  assert_eq!(error.redacted_display().to_string(), "upstream: timed out");
  ```

  `#[not_sensitive]` is the declaration for a non-sensitive foreign field. See [Wrapper types for foreign types](#foreign-types) for the sensitive case.

### The `#[sensitive(Policy)]` attribute in templates

`#[sensitive(Policy)]` has the same policy behavior as `Sensitive`, but formats
the result into the template:

- `#[sensitive(Secret)]` on strings: replaces with `"[REDACTED]"`
- `#[sensitive(Secret)]` on scalars: replaces with the default value (`0`, `false`, `'*'`)
- `#[sensitive(Policy)]` on strings: applies the policy's redaction rules
- `#[sensitive(Policy)]` on containers such as `Option<String>` or `Vec<String>`: formats the container after applying the policy to its leaves. Under `Secret`, a byte sequence such as `[41, 42]` renders as `[0, 0]`

```rust
use redactable::{Email, RedactableWithFormatter, Secret, SensitiveDisplay};

#[derive(SensitiveDisplay)]
enum AuthEvent {
    #[error("login by {email} with token {token} (attempt {attempt})")]
    Login {
        #[sensitive(Email)]
        email: String,              // becomes "al***@example.com"
        #[sensitive(Secret)]
        token: String,              // credential remains fully masked
        #[not_sensitive]
        attempt: u32,               // retained for diagnosing retries
    },
}

let event = AuthEvent::Login {
    email: "alice@example.com".into(),
    token: "sk-secret-12345".into(),
    attempt: 3,
};
assert_eq!(
    event.redacted_display().to_string(),
    "login by al***@example.com with token [REDACTED] (attempt 3)"
);
```

### Generic template fields

A policy-marked generic field needs a bound for the redacted formatting used by
its template. `PolicyDisplay<Secret>` lets a generic field use `Secret` with `{}`:

```rust
use redactable::{PolicyDisplay, Secret, SensitiveDisplay, ToRedacted};

#[derive(SensitiveDisplay)]
#[error("{value}")]
struct Generic<T: PolicyDisplay<Secret>> {
    #[sensitive(Secret)]
    value: T,
}

let record = Generic { value: 42_u32 };
assert_eq!(record.to_redacted().text(), "0");
```

Use `PolicyDebug<Secret>` for `{value:?}`, or both bounds when the template uses
both forms. The bounds describe the redacted output, so the original field
does not need to implement ordinary `Display` or `Debug`.

The compiler rejects a missing required bound at the type definition. A policy
field does not need `T: Redactable`: the field's annotation supplies its policy.
The reference covers [complete-type bounds](docs/reference.md#generic-declarations)
and [custom policy formatting](docs/reference.md#custom-policy-formatting).

### How the SensitiveDisplay macro processes each field

```mermaid
flowchart TD
    F["For each field<br/>in the template"] --> A{"Annotated with<br/>#[sensitive(Policy)]?"}
    A -- Yes --> T{"Field type?"}
    T -- "String-like<br/>(String, Cow, Option&lt;String&gt;, etc.)" --> B["Format with redaction policy<br/>e.g. Email becomes al***@example.com"]
    T -- "Scalar<br/>(only #[sensitive(Secret)])" --> C["Format default value<br/>u32 becomes 0, bool becomes false"]
    A -- No --> D{"Annotated with<br/>#[not_sensitive]?"}
    D -- Yes --> E["Use ordinary Display or Debug<br/>requires that formatting trait"]
    D -- No --> G{"Declares<br/>redacted formatting?"}
    G -- Yes --> I["Format via fmt_redacted<br/>(redacted substring)"]
    G -- No --> K["Compile error"]
```

## When you need both: SensitiveDual

Sometimes the same type needs structured fields in one log and a short message
in another. Derive `SensitiveDual` to generate both paths from the same annotations.

Like `Sensitive`, it checks every structural field.
Like `SensitiveDisplay`, it also needs a template. Fields omitted from that
template still participate in structured redaction.
Producing both representations through `ToRedacted` requires `Clone + Serialize`.

```rust
use redactable::{Email, SensitiveDual, ToRedacted};

#[derive(Clone, SensitiveDual, serde::Serialize)]
#[error("login by {email}")]
struct Login {
    #[sensitive(Email)]
    email: String,
    #[not_sensitive]
    accepted: bool,
}

let login = Login { email: "alice@example.com".into(), accepted: true };
let output = login.to_redacted();
assert_eq!(output.text(), "login by al***@example.com");
assert_eq!(output.json()["email"], "al***@example.com");
assert_eq!(output.json()["accepted"], true);
```

In a checked field, `key = &login` uses the object and `key:% = &login` uses
the template. Native adapters ending in `_redacted_json()` also use the object.
`.redacted_display()`, `.slog_redacted()`, and `.tracing_redacted()` use the template.

## NotSensitive and NotSensitiveDisplay

A public type still needs to tell the redaction system that it is public.
That lets it compose with sensitive types and pass the same logging bounds.

For types you own, use `NotSensitive` for structured data or
`NotSensitiveDisplay` for a type with a public `Display` representation.
Both preserve the value during traversal and generate the enabled logging
integrations. Neither generates `Debug`; derive it separately if you need it.

These declarations apply to the whole type. They do not inspect its fields to
check whether your decision is correct.

### `NotSensitive`

`NotSensitive` is for types with no sensitive data that need to work inside `Sensitive` containers:

```rust
use redactable::{NotSensitive, Secret, Sensitive};

#[derive(Clone, Debug, NotSensitive, serde::Serialize)]
struct PublicMetadata {
    version: String,
    timestamp: u64,
}

#[derive(Clone, Sensitive, serde::Serialize)]
struct Config {
    #[sensitive(Secret)]
    api_key: String,
    metadata: PublicMetadata,  // ✅ NotSensitive provides RedactableWithMapper
}
```

### `NotSensitiveDisplay`

`NotSensitiveDisplay` is for types with no sensitive data that have a `Display` impl:

```rust
use std::fmt::{Display, Formatter, Result as FmtResult};
use redactable::{NotSensitiveDisplay, RedactableWithFormatter, ToRedacted};

/// Retry using backoff
#[derive(Clone, NotSensitiveDisplay)]
enum RetryDecision {
    Retry { delay_ms: u64 },
    Abort,
}

impl Display for RetryDecision {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Retry { delay_ms } => write!(f, "Retry after {}ms", delay_ms),
            Self::Abort => write!(f, "Abort"),
        }
    }
}
let decision = RetryDecision::Retry { delay_ms: 1000 };
assert_eq!(decision.redacted_display().to_string(), "Retry after 1000ms");
assert_eq!(decision.to_redacted().text(), "Retry after 1000ms");
assert_eq!(RetryDecision::Abort.to_redacted().text(), "Abort");
```

`NotSensitiveDisplay` works inside both `Sensitive` and `SensitiveDisplay`
containers. It uses the type's own `Display` implementation for text and leaves
it unchanged during structural traversal.

You can also derive the public `Display` implementation with `displaydoc`.
Add it as a dependency to use this version:

```rust
use redactable::{NotSensitiveDisplay, ToRedacted};

#[derive(Clone, displaydoc::Display, NotSensitiveDisplay)]
enum RetryDecision {
    /// Retry using backoff
    Retry,
    /// Do not retry
    Abort,
}
assert_eq!(RetryDecision::Retry.to_redacted().text(), "Retry using backoff");
assert_eq!(RetryDecision::Abort.to_redacted().text(), "Do not retry");
```

## Wrapper types

An attribute changes how the containing type redacts a field. A wrapper changes
the field's runtime type, so it can carry its policy wherever you pass it.

`SensitiveValue<T, P>` wraps a value with a policy. It provides redacted `Debug`,
`.redacted()` for the redacted form, and `.expose()` for deliberate raw access.
It has no `Display` implementation, so accidental `{}` formatting does not compile.
Its `ToRedacted` implementation lets you pass the wrapper directly to a checked
logging macro.

The `Bypass*` wrappers make an explicit public-data declaration. They are useful
for foreign values or APIs that require a redaction trait on the value itself.
For a public field in a type you own, `#[not_sensitive]` is usually enough.

### Choosing a wrapper

Choose a bypass wrapper only when its entire output is public. For a record
that mixes public and sensitive fields, use a sensitive derive or a separate
type containing just the fields you intend to log.

| Need | Use |
|---|---|
| Sensitive leaf with a policy | `SensitiveValue<T, P>` |
| Sensitive structured output | `Sensitive` or `SensitiveDual`; the derive produces the JSON |
| Restricted summary or selected shape | A log-view type deriving the shape you want, or `BypassDisplayRedaction(text)` for author-composed text |
| Public value logged with `Debug` | `BypassDebugRedaction<T>` |
| Public value logged with `Display` | `BypassDisplayRedaction<T>` |
| Borrowed value logged as raw JSON | `BypassJsonRedaction<'_, T>` |
| Foreign value at a `Redactable`-bounded boundary | `BypassRedaction<T>` |
| Public foreign map key with separately redacted values | `BypassRedaction<K>` as the key type |
| Public value using slog's native typed output, even without `Display` or `Debug` | `BypassRedactionMarker<T>` |

Import `redactable::BypassRedactionExt` to borrow a public value with
`value.bypass_display()` or `value.bypass_json()`. Use the tuple constructor
`BypassDisplayRedaction(value)` when the wrapper should own the value.
`BypassRedaction` and `BypassRedactionMarker`
do not implement `ToRedacted`, because neither chooses a logging format.

`BypassTextRedaction` remains available but is deprecated. Use
`BypassDisplayRedaction(text)` for new text output. Its `Debug` output differs
from the old wrapper; the [wrapper reference](docs/reference.md#wrapper-contracts)
explains the difference and lists their traits and accessors.

`BypassDebugRedaction`, `BypassDisplayRedaction`, and `BypassRedaction` serialize
and deserialize exactly like their inner value. Sensitive wrappers also preserve
raw data for transport and storage; their policy applies at the logging boundary.

For example, this serialization keeps the original string. It needs
`serde_json = "1"` as a direct dependency:

```rust
use redactable::{Secret, SensitiveValue, ToRedacted};

let token = SensitiveValue::<String, Secret>::from("secret".to_owned());
assert_eq!(serde_json::to_value(&token).unwrap(), serde_json::json!("secret"));
assert_eq!(token.to_redacted().text(), "[REDACTED]");
```

### Foreign types

You cannot derive redaction on types defined in another crate. Wrappers provide
the traversal traits those types need. With a policy type defined in your crate,
you can implement `SensitiveWithPolicy<P>` on the foreign type.

For a sensitive foreign type, define a [local policy](#custom-policies),
implement `SensitiveWithPolicy<P>`, and use `SensitiveValue`:

```rust
use redactable::{
    RedactionPolicy, Sensitive, SensitiveValue, SensitiveWithPolicy, TextPolicyKind,
    TextRedactionPolicy,
};

// Imagine this comes from a payments SDK.
// It exposes accessors but no redaction support.
#[derive(Clone, Debug, serde::Serialize)]
struct MerchantAccount {
    id: String,
    name: String,
    tax_id: String,
}

impl MerchantAccount {
    fn tax_id(&self) -> &str { &self.tax_id }
}

// The policy type must be local to your crate: that is what satisfies the
// orphan rule for the SensitiveWithPolicy impl on the foreign type.
#[derive(Clone, Copy)]
struct MerchantPii;

impl RedactionPolicy for MerchantPii {
    type Kind = TextPolicyKind;

    fn policy() -> TextRedactionPolicy {
        TextRedactionPolicy::keep_last(2)
    }
}

impl SensitiveWithPolicy<MerchantPii> for MerchantAccount {
    fn redact_with_policy(self, policy: &TextRedactionPolicy) -> Self {
        Self {
            id: self.id,
            name: policy.apply_to(&self.name),
            tax_id: policy.apply_to(&self.tax_id),
        }
    }
    fn redacted_string(&self, policy: &TextRedactionPolicy) -> String {
        format!("MerchantAccount({}, {})", policy.apply_to(&self.name), policy.apply_to(&self.tax_id))
    }
}

#[derive(Clone, Sensitive, serde::Serialize)]
struct PaymentConfig {
    merchant: SensitiveValue<MerchantAccount, MerchantPii>,
}
```

The example below shows both halves of the rule: a non-sensitive foreign field
declared with `#[not_sensitive]`, and `BypassRedaction<T>` at an API that
demands `Redactable` on the foreign value itself.

```rust
use redactable::{BypassRedaction, Redactable, Sensitive};

#[derive(Clone, Debug, serde::Serialize)]
struct ForeignConfig { timeout: u64 }  // (pretend this is from another crate)

#[derive(Clone, Sensitive, serde::Serialize)]
struct AppConfig {
    #[not_sensitive]
    foreign: ForeignConfig,  // passes through unchanged
}

// A boundary that bounds the value itself, not a field of yours:
fn store<T: Redactable>(value: T) -> T { value.redact() }

let kept = store(BypassRedaction(ForeignConfig { timeout: 30 }));
assert_eq!(kept.0.timeout, 30);
```

### Protecting individual fields

With an attribute, a `String` is still a `String`. Logging `user.email` directly
can expose it even when logging the containing `user` would redact it.

`SensitiveValue<T, P>` follows the field wherever it goes. Its `Debug` uses the
policy, and `.expose()` gives you deliberate access to the original value.
Use either an attribute on a bare field or an unannotated `SensitiveValue` field.

Formatting the wrapper applies its policy while its raw value remains available:

```rust
use redactable::{Secret, Sensitive, SensitiveValue};

#[derive(Clone, Sensitive, serde::Serialize)]
struct User {
    email: SensitiveValue<String, Secret>,
}

let user = User { email: SensitiveValue::from(String::from("alice@example.com")) };

assert_eq!(format!("{:?}", user.email), "SensitiveValue(\"[REDACTED]\")");
assert_eq!(user.email.redacted(), "[REDACTED]");
assert!(!format!("{user:?}").contains("alice@example.com"));
let raw = user.email.expose();
assert_eq!(raw, "alice@example.com");
assert_eq!(serde_json::to_value(&user).unwrap()["email"], "alice@example.com");
```

Compare with `#[sensitive(P)]` attributes, where the field is a bare type at runtime:

| | `#[sensitive(P)]` | `SensitiveValue<T, P>` |
|---|---|---|
| **Raw access** | Access the field directly | Call `.expose()` |
| **Display (`{}`)** | Shows raw value | ✅ Not implemented (won't compile) |
| **Debug (`{:?}`)** | Shows raw value | ✅ Shows policy-redacted value |
| **Serialization** | Shows raw value | Shows raw value |
| **Input to a checked logging macro** | The containing producer | The wrapper itself |

The attribute affects output generated for the containing type, not direct
formatting of the field. `Sensitive`'s generated `Debug` uses the generic
`[REDACTED]` placeholder. `SensitiveDisplay` and the display-selected `Debug`
generated by `SensitiveDual` use the declared template, so policy annotations
may preserve shaped fragments such as an email domain or token suffix.

Both forms serialize raw values. Redact the value before serializing it,
or use `.to_redacted().json()` for redacted JSON.
`SensitiveValue` is a leaf wrapper and does not walk nested field annotations.
Local structured types should derive `Sensitive` instead.

## Integrations

### Checked logging

Enable the `log`, `slog`, or `tracing` Cargo feature. Import Redactable's
`error!`, `warn!`, `info!`, `debug!`, or `trace!` and pass your message and
data. Every field and message argument must implement
`ToRedacted`. Types that derive `Sensitive` or `NotSensitive` already do.

```rust
use redactable::{info, NotSensitive};

#[derive(NotSensitive, serde::Serialize)]
struct JobId(u64);

let job = JobId(42);
info!("worker started");
info!(job; "job accepted");
info!("completed {}", job);
```

`info!(job; "job accepted")` is shorthand for `info!(job = job; "job accepted")`.
A plain field carries the type's JSON, including `{"message": ...}` for
text-only output. Use `job:%` or `job:?` for its declared text. Field names
must be unique, and `message` is reserved for the event message.

Message arguments also use the type's declared text. Supply them after the
format string, as in `info!("completed {id}", id = job)`. A bare string fails
to compile even when formatted with `{}` or `{:?}`.

```compile_fail
use redactable::info;

let raw = String::from("example-token");
info!("received {}", raw);
```

A saved `&RedactedValue` works directly as a field or message argument.
To publish an ordinary value deliberately, choose its Display text or its
JSON representation. Both methods borrow the value.

```rust
use redactable::{info, BypassRedactionExt};

let region = String::from("eu-west");
let roles = ["reader", "writer"];
info!(roles = roles.bypass_json(); "serving {}", region.bypass_display());
```

Here the selected JSON for `roles` is `["reader", "writer"]`, and the
message reads `serving eu-west`. Use `BypassDebugRedaction(&value)` for
explicit Debug output.

The application configures its backend once. The calls above work with all
three integrations.

| Cargo feature | Application setup | What a plain field records |
|---|---|---|
| `log` | Install your usual `log` logger | Nested JSON with a backend that serializes key-value fields |
| `slog` | Call `set_sink(Sink::Slog(logger))?` | Nested JSON with a drain that supports nested values |
| `tracing` | Install your subscriber and call `set_sink(Sink::Tracing)?` | Compact JSON in a string field |
| `tracing-valuable` with `--cfg tracing_unstable` | Same setup as `tracing` | A structured value for a subscriber with Valuable support |

Import `set_sink` and `Sink` from `redactable::logging` when selecting a
backend explicitly. Calls with no `sink:` use native `log` until then if
its feature is enabled. With `log` disabled, those calls begin emitting after
setup. A request with its own slog logger can select the destination for one
call with `info!(sink: &request_sink, job; "job accepted")`. A backend filter
can discard an event after its field and message expressions run. See
[when adapters run](docs/reference.md#when-adapters-run) for backend details.

### log

The opt-in `log` feature enables `log/kv_serde` and uses the logger your
application installs. This application configures `flexi_logger` to write
the message under `msg` and all named fields under `data`.

```toml
[dependencies]
redactable = { version = "0.18", features = ["log"] }
flexi_logger = { version = "0.31", default-features = false, features = ["kv"] }
log = { version = "0.4", features = ["kv_serde"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

```rust
use std::{collections::BTreeMap, io};

use flexi_logger::{DeferredNow, Logger};
use log::{Record, kv};
use redactable::{Secret, Sensitive, info};
use serde::{Serializer, ser::SerializeMap};

#[derive(Clone, Sensitive, serde::Serialize)]
struct User {
    #[not_sensitive]
    roles: Vec<String>,
    #[sensitive(Secret)]
    access_token: String,
}

fn sign_in() {
    let user = User {
        roles: vec!["reader".into()],
        access_token: "example-token".into(),
    };
    info!(user; "signed in");
}

fn main() -> Result<(), flexi_logger::FlexiLoggerError> {
    let _logger = Logger::try_with_str("info")?.format(json_log).start()?;
    sign_in();
    Ok(())
}

#[derive(Default)]
struct Fields<'a>(BTreeMap<kv::Key<'a>, kv::Value<'a>>);

impl<'a> kv::VisitSource<'a> for Fields<'a> {
    fn visit_pair(&mut self, key: kv::Key<'a>, value: kv::Value<'a>) -> Result<(), kv::Error> {
        self.0.insert(key, value);
        Ok(())
    }
}

fn json_log(out: &mut dyn io::Write, now: &mut DeferredNow, record: &Record<'_>) -> io::Result<()> {
    let mut fields = Fields::default();
    record
        .key_values()
        .visit(&mut fields)
        .map_err(io::Error::other)?;
    let mut serializer = serde_json::Serializer::new(out);
    let mut event = serializer.serialize_map(None)?;
    event.serialize_entry("timestamp", &now.format_rfc3339())?;
    event.serialize_entry("level", record.level().as_str())?;
    event.serialize_entry("target", record.target())?;
    event.serialize_entry("msg", record.args())?;
    event.serialize_entry("data", &fields.0)?;
    event.end()?;
    Ok(())
}
```

The JSON record on stderr includes a timestamp, level and target alongside
these fields.

```json
{
  "msg": "signed in",
  "data": {
    "user": {"access_token": "[REDACTED]", "roles": ["reader"]}
  }
}
```

To use the upstream `log::info!` macro directly, import
`redactable::LogRedactedExt` and write
`log::info!(user = user.log_redacted_json(); "signed in")`. For a saved value,
use `log::info!(user = &snapshot; "signed in")`. These native macros accept
ordinary raw fields too. Use `redactable::info!` for the compile-time check.

### slog

For checked structured records, select your logger once with
`set_sink(Sink::Slog(logger))?`. In a native `slog::info!` call,
`.slog_redacted_json()` preserves the fields selected by the producer.
This example writes them through a JSON drain.

```toml
[dependencies]
redactable = { version = "0.18", features = ["slog"] }
serde = { version = "1", features = ["derive"] }
slog = "2.8"
slog-json = { version = "2.6", features = ["nested-values"] }
```

Structured slog output relies on nested-value support throughout the drain
stack. When using drains such as `slog-async` or `slog-json`, enable each
drain crate's `nested-values` feature as well. Enabling `redactable/slog`
enables the feature on `slog` itself, but not on separate drain crates.

For `Sensitive` and `SensitiveDual`, the adapter clones the value, redacts the
clone, and serializes it at the call. This work happens even if the drain later
filters the record. Prefer a small view when cloning or serializing the source
would be expensive. It leaves the original business value unchanged.

```rust
use redactable::{Secret, Sensitive};
use redactable::slog::SlogRedactedExt;
use serde::Serialize;
use slog::{Drain, Logger};

#[derive(Clone, Sensitive, Serialize)]
struct ReviewEvent {
    #[not_sensitive]
    request_id: String,
    #[not_sensitive]
    title: String,
    #[not_sensitive]
    attempts: u32,
    #[sensitive(Secret)]
    access_token: String,
}

let event = ReviewEvent {
    request_id: "review-42".into(),
    title: "Improve review routing".into(),
    attempts: 3,
    access_token: "example-access-token".into(),
};

let drain = slog_json::Json::default(std::io::stdout());
let logger = Logger::root(std::sync::Mutex::new(drain).fuse(), slog::o!());
slog::info!(logger, "review requested"; "event" => event.slog_redacted_json());
assert_eq!(event.access_token, "example-access-token");
```

The default `slog-json` drain writes `msg`, `level`, and `ts` beside the nested
`event` object. Here `msg` is `"review requested"`. The object retains
`request_id`, `title`, and `attempts` while `access_token` is `"[REDACTED]"`.
Keep application fields with those names inside `event`. A top-level field or
logger context named `msg`, `level`, or `ts` produces a duplicate JSON key,
and a reader can silently replace the drain's value with the application value.

Direct borrowed native output is a coarse fallback: passing `"event" => &event`
for a `Sensitive` or `SensitiveDual` value emits only `"[REDACTED]"`.
That path protects the complete value without cloning, but discards all of its
field context. Keep it when that placeholder is the intended output.
Use a typed diagnostic view and the JSON adapter when fields are needed.

**Leaf wrappers**: `SensitiveValue<T, P>` also implements `slog::Value`:

```rust
use redactable::{Secret, SensitiveValue};
use slog::{Discard, Logger};

let api_token: SensitiveValue<String, Secret> = SensitiveValue::from(String::from("sk-secret-key"));

let logger = Logger::root(Discard, slog::o!());
slog::info!(logger, "auth"; "token" => &api_token);
// Logged: "[REDACTED]"
```

`SensitiveDisplay` emits its redacted text. The public-data derives emit what you
declared public: raw JSON for `NotSensitive`, or raw `Display` text for
`NotSensitiveDisplay`.

### tracing

Route checked calls to tracing with `set_sink(Sink::Tracing)?`.
Checked plain fields carry compact JSON text on stable tracing.
For an existing native `tracing::info!` call that needs redacted
`Debug` text, enable the `tracing` feature and use `.tracing_redacted_debug()`.

```toml
[dependencies]
redactable = { version = "0.18", features = ["tracing"] }
serde = { version = "1", features = ["derive"] }
tracing = "0.1"
```

With your application's tracing subscriber configured:

```rust
use redactable::{Email, Secret, Sensitive};
use redactable::tracing::TracingRedactedDebugExt;

#[derive(Clone, Sensitive, serde::Serialize)]
struct AuthEvent {
    #[sensitive(Secret)]
    api_key: String,
    #[sensitive(Email)]
    user_email: String,
    #[not_sensitive]
    action: String,
}

let event = AuthEvent {
    api_key: "sk-secret-key-12345".into(),
    user_email: "alice@example.com".into(),
    action: "login".into(),
};

// Redacts a clone before the value reaches the tracing subscriber.
tracing::info!(event = event.tracing_redacted_debug());
assert_eq!(event.api_key, "sk-secret-key-12345");
// Production output: AuthEvent { api_key: "[REDACTED]", user_email: "[REDACTED]", action: "login" }
```

These policy fields use the full `[REDACTED]` placeholder in generated `Debug`,
including in tests and with the `testing` feature.

For nested fields, enable `tracing-valuable`, build with
`RUSTFLAGS="--cfg tracing_unstable"`, and select a subscriber that supports
Valuable. Checked fields use the producer's JSON, so the application type only
needs `ToRedacted`. The native adapter below uses the type's own `Valuable`
implementation and passes the redacted value to `tracing::field::valuable`.

```toml
[dependencies]
redactable = { version = "0.18", features = ["tracing-valuable"] }
serde = { version = "1", features = ["derive"] }
tracing = "0.1"
valuable = { version = "0.1", features = ["derive"] }
```

Build this example with `RUSTFLAGS="--cfg tracing_unstable"`:

```rust
use redactable::{Email, Secret, Sensitive};
use redactable::tracing::TracingValuableExt;

#[derive(Clone, Sensitive, serde::Serialize, valuable::Valuable)]
struct AuthEvent {
    #[sensitive(Secret)]
    api_key: String,
    #[sensitive(Email)]
    user_email: String,
    #[not_sensitive]
    action: String,
}

let event = AuthEvent {
    api_key: "sk-secret-key-12345".into(),
    user_email: "alice@example.com".into(),
    action: "login".into(),
};

let redacted = event.tracing_redacted_valuable();
tracing::info!(event = tracing::field::valuable(&redacted));
assert_eq!(event.api_key, "sk-secret-key-12345");
// Logged: {api_key: "[REDACTED]", user_email: "al***@example.com", action: "login"}
```

Unlike slog where `slog::Value` can be implemented automatically via the derive
macro, tracing's `Value` trait is sealed. The `valuable` crate provides the
structured data path, but `TracingRedactedValue<T>` is not itself a tracing field
value. `.tracing_redacted_valuable()` redacts first; `tracing::field::valuable`
adapts the binding for subscribers that support `valuable`.

The native `tracing_redacted_valuable()` adapter can expose references to
objects inside the redacted value, including errors. If those objects allow
mutation through a shared reference, newly inserted data can appear in later
output. Checked fields visit a `RedactedValue` snapshot.

**For flat display values** (without `valuable`):

```rust
use redactable::{Email, Secret, SensitiveValue};
use redactable::tracing::TracingRedactedExt;

let api_key: SensitiveValue<String, Secret> = SensitiveValue::from(String::from("sk-secret-key-12345"));
let user_email: SensitiveValue<String, Email> = SensitiveValue::from(String::from("alice@example.com"));

tracing::info!(
    api_key = api_key.tracing_redacted(),
    user_email = user_email.tracing_redacted(),
    action = "login"
);
// Logged: api_key="[REDACTED]" user_email="al***@example.com" action="login"
```

The display path also works for `SensitiveDisplay`, `SensitiveDual`,
`NotSensitiveDisplay`, and other values that implement `ToRedacted`.

## Logging safety

Redactable's macros check the fields and message arguments supplied in the call.
Inherited slog logger context, enclosing tracing span fields, and attributes added by a
subscriber follow the application's disclosure policy. Native logging bridges
can forward an event to another backend. For example, tracing's `log-always`
feature also emits a `log` record when a tracing subscriber is active.

Frameworks that collect events can require `ToRedacted` when an event is
created and give sinks the resulting `RedactedValue`.

### Enforcing redaction at compile time

For existing native helpers, `SlogRedacted` and `TracingRedacted` mark types
with a declared backend policy. The five derives and `SensitiveValue` implement
the corresponding marker. A helper must also use the selected output when it
emits the field. A native slog helper can pass any `SlogRedacted` field to slog.

```rust
use redactable::{slog::SlogRedacted, Secret, SensitiveValue};

fn record_auth<T: SlogRedacted>(logger: &slog::Logger, subject: &T) {
    slog::info!(logger, "auth"; "subject" => subject);
}

let token = SensitiveValue::<String, Secret>::from(String::from("example-token"));
let logger = slog::Logger::root(slog::Discard, slog::o!());
record_auth(&logger, &token);
```

An undeclared string fails this native marker bound.

```compile_fail
use redactable::slog::SlogRedacted;

fn require_subject<T: SlogRedacted>(_: &T) {}
require_subject(&String::from("example-token"));
```

For a native tracing helper that emits structural `Debug`, require
`TracingRedactedDebugExt` and call `.tracing_redacted_debug()` on the input.
`BypassRedactionMarker` declares its wrapped value public for `TracingRedacted`
and for `SlogRedacted` when it implements `slog::Value`.

### `ToRedacted` for custom pipelines

A custom logger needs one common input even when some types produce text and
others produce structured data. `ToRedacted` provides that input.
Its `.to_redacted()` method returns an owned `RedactedValue` that the logger
can read as text or JSON.

- `text()` returns the redacted text, or compact JSON when only JSON is available.
- `json()` returns the redacted JSON, or `{"message": text}` for a text-only value.
- Serde serializes `&RedactedValue` in the same shape. Use
  `serde_json::to_writer(writer, &value)` to write it without cloning the stored JSON.
- `SensitiveDual` supplies both representations from the same call.

The five derives generate `ToRedacted` for you. The logger chooses its format
without needing to know which derive the application used.

A `Sensitive` type always produces JSON. On serialization failure, the JSON is
the fixed string `"[REDACTED]"`; serializer errors and input data are never
included.

If admitted map keys can contain private identifiers, `mask-map-keys` can hide
those identifiers in producer JSON. It replaces
map keys in `Sensitive` and `SensitiveDual` producer JSON with positional names
such as `[REDACTED-KEY-0]`. Typed struct field names remain visible. Flattened
fields, tags emitted as map keys, and object keys in parsed
`serde_json::value::RawValue` fragments are masked. The feature also
protects the compact text produced from JSON-only output. Templates and ordinary
Serde serialization keep their existing behavior. The
[map-key output contract](docs/reference.md#map-key-output) explains public
declarations, nested maps and the feature's limits.

This logger accepts any `ToRedacted` value. The example also reads its JSON
representation, so add `serde_json = "1"` as a direct dependency:

```rust
use redactable::{BypassDisplayRedaction, Email, Sensitive, ToRedacted};
use serde::Serialize;

#[derive(Clone, Sensitive, Serialize)]
struct LoginResult {
    #[sensitive(Email)]
    owner: String,
    #[not_sensitive]
    accepted: bool,
}

fn capture(value: &impl ToRedacted) -> String {
    value.to_redacted().text()
}

let result = LoginResult { owner: "alice@example.com".into(), accepted: true };
let expected = serde_json::json!({"accepted": true, "owner": "al***@example.com"});
let captured: serde_json::Value = serde_json::from_str(&capture(&result)).unwrap();
assert_eq!(captured, expected);
assert_eq!(result.to_redacted().json(), expected);

// A plain string reaches the same sink through an explicit escape.
let public = BypassDisplayRedaction("public readiness message");
assert_eq!(capture(&public), "public readiness message");
assert_eq!(
    public.to_redacted().json(),
    serde_json::json!({"message": "public readiness message"})
);
```

For a different view of the same application data, define a separate log-view
type with its own derive. You can also implement `ToRedacted` manually by
delegating to a `Bypass*` wrapper for deliberately public output.
A second implementation on a type that already derives it will not compile.

`RedactedValue` has no public constructor, `From`, or `Deserialize` implementation.
It is computed when produced and retains no reference to the source.
The [output reference](docs/reference.md#output-and-adapter-contracts) explains
adapter bounds, cloning, and when borrowed adapters run.

### Optional and shared producers

An operation can return `Option<T>` and keep `T`'s chosen logging output.
`Some(value)` delegates to the producer without changing its text or JSON.
`None` and `()` produce JSON `null`.

This also works with a handwritten producer that borrows its data:

```rust
use redactable::{BypassDisplayRedaction, Email, RedactedValue, RedactionPolicy, ToRedacted};

struct Account<'a> {
    email: &'a str,
}

impl ToRedacted for Account<'_> {
    fn to_redacted(&self) -> RedactedValue {
        let email = Email::policy().apply_to(self.email);
        BypassDisplayRedaction(email).to_redacted()
    }
}

let result = Some(Account { email: "alice@example.com" });
assert_eq!(result.to_redacted().text(), "al***@example.com");
assert_eq!(None::<Account<'_>>.to_redacted().json(), serde_json::Value::Null);
assert_eq!(().to_redacted().json(), serde_json::Value::Null);
```

The bypass receives only the email after its policy runs. The account needs
neither `Clone` nor `Serialize`, and its original data remains available.

References, `Box<T>`, `Rc<T>`, and `Arc<T>` also forward to an existing producer.
These implementations require `ToRedacted`; structural `.redact()` support alone
does not make a value a producer. `Option<String>` therefore remains rejected.
The [composition contract](docs/reference.md#producer-composition) covers bounds,
nested options, and the loss of distinction between absent values and JSON null.

### Logging a list

Collections such as `Vec<T>` do not implement `ToRedacted` from their elements.
Use `RedactedList` to log a slice with a limit on how many items are included.

`RedactedList::new(&items, limit)` takes items implementing `ToRedacted` and a
`NonZeroUsize` limit. Its JSON has the shape `{"items": [...], "omitted": count}`.
The list takes each included item's declared JSON once, in order, and skips
omitted items. Text-only values appear as `{"message": text}`. The omitted count
remains visible. The limit controls item count. Bytes, depth, allocations, and
policy cost depend on the included items.

## Choosing what to use

### Which derive?

| What you need | Derive | Requirements |
|---|---|---|
| A redacted value of the same type, with JSON for logging | `Sensitive` | `Clone + Serialize` |
| Redacted text from a template | `SensitiveDisplay` | A template |
| Both structured data and template text | `SensitiveDual` | `Clone + Serialize` and a template |
| An entirely public type, logged as JSON | `NotSensitive` | `Serialize` |
| An entirely public type, logged through its own `Display` | `NotSensitiveDisplay` | `Display` |

`Sensitive`, `SensitiveDual`, and both non-sensitive derives support structural
traversal. `SensitiveDisplay`, `SensitiveDual`, and `NotSensitiveDisplay` support
redacted formatting. The sensitive derives generate redacted `Debug`; the two
non-sensitive derives leave `Debug` to you.

The [derive reference](docs/reference.md#what-each-derive-generates) lists the
individual traits and logging outputs.

### How to handle a field

| Situation | Use |
|---|---|
| A sensitive leaf | `#[sensitive(Policy)]` |
| A public field, including a foreign type | `#[not_sensitive]` |
| A nested type that declares redaction | Leave it unannotated so its own behavior applies |
| A sensitive field that needs protection when passed around alone | `SensitiveValue<T, P>` |
| A sensitive foreign type | `SensitiveValue<T, P>` with a local policy and `SensitiveWithPolicy<P>` |

### How to log

| Output | Use |
|---|---|
| Checked fields with log, slog, or tracing | `redactable::info!(user; "signed in")` |
| Native log, structured JSON | `.log_redacted_json()` or a saved `&RedactedValue` |
| slog, structured JSON | `.slog_redacted_json()` |
| slog, the type's chosen text representation | `.slog_redacted()` |
| tracing, the type's chosen text representation | `.tracing_redacted()` |
| tracing, redacted structural `Debug` | `.tracing_redacted_debug()` |
| tracing, typed structured data | `.tracing_redacted_valuable()` with the required unstable configuration |
| Your own logging pipeline | Require `ToRedacted` and serialize the resulting `&RedactedValue` or read its `.text()` |

Passing `&value` directly to native slog for a `Sensitive` or `SensitiveDual`
source emits `"[REDACTED]"`. Use a checked plain field or `.slog_redacted_json()`
when you need its redacted fields.

## Policies and reference

The [detailed reference](docs/reference.md) covers supported types, ownership and
borrowing, advanced derive options, and testing helpers.
On docs.rs, the [latest published reference](https://docs.rs/crate/redactable/latest/source/docs/reference.md)
is available in the crate's Source tab.
For upgrades, start with the [upgrade notes](docs/reference.md#upgrading).

### Built-in policies

| Policy | Use for | Example output |
|---|---|---|
| `Secret` | Credentials and protected values requiring full masking | `0` / `false` / `'*'` / `[REDACTED]` |
| `Token` | Protected tokens with a justified diagnostic suffix | `************f456` (last 4) |
| `Email` | Email addresses | `al***@example.com` |
| `CreditCard` | Card numbers | `************1234` (last 4) |
| `Pii` | Personal text with justified final characters; no content detection | `******oe` (last 2) |
| `PhoneNumber` | Phone numbers | `*******4567` (last 4) |
| `IpAddress` | IP addresses | `0.0.0.100` for typed IPv4; text keeps the last 4 characters |
| `BlockchainAddress` | Wallet addresses | `************abcdef` (last 6) |

This table describes transformations. The [audience decision](#choose-what-diagnostics-retain)
determines whether a retained fragment belongs in your output.

### Custom policies

A policy gives a name to a transformation. Define a marker type and implement
`RedactionPolicy` to reuse it across fields. Suppose support staff need the last
two characters of a confidential payment reference to distinguish customer-supplied
references. This policy expresses that partial-disclosure decision:

```rust
use redactable::{RedactionPolicy, TextPolicyKind, TextRedactionPolicy};

#[derive(Clone, Copy)]
struct PaymentReference;

impl RedactionPolicy for PaymentReference {
    type Kind = TextPolicyKind;

    fn policy() -> TextRedactionPolicy {
        TextRedactionPolicy::keep_last(2)
    }
}
```

For short-input behavior and policy restrictions, see
[Precedence and edge cases](docs/reference.md#precedence-and-edge-cases).

Defining a policy chooses a transformation. It does not declare a custom value
safe for formatting or logging. For a custom or foreign value, use the
[foreign-type wrapper route](#foreign-types). For a bare custom leaf in a
template, use the [custom policy formatting contract](docs/reference.md#custom-policy-formatting).
A reviewed local formatter without `#[sensitive(Policy)]` implements
[`DeclaredFormatting`](docs/reference.md#manual-formatters) with
`RedactableWithFormatter`.

Documentation changes follow the [contributing notes](CONTRIBUTING.md).

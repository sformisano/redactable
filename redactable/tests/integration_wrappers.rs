mod sensitive_value {

    mod construction {
        use redactable::{Secret, SensitiveValue};

        #[test]
        fn creates_from_value() {
            let sensitive = SensitiveValue::<String, Secret>::from("password".to_string());
            assert_eq!(sensitive.expose(), "password");
        }
    }

    mod access {
        use redactable::{Secret, SensitiveValue, Token};

        #[test]
        fn exposes_inner_value() {
            let sensitive = SensitiveValue::<String, Token>::from("tok_abc123".to_string());
            assert_eq!(sensitive.expose().len(), 10);
            assert!(sensitive.expose().starts_with("tok_"));
        }

        #[test]
        fn exposes_mutable_inner_value() {
            let mut sensitive = SensitiveValue::<String, Secret>::from("password".to_string());
            sensitive.expose_mut().push_str("123");
            assert_eq!(sensitive.expose(), "password123");
        }
    }

    mod formatting {
        use redactable::{Redactable, Secret, SensitiveValue, Token};

        #[test]
        fn shows_redacted_in_debug() {
            let sensitive = SensitiveValue::<String, Secret>::from("hunter2".to_string());
            let debug = format!("{:?}", sensitive);
            assert!(debug.contains("[REDACTED]"));
            assert!(!debug.contains("hunter2"));
        }

        #[test]
        fn returns_redacted_string() {
            let sensitive = SensitiveValue::<String, Token>::from("sk_live_abc123def".to_string());
            assert_eq!(sensitive.redacted(), "*************3def");
        }

        #[test]
        fn converts_to_the_sink_value() {
            let sensitive = SensitiveValue::<String, Secret>::from("secret".to_string());
            assert_eq!(sensitive.to_redacted().text(), "[REDACTED]");
        }

        #[test]
        fn direct_json_serialization_remains_raw() {
            let sensitive = SensitiveValue::<String, Secret>::from("secret".to_string());
            let json = serde_json::to_value(&sensitive).expect("serialize sensitive wrapper");

            assert_eq!(json, serde_json::json!("secret"));
            assert_eq!(sensitive.to_redacted().text(), "[REDACTED]");
        }
    }

    #[test]
    fn nested_policy_does_not_change_storage() {
        use redactable::{Redactable, Secret, SensitiveValue};
        let mut items = Vec::from([SensitiveValue::<String, Secret>::from("key".to_owned())]);
        assert_eq!(
            items.to_redacted().json(),
            serde_json::json!(["[REDACTED]"])
        );
        assert_eq!(serde_json::to_string(&items).unwrap(), r#"["key"]"#);
        assert_eq!(items.pop().unwrap().into_inner(), "key");
    }
}

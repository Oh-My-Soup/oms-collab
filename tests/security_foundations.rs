//! Feature-independent security tests covering SSRF IPv4/IPv6 bypass defenses,
//! brokered pinning guards, `oms-redaction-kernel` streaming equivalence, and diagnostic scrubbing.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use async_trait::async_trait;
use oms_collab::{
    BrokerFencingEpochs, CollabError, DnsResolver, MAX_CHUNKED_SECRET_SPAN_BYTES,
    MAX_REDACTION_RULES, PayloadRedactor, PinnedHttpRequest, SsrfGuard, SsrfPolicy,
    SsrfViolationKind, StaticDnsResolver, scrub_diagnostic_text, validate_ip,
};
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse};
use oms_sdk::{HttpCredentialBroker, SdkError};
use url::Url;

struct RedirectingBroker;

#[async_trait]
impl HttpCredentialBroker for RedirectingBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        panic!("unpinned execute_http must never be called");
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        _pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
            final_url: req.url,
            redirect_count: 1,
        })
    }
}

#[test]
fn ssrf_guard_blocks_all_private_metadata_cgnat_and_ipv6_translation_bypasses() {
    let strict = SsrfPolicy::strict();

    let blocked_ips: &[(&str, SsrfViolationKind)] = &[
        ("0.0.0.0", SsrfViolationKind::UnspecifiedAddress),
        ("127.0.0.1", SsrfViolationKind::LoopbackAddress),
        ("10.1.2.3", SsrfViolationKind::PrivateAddress),
        ("172.16.0.1", SsrfViolationKind::PrivateAddress),
        ("192.168.1.1", SsrfViolationKind::PrivateAddress),
        ("169.254.169.254", SsrfViolationKind::LinkLocalOrMetadata),
        ("100.64.0.1", SsrfViolationKind::CgnatAddress),
        ("100.100.100.200", SsrfViolationKind::CgnatAddress),
        ("224.0.0.1", SsrfViolationKind::MulticastAddress),
        ("240.0.0.1", SsrfViolationKind::ReservedAddress),
        ("192.0.2.1", SsrfViolationKind::ReservedAddress),
        ("::", SsrfViolationKind::UnspecifiedAddress),
        ("::1", SsrfViolationKind::LoopbackAddress),
        ("::ffff:127.0.0.1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "::ffff:169.254.169.254",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "::ffff:0:127.0.0.1",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("::127.0.0.1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "64:ff9b::169.254.169.254",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("64:ff9b:1::1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        ("2002:7f00:0001::1", SsrfViolationKind::Ipv4MappedIpv6Bypass),
        (
            "2001:0000::80ff:fffe",
            SsrfViolationKind::Ipv4MappedIpv6Bypass,
        ),
        ("fd00:ec2::254", SsrfViolationKind::PrivateAddress),
        ("fe80::1", SsrfViolationKind::LinkLocalOrMetadata),
        ("fec0::1", SsrfViolationKind::PrivateAddress),
        ("ff02::1", SsrfViolationKind::MulticastAddress),
        ("2001:db8::1", SsrfViolationKind::ReservedAddress),
    ];

    for (raw_ip, expected_kind) in blocked_ips {
        let ip: IpAddr = raw_ip.parse().unwrap();
        let err = validate_ip(ip, &strict).unwrap_err();
        assert!(
            matches!(err, CollabError::SsrfBlocked { kind, .. } if kind == *expected_kind),
            "IP `{raw_ip}` expected {expected_kind:?}, got {err:?}"
        );
    }

    // Evidence (CS-53): public global unicast IPv4 and IPv6 addresses are permitted.
    assert!(validate_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), &strict).is_ok());
    assert!(
        validate_ip(
            IpAddr::V6(
                "2606:2800:220:1:248:1893:25c8:1946"
                    .parse::<Ipv6Addr>()
                    .unwrap()
            ),
            &strict
        )
        .is_ok()
    );
}

#[tokio::test]
async fn ssrf_guard_rejects_raw_authorization_headers_fragments_and_unexpected_redirects() {
    let resolver = Arc::new(StaticDnsResolver::new().with_record(
        "api.example.test",
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    ));
    let guard = SsrfGuard::with_resolver(SsrfPolicy::strict(), resolver);

    // 1. Raw Authorization header is refused so secrets travel solely through SecretHandleId.
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert(
        "Authorization".to_owned(),
        "Bearer leaked_raw_tok".to_owned(),
    );
    let err = guard
        .execute_pinned_http(
            &RedirectingBroker,
            PinnedHttpRequest {
                method: "POST".to_owned(),
                url: Url::parse("https://api.example.test/upload").unwrap(),
                headers: bad_headers,
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                max_response_bytes: 1024,
                epochs: BrokerFencingEpochs::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CollabError::InvalidArgument(_)));

    // 2. Fragment on outbound server URL is rejected fail-closed.
    let frag_err = guard
        .execute_pinned_http(
            &RedirectingBroker,
            PinnedHttpRequest {
                method: "GET".to_owned(),
                url: Url::parse("https://api.example.test/s/id#secretkey").unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                max_response_bytes: 1024,
                epochs: BrokerFencingEpochs::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        frag_err,
        CollabError::SsrfBlocked {
            kind: SsrfViolationKind::UnexpectedFragment,
            ..
        }
    ));

    // 3. Unexpected redirect_count > 0 under RedirectPolicy::DenyAll fails closed.
    let redir_err = guard
        .execute_pinned_http(
            &RedirectingBroker,
            PinnedHttpRequest {
                method: "GET".to_owned(),
                url: Url::parse("https://api.example.test/ok").unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                max_response_bytes: 1024,
                epochs: BrokerFencingEpochs::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(redir_err, CollabError::TransportDenied(_)));
}

#[test]
fn payload_redactor_preserves_streaming_kernel_equivalence_and_scrubs_diagnostics() {
    let secret = "my_explicit_secret_0123456789";
    let mut redactor = PayloadRedactor::with_secrets(["short", secret]).unwrap();
    // Secrets < 8 bytes are ignored per CS-55 so ordinary text is never garbled.
    assert_eq!(redactor.explicit_rule_count(), 1);
    assert_eq!(
        redactor
            .redact_str("short text stays intact")
            .unwrap()
            .value,
        "short text stays intact"
    );

    // Streaming VerifiedMultiLiteralRedactor across single-byte chunks matches whole-input redaction.
    let input = format!("prefix {secret} middle {secret} suffix");
    let whole = redactor.redact_str(&input).unwrap().value;
    let mut stream = redactor.streaming_redactor().unwrap();
    let mut streamed = Vec::new();
    for byte in input.as_bytes() {
        streamed.extend_from_slice(&stream.push_chunk(&[*byte]));
    }
    streamed.extend_from_slice(&stream.finish());
    assert_eq!(String::from_utf8(streamed).unwrap(), whole);
    assert!(!whole.contains(secret));

    // Exceeding MAX_REDACTION_RULES fails closed.
    for idx in 1..MAX_REDACTION_RULES {
        redactor
            .register_secret(format!("secret_rule_{idx:08}").as_bytes())
            .unwrap();
    }
    assert!(matches!(
        redactor.register_secret(b"one_too_many_secret_rule"),
        Err(CollabError::CapacityExceeded(_))
    ));

    // Diagnostic scrubbing removes URL fragments, Bearer tokens, and known prefixes safely.
    let raw_diag = "failed https://share.example.test/abc1234567#SecretFragKey0123456789 with Bearer tok_9876543210 and ghp_0123456789abcdef";
    let scrubbed = scrub_diagnostic_text(raw_diag);
    assert!(!scrubbed.contains("SecretFragKey0123456789"));
    assert!(!scrubbed.contains("tok_9876543210"));
    assert!(!scrubbed.contains("ghp_0123456789abcdef"));
    assert!(scrubbed.contains("#[REDACTED]"));
    assert!(scrubbed.contains("Bearer [REDACTED]"));

    // Multi-byte UTF-8 diagnostic text truncates cleanly without panicking.
    let utf8_diag = "🔥".repeat(250);
    let truncated = scrub_diagnostic_text(&utf8_diag);
    assert!(truncated.len() <= 512);
}

#[test]
fn payload_redactor_scrubs_past_256_rules_chunks_oversized_pem_and_fails_closed_on_overflow() {
    // 1. Registering all 256 explicit rules must NEVER disable built-in secret detection.
    let mut full_explicit = PayloadRedactor::new();
    for idx in 0..MAX_REDACTION_RULES {
        full_explicit
            .register_secret(format!("explicit_secret_entry_{idx:04}").as_bytes())
            .unwrap();
    }
    assert_eq!(full_explicit.explicit_rule_count(), MAX_REDACTION_RULES);
    let mixed =
        "explicit_secret_entry_0007 sk-proj-0123456789abcdefghij ghp_0123456789abcdef012345";
    let mixed_out = full_explicit.redact_str(mixed).unwrap();
    assert!(mixed_out.redacted);
    assert!(!mixed_out.value.contains("explicit_secret_entry_0007"));
    assert!(!mixed_out.value.contains("sk-proj-"));
    assert!(!mixed_out.value.contains("ghp_"));

    // 2. More than 256 distinct Bearer tokens earlier in a payload must NOT starve later detectors.
    let redactor = PayloadRedactor::new();
    let mut crowded = String::new();
    for idx in 0..300 {
        writeln!(crowded, "Authorization: Bearer tok_unique_value_{idx:04}").unwrap();
    }
    crowded.push_str("tail sk-ant-99887766554433221100 ghp_abcdef0123456789abcd AKIAIOSFODNN7EXAMPLE https://s.example/id#FragSecretKey01234567890123\n");
    let crowded_out = redactor.redact_str(&crowded).unwrap();
    assert!(crowded_out.redacted);
    assert!(!crowded_out.value.contains("tok_unique_value_0000"));
    assert!(!crowded_out.value.contains("tok_unique_value_0299"));
    assert!(!crowded_out.value.contains("sk-ant-"));
    assert!(!crowded_out.value.contains("ghp_"));
    assert!(!crowded_out.value.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!crowded_out.value.contains("FragSecretKey01234567890123"));

    // 3. Oversized PEM private key (> 4096 bytes, e.g. 8192-bit RSA) is completely scrubbed via chunks.
    let big_pem_body = "MIIEpAIBAAKCAQEA".repeat(400); // 6,400 bytes > 4,096
    let big_pem = format!(
        "prefix\n-----BEGIN RSA PRIVATE KEY-----\n{big_pem_body}\n-----END RSA PRIVATE KEY-----\nsuffix"
    );
    let pem_out = redactor.redact_str(&big_pem).unwrap();
    assert!(pem_out.redacted);
    assert!(!pem_out.value.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!pem_out.value.contains("END RSA PRIVATE KEY"));
    assert!(!pem_out.value.contains("MIIEpAIBAAKCAQEA"));
    assert!(pem_out.value.contains("prefix"));
    assert!(pem_out.value.contains("suffix"));

    // 4. Secret span exceeding MAX_CHUNKED_SECRET_SPAN_BYTES (64 KiB) fails closed rather than leaking.
    let giant_pem_body = "A".repeat(MAX_CHUNKED_SECRET_SPAN_BYTES + 256);
    let giant_pem =
        format!("-----BEGIN PRIVATE KEY-----\n{giant_pem_body}\n-----END PRIVATE KEY-----");
    assert!(matches!(
        redactor.redact_str(&giant_pem),
        Err(CollabError::RedactionFailed(_))
    ));
}

#[test]
fn payload_redactor_and_diagnostics_scrub_multi_whitespace_bearer_basic_and_jwts() {
    let redactor = PayloadRedactor::new();
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Im9tcyJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let payload = format!(
        "h1: Bearer  double_space_tok_1234\nh2: Bearer\ttab_secret_tok_5678\nh3: Basic  \tdXNlcjpwYXNzMTIzNDU2\njwt: {jwt}"
    );

    let scrubbed = redactor.redact_str(&payload).unwrap();
    assert!(scrubbed.redacted);
    assert!(!scrubbed.value.contains("double_space_tok_1234"));
    assert!(!scrubbed.value.contains("tab_secret_tok_5678"));
    assert!(!scrubbed.value.contains("dXNlcjpwYXNzMTIzNDU2"));
    assert!(!scrubbed.value.contains("eyJhbGciOi"));
    assert!(
        !scrubbed
            .value
            .contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    );

    let diag = scrub_diagnostic_text(&payload);
    assert!(!diag.contains("double_space_tok_1234"));
    assert!(!diag.contains("tab_secret_tok_5678"));
    assert!(!diag.contains("dXNlcjpwYXNzMTIzNDU2"));
    assert!(!diag.contains("eyJhbGciOi"));
}

#[derive(Debug)]
struct WrongPortResolver;

#[async_trait]
impl DnsResolver for WrongPortResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, CollabError> {
        Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            8080,
        )])
    }
}

#[tokio::test]
async fn ssrf_guard_rejects_mismatched_dns_ports_and_blocks_non_localhost_loopback_rebinding() {
    // 1. Mismatched port returned by DNS resolver fails closed.
    let bad_port_guard =
        SsrfGuard::with_resolver(SsrfPolicy::strict(), Arc::new(WrongPortResolver));
    let url = Url::parse("https://api.example.test/v1").unwrap();
    assert!(matches!(
        bad_port_guard.validate_and_resolve(&url).await,
        Err(CollabError::SsrfBlocked {
            kind: SsrfViolationKind::InvalidAuthority,
            ..
        })
    ));

    // 2. Even with `with_loopback_allowed_for_tests(true)`, non-localhost domains resolving to
    //    loopback are blocked while direct `localhost` / `127.0.0.1` remain allowed (CS-53).
    let resolver = Arc::new(
        StaticDnsResolver::new()
            .with_record("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            .with_record(
                "evil-rebind.example.test",
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .with_record(
                "evil-v6.example.test",
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            ),
    );
    let dev_policy = SsrfPolicy::strict().with_loopback_allowed_for_tests(true);
    let dev_guard = SsrfGuard::with_resolver(dev_policy, resolver);

    // Direct localhost and 127.0.0.1 succeed under the test opt-in.
    assert!(
        dev_guard
            .validate_and_resolve(&Url::parse("https://localhost:8443/health").unwrap())
            .await
            .is_ok()
    );
    assert!(
        dev_guard
            .validate_and_resolve(&Url::parse("https://127.0.0.1:8443/health").unwrap())
            .await
            .is_ok()
    );

    // Non-localhost domains resolving to IPv4 or IPv6 loopback fail closed!
    assert!(matches!(
        dev_guard
            .validate_and_resolve(&Url::parse("https://evil-rebind.example.test/").unwrap())
            .await,
        Err(CollabError::SsrfBlocked {
            kind: SsrfViolationKind::LoopbackAddress,
            ..
        })
    ));
    assert!(matches!(
        dev_guard
            .validate_and_resolve(&Url::parse("https://evil-v6.example.test/").unwrap())
            .await,
        Err(CollabError::SsrfBlocked {
            kind: SsrfViolationKind::LoopbackAddress,
            ..
        })
    ));
}

#[test]
fn url_userinfo_and_fragments_redact_without_losing_safe_ipv6_url_components() {
    let raw = "request https://alice:password123@[2606:2800:220:1::1]:8443/path?q=safe#FragmentSecret0123456789 failed";
    let redacted = PayloadRedactor::new().redact_str(raw).unwrap();
    assert!(redacted.redacted);
    assert!(!redacted.value.contains("alice:password123"));
    assert!(!redacted.value.contains("FragmentSecret0123456789"));
    assert!(
        redacted
            .value
            .contains("https://[REDACTED]@[2606:2800:220:1::1]:8443/path?q=safe#[REDACTED]")
    );

    let diagnostic = scrub_diagnostic_text(raw);
    assert!(!diagnostic.contains("alice:password123"));
    assert!(!diagnostic.contains("FragmentSecret0123456789"));
    assert!(
        diagnostic.contains("https://[REDACTED]@[2606:2800:220:1::1]:8443/path?q=safe#[REDACTED]")
    );
    let displayed = CollabError::transport_denied(raw).to_string();
    assert!(!displayed.contains("alice:password123"));
    assert!(!displayed.contains("FragmentSecret0123456789"));
}

#[test]
fn serialized_json_url_fragment_redaction_preserves_quote_and_backslash_escapes() {
    let value = serde_json::json!({
        "quoted": "see \"https://docs.example/#install-guide\" now",
        "backslashes": "see \"https://docs.example/#secret\\\\tail\" now",
    });
    let encoded = serde_json::to_vec(&value).unwrap();
    let output = PayloadRedactor::new().redact_bytes(&encoded).unwrap();
    assert!(output.redacted);
    let decoded: serde_json::Value = serde_json::from_slice(&output.value).unwrap();
    assert_eq!(
        decoded["quoted"],
        "see \"https://docs.example/#[REDACTED]\" now"
    );
    assert_eq!(
        decoded["backslashes"],
        "see \"https://docs.example/#[REDACTED]\" now"
    );
}

#[test]
fn oversized_pem_chunk_rules_are_reserved_atomically_at_rule_capacity() {
    let mut input = String::new();
    for idx in 0..(MAX_REDACTION_RULES - 1) {
        writeln!(
            input,
            "-----BEGIN PRIVATE KEY-----\nsmall-key-{idx:04}-unique\n-----END PRIVATE KEY-----"
        )
        .unwrap();
    }
    let large_body = format!("large-start-{}-large-end", "Q".repeat(5_000));
    write!(
        input,
        "-----BEGIN RSA PRIVATE KEY-----\n{large_body}\n-----END RSA PRIVATE KEY-----"
    )
    .unwrap();

    let output = PayloadRedactor::new().redact_str(&input).unwrap();
    assert!(output.redacted);
    assert!(!output.value.contains("BEGIN PRIVATE KEY"));
    assert!(!output.value.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!output.value.contains("large-start-"));
    assert!(!output.value.contains("-large-end"));
}

#[test]
fn url_path_and_query_scan_known_tokens_without_weakening_structural_redaction() {
    let path_token = "ghp_0123456789abcdef012345";
    let query_token = "sk-proj-0123456789abcdefghij";
    let raw = format!(
        "https://alice:password123@example.test/prefix{path_token}?namesuffix{query_token}#FragmentSecret0123456789"
    );
    let output = PayloadRedactor::new().redact_str(&raw).unwrap();
    assert!(output.redacted);
    assert!(!output.value.contains(path_token));
    assert!(!output.value.contains(query_token));
    assert!(!output.value.contains("alice:password123"));
    assert!(!output.value.contains("FragmentSecret0123456789"));
    assert!(
        output
            .value
            .starts_with("https://[REDACTED]@example.test/prefix")
    );
    assert!(output.value.ends_with("#[REDACTED]"));
    let diagnostic = scrub_diagnostic_text(&raw);
    assert!(!diagnostic.contains(path_token));
    assert!(!diagnostic.contains(query_token));
}

#[test]
fn percent_encoded_url_tokens_redact_with_raw_span_mapping_in_payloads_and_diagnostics() {
    let encoded = "https://example.test/api/%67%68%70%5f0123456789abcdef012345?q=%73%6b%2d%70%72%6f%6a%2d0123456789abcdefghij";
    let payload = PayloadRedactor::new().redact_str(encoded).unwrap();
    assert!(payload.redacted);
    assert!(!payload.value.contains("%67%68%70"));
    assert!(!payload.value.contains("%73%6b%2d"));
    assert!(payload.value.starts_with("https://example.test/api/"));
    let diagnostic = scrub_diagnostic_text(encoded);
    assert!(!diagnostic.contains("%67%68%70"));
    assert!(!diagnostic.contains("%73%6b%2d"));
    assert!(diagnostic.starts_with("https://example.test/api/"));
}

#[test]
fn overlapping_explicit_secrets_are_replaced_as_one_merged_interval() {
    let redactor = PayloadRedactor::with_secrets(["abcdefgh", "cdefghij"]).unwrap();
    let output = redactor.redact_str("xxabcdefghijyy").unwrap();
    assert_eq!(output.value, "xx[REDACTED]yy");
}

#[test]
fn dense_overlapping_explicit_matches_use_bounded_linear_storage() {
    let secrets: Vec<String> = (8..=64).map(|len| "A".repeat(len)).collect();
    let redactor = PayloadRedactor::with_secrets(secrets.iter().map(String::as_bytes)).unwrap();
    let output = redactor.redact_str(&"A".repeat(64 * 1024)).unwrap();
    assert_eq!(output.value, "[REDACTED]");
}

#[test]
fn structured_redaction_rejects_object_key_collisions() {
    let redactor = PayloadRedactor::with_secrets(["secret-alpha", "secret-beta"]).unwrap();
    let value = serde_json::json!({
        "secret-alpha": 1,
        "secret-beta": 2,
    });
    assert!(matches!(
        redactor.redact_json_value(&value),
        Err(CollabError::RedactionFailed(_))
    ));
}

#[test]
fn shared_pem_chunks_fail_atomically_when_the_complete_second_span_cannot_fit() {
    let mut input = String::new();
    for idx in 0..(MAX_REDACTION_RULES - 2) {
        writeln!(
            input,
            "-----BEGIN PRIVATE KEY-----\nsmall-shared-capacity-{idx:04}\n-----END PRIVATE KEY-----"
        )
        .unwrap();
    }
    let common = "Q".repeat(4_500);
    writeln!(
        input,
        "-----BEGIN RSA PRIVATE KEY-----\n{common}tail-one\n-----END RSA PRIVATE KEY-----"
    )
    .unwrap();
    writeln!(
        input,
        "-----BEGIN RSA PRIVATE KEY-----\n{common}tail-two\n-----END RSA PRIVATE KEY-----"
    )
    .unwrap();
    assert!(matches!(
        PayloadRedactor::new().redact_str(&input),
        Err(CollabError::RedactionFailed(_))
    ));
}

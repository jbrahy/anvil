//! The Cloudflare and Route53 providers against loopback fakes of their APIs.

mod common;

use anvil_acme::ProviderKind;
use anvil_acme::dns::cloudflare::Cloudflare;
use anvil_acme::dns::credentials::{self, CredentialsError};
use anvil_acme::dns::route53::Route53;
use anvil_acme::dns::{DnsError, DnsProvider, sigv4};
use common::fakeapis::{FakeCloudflare, FakeRoute53};
use common::fakedns::FakeDns;
use std::os::unix::fs::PermissionsExt;
use time::macros::datetime;
use url::Url;
use zeroize::Zeroizing;

const TOKEN: &str = "cf-token-0123456789abcdef";
const KEY_ID: &str = "AKIAFAKEKEYID0001";
const SECRET: &str = "r53/secret+0123456789ABCDEFGHIJKLMNOPQRSTUV";

fn cloudflare(api: &FakeCloudflare, token: &str) -> Cloudflare {
    Cloudflare::new(
        Zeroizing::new(token.to_string()),
        Url::parse(&api.endpoint()).unwrap(),
    )
}

fn route53(api: &FakeRoute53, secret: &str) -> Route53 {
    Route53::new(
        KEY_ID.to_string(),
        Zeroizing::new(secret.to_string()),
        Url::parse(&api.endpoint()).unwrap(),
    )
}

/// Regression caught: the canonical request, string to sign or key derivation differs from
/// AWS's, so every Route53 request is refused. The vector is AWS's own, independent of the
/// fake's recomputation.
#[test]
fn sigv4_matches_aws_test_vector() {
    let headers = sigv4::sign(
        "GET",
        &Url::parse("http://example.amazonaws.com/").unwrap(),
        &http::HeaderMap::new(),
        b"",
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        "service",
        datetime!(2015-08-30 12:36:00 UTC),
    );
    assert_eq!(
        headers["authorization"],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(headers["x-amz-date"], "20150830T123600Z");
}

#[tokio::test]
async fn cloudflare_add_remove_roundtrip() {
    let dns = FakeDns::start().await;
    let api = FakeCloudflare::start(&dns, TOKEN).await;
    let cf = cloudflare(&api, TOKEN);
    let name = "_acme-challenge.example.com";
    cf.add_txt("example.com", name, "value-one").await.unwrap();
    cf.add_txt("example.com", name, "value-two").await.unwrap();
    assert_eq!(dns.txt_values(name), ["value-one", "value-two"]);
    cf.remove_txt("example.com", name, "value-one")
        .await
        .unwrap();
    assert_eq!(
        dns.txt_values(name),
        ["value-two"],
        "only the value asked for goes"
    );
    // Removing a value that is not there is not an error.
    cf.remove_txt("example.com", name, "value-one")
        .await
        .unwrap();
    cf.remove_txt("example.com", name, "value-two")
        .await
        .unwrap();
    assert!(dns.txt_values(name).is_empty());
    assert!(api.records().is_empty());
}

#[tokio::test]
async fn cloudflare_finds_quoted_content() {
    let dns = FakeDns::start().await;
    let api = FakeCloudflare::start(&dns, TOKEN).await;
    api.set_quote_content(true);
    let cf = cloudflare(&api, TOKEN);
    let name = "_acme-challenge.example.com";
    cf.add_txt("example.com", name, "v1").await.unwrap();
    cf.remove_txt("example.com", name, "v1").await.unwrap();
    assert!(api.records().is_empty());
}

#[tokio::test]
async fn cloudflare_refusal_carries_status_and_code_only() {
    let dns = FakeDns::start().await;
    let api = FakeCloudflare::start(&dns, TOKEN).await;
    let cf = cloudflare(&api, "a-wrong-token");
    let err = cf
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DnsError::Provider {
            provider: ProviderKind::Cloudflare,
            status: Some(403),
            code: Some("10000".into()),
        }
    );
    assert!(dns.txt_values("_acme-challenge.example.com").is_empty());
}

#[tokio::test]
async fn route53_merge_keeps_other_values() {
    let dns = FakeDns::start().await;
    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    api.add_zone("example.com", false);
    let name = "_acme-challenge.example.com";
    api.seed_txt(&dns, name, "someone-elses");
    let r53 = route53(&api, SECRET);
    r53.add_txt("example.com", name, "ours").await.unwrap();
    assert_eq!(api.values(name), ["someone-elses", "ours"]);
    assert_eq!(dns.txt_values(name), ["someone-elses", "ours"]);
    // A second value of ours beside the first (apex plus wildcard).
    r53.add_txt("example.com", name, "ours-too").await.unwrap();
    assert_eq!(api.values(name), ["someone-elses", "ours", "ours-too"]);
    r53.remove_txt("example.com", name, "ours").await.unwrap();
    r53.remove_txt("example.com", name, "ours-too")
        .await
        .unwrap();
    assert_eq!(
        api.values(name),
        ["someone-elses"],
        "the other value survives both removals"
    );
    assert_eq!(dns.txt_values(name), ["someone-elses"]);
}

#[tokio::test]
async fn route53_last_value_deletes_set() {
    let dns = FakeDns::start().await;
    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    api.add_zone("example.com", false);
    let name = "_acme-challenge.example.com";
    let r53 = route53(&api, SECRET);
    r53.add_txt("example.com", name, "only").await.unwrap();
    assert_eq!(api.values(name), ["only"]);
    r53.remove_txt("example.com", name, "only").await.unwrap();
    assert!(api.values(name).is_empty(), "the set is gone");
    assert!(dns.txt_values(name).is_empty());
    // Nothing there now: removing is a no-op, and adding again works.
    r53.remove_txt("example.com", name, "only").await.unwrap();
    r53.add_txt("example.com", name, "again").await.unwrap();
    assert_eq!(api.values(name), ["again"]);
}

/// Regression caught: a private zone of the same name is chosen, so the record is written
/// where the internet never sees it.
#[tokio::test]
async fn route53_skips_private_zone() {
    let dns = FakeDns::start().await;
    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    let private = api.add_zone("example.com", true);
    let public = api.add_zone("example.com", false);
    let r53 = route53(&api, SECRET);
    r53.add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap();
    let writes: Vec<_> = api
        .requests()
        .into_iter()
        .filter(|r| r.starts_with("POST"))
        .collect();
    assert_eq!(
        writes,
        [format!("POST /2013-04-01/hostedzone/{public}/rrset")]
    );
    assert!(!api.requests().iter().any(|r| r.contains(&private)));
}

/// Regression caught: the read-merge-write is not serialized per name, so two orders adding
/// at once overwrite each other and one challenge value is lost.
#[tokio::test]
async fn route53_concurrent_adds_keep_every_value() {
    let dns = FakeDns::start().await;
    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    api.add_zone("example.com", false);
    let r53 = std::sync::Arc::new(route53(&api, SECRET));
    let name = "_acme-challenge.example.com";
    let mut tasks = Vec::new();
    for i in 0..8 {
        let r53 = r53.clone();
        tasks.push(tokio::spawn(async move {
            r53.add_txt("example.com", name, &format!("v{i}"))
                .await
                .unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let mut values = api.values(name);
    values.sort();
    assert_eq!(values, (0..8).map(|i| format!("v{i}")).collect::<Vec<_>>());
}

/// Regression caught: the signature is computed with the wrong secret, scope or body, so the
/// provider refuses every request. The fake recomputes the signature, and checks credential
/// scope and signed headers.
#[tokio::test]
async fn route53_wrong_secret_is_refused() {
    let dns = FakeDns::start().await;
    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    api.add_zone("example.com", false);
    let r53 = route53(&api, "not-the-secret");
    let err = r53
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DnsError::Provider {
            provider: ProviderKind::Route53,
            status: Some(403),
            code: Some("SignatureDoesNotMatch".into()),
        }
    );
}

/// Regression caught: an error includes the provider's response body, which a real provider
/// may build from the request's headers; the token, the access key, the secret or the
/// signature then reaches a log through `Display` or `Debug`.
#[tokio::test]
async fn cloudflare_route53_secrets_not_in_errors() {
    let dns = FakeDns::start().await;
    let cf_api = FakeCloudflare::start(&dns, TOKEN).await;
    cf_api.set_echo_auth(true);
    let r53_api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    r53_api.set_echo_auth(true);
    r53_api.add_zone("example.com", false);

    let cf = cloudflare(&cf_api, "a-wrong-token-that-gets-echoed");
    let r53 = route53(&r53_api, "a-wrong-secret-not-echoed");
    let cf_err = cf
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    let r53_err = r53
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    assert!(matches!(
        cf_err,
        DnsError::Provider {
            status: Some(403),
            ..
        }
    ));
    assert!(matches!(
        r53_err,
        DnsError::Provider {
            status: Some(403),
            ..
        }
    ));

    for text in [
        format!("{cf_err}"),
        format!("{cf_err:?}"),
        format!("{r53_err}"),
        format!("{r53_err:?}"),
        format!("{cf:?}"),
        format!("{r53:?}"),
    ] {
        for secret in [
            "a-wrong-token",
            "Bearer",
            "wrong-secret",
            KEY_ID,
            SECRET,
            TOKEN,
            "Signature=",
            "SignedHeaders",
            "AWS4-HMAC",
            "Authorization",
            "Credential",
        ] {
            assert!(!text.contains(secret), "{secret:?} leaked into {text:?}");
        }
    }
}

/// Regression caught: the API's error body is copied into the error whole, or its code is
/// kept when it is free text.
#[tokio::test]
async fn error_code_is_kept_only_when_short_identifier() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = c.read(&mut b).await;
                let body = r#"{"success":false,"errors":[{"code":"Bearer abc def, hunter2","message":"x"}]}"#;
                let rsp = format!(
                    "HTTP/1.1 400 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(rsp.as_bytes()).await;
            });
        }
    });
    let cf = Cloudflare::new(
        Zeroizing::new(TOKEN.to_string()),
        Url::parse(&format!("http://127.0.0.1:{port}/client/v4")).unwrap(),
    );
    let err = cf
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DnsError::Provider {
            provider: ProviderKind::Cloudflare,
            status: Some(400),
            code: None,
        }
    );
}

/// Regression caught: plain http is allowed to a host that is not loopback, so a token would
/// cross the network in the clear. 0.0.0.0 is not a loopback host, but connecting to it reaches
/// this listener, so a connection means the check is gone.
#[tokio::test]
async fn plain_http_only_to_loopback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cf = Cloudflare::new(
        Zeroizing::new(TOKEN.to_string()),
        Url::parse(&format!("http://0.0.0.0:{port}/client/v4")).unwrap(),
    );
    let err = cf
        .add_txt("example.com", "_acme-challenge.example.com", "v")
        .await
        .unwrap_err();
    assert!(
        matches!(err, DnsError::Provider { status: None, .. }),
        "{err:?}"
    );
    let accepted = tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept());
    assert!(accepted.await.is_err(), "a connection was made");
}

/// Two more of AWS's published vectors, for what get-vanilla does not exercise: signed headers
/// beyond host and date (sorted by name), a body hash, and sorted query parameters.
#[test]
fn sigv4_matches_more_aws_vectors() {
    let sign = |method: &str, url: &str, headers: &http::HeaderMap, body: &[u8]| {
        sigv4::sign(
            method,
            &Url::parse(url).unwrap(),
            headers,
            body,
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "service",
            datetime!(2015-08-30 12:36:00 UTC),
        )
    };
    let mut form = http::HeaderMap::new();
    form.insert(
        "content-type",
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    let got = sign(
        "POST",
        "http://example.amazonaws.com/",
        &form,
        b"Param1=value1",
    );
    assert_eq!(
        got["authorization"],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=content-type;host;x-amz-date, \
         Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
    );
    let got = sign(
        "GET",
        "http://example.amazonaws.com/?Param2=value2&Param1=value1",
        &http::HeaderMap::new(),
        b"",
    );
    assert_eq!(
        got["authorization"],
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
    );
}

/// Regression caught: a credentials file readable by group or others is accepted, or a
/// symlink to such a file is judged by the link's own mode.
#[test]
fn credentials_file_must_be_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "  abc123\n").unwrap();
    let set = |p: &std::path::Path, mode| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };

    set(&file, 0o600);
    assert_eq!(&*credentials::read_owner_only(&file).unwrap(), "  abc123\n");
    for mode in [0o640, 0o604, 0o660, 0o644, 0o666, 0o601] {
        set(&file, mode);
        let err = credentials::read_owner_only(&file).unwrap_err();
        assert!(
            matches!(err, CredentialsError::Permissions { .. }),
            "{mode:o}: {err}"
        );
        assert!(!err.to_string().contains("abc123"));
    }
    set(&file, 0o400);
    credentials::read_owner_only(&file).unwrap();

    // A symlink is judged by its target, however it is itself permissioned.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    credentials::read_owner_only(&link).unwrap();
    set(&file, 0o644);
    assert!(matches!(
        credentials::read_owner_only(&link),
        Err(CredentialsError::Permissions { .. })
    ));
    assert!(matches!(
        credentials::read_owner_only(&dir.path().join("missing")),
        Err(CredentialsError::Io { .. })
    ));
}

#[test]
fn credentials_formats() {
    let p = std::path::Path::new("creds");
    assert_eq!(&*credentials::parse_token("  tok \n", p).unwrap(), "tok");
    assert!(credentials::parse_token("\n", p).is_err());
    assert!(credentials::parse_token("two words", p).is_err());

    let (id, secret) =
        credentials::parse_access_keys("access_key_id   AKIA1\nsecret_access_key\tsek/ret+1\n", p)
            .unwrap();
    assert_eq!((id.as_str(), secret.as_str()), ("AKIA1", "sek/ret+1"));
    for bad in [
        "access_key_id AKIA1\n",
        "secret_access_key s\n",
        "access_key_id A\nsecret_access_key s\nregion us-east-1\n",
        "access_key_id A\naccess_key_id B\nsecret_access_key s\n",
        "access_key_id A\nsecret_access_key\n",
        "access_key_id A extra\nsecret_access_key s\n",
        "",
    ] {
        let err = credentials::parse_access_keys(bad, p).unwrap_err();
        assert!(!err.to_string().contains("sek"), "{err}");
        assert!(matches!(err, CredentialsError::Format { .. }), "{bad:?}");
    }
}

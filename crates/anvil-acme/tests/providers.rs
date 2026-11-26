//! The Cloudflare and Route53 providers against loopback fakes of their APIs.

mod common;

use anvil_acme::ProviderKind;
use anvil_acme::dns::cloudflare::Cloudflare;
use anvil_acme::dns::credentials::{self, CredentialsError};
use anvil_acme::dns::oci::Oci;
use anvil_acme::dns::route53::Route53;
use anvil_acme::dns::{DnsError, DnsProvider, oci_sign, sigv4};
use common::fakeapis::{FakeCloudflare, FakeOci, FakeRoute53, OCI_TENANCY};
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

// ---- OCI ----

fn oci(api: &FakeOci, compartment: Option<&str>) -> Oci {
    Oci::new(
        api.metadata(),
        Some(api.auth()),
        Some(api.dns()),
        compartment.map(str::to_string),
    )
}

/// OCI's request-signing documentation (Content/API/Concepts/signingrequests.htm, fetched
/// 2026-11-25) publishes the GET example's exact signing string but no signature value (its
/// headers show `signature="<your_signature>"`), and its sample key is RSA-1024, which
/// aws-lc-rs will not load for signing. So this checks the exact published signing string and
/// the exact header shape, and verifies the signature with the public key.
///
/// Regression caught: the signing string differs from OCI's (header order, lowercase method,
/// the query left off the request target or re-encoded, a port added to the host), so OCI
/// refuses every request.
#[test]
fn oci_signature_matches_published_example() {
    use aws_lc_rs::signature::{self, KeyPair as _};
    use base64::Engine;
    let url = Url::parse(
        "https://iaas.us-phoenix-1.oraclecloud.com/20160918/instances\
         ?availabilityDomain=Pjwf%3A%20PHX-AD-1\
         &compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa\
         &displayName=TeamXInstances\
         &volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q",
    )
    .unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert("date", "Thu, 05 Jan 2014 21:31:40 GMT".parse().unwrap());
    let published = "date: Thu, 05 Jan 2014 21:31:40 GMT\n\
        (request-target): get /20160918/instances?availabilityDomain=Pjwf%3A%20PHX-AD-1\
        &compartmentId=ocid1.compartment.oc1..aaaaaaaam3we6vgnherjq5q2idnccdflvjsnog7mlr6rtdb25gilchfeyjxa\
        &displayName=TeamXInstances\
        &volumeId=ocid1.volume.oc1.phx.abyhqljrgvttnlx73nmrwfaux7kcvzfs3s66izvxf2h4lgvyndsdsnoiwr5q\n\
        host: iaas.us-phoenix-1.oraclecloud.com";
    assert_eq!(
        oci_sign::signing_string("GET", &url, &headers, b""),
        published
    );

    let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let key_id = "ocid1.tenancy.oc1..<unique_ID>/ocid1.user.oc1..<unique_ID>/<key_fingerprint>";
    let out = oci_sign::sign("GET", &url, &headers, b"", key_id, &key);
    let auth = out["authorization"].to_str().unwrap();
    assert!(out["authorization"].is_sensitive());
    let prefix = format!(
        "Signature version=\"1\",keyId=\"{key_id}\",algorithm=\"rsa-sha256\",\
         headers=\"date (request-target) host\",signature=\""
    );
    let sig = auth
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_else(|| panic!("unexpected header {auth}"));
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig)
        .unwrap();
    signature::UnparsedPublicKey::new(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        key.public_key().as_ref(),
    )
    .verify(published.as_bytes(), &sig)
    .unwrap();
    assert_eq!(out["date"], "Thu, 05 Jan 2014 21:31:40 GMT");
    assert_eq!(out["host"], "iaas.us-phoenix-1.oraclecloud.com");

    // The POST example: the body headers follow host, in the documented order.
    let post =
        Url::parse("https://iaas.us-phoenix-1.oraclecloud.com/20160918/volumeAttachments").unwrap();
    let body = br#"{"compartmentId":"x"}"#;
    let string = oci_sign::signing_string("POST", &post, &headers, body);
    let names: Vec<&str> = string
        .lines()
        .map(|l| l.split_once(": ").unwrap().0)
        .collect();
    assert_eq!(
        names,
        [
            "date",
            "(request-target)",
            "host",
            "content-length",
            "content-type",
            "x-content-sha256"
        ]
    );
    assert!(string.contains("\n(request-target): post /20160918/volumeAttachments\n"));
    assert!(string.contains(&format!("\ncontent-length: {}\n", body.len())));
    assert!(string.contains("\ncontent-type: application/json\n"));
    let out = oci_sign::sign("POST", &post, &headers, body, key_id, &key);
    assert!(out["authorization"].to_str().unwrap().contains(
        "headers=\"date (request-target) host content-length content-type x-content-sha256\""
    ));
}

/// Regression caught: the federation request is signed with the wrong key or key id (a
/// lowercase fingerprint, a missing tenancy), the metadata header is left off, or DNS requests
/// are signed with the instance key instead of the session key. The fake verifies each
/// signature with the instance's or the session's public key, from a signing string it builds
/// itself.
#[tokio::test]
async fn instance_principal_federation_flow() {
    let dns = FakeDns::start().await;
    let api = FakeOci::start(&dns).await;
    let p = oci(&api, Some("ocid1.compartment.oc1..aaaacompartment1"));
    let name = "_acme-challenge.example.com";
    p.add_txt("example.com", name, "value-one").await.unwrap();
    assert_eq!(api.federations(), 1);
    assert_eq!(api.metadata_unauthorized(), 0);
    assert_eq!(dns.txt_values(name), ["value-one"]);
    assert_eq!(
        api.records(),
        [(name.to_string(), "\"value-one\"".to_string())]
    );
    let reqs = api.requests();
    for want in [
        "GET /opc/v2/identity/cert.pem",
        "GET /opc/v2/identity/key.pem",
        "GET /opc/v2/identity/intermediate.pem",
        "POST /auth/v1/x509",
        "PATCH /dns/20180115/zones/example.com/records/_acme-challenge.example.com?compartmentId=ocid1.compartment.oc1..aaaacompartment1",
    ] {
        assert!(reqs.iter().any(|r| r == want), "{want} not in {reqs:?}");
    }
    // Endpoints were all given: the region is not needed.
    assert!(!reqs.iter().any(|r| r.contains("/instance/")));
    // The token is reused while fresh.
    p.add_txt("example.com", name, "value-two").await.unwrap();
    assert_eq!(api.federations(), 1);
    assert!(OCI_TENANCY.starts_with("ocid1.tenancy."));
}

/// Regression caught: a 401 is returned at once (an expired token fails the order), or the
/// retry loops, federating again and again against a service that keeps refusing.
#[tokio::test]
async fn token_refreshed_on_401_once() {
    let dns = FakeDns::start().await;
    let api = FakeOci::start(&dns).await;
    let p = oci(&api, None);
    let name = "_acme-challenge.example.com";
    p.add_txt("example.com", name, "v1").await.unwrap();
    assert_eq!(api.federations(), 1);

    api.fail_next_dns(1);
    p.add_txt("example.com", name, "v2").await.unwrap();
    assert_eq!(api.federations(), 2, "one new token after the 401");
    assert_eq!(dns.txt_values(name), ["v1", "v2"]);

    api.fail_next_dns(2);
    let err = p.add_txt("example.com", name, "v3").await.unwrap_err();
    assert_eq!(
        err,
        DnsError::Provider {
            provider: ProviderKind::Oci,
            status: Some(401),
            code: Some("NotAuthenticated".into()),
        }
    );
    assert_eq!(
        api.federations(),
        3,
        "a second 401 is an error, not another refresh"
    );
    assert_eq!(dns.txt_values(name), ["v1", "v2"]);
}

/// Regression caught: the token is kept until it expires (requests then fail until a 401
/// forces a refresh), or replaced on every request.
#[tokio::test]
async fn token_refreshed_at_half_lifetime() {
    let dns = FakeDns::start().await;
    let api = FakeOci::start(&dns).await;
    api.set_token_lifetime(4);
    let p = oci(&api, None);
    let name = "_acme-challenge.example.com";
    p.add_txt("example.com", name, "v1").await.unwrap();
    p.add_txt("example.com", name, "v2").await.unwrap();
    assert_eq!(api.federations(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    p.add_txt("example.com", name, "v3").await.unwrap();
    assert_eq!(api.federations(), 2);
}

/// Regression caught: REMOVE sends the value bare while OCI holds it quoted (the record stays
/// behind), or removes every value at the name.
#[tokio::test]
async fn oci_add_remove_roundtrip() {
    for quoted in [true, false] {
        let dns = FakeDns::start().await;
        let api = FakeOci::start(&dns).await;
        api.set_quote_rdata(quoted);
        let p = oci(&api, None);
        let name = "_acme-challenge.example.com";
        api.seed_txt(&dns, name, "someone-elses");
        p.add_txt("example.com", name, "value-one").await.unwrap();
        p.add_txt("example.com", name, "value-two").await.unwrap();
        assert_eq!(
            dns.txt_values(name),
            ["someone-elses", "value-one", "value-two"]
        );
        p.remove_txt("example.com", name, "value-one")
            .await
            .unwrap();
        assert_eq!(dns.txt_values(name), ["someone-elses", "value-two"]);
        // Removing a value that is not there is not an error.
        p.remove_txt("example.com", name, "value-one")
            .await
            .unwrap();
        p.remove_txt("example.com", name, "value-two")
            .await
            .unwrap();
        assert_eq!(dns.txt_values(name), ["someone-elses"], "quoted: {quoted}");
        assert_eq!(
            api.records(),
            [(name.to_string(), "\"someone-elses\"".to_string())]
        );
    }
}

/// Regression caught: an error carries the provider's response body, which may echo the
/// request's `Authorization` header (the `ST$` token, the key id, the signature); or `Debug`
/// of the provider shows the token, the session key or the instance key.
#[tokio::test]
async fn oci_secrets_not_in_errors() {
    let dns = FakeDns::start().await;
    let api = FakeOci::start(&dns).await;
    api.set_echo_auth(true);
    let p = oci(&api, None);
    let name = "_acme-challenge.example.com";
    p.add_txt("example.com", name, "v1").await.unwrap();
    api.fail_next_dns(2);
    let dns_err = p.add_txt("example.com", name, "v2").await.unwrap_err();
    assert!(matches!(
        dns_err,
        DnsError::Provider {
            status: Some(401),
            ..
        }
    ));

    let api2 = FakeOci::start(&dns).await;
    api2.set_echo_auth(true);
    api2.set_refuse_federation(true);
    let p2 = oci(&api2, None);
    let fed_err = p2.add_txt("example.com", name, "v").await.unwrap_err();
    assert!(matches!(
        fed_err,
        DnsError::Provider {
            status: Some(401),
            ..
        }
    ));

    let tokens = api.tokens();
    assert_eq!(tokens.len(), 2);
    let key_line = api.instance_key_pem().lines().nth(1).unwrap().to_string();
    for text in [
        format!("{dns_err}"),
        format!("{dns_err:?}"),
        format!("{fed_err}"),
        format!("{fed_err:?}"),
        format!("{p:?}"),
        format!("{p2:?}"),
    ] {
        let mut secrets: Vec<&str> = vec![
            "ST$",
            "keyId",
            "signature=",
            "Signature",
            "fed-x509",
            OCI_TENANCY,
            "Authorization",
            "Bearer",
            "PRIVATE KEY",
            &key_line,
        ];
        for t in &tokens {
            secrets.push(t);
            secrets.push(t.split('.').nth(1).unwrap());
        }
        for secret in secrets {
            assert!(!text.contains(secret), "{secret:?} leaked into {text:?}");
        }
    }
}

// ---- Whether the account holds the zone ----

/// Regression caught: a provider says it holds a zone its account does not (so a CA order is
/// placed and fails at the record write), says it does not hold one it does, or turns an
/// auth failure into "not held" (a revoked token would then look like a zone moved away).
/// A missing zone at write time has its own error code.
#[tokio::test]
async fn has_zone_answers_by_account() {
    let dns = FakeDns::start().await;

    let api = FakeCloudflare::start(&dns, TOKEN).await;
    api.set_zones(&["example.com"]);
    let cf = cloudflare(&api, TOKEN);
    assert!(cf.has_zone("example.com").await.unwrap());
    assert!(!cf.has_zone("other.com").await.unwrap());
    let err = cf
        .add_txt("other.com", "_acme-challenge.other.com", "v")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DnsError::Provider {
            provider: ProviderKind::Cloudflare,
            status: None,
            code: Some("zone_not_found".into()),
        }
    );
    assert!(err.to_string().contains("zone_not_found"), "{err}");
    let err = cloudflare(&api, "a-wrong-token")
        .has_zone("example.com")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DnsError::Provider {
                status: Some(403),
                ..
            }
        ),
        "{err:?}"
    );

    let api = FakeRoute53::start(&dns, KEY_ID, SECRET).await;
    api.add_zone("example.com", false);
    api.add_zone("private.com", true);
    let r53 = route53(&api, SECRET);
    assert!(r53.has_zone("example.com").await.unwrap());
    assert!(!r53.has_zone("other.com").await.unwrap());
    assert!(!r53.has_zone("private.com").await.unwrap());
    let err = route53(&api, "a-wrong-secret")
        .has_zone("example.com")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DnsError::Provider {
                status: Some(403),
                ..
            }
        ),
        "{err:?}"
    );

    let api = FakeOci::start(&dns).await;
    api.set_zones(&["example.com"]);
    let p = oci(&api, Some("ocid1.compartment.oc1..aaaazone"));
    assert!(p.has_zone("example.com").await.unwrap());
    assert!(!p.has_zone("other.com").await.unwrap());
    let gets: Vec<String> = api
        .requests()
        .into_iter()
        .filter(|r| r.starts_with("GET /dns/"))
        .collect();
    assert_eq!(
        gets,
        [
            "GET /dns/20180115/zones/example.com?compartmentId=ocid1.compartment.oc1..aaaazone",
            "GET /dns/20180115/zones/other.com?compartmentId=ocid1.compartment.oc1..aaaazone",
        ]
    );
    api.set_refuse_federation(true);
    let err = oci(&api, None).has_zone("example.com").await.unwrap_err();
    assert!(
        matches!(
            err,
            DnsError::Provider {
                status: Some(401),
                ..
            }
        ),
        "{err:?}"
    );
}

/// Regression caught: `provider_for_name` calls a zone served by its nameserver names alone
/// (the account's answer ignored), asks the provider on every lookup, or keeps an auth
/// failure for an hour as if the zone were not held.
#[tokio::test]
async fn provider_for_name_asks_the_account_once_an_hour() {
    use anvil_acme::dns::{DnsSolver, Resolver, ZoneProvider};
    use std::sync::Arc;
    let dns = Arc::new(FakeDns::start().await);
    dns.set_ns("ns.cloudflare.com", &[]);
    dns.add_nameserver("example.test", "amy.ns.cloudflare.com")
        .await;
    dns.set_ns("other.test", &["amy.ns.cloudflare.com"]);
    let api = FakeCloudflare::start(&dns, TOKEN).await;
    api.set_zones(&["example.test"]);
    let resolver = || {
        Resolver::new(vec![dns.addr()], dns.port())
            .with_query_timeout(std::time::Duration::from_millis(300))
    };
    let lookups = |api: &FakeCloudflare| {
        api.requests()
            .iter()
            .filter(|r| *r == "GET /client/v4/zones")
            .count()
    };

    let providers: Vec<Arc<dyn DnsProvider>> = vec![Arc::new(cloudflare(&api, TOKEN))];
    let solver = DnsSolver::new(resolver(), providers);
    let found = solver
        .provider_for_name("_acme-challenge.www.example.test")
        .await
        .unwrap();
    assert!(
        matches!(&found, ZoneProvider::Served(z, _) if z.name == "example.test"),
        "not served"
    );
    for _ in 0..2 {
        let found = solver
            .provider_for_name("_acme-challenge.www.other.test")
            .await
            .unwrap();
        assert!(
            matches!(found, ZoneProvider::ZoneNotFound),
            "not zone_not_found"
        );
    }
    assert_eq!(lookups(&api), 2, "{:?}", api.requests());

    let providers: Vec<Arc<dyn DnsProvider>> = vec![Arc::new(cloudflare(&api, "a-wrong-token"))];
    let solver = DnsSolver::new(resolver(), providers);
    for _ in 0..2 {
        assert!(
            solver
                .provider_for_name("_acme-challenge.www.other.test")
                .await
                .is_err()
        );
    }
    assert_eq!(lookups(&api), 4, "an auth failure was cached");
}

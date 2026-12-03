//! Getting a space credential, and presenting it.

use crate::error::{SyncError, XrpcName};
use crate::transport::{Directory, Method, Request, Response, Transport};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use umbrae_core::didkey;
use umbrae_core::httpsig;
use umbrae_core::tokens::{self, Expect, TokenError, TokenKind};
use umbrae_core::uri::SpaceRef;

/// Where the host should send `notifySpaceUpdate`, and the secret token
/// that identifies the registration. Keep the token the same across
/// renewals ([`crate::notify::new_token`] makes one). `Debug` hides the
/// token.
#[derive(Clone, PartialEq, Eq)]
pub struct Notify {
    /// Base HTTPS URL the host calls `{endpoint}/xrpc/…` on.
    pub endpoint: String,
    pub token: String,
}

impl fmt::Debug for Notify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notify")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// What to present to `authorizeSpaceSync`. `Debug` hides the tokens.
#[derive(Clone, Copy)]
pub struct Authorize<'a> {
    /// From `getDelegationToken` on a reader's own PDS. Single use, 60 s.
    pub delegation: &'a str,
    /// From [`tokens::create_client_attestation`], when the space limits
    /// apps (`allowedApps`).
    pub attestation: Option<&'a str>,
    pub notify: Option<&'a Notify>,
}

impl fmt::Debug for Authorize<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorize")
            .field("attestation", &self.attestation.is_some())
            .field("notify", &self.notify)
            .finish_non_exhaustive()
    }
}

/// A space credential and the key it's bound to.
///
/// It serializes, so a restart can resume without a new delegation. The
/// serialized form holds the private key: store it as a secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "Stored", into = "Stored")]
pub struct Credential {
    space: SpaceRef,
    token: String,
    key: SigningKey,
    expires_at: i64,
    space_rev: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    space: String,
    token: String,
    key: String,
    expires_at: i64,
    space_rev: Option<String>,
}

impl From<Credential> for Stored {
    fn from(c: Credential) -> Self {
        Stored {
            space: c.space.to_string(),
            token: c.token,
            key: URL_SAFE_NO_PAD.encode(c.key.to_bytes()),
            expires_at: c.expires_at,
            space_rev: c.space_rev,
        }
    }
}

impl TryFrom<Stored> for Credential {
    type Error = &'static str;

    fn try_from(s: Stored) -> Result<Self, Self::Error> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&s.key)
            .map_err(|_| "credential key")?;
        Ok(Credential {
            space: SpaceRef::parse(&s.space).map_err(|_| "credential space")?,
            token: s.token,
            key: SigningKey::from_slice(&bytes).map_err(|_| "credential key")?,
            expires_at: s.expires_at,
            space_rev: s.space_rev,
        })
    }
}

impl Credential {
    pub fn space(&self) -> &SpaceRef {
        &self.space
    }

    /// Unix seconds.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// The space revision the host reported when it issued the credential.
    pub fn space_rev(&self) -> Option<&str> {
        self.space_rev.as_deref()
    }

    /// Whether to renew: expired, or within `margin` seconds of it.
    pub fn needs_renewal(&self, now: i64, margin: i64) -> bool {
        now + margin >= self.expires_at
    }

    /// A credential for tests against a fake host, which doesn't check it.
    #[cfg(test)]
    pub(crate) fn for_tests(space: SpaceRef) -> Self {
        Credential {
            space,
            token: "test".into(),
            key: SigningKey::random(&mut OsRng),
            expires_at: i64::MAX,
            space_rev: None,
        }
    }

    pub(crate) fn check_live(&self, now: i64) -> Result<(), SyncError> {
        if now >= self.expires_at {
            Err(SyncError::CredentialExpired)
        } else {
            Ok(())
        }
    }

    /// The headers that present this credential to `audience`: the DID
    /// whose data is read (the authority for `listWriters`, the repo's
    /// account for its repo).
    pub fn headers(&self, audience: &str) -> Vec<(&'static str, String)> {
        let authorization = format!("Atproto-Space-Credential {}", self.token);
        let s = httpsig::sign_credential_use(&authorization, audience, &self.key);
        vec![
            ("Authorization", authorization),
            ("Atproto-Space-Audience", audience.to_owned()),
            ("Signature-Input", s.signature_input),
            ("Signature", s.signature),
        ]
    }
}

pub(crate) fn xrpc_error(r: &Response) -> SyncError {
    let name = serde_json::from_slice::<serde_json::Value>(&r.body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(XrpcName::new))
        .unwrap_or_else(|| XrpcName::new(""));
    SyncError::Xrpc {
        status: r.status,
        error: name,
    }
}

pub(crate) fn json_body(r: &Response) -> Result<serde_json::Value, SyncError> {
    if r.status != 200 {
        return Err(xrpc_error(r));
    }
    serde_json::from_slice(&r.body).map_err(|_| SyncError::Malformed("response is not JSON"))
}

/// Exchange a delegation for a credential bound to a fresh key of ours, at
/// the space authority's PDS. The returned credential is verified: signed
/// by the authority, for this space, bound to our key.
///
/// `now` is used to check the credential, so take it as late as you can.
/// A `now` taken before the request can refuse a credential the host issued
/// more than [`CLOCK_SKEW_SEC`](umbrae_core::tokens::CLOCK_SKEW_SEC) later,
/// on a slow answer. Prefer [`authorize_with_clock`], which reads the time
/// after the answer arrives. An app syncing on its own attestation, with no
/// reader's delegation, uses [`authorize_attested`].
pub async fn authorize<T: Transport, D: Directory>(
    transport: &T,
    directory: &D,
    space: &SpaceRef,
    req: Authorize<'_>,
    now: i64,
) -> Result<Credential, SyncError> {
    authorize_with_clock(transport, directory, space, req, || now).await
}

/// [`authorize`], checking the credential against `clock()` read after the
/// host's answer arrives, so a slow answer isn't refused for a future issue
/// time. `clock` returns Unix seconds.
pub async fn authorize_with_clock<T: Transport, D: Directory, C: Fn() -> i64>(
    transport: &T,
    directory: &D,
    space: &SpaceRef,
    req: Authorize<'_>,
    clock: C,
) -> Result<Credential, SyncError> {
    authorize_inner(
        transport,
        directory,
        space,
        Some(req.delegation),
        req.attestation,
        req.notify,
        clock,
    )
    .await
}

/// Get a credential on the app's own client attestation, with no
/// delegation: for an app that syncs a space on its own standing, such as
/// the managing app of a managed (community) space, where the host asks
/// the app (`checkAccess`) and no reader is involved. The credential is
/// verified as [`authorize_with_clock`] verifies it, against `clock()` read
/// after the answer.
///
/// Use [`authorize_with_clock`] when reading on a reader's behalf, with
/// their delegation; use this when the app's attestation alone is what the
/// space admits.
pub async fn authorize_attested<T: Transport, D: Directory, C: Fn() -> i64>(
    transport: &T,
    directory: &D,
    space: &SpaceRef,
    attestation: &str,
    notify: Option<&Notify>,
    clock: C,
) -> Result<Credential, SyncError> {
    authorize_inner(
        transport,
        directory,
        space,
        None,
        Some(attestation),
        notify,
        clock,
    )
    .await
}

async fn authorize_inner<T: Transport, D: Directory, C: Fn() -> i64>(
    transport: &T,
    directory: &D,
    space: &SpaceRef,
    delegation: Option<&str>,
    attestation: Option<&str>,
    notify: Option<&Notify>,
    clock: C,
) -> Result<Credential, SyncError> {
    let authority = directory.resolve(space.authority(), false).await?;
    let key = SigningKey::random(&mut OsRng);
    let kid = didkey::format_p256(&key.verifying_key().into());
    let mut body = json!({
        "space": space.to_string(),
        "credentialKey": kid,
    });
    if let Some(d) = delegation {
        body["delegationToken"] = json!(d);
    }
    if let Some(a) = attestation {
        body["clientAttestation"] = json!(a);
    }
    if let Some(n) = notify {
        body["notify"] = json!({ "endpoint": n.endpoint, "token": n.token });
    }
    let r = transport
        .send(Request {
            method: Method::Post,
            base: authority.pds.clone(),
            nsid: "com.atproto.space.authorizeSpaceSync",
            query: vec![],
            headers: vec![],
            body: Some(body),
        })
        .await?;
    let now = clock();
    let j = json_body(&r)?;
    let token = j["credential"]
        .as_str()
        .ok_or(SyncError::Malformed("no credential"))?
        .to_owned();
    let space_rev = j["spaceRev"].as_str().map(str::to_owned);

    let space_str = space.to_string();
    let expect = Expect {
        aud: None,
        sub: Some(&space_str),
    };
    let first = authority.signing_key.clone();
    let mut claims = tokens::verify(TokenKind::Credential, &token, now, &expect, |_, _| {
        first.clone()
    });
    if matches!(claims, Err(TokenError::BadJwtSignature)) {
        let fresh = directory
            .resolve(space.authority(), true)
            .await?
            .signing_key;
        claims = tokens::verify(TokenKind::Credential, &token, clock(), &expect, |_, _| {
            fresh.clone()
        });
    }
    let claims = claims.map_err(SyncError::Token)?;
    if claims.iss != space.authority() || claims.cnf_kid.as_deref() != Some(kid.as_str()) {
        return Err(SyncError::CredentialMismatch);
    }
    Ok(Credential {
        space: space.clone(),
        token,
        key,
        expires_at: claims.exp,
        space_rev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_without_showing_secrets_in_debug() {
        let space =
            SpaceRef::new("did:example:alice", "tools.umbrae.space", "3mbbbbbbbbbb2").unwrap();
        let c = Credential {
            space,
            token: "secret-token".into(),
            key: SigningKey::random(&mut OsRng),
            expires_at: 1000,
            space_rev: Some("3mbaaaaaaaaa2".into()),
        };
        let s = serde_json::to_string(&c).unwrap();
        let back: Credential = serde_json::from_str(&s).unwrap();
        assert_eq!(back.space(), c.space());
        assert_eq!(back.key.to_bytes(), c.key.to_bytes());
        assert_eq!(
            back.headers("did:example:alice")[0],
            c.headers("did:example:alice")[0]
        );
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("secret-token") && !dbg.contains("did:example"));
        assert!(c.needs_renewal(950, 60) && !c.needs_renewal(900, 60));
        assert_eq!(c.check_live(1000), Err(SyncError::CredentialExpired));
        let bad = s.replace(&URL_SAFE_NO_PAD.encode(c.key.to_bytes()), "AAAA");
        assert!(serde_json::from_str::<Credential>(&bad).is_err());
    }

    #[test]
    fn debug_hides_delegations_and_registration_tokens() {
        let n = Notify {
            endpoint: "https://app.example".into(),
            token: "secret-registration".into(),
        };
        let a = Authorize {
            delegation: "secret-delegation",
            attestation: Some("secret-attestation"),
            notify: Some(&n),
        };
        let shown = format!("{a:?}");
        assert!(shown.contains("https://app.example"));
        for secret in [
            "secret-registration",
            "secret-delegation",
            "secret-attestation",
        ] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }

    #[test]
    fn hostile_error_names_are_dropped() {
        let r = |body: &str| Response {
            status: 400,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        };
        assert_eq!(
            xrpc_error(&r(r#"{"error":"SpaceNotFound"}"#)),
            SyncError::Xrpc {
                status: 400,
                error: XrpcName::new("SpaceNotFound")
            }
        );
        assert!(xrpc_error(&r(r#"{"error":"SpaceNotFound"}"#)).is_space_not_found());
        match xrpc_error(&r(r#"{"error":"did:plc:leak with spaces"}"#)) {
            SyncError::Xrpc { error, .. } => assert_eq!(error.as_str(), ""),
            other => panic!("{other:?}"),
        }
        assert!(matches!(xrpc_error(&r("not json")), SyncError::Xrpc { .. }));
    }

    /// An authority host that issues a credential `delay` seconds after
    /// the request was sent, as a slow answer does. It keeps the last
    /// request body, and binds the credential to `bind_to` when set, in
    /// place of the key asked for.
    struct SlowHost {
        signer: tokens::Signer,
        clock: std::sync::atomic::AtomicI64,
        delay: i64,
        bind_to: Option<String>,
        body: std::sync::Mutex<Option<serde_json::Value>>,
    }

    impl Transport for SlowHost {
        async fn send(&self, req: Request) -> Result<Response, crate::transport::TransportError> {
            use std::sync::atomic::Ordering;
            let issued = self.clock.fetch_add(self.delay, Ordering::SeqCst) + self.delay;
            let body = req.body.unwrap();
            let space: SpaceRef = body["space"].as_str().unwrap().parse().unwrap();
            let key = self
                .bind_to
                .clone()
                .unwrap_or_else(|| body["credentialKey"].as_str().unwrap().to_owned());
            let token =
                tokens::create_space_credential(&space, &key, &self.signer, issued, 3600).unwrap();
            *self.body.lock().unwrap() = Some(body);
            Ok(Response {
                status: 200,
                headers: vec![],
                body: json!({ "credential": token }).to_string().into_bytes(),
            })
        }
    }

    impl Directory for SlowHost {
        async fn resolve(
            &self,
            _: &str,
            _: bool,
        ) -> Result<crate::transport::Identity, crate::transport::ResolveError> {
            Ok(crate::transport::Identity {
                pds: "https://pds.example".into(),
                signing_key: Some(self.signer.did_key()),
                kem_key: None,
                label_key: None,
            })
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn a_slow_answer_is_checked_against_the_time_it_arrived() {
        const T: i64 = 1_800_000_000;
        let host = || SlowHost {
            signer: tokens::Signer::P256(SigningKey::random(&mut OsRng)),
            clock: T.into(),
            delay: 30,
            bind_to: None,
            body: Default::default(),
        };
        let space =
            SpaceRef::new("did:example:alice", "tools.umbrae.space", "3mbbbbbbbbbb2").unwrap();
        let req = Authorize {
            delegation: "d",
            attestation: None,
            notify: None,
        };

        // Checked against the time before the request, the credential
        // looks issued 30 s in the future.
        let h = host();
        assert_eq!(
            block_on(authorize(&h, &h, &space, req, T)).unwrap_err(),
            SyncError::Token(TokenError::BadJwt("space credential issued in the future"))
        );

        // Read after the answer arrives, it's fine.
        let h = host();
        let clock = || h.clock.load(std::sync::atomic::Ordering::SeqCst);
        let cred = block_on(authorize_with_clock(&h, &h, &space, req, clock)).unwrap();
        assert_eq!(cred.expires_at, T + 30 + 3600);
    }

    #[test]
    fn an_attested_authorization_sends_no_delegation_and_is_verified() {
        const T: i64 = 1_800_000_000;
        let host = |bind_to: Option<String>| SlowHost {
            signer: tokens::Signer::P256(SigningKey::random(&mut OsRng)),
            clock: T.into(),
            delay: 30,
            bind_to,
            body: Default::default(),
        };
        let space =
            SpaceRef::new("did:example:alice", "tools.umbrae.space", "3mbbbbbbbbbb2").unwrap();
        let n = Notify {
            endpoint: "https://app.example".into(),
            token: "registration".into(),
        };

        // The request carries the attestation and the registration, and no
        // delegation; the credential comes back verified.
        let h = host(None);
        let clock = || h.clock.load(std::sync::atomic::Ordering::SeqCst);
        let cred = block_on(authorize_attested(
            &h,
            &h,
            &space,
            "attestation",
            Some(&n),
            clock,
        ))
        .unwrap();
        let body = h.body.lock().unwrap().take().unwrap();
        let obj = body.as_object().unwrap();
        assert!(!obj.contains_key("delegationToken"), "{body}");
        assert_eq!(body["clientAttestation"], "attestation");
        assert_eq!(
            body["notify"],
            json!({ "endpoint": "https://app.example", "token": "registration" })
        );
        assert_eq!(body["space"], space.to_string());
        assert_eq!(cred.space(), &space);
        assert_eq!(cred.expires_at(), T + 30 + 3600);
        assert_eq!(
            body["credentialKey"],
            didkey::format_p256(&cred.key.verifying_key().into())
        );

        // Without a registration, none is sent.
        let h = host(None);
        let clock = || h.clock.load(std::sync::atomic::Ordering::SeqCst);
        block_on(authorize_attested(
            &h,
            &h,
            &space,
            "attestation",
            None,
            clock,
        ))
        .unwrap();
        let body = h.body.lock().unwrap().take().unwrap();
        assert!(body.get("notify").is_none() && body.get("delegationToken").is_none());

        // A credential bound to another key is refused.
        let other = didkey::format_p256(&SigningKey::random(&mut OsRng).verifying_key().into());
        let h = host(Some(other));
        let clock = || h.clock.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            block_on(authorize_attested(
                &h,
                &h,
                &space,
                "attestation",
                None,
                clock
            ))
            .unwrap_err(),
            SyncError::CredentialMismatch
        );
    }
}

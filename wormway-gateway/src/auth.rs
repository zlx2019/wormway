//! Authentication of routes: the credentials of consumers in API keys, JWTs and Basic
//! authentication, checked against the consumers and the JWT settings of the configuration, the
//! certificates that listeners checked, and the word of an authentication service. Whoever has
//! the name of a consumer of the configuration, wherever the name is from, counts as that
//! consumer: it has to be turned on, and its traffic counts for its quota.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::{HeaderName, HeaderValue};
use jsonwebtoken::errors::{ErrorKind, Result as JwtResult};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, Validation};
use pingora::Error;
use pingora::http::{CasedHeaderName, RequestHeader, ResponseHeader};
use serde_json::{Map, Value};
use wormway_accounts::{Account, Accounts};
use wormway_core::config::{Config, Issue, Jwt, JwtAlgorithm, Name, RouteAuth};

use crate::forward_auth::ForwardAuth;
use crate::template::Facts;

/// The realm of the challenges of 401 answers.
const REALM: &str = "wormway";

/// The consumers, and the JWT settings of a configuration, ready to check credentials.
pub(crate) struct Consumers {
    /// The accounts of the consumers in effect.
    accounts: Accounts,
    /// The JWT settings, by name.
    jwt: HashMap<Name, Arc<JwtCheck>>,
}

/// The consumer that a request comes from: its name, and its account if it is one of the
/// configuration.
type Caller = (String, Option<Arc<Account>>);

impl Consumers {
    /// Reads the JWT settings of `config`, their keys and secrets on the blocking pool, with
    /// paths relative to `base`. The consumers are those of `accounts`.
    pub(crate) async fn load(
        config: &Config,
        base: &Path,
        accounts: Accounts,
    ) -> Result<Self, Vec<Issue>> {
        let (settings, base) = (config.jwt.clone(), base.to_owned());
        let loaded = tokio::task::spawn_blocking(move || {
            settings
                .iter()
                .map(|(name, jwt)| {
                    JwtCheck::load(name, jwt, &base).map(|check| (name.clone(), Arc::new(check)))
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|error| vec![Issue::new("jwt", format!("cannot read the keys: {error}"))])?;
        let mut jwt = HashMap::new();
        let mut issues = Vec::new();
        for loaded in loaded {
            match loaded {
                Ok((name, check)) => {
                    jwt.insert(name, check);
                }
                Err(issue) => issues.push(issue),
            }
        }
        if !issues.is_empty() {
            return Err(issues);
        }
        Ok(Self { accounts, jwt })
    }

    /// Returns the consumer of API key `key`.
    fn api_key(&self, key: &[u8]) -> Result<Caller, Refusal> {
        Ok(caller(self.accounts.by_api_key(key)?))
    }

    /// Returns the consumer of Basic credentials `encoded`, in base64, that a client at `from`
    /// shows.
    async fn basic(&self, encoded: &[u8], from: IpAddr) -> Result<Caller, Refusal> {
        let malformed = || Refusal::Credentials("malformed Basic credentials");
        let credentials = BASE64.decode(encoded).map_err(|_| malformed())?;
        let colon = credentials
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(malformed)?;
        let (name, password) = (&credentials[..colon], &credentials[colon + 1..]);
        // Names of consumers are plain text: one that is not is nobody's.
        let name = String::from_utf8_lossy(name);
        let account = self.accounts.sign_in(&name, password, from).await?;
        Ok(caller(account))
    }

    /// Returns the consumer called `name`, with its account if it is one of the configuration,
    /// which has to be one that may come in then.
    fn named(&self, name: String) -> Result<Caller, Refusal> {
        let account = self.accounts.find(&name);
        if let Some(account) = &account {
            account.check(SystemTime::now())?;
        }
        Ok((name, account))
    }
}

/// Returns the consumer with `account`.
fn caller(account: Arc<Account>) -> Caller {
    (account.name().to_string(), Some(account))
}

/// JWT settings ready to check tokens.
pub(crate) struct JwtCheck {
    /// The key that checks the signatures.
    key: DecodingKey,
    /// The algorithm and the claims that tokens must have.
    validation: Validation,
    /// The claim whose value is the consumer.
    claim: String,
}

impl JwtCheck {
    /// Reads the key of `settings`, the JWT settings `name`, with paths relative to `base`. It
    /// reads files, so call it on the blocking pool.
    fn load(name: &Name, settings: &Jwt, base: &Path) -> Result<Self, Issue> {
        let algorithm = algorithm(settings.algorithm);
        let key = match algorithm.family() {
            AlgorithmFamily::Hmac => {
                DecodingKey::from_secret(shared_secret(name, settings, base)?.as_bytes())
            }
            AlgorithmFamily::Rsa => {
                public_key(name, settings, base, "RSA", DecodingKey::from_rsa_pem)?
            }
            AlgorithmFamily::Ec => {
                public_key(name, settings, base, "EC", DecodingKey::from_ec_pem)?
            }
            AlgorithmFamily::Ed => {
                public_key(name, settings, base, "Ed25519", DecodingKey::from_ed_pem)?
            }
        };
        let mut validation = Validation::new(algorithm);
        validation.validate_nbf = true;
        let mut required = vec!["exp"];
        if let Some(issuer) = &settings.issuer {
            validation.set_issuer(&[issuer]);
            required.push("iss");
        }
        // jsonwebtoken checks the audience only of tokens that name one, and without audiences
        // of its own refuses every token that does: settings with audiences need one in every
        // token, and settings without take any.
        if settings.audience.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&settings.audience);
            required.push("aud");
        }
        validation.set_required_spec_claims(&required);
        Ok(Self {
            key,
            validation,
            claim: settings.consumer_claim().to_owned(),
        })
    }

    /// Returns the consumer of `token`, the value of the claim of the settings, once its
    /// signature and its claims pass; otherwise why the token is refused.
    fn consumer(&self, token: &[u8]) -> Result<String, &'static str> {
        let token = jsonwebtoken::decode::<Map<String, Value>>(token, &self.key, &self.validation)
            .map_err(|error| refusal(error.kind()))?;
        let consumer = match token.claims.get(&self.claim) {
            Some(Value::String(consumer)) => consumer.clone(),
            Some(Value::Number(number)) if number.is_i64() || number.is_u64() => number.to_string(),
            _ => return Err("token without its consumer claim"),
        };
        if !fits_header(&consumer) {
            return Err("token with a consumer that cannot be a header value");
        }
        Ok(consumer)
    }
}

/// Whether `consumer` can go to the upstream in a header, and says something there.
fn fits_header(consumer: &str) -> bool {
    !consumer.is_empty() && HeaderValue::from_bytes(consumer.as_bytes()).is_ok()
}

/// Returns the algorithm of jsonwebtoken that `algorithm` names.
fn algorithm(algorithm: JwtAlgorithm) -> Algorithm {
    match algorithm {
        JwtAlgorithm::Hs256 => Algorithm::HS256,
        JwtAlgorithm::Hs384 => Algorithm::HS384,
        JwtAlgorithm::Hs512 => Algorithm::HS512,
        JwtAlgorithm::Rs256 => Algorithm::RS256,
        JwtAlgorithm::Rs384 => Algorithm::RS384,
        JwtAlgorithm::Rs512 => Algorithm::RS512,
        JwtAlgorithm::Ps256 => Algorithm::PS256,
        JwtAlgorithm::Ps384 => Algorithm::PS384,
        JwtAlgorithm::Ps512 => Algorithm::PS512,
        JwtAlgorithm::Es256 => Algorithm::ES256,
        JwtAlgorithm::Es384 => Algorithm::ES384,
        JwtAlgorithm::EdDsa => Algorithm::EdDSA,
    }
}

/// Reads the shared secret of `settings`, the JWT settings `name`, with a path relative to
/// `base`.
fn shared_secret(name: &Name, settings: &Jwt, base: &Path) -> Result<String, Issue> {
    let at = format!("jwt.{name}.secret");
    let secret = settings
        .secret
        .as_ref()
        .ok_or_else(|| Issue::new(&at, "needed by the HS algorithms"))?;
    secret
        .read(base)
        .map_err(|problem| Issue::new(&at, problem))
}

/// Reads the public key of `settings`, the JWT settings `name`, from its PEM file relative to
/// `base`, with `parse`, which takes `kind` public keys.
fn public_key(
    name: &Name,
    settings: &Jwt,
    base: &Path,
    kind: &str,
    parse: fn(&[u8]) -> JwtResult<DecodingKey>,
) -> Result<DecodingKey, Issue> {
    let at = format!("jwt.{name}.public_key");
    let path = settings
        .public_key
        .as_ref()
        .ok_or_else(|| Issue::new(&at, "needed by the RS, PS, ES and EdDSA algorithms"))?;
    let path = base.join(path);
    let pem = std::fs::read(&path)
        .map_err(|error| Issue::new(&at, format!("cannot read {}: {error}", path.display())))?;
    parse(&pem).map_err(|error| {
        let problem = format!(
            "{} holds no {kind} public key in PEM: {error}",
            path.display()
        );
        Issue::new(&at, problem)
    })
}

/// Returns why a token is refused, for the logs.
fn refusal(kind: &ErrorKind) -> &'static str {
    match kind {
        ErrorKind::ExpiredSignature => "token expired",
        ErrorKind::ImmatureSignature => "token not valid yet",
        ErrorKind::InvalidSignature => "token with a wrong signature",
        ErrorKind::InvalidAlgorithm => "token signed with another algorithm",
        ErrorKind::InvalidIssuer => "token from another issuer",
        ErrorKind::InvalidAudience => "token for another audience",
        ErrorKind::MissingRequiredClaim(_) => "token without a required claim",
        _ => "malformed token",
    }
}

/// What lets a request pass, and what goes with it.
#[derive(Default)]
pub(crate) struct Grant {
    /// The consumer that the request comes from. Only an authentication service may leave it
    /// out.
    pub(crate) consumer: Option<String>,
    /// Its account, if it is one of the configuration.
    pub(crate) account: Option<Arc<Account>>,
    /// Headers of the authentication service for the upstream of the route.
    pub(crate) headers: Vec<(CasedHeaderName, HeaderValue)>,
    /// Cookies of the authentication service for the client.
    pub(crate) cookies: Vec<HeaderValue>,
}

/// Why a request may not pass.
pub(crate) enum Refusal {
    /// It shows no credentials that the route takes, or wrong ones, with why.
    Credentials(&'static str),
    /// It has to wait, with why: the consumer has used up its traffic, or too many wrong
    /// passwords came from the address of the client.
    Later(&'static str),
    /// The authentication service has this answer for the client.
    Answered(Box<(ResponseHeader, Bytes)>),
    /// The authentication service gave no verdict.
    Unanswered(Box<Error>),
}

impl From<wormway_accounts::Refusal> for Refusal {
    /// Tells what waiting helps against from what it does not.
    fn from(refusal: wormway_accounts::Refusal) -> Self {
        use wormway_accounts::Refusal::{QuotaUsedUp, TooManyConnections, TooManyGuesses};
        match refusal {
            QuotaUsedUp | TooManyConnections | TooManyGuesses => Self::Later(refusal.as_str()),
            _ => Self::Credentials(refusal.as_str()),
        }
    }
}

/// The authentication of a route, ready to check requests.
pub(crate) struct Authentication {
    /// The consumers and the JWT settings of the configuration.
    consumers: Arc<Consumers>,
    /// The header that API keys come in, if the route takes them.
    api_key: Option<HeaderName>,
    /// The JWT settings that check tokens, if the route takes them.
    jwt: Option<Arc<JwtCheck>>,
    /// Whether the route takes Basic authentication.
    basic: bool,
    /// Whether the route takes the certificates of clients.
    certificate: bool,
    /// The service that decides on requests without credentials, if there is one.
    pub(crate) forward: Option<ForwardAuth>,
    /// The consumers that may pass, unless all may.
    allowed: Option<HashSet<String>>,
    /// The `WWW-Authenticate` values of 401 answers: one for each way the route takes that
    /// HTTP knows a challenge for, which it does not for certificates.
    pub(crate) challenges: Vec<HeaderValue>,
}

impl Authentication {
    /// Compiles `auth`, the authentication of route `name`, with `consumers` and `forward`, the
    /// authentication service it names. The route passed validation, so this fails only if the
    /// validation rules miss a case.
    pub(crate) fn new(
        name: &Name,
        auth: &RouteAuth,
        consumers: &Arc<Consumers>,
        forward: Option<ForwardAuth>,
    ) -> Result<Self, Issue> {
        let at = |field: &str| format!("routes.{name}.auth{field}");
        let jwt = match &auth.jwt {
            Some(jwt) => Some(
                consumers
                    .jwt
                    .get(jwt)
                    .cloned()
                    .ok_or_else(|| Issue::new(at(".jwt"), format!("unknown jwt \"{jwt}\"")))?,
            ),
            None => None,
        };
        let mut challenges = Vec::new();
        let api_key = match auth.api_key_header() {
            Some(header) => {
                challenges.push(format!("ApiKey header=\"{header}\""));
                let name = HeaderName::from_bytes(header.as_bytes()).map_err(|error| {
                    Issue::new(at(".api_key"), format!("header name {header:?}: {error}"))
                })?;
                Some(name)
            }
            None => None,
        };
        if jwt.is_some() {
            challenges.push(format!("Bearer realm=\"{REALM}\""));
        }
        if auth.basic() {
            challenges.push(format!("Basic realm=\"{REALM}\", charset=\"UTF-8\""));
        }
        let challenges = challenges
            .iter()
            .map(|challenge| HeaderValue::from_str(challenge))
            .collect::<Result<_, _>>()
            .map_err(|error| Issue::new(at(""), format!("challenge: {error}")))?;
        Ok(Self {
            consumers: consumers.clone(),
            api_key,
            jwt,
            basic: auth.basic(),
            certificate: auth.certificate(),
            forward,
            allowed: (!auth.consumers.is_empty()).then(|| auth.consumers.iter().cloned().collect()),
            challenges,
        })
    }

    /// Checks `request`, about which Wormway knows `facts`: of the ways that the route takes,
    /// the first that the request carries decides, in this order: an API key, a JWT, Basic
    /// authentication, then a certificate. The authentication service decides on requests
    /// without any.
    pub(crate) async fn check(
        &self,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> Result<Grant, Refusal> {
        if let Some(caller) = self.credentials(request, facts).await {
            let (consumer, account) = caller?;
            return Ok(Grant {
                consumer: Some(consumer),
                account,
                ..Grant::default()
            });
        }
        let Some(service) = &self.forward else {
            return Err(Refusal::Credentials("no credentials"));
        };
        let mut grant = service.ask(request, facts).await?;
        if let Some(name) = grant.consumer.take() {
            let (consumer, account) = self.consumers.named(name)?;
            (grant.consumer, grant.account) = (Some(consumer), account);
        }
        Ok(grant)
    }

    /// Returns the consumer of the credentials that `request` carries, or why they do not
    /// count; `None` without credentials that the route takes.
    async fn credentials(
        &self,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> Option<Result<Caller, Refusal>> {
        let named = |name: Result<String, &'static str>| {
            let name = name.map_err(Refusal::Credentials)?;
            self.consumers.named(name)
        };
        if let Some(header) = &self.api_key
            && let Some(key) = request.headers.get(header)
        {
            return Some(self.consumers.api_key(key.as_bytes()));
        }
        if let Some(jwt) = &self.jwt
            && let Some(token) = authorization(request, "Bearer")
        {
            return Some(named(jwt.consumer(token)));
        }
        if self.basic
            && let Some(credentials) = authorization(request, "Basic")
        {
            // Requests over a Unix socket have no address, and count as one client.
            let from = facts.client.ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
            return Some(self.consumers.basic(credentials, from).await);
        }
        let identity = facts.identity.filter(|_| self.certificate)?;
        Some(named(if fits_header(&identity.name) {
            Ok(identity.name.clone())
        } else {
            Err("certificate without a name that can be a header value")
        }))
    }

    /// Whether `consumer`, or a request that the authentication service lets pass without one,
    /// may use the route.
    pub(crate) fn allows(&self, consumer: Option<&str>) -> bool {
        self.allowed
            .as_ref()
            .is_none_or(|allowed| consumer.is_some_and(|consumer| allowed.contains(consumer)))
    }
}

/// Returns the credentials in the `Authorization` header of `request` if it uses `scheme`,
/// whatever its case.
fn authorization<'a>(request: &'a RequestHeader, scheme: &str) -> Option<&'a [u8]> {
    let value = request.headers.get(AUTHORIZATION)?.as_bytes();
    let space = value.iter().position(|&b| b == b' ')?;
    let (name, credentials) = value.split_at(space);
    name.eq_ignore_ascii_case(scheme.as_bytes())
        .then(|| credentials.trim_ascii())
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use wormway_runtime::Engine;
    use wormway_tls::ClientIdentity;

    use super::*;
    use crate::client::Client;
    use crate::headers::RequestId;

    /// The SHA-256 of `test`.
    const TEST_KEY: &str =
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// Parses a configuration, adding `version = 1` in front.
    fn parse(text: &str) -> Config {
        Config::from_toml(&format!("version = 1\n{text}")).unwrap()
    }

    /// The consumers and the JWT settings of `text`, with files relative to `base`.
    async fn consumers(text: &str, base: &Path) -> Arc<Consumers> {
        let config = parse(text);
        let accounts = Accounts::new(base);
        accounts.prepare(&config).await.ok().unwrap().commit();
        Arc::new(Consumers::load(&config, base, accounts).await.unwrap())
    }

    /// The authentication of route `api` in `text`, with the consumers of `consumers`.
    fn authentication(text: &str, consumers: &Arc<Consumers>) -> Authentication {
        let config = parse(text);
        let auth = config.routes["api"].auth.as_ref().unwrap();
        Authentication::new(&"api".parse().unwrap(), auth, consumers, None).unwrap()
    }

    /// Checks a request with `headers` against `auth`.
    async fn check(
        auth: &Authentication,
        headers: &[(&str, &str)],
    ) -> Result<String, &'static str> {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(name.to_string(), *value).unwrap();
        }
        check_request(auth, &request, None).await
    }

    /// Checks `request`, sent by a client with the certificate of `identity`, against `auth`.
    async fn check_request(
        auth: &Authentication,
        request: &RequestHeader,
        identity: Option<&ClientIdentity>,
    ) -> Result<String, &'static str> {
        let facts = Facts {
            client: &Client::default(),
            identity,
            tls: true,
            id: &RequestId::new(),
            consumer: None,
            own: &[],
            regexes: &[],
        };
        match auth.check(request, &facts).await {
            Ok(grant) => Ok(grant.consumer.unwrap()),
            Err(Refusal::Credentials(reason) | Refusal::Later(reason)) => Err(reason),
            Err(_) => panic!("no authentication service was asked"),
        }
    }

    /// The `Authorization` value of Basic credentials `user` and `password`.
    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
    }

    /// API keys and Basic passwords name their consumer; the first kind of credentials that a
    /// request carries decides, and kinds the route does not take do not count.
    #[tokio::test]
    async fn checks_api_keys_and_passwords() {
        let (secret, colon) = (
            bcrypt::hash("secret", 4).unwrap(),
            bcrypt::hash("a:b", 4).unwrap(),
        );
        let consumers = consumers(
            &format!(
                "[consumers.alice]\npassword_hash = \"{secret}\"\napi_keys = [\"{TEST_KEY}\"]\n\
                 [consumers.bob]\n[consumers.carol]\npassword_hash = \"{colon}\"\n"
            ),
            Path::new("."),
        )
        .await;
        let auth = authentication(
            "[routes.api]\nrespond = { status = 204 }\nauth = { basic = true, api_key = true }\n",
            &consumers,
        );
        let alice = Ok("alice".to_owned());
        assert_eq!(check(&auth, &[("X-API-Key", "test")]).await, alice);
        assert_eq!(
            check(&auth, &[("x-api-key", "wrong")]).await,
            Err("unknown API key")
        );
        assert_eq!(
            check(&auth, &[("Authorization", &basic("alice", "secret"))]).await,
            alice
        );
        let lowercase = basic("alice", "secret").replace("Basic", "basic");
        assert_eq!(check(&auth, &[("Authorization", &lowercase)]).await, alice);
        let wrong = basic("alice", "wrong");
        assert_eq!(
            check(&auth, &[("Authorization", &wrong)]).await,
            Err("wrong password")
        );
        // The password is everything after the first colon.
        let carol = basic("carol", "a:b");
        assert_eq!(
            check(&auth, &[("Authorization", &carol)]).await,
            Ok("carol".to_owned())
        );
        for user in ["bob", "dave", "Alice"] {
            let credentials = basic(user, "secret");
            let result = check(&auth, &[("Authorization", &credentials)]).await;
            assert_eq!(result, Err("unknown consumer"), "{user}");
        }
        let no_colon = format!("Basic {}", BASE64.encode("alice"));
        for malformed in ["Basic !!!", &no_colon] {
            let result = check(&auth, &[("Authorization", malformed)]).await;
            assert_eq!(result, Err("malformed Basic credentials"), "{malformed}");
        }
        assert_eq!(check(&auth, &[]).await, Err("no credentials"));
        assert_eq!(
            check(&auth, &[("Authorization", "Bearer a.b.c")]).await,
            Err("no credentials")
        );
        let both = [
            ("X-API-Key", "wrong"),
            ("Authorization", &basic("alice", "secret")),
        ];
        assert_eq!(check(&auth, &both).await, Err("unknown API key"));

        let keys_only = authentication(
            "[routes.api]\nrespond = { status = 204 }\nauth = { api_key = { header = \"X-Token\" } }\n",
            &consumers,
        );
        let basic_alice = basic("alice", "secret");
        let result = check(&keys_only, &[("Authorization", &basic_alice)]).await;
        assert_eq!(result, Err("no credentials"));
        assert_eq!(
            check(&keys_only, &[("X-API-Key", "test")]).await,
            Err("no credentials")
        );
        assert_eq!(check(&keys_only, &[("X-Token", "test")]).await, alice);
    }

    /// Writes the public key of a new P-256 key pair to `file` in `dir`, and returns the key
    /// that signs.
    fn ec_key(dir: &Path, file: &str) -> EncodingKey {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        std::fs::write(dir.join(file), pair.public_key_pem()).unwrap();
        EncodingKey::from_ec_pem(pair.serialize_pem().as_bytes()).unwrap()
    }

    /// A token with `claims`, signed with `key` by `algorithm`.
    fn token(algorithm: Algorithm, key: &EncodingKey, claims: &Value) -> String {
        jsonwebtoken::encode(&Header::new(algorithm), claims, key).unwrap()
    }

    /// The time in seconds since the epoch, `offset` seconds from now.
    fn at(offset: i64) -> i64 {
        i64::try_from(jsonwebtoken::get_current_timestamp()).unwrap() + offset
    }

    /// Tokens pass with a good signature and good claims, and the consumer comes from the
    /// claim of the settings. Settings with an issuer or audiences need tokens that name one;
    /// settings without audiences take tokens for any.
    #[tokio::test]
    async fn checks_jwts() {
        let dir = tempfile::tempdir().unwrap();
        let signer = ec_key(dir.path(), "jwt.pub");
        let stranger = ec_key(dir.path(), "other.pub");
        std::fs::write(
            dir.path().join("secret"),
            "a shared secret of 32 bytes or more\n",
        )
        .unwrap();
        let consumers = consumers(
            r#"
            [jwt.main]
            algorithm = "ES256"
            public_key = "jwt.pub"
            issuer = "https://auth.example.com"
            audience = ["api", "admin"]
            [jwt.open]
            algorithm = "HS256"
            secret = { file = "secret" }
            consumer_claim = "client_id"
            "#,
            dir.path(),
        )
        .await;
        let main = &consumers.jwt["main"];
        let valid = json!({
            "sub": "alice", "iss": "https://auth.example.com", "aud": "api", "exp": at(3600)
        });
        let check =
            |claims: &Value| main.consumer(token(Algorithm::ES256, &signer, claims).as_bytes());
        let with = |claim: &str, value: Value| {
            let mut claims = valid.clone();
            claims[claim] = value;
            claims
        };
        let without = |claim: &str| {
            let mut claims = valid.clone();
            claims.as_object_mut().unwrap().remove(claim);
            claims
        };
        let alice = Ok("alice".to_owned());
        assert_eq!(check(&valid), alice);
        assert_eq!(check(&with("aud", json!(["other", "admin"]))), alice);
        // Clocks may be a minute apart.
        assert_eq!(check(&with("exp", json!(at(-30)))), alice);
        assert_eq!(check(&with("nbf", json!(at(30)))), alice);
        assert_eq!(check(&with("exp", json!(at(-3600)))), Err("token expired"));
        assert_eq!(
            check(&with("nbf", json!(at(3600)))),
            Err("token not valid yet")
        );
        let evil = with("iss", json!("https://evil.example.com"));
        assert_eq!(check(&evil), Err("token from another issuer"));
        assert_eq!(
            check(&with("aud", json!(["other"]))),
            Err("token for another audience")
        );
        for claim in ["aud", "iss", "exp"] {
            assert_eq!(
                check(&without(claim)),
                Err("token without a required claim"),
                "{claim}"
            );
        }
        assert_eq!(
            check(&without("sub")),
            Err("token without its consumer claim")
        );
        assert_eq!(check(&with("sub", json!(42))), Ok("42".to_owned()));
        assert_eq!(check(&with("sub", json!("张三"))), Ok("张三".to_owned()));
        for consumer in ["", "a\nb"] {
            let claims = with("sub", json!(consumer));
            let refused = Err("token with a consumer that cannot be a header value");
            assert_eq!(check(&claims), refused, "{consumer:?}");
        }

        // Another key, another algorithm with the public key as the secret, or none at all.
        let forged = token(Algorithm::ES256, &stranger, &valid);
        assert_eq!(
            main.consumer(forged.as_bytes()),
            Err("token with a wrong signature")
        );
        let public = std::fs::read(dir.path().join("jwt.pub")).unwrap();
        let confused = token(Algorithm::HS256, &EncodingKey::from_secret(&public), &valid);
        let refused = Err("token signed with another algorithm");
        assert_eq!(main.consumer(confused.as_bytes()), refused);
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(valid.to_string())
        );
        assert_eq!(main.consumer(unsigned.as_bytes()), Err("malformed token"));
        assert_eq!(main.consumer(b"not a token"), Err("malformed token"));

        let open = &consumers.jwt["open"];
        let secret = EncodingKey::from_secret(b"a shared secret of 32 bytes or more");
        let claims = json!({ "client_id": "billing", "aud": "elsewhere", "exp": at(60) });
        let billing = token(Algorithm::HS256, &secret, &claims);
        assert_eq!(open.consumer(billing.as_bytes()), Ok("billing".to_owned()));
        let claims = json!({ "client_id": { "id": 42 }, "exp": at(60) });
        let object = token(Algorithm::HS256, &secret, &claims);
        let refused = Err("token without its consumer claim");
        assert_eq!(open.consumer(object.as_bytes()), refused);
    }

    /// Keys and secrets that cannot be read reject the configuration, at their setting.
    #[tokio::test]
    async fn rejects_unreadable_keys() {
        let dir = tempfile::tempdir().unwrap();
        ec_key(dir.path(), "ec.pub");
        std::fs::write(dir.path().join("garbage.pub"), "not a key").unwrap();
        let config = parse(
            r#"
            [jwt.garbage]
            algorithm = "ES256"
            public_key = "garbage.pub"
            [jwt.missing]
            algorithm = "EdDSA"
            public_key = "missing.pub"
            [jwt.unset]
            algorithm = "HS512"
            secret = { env = "WORMWAY_TEST_SURELY_UNSET" }
            [jwt.wrong-kind]
            algorithm = "RS256"
            public_key = "ec.pub"
            [jwt.good]
            algorithm = "ES256"
            public_key = "ec.pub"
            "#,
        );
        let issues = Consumers::load(&config, dir.path(), Accounts::new(dir.path()))
            .await
            .err()
            .unwrap();
        let paths: Vec<&str> = issues.iter().map(|issue| issue.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "jwt.garbage.public_key",
                "jwt.missing.public_key",
                "jwt.unset.secret",
                "jwt.wrong-kind.public_key",
            ]
        );
        assert!(
            issues[0].message.contains("holds no EC public key in PEM"),
            "{issues:?}"
        );
        assert!(issues[1].message.starts_with("cannot read "), "{issues:?}");
        let unset = "environment variable WORMWAY_TEST_SURELY_UNSET is not set";
        assert_eq!(issues[2].message, unset);
        assert!(
            issues[3].message.contains("holds no RSA public key in PEM"),
            "{issues:?}"
        );
    }

    /// 401 answers name each way that the route takes, in the order they are looked for; the
    /// consumers of the route are the only ones it lets through, unless it lists none.
    #[tokio::test]
    async fn challenges_and_allows_consumers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret"), "a shared secret").unwrap();
        let jwt = "[jwt.main]\nalgorithm = \"HS256\"\nsecret = { file = \"secret\" }\n";
        let consumers = consumers(jwt, dir.path()).await;
        let route = "[routes.api]\nrespond = { status = 204 }\n";
        let all = authentication(
            &format!(
                "{route}auth = {{ basic = true, api_key = {{ header = \"X-Token\" }}, jwt = \"main\", consumers = [\"alice\", \"auth0|42\"] }}\n{jwt}"
            ),
            &consumers,
        );
        let challenges: Vec<&str> = all
            .challenges
            .iter()
            .map(|challenge| challenge.to_str().unwrap())
            .collect();
        assert_eq!(
            challenges,
            [
                "ApiKey header=\"X-Token\"",
                "Bearer realm=\"wormway\"",
                "Basic realm=\"wormway\", charset=\"UTF-8\"",
            ]
        );
        assert!(all.allows(Some("alice")) && all.allows(Some("auth0|42")));
        assert!(!all.allows(Some("bob")) && !all.allows(Some("Alice")) && !all.allows(None));

        let open = authentication(&format!("{route}auth = {{ api_key = true }}\n"), &consumers);
        assert!(open.allows(Some("anyone")) && open.allows(None));
        let challenges: Vec<&str> = open
            .challenges
            .iter()
            .map(|challenge| challenge.to_str().unwrap())
            .collect();
        assert_eq!(challenges, ["ApiKey header=\"X-API-Key\""]);
    }

    /// Certificates count on the routes that take them, once the request carries nothing else,
    /// by the name in them; there is no challenge that asks for one.
    #[tokio::test]
    async fn takes_client_certificates() {
        let consumers = consumers(
            &format!("[consumers.alice]\napi_keys = [\"{TEST_KEY}\"]\n"),
            Path::new("."),
        )
        .await;
        let route = "[routes.api]\nrespond = { status = 204 }\n";
        // Validation of the listeners needs none here.
        let auth = authentication(
            &format!("{route}auth = {{ certificate = true, api_key = true }}\n"),
            &consumers,
        );
        let identity = |name: &str| ClientIdentity {
            certificate: Vec::new(),
            subject: String::new(),
            name: name.to_owned(),
            serial: String::new(),
            fingerprint: String::new(),
        };
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        let bob = identity("bob");
        let ok = |name: &str| Ok(name.to_owned());
        assert_eq!(check_request(&auth, &request, Some(&bob)).await, ok("bob"));
        let unnamed = check_request(&auth, &request, Some(&identity(""))).await;
        let refused = "certificate without a name that can be a header value";
        assert_eq!(unnamed, Err(refused));
        let none = check_request(&auth, &request, None).await;
        assert_eq!(none, Err("no credentials"));
        request.insert_header("X-API-Key", "test").unwrap();
        assert_eq!(
            check_request(&auth, &request, Some(&bob)).await,
            ok("alice")
        );

        let keys = authentication(&format!("{route}auth = {{ api_key = true }}\n"), &consumers);
        let request = RequestHeader::build("GET", b"/", None).unwrap();
        let ignored = check_request(&keys, &request, Some(&bob)).await;
        assert_eq!(ignored, Err("no credentials"));
        let certificates = authentication(
            &format!("{route}auth = {{ certificate = true }}\n"),
            &consumers,
        );
        assert!(certificates.challenges.is_empty());
    }

    /// Whoever has the name of a consumer that is turned off or has used up its traffic is
    /// refused, wherever the name is from; names of nobody in the configuration pass.
    #[tokio::test]
    async fn holds_names_to_their_consumers() {
        let text = format!(
            "[consumers.off]\nenabled = false\napi_keys = [\"{TEST_KEY}\"]\n\
             [consumers.spent]\nquota = {{ traffic = \"1B\" }}\n[consumers.fine]\n"
        );
        let consumers = consumers(&text, Path::new(".")).await;
        let spent = consumers.accounts.find("spent").unwrap();
        let counter = spent.counter(&"web".parse().unwrap());
        counter.add(wormway_runtime::Direction::Up, 1);
        let route = "[routes.api]\nrespond = { status = 204 }\n";
        let auth = authentication(
            &format!("{route}auth = {{ certificate = true, api_key = true }}\n"),
            &consumers,
        );
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        let by_name = async |name: &str| {
            let identity = ClientIdentity {
                certificate: Vec::new(),
                subject: String::new(),
                name: name.to_owned(),
                serial: String::new(),
                fingerprint: String::new(),
            };
            let request = RequestHeader::build("GET", b"/", None).unwrap();
            check_request(&auth, &request, Some(&identity)).await
        };
        assert_eq!(by_name("off").await, Err("consumer turned off"));
        assert_eq!(by_name("spent").await, Err("traffic quota used up"));
        assert_eq!(by_name("fine").await, Ok("fine".to_owned()));
        assert_eq!(by_name("elsewhere").await, Ok("elsewhere".to_owned()));
        request.insert_header("X-API-Key", "test").unwrap();
        let by_key = check_request(&auth, &request, None).await;
        assert_eq!(by_key, Err("consumer turned off"));
    }
}

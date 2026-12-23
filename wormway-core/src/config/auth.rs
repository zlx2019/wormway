//! Authentication: the settings that check JWTs, and what each route asks for.

use std::fmt;
use std::path::PathBuf;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{HeaderName, Name, Secret};

/// How the JWTs of an issuer are checked: their signature, with the algorithm and the key of
/// these settings, and their claims. Tokens must carry `exp` and must not have expired, nor be
/// used before `nbf` if they carry it, with 60 seconds of leeway for clocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Jwt {
    /// The algorithm that tokens must be signed with. Tokens that name another one are
    /// rejected, so that a public key never passes for a shared secret.
    pub algorithm: JwtAlgorithm,
    /// PEM file with the public key, or with a certificate of it, for the RS, PS, ES and EdDSA
    /// algorithms. Relative to the configuration file, and read whenever the configuration is
    /// applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PathBuf>,
    /// The shared secret of the HS algorithms: `{ env = "NAME" }` or `{ file = "path" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    /// The issuer that tokens must name in `iss`. Without it, any issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Audiences, one of which tokens must name in `aud`. Without it, any audience.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<String>,
    /// The claim whose value is the consumer, such as a user ID. Default: `"sub"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_claim: Option<String>,
}

impl Jwt {
    /// Returns the claim whose value is the consumer.
    pub fn consumer_claim(&self) -> &str {
        self.consumer_claim.as_deref().unwrap_or("sub")
    }
}

/// A signature algorithm of JWTs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum JwtAlgorithm {
    /// HMAC with SHA-256, with a shared secret.
    #[serde(rename = "HS256")]
    Hs256,
    /// HMAC with SHA-384, with a shared secret.
    #[serde(rename = "HS384")]
    Hs384,
    /// HMAC with SHA-512, with a shared secret.
    #[serde(rename = "HS512")]
    Hs512,
    /// RSASSA-PKCS1-v1_5 with SHA-256, with an RSA public key.
    #[serde(rename = "RS256")]
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384, with an RSA public key.
    #[serde(rename = "RS384")]
    Rs384,
    /// RSASSA-PKCS1-v1_5 with SHA-512, with an RSA public key.
    #[serde(rename = "RS512")]
    Rs512,
    /// RSASSA-PSS with SHA-256, with an RSA public key.
    #[serde(rename = "PS256")]
    Ps256,
    /// RSASSA-PSS with SHA-384, with an RSA public key.
    #[serde(rename = "PS384")]
    Ps384,
    /// RSASSA-PSS with SHA-512, with an RSA public key.
    #[serde(rename = "PS512")]
    Ps512,
    /// ECDSA with P-256 and SHA-256, with an EC public key.
    #[serde(rename = "ES256")]
    Es256,
    /// ECDSA with P-384 and SHA-384, with an EC public key.
    #[serde(rename = "ES384")]
    Es384,
    /// Ed25519, with an Ed25519 public key.
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl JwtAlgorithm {
    /// Whether the algorithm signs with a shared secret rather than a key pair.
    pub fn is_hmac(self) -> bool {
        matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
    }
}

/// The authentication of a route. Requests must show the credentials of a consumer in one of
/// the ways that are on, looked for in this order: an API key, a JWT, Basic authentication, then
/// a client certificate; the first that a request carries decides, and `forward` decides on
/// those that carry none. Requests without credentials, or with wrong ones, get 401; consumers
/// that `consumers` leaves out get 403. The upstream learns the consumer from header
/// `X-Consumer`, which Wormway removes from every request that arrives with one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RouteAuth {
    /// Basic authentication, with the name and the password of a consumer. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic: Option<bool>,
    /// An API key of a consumer: `true` for header `X-API-Key`, or `{ header = "..." }` for
    /// another header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ApiKeyAuth>,
    /// A JWT in `Authorization: Bearer`, checked with these JWT settings. Its consumer is the
    /// value of their `consumer_claim`, which need not name a consumer of the configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<Name>,
    /// The certificate that the client showed the listener, which must have `client_auth`. Its
    /// consumer is the common name of its subject, or else its first alternative name, which
    /// need not name a consumer of the configuration. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<bool>,
    /// An authentication service, such as Authelia, Authentik or oauth2-proxy, that is asked
    /// about every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<ForwardAuth>,
    /// The consumers that may pass: names of consumers, claim values of JWTs, names of client
    /// certificates, or what the authentication service tells. Without it, every consumer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<String>,
}

impl RouteAuth {
    /// Whether Basic authentication is on.
    pub fn basic(&self) -> bool {
        self.basic.unwrap_or(false)
    }

    /// Whether client certificates count.
    pub fn certificate(&self) -> bool {
        self.certificate.unwrap_or(false)
    }

    /// Whether consumers may come from elsewhere than the configuration.
    pub fn has_outside_consumers(&self) -> bool {
        self.jwt.is_some() || self.certificate() || self.forward.is_some()
    }

    /// Returns the header that API keys come in, if they are on.
    pub fn api_key_header(&self) -> Option<&str> {
        match &self.api_key {
            Some(ApiKeyAuth::On(true)) => Some(ApiKeyAuth::DEFAULT_HEADER),
            Some(ApiKeyAuth::Header(name)) => Some(name.as_str()),
            Some(ApiKeyAuth::On(false)) | None => None,
        }
    }
}

/// An authentication service that decides on requests. Wormway asks it with a GET request for
/// `path` that carries the headers of the request, cookies included, and tells its method and
/// target in `X-Forwarded-Method` and `X-Forwarded-Uri`, next to the other `X-Forwarded-*`
/// headers. A status from 200 to 299 lets the request pass; any other answer, such as a redirect
/// to a login page, goes to the client as it is. Cookies that the service sets reach the client
/// either way. When the service does not answer, the request gets 502 or 504.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ForwardAuth {
    /// The upstream of the service.
    pub upstream: Name,
    /// The path to ask for, with a query if needed, such as `"/api/authz/forward-auth"`.
    pub path: String,
    /// Headers of its answer to pass on to the upstream of the route, such as `Remote-User`.
    /// Those that clients send are removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copy_headers: Vec<HeaderName>,
    /// The header of its answer that names the consumer, such as `Remote-User`. Without it,
    /// requests pass without a consumer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_header: Option<HeaderName>,
}

/// Whether a route takes API keys, and from which header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiKeyAuth {
    /// From header `X-API-Key` when `true`, not at all when `false`, written as a boolean.
    On(bool),
    /// From this header, written as `{ header = "X-Token" }`.
    Header(HeaderName),
}

impl ApiKeyAuth {
    /// The header of API keys unless the route names another.
    pub const DEFAULT_HEADER: &str = "X-API-Key";
}

/// The table form of [`ApiKeyAuth`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKeyTable {
    /// The header.
    header: HeaderName,
}

impl Serialize for ApiKeyAuth {
    /// Writes the boolean or the table.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::On(on) => serializer.serialize_bool(*on),
            Self::Header(header) => ApiKeyTable {
                header: header.clone(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ApiKeyAuth {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ApiKeyVisitor)
    }
}

/// Reads [`ApiKeyAuth`] from a boolean or a table.
struct ApiKeyVisitor;

impl<'de> Visitor<'de> for ApiKeyVisitor {
    type Value = ApiKeyAuth;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("true, false, or a table with the header, such as { header = \"X-Token\" }")
    }

    /// Whether API keys come in the default header.
    fn visit_bool<E: de::Error>(self, on: bool) -> Result<ApiKeyAuth, E> {
        Ok(ApiKeyAuth::On(on))
    }

    /// The header that API keys come in.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ApiKeyAuth, A::Error> {
        let table = ApiKeyTable::deserialize(MapAccessDeserializer::new(map))?;
        Ok(ApiKeyAuth::Header(table.header))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ApiKeyAuth {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ApiKeyAuth".into()
    }

    /// A boolean, or a table with the header.
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let header = generator.subschema_for::<HeaderName>();
        schemars::json_schema!({
            "description": "true for API keys in header X-API-Key, or { header = \"...\" } for another header.",
            "anyOf": [
                { "type": "boolean" },
                {
                    "type": "object",
                    "properties": { "header": header },
                    "required": ["header"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// JWT settings name their algorithm as JWTs do, and take the consumer from `sub` unless
    /// they say otherwise.
    #[test]
    fn reads_and_writes_jwt_settings() {
        let jwt: Jwt = toml::from_str(
            "algorithm = \"RS256\"\npublic_key = \"keys/jwt.pub\"\nissuer = \"https://auth.example.com\"\naudience = [\"api\"]\n",
        )
        .unwrap();
        assert_eq!(jwt.algorithm, JwtAlgorithm::Rs256);
        assert!(!jwt.algorithm.is_hmac());
        assert_eq!(jwt.consumer_claim(), "sub");
        let json = serde_json::to_string(&jwt).unwrap();
        assert_eq!(
            json,
            r#"{"algorithm":"RS256","public_key":"keys/jwt.pub","issuer":"https://auth.example.com","audience":["api"]}"#
        );
        assert_eq!(serde_json::from_str::<Jwt>(&json).unwrap(), jwt);

        let hmac: Jwt = toml::from_str(
            "algorithm = \"HS512\"\nsecret = { env = \"JWT_SECRET\" }\nconsumer_claim = \"client_id\"\n",
        )
        .unwrap();
        assert!(hmac.algorithm.is_hmac());
        assert_eq!(hmac.secret, Some(Secret::Env("JWT_SECRET".to_owned())));
        assert_eq!(hmac.consumer_claim(), "client_id");
        let eddsa: Jwt = toml::from_str("algorithm = \"EdDSA\"\n").unwrap();
        assert_eq!(eddsa.algorithm, JwtAlgorithm::EdDsa);

        for text in [
            "algorithm = \"none\"\n",
            "algorithm = \"hs256\"\n",
            "algorithm = \"HS256\"\nleeway = 5\n",
        ] {
            assert!(toml::from_str::<Jwt>(text).is_err(), "{text}");
        }
    }

    /// API keys are on with `true`, in another header with a table, and off otherwise; the
    /// setting is written back in the form it was read.
    #[test]
    fn reads_and_writes_route_auth() {
        let read = |text: &str| toml::from_str::<RouteAuth>(text);
        let auth = read(
            "basic = true\napi_key = true\njwt = \"main\"\nconsumers = [\"alice\", \"auth0|42\"]\n",
        )
        .unwrap();
        assert!(auth.basic());
        assert_eq!(auth.api_key_header(), Some("X-API-Key"));
        assert_eq!(auth.jwt.as_ref().map(Name::as_str), Some("main"));
        assert_eq!(auth.consumers, ["alice", "auth0|42"]);
        let json = serde_json::to_string(&auth).unwrap();
        assert_eq!(
            json,
            r#"{"basic":true,"api_key":true,"jwt":"main","consumers":["alice","auth0|42"]}"#
        );
        assert_eq!(serde_json::from_str::<RouteAuth>(&json).unwrap(), auth);

        let header = read("api_key = { header = \"X-Token\" }\n").unwrap();
        assert!(!header.basic());
        assert_eq!(header.api_key_header(), Some("X-Token"));
        assert_eq!(
            serde_json::to_string(&header).unwrap(),
            r#"{"api_key":{"header":"X-Token"}}"#
        );
        assert_eq!(read("api_key = false\n").unwrap().api_key_header(), None);
        assert_eq!(RouteAuth::default().api_key_header(), None);

        for text in [
            "api_key = \"X-API-Key\"\n",
            "api_key = { header = \"X Token\" }\n",
            "api_key = { header = \"X-Token\", query = \"key\" }\n",
            "jwt = \"Main\"\n",
            "oidc = true\n",
        ] {
            assert!(read(text).is_err(), "{text}");
        }
    }
}

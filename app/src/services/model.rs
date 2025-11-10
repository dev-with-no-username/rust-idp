use biscuit::{SingleOrMultiple, Timestamp};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct AuthQueryParams {
    pub client_id: Option<String>,
    pub nonce: Option<String>,
    pub state: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub response_type: Option<String>,
    pub grant_type: Option<String>,
    pub scope: Option<String>,
}

#[derive(Serialize)]
pub struct Metadata {
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub authorization_endpoint: String, 
    pub end_session_endpoint: String,
    pub jwks_uri: String,
    pub issuer: String,
    pub idtoken_signing_algs: Vec<String>,
    // Poste Profile
    pub logout_endpoint: String,
    pub sts_token_endpoint: String
}

#[derive(Serialize)]
pub struct ClientCredentialsResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    pub token_type: String
}

#[derive(Serialize)]
pub struct TokenResponse {
	pub access_token: String,
	pub refresh_token: String,
	pub id_token: String,
	pub issued_token_type: String,
	pub token_type: String,
	pub expires_in: i64,
	pub expiry: DateTime<Utc>, // Utc
	pub scope: String,
	// token objects
	// access_token: *token.Token,
	// idtoken: *token.Token
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    // pub aud: String,         // Optional. Audience
    // pub exp: usize,          // Required (validate_exp defaults to true in validation). Expiration time (as UTC timestamp)
    // pub iat: usize,          // Optional. Issued at (as UTC timestamp)
    // pub iss: String,         // Optional. Issuer
    // pub nbf: usize,          // Optional. Not Before (as UTC timestamp)
    // pub sub: String,         // Optional. Subject (whom token refers to)
    // pub jti: String,         // Optional. JWT id
    pub pippo: String,
    pub act: Option<String>
}

#[derive(Serialize)]
pub struct JWKResponse {
    pub keys: Vec<JWKKey>
}

#[derive(Serialize)]
pub struct JWKKey {
    pub kty: String,
    pub n: String,
    pub e: String,
    pub alg: String,
    pub kid: String,
    #[serde(rename = "use")]
    pub usage: String,
}

impl Default for JWKKey {
    fn default() -> Self {
        JWKKey {
            kty: String::new(),
            n: String::new(),
            e: String::new(),
            alg: String::new(),
            kid: String::new(),
            usage: String::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct State {
    pub client_id: String,
    pub user: User,
}

impl Default for State {
    fn default() -> Self {
        State { 
            client_id: "".to_string(), 
            user: User { 
                subject: "".to_string(), 
                name: "".to_string(), 
                family_name: "".to_string(), 
                fiscal_number: "".to_string(), 
            }, 
        }
    }
  }

#[derive(Debug, Serialize, Deserialize)]
pub struct User {
    pub subject: String,
	pub name: String,
	pub family_name: String,
	pub fiscal_number: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ExchangeClaims {
    pub iss: Option<String>,
    pub sub: Option<String>,
    pub aud: Option<SingleOrMultiple<String>>,
    pub exp: Option<Timestamp>,
    pub nbf: Option<Timestamp>,
    pub iat: Option<Timestamp>,
    pub jti: Option<String>,
    pub may_act: MayAct,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MayAct {
    pub subject: String,
    pub issuer: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JWSHeaders {
    pub alg: Option<String>,
    pub jku: Option<String>,
    pub jwk: Option<String>,
    pub kid: Option<String>,
    pub x5u: Option<String>,
    pub x5c: Option<String>,
    pub x5t: Option<String>,
    pub typ: Option<String>,
    pub cty: Option<String>,
    pub crit: Option<String>,
}

impl Default for JWSHeaders {
    fn default() -> Self {
        JWSHeaders { 
            alg: None, 
            jku: None, 
            jwk: None, 
            kid: None, 
            x5u: None, 
            x5c: None, 
            x5t: None, 
            typ: None, 
            cty: None, 
            crit: None 
        }
    }
}
use std::{collections::HashMap, fs::File, io::Write};
use actix_web::{web::Data, HttpRequest};
use base64::{prelude::BASE64_STANDARD, engine::general_purpose::URL_SAFE, Engine as _};
use biscuit::{jws::Secret, ClaimsSet, RegisteredClaims, Timestamp, JWT};
use chrono::{Duration, Utc};
use log::{debug, error};
use num_bigint::BigUint;
use opentelemetry::{trace::{Span, Status}, KeyValue};
use rsa::{pkcs1::DecodeRsaPrivateKey, traits::PublicKeyParts, RsaPrivateKey, RsaPublicKey};
use uuid::Uuid;

use crate::{
    configuration::config::Configuration, 
    observability::observability::{create_child_span, ObsSpan}, 
    services::{handler::{ACCESS_TOKEN_TYPE, ID_TOKEN_TYPE, JWT_TOKEN_TYPE, REFRESH_TOKEN_TYPE}, 
    model::{Claims, ExchangeClaims, JWKKey, JWSHeaders, MayAct, State, TokenResponse, User}}, 
    store::{mongo::mongo::KeyPairs, store::Store}
};

pub async fn validate_client_credentials(client_id: &str, client_secret: &str, db: &Data<Store>, obs: &ObsSpan) -> bool {
    let mut span = create_child_span(
        obs,
        Status::Ok, 
        vec![
            KeyValue::new("client_id", String::from(client_id)),
            KeyValue::new("client_secret", String::from(client_secret))
        ],
        "validate_client_credentials event".to_string(), 
        vec![
            KeyValue::new("client_id", String::from(client_id)),
            KeyValue::new("client_secret", String::from(client_secret))
        ]
    );

    let validate = db.get_client_secret(client_id, client_secret).await;
    match validate {
        Ok(val) => {
            debug!("Client credentials validated: {val}");
            if val != "" {
                return true;
            }
            return false;
        },
        Err(err) => {
            debug!("Error validating client credentials {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error validating client credentials".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return false;
        },
    }
}

pub fn extract_key_pair_by_client_id(keys: Vec<KeyPairs>, client_id: String) -> KeyPairs {
    let exact_key = keys.iter().find(|key| key.client_id == client_id).unwrap();
    KeyPairs{
        client_id: exact_key.client_id.clone(),
        client_secret: exact_key.client_secret.clone(),
        key_id: exact_key.key_id.clone(),
        private_key: exact_key.private_key.clone(),
    }
}

pub async fn forge_access_token(
    cfg: &Data<Configuration>, db: &Data<Store>, client_id: String, actor: String, obs: &ObsSpan
) -> Result<String, Box<dyn std::error::Error>> {
    let mut span = create_child_span(
        obs,
        Status::Ok, 
        vec![KeyValue::new("client_id", client_id.clone())],
        "forge_access_token event".to_string(), 
        vec![KeyValue::new("client_id", client_id.clone())]
    );

    let mut claims = ClaimsSet::<Claims> {
        registered: RegisteredClaims {
            issuer: Some("iss".to_string()), // iss
            subject: Some("sub".to_string()), // sub
            audience: Some(biscuit::SingleOrMultiple::Single(client_id.clone())), // aud
            expiry: Some((Utc::now() + Duration::hours(1)).into()), // exp
            not_before: Some((Utc::now() - Duration::days(10)).into()), // nbf
            issued_at: Some(Timestamp::from(Utc::now())), // iat
            id: Some(Uuid::new_v4().to_string()), // jti
        },
        // "private" is a field that accepts custom claims
        private: Claims {
            pippo: "pippo".to_string(),
            act: None
        }
    };

    if actor != "" {
        claims.private.act = HashMap::new().insert("sub", actor)
    }

    // retrieve key pairs from db, to extract a private key starting from a random kid
    let key_pairs;
    match db.as_ref().get_key_pairs().await {
        Ok(val) => {
            if val.len() == 0 {
                error!("Error::forge_access_token: key_pairs are void");
                create_child_span(
                    &obs,
                    Status::error("forge_access_token: key_pairs are void".to_string()), 
                    vec![KeyValue::new("error", "forge_access_token: key_pairs are void".to_string())],
                    "error".to_string(), 
                    vec![KeyValue::new("error", "forge_access_token: key_pairs are void".to_string())]
                ).end();
                span.end();
                return Err(format!("Error::forge_access_token: key_pairs are void").into());
            }
            key_pairs = val;
        },
        Err(err) => {
            error!("Error::forge_access_token: retrieving key_pairs from db: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error retrieving key_pairs from db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(err);
        },
    }
    let one_key = extract_key_pair_by_client_id(key_pairs, client_id);
    let private_key_path = extract_private_key(cfg, &one_key).unwrap();
    let secret = Secret::rsa_keypair_from_file(&private_key_path).unwrap();

    let jwt = JWT::new_decoded(From::from(
        biscuit::jws::RegisteredHeader {
            algorithm: biscuit::jwa::SignatureAlgorithm::RS256,
            key_id: Some(one_key.key_id),
            ..Default::default()
        }),claims.clone());
    
    let access_token = jwt.into_encoded(&secret).unwrap().unwrap_encoded().to_string();

    // saving user data in db using access_token as key and State struct as value, so that /userinfo can find it
    let state = State {
        client_id: one_key.client_id,
        user: User{
            subject: "nonloso".to_string(),
            name: "Mario".to_string(),
            family_name: "Rossi".to_string(),
            fiscal_number: Uuid::new_v4().to_string(),
        },
    };
    let res = db.set_byte_array_with_ttl(
        &access_token, 
        serde_json::to_vec(&state).unwrap().as_ref()
    ).await;
    match res {
        Ok(_) => {},
        Err(err) => {
            debug!("Error::forge_access_token: saving client state with access_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error saving client state in db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(format!("Error::forge_access_token: saving client state with access_token: {}", err).into());
        },
    }

    span.end();
    Ok(access_token)
}

pub async fn forge_refresh_token(
    cfg: &Data<Configuration>, db: &Data<Store>, client_id: String, obs: &ObsSpan
) -> Result<String, Box<dyn std::error::Error>> {
    let mut span = create_child_span(
        obs,
        Status::Ok, 
        vec![KeyValue::new("client_id", client_id.clone())],
        "forge_refresh_token event".to_string(), 
        vec![KeyValue::new("client_id", client_id.clone())]
    );

    let claims = ClaimsSet::<Claims> {
        registered: RegisteredClaims {
            issuer: Some("iss".to_string()), // iss
            subject: Some("sub".to_string()), // sub
            audience: Some(biscuit::SingleOrMultiple::Single(client_id.clone())), // aud
            expiry: Some((Utc::now() + Duration::hours(24)).into()), // exp
            not_before: Some((Utc::now() - Duration::days(10)).into()), // nbf
            issued_at: Some(Timestamp::from(Utc::now())), // iat
            id: Some(Uuid::new_v4().to_string()), // jti
        },
        // "private" is a field that accepts custom claims
        private: Claims {
            pippo: "pippo".to_string(),
            act: None
        }
    };

    // retrieve key pairs from db, to extract a private key starting from a random kid
    let key_pairs;
    match db.as_ref().get_key_pairs().await {
        Ok(val) => {
            if val.len() == 0 {
                error!("Error::forge_refresh_token: key_pairs are void");
                create_child_span(
                    &obs,
                    Status::error("key_pairs are void".to_string()), 
                    vec![KeyValue::new("error", "error key_pairs are void".to_string())],
                    "error".to_string(), 
                    vec![KeyValue::new("error", "error key_pairs are void".to_string())]
                ).end();
                span.end();
                return Err(format!("Error::forge_refresh_token: key_pairs are void").into());
            }
            key_pairs = val;
        },
        Err(err) => {
            error!("Error::forge_refresh_token: retrieving key_pairs from db: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error retrieving key_pairs from db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(err);
        },
    }
    let one_key = extract_key_pair_by_client_id(key_pairs, client_id);
    let private_key_path = extract_private_key(cfg, &one_key).unwrap();
    let secret = Secret::rsa_keypair_from_file(&private_key_path).unwrap();

    let jwt = JWT::new_decoded(From::from(
        biscuit::jws::RegisteredHeader {
            algorithm: biscuit::jwa::SignatureAlgorithm::RS256,
            key_id: Some(one_key.key_id),
            ..Default::default()
        }),claims.clone());
    
    let refresh_token = jwt.into_encoded(&secret).unwrap().unwrap_encoded().to_string();

    // saving user data in db using refresh_token as key and State struct as value, so that /userinfo can find it
    let state = State {
        client_id: one_key.client_id,
        user: User{
            subject: "nonloso".to_string(),
            name: "Mario".to_string(),
            family_name: "Rossi".to_string(),
            fiscal_number: Uuid::new_v4().to_string(),
        },
    };
    let res = db.set_byte_array_with_ttl(
        &refresh_token, 
        serde_json::to_vec(&state).unwrap().as_ref()
    ).await;
    match res {
        Ok(_) => {},
        Err(err) => {
            debug!("Error::forge_refresh_token: saving client state with refresh_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error saving client state in db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(format!("Error::forge_refresh_token: saving client state with refresh_token: {}", err).into());
        },
    }

    span.end();
    Ok(refresh_token)
}

pub async fn forge_id_token(
    cfg: &Data<Configuration>, db: &Data<Store>, client_id: String, actor: String, obs: &ObsSpan
) -> Result<String, Box<dyn std::error::Error>> {
    let mut span = create_child_span(
        obs,
        Status::Ok, 
        vec![KeyValue::new("client_id", client_id.clone())],
        "forge_id_token event".to_string(), 
        vec![KeyValue::new("client_id", client_id.clone())]
    );

    let mut claims = ClaimsSet::<Claims> {
        registered: RegisteredClaims {
            issuer: Some("iss".to_string()), // iss
            subject: Some("sub".to_string()), // sub
            audience: Some(biscuit::SingleOrMultiple::Single(client_id.clone())), // aud
            expiry: Some((Utc::now() + Duration::hours(1)).into()), // exp
            not_before: Some((Utc::now() - Duration::days(10)).into()), // nbf
            issued_at: Some(Timestamp::from(Utc::now())), // iat
            id: Some(Uuid::new_v4().to_string()), // jti
        },
        // "private" is a field that accepts custom claims
        private: Claims {
            pippo: "pippo".to_string(),
            act: None
        }
    };

    if actor != "" {
        claims.private.act = HashMap::new().insert("sub", actor)
    }

    // retrieve key pairs from db, to extract a private key starting from a random kid
    let key_pairs;
    match db.as_ref().get_key_pairs().await {
        Ok(val) => {
            if val.len() == 0 {
                error!("Error::forge_id_token: key_pairs are void");
                create_child_span(
                    &obs,
                    Status::error("key_pairs are void".to_string()), 
                    vec![KeyValue::new("error", "error key_pairs are void".to_string())],
                    "error".to_string(), 
                    vec![KeyValue::new("error", "error key_pairs are void".to_string())]
                ).end();
                span.end();
                return Err(format!("Error::forge_id_token: key_pairs are void").into());
            }
            key_pairs = val;
        },
        Err(err) => {
            error!("Error::forge_id_token: retrieving key_pairs from db: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error retrieving key_pairs from db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(err);
        },
    }
    let one_key = extract_key_pair_by_client_id(key_pairs, client_id);
    let private_key_path = extract_private_key(cfg, &one_key).unwrap();
    let secret = Secret::rsa_keypair_from_file(&private_key_path).unwrap();

    let jwt = JWT::new_decoded(From::from(
        biscuit::jws::RegisteredHeader {
            algorithm: biscuit::jwa::SignatureAlgorithm::RS256,
            key_id: Some(one_key.key_id),
            ..Default::default()
        }),claims.clone());
    
    let id_token = jwt.into_encoded(&secret).unwrap().unwrap_encoded().to_string();
    
    span.end();
    Ok(id_token)
}

pub async fn forge_userinfo_token(
    cfg: &Data<Configuration>, db: &Data<Store>, client_id: String
) -> Result<String, Box<dyn std::error::Error>> {
    let claims = ClaimsSet::<Claims> {
        registered: RegisteredClaims {
            issuer: Some("iss".to_string()), // iss
            subject: Some("sub".to_string()), // sub
            audience: Some(biscuit::SingleOrMultiple::Single(client_id.clone())), // aud
            expiry: Some((Utc::now() + Duration::hours(1)).into()), // exp
            not_before: Some((Utc::now() - Duration::days(10)).into()), // nbf
            issued_at: Some(Timestamp::from(Utc::now())), // iat
            id: Some(Uuid::new_v4().to_string()), // jti
        },
        // "private" is a field that accepts custom claims
        private: Claims {
            pippo: "pippo".to_string(),
            act: None
        }
    };

    // retrieve key pairs from db, to extract a private key starting from a random kid
    let key_pairs;
    match db.as_ref().get_key_pairs().await {
        Ok(val) => {
            if val.len() == 0 {
                error!("Error::forge_id_token: key_pairs are void");
                return Err(format!("Error::forge_id_token: key_pairs are void").into());
            }
            key_pairs = val;
        },
        Err(err) => {
            error!("Error::forge_id_token: retrieving key_pairs from db: {err}");
            return Err(err);
        },
    }
    let one_key = extract_key_pair_by_client_id(key_pairs, client_id);
    let private_key_path = extract_private_key(cfg, &one_key).unwrap();
    let secret = Secret::rsa_keypair_from_file(&private_key_path).unwrap();

    let jwt = JWT::new_decoded(From::from(
        biscuit::jws::RegisteredHeader {
            algorithm: biscuit::jwa::SignatureAlgorithm::RS256,
            key_id: Some(one_key.key_id),
            ..Default::default()
        }),claims.clone());
    
    let userinfo_token = jwt.into_encoded(&secret).unwrap().unwrap_encoded().to_string();
    
    Ok(userinfo_token)
}

pub struct BasicAuth {
    pub client_id: String,
    pub client_secret: String,
    pub ok: bool
}

pub fn basic_auth(req: &HttpRequest) -> BasicAuth {
    let authorization = req.headers().get("Authorization").ok_or("").unwrap().to_str().unwrap();
    if authorization == "" {
        return BasicAuth{
            client_id: "".to_string(),
            client_secret: "".to_string(),
            ok: false,
        }
    }

    let prefix = "Basic ";

    if authorization.len() < prefix.len() || authorization.chars()
        .skip(authorization.len())
        .take(authorization.len() - 1)
        .collect::<String>() != prefix {
            return BasicAuth {
                client_id: "".to_string(),
                client_secret: "".to_string(),
                ok: false,
            }
    }

    let decoded_string = BASE64_STANDARD.decode(
        authorization.chars()
        .take(authorization.len() - prefix.len())
        .collect::<String>()
    ).unwrap();

    let decoded_to_string = String::from_utf8(decoded_string).unwrap();
    let mut sp = decoded_to_string.trim().splitn(2, ':');
    let username = sp.next().unwrap();
    let password = sp.next().unwrap();

    return BasicAuth{
        client_id: username.to_string(),
        client_secret: password.to_string(),
        ok: true,
    }
}

#[allow(unused_assignments)] // for "pem" variable
#[allow(unused_variables)] // for "pub_key" variable
pub async fn try_parse_exchange_token_claims(
    cfg: &Data<Configuration>, db: &Data<Store>, token_name: &str, token_value: &str, token_type: &str, obs: &ObsSpan
) -> Result<ExchangeClaims, Box<dyn std::error::Error>> {
    let claims: ExchangeClaims;

    let mut signed_headers = JWSHeaders::default();
    match parse_signed(token_value.to_string()) {
        Ok(val) => {
            signed_headers = val;
        },
        Err(err) => {
            return Err(format!("Error parse_signed jws: {err}").into());
        },
    }
    let kid = signed_headers.kid.unwrap();

    let mut pub_key = JWKKey::default();
    if token_type == ACCESS_TOKEN_TYPE || token_type == ID_TOKEN_TYPE || token_type == REFRESH_TOKEN_TYPE {
        let mut key_pair = KeyPairs::default();
        match db.get_priv_key_by_kid(&kid).await {
            Ok(val) => {
                key_pair = val;
            },
            Err(err) => {
                error!("Error: key with {kid} not found {err}");
                return Err(format!("Error get_priv_key_by_kid: {err}").into());
            },
        }

        match extract_public_key(cfg, key_pair, obs) {
            Ok(val) => {
                pub_key = val;
            },
            Err(err) => {
                error!("Error: {err} extracting public_key");
                return Err(format!("Error extracting public_key: {err}").into());
            },
        }
    } else if token_type == JWT_TOKEN_TYPE {
        // extract claims from jws
        error!("Error: cannot read claims from {token_name} token");
        // 
        // if, from extracted claims, the "may_act" claim exists, then checks if it is founded in
        //     federatedIssuers using claims.Issuer as input
        error!("Error: {token_name} is issued by an untrusted issuer");
        // else
        //     checks if it is founded in supportedPlatforms using claims.Issuer as input
        error!("Error: {token_name} is issued by an untrusted support platform");
        // 
        // if kid != "" && kid != iss.SignatureKey.KeyID, return error
        error!("Error: cannot verify {token_name} signature: {kid} key is not within 'iss.ID' trusted keys");
        // 
        // pub_key = iss.SignatureKey
    }

    // extract claims using pub_key
    let tkn = JWT::<ClaimsSet<ExchangeClaims>, biscuit::Empty>::new_encoded(&token_value);
    let sec = Secret::RSAModulusExponent { 
        n: pub_key.n.parse::<BigUint>().unwrap(), 
        e: pub_key.e.parse::<BigUint>().unwrap() 
    };
    let jws = tkn.into_decoded(
        &sec,biscuit::jwa::SignatureAlgorithm::HS256
    ).unwrap().unwrap_decoded();

    claims = ExchangeClaims {
        iss: jws.1.registered.issuer,
        sub: jws.1.registered.subject,
        aud: jws.1.registered.audience,
        exp: jws.1.registered.expiry,
        nbf: jws.1.registered.not_before,
        iat: jws.1.registered.issued_at,
        jti: jws.1.registered.id,
        may_act: MayAct {
            subject: "".to_string(),
            issuer: None,
        },
    };

    Ok(claims)
}

#[allow(unused_assignments)] // for "header" variable
pub fn parse_signed(input: String) -> Result<JWSHeaders, Box<dyn std::error::Error>> {
    let parts = biscuit::Compact::decode(&input).parts;
    if parts.len() != 3 {
        error!("Error: compact JWS format must have three parts");
        return Err(format!("Error: compact JWS format must have three parts").into());
    }

    let mut header = vec![];
    match BASE64_STANDARD.decode(&parts[0]) {
        Ok(val) => {
            header = val
        },
        Err(err) => {
            return Err(format!("Error decoding header: {err}").into());
        },
    }

    // let mut _payload = vec![];
    // match BASE64_STANDARD.decode(&parts[1]) {
    //     Ok(val) => {
    //         _payload = val
    //     },
    //     Err(err) => {
    //         return Err(format!("Error decoding payload: {err}").into());
    //     },
    // }

    // let mut _signature = vec![];
    // match BASE64_STANDARD.decode(&parts[1]) {
    //     Ok(val) => {
    //         _signature = val
    //     },
    //     Err(err) => {
    //         return Err(format!("Error decoding signature: {err}").into());
    //     },
    // }

    let jws_header: Result<JWSHeaders, serde_json::Error> = serde_json::from_slice(&header);
    let mut res = JWSHeaders::default();
    match jws_header {
        Ok(val) => {
            debug!("Parsed signed header value: {:#?}", val);
            res = val;
        },
        Err(err) => {
            error!("Parsed signed header error: {err}");
        }
    }
    Ok(res)
}

#[allow(unused_assignments)] // for "pem" variable
pub fn extract_public_key(cfg: &Data<Configuration>, key_pair: KeyPairs, obs: &ObsSpan) -> Result<JWKKey, Box<dyn std::error::Error>> {
    let mut span = create_child_span(
        obs,
        Status::Ok, 
        vec![KeyValue::new("key_pair", key_pair.key_id.clone())],
        "extract_public_key event".to_string(), 
        vec![KeyValue::new("event name", "event value")]
    );

    // Parse the PEM data
    let mut pem = pem::Pem::new("", "");
    match pem::parse(&key_pair.private_key) {
        Ok(val) => {
            pem = val;
        },
        Err(err) => {
            debug!("Error parsing PEM: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error parsing PEM".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return Err(format!("Error parsing PEM: {err}").into());
        },
    }

    // Decode the RSA private key
    // 
    // You can recognize PEM encoded PKCS#8 keys because they don’t have an algorithm name in the type label, e.g.:
    // -----BEGIN PRIVATE KEY-----
    // while PEM encoded PKCS#1 keys, have an algorithm name in the type label, like this:
    // -----BEGIN RSA PRIVATE KEY-----
    // 
    let private_key = RsaPrivateKey::from_pkcs1_der(&pem.contents()).expect("Failed to decode RSA private key");
    let public_key = RsaPublicKey::from(&private_key);

    // Extract the modulus (n) and exponent (e) and convert to BASE64 cause this is the expected representation
    let n = public_key.n();
    let encoded_n = URL_SAFE.encode(n.to_bytes_be());
    let e = public_key.e();
    let encoded_e = URL_SAFE.encode(e.to_bytes_be());

    span.end();

    Ok(
        JWKKey{ 
            kty: cfg.jwk.kty.clone(), 
            n: encoded_n, 
            e: encoded_e, 
            alg: cfg.jwk.alg.clone(), 
            kid: key_pair.key_id.clone(), 
            usage: cfg.jwk.usage.clone(), 
        }
    )
}

#[allow(unused_assignments)] // for "pem" variable
pub fn extract_private_key(_cfg: &Data<Configuration>, key_pair: &KeyPairs) -> Result<String, Box<dyn std::error::Error>> {
    // Parse the PEM data
    let mut pem = pem::Pem::new("", "");
    match pem::parse(&key_pair.private_key) {
        Ok(val) => {
            pem = val;
        },
        Err(err) => {
            debug!("Error parsing PEM: {err}");
            return Err(format!("Error parsing PEM: {err}").into());
        },
    }

    // Create a file .der with the content of pem private key, cause the "biscuit" library can get
    // the private key only from a .der file
    let file_path = "priv_key.der";
    let mut file = File::create(file_path)?;

    // Write the string content to the file
    match file.write_all(&pem.contents()) {
        Ok(_) => {
            debug!("DER file written successfully")
        },
        Err(err) => {
            debug!("Error creating DER file of private key: {err}");
            return Err(format!("Error creating DER file of private key: {err}").into());
        },
    }

    Ok(file_path.to_string())
}

pub async fn create_token_exchange_response(
    cfg: &Data<Configuration>, db: &Data<Store>, actor: String, requested_token_type: &str, client_id: String, obs: &ObsSpan
) -> TokenResponse {
    let mut issued_token_type = String::new();
    
    let mut access_token = String::new();
    if requested_token_type == "" || requested_token_type == ACCESS_TOKEN_TYPE || requested_token_type == REFRESH_TOKEN_TYPE {
        access_token = forge_access_token(cfg, db, client_id.clone(), actor.clone(), obs).await.unwrap();
        issued_token_type = ACCESS_TOKEN_TYPE.to_string();
    }

    let mut id_token = String::new();
    if requested_token_type == ID_TOKEN_TYPE || requested_token_type == JWT_TOKEN_TYPE {
        id_token = forge_id_token(cfg, db, client_id.clone(), actor, obs).await.unwrap();
        issued_token_type = ID_TOKEN_TYPE.to_string();
    }

    let mut refresh_token = String::new();
    if requested_token_type == REFRESH_TOKEN_TYPE {
        refresh_token = forge_refresh_token(cfg, db, client_id, obs).await.unwrap();
        issued_token_type = REFRESH_TOKEN_TYPE.to_string();
    }

    let token_type = String::from("JWS");
    // TODO: manca l'if per cambiare il token type da JWS a JWE

    TokenResponse{
        access_token,
        refresh_token,
        id_token,
        issued_token_type,
        token_type,
        expires_in: (Utc::now() + Duration::hours(1)).timestamp(),
        expiry: Utc::now() + Duration::hours(1),
        scope: "".to_string(),
    }
}
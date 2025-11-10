use actix_web::{get, post, web::{self, Data, Query}, HttpRequest, HttpResponse, Responder};

use chrono::{Duration, Utc};
use log::{debug, error};
use opentelemetry::{trace::{Span, Status}, KeyValue};
use uuid::Uuid;

use crate::{
    configuration::config::Configuration, observability::observability::{create_child_span, create_span, ObsSpan}, services::model::{
        AuthQueryParams, JWKKey, JWKResponse, Metadata
    }, store::store::Store, utils::utils::{
        basic_auth, create_token_exchange_response, extract_public_key, 
        forge_access_token, forge_id_token, forge_refresh_token, forge_userinfo_token, 
        try_parse_exchange_token_claims, validate_client_credentials
    }
};

use super::model::{ClientCredentialsResponse, State, TokenResponse};

pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const REFRESH_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:refresh_token";
pub const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

#[get("/liveness")]
pub async fn liveness() -> impl Responder {
    HttpResponse::Ok().body("Liveness probe")
}

#[get("/readiness")]
pub async fn readiness() -> impl Responder {
    HttpResponse::Ok().body("Readiness probe")
}

#[get("/.well-known/openid-configuration")]
pub async fn well_known(cfg: Data<Configuration>) -> impl Responder {
    // quelli che non sono 'ingress address' vogliono il 'service address' del pod perchè sono chiamate
    // interne da hermodr all'idp. Questi address devono essere assoluti quindi 'http://....'
    // 
    // il campo "issuer" solitamente corrisponde all'indirizzo accedibile esternamente (fqdn), nel mio caso l'ingress, ma molto spessp
    // gli idp non gestiscono 2 indirizzi differenti, 1 per le chiamate interne al cluster e 1 per le chiamate esterne al cluster,
    // bensì viene fatta una gestione di questo tipo a livello di dns (su k3d nel pod "coredns" è possibile configurare questo) e
    // come issuer viene inserito l'fqdn relativo all'indirizzo accedibile esternamente, sarà poi il coredns a tradurre le chiamate
    // esterne in chiamate interne
    let mut obs = create_span(
        &cfg, "well-known".to_string(), Status::Ok, 
        vec![],
        "well-known".to_string()
    );

    let well_known_configuration = Metadata{
        token_endpoint: "http://rust-idp.security.svc.cluster.local/token".to_string(),
        userinfo_endpoint: "http://rust-idp.security.svc.cluster.local/userinfo".to_string(),
        authorization_endpoint: "http://rust-idp.lvh.me/auth".to_string(), // ingress address
        end_session_endpoint: "".to_string(), // ingress address
        jwks_uri: "http://rust-idp.security.svc.cluster.local/jwks".to_string(),
        issuer: "iss".to_string(), 
        idtoken_signing_algs: vec!["RS256".to_string(), "ES256".to_string()],
        // PT Profile
        logout_endpoint: "http://rust-idp.lvh.me/logout".to_string(), // ingress address
        sts_token_endpoint: "http://rust-idp.security.svc.cluster.local/token".to_string()
    };

    obs.span.end();

    HttpResponse::Ok().json(web::Json(well_known_configuration))
}

#[get("/jwks")]
pub async fn jwks(db: Data<Store>, cfg: Data<Configuration>) -> impl Responder {
    // to generate a .pem file:
    // 1. generate a .der file using "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform der -out private_key.der" command
    // 2. convert .der to .pem using "openssl rsa -inform DER -in private_key.der -out jwk_key.pem" command
    // 3. to make it insertable as a string in .json, use "awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' <NOMEFILE.PEM>" command
    // that places "\n" escaping character and return the one-line .pem
    // 
    // to obtain a jwk from a .der file execute below commands:
    // 1. openssl rsa -inform DER -in private_key.der -out jwk_key.pem
    // 2. cat jwk_key.pem
    // 3. go to https://russelldavies.github.io/jwk-creator/ and paste the value of jwk_key.pem,
    // selecting 'signing', 'RS256', 'KIDVALUE' that in my case is 'pippo'

    let mut obs = create_span(
        &cfg, "jwks".to_string(), Status::Ok, 
        vec![],
        "jwks".to_string()
    );

    let key_pairs = db.as_ref().get_key_pairs().await;
    match &key_pairs {
        Ok(key_pairs) => {
            if key_pairs.len() == 0 {
                return HttpResponse::Unauthorized().finish()
            }
        },
        Err(err) => {
            error!("Error getting key_pairs: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error getting key_pairs".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            HttpResponse::Unauthorized().finish();
        },
    }

    let mut jwk_keys: Vec<JWKKey> = vec![];

    for key in key_pairs.unwrap() {
        let pub_key = extract_public_key(&cfg, key, &obs);
        match pub_key {
            Ok(val) => {
                jwk_keys.push(val);
            },
            Err(err) => {
                error!("Error extracting public key: {err}");
                create_child_span(
                    &obs,
                    Status::error(err.to_string()), 
                    vec![KeyValue::new("error", err.to_string())],
                    "error extracting public key".to_string(), 
                    vec![KeyValue::new("error", err.to_string())]
                ).end();
                obs.span.end();
                HttpResponse::Unauthorized().finish();
            },
        }        
    }

    // old version that works
    // let jwk_set = JWKResponse{
    //     keys: vec![
    //         JWKKey{ 
    //             kty: "RSA".to_string(), 
    //             n: "uKNZcRfnQreiHEf7TFh0sZGLqq1lSzl8hkkDXvpnGzV6qAiav3h6PA45ipt8tDegZ5vhKlhE8CfRZU8vqGd7bK8FGCO1PHMuu8tutu7dCJUH9KWXlICN-oS0_gUCb5qEsTZbKsCIofEocLIHns0MX1p6qHuKMruKx0CTLyrBGszj9AzTo6dBnL6C99X5F0EZO3rkUqSvkB05lsvblJP7cdamigDC4N4cx_OqcAP7DUXhetIAQzrX1UMzLhyhKJtI2uLiZljdJQ6D3fBzKSM_CwBG5CXY0AuzToUJCzXmFl2opiCt2st7pO4HObneg0c22q9mqliJfNPBx63GDbKW2Q".to_string(), 
    //             e: "AQAB".to_string(), 
    //             alg: "RS256".to_string(), 
    //             kid: "pippo".to_string(), 
    //             usage: "sig".to_string(), 
    //         }
    //     ]
    // };

    let jwk_set = JWKResponse {
        keys: jwk_keys
    };

    obs.span.end();

    HttpResponse::Ok().json(web::Json(jwk_set))
}

#[get("/auth")]
pub async fn auth(query: Query<AuthQueryParams>, db: Data<Store>, cfg: Data<Configuration>) -> impl Responder {
    // TODO: qui in teoria andrebbe mostrata una pagina html in cui inserire username e password
    // per fare l'autenticazione presso l'idp

    let mut obs = create_span(
        &cfg, "auth".to_string(), Status::Ok, 
        vec![],
        "auth".to_string()
    );

    let client_id = &query.client_id.clone().unwrap_or("".to_string());
    if client_id == "" {
        return HttpResponse::BadRequest().body("Query parameter 'client_id' is void");
    }
    let state = &query.state.clone().unwrap_or("".to_string());
    if state == "" {
        return HttpResponse::BadRequest().body("Query parameter 'state' is void");
    }
    let redirect_uri = &query.redirect_uri.clone().unwrap_or("".to_string());
    if redirect_uri == "" {
        return HttpResponse::BadRequest().body("Query parameter 'redirect_uri' is void");
    }

    // if the scope is == "offline_access" then the idp needs to remember this so that
    // after, when calling /token with "grant_type=authorization_code", it needs to
    // add "refresh_token" to the response -> TODO
    let scope = &query.scope.clone().unwrap_or("".to_string());
    if scope == "offline_access" {
        // save this information for later use
    }

    // let nonce = &query.nonce;
    // let code_challenge = &query.code_challenge;
    // let grant_type = &query.grant_type;

    // check if client_id exists
    let val = db.as_ref().get_string(client_id).await;
    match val {
        Ok(val) => {
            if val == "" {
                return HttpResponse::Unauthorized().finish()
            }
        },
        Err(err) => {
            error!("Error checking client_id: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error checking client_id".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            HttpResponse::Unauthorized().finish();
        },
    }

    // write to db
    let code = Uuid::new_v4();
    let res = db.as_ref().set_string_with_ttl(code.to_string().as_str(), state.clone()).await;
    match res {
        Ok(_) => {},
        Err(err) => {
            error!("Error saving client state: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error saving client state".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            HttpResponse::Unauthorized().finish();
        },
    }

    let redirect = format!("{redirect_uri}?code={code}&state={state}");
    debug!("Successfully redirected");

    obs.span.end();

    HttpResponse::Found().insert_header(("location", redirect)).finish()
}

#[post("/token")]
pub async fn token(req_body: String, req: HttpRequest, db: Data<Store>, cfg: Data<Configuration>) -> impl Responder {
    let mut obs = create_span(
        &cfg, "token".to_string(), Status::Ok, 
        vec![],
        "token".to_string()
    );

    let mut grant_type = "";
    let mut client_id = "";
    let mut client_secret = "";
    // the authorization code received from the authorization server
    let mut code = "";

    // extract query parameters as key-value pairs that are such as: "client_id=client1&" and are in the
    // body cause authorization server use "application/x-www-form-urlencoded" as response type
    for pair in req_body.split('&') {
        let mut key_value = pair.trim().splitn(2, '=');
        match (key_value.next(), key_value.next()) {
            (Some(key), Some(value)) => {
                match key {
                    "grant_type" => grant_type = value,
                    "client_id" => client_id = value,
                    "client_secret" => client_secret = value,
                    "code" => code = value,
                    _ => ()
                }
            },
            (Some(_), None) => println!("Missing key-value pairs"),
            (None,_) => println!("Missing key-value pairs"),
        }
    }

    match grant_type {
        "authorization_code" => {
            handle_authorization_code(client_id, client_secret, code, db, cfg, &mut obs).await
        },
        "client_credentials" => {
            handle_client_credentials(client_id, client_secret, db, cfg, &obs).await
        },
        "refresh_token" => {
            // in this case the client wants to refresh an access_token that has been expired
            // so it returns a new access_token to maintain connection established.
            // 
            // The refresh token is more sensitive than access token cause lives longer than 
            // the latter, so a technique to ensure the refresh token is to invalidate even
            // the refresh token when calling this endpoint, so when client requests a new
            // access token, the idp returns even a new refresh token, so that if an hacker
            // stole the previous refresh token, then we can see that there is a problem
            // cause our app cannot obtain a new access token, because the hacker has been
            // used it already and this gives us an alert to intervene; while maintaining
            // always the same refersh token doesn't give us any alert about some theft
            handle_client_credentials(client_id, client_secret, db, cfg, &obs).await
        },
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            handle_token_exchange(&req_body, req, db, cfg, &obs).await
        },
        _ => {
            HttpResponse::Ok().json(web::Json("Successfully authorized"))
        }
    }
}

#[allow(unused_assignments)]
async fn handle_authorization_code(
    client_id: &str, client_secret: &str, code: &str, db: Data<Store>, cfg: Data<Configuration>, obs: &mut ObsSpan
) -> HttpResponse {
    let mut span = create_child_span(
        obs, Status::Ok, 
        vec![],
        "handle_authorization_code".to_string(),
        vec![KeyValue::new("event key", "event value")],
    );

    let validated = validate_client_credentials(client_id, client_secret, &db, &obs).await;
    if !validated {
        HttpResponse::Unauthorized().finish();
    }

    if code == "" {
        HttpResponse::Unauthorized().finish();
    }

    // create access token
    let forged_access_token = forge_access_token(
        &cfg, &db, client_id.to_string(), "".to_string(), obs
    ).await;
    let mut access_token = String::new();
    match forged_access_token {
        Ok(val) => access_token = val,
        Err(err) => {
            error!("Error forging access_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error forging access_token".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            return HttpResponse::BadRequest().body(format!("Error forging access_token: {err}"));
        },
    }

    // create id token
    let forged_id_token = forge_id_token(
        &cfg, &db, client_id.to_string(), "".to_string(), obs
    ).await;
    let mut id_token = String::new();
    match forged_id_token {
        Ok(val) => id_token = val,
        Err(err) => {
            error!("Error forging id_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error forging id_token".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            return HttpResponse::BadRequest().body(format!("Error forging id_token: {err}"));
        },
    }
    
    // create token response
    let token_response = TokenResponse {
        access_token,
        refresh_token: "".to_string(),
        id_token,
        issued_token_type: "".to_string(),
        token_type: "".to_string(),
        expires_in: (Utc::now() + Duration::seconds(3600)).timestamp(),
        expiry: Utc::now() + Duration::hours(1),
        scope: "".to_string(),
    };

    span.end();

    HttpResponse::Ok().json(web::Json(token_response))
}

#[allow(unused_assignments)]
async fn handle_client_credentials(
    client_id: &str, client_secret: &str, db: Data<Store>, cfg: Data<Configuration>, obs: &ObsSpan
) -> HttpResponse {
    let mut span = create_child_span(
        &obs, Status::Ok, 
        vec![],
        "handle_client_credentials".to_string(),
        vec![KeyValue::new("event key", "event value")],
    );

    let validated = validate_client_credentials(client_id, client_secret, &db, &obs).await;
    if !validated {
        HttpResponse::Unauthorized().finish();
    }

    // create access_token
    let forged_access_token = forge_access_token(
        &cfg, &db, client_id.to_string(), "".to_string(), obs
    ).await;
    let mut access_token = String::new();
    match forged_access_token {
        Ok(val) => access_token = val,
        Err(err) => {
            error!("Error forging access_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error forging access_token".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return HttpResponse::BadRequest().body(format!("Error forging access_token: {err}"));
        },
    }

    // create refresh_token
    let forged_refresh_token = forge_refresh_token(
        &cfg, &db, client_id.to_string(), obs
    ).await;
    let mut refresh_token = String::new();
    match forged_refresh_token {
        Ok(val) => refresh_token = val,
        Err(err) => {
            error!("Error forging refresh_token: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error forging refresh_token".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            span.end();
            return HttpResponse::BadRequest().body(format!("Error forging refresh_token: {err}"));
        },
    }

    // create client_credentials response
    let client_credentials = ClientCredentialsResponse {
        access_token,
        refresh_token,
        expires_in: 10000,
        token_type: "Bearer".to_string(),
    };

    span.end();

    HttpResponse::Ok().json(web::Json(client_credentials))
}

async fn handle_token_exchange(
    req_body: &String, req: HttpRequest, db: Data<Store>, cfg: Data<Configuration>, obs: &ObsSpan
) -> HttpResponse {
    // ci sono 2 modi (consultabili qui https://hermodr-docs.apps.gen3gpazne.cloudsvil.poste.it/docs/flows/sts/)
    // per eseguire il token exchange e nella modalità "on behalf of" ci sono, a sua volta, 2 modi per eseguirlo:
    // nel caso dell'RFC 7523 viene scambiato un token per un altro, mentre nel caso dell'RFC 8693 vengono scambiati 2 token
    // per uno soltanto, ad esempio quando un operatore di sportello (che ha un token staccato da un idp) deve operare per conto
    // del cliente (che ha un token staccato da un altro idp), passa entrambi questi token, che per l'operatore equivale all'
    // "actor_token" e per il cliente al "subject_token", ad hermodr e poi hermodr li passa all'idp con cui lui comunica
    // (nel nostro caso equivale a quello del cliente) che, dopo aver validato il token, ne stacca un altro e lo restituisce.
    // Raramente gli idp implementano entrambe le modalità "on behalf of" (ad es. Azure fa solo RFC 7523), ma può accadere.
    let mut span = create_child_span(
        obs, Status::Ok, 
        vec![],
        "handle_token_exchange".to_string(),
        vec![KeyValue::new("event key", "event value")],
    );
    
    let basic_auth = basic_auth(&req);
    if !basic_auth.ok {
        return HttpResponse::Unauthorized().body("Header 'Authorization' is not present");
    }

    let validated = validate_client_credentials(
        &basic_auth.client_id, &basic_auth.client_secret, &db, &obs
    ).await;
    if !validated {
        HttpResponse::Unauthorized().finish();
    }

    let mut subject_token = "";
    let mut subject_token_type = "";
    let mut actor_token = "";
    let mut actor_token_type = "";
    let mut requested_token_type = "";

    // extract query parameters as key-value pairs that are such as: "client_id=client1&" and are in the
    // body cause authorization server use "application/x-www-form-urlencoded" as response type
    for pair in req_body.split('&') {
        let mut key_value = pair.trim().splitn(2, '=');
        match (key_value.next(), key_value.next()) {
            (Some(key), Some(value)) => {
                match key {
                    "subject_token" => subject_token = value,
                    "subject_token_type" => subject_token_type = value,
                    "actor_token" => actor_token = value,
                    "actor_token_type" => actor_token_type = value,
                    "requested_token_type" => requested_token_type = value,
                    _ => ()
                }
            },
            (Some(_), None) => println!("Missing key-value pairs"),
            (None,_) => println!("Missing key-value pairs"),
        }
    }

    if subject_token == "" {
        HttpResponse::Unauthorized().body("No subject_token in request");
    }
    if subject_token_type == "" {
        HttpResponse::Unauthorized().body("No subject_token_type in request");
    }
    if subject_token_type != ACCESS_TOKEN_TYPE && 
        subject_token_type != REFRESH_TOKEN_TYPE && 
        subject_token_type != ID_TOKEN_TYPE &&
        subject_token_type != JWT_TOKEN_TYPE
    {
        HttpResponse::Unauthorized().body("The provided subject_token_type is not supported");
    }

    if actor_token != "" {
        if actor_token_type == "" {
            HttpResponse::Unauthorized().body("No actor_token_type in request");
        }

        if actor_token_type != ACCESS_TOKEN_TYPE && 
            actor_token_type != REFRESH_TOKEN_TYPE && 
            actor_token_type != ID_TOKEN_TYPE &&
            actor_token_type != JWT_TOKEN_TYPE
        {
            HttpResponse::Unauthorized().body("The provided actor_token_type is not supported");
        }
    } else if actor_token_type != "" {
        HttpResponse::Unauthorized().body("The actor_token_type MUST NOT be in request");
    }

    let subject_token_claims = try_parse_exchange_token_claims(
        &cfg, &db, "subject_token", subject_token, subject_token_type, &obs
    ).await.unwrap();

    let mut actor = String::new();
    if actor_token != "" {
        if subject_token_claims.may_act.subject == "" {
            HttpResponse::Unauthorized().body("The 'may_act' claim is missing or malformed");
        }

        let actor_token_claims = try_parse_exchange_token_claims(
            &cfg, &db, "actor_token", actor_token, actor_token_type, &obs
        ).await.unwrap();
        if actor_token_claims.may_act.subject != subject_token_claims.may_act.subject {
            HttpResponse::Unauthorized().body("The actor token does not match 'may_act' claim");
        }

        let mut expected_issuer = subject_token_claims.may_act.issuer.unwrap();
		if expected_issuer == "" {
			expected_issuer = "s.issuer".to_string()
		}

        if actor_token_claims.iss.unwrap() != expected_issuer {
            HttpResponse::Unauthorized().body("The actor token does not match 'may_act' claim");
        }

        actor = actor_token_claims.may_act.subject
    }

    if requested_token_type != "" && 
        requested_token_type != ACCESS_TOKEN_TYPE &&
        requested_token_type != REFRESH_TOKEN_TYPE && 
        requested_token_type != ID_TOKEN_TYPE &&
        requested_token_type != JWT_TOKEN_TYPE
    {
        HttpResponse::Unauthorized().body("The provided requested_token_type is not supported");
    }

    let response = create_token_exchange_response(
        &cfg, &db, actor, requested_token_type, basic_auth.client_id, obs
    ).await;

    span.end();

    HttpResponse::Ok().json(web::Json(response))
}

// /userinfo needs an upstream after it, because its the upstream that needs user info and this endpoint
// is called when the upstream needs all user info other than id token info, cause the id token that is
// returned in the azcode flow, contains some user info but only relative to the identity in general
// and not all the user info that this /userinfo returns
#[get("/userinfo")]
#[allow(unused_assignments)] // needed to quiet state_struct
pub async fn userinfo(req: HttpRequest, db: Data<Store>, cfg: Data<Configuration>) -> impl Responder {
    let mut obs = create_span(
        &cfg, "userinfo".to_string(), Status::Ok, 
        vec![],
        "userinfo".to_string()
    );

    // get 'bearer' token
    let authorization = req.headers().get("Authorization").ok_or("").unwrap().to_str().unwrap();
    if authorization == "" {
        create_child_span(
            &obs,
            Status::error("Header 'Authorization' is not present".to_string()), 
            vec![],
            "get 'Authorization' header".to_string(), 
            vec![KeyValue::new("error", "Header 'Authorization' is not present".to_string())]
        ).end();
        obs.span.end();
        return HttpResponse::BadRequest().body("Header 'Authorization' is not present");
    }

    // check if client_id exists
    let parts: Vec<&str> = authorization.split(" ").collect();
    if parts.len() != 2 {
        create_child_span(
            &obs,
            Status::error("Malformed 'Authorization' header".to_string()), 
            vec![],
            "checking parts of header".to_string(), 
            vec![KeyValue::new("error", "Malformed 'Authorization' header".to_string())]
        ).end();
        obs.span.end();
        return HttpResponse::BadRequest().body("Malformed 'Authorization' header");
    }
    if parts[0] != "Bearer" {
        create_child_span(
            &obs,
            Status::error("No 'Bearer' in 'Authorization' header".to_string()), 
            vec![],
            "check 'Bearer' header".to_string(), 
            vec![KeyValue::new("error", "No 'Bearer' in 'Authorization' header".to_string())]
        ).end();
        obs.span.end();
        return HttpResponse::BadRequest().body("No 'Bearer' in 'Authorization' header");
    }

    let access_token = parts[1];
    debug!("access_token: {access_token}");
    
    // get userinfo from database and set to user_info variable
    let get_user_info = db.as_ref().get_byte_array(access_token).await;
    let mut user_info = vec![];
    match get_user_info {
        Ok(val) => user_info = val,
        Err(err) => {
            error!("Error getting userinfo from db: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error getting userinfo from db".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            return HttpResponse::BadRequest().body(format!("Error getting userinfo from db: {err}"));
        },
    }
    
    // transform from Vec<u8> retrieved from db to State struct using serde_json
    let deserialized_struct = serde_json::from_slice(&user_info);
    let mut state_struct = State::default();
    match deserialized_struct {
        Ok(val) => {
            debug!("Deserialized_struct value: {:#?}", val);
            state_struct = val;
        },
        Err(err) => {
            error!("Deserialized_struct error: {err}");
            create_child_span(
                &obs,
                Status::error(err.to_string()), 
                vec![KeyValue::new("error", err.to_string())],
                "error deserializing db state struct".to_string(), 
                vec![KeyValue::new("error", err.to_string())]
            ).end();
            obs.span.end();
            return HttpResponse::BadRequest().body(format!("Error deserializing struct: {err}"));
        }
    }

    let response_type = "json";

    if response_type == "json" {
        obs.span.end();
        return HttpResponse::Ok().json(web::Json(state_struct))
    } else {
        let forged_userinfo_token = forge_userinfo_token(
            &cfg, &db, state_struct.client_id.to_string()
        ).await;
        let mut userinfo_token = String::new();
        match forged_userinfo_token {
            Ok(val) => userinfo_token = val,
            Err(err) => {
                error!("Error forging userinfo_token: {err}");
                create_child_span(
                    &obs,
                    Status::error(err.to_string()), 
                    vec![KeyValue::new("error", err.to_string())],
                    "error forging userinfo_token".to_string(), 
                    vec![KeyValue::new("error", err.to_string())]
                ).end();
                obs.span.end();
                return HttpResponse::BadRequest().body(format!("Error forging userinfo_token: {err}"));
            },
        }

        obs.span.end();
        HttpResponse::Ok().insert_header(("Content-Type", "application/jwt")).json(web::Json(userinfo_token))
    }
}
use crate::AppState;
use axum::body::Bytes;
use axum::{
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
    Json,
};
use josekit::jwe::{alg::rsaes::RsaesJweAlgorithm, JweHeader};
use josekit::jws::alg::rsassa::RsassaJwsAlgorithm;
use josekit::jws::JwsHeader;
use josekit::jwt::{self, JwtPayload};
use serde_json::{json, Value};
use std::env;
use std::sync::Arc;

pub fn mle_decrypt_payload(
    encrypted_payload: String,
    app_state: &AppState,
) -> Result<Bytes, String> {
    println!("MLE Decrypt payload");
    let server_private_key = &app_state.app_private_key;
    let decrypter = RsaesJweAlgorithm::RsaOaep256
        .decrypter_from_pem(server_private_key.as_bytes())
        .map_err(|e| format!("Failed to create decrypter : {}", e))?;
    let (decrypted_bytes, jwe_header) =
        josekit::jwe::deserialize_compact(&encrypted_payload, &decrypter)
            .map_err(|e| format!("Failed to decrypt JWE: {}", e))?;

    println!("Decrypting JWE is done!");

    let client_id = jwe_header
        .key_id()
        .ok_or_else(|| "Missing 'kid' in JWE header".to_string())?;

    println!("Client ID from JWE header: {}", client_id);

    let client_config = app_state
        .client_configs
        .get(client_id)
        .ok_or_else(|| format!("Client config not found for client_id: {}", client_id))?;

    let client_public_key = &client_config.client_public_key;
    let signed_token = String::from_utf8(decrypted_bytes.clone())
        .map_err(|e| format!("Failed to convert decrypted bytes to string: {}", e))?;
    println!("Verifying JWS signature...");

    let verifier = RsassaJwsAlgorithm::Rs256
        .verifier_from_pem(client_public_key.as_bytes())
        .map_err(|e| format!("Failed to create verifier: {}", e))?;

    let (verified_payload, _jws_header) = jwt::decode_with_verifier(&signed_token, &verifier)
        .map_err(|e| format!("Failed to verify JWS: {}", e))?;

    println!("JWS verification successful!");

    let content = verified_payload
        .claim("data")
        .ok_or_else(|| "Missing 'data' claim in payload".to_string())?;
    let content_str = serde_json::to_string(content)
        .map_err(|e| format!("Failed to serialize data claim: {}", e))?;

    Ok(Bytes::from(content_str))
}

pub fn mle_encrypt_payload(
    content: Value,
    client_id: &str,
    app_state: &AppState,
) -> Result<String, String> {
    println!("MLE Encrypt payload");

    let client_config = app_state
        .client_configs
        .get(client_id)
        .ok_or_else(|| format!("Client config not found for client_id: {}", client_id))?;
    let client_public_key = &client_config.client_public_key;
    let mut jwt_payload = JwtPayload::new();
    jwt_payload
        .set_claim("data", Some(content))
        .map_err(|e| format!("Failed to set claim: {}", e))?;

    println!("Signing JWT with server private key...");

    let signer = RsassaJwsAlgorithm::Rs256
        .signer_from_pem(app_state.app_private_key.as_bytes())
        .map_err(|e| format!("Failed to create signer: {}", e))?;
    let jws_header = JwsHeader::new();
    let signed_token = jwt::encode_with_signer(&jwt_payload, &jws_header, &signer)
        .map_err(|e| format!("Failed to sign JWT: {}", e))?;

    println!("JWT signing done!");
    println!("Encrypting JWT with client public key...");

    let mut jwe_header = JweHeader::new();
    jwe_header.set_token_type("JWT");
    jwe_header.set_content_encryption("A256GCM");
    jwe_header.set_key_id(client_id);

    let encrypter = RsaesJweAlgorithm::RsaOaep256
        .encrypter_from_pem(client_public_key.as_bytes())
        .map_err(|e| format!("Failed to create encrypter: {}", e))?;

    let encrypted_token =
        josekit::jwe::serialize_compact(signed_token.as_bytes(), &jwe_header, &encrypter)
            .map_err(|e| format!("Failed to encrypt JWE: {}", e))?;
    println!("JWE encryption done!");

    Ok(encrypted_token)
}

pub async fn mle_middleware(
    State(app_state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let (parts, body) = request.into_parts();
    let body_bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };
    let body_str = std::str::from_utf8(&body_bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    let json_value: Value = serde_json::from_str(body_str).map_err(|_| StatusCode::BAD_REQUEST)?;
    let jwt = json_value["jwt"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
    let decrypted_bytes = mle_decrypt_payload(jwt.to_string(), &app_state).map_err(|e| {
        eprintln!("Decryption error in middleware: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    println!("Decryption of the Request success.");
    let new_body = Body::from(decrypted_bytes);
    let request = Request::from_parts(parts, new_body);

    Ok(next.run(request).await)
}

// Mock Handlers :

pub async fn decrypt_payload_mock(
    State(app_state): State<Arc<AppState>>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    println!("Entered Decrypt_payload handler");

    let content_to_decrypt = payload["content"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
    let decrypted_content = mle_decrypt_payload(content_to_decrypt.to_string(), &app_state)
        .map_err(|e| {
            eprintln!("Decryption error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let decrypted_str = String::from_utf8(decrypted_content.to_vec())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({
        "decrypted": decrypted_str,
        "status": "success"
    })))
}

pub async fn encrypt_payload_mock(
    State(app_state): State<Arc<AppState>>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    println!("Entered Encrypt_payload handler");

    let client_id = payload["client_id"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let content = payload["content"].clone();
    if content.is_null() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let encrypted_content = mle_encrypt_payload(content, client_id, &app_state).map_err(|e| {
        eprintln!("Encryption error: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(json!({
        "encrypted": encrypted_content,
        "status": "success"
    })))
}

pub async fn simulate_client_request(
    State(app_state): State<Arc<AppState>>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    println!("Entered simulate_client_request handler");

    let client_id = payload["client_id"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let content = payload["content"].clone();
    if content.is_null() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let client_private_key =
        env::var("TESTING_CLIENT_PRIVATE_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    println!("Client signing with private key...");

    let mut jwt_payload = JwtPayload::new();
    jwt_payload
        .set_claim("data", Some(content))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let signer = RsassaJwsAlgorithm::Rs256
        .signer_from_pem(client_private_key.as_bytes())
        .map_err(|e| {
            eprintln!("Failed to create signer: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let jws_header = JwsHeader::new();
    let signed_token =
        jwt::encode_with_signer(&jwt_payload, &jws_header, &signer).map_err(|e| {
            eprintln!("Failed to sign JWT: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    println!("Client signing done!");

    let mut jwe_header = JweHeader::new();
    jwe_header.set_token_type("JWT");
    jwe_header.set_content_encryption("A256GCM");
    jwe_header.set_key_id(client_id);

    println!("Client encrypting with server public key...");

    let encrypter = RsaesJweAlgorithm::RsaOaep256
        .encrypter_from_pem(app_state.app_public_key.as_bytes())
        .map_err(|e| {
            eprintln!("Failed to create encrypter: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let encrypted_token =
        josekit::jwe::serialize_compact(signed_token.as_bytes(), &jwe_header, &encrypter).map_err(
            |e| {
                eprintln!("Failed to encrypt JWE: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            },
        )?;

    println!("Client JWE encryption done!");

    Ok(Json(json!({
        "encrypted": encrypted_token,
        "status": "success"
    })))
}

pub async fn simulate_client_decrypt_response(
    State(app_state): State<Arc<AppState>>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    println!("Entered simulate_client_decrypt_response handler");

    let encrypted_response = payload["encrypted_response"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let client_private_key = payload["client_private_key"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;

    println!("Client decrypting with private key...");

    let decrypter = RsaesJweAlgorithm::RsaOaep256
        .decrypter_from_pem(client_private_key.as_bytes())
        .map_err(|e| {
            eprintln!("Failed to create decrypter: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let (decrypted_bytes, _jwe_header) =
        josekit::jwe::deserialize_compact(encrypted_response, &decrypter).map_err(|e| {
            eprintln!("Failed to decrypt JWE: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    println!("Client JWE decryption done!");

    let signed_token = String::from_utf8(decrypted_bytes.to_vec())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    println!("Client verifying server signature...");

    let verifier = RsassaJwsAlgorithm::Rs256
        .verifier_from_pem(app_state.app_public_key.as_bytes())
        .map_err(|e| {
            eprintln!("Failed to create verifier: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let (verified_payload, _jws_header) = jwt::decode_with_verifier(&signed_token, &verifier)
        .map_err(|e| {
            eprintln!("Failed to verify JWS: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    println!("Client JWS verification successful!");

    let content = verified_payload
        .claim("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(json!({
        "decrypted": content,
        "status": "success"
    })))
}

/*

// "content": {
    //     "matrix_one": {
    //         "rows": 2,
    //         "cols": 3,
    //         "matrix_values": [
    //             [
    //                 3,
    //                 2,
    //                 4
    //             ],
    //             [
    //                 5,
    //                 6,
    //                 7
    //             ]
    //         ]
    //     },
    //     "matrix_two": {
    //         "rows": 3,
    //         "cols": 2,
    //         "matrix_values": [
    //             [
    //                 2,
    //                 3
    //             ],
    //             [
    //                 5,
    //                 6
    //             ],
    //             [
    //                 7,
    //                 8
    //             ]
    //         ]
    //     }
    // }

*/

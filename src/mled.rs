use josekit::{
    JoseError,
    jwe::{
        ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW,
        RSA_OAEP, RSA_OAEP_256,
        A128GCMKW, A192GCMKW, A256GCMKW,
        JweDecrypter,JweEncrypter,JweHeader
    },
    jws::{
        ES256, ES384, ES512,
        EdDSA,
        HS256, HS384, HS512,
        RS256, RS384, RS512,
        JwsVerifier,JwsSigner,JwsHeader
    },
    jwt,
};
use std::collections::HashMap;
use std::sync::Arc;
use serde_json::{Map, Value};
use anyhow::anyhow;

type VerifierCache =
    HashMap<(String, String), Arc<dyn JwsVerifier + Send + Sync>>;

fn create_jwe_decrypter(
    private_key_pem: &str,
    alg: &str,
) -> Result<Box<dyn JweDecrypter + Send + Sync>, JoseError> {
    let pem_bytes = private_key_pem.as_bytes();
    let decrypter: Box<dyn JweDecrypter + Send + Sync> = match alg {
        "RSA-OAEP" =>
            Box::new(RSA_OAEP.decrypter_from_pem(pem_bytes)?),
        "RSA-OAEP-256" =>
            Box::new(RSA_OAEP_256.decrypter_from_pem(pem_bytes)?),
        "ECDH-ES" =>
            Box::new(ECDH_ES.decrypter_from_pem(pem_bytes)?),
        "ECDH-ES+A128KW" =>
            Box::new(ECDH_ES_A128KW.decrypter_from_pem(pem_bytes)?),
        "ECDH-ES+A192KW" =>
            Box::new(ECDH_ES_A192KW.decrypter_from_pem(pem_bytes)?),
        "ECDH-ES+A256KW" =>
            Box::new(ECDH_ES_A256KW.decrypter_from_pem(pem_bytes)?),
        "A128GCMKW" =>
            Box::new(A128GCMKW.decrypter_from_bytes(pem_bytes)?),
        "A192GCMKW" =>
            Box::new(A192GCMKW.decrypter_from_bytes(pem_bytes)?),
        "A256GCMKW" =>
            Box::new(A256GCMKW.decrypter_from_bytes(pem_bytes)?),
        _ => {
            return Err(JoseError::InvalidJweFormat(
                anyhow!("Unsupported JWE alg: {}", alg),
            ))
        }
    };
    Ok(decrypter)
}

fn create_jws_verifier(
    public_key_pem: &str,
    alg: &str,
) -> Result<Arc<dyn JwsVerifier + Send + Sync>, JoseError> {
    let pem_bytes = public_key_pem.as_bytes();
    let verifier: Box<dyn JwsVerifier + Send + Sync> = match alg {
        "RS256" => Box::new(RS256.verifier_from_pem(pem_bytes)?),
        "RS384" => Box::new(RS384.verifier_from_pem(pem_bytes)?),
        "RS512" => Box::new(RS512.verifier_from_pem(pem_bytes)?),
        "ES256" => Box::new(ES256.verifier_from_pem(pem_bytes)?),
        "ES384" => Box::new(ES384.verifier_from_pem(pem_bytes)?),
        "ES512" => Box::new(ES512.verifier_from_pem(pem_bytes)?),
        "HS256" => Box::new(HS256.verifier_from_bytes(pem_bytes)?),
        "HS384" => Box::new(HS384.verifier_from_bytes(pem_bytes)?),
        "HS512" => Box::new(HS512.verifier_from_bytes(pem_bytes)?),
        "EdDSA" => Box::new(EdDSA.verifier_from_pem(pem_bytes)?),
        _ => {
            return Err(JoseError::InvalidJwsFormat(
                anyhow!("Unsupported JWS alg: {}", alg),
            ))
        }
    };
    Ok(Arc::from(verifier))
}

pub fn process_incoming_mle(
    input_bytes: &[u8],
    private_key_pem: &str,
    public_keys: &HashMap<String, String>,
    cached_verifiers: &mut VerifierCache,
) -> Result<Vec<u8>, JoseError> {
    let input_str = std::str::from_utf8(input_bytes)
        .map_err(|e| JoseError::InvalidJweFormat(e.into()))?;

    let outer_header = jwt::decode_header(input_str)?;
    let alg = outer_header
        .claim("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            JoseError::InvalidJweFormat(anyhow!(
                "Missing or invalid alg in outer header"
            ))
        })?;

    let decrypter = create_jwe_decrypter(private_key_pem, alg)?;
    let (inner_jwt_str, _) =
        josekit::jwe::deserialize_compact(input_str, &*decrypter)?;

    let inner_header = jwt::decode_header(&inner_jwt_str)?;
    let kid = inner_header
        .claim("kid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            JoseError::InvalidJwsFormat(anyhow!(
                "Missing kid in inner JWS header"
            ))
        })?;

    let inner_alg = inner_header
        .claim("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            JoseError::InvalidJwsFormat(anyhow!(
                "Missing alg in inner JWS header"
            ))
        })?;

    let public_key_pem = public_keys.get(kid).ok_or_else(|| {
        JoseError::InvalidJwsFormat(anyhow!("Unknown kid: {}", kid))
    })?;

    let cache_key = (kid.to_string(), inner_alg.to_string());
    let verifier = cached_verifiers
        .entry(cache_key)
        .or_insert_with(|| {
            create_jws_verifier(public_key_pem, inner_alg).unwrap()
        })
        .clone();

    let (verified_payload, _) =
        jwt::decode_with_verifier(&inner_jwt_str, &*verifier)?;

    let claims_map: &Map<String, Value> = verified_payload.claims_set();
    let json = serde_json::to_vec(claims_map)
        .map_err(|e| JoseError::InvalidJwtFormat(e.into()))?;

    Ok(json)
}

pub fn process_outgoing_mle(
    input_bytes: &[u8],
    signing_private_key_pem: &str,
    sender_kid: &str,
    recipient_kid: &str,
    public_keys: &HashMap<String, String>,
) -> Result<Vec<u8>, JoseError> {
    // 1) Input must be valid UTF-8 JSON bytes (opaque to JWS/JWE)
    let payload_str = std::str::from_utf8(input_bytes)
        .map_err(|e| JoseError::InvalidJwtFormat(e.into()))?;

    // 2) Create JWS signer (your private key)
    let signer: Box<dyn JwsSigner + Send + Sync> =
        Box::new(RS256.signer_from_pem(signing_private_key_pem.as_bytes())?);

    // 3) Build JWS header
    let mut jws_header = JwsHeader::new();
    jws_header.set_algorithm("RS256");
    jws_header.set_key_id(sender_kid);

    // 4) Sign → compact JWS (string)
    let signed_jws = josekit::jws::serialize_compact(
        payload_str.as_bytes(),
        &jws_header,
        &*signer,
    )?;

    // 5) Fetch recipient public key (for encryption)
    let recipient_public_key = public_keys.get(recipient_kid).ok_or_else(|| {
        JoseError::InvalidJweFormat(anyhow!("Unknown recipient kid: {}", recipient_kid))
    })?;

    // 6) Create JWE encrypter (recipient public key)
    let encrypter: Box<dyn JweEncrypter + Send + Sync> =
        Box::new(RSA_OAEP_256.encrypter_from_pem(
            recipient_public_key.as_bytes(),
        )?);

    // 7) Build JWE header (content encryption is declared here)
    let mut jwe_header = JweHeader::new();
    jwe_header.set_algorithm("RSA-OAEP-256");
    jwe_header.set_content_encryption("A256GCM");
    jwe_header.set_key_id(recipient_kid);

    // 8) Encrypt signed JWS → compact JWE
    let encrypted_jwe = josekit::jwe::serialize_compact(
        signed_jws.as_bytes(),
        &jwe_header,
        &*encrypter,
    )?;

    Ok(encrypted_jwe.into_bytes())
}
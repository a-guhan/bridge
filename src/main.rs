mod bridge_configs;
mod mled;
use axum::{
    body::Bytes,
    Router, Json,
    routing::{get, post},
    extract::State,
    http::{StatusCode},
};
use serde::{Serialize, Deserialize};
use std::net::SocketAddr;
use std::sync::Arc;
use bridge_configs::{load_bridge_configs,BridgeConfigs};

#[derive(Deserialize)]
struct CallerEncryptedRequest {
    payload : Bytes, // how effective is this usage of bytes?
}
#[derive(Serialize)]
struct BridgeEncryptedResponse {
    status_code : u8,
    response : String,
}

#[tokio::main]
async fn main() -> Result<(),Box<dyn std::error::Error>> { // dyn -> dynamic patcher
    // One time BridgeContext config building!
    let bridge_configs = load_bridge_configs().map_err(
        |e| {
            eprintln!("Error during initialization: {}",e);
            e
        }
    )?;
    println!("Configurations loaded successfully for {} clients", bridge_configs.clients_configs.len());

    let shared_context = Arc::new(bridge_configs);

    let application = Router::new()
        .route("/health",get(health_check))
        .route("/bridge",post(process_caller_req))
        .with_state(Arc::clone(&shared_context));
    let address = SocketAddr::from(([127,0,0,1], 3000));
    println!("Bridge proxy is listening on {}", address);

    axum::Server::bind(&address)
        .serve(application.into_make_service()) //Need better understanding on this factory!
        .await?;
    Ok(())
}

// handlers we have!

async fn process_caller_req(
    State(context): State<Arc<BridgeConfigs>>,
    Json(req): Json<CallerEncryptedRequest>,
) -> Result<(StatusCode, Json<BridgeEncryptedResponse>), StatusCode> {
    let str_payload = std::str::from_utf8(&req.payload)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let _client_cfg = context
        .clients_configs
        .get("client_1")
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let response = BridgeEncryptedResponse {
        status_code: 200,
        response: str_payload.to_owned(),
    };
    Ok((StatusCode::OK, Json(response)))
}


async fn health_check () -> StatusCode {
    StatusCode::OK
}
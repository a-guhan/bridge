use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    http::{Response, StatusCode},
    middleware::Next,
    response::Json,
    routing::{get, post},
    Router,
};
use std::io::stdin;

use axum::middleware;
use josekit::jwe::{alg::rsaes::RsaesJweAlgorithm, JweHeader};
use josekit::jws::{alg::rsassa::RsassaJwsAlgorithm, JwsHeader};
use josekit::jwt::{self, JwtPayload};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
mod state;
use state::{build_app_state, AppState};
mod mle;
use mle::{
    decrypt_payload_mock, encrypt_payload_mock, mle_decrypt_payload, mle_middleware,
    simulate_client_decrypt_response, simulate_client_request,
};

// All the Structs defined bellow!

type Matrix = Vec<Vec<u16>>;

#[derive(Debug, Deserialize)]
struct SingleMatrix {
    rows: u16,
    cols: u16,
    matrix_values: Matrix,
}

#[derive(Debug, Deserialize)]
struct MatrixMultiplyReq {
    matrix_one: SingleMatrix,
    matrix_two: SingleMatrix,
}

#[derive(Debug, Serialize)]
struct MatrixMultiplyResponse {
    matrix_multiply_status: String,
    multiply_result: Matrix,
}

#[derive(Debug, Deserialize, Clone)]
struct Configs {
    server_public_key: String,
    server_private_key: String,
    clients_configs: HashMap<String, ClientConfigs>,
}

#[derive(Debug, Deserialize, Clone)]
struct ClientConfigs {
    client_public_key: String,
    to_ping_endpoint: String,
}
//
// #[derive(Clone)]
// struct AppState {
//     client_configs : Arc<Configs>,
// }

#[allow(dead_code)]
fn get_matrix() -> Matrix {
    let mut input_str = String::new();
    println!("Enter the Matrix dimensions:");
    match stdin().read_line(&mut input_str) {
        Err(_err) => {
            eprintln!("Error parsing the input!");
        }
        Ok(_) => {}
    }
    input_str.trim().to_string();
    let nums: Vec<i8> = input_str
        .split_whitespace()
        .map(|s| s.parse().expect("Error parsing to integer"))
        .collect();
    let mut complete_matrix: Matrix = Vec::new();
    let (row, col) = (nums[0], nums[1]);
    for r in 0..row {
        let mut cache_str: String = String::new();
        match stdin().read_line(&mut cache_str) {
            Err(_) => {
                eprintln!("Error Reading the input");
            }
            Ok(_) => {}
        }
        cache_str.trim().to_string();
        let row_nums: Vec<u16> = cache_str
            .split_whitespace()
            .map(|s| s.parse().expect("Error parsing to integer"))
            .collect();
        complete_matrix.push(row_nums);
    }
    complete_matrix
}

fn multiply_matrix(fst_mat: &Matrix, sec_mat: &Matrix) -> Matrix {
    let mut computed_mat: Matrix = vec![vec![0; sec_mat[0].len()]; fst_mat.len()];
    for fi in 0..fst_mat.len() {
        for sj in 0..sec_mat[0].len() {
            let mut comp_val = 0;
            for inner_fi in 0..fst_mat[fi].len() {
                comp_val += fst_mat[fi][inner_fi] * sec_mat[inner_fi][sj];
            }
            computed_mat[fi][sj] = comp_val;
        }
    }
    computed_mat
}

#[tokio::main]
async fn main() -> Result<(), ()> {
    // Loading the contexts once and sharing across the flows.
    let app_state: AppState = build_app_state().map_err(|err| {
        println!("{}", err);
        ()
    })?; // REV
    let shared_state = Arc::new(app_state);

    let app = Router::new()
        .route("/matrix/multiply", post(matrix_multiply))
        .route("/relay", post(relay_request))
        .route_layer(middleware::from_fn_with_state(
            shared_state.clone(),
            mle_middleware,
        ))
        .route("/health", get(|| async { "Hello World!!" }))
        .route("/simulate/client/request", post(simulate_client_request))
        .route(
            "/simulate/client/decrypt",
            post(simulate_client_decrypt_response),
        )
        .with_state(shared_state);
    let listn = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listn, app).await.unwrap();
    Ok(())
}

async fn relay_request(
    State(_app_state): State<Arc<AppState>>,
    Json(payload): Json<Value>,
) -> Json<Value> {
    println!("Entered the relay Request Handler");
    Json(json!({
        "decryted_request" : payload,
        "Status" : "Success",
    }))
}

async fn matrix_multiply(Json(payload): Json<MatrixMultiplyReq>) -> Json<MatrixMultiplyResponse> {
    println!("Reached the matrix_multiply handler");
    let final_matrix: Matrix = multiply_matrix(
        &payload.matrix_one.matrix_values,
        &payload.matrix_two.matrix_values,
    );
    Json(MatrixMultiplyResponse {
        matrix_multiply_status: "SUCESS".to_string(),
        multiply_result: final_matrix,
    })
}

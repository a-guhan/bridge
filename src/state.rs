use serde::Deserialize;
use std::collections::HashMap;
use std::env;

#[derive(Clone, Deserialize)]
pub struct ClientConfigs {
    pub client_public_key: String,
    pub endpoint_to_relay: String,
}

#[derive(Clone, Deserialize)]
pub struct AppState {
    pub client_configs: HashMap<String, ClientConfigs>,
    pub app_public_key: String,
    pub app_private_key: String,
}

pub fn build_app_state() -> Result<AppState, String> {
    let envs_to_load: Vec<&str> = vec![
        "BRIDGE_PUBLIC_KEY",
        "BRIDGE_PRIVATE_KEY",
        "BRIDGE_CLIENT_CONFIGS",
    ];
    let mut env_values = HashMap::new();
    for env_name in envs_to_load {
        let value = env::var(env_name).map_err(|_| format!("Missing Env : {}", env_name))?;
        env_values.insert(env_name, value);
    }
    let client_configs: HashMap<String, ClientConfigs> =
        serde_json::from_str(&env_values["BRIDGE_CLIENT_CONFIGS"])
            .map_err(|_| format!("BRIDGE_CLIENT_CONFIGS is not in right format"))?;
    let app_state: AppState = AppState {
        client_configs,
        app_public_key: env_values["BRIDGE_PUBLIC_KEY"].clone(),
        app_private_key: env_values["BRIDGE_PRIVATE_KEY"].clone(),
    };

    Ok(app_state)
}

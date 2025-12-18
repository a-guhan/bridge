use serde::Deserialize;
use std::collections::HashMap;
use std::env;

#[derive(Debug,Deserialize)]
pub struct BridgeConfigs {
    pub bridge_pub_key : String,
    pub bridge_priv_key : String,
    pub clients_configs : HashMap<String,ClientConfigs>,
}

#[derive(Debug,Deserialize)]
pub struct ClientConfigs {
    pub client_pub_key : String,
    pub to_ping_endpoint : String,
}

pub fn load_bridge_configs() -> Result<BridgeConfigs,String> {
    let raw_json = env::var("BRIDGE_CONFIGS").map_err(
        |_| "MISSING CRITICAL CONFIG: BRIDGE_CONFIGS env var not found".to_string()
    )?;
    let config : BridgeConfigs = serde_json::from_str(&raw_json).map_err(
        |_| "Invalid config structure".to_string()
    )?;

    // Need to improve the validations on the configs!
    Ok(config)
}
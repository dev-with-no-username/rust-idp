use std::env;
use log::debug;
use serde::{Serialize, Deserialize};

use crate::store::model::Database;

pub fn get_configuration() -> Configuration {
    let path = env::var("CONFIG_PATH").unwrap();

    let config_file = std::fs::File::open(
        format!("{}{}", &path, "/config.yaml").as_str()
    ).expect("Could not open file.");
    let scrape_config: Configuration = serde_yaml::from_reader(
        config_file
    ).expect("Could not read values.");
    debug!("{:?}", scrape_config);

    scrape_config
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Configuration {
    pub log: Log,
    pub config: Application,
    pub store: Database,
    pub observability: Observability,
    pub jwk: JWK
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Log {
    pub level: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct Application {
    pub port: i64,
    pub observability_port: i64,
    pub app_name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JWK {
    pub kty: String,
    pub alg: String,
    pub usage: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Observability {
    pub tracing: Tracing,
    pub metrics: Metrics,
    pub logs: Logs,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct Tracing {
    pub service_name: String,
    pub endpoint: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct Metrics {
    pub service_name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct Logs {
    pub service_name: String,
}
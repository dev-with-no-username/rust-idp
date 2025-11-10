use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct Database {
    pub db_type: String,
    pub redis: Option<RedisDb>,
    pub mongo: Option<MongoDb>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct RedisDb {
    pub ttl: i64,
    pub host: String,
    pub port: String,
    pub is_tls: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")] // transform camelCase Yaml property in snake_case Rust property
pub struct MongoDb {
    pub ttl: i64,
    pub host: String,
    pub port: String,
    pub collection_name: String,
    pub keys_collection_name: String,
    pub username: String,
    pub password: String,
    pub source: String,
}
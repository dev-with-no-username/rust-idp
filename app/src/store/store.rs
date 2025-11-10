use crate::configuration::config::Configuration;
use super::mongo::mongo::KeyPairs;
use super::{mongo::mongo::MongoStore, redis::redis::RedisStore};

#[derive(Clone)]
pub enum TypeDB {
    RedisConn(RedisStore),
    MongoConn(MongoStore)
}

#[derive(Clone)]
pub struct Store {
    config: Configuration,
    database: TypeDB
}

pub async fn new(config: &Configuration) -> Store {
    if config.store.db_type == "REDIS" {
        Store {
            config: config.clone(),
            database: TypeDB::RedisConn(RedisStore::new(config))
        }
    } else {
        Store {
            config: config.clone(),
            database: TypeDB::MongoConn(MongoStore::new(config).await)
        }
    }
}

impl Store {
    pub async fn set_string_with_ttl(&self, key: &str, value: String) -> Result<(), Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            ("REDIS", TypeDB::RedisConn(mut val)) => {
                RedisStore::set_string_with_ttl(&mut val, key, value)
            }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::set_string_with_ttl(&mut val, key, value).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn get_string(&self, key: &str) -> Result<String, Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            ("REDIS", TypeDB::RedisConn(mut val)) => {
                RedisStore::get_string(&mut val, key)
            }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::get_string(&mut val, key).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn get_client_secret(&self, client_id: &str, client_secret: &str) -> Result<String, Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            ("REDIS", TypeDB::RedisConn(mut val)) => {
                RedisStore::get_client_secret(&mut val, client_id, client_secret)
            }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::get_client_secret(&mut val, client_id, client_secret).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn set_byte_array_with_ttl(&self, key: &str, value: &Vec<u8>) -> Result<(), Box<dyn std::error::Error>>{
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            ("REDIS", TypeDB::RedisConn(mut val)) => {
                RedisStore::set_byte_array_with_ttl(&mut val, key, value)
            }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::set_byte_array_with_ttl(&mut val, key, value).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn get_byte_array(&self, key: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            ("REDIS", TypeDB::RedisConn(mut val)) => {
                RedisStore::get_byte_array(&mut val, key)
            }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::get_byte_array(&mut val, key).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn get_key_pairs(&self) -> Result<Vec<KeyPairs>, Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            // ("REDIS", TypeDB::RedisConn(mut val)) => {
            //     RedisStore::get_key_pairs(&mut val)
            // }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::get_key_pairs(&mut val).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }

    pub async fn get_priv_key_by_kid(&self, kid: &str) -> Result<KeyPairs, Box<dyn std::error::Error>> {
        match (self.config.store.db_type.as_str(), self.database.to_owned()) {
            // ("REDIS", TypeDB::RedisConn(mut val)) => {
            //     RedisStore::get_priv_key_by_kid(&mut val, kid)
            // }
            ("MONGO", TypeDB::MongoConn(mut val)) => {
                MongoStore::get_priv_key_by_kid(&mut val, kid).await
            }
            _ => {
                Err(format!("Database type not valid").into())
            }
        }
    }
}
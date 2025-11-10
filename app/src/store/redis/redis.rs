use std::env;
use log::debug;
use redis::Cmd;
use crate::{configuration::config::Configuration, store::model::RedisDb};

// struct where insert all data about store that will be needed all over the server
#[derive(Clone)]
pub struct RedisStore {
    pub client: redis::Client,
    config: RedisDb
}

// TODO: remove 'allow(dead_code)' when all methods are used
#[allow(dead_code)]
impl RedisStore {
    pub fn new(config: &Configuration) -> RedisStore {
        // format - host:port
        let redis_host_name = &config.store.redis.clone().unwrap().host;
    
        let redis_password = env::var("REDIS_PASSWORD").unwrap_or_default();
        // if Redis server needs secure connection
        let uri_scheme = match &config.store.redis.as_ref().unwrap().is_tls {
            true => "rediss",
            false => "redis",
        };
    
        let redis_conn_url = format!("{}://:{}@{}", uri_scheme, redis_password, redis_host_name);
    
        let redis_client = redis::Client::open(redis_conn_url)
            .expect("Invalid connection URL");

        debug!("Redis::new::client successfully created");

        RedisStore {
            client: redis_client,
            config: config.store.clone().redis.unwrap()
        }
    }

    pub fn set_string(&mut self, key: &str, value: String) -> Result<(), Box<dyn std::error::Error>> {
        let message = format!("failed to execute set_string for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let result: Result<(), redis::RedisError> = Cmd::set(key, value)
            .query(&mut connection);
        match result {
            Ok(_) => {
                println!("Redis::String set correctly");
                Ok(())
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
    
    pub fn set_string_with_ttl(&mut self, key: &str, value: String) -> Result<(), Box<dyn std::error::Error>> {
        let message = format!("failed to execute set_string_with_ttl for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let result: Result<(), redis::RedisError> = Cmd::set_ex(key, value, self.config.ttl as u64)
            .query(&mut connection);
        match result {
            Ok(_) => {
                println!("Redis::String with ttl set correctly");
                Ok(())
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
    
    pub fn get_string(&mut self, key: &str) -> Result<String, Box<dyn std::error::Error>> {
        let message = format!("failed to execute get_string for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let value: Result<String, redis::RedisError> = Cmd::get(key)
            .query(&mut connection);
        match value {
            Ok(val) => {
                println!("Redis::String got correctly");
                Ok(val)
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
    
    pub fn set_byte_array(&mut self, key: &str, value: &Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
        let message = format!("failed to execute set_byte_array for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let result: Result<(), redis::RedisError> = Cmd::set(key, value)
            .query(&mut connection);
        match result {
            Ok(_) => {
                println!("Redis::Byte array set correctly");
                Ok(())
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
    
    pub fn set_byte_array_with_ttl(&mut self, key: &str, value: &Vec<u8>) -> Result<(), Box<dyn std::error::Error>> {
        let message = format!("failed to execute set_byte_array_with_ttl for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let result: Result<(), redis::RedisError> = Cmd::set_ex(key, value, self.config.ttl as u64)
            .query(&mut connection);
        match result {
            Ok(_) => {
                println!("Redis::Byte array with ttl set correctly");
                Ok(())
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
    
    pub fn get_byte_array(&mut self, key: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let message = format!("failed to execute get_byte_array for {}", key);
        let mut connection = self.client.get_connection().unwrap();
        let value: Result<Vec<u8>, redis::RedisError> = Cmd::get(key)
            .query(&mut connection);
        match value {
            Ok(val) => {
                println!("Redis::Byte array got correctly");
                Ok(val)
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::get_byte_array error: {err}").into())
            }
        }
    }

    pub fn get_client_secret(&mut self, client_id: &str, _client_secret: &str) -> Result<String, Box<dyn std::error::Error>> {
        let message = format!("failed to execute get_client_secret for {}", client_id);
        let mut connection = self.client.get_connection().unwrap();
        let value: Result<String, redis::RedisError> = Cmd::get(client_id)
            .query(&mut connection);
        match value {
            Ok(val) => {
                println!("Redis::String got correctly");
                Ok(val)
            }
            Err(err) => {
                println!("Redis::{}::error: {}", message, err);
                Err(format!("Redis::{}::error: {}", message, err).into())
            }
        }
    }
}
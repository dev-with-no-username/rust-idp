use std::time::Duration;

use futures::TryStreamExt;
use mongodb::{
    bson::{self, doc, Document}, 
    options::{AuthMechanism, ClientOptions, Credential, IndexOptions, ServerAddress}, 
    Client, Collection, IndexModel
};
use serde::{Deserialize, Serialize};
use serde_json::{from_str, from_value, Value};
use log::debug;

use crate::{configuration::config::Configuration, store::model::MongoDb};

#[derive(Clone)]
pub struct MongoStore {
    pub connection: mongodb::Database,
    config: MongoDb
}

impl MongoStore {
    pub async fn new(config: &Configuration) -> MongoStore {
        let db_clone = config.store.mongo.as_ref().unwrap().clone();

        // Parse a connection string into an options struct.
        let credential = Credential::builder()
            .username(db_clone.username)
            .password(db_clone.password)
            .source(db_clone.source)
            .mechanism(AuthMechanism::ScramSha256)
            .build();
        let client_options = ClientOptions::builder()
            .app_name("rust-idp".to_string())
            .credential(credential)
            .hosts(vec![
                ServerAddress::Tcp { 
                    host: format!("{}", db_clone.host).to_string(), 
                    port: Some(27017) 
                }
            ])
            .direct_connection(true)
            .connect_timeout(Some(Duration::from_secs(30)))
            .build();

        // Get a handle to the deployment.
        let client = Client::with_options(client_options).unwrap();

        // Get a handle to a database.
        let db = client.database("mydb");

        // Set variable to accept multiple indexes
        let mut indexes = vec![];

        // Set index with an 'expire_after' to enable ttl
        let ttl_index = IndexModel::builder()
            .keys(doc! { "lastUpdate": 1 }) // Index on "lastUpdate" field in ascending order
            .options(
                IndexOptions::builder()
                .expire_after(Duration::new(db_clone.ttl as u64, 0))
                .build()
            ) // Set TTL for indexed documents
            .build();    
        indexes.push(ttl_index); 

        // Set index with an 'unique' to not write multiple values for same 
        let unique_index = IndexModel::builder()
            .keys(doc! { "client_id": 1 }) // Index on "client_id" field in ascending order
            .options(
                IndexOptions::builder()
                .unique(true)
                .build()
            )
            .build();    
        indexes.push(unique_index); 

        let collection: Collection<Document> = db.collection(&db_clone.collection_name);

        let result = collection.create_indexes(indexes.clone(), None).await;
        match result {
            Ok(val) => {
                debug!("MongoDB::new::result: {:#?}", val)
            },
            Err(err) => {
                debug!("MongoDB::new::error: {:#?}", err)
            },
        }

        let collection_for_keys: Collection<Document> = db.collection(&db_clone.keys_collection_name);

        let result_for_keys = collection_for_keys.create_indexes(indexes, None).await;
        match result_for_keys {
            Ok(val) => {
                debug!("MongoDB::new::result_for_keys: {:#?}", val)
            },
            Err(err) => {
                debug!("MongoDB::new::error: {:#?}", err)
            },
        }

        let _ = load_mockdata(&db, config).await;

        MongoStore {
            connection: db,
            config: config.store.clone().mongo.unwrap()
        }
    }

    pub async fn set_string_with_ttl(&mut self, key: &str, value: String) -> Result<(), Box<dyn std::error::Error>> {
        // Specify collection name (will be created if it doesn't exist)
        let collection: Collection<Document> = self.connection.collection(&self.config.collection_name);
    
        // Insert some data (assuming Document type for data)
        let doc = bson::doc! { 
            "client_id": key,
            "code": value, 
            "lastUpdate": bson::DateTime::now(),
        };
    
        let result = collection.insert_one(doc, None).await;
        match result {
            Ok(val) => {
                debug!("MongoDB::new::result: {:#?}", val);
                Ok(())
            },
            Err(err) => {
                debug!("MongoDB::set_string_with_ttl::error: {:#?}", err);
                Err(format!("MongoDB::set_string_with_ttl::error: {err}").into())
            },
        }
    }

    pub async fn get_string(&mut self, client_id: &str) -> Result<String, Box<dyn std::error::Error>> {
        let collection: Collection<Mockdata> = self.connection.collection(&self.config.collection_name);

        let filter = doc! { "client_id": client_id };

        let result = collection.find_one(filter, None).await;

        match result {
            Ok(val) => {
                match val {
                    Some(res) => {
                        Ok(res.client_secret)
                    },
                    None => {
                        debug!("MongoDB::get_string::error: document not found");
                        Err(format!("MongoDB::get_string::error: document not found").into())
                    },
                }
            },
            Err(val) => Err(format!("MongoDB::get_string::error: {val}").into()),
        }
    }

    pub async fn get_client_secret(&mut self, client_id: &str, client_secret: &str) -> Result<String, Box<dyn std::error::Error>> {
        let collection: Collection<Mockdata> = self.connection.collection(&self.config.collection_name);

        let filter = doc! { "client_id": client_id, "client_secret": client_secret };

        let result = collection.find_one(filter, None).await;

        match result {
            Ok(val) => {
                match val {
                    Some(res) => {
                        Ok(res.client_secret)
                    },
                    None => {
                        debug!("MongoDB::get_client_secret::error: no client secret found");
                        Err(format!("MongoDB::get_client_secret::error: no client secret found").into())
                    },
                }
            },
            Err(val) => Err(format!("MongoDB::get_client_secret::error: {val}").into()),
        }
    }

    pub async fn set_byte_array_with_ttl(&mut self, key: &str, value: &Vec<u8>) -> Result<(), Box<dyn std::error::Error>>{
        // Specify collection name (will be created if it doesn't exist)
        let collection: Collection<Document> = self.connection.collection(&self.config.collection_name);

        // needed because mongo doesn't accept Vec<u8> as is, but it doesn't work
        // let bin = Binary{
        //     subtype: bson::spec::BinarySubtype::Generic,
        //     bytes: value.to_vec(),
        // };
    
        // Insert some data (assuming Document type for data)
        let doc = bson::doc! { 
            "access_token": key,
            "user": std::str::from_utf8(value).unwrap(),
            "lastUpdate": bson::DateTime::now(), // comment if you don't wanna use ttl
        };
    
        let result = collection.insert_one(doc, None).await;
        match result {
            Ok(val) => {
                debug!("MongoDB::new::result: {:#?}", val);
                Ok(())
            },
            Err(err) => {
                debug!("MongoDB::set_byte_array_with_ttl::error: {err}");
                Err(format!("MongoDB::set_byte_array_with_ttl::error: {err}").into())
            },
        }
    }

    pub async fn get_byte_array(&mut self, key: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let collection: Collection<Document> = self.connection.collection(&self.config.collection_name);

        let filter = doc! { "access_token": key };

        let result = collection.find_one(filter, None).await;

        match result {
            Ok(val) => {
                match val {
                    Some(res) => {
                        // needed to transform mongo Binary type to Vec<u8>, but it doesn't work
                        // let mut v: Vec<u8> = Vec::new();
                        // let _ = res.to_writer(&mut v);
                        // v
                        Ok(res.get_str("user").unwrap().as_bytes().to_vec())
                    },
                    None => {
                        debug!("MongoDB::get_byte_array::error: no user_info found");
                        Err(format!("MongoDB::get_byte_array::error: no user_info found").into())
                    },
                }
            },
            Err(val) => Err(format!("MongoDB::get_byte_array::error: {val}").into()),
        }
    }

    pub async fn get_key_pairs(&mut self) -> Result<Vec<KeyPairs>, Box<dyn std::error::Error>> {
        let collection: Collection<KeyPairs> = self.connection.collection(&self.config.keys_collection_name);

        // let filter = doc! { "client_id": client_id, "client_secret": client_secret };
        let mut result: Vec<KeyPairs> = vec![];
        let mut cursor = collection.find(None, None).await?;

        while let Some(doc) = cursor.try_next().await? {
            result.push(doc);
        }

        if result.len() > 0 {
            Ok(result)
        } else {
            debug!("MongoDB::get_key_pairs::error: no keys found");
            Err(format!("MongoDB::get_key_pairs::error: no keys found").into())
        }
    }

    pub async fn get_priv_key_by_kid(&mut self, kid: &str) -> Result<KeyPairs, Box<dyn std::error::Error>> {
        let collection: Collection<KeyPairs> = self.connection.collection(&self.config.keys_collection_name);

        let filter = doc! { "key_id": kid };

        let result = collection.find_one(filter, None).await;

        match result {
            Ok(val) => {
                match val {
                    Some(res) => {
                        Ok(res)
                    },
                    None => {
                        debug!("MongoDB::get_priv_key_by_kid::error: no private_key found");
                        Err(format!("MongoDB::get_priv_key_by_kid::error: no private_key found").into())
                    },
                }
            },
            Err(val) => Err(format!("MongoDB::get_priv_key_by_kid::error: {val}").into()),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KeyPairs {
    pub client_id: String,
    pub client_secret: String,
    pub key_id: String,
    pub private_key: String
}

impl KeyPairs {
    pub fn default() -> KeyPairs {
        KeyPairs{
            client_id: String::new(),
            client_secret: String::new(),
            key_id: String::new(),
            private_key: String::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Mockdata {
    client_id: String,
    client_secret: String,
    key_id: String,
    private_key: String
}

// update mockdata to db
async fn load_mockdata(db: &mongodb::Database, config: &Configuration) -> Result<(), Box<dyn std::error::Error>> {
    // Replace "data.json" with the path to your actual JSON file
    let file_content = std::fs::read_to_string("mockdata/data.json")?;

    // Parse the JSON file
    let json_data: Value = from_str(&file_content)?;

    // Extract the array of structs (assuming your JSON has an array at the root)
    let data_array = json_data.as_array().unwrap_or_else(|| panic!("Invalid JSON format"));

    // Retrieve database collections
    let collection: Collection<Mockdata> = db.collection(&config.store.mongo.as_ref().unwrap().collection_name);
    // Add private keys also to another specific collection to make work the tokens creation, cause if you add a
    // record to the collection and it hasn't the value of private_key, then it gives errors so, due to the fact
    // that we save the state of an app, this add a record without the private_key, so to divide the two contexts,
    // we need to maintain private and unmodifiable the collection with private keys
    let keys_collection: Collection<Mockdata> = db.collection(&config.store.mongo.as_ref().unwrap().keys_collection_name);

    // Insert each struct from the array into the collections
    for item in data_array {
        let deserialized_item: Mockdata = from_value(item.clone()).unwrap();
        let _ = collection.insert_one(&deserialized_item, None).await;
        let _ = keys_collection.insert_one(&deserialized_item, None).await;
    }

    debug!("Data uploaded successfully to MongoDB!");

    Ok(())
}
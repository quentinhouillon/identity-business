use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Group {
    pub id: Uuid,
    pub name: String,
    pub nodes: Vec<Uuid>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CipherGroup {
    pub id: Uuid,
    pub ciphertext: Vec<u8>,
}

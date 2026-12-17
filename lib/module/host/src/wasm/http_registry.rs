use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nosqlmap_module_api::Identifier;
use reqwest::Client;
use tokio::sync::RwLock;

#[derive(Default, Clone)]
pub struct HttpClientRegistry {
    inner: Arc<RwLock<HashMap<Identifier, (Identifier, Client)>>>,
    next_id: Arc<AtomicU64>,
}

impl HttpClientRegistry {
    pub async fn register_client_for_module(
        &self,
        module_id: Identifier,
        user_agent: String,
    ) -> Result<Identifier, anyhow::Error> {
        let client = Client::builder().user_agent(user_agent).build()?;
        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id_str = format!("http://{}-{id_num}", module_id.as_ref());
        let id = Identifier::from(id_str);

        {
            let mut map = self.inner.write().await;
            map.insert(id, (module_id, client));
        }

        Ok(id)
    }

    pub async fn get_client(
        &self,
        requester_id: Identifier,
        id: Identifier,
    ) -> Option<Client> {
        let map = self.inner.read().await;

        map.get(&id)
            .cloned()
            .filter(|&(module_id, _)| requester_id == module_id)
            .map(|(_, client)| client)
    }

    pub async fn remove(
        &self,
        requester_id: Identifier,
        id: Identifier,
    ) -> bool {
        let mut map = self.inner.write().await;
        if let Some((owner_id, _)) = map.get(&id)
            && *owner_id == requester_id
        {
            map.remove(&id);
            return true;
        }
        false
    }

    pub async fn remove_all_for_module(&self, module_id: &Identifier) {
        let mut map = self.inner.write().await;
        map.retain(|_, (id, _)| id != module_id);
    }

    pub fn next_id(&self) -> Arc<AtomicU64> {
        self.next_id.clone()
    }
}

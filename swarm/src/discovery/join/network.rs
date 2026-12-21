use super::*;
use crate::{admission::store::Store, discovery::network::Found};
use http_body_util::BodyExt;
use std::{
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

static VERIFY: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));

pub struct Receipt {
    pub receiver: Found,
    pub stored: bool,
}

/// Three seconds includes the receiver's two-second callback proof. Only
/// public contact data is sent; the response must prove its exact operation.
pub async fn announce(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    origin: String,
    contact: Contact,
) -> Result<Receipt, String> {
    tokio::time::timeout(Duration::from_secs(3), async move {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let request = Request {
            node: probe::Request {
                target: None,
                version: 1,
                swarm: swarm.id.clone(),
                origin,
                role: Role::Directory,
                audience: contact.node_id.clone(),
                nonce: admission::hex(&nonce),
            },
            contact,
        };
        request.challenge(&swarm)?;
        let mut exchange = crate::fetch::request(
            &format!("{}/v3/join", request.node.origin),
            "POST",
            serde_json::to_vec(&request).map_err(|e| e.to_string())?,
        )
        .await?;
        if exchange.response.status() != 200
            || exchange.response.headers().contains_key("content-encoding")
        {
            return Err("join returned a non-200 or encoded response".into());
        }
        let mut body = Vec::new();
        while let Some(frame) = exchange.response.body_mut().frame().await {
            let frame = frame.map_err(|e| e.to_string())?;
            if let Some(bytes) = frame.data_ref() {
                if body.len().saturating_add(bytes.len()) > MAX_REPLY_BYTES {
                    return Err("join response exceeds limit".into());
                }
                body.extend_from_slice(bytes);
            }
        }
        let reply: Reply = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let permit = VERIFY
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let admitted = reply.verify(&request, &swarm, &store, now)?;
            Ok(Receipt {
                stored: reply.stored,
                receiver: Found {
                    contact: Contact {
                        node_id: admission::node_id(&admitted.certificate().node_key)?,
                        origin: request.node.origin,
                        certificate: reply.node.certificate,
                    },
                    drain_until: reply.node.drain_until,
                },
            })
        })
        .await
        .map_err(|e| e.to_string())?
    })
    .await
    .map_err(|_| "join deadline exceeded".to_string())?
}

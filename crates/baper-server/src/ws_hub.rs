use baper_sync_proto::WsEvent;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const CHANNEL_CAPACITY: usize = 128;

/// Per-user broadcast hub for real-time WebSocket sync notifications.
#[derive(Clone, Default)]
pub struct WsHub {
    channels: Arc<Mutex<HashMap<String, broadcast::Sender<WsEvent>>>>,
}

impl WsHub {
    pub fn subscribe(&self, user_id: &str) -> broadcast::Receiver<WsEvent> {
        let mut map = self.channels.lock().expect("ws hub lock poisoned");
        let tx = map.entry(user_id.to_string()).or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0);
        tx.subscribe()
    }

    pub fn publish(&self, user_id: &str, event: WsEvent) {
        let tx_opt = {
            let mut map = self.channels.lock().expect("ws hub lock poisoned");
            // Opportunistically prune idle channels with 0 active subscribers.
            map.retain(|_, tx| tx.receiver_count() > 0);
            map.get(user_id).cloned()
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(event);
        }
    }

    pub fn active_subscribers(&self, user_id: &str) -> usize {
        let map = self.channels.lock().expect("ws hub lock poisoned");
        map.get(user_id).map_or(0, broadcast::Sender::receiver_count)
    }

    /// Open WebSocket subscriptions across all users (metrics gauge).
    pub fn total_subscribers(&self) -> usize {
        let map = self.channels.lock().expect("ws hub lock poisoned");
        map.values().map(broadcast::Sender::receiver_count).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn broadcasts_events_only_to_matching_user() {
        let hub = WsHub::default();
        let mut rx_a = hub.subscribe("user-a");
        let mut rx_b = hub.subscribe("user-b");

        hub.publish(
            "user-a",
            WsEvent::VaultChanged { vault_id: "v1".into(), seq: 42, origin_device_id: Some("d1".into()) },
        );

        let ev = rx_a.recv().await.unwrap();
        assert_eq!(ev, WsEvent::VaultChanged { vault_id: "v1".into(), seq: 42, origin_device_id: Some("d1".into()) });
        assert!(rx_b.try_recv().is_err());
    }
}

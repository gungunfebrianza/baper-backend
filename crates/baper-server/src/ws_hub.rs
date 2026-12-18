use baper_sync_proto::WsEvent;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const CHANNEL_CAPACITY: usize = 128;

/// What a user's channel carries: an event to push, or an order to close sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubMessage {
    Event(WsEvent),
    /// Close the matching sockets with WebSocket close `code`: one device's
    /// (`Some(device_id)`, e.g. revoke / logout) or all of the user's (`None`, password reset).
    Disconnect {
        device_id: Option<String>,
        code: u16,
        reason: &'static str,
    },
}

type Channels = Arc<Mutex<HashMap<String, broadcast::Sender<HubMessage>>>>;

/// Per-user broadcast hub for real-time WebSocket sync notifications.
#[derive(Clone, Default)]
pub struct WsHub {
    channels: Channels,
}

/// A live subscription. Dropping it (socket closed, task ended or panicked) removes the
/// user's channel once its last subscriber is gone, so idle users never accumulate.
pub struct Subscription {
    rx: Option<broadcast::Receiver<HubMessage>>,
    channels: Channels,
    user_id: String,
}

impl Subscription {
    pub async fn recv(&mut self) -> Result<HubMessage, broadcast::error::RecvError> {
        match self.rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => Err(broadcast::error::RecvError::Closed),
        }
    }

    pub fn try_recv(&mut self) -> Result<HubMessage, broadcast::error::TryRecvError> {
        match self.rx.as_mut() {
            Some(rx) => rx.try_recv(),
            None => Err(broadcast::error::TryRecvError::Closed),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        drop(self.rx.take());
        let mut map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&self.user_id).is_some_and(|tx| tx.receiver_count() == 0) {
            map.remove(&self.user_id);
        }
    }
}

impl WsHub {
    pub fn subscribe(&self, user_id: &str) -> Subscription {
        let mut map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        let tx = map.entry(user_id.to_string()).or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0);
        Subscription { rx: Some(tx.subscribe()), channels: self.channels.clone(), user_id: user_id.to_string() }
    }

    fn send(&self, user_id: &str, msg: HubMessage) {
        let tx = self.channels.lock().unwrap_or_else(|e| e.into_inner()).get(user_id).cloned();
        if let Some(tx) = tx {
            let _ = tx.send(msg);
        }
    }

    pub fn publish(&self, user_id: &str, event: WsEvent) {
        self.send(user_id, HubMessage::Event(event));
    }

    /// Close every open socket of `device_id` (revoked or signed out).
    pub fn disconnect_device(&self, user_id: &str, device_id: &str, code: u16, reason: &'static str) {
        self.send(user_id, HubMessage::Disconnect { device_id: Some(device_id.to_string()), code, reason });
    }

    /// Close every open socket of the user (all sessions revoked).
    pub fn disconnect_user(&self, user_id: &str, code: u16, reason: &'static str) {
        self.send(user_id, HubMessage::Disconnect { device_id: None, code, reason });
    }

    /// Close every open WebSocket across all users (e.g. `1001 Going Away` on graceful shutdown)
    /// so `axum::serve` drains promptly instead of waiting for `SIGKILL`.
    pub fn disconnect_all(&self, code: u16, reason: &'static str) -> usize {
        let senders: Vec<broadcast::Sender<HubMessage>> =
            self.channels.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        let mut notified = 0usize;
        for tx in senders {
            if let Ok(n) = tx.send(HubMessage::Disconnect { device_id: None, code, reason }) {
                notified += n;
            }
        }
        notified
    }

    pub fn active_subscribers(&self, user_id: &str) -> usize {
        let map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        map.get(user_id).map_or(0, broadcast::Sender::receiver_count)
    }

    /// Open WebSocket subscriptions across all users (metrics gauge).
    pub fn total_subscribers(&self) -> usize {
        let map = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        map.values().map(broadcast::Sender::receiver_count).sum()
    }

    /// Users with a channel (each has at least one live subscription).
    pub fn tracked_users(&self) -> usize {
        self.channels.lock().unwrap_or_else(|e| e.into_inner()).len()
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
        assert_eq!(
            ev,
            HubMessage::Event(WsEvent::VaultChanged {
                vault_id: "v1".into(),
                seq: 42,
                origin_device_id: Some("d1".into())
            })
        );
        assert!(rx_b.try_recv().is_err());
    }

    #[test]
    fn dropping_the_last_subscription_removes_the_channel() {
        let hub = WsHub::default();
        let a1 = hub.subscribe("a");
        let a2 = hub.subscribe("a");
        let b = hub.subscribe("b");
        assert_eq!(hub.tracked_users(), 2);
        drop(a1);
        assert_eq!(hub.tracked_users(), 2, "a still has a subscriber");
        drop(a2);
        assert_eq!(hub.tracked_users(), 1);
        drop(b);
        assert_eq!(hub.tracked_users(), 0);
        assert_eq!(hub.total_subscribers(), 0);
    }

    #[tokio::test]
    async fn disconnect_targets_a_device_or_the_whole_user() {
        let hub = WsHub::default();
        let mut rx = hub.subscribe("u");
        hub.disconnect_device("u", "d1", 4001, "session_revoked");
        assert_eq!(
            rx.recv().await.unwrap(),
            HubMessage::Disconnect { device_id: Some("d1".into()), code: 4001, reason: "session_revoked" }
        );
        hub.disconnect_user("u", 4001, "session_revoked");
        assert_eq!(
            rx.recv().await.unwrap(),
            HubMessage::Disconnect { device_id: None, code: 4001, reason: "session_revoked" }
        );
    }
}

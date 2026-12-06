//! BusContext — the kernel's IPC broker.
//!
//! Receives [`BusEvent`]s from every other context over a single mpsc inbox,
//! logs each one as a Conventional Commit string, fans a clone out to the dx
//! audit subscriber, and publishes to a broadcast channel so agents can react
//! to each other's events (A1 signal → A2 synthesis → A3 routing).

use anyhow::Result;
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::{info, warn};

use crate::events::{BusEvent, CommitType, ContextId, ContextScope};

const BUS_CHANNEL_CAPACITY: usize = 1024;
/// Lagging subscribers drop oldest events rather than stalling the bus.
const BROADCAST_CAPACITY: usize = 256;

pub struct BusContext {
    rx: Mutex<mpsc::Receiver<BusEvent>>,
    dx_tx: mpsc::Sender<BusEvent>,
    publisher: broadcast::Sender<BusEvent>,
}

impl BusContext {
    /// Returns `(bus, producer_tx, dx_subscriber_rx)`.
    pub fn new() -> (Self, mpsc::Sender<BusEvent>, mpsc::Receiver<BusEvent>) {
        let (tx, rx) = mpsc::channel(BUS_CHANNEL_CAPACITY);
        let (dx_tx, dx_rx) = mpsc::channel(BUS_CHANNEL_CAPACITY);
        let (publisher, _) = broadcast::channel(BROADCAST_CAPACITY);
        (
            Self {
                rx: Mutex::new(rx),
                dx_tx,
                publisher,
            },
            tx,
            dx_rx,
        )
    }

    /// Handle for subscribing to the full event stream. Cloning the sender is
    /// cheap; each clone can `subscribe()` its own receiver.
    pub fn publisher(&self) -> broadcast::Sender<BusEvent> {
        self.publisher.clone()
    }

    pub async fn run(&self) -> Result<()> {
        info!("bus context online — IPC broker armed");
        let boot = BusEvent::new(
            ContextId::Bus,
            CommitType::Chore,
            ContextScope::Bus,
            "IPC broker armed",
        );
        info!(
            event_id = %boot.id,
            source = boot.source.as_str(),
            "{}",
            boot.to_commit_string()
        );
        if self.dx_tx.send(boot.clone()).await.is_err() {
            warn!("dx subscriber dropped before drain");
            return Ok(());
        }
        let _ = self.publisher.send(boot);
        let mut rx = self.rx.lock().await;
        while let Some(evt) = rx.recv().await {
            info!(
                event_id = %evt.id,
                source = evt.source.as_str(),
                "{}",
                evt.to_commit_string()
            );
            // No subscribers is not an error — most events only reach dx.
            let _ = self.publisher.send(evt.clone());
            if self.dx_tx.send(evt).await.is_err() {
                warn!("dx subscriber dropped; bus exiting");
                break;
            }
        }
        info!("bus context: all senders dropped; shutting down");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{CommitType, ContextId, ContextScope};

    #[tokio::test]
    async fn bus_fans_out_to_dx_subscriber() {
        let (bus, tx, mut dx_rx) = BusContext::new();
        let handle = tokio::spawn(async move { bus.run().await });
        let evt = BusEvent::new(
            ContextId::Core,
            CommitType::Chore,
            ContextScope::Core,
            "healthcheck ok",
        );
        tx.send(evt).await.expect("send");
        drop(tx);
        let boot = dx_rx.recv().await.expect("bus boot event");
        assert_eq!(boot.source, ContextId::Bus);
        let got = dx_rx.recv().await.expect("fan-out event");
        assert_eq!(got.description, "healthcheck ok");
        assert_eq!(got.source, ContextId::Core);
        handle.await.expect("bus join").expect("bus run");
    }

    #[tokio::test]
    async fn bus_publishes_to_broadcast_subscribers() {
        let (bus, tx, mut dx_rx) = BusContext::new();
        let mut sub = bus.publisher().subscribe();
        let handle = tokio::spawn(async move { bus.run().await });

        // Boot event reaches the broadcast channel.
        let boot = sub.recv().await.expect("broadcast boot");
        assert_eq!(boot.source, ContextId::Bus);

        let evt = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Feat,
            ContextScope::Bus,
            "ingested CVE-2026-1337 signal",
        );
        tx.send(evt).await.expect("send");
        drop(tx);

        let got = sub.recv().await.expect("broadcast event");
        assert_eq!(got.description, "ingested CVE-2026-1337 signal");
        // dx still receives its own copy.
        let dx_boot = dx_rx.recv().await.expect("dx boot");
        assert_eq!(dx_boot.source, ContextId::Bus);
        handle.await.expect("bus join").expect("bus run");
    }
}

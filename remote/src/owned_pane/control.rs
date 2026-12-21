//! Size arbitration shared by Unix PTYs and Windows ConPTY panes.
use super::{sane_size, OwnedPane};
use crate::error::Result;
use std::collections::BTreeMap;

pub(super) type Controllers = BTreeMap<u64, (u16, u16)>;

impl OwnedPane {
    /// Every controlling attachment contributes its terminal's dimensions.
    pub async fn take_control(&self, id: u64, rows: u16, cols: u16) -> Result<()> {
        let _change = self.size_change.lock().await;
        self.resize_controller(id, rows, cols).await
    }

    /// Remove a controller and fit the remaining terminals before returning.
    pub async fn release_control(&self, id: u64) -> bool {
        let _change = self.size_change.lock().await;
        let remaining = {
            let mut controllers = self.controllers.lock().unwrap();
            if controllers.remove(&id).is_none() {
                return false;
            }
            controllers.values().copied().reduce(min_size)
        };
        if let Some((rows, cols)) = remaining {
            if self.size() != (rows, cols) {
                if let Err(error) = self.resize_locked(rows, cols).await {
                    tracing::debug!(%error, "resize after SSH controller disconnected failed");
                }
            }
            let (rows, cols) = self.size();
            let _ = self.sizes.send((id, rows, cols));
        } else {
            let _ = self.sizes.send((id, 0, 0));
        }
        true
    }

    /// One active controller, when the pane's grid is pinned by SSH.
    pub fn controller(&self) -> Option<u64> {
        self.controllers.lock().unwrap().keys().next().copied()
    }

    pub fn controlled_by_other(&self, who: Option<u64>) -> bool {
        let controllers = self.controllers.lock().unwrap();
        !controllers.is_empty() && !who.is_some_and(|id| controllers.contains_key(&id))
    }

    pub fn size_notes(&self) -> tokio::sync::broadcast::Receiver<(u64, u16, u16)> {
        self.sizes.subscribe()
    }

    /// Controller requests share the minimum grid; viewers resize only an
    /// unpinned pane. Serialize arbitration with PTY/emulator updates.
    pub async fn resize_by(&self, who: Option<u64>, rows: u16, cols: u16) -> Result<bool> {
        let _change = self.size_change.lock().await;
        let (controlled, controller) = {
            let controllers = self.controllers.lock().unwrap();
            (
                !controllers.is_empty(),
                who.filter(|id| controllers.contains_key(id)),
            )
        };
        if let Some(id) = controller {
            self.resize_controller(id, rows, cols).await?;
        } else if controlled {
            return Ok(false);
        } else {
            self.resize_locked(rows, cols).await?;
        }
        Ok(true)
    }

    /// Caller holds size_change. Commit dimensions only after resizing works.
    async fn resize_controller(&self, id: u64, rows: u16, cols: u16) -> Result<()> {
        let requested = sane_size(rows, cols);
        let effective = self
            .controllers
            .lock()
            .unwrap()
            .iter()
            .filter(|(other, _)| **other != id)
            .fold(requested, |size, (_, &other)| min_size(size, other));
        if self.size() != effective {
            self.resize_locked(effective.0, effective.1).await?;
        }
        self.controllers.lock().unwrap().insert(id, requested);
        let _ = self.sizes.send((id, effective.0, effective.1));
        Ok(())
    }
}

fn min_size(a: (u16, u16), b: (u16, u16)) -> (u16, u16) {
    (a.0.min(b.0), a.1.min(b.1))
}

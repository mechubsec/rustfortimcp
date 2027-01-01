//! `devices.json`: which FortiGates this server may read, and with which token.
//!
//! ```json
//! {"version": 1, "devices": {"fw1": {
//!     "endpoint": "https://fw1.example.net",
//!     "api_token_file": "/etc/rustfortimcp/fw1.token",
//!     "vdom": "root",
//!     "ca_pem_path": "/etc/rustfortimcp/fw1-ca.pem"
//! }}}
//! ```
//!
//! The inventory and token files are read through `mecmcp`'s hardened loaders,
//! which refuse symlinks and group- or world-accessible files.

use crate::client::{FortiClient, FortiError};
use mecmcp_inventory::{FileInventory, Inventory as _};
use mecmcp_secret::{SecretError, SecretLimits, load_from_env, load_from_file};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// One `devices.json` entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    endpoint: String,
    api_token_file: Option<PathBuf>,
    api_token_env: Option<String>,
    vdom: Option<String>,
    ca_pem_path: Option<PathBuf>,
}

/// Why the inventory could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// The file is missing, unsafe or malformed.
    #[error(transparent)]
    File(#[from] mecmcp_inventory::InventoryError),
    /// One device entry is unusable.
    #[error("device '{name}': {reason}")]
    Device {
        /// The entry's name.
        name: String,
        /// What is wrong with it.
        reason: String,
    },
}

type Clients = BTreeMap<String, Arc<FortiClient>>;

/// The loaded devices, each with its client. Reloadable.
pub struct DeviceRegistry {
    path: PathBuf,
    clients: RwLock<Clients>,
}

impl DeviceRegistry {
    /// Load `path` and build a client for every device, so a bad entry fails
    /// now rather than on first use. A rustls crypto provider must already be
    /// installed.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError`] for the first unusable file or entry.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, InventoryError> {
        let path = path.as_ref().to_path_buf();
        let clients = RwLock::new(build(&path)?);
        Ok(Self { path, clients })
    }

    /// Re-read the file, returning the device count. On error the previous
    /// devices stay in effect.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn reload(&self) -> Result<usize, InventoryError> {
        let fresh = build(&self.path)?;
        let count = fresh.len();
        *self
            .clients
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fresh;
        Ok(count)
    }

    /// Device names, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.read().keys().cloned().collect()
    }

    /// The client for `name`.
    #[must_use]
    pub fn client(&self, name: &str) -> Option<Arc<FortiClient>> {
        self.read().get(name).cloned()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Clients> {
        self.clients
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn build(path: &Path) -> Result<Clients, InventoryError> {
    let inventory = FileInventory::<Device, serde_json::Value>::load(path)?;
    let mut clients = Clients::new();
    for name in inventory.names() {
        let device = inventory.get_device(&name)?;
        let client = connect(device).map_err(|reason| InventoryError::Device {
            name: name.clone(),
            reason,
        })?;
        clients.insert(name, Arc::new(client));
    }
    Ok(clients)
}

fn connect(device: Device) -> Result<FortiClient, String> {
    let limits = SecretLimits::default();
    let token = match (&device.api_token_file, &device.api_token_env) {
        (Some(file), None) => load_from_file(file, limits),
        (None, Some(variable)) => load_from_env(variable, limits),
        _ => return Err("name exactly one of api_token_file and api_token_env".to_owned()),
    }
    .map_err(|error: SecretError| error.to_string())?;
    let ca_pem = device
        .ca_pem_path
        .map(|path| std::fs::read_to_string(&path))
        .transpose()
        .map_err(|error| format!("ca_pem_path: {error}"))?;
    FortiClient::new(&device.endpoint, token, device.vdom, ca_pem)
        .map_err(|error: FortiError| error.to_string())
}

#![forbid(unsafe_code)]
//! SigmaOS Cryptomator integration: encrypted vault lifecycle management.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptomatorError {
    #[error("vault not found: {0}")]
    VaultNotFound(String),
    #[error("vault already unlocked: {0}")]
    AlreadyUnlocked(String),
    #[error("vault locked: {0}")]
    VaultLocked(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum VaultState {
    Locked,
    Unlocked,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptomatorVault {
    pub name: String,
    pub vault_path: String,
    pub mount_path: Option<String>,
    pub state: VaultState,
}

impl CryptomatorVault {
    pub fn new(name: &str, vault_path: &str) -> Result<Self, CryptomatorError> {
        if vault_path.is_empty() {
            return Err(CryptomatorError::InvalidPath(
                "vault path cannot be empty".into(),
            ));
        }
        Ok(Self {
            name: name.to_string(),
            vault_path: vault_path.to_string(),
            mount_path: None,
            state: VaultState::Locked,
        })
    }

    pub fn unlock(&mut self, mount_path: &str) -> Result<(), CryptomatorError> {
        if self.state == VaultState::Unlocked {
            return Err(CryptomatorError::AlreadyUnlocked(self.name.clone()));
        }
        self.mount_path = Some(mount_path.to_string());
        self.state = VaultState::Unlocked;
        Ok(())
    }

    pub fn lock(&mut self) -> Result<(), CryptomatorError> {
        if self.state == VaultState::Locked {
            return Err(CryptomatorError::VaultLocked(self.name.clone()));
        }
        self.mount_path = None;
        self.state = VaultState::Locked;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        self.state == VaultState::Unlocked
    }
}

pub struct CryptomatorManager {
    vaults: Vec<CryptomatorVault>,
}

impl CryptomatorManager {
    pub fn new() -> Self {
        Self { vaults: Vec::new() }
    }
    pub fn add_vault(&mut self, v: CryptomatorVault) {
        self.vaults.push(v);
    }
    pub fn get_vault(&self, name: &str) -> Result<&CryptomatorVault, CryptomatorError> {
        self.vaults
            .iter()
            .find(|v| v.name == name)
            .ok_or_else(|| CryptomatorError::VaultNotFound(name.to_string()))
    }
    pub fn get_vault_mut(&mut self, name: &str) -> Result<&mut CryptomatorVault, CryptomatorError> {
        self.vaults
            .iter_mut()
            .find(|v| v.name == name)
            .ok_or_else(|| CryptomatorError::VaultNotFound(name.to_string()))
    }
    pub fn unlocked_vaults(&self) -> Vec<&CryptomatorVault> {
        self.vaults.iter().filter(|v| v.is_unlocked()).collect()
    }

    /// All vaults in registration order.
    pub fn vaults(&self) -> &[CryptomatorVault] {
        &self.vaults
    }
}

impl Default for CryptomatorManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_unlock_vault_aaa() {
        // Arrange
        let mut mgr = CryptomatorManager::new();
        mgr.add_vault(CryptomatorVault::new("personal", "/home/user/vault").unwrap());
        // Act
        mgr.get_vault_mut("personal")
            .unwrap()
            .unlock("/mnt/personal")
            .unwrap();
        // Assert
        assert!(mgr.get_vault("personal").unwrap().is_unlocked());
        assert_eq!(mgr.unlocked_vaults().len(), 1);
    }
    #[test]
    fn test_lock_vault_aaa() {
        // Arrange
        let mut vault = CryptomatorVault::new("work", "/home/user/work-vault").unwrap();
        vault.unlock("/mnt/work").unwrap();
        // Act
        vault.lock().unwrap();
        // Assert
        assert!(!vault.is_unlocked());
        assert!(vault.mount_path.is_none());
    }
    #[test]
    fn test_double_unlock_aaa() {
        // Arrange
        let mut vault = CryptomatorVault::new("docs", "/home/user/docs-vault").unwrap();
        vault.unlock("/mnt/docs").unwrap();
        // Act
        let result = vault.unlock("/mnt/docs2");
        // Assert
        assert!(matches!(result, Err(CryptomatorError::AlreadyUnlocked(_))));
    }
    #[test]
    fn test_vault_not_found_aaa() {
        // Arrange
        let mgr = CryptomatorManager::new();
        // Act
        let result = mgr.get_vault("missing");
        // Assert
        assert!(matches!(result, Err(CryptomatorError::VaultNotFound(_))));
    }

    #[test]
    fn test_invalid_empty_path() {
        // Arrange / Act
        let result = CryptomatorVault::new("vault", "");
        // Assert
        assert!(matches!(result, Err(CryptomatorError::InvalidPath(_))));
    }

    #[test]
    fn test_initial_state_locked() {
        // Arrange / Act
        let vault = CryptomatorVault::new("vault", "/path").unwrap();
        // Assert
        assert_eq!(vault.state, VaultState::Locked);
        assert!(!vault.is_unlocked());
    }

    #[test]
    fn test_lock_when_locked() {
        // Arrange
        let mut vault = CryptomatorVault::new("vault", "/path").unwrap();
        // Act
        let result = vault.lock();
        // Assert
        assert!(matches!(result, Err(CryptomatorError::VaultLocked(_))));
    }

    #[test]
    fn test_unlock_sets_mount_path() {
        // Arrange
        let mut vault = CryptomatorVault::new("vault", "/path").unwrap();
        // Act
        vault.unlock("/mnt/vault").unwrap();
        // Assert
        assert_eq!(vault.mount_path, Some("/mnt/vault".to_string()));
    }

    #[test]
    fn test_vault_state_values() {
        // Arrange / Assert
        assert_eq!(VaultState::Locked, VaultState::Locked);
        assert_eq!(VaultState::Unlocked, VaultState::Unlocked);
        assert_eq!(VaultState::Missing, VaultState::Missing);
    }
}

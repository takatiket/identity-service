//! Store in-memory untuk uji. Meniru semantik `PgStore` (termasuk atomisitas
//! rotasi lewat satu Mutex), tapi BUKAN pengganti uji terhadap Postgres.

use std::sync::Mutex;

use async_trait::async_trait;
use uuid::Uuid;

use super::{Account, AccountStatus, Credentials, NewRefresh, Rotation, Store, StoreError};

struct Row {
    new: NewRefresh,
    rotated: bool,
    revoked: bool,
}

#[derive(Default)]
struct State {
    accounts: Vec<(Account, String)>,
    refresh: Vec<Row>,
    last_login: Vec<(i64, i64)>,
}

#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<State>,
}

impl MemoryStore {
    pub fn set_status(&self, id: i64, status: AccountStatus) {
        let mut s = self.state.lock().unwrap();
        s.accounts
            .iter_mut()
            .find(|(a, _)| a.id == id)
            .unwrap()
            .0
            .status = status;
    }

    pub fn add_role(&self, id: i64, role: &str) {
        let mut s = self.state.lock().unwrap();
        s.accounts
            .iter_mut()
            .find(|(a, _)| a.id == id)
            .unwrap()
            .0
            .roles
            .push(role.to_string());
    }

    pub fn remove_role(&self, id: i64, role: &str) {
        let mut s = self.state.lock().unwrap();
        s.accounts
            .iter_mut()
            .find(|(a, _)| a.id == id)
            .unwrap()
            .0
            .roles
            .retain(|r| r != role);
    }

    pub fn last_login(&self, id: i64) -> Option<i64> {
        self.state
            .lock()
            .unwrap()
            .last_login
            .iter()
            .rev()
            .find(|(i, _)| *i == id)
            .map(|(_, t)| *t)
    }

    pub fn password_hash(&self, id: i64) -> String {
        self.state
            .lock()
            .unwrap()
            .accounts
            .iter()
            .find(|(a, _)| a.id == id)
            .unwrap()
            .1
            .clone()
    }

    pub fn refresh_rows(&self) -> usize {
        self.state.lock().unwrap().refresh.len()
    }

    pub fn stored_refresh_hashes(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .refresh
            .iter()
            .map(|r| r.new.token_hash.clone())
            .collect()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn create_account(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<Account, StoreError> {
        let mut s = self.state.lock().unwrap();
        if s.accounts.iter().any(|(a, _)| a.email == email) {
            return Err(StoreError::DuplicateEmail);
        }
        let account = Account {
            id: s.accounts.len() as i64 + 1,
            email: email.to_string(),
            name: name.to_string(),
            status: AccountStatus::Active,
            roles: vec![role.to_string()],
        };
        s.accounts
            .push((account.clone(), password_hash.to_string()));
        Ok(account)
    }

    async fn credentials_by_email(&self, email: &str) -> Result<Option<Credentials>, StoreError> {
        let s = self.state.lock().unwrap();
        Ok(s.accounts
            .iter()
            .find(|(a, _)| a.email == email)
            .map(|(a, h)| Credentials {
                account: a.clone(),
                password_hash: h.clone(),
            }))
    }

    async fn account_by_id(&self, id: i64) -> Result<Option<Account>, StoreError> {
        let s = self.state.lock().unwrap();
        Ok(s.accounts
            .iter()
            .find(|(a, _)| a.id == id)
            .map(|(a, _)| a.clone()))
    }

    async fn credentials_by_id(&self, id: i64) -> Result<Option<Credentials>, StoreError> {
        let s = self.state.lock().unwrap();
        Ok(s.accounts
            .iter()
            .find(|(a, _)| a.id == id)
            .map(|(a, h)| Credentials {
                account: a.clone(),
                password_hash: h.clone(),
            }))
    }

    async fn accounts_by_ids(&self, ids: &[i64]) -> Result<Vec<Account>, StoreError> {
        let s = self.state.lock().unwrap();
        let mut found: Vec<Account> = s
            .accounts
            .iter()
            .filter(|(a, _)| ids.contains(&a.id))
            .map(|(a, _)| a.clone())
            .collect();
        found.sort_by_key(|a| a.id);
        Ok(found)
    }

    async fn touch_last_login(&self, id: i64, now: i64) -> Result<(), StoreError> {
        self.state.lock().unwrap().last_login.push((id, now));
        Ok(())
    }

    async fn insert_refresh(&self, new: &NewRefresh) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        if s.refresh.iter().any(|r| r.new.token_hash == new.token_hash) {
            return Err(StoreError::Backend("token_hash duplikat".into()));
        }
        s.refresh.push(Row {
            new: new.clone(),
            rotated: false,
            revoked: false,
        });
        Ok(())
    }

    async fn rotate_refresh(&self, token_hash: &[u8], now: i64) -> Result<Rotation, StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(row) = s
            .refresh
            .iter_mut()
            .find(|r| r.new.token_hash == token_hash)
        else {
            return Ok(Rotation::Invalid);
        };
        if !row.rotated && !row.revoked && row.new.expires_at > now {
            row.rotated = true;
            return Ok(Rotation::Rotated {
                account_id: row.new.account_id,
                family_id: row.new.family_id,
                role: row.new.role.clone(),
            });
        }
        if row.rotated && !row.revoked {
            return Ok(Rotation::Reused {
                family_id: row.new.family_id,
            });
        }
        Ok(Rotation::Invalid)
    }

    async fn revoke_family(&self, family_id: Uuid, _now: i64) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        s.refresh
            .iter_mut()
            .filter(|r| r.new.family_id == family_id)
            .for_each(|r| r.revoked = true);
        Ok(())
    }

    async fn revoke_family_of(&self, token_hash: &[u8], _now: i64) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(family) = s
            .refresh
            .iter()
            .find(|r| r.new.token_hash == token_hash)
            .map(|r| r.new.family_id)
        else {
            return Ok(());
        };
        s.refresh
            .iter_mut()
            .filter(|r| r.new.family_id == family)
            .for_each(|r| r.revoked = true);
        Ok(())
    }

    async fn revoke_all_for_account(&self, account_id: i64, _now: i64) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        s.refresh
            .iter_mut()
            .filter(|r| r.new.account_id == account_id)
            .for_each(|r| r.revoked = true);
        Ok(())
    }

    async fn change_password(
        &self,
        id: i64,
        expected_hash: &str,
        new_hash: &str,
        _now: i64,
    ) -> Result<bool, StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(entry) = s
            .accounts
            .iter_mut()
            .find(|(a, h)| a.id == id && h == expected_hash)
        else {
            return Ok(false);
        };
        entry.1 = new_hash.to_string();
        s.refresh
            .iter_mut()
            .filter(|r| r.new.account_id == id)
            .for_each(|r| r.revoked = true);
        Ok(true)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

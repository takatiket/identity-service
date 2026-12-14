use async_trait::async_trait;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{Account, AccountStatus, Credentials, NewRefresh, Rotation, Store, StoreError};

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        PgStore { pool }
    }
}

const ACCOUNT_SELECT: &str = r#"
    SELECT a.id, a.email, a.name, a.status, a.password_hash,
           COALESCE(ARRAY_AGG(r.role ORDER BY r.role) FILTER (WHERE r.role IS NOT NULL), '{}') AS roles
      FROM accounts a
      LEFT JOIN account_roles r ON r.account_id = a.id
"#;

fn credentials_from_row(row: &PgRow) -> Result<Credentials, StoreError> {
    let status: String = row.try_get("status")?;
    Ok(Credentials {
        account: Account {
            id: row.try_get("id")?,
            email: row.try_get("email")?,
            name: row.try_get("name")?,
            status: AccountStatus::parse(&status).ok_or_else(|| {
                StoreError::Backend(format!("status akun tidak dikenal: {status}"))
            })?,
            roles: row.try_get("roles")?,
        },
        password_hash: row.try_get("password_hash")?,
    })
}

#[async_trait]
impl Store for PgStore {
    async fn create_account(
        &self,
        email: &str,
        name: &str,
        password_hash: &str,
        role: &str,
    ) -> Result<Account, StoreError> {
        let mut tx = self.pool.begin().await?;

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (email, name, password_hash) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(email)
        .bind(name)
        .bind(password_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => StoreError::DuplicateEmail,
            other => StoreError::from(other),
        })?;

        sqlx::query("INSERT INTO account_roles (account_id, role) VALUES ($1, $2)")
            .bind(id)
            .bind(role)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        Ok(Account {
            id,
            email: email.to_string(),
            name: name.to_string(),
            status: AccountStatus::Active,
            roles: vec![role.to_string()],
        })
    }

    async fn credentials_by_email(&self, email: &str) -> Result<Option<Credentials>, StoreError> {
        let sql = format!("{ACCOUNT_SELECT} WHERE a.email = $1 GROUP BY a.id");
        let row = sqlx::query(&sql)
            .bind(email)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(credentials_from_row).transpose()
    }

    async fn account_by_id(&self, id: i64) -> Result<Option<Account>, StoreError> {
        let sql = format!("{ACCOUNT_SELECT} WHERE a.id = $1 GROUP BY a.id");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row
            .as_ref()
            .map(credentials_from_row)
            .transpose()?
            .map(|c| c.account))
    }

    async fn credentials_by_id(&self, id: i64) -> Result<Option<Credentials>, StoreError> {
        let sql = format!("{ACCOUNT_SELECT} WHERE a.id = $1 GROUP BY a.id");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(credentials_from_row).transpose()
    }

    async fn accounts_by_ids(&self, ids: &[i64]) -> Result<Vec<Account>, StoreError> {
        let sql = format!("{ACCOUNT_SELECT} WHERE a.id = ANY($1) GROUP BY a.id ORDER BY a.id");
        let rows = sqlx::query(&sql).bind(ids).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|r| credentials_from_row(r).map(|c| c.account))
            .collect()
    }

    async fn touch_last_login(&self, id: i64, now: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE accounts SET last_login_at = to_timestamp($2::double precision), updated_at = now() WHERE id = $1")
            .bind(id)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn insert_refresh(&self, new: &NewRefresh) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO refresh_tokens (id, account_id, family_id, role, token_hash, issued_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, to_timestamp($6::double precision), to_timestamp($7::double precision))",
        )
        .bind(new.id)
        .bind(new.account_id)
        .bind(new.family_id)
        .bind(&new.role)
        .bind(&new.token_hash)
        .bind(new.issued_at)
        .bind(new.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn rotate_refresh(&self, token_hash: &[u8], now: i64) -> Result<Rotation, StoreError> {
        // Satu statement atomik: hanya satu dari beberapa penukaran paralel yang
        // mengubah baris (rotated_at IS NULL); sisanya jatuh ke cabang "Reused".
        let rotated = sqlx::query(
            "UPDATE refresh_tokens
                SET rotated_at = to_timestamp($2::double precision)
              WHERE token_hash = $1
                AND rotated_at IS NULL
                AND revoked_at IS NULL
                AND expires_at > to_timestamp($2::double precision)
          RETURNING account_id, family_id, role",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = rotated {
            return Ok(Rotation::Rotated {
                account_id: row.try_get("account_id")?,
                family_id: row.try_get("family_id")?,
                role: row.try_get("role")?,
            });
        }

        let existing = sqlx::query(
            "SELECT family_id, (rotated_at IS NOT NULL) AS rotated, (revoked_at IS NOT NULL) AS revoked
               FROM refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;

        match existing {
            Some(row) => {
                let rotated: bool = row.try_get("rotated")?;
                let revoked: bool = row.try_get("revoked")?;
                if rotated && !revoked {
                    Ok(Rotation::Reused {
                        family_id: row.try_get("family_id")?,
                    })
                } else {
                    Ok(Rotation::Invalid)
                }
            }
            None => Ok(Rotation::Invalid),
        }
    }

    async fn revoke_family(&self, family_id: Uuid, now: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE refresh_tokens SET revoked_at = to_timestamp($2::double precision) WHERE family_id = $1 AND revoked_at IS NULL")
            .bind(family_id)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn revoke_family_of(&self, token_hash: &[u8], now: i64) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = to_timestamp($2::double precision)
              WHERE revoked_at IS NULL
                AND family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)",
        )
        .bind(token_hash)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn revoke_all_for_account(&self, account_id: i64, now: i64) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = to_timestamp($2::double precision)
              WHERE account_id = $1 AND revoked_at IS NULL",
        )
        .bind(account_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn change_password(
        &self,
        id: i64,
        expected_hash: &str,
        new_hash: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;

        let changed = sqlx::query(
            "UPDATE accounts SET password_hash = $3, updated_at = now()
              WHERE id = $1 AND password_hash = $2",
        )
        .bind(id)
        .bind(expected_hash)
        .bind(new_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if changed == 0 {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = to_timestamp($2::double precision)
              WHERE account_id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(true)
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

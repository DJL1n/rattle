// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Where the passkeys are.
//!
//! `Store` is what the ceremonies need. `Table` keeps the passkeys in one file with the stack's own `db`, which holds
//! all of it in memory and writes all of it at each change: fine for some thousand accounts. For more, write the five
//! functions over your own database.

use crate::{Error, Passkey, MAX_PER_ACCOUNT};
use auth::passkey::Credential;
use db::store::Database;
use db::value::Value;
use session::base64url;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// The passkeys of every account. Each call is one step: nothing another call does comes in between.
pub trait Store: Send + Sync {
    /// Stores a new passkey. `Error::Taken` when any account has one with this `credential.id`, and `Error::Full` when
    /// this account has `MAX_PER_ACCOUNT`.
    fn add(&self, passkey: &Passkey) -> Result<(), Error>;
    /// The passkey with this `credential.id`.
    fn find(&self, id: &[u8]) -> Result<Option<Passkey>, Error>;
    /// The passkeys of an account, the oldest first.
    fn of(&self, account: &str) -> Result<Vec<Passkey>, Error>;
    /// Notes a sign-in: the new counter, whether the passkey is backed up, and when. `false`, and nothing changes,
    /// when the passkey is gone or its counter is no longer `was.sign_count`.
    fn used(&self, was: &Credential, sign_count: u32, backed_up: bool, now: u64) -> Result<bool, Error>;
    /// Removes a passkey of this account, such as that of a lost device. `false` when the account has none with this ID.
    /// It ends no session: end those yourself.
    fn remove(&self, account: &str, id: &[u8]) -> Result<bool, Error>;
}

const COLUMNS: &str = "id, account, handle, public_key, sign_count, user_verified, backup_eligible, backed_up, aaguid, added, used";

/// The passkeys in one file. One process at a time may have it open.
pub struct Table(Mutex<Database>);

impl Table {
    /// Opens the file, or makes it.
    pub fn open(path: &Path) -> Result<Table, Error> {
        let mut database = Database::open(path).map_err(Error::Store)?;
        if database.execute("SELECT count(*) FROM passkey", &[]).is_err() {
            let table = "CREATE TABLE passkey (id TEXT PRIMARY KEY, account TEXT NOT NULL, handle TEXT NOT NULL, \
                public_key TEXT NOT NULL, sign_count INTEGER NOT NULL, user_verified INTEGER NOT NULL, \
                backup_eligible INTEGER NOT NULL, backed_up INTEGER NOT NULL, aaguid TEXT NOT NULL, added INTEGER NOT NULL, \
                used INTEGER)";
            database.execute(table, &[]).map_err(Error::Store)?;
        }
        let table = Table(Mutex::new(database));
        // A table of another shape is refused now and not at somebody's sign-in.
        read(&mut table.lock(), "id = ''", &[])?;
        Ok(table)
    }

    fn lock(&self) -> MutexGuard<'_, Database> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Store for Table {
    fn add(&self, passkey: &Passkey) -> Result<(), Error> {
        let mut database = self.lock();
        let Credential { id, public_key, sign_count, user_verified, backup_eligible, backed_up, aaguid } = &passkey.credential;
        if !read(&mut database, "id = ?", &[bytes(id)])?.is_empty() {
            return Err(Error::Taken);
        }
        if read(&mut database, "account = ?", &[text(&passkey.account)])?.len() >= MAX_PER_ACCOUNT {
            return Err(Error::Full);
        }
        let row = [
            bytes(id),
            text(&passkey.account),
            bytes(&passkey.handle),
            bytes(public_key),
            Value::Int((*sign_count).into()),
            Value::Int((*user_verified).into()),
            Value::Int((*backup_eligible).into()),
            Value::Int((*backed_up).into()),
            bytes(aaguid),
            time(passkey.added)?,
            passkey.used.map_or(Ok(Value::Null), time)?,
        ];
        change(&mut database, &format!("INSERT INTO passkey ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"), &row)?;
        Ok(())
    }

    fn find(&self, id: &[u8]) -> Result<Option<Passkey>, Error> {
        Ok(read(&mut self.lock(), "id = ?", &[bytes(id)])?.pop())
    }

    fn of(&self, account: &str) -> Result<Vec<Passkey>, Error> {
        read(&mut self.lock(), "account = ?", &[text(account)])
    }

    fn used(&self, was: &Credential, sign_count: u32, backed_up: bool, now: u64) -> Result<bool, Error> {
        let sql = "UPDATE passkey SET sign_count = ?, backed_up = ?, used = ? WHERE id = ? AND sign_count = ?";
        let values = [Value::Int(sign_count.into()), Value::Int(backed_up.into()), time(now)?, bytes(&was.id), Value::Int(was.sign_count.into())];
        change(&mut self.lock(), sql, &values)
    }

    fn remove(&self, account: &str, id: &[u8]) -> Result<bool, Error> {
        change(&mut self.lock(), "DELETE FROM passkey WHERE id = ? AND account = ?", &[bytes(id), text(account)])
    }
}

/// Whether the statement changed a row.
fn change(database: &mut Database, sql: &str, values: &[Value]) -> Result<bool, Error> {
    Ok(database.execute(sql, values).map_err(Error::Store)?.changed != 0)
}

fn read(database: &mut Database, which: &str, values: &[Value]) -> Result<Vec<Passkey>, Error> {
    let found = database.execute(&format!("SELECT {COLUMNS} FROM passkey WHERE {which} ORDER BY added, id"), values).map_err(Error::Store)?;
    found.rows.iter().map(|row| passkey(row).ok_or_else(|| Error::Store("a passkey in the file is not one".into()))).collect()
}

fn passkey(row: &[Value]) -> Option<Passkey> {
    let [id, account, handle, public_key, sign_count, user_verified, backup_eligible, backed_up, aaguid, added, used] = row else {
        return None;
    };
    Some(Passkey {
        account: as_text(account)?.to_string(),
        handle: as_bytes(handle)?,
        credential: Credential {
            id: as_bytes(id)?,
            public_key: as_bytes(public_key)?,
            sign_count: as_number(sign_count)?.try_into().ok()?,
            user_verified: as_flag(user_verified)?,
            backup_eligible: as_flag(backup_eligible)?,
            backed_up: as_flag(backed_up)?,
            aaguid: as_bytes(aaguid)?.try_into().ok()?,
        },
        added: as_number(added)?,
        used: match used {
            Value::Null => None,
            used => Some(as_number(used)?),
        },
    })
}

fn text(text: &str) -> Value {
    Value::Text(text.to_string())
}

fn bytes(bytes: &[u8]) -> Value {
    Value::Text(base64url::encode(bytes))
}

fn time(seconds: u64) -> Result<Value, Error> {
    seconds.try_into().map(Value::Int).map_err(|_| Error::Store("the clock is off".into()))
}

fn as_text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(text) => Some(text),
        _ => None,
    }
}

fn as_bytes(value: &Value) -> Option<Vec<u8>> {
    base64url::decode(as_text(value)?).ok()
}

fn as_number(value: &Value) -> Option<u64> {
    match value {
        Value::Int(number) => (*number).try_into().ok(),
        _ => None,
    }
}

fn as_flag(value: &Value) -> Option<bool> {
    match value {
        Value::Int(0) => Some(false),
        Value::Int(1) => Some(true),
        _ => None,
    }
}

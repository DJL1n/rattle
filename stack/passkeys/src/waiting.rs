// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! The challenges that wait for an answer, each of which can be taken once.
//!
//! They are in memory: after a restart people ask again, and several servers behind one address have to send a browser
//! to the same one for the two requests.

use crate::{random, Error, LIFETIME};
use crypto::ct;
use session::base64url;
use std::collections::VecDeque;
use std::sync::Mutex;

/// What a challenge is for.
#[derive(Debug)]
pub enum For {
    /// A new passkey of this account, which the device will know by the handle.
    New { account: String, handle: Vec<u8> },
    SignIn,
}

struct One {
    ticket: String,
    ceremony: For,
    challenge: [u8; 32],
    until: u64,
}

pub struct Waiting {
    /// The oldest first.
    all: Mutex<VecDeque<One>>,
    max: usize,
}

impl Waiting {
    pub fn new(max: usize) -> Waiting {
        Waiting { all: Mutex::new(VecDeque::new()), max }
    }

    /// Keeps `challenge` and gives the ticket to take it with. When too many wait, the oldest goes: a flood of
    /// questions then has to be faster than people are, while refusing the new ones would lock everybody out.
    pub fn put(&self, ceremony: For, challenge: [u8; 32], now: u64) -> Result<String, Error> {
        let ticket = base64url::encode(&random()?);
        let mut all = self.all.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        all.retain(|one| now <= one.until);
        while all.len() >= self.max {
            all.pop_front();
        }
        all.push_back(One { ticket: ticket.clone(), ceremony, challenge, until: now.saturating_add(LIFETIME) });
        Ok(ticket)
    }

    /// Forgets the challenge of `ticket` and gives it, unless it is too old.
    pub fn take(&self, ticket: &str, now: u64) -> Option<(For, [u8; 32])> {
        let mut all = self.all.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let place = all.iter().position(|one| ct::eq(one.ticket.as_bytes(), ticket.as_bytes()))?;
        let one = all.remove(place)?;
        (now <= one.until).then_some((one.ceremony, one.challenge))
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.all.lock().unwrap().len()
    }
}

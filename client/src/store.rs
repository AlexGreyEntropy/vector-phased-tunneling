// the keys of one account a tunnel names, kept in its holder's folder.
// The account's address is that of its first key. Every time the account signs it moves to its next key, which is made here before the transaction is sent.
// The scheme of each next key is drawn by the system's random source. Once the move lands the ledger shows that scheme, and of the key only a hash until the key must sign.



use std::{
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};



use solana_address::Address;
use vector_signer::{SignError, VectorAccount};



use crate::{
    keys,
    party::{self, key_path, party, Party, KINDS, SCHEMES, WINTERNITZ},
};


/// What the ledger holds for an account: nothing yet, the hash of a key, or a key itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    Never,
    Hidden,
    Shown,
}


// What vt keeps beside a key that signs a transaction of the tunnel: the tunnel's nonce then, and the new key 4 if a recovery names one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Noted {
    pub nonce: [u8; 32],
    pub key4: Option<Address>,
}


// The place among the four schemes that one random byte draws: each of them for 64 of the 256 bytes.
pub fn drawn_scheme(byte: u8) -> usize {
    usize::from(byte) % SCHEMES.len()
}



// How many of a scheme's Initialize instructions go in one transaction, by the compute each of them takes.
pub fn per_transaction(scheme: &str) -> usize {
    match scheme {
        "mldsa44" => 3,
        "mayo2" => 2,
        _ => 1,
    }
}


// the first of a person's accounts that holds a key of `scheme` now, given the scheme each of them holds.
pub fn first_holding(now: &[&str], scheme: &str) -> Option<usize> {
    now.iter().position(|held| *held == scheme)
}


/// One account of the tunnel of `people` in `home`: `place` tells the accounts of one folder apart.
#[derive(Clone)]
pub struct Slot {
    home: PathBuf,
    people: u8,
    place: u32,
}


impl Slot {
    pub fn new(home: &Path, people: u8, place: u32) -> Self {
        Self {
            home: home.to_path_buf(),
            people,
            place,
        }
    }

    /// The first place of `home` that keeps no key of a tunnel of `people` yet, where a new account of that folder starts.
    pub fn unused(home: &Path, people: u8) -> Self {
        let mut place = 0;
        while Self::new(home, people, place).kept() > 0 {
            place += 1;
        }
        Self::new(home, people, place)
    }

    /// the slot of `home` whose account is at `address`, among the places that keep a key.
    pub fn holding(home: &Path, people: u8, address: &[u8; 32]) -> Result<Option<Self>, SignError> {
        for place in 0.. {
            let slot = Self::new(home, people, place);
            if slot.kept() == 0 {
                break;
            }
            if slot.address()?.as_array() == address {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    // What the file of key `n` starts with, before the file name of its scheme.
    fn name(&self, n: u32) -> String {
        format!("account{}-{}-{}.", self.people, self.place, n)
    }

    // the place of the kind key `n` was made with, if that key is kept.
    fn scheme_of(&self, n: u32) -> Option<usize> {
        let name = self.name(n);
        (0..KINDS.len()).find(|at| key_path(*at, &self.home, &name).exists())
    }

    /// Key `n` of an account of Winternitz keys. Its signature names key n + 1, which is made now if it is not kept yet, a Winternitz key again.
    fn winternitz(&self, n: u32) -> Result<Party, SignError> {
        let next = key_path(WINTERNITZ, &self.home, &self.name(n + 1));
        let next = party::winternitz_public(&next, true)?;
        party::winternitz(
            &key_path(WINTERNITZ, &self.home, &self.name(n)),
            next,
            false,
        )
    }

    // Whether key `n` has sgined. Only a Winternitz key is spent by its first signature, so for every other kind this is false.
    pub fn signed(&self, n: u32) -> Result<bool, SignError> {
        match self.scheme_of(n) {
            Some(WINTERNITZ) => {
                party::winternitz_signed(&key_path(WINTERNITZ, &self.home, &self.name(n)))
            }
            Some(_) => Ok(false),
            None => Err(self.missing(n)),
        }
    }

    // The file beside key `n` where vt keeps the tunnel's nonce of the transaction that key signs.
    fn record(&self, n: u32) -> PathBuf {
        self.home.join(format!("{}nonce", self.name(n)))
    }

    // Writes beside key `n` the tunnel's nonce of the transaction it is about to sign, with the new key 4 a recovery names.
    // A key that has signed, as `signed` from the key that is held tells, keeps the record of the one transaction it signed.
    pub fn note(
        &self,
        n: u32,
        signed: bool,
        nonce: &[u8; 32],
        key4: Option<&Address>,
    ) -> Result<(), SignError> {
        if signed {
            return Ok(());
        }
        let mut record = nonce.to_vec();
        if let Some(key4) = key4 {
            record.extend(key4.to_bytes());
        }
        // A link in the place of the record is refused.
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.record(n))?
            .write_all(&record)?;
        Ok(())
    }

    // the record beside key `n`, if vt wrote one. A file of another length is no record.
    pub fn noted(&self, n: u32) -> Result<Option<Noted>, SignError> {
        let record = match std::fs::read(self.record(n)) {
            Ok(record) => record,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let key4 = match record.get(32..) {
            Some(key4) if key4.len() == 32 => Some(Address::new_from_array(key4.try_into()?)),
            _ => None,
        };
        Ok(match record.len() {
            32 | 64 => Some(Noted {
                nonce: record[..32].try_into()?,
                key4,
            }),
            _ => None,
        })
    }

    //whether the account waits for a transaction to land: it still shows key `n` and the record beside that key holds the tunnel's nonce now.
    // A Winternitz key waits only once it has signed...
    pub fn waits(&self, n: u32, shown: bool, nonce: &[u8; 32]) -> Result<bool, SignError> {
        if !shown || self.noted(n)?.map(|noted| noted.nonce) != Some(*nonce) {
            return Ok(false);
        }
        match self.scheme_of(n) {
            Some(WINTERNITZ) => self.signed(n),
            _ => Ok(true),
        }
    }

    // Takes away the record beside key `n` before that key signs a move of its own account, unless it has signed, as `signed` from the key that is held tells.
    pub fn forget(&self, n: u32, signed: bool) -> Result<(), SignError> {
        if signed {
            return Ok(());
        }
        match std::fs::remove_file(self.record(n)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    // whether vt keeps a record beside any key of the account.
    pub fn has_records(&self) -> bool {
        (0..self.kept()).any(|n| self.record(n).exists())
    }

    // whether the account's keys are Winternitz keys, which its first key tells.
    pub fn is_winternitz(&self) -> bool {
        self.scheme_of(0) == Some(WINTERNITZ)
    }

    fn missing(&self, n: u32) -> SignError {
        format!("no key {n} of this account in {}", self.home.display()).into()
    }

    // How many keys are kept: the first is key 0, and each next one follows without a gap.
    pub fn kept(&self) -> u32 {
        let mut n = 0;
        while self.scheme_of(n).is_some() {
            n += 1;
        }
        n
    }

    // The address of the account. Its first key is made with the scheme at place `at` if no key is kept yet.
    pub fn first(&self, at: usize) -> Result<Address, SignError> {
        if self.scheme_of(0).is_none() {
            let path = key_path(at, &self.home, &self.name(0));
            match at {
                WINTERNITZ => drop(party::winternitz_public(&path, true)?),
                _ => drop(party(at, &path, true)?),
            }
        }
        self.address()
    }

    pub fn key(&self, n: u32) -> Result<Party, SignError> {
        let at = self.scheme_of(n).ok_or_else(|| self.missing(n))?;
        match at {
            WINTERNITZ => self.winternitz(n),
            _ => party(at, &key_path(at, &self.home, &self.name(n)), false),
        }
    }

    // The address of the account: that of its first key, whatever key it holds now.
    // For a Winternitz account only the first key's file is read, not the next key its signature names.
    pub fn address(&self) -> Result<Address, SignError> {
        match self.scheme_of(0) {
            Some(WINTERNITZ) => {
                let path = key_path(WINTERNITZ, &self.home, &self.name(0));
                let zeros = [0; vector_winternitz::PUBLIC_KEY_LEN];
                Ok(party::winternitz(&path, zeros, false)?.address)
            }
            _ => Ok(self.key(0)?.address),
        }
    }

    // the key after key `n`: the one already kept for it, or a new one of a scheme the system's random source draws.
    // After a Winternitz key it is a Winternitz key again, which is never drawn.
    pub fn next(&self, n: u32) -> Result<Party, SignError> {
        let Some(now) = self.scheme_of(n) else {
            return Err(self.missing(n));
        };
        match (self.scheme_of(n + 1), now) {
            (Some(_), _) | (None, WINTERNITZ) => {
                if now == WINTERNITZ {
                    party::winternitz_public(
                        &key_path(WINTERNITZ, &self.home, &self.name(n + 1)),
                        true,
                    )?;
                }
                self.key(n + 1)
            }
            (None, _) => {
                let at = drawn_scheme(keys::random::<1>()?[0]);
                party(at, &key_path(at, &self.home, &self.name(n + 1)), true)
            }
        }
    }

    // the key the account holds now, found by what the ledger holds for it, with the number of that key.
    // An account that was never created is still its first key's..
    pub fn current(&self, data: Option<&[u8]>) -> Result<(u32, Party, Held), SignError> {
        let Some(data) = data.filter(|data| !data.is_empty()) else {
            return Ok((0, self.key(0)?, Held::Never));
        };
        let Ok(header) = VectorAccount::load_unchecked(data) else {
            return Err(format!("{} is not a vector account", self.address()?).into());
        };
        let hidden = header.has_commitment();
        for n in (0..self.kept()).rev() {
            let name = self.name(n);
            // One number can have a file of more than one scheme, when two commands make its key at once.
            // A Winternitz key is looked at with a next key of zeros, and only the key found is opened with its real next key, which is made then if it is not kept yet.
            for at in 0..KINDS.len() {
                let path = key_path(at, &self.home, &name);
                if !path.exists() {
                    continue;
                }
                let key = match at {
                    WINTERNITZ => {
                        party::winternitz(&path, [0; vector_winternitz::PUBLIC_KEY_LEN], false)?
                    }
                    _ => party(at, &path, false)?,
                };
                let (held, state) = match hidden {
                    true => (
                        data.get(VectorAccount::HEADER_LEN..) == Some(&key.commitment[..]),
                        Held::Hidden,
                    ),
                    false => (key.holds(data), Held::Shown),
                };
                if held {
                    return match at {
                        WINTERNITZ => {
                            drop(key);
                            Ok((n, self.winternitz(n)?, state))
                        }
                        _ => Ok((n, key, state)),
                    };
                }
            }
        }
        Err("the account holds a key that is not kept in this folder".into())
    }
}

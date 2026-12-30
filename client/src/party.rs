// One post-quantum key as the client uses it, whatever its scheme: the account it makes, how it is shown on the ledger, how it approves and how it signs.
// A key is made on this machine and stored in a file only its owner can read, and an existing key file is never replaced.
//An account that moved keeps the address of its first key, so every step here takes the address the key acts for.


use std::path::{Path, PathBuf};


use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_xmss as xmss;
use vector_interface::{key_and_added, VERIFIER};
use vector_signer::{Account, Key, SignError};
use vector_tunneling_sdk::program::ProgramKey;
use vector_xmss::Leaf;


use crate::{keys, prepare, sealed};


/// the four schemes in the order a person's accounts stand in the tunnel, and the file each one's key is kept in.
pub const SCHEMES: [&str; 4] = ["mldsa44", "falcon512", "mayo2", "xmss"];
pub(crate) const FILES: [&str; 5] = [
    "mldsa44.seed",
    "falcon512.key",
    "mayo2.seed",
    "xmss.key",
    "winternitz.key",
];


// every kind of key a folder keeps: the four schemes, then the Winternitz key, which only key 4 and the recovery account hold and which is named, never drawn.
pub const KINDS: [&str; 5] = ["mldsa44", "falcon512", "mayo2", "xmss", "winternitz"];
pub const WINTERNITZ: usize = 4;


pub const WINTERNITZ_MISS: &str = "the transaction did not land: a Winternitz key signs only once, so run the same command again to send the same signed transaction";
pub const WINTERNITZ_SPENT: &str = "the signed transaction can no longer land, since the tunnel or the account has moved on. This Winternitz key is spent and signs nothing more.";
pub const WINTERNITZ_ONCE: &str = "a Winternitz key signs once: a transaction of the tunnel that lands before its signed one kills that signature, and a spent recovery account cannot be replaced";
pub const WINTERNITZ_PERSONS: &str =
    "only key 4 and the recovery account can hold a Winternitz key";
pub const WINTERNITZ_WAITS: &str = "this Winternitz key has signed a transaction that has not landed yet: run the same command again to send it";
pub const KIND_UNKNOWN: &str =
    "the kind of the old key 4 is not known on this machine, so the new key 4 is an ML-DSA-44 key";
pub const WINTERNITZ_XMSS: &str = "an XMSS account cannot sign beside a Winternitz key, since its leaf changes the signed message on every try: name another scheme";



// What an account goes by when its key is a program, where a key goes by its scheme.
pub const PROGRAM: &str = "program";



type Show = dyn Fn(&Address, &Address) -> Result<Vec<Instruction>, SignError>;
type Approve = dyn Fn(&Address, [u8; 32]) -> Result<prepare::Approval, SignError>;
type Move = dyn Fn(&Address, &Address) -> Result<Instruction, SignError>;



pub struct Party {
    pub scheme: &'static str,
    // The account this key makes when it is an account's first key.
    pub address: Address,
    pub verifier: Address,
    // SHA256(verifier || key): all that an account holds of this key from its move until the key is shown.
    pub commitment: [u8; 32],
    // whether the key signs only so many times, so a transaction with it never gets an expiry.
    pub one_time: bool,
    /// Whether the key had signed when it was opened, which only a Winternitz key can have done.
    pub signed: bool,
    pub sign: prepare::Sign<'static>,
    identity: Vec<u8>,
    state_len: u16,
    show: Box<Show>,
    approve: Box<Approve>,
    moves: Box<Move>,
}



impl Party {
    // every Initialize that shows this key in the account at `at`: a new account of the key, or one that moved to it.
    pub fn show(&self, payer: &Address, at: &Address) -> Result<Vec<Instruction>, SignError> {
        (self.show)(payer, at)
    }

    // The approval of the account at `at`, which holds this key, at `nonce`.
    pub fn approval(&self, at: &Address, nonce: [u8; 32]) -> Result<prepare::Approval, SignError> {
        (self.approve)(at, nonce)
    }

    // Vector's Migrate that moves `account` to this key. The account signs it with the key it holds now, inside a Passthrough.
    pub fn moves(&self, account: &Address, payer: &Address) -> Result<Instruction, SignError> {
        (self.moves)(account, payer)
    }

    // whether the account with `data` shows this key, complete or still being written.
    pub fn holds(&self, data: &[u8]) -> bool {
        let state = usize::from(self.state_len);
        let from = if state < self.identity.len() {
            state
        } else {
            0
        };
        data.get(VERIFIER..VERIFIER + 32) == Some(self.verifier.as_ref())
            && key_and_added(data)
                .is_some_and(|(key, _)| key.get(from..) == self.identity.get(from..))
    }
}


fn make<K>(
    scheme: &'static str,
    key: K,
    update: K::Update,
    sign: prepare::Sign<'static>,
    one_time: bool,
) -> Party
where
    K: Key + Clone + Send + Sync + 'static,
    K::Update: Copy + 'static,
{
    let (verifier, identity) = (key.verifier(), key.identity());
    let commitment = Sha256::new()
        .chain_update(verifier)
        .chain_update(&identity)
        .finalize()
        .into();
    let (shown, approved, moved) = (key.clone(), key.clone(), key.clone());
    Party {
        scheme,
        address: Account::new(key.clone()).address(),
        verifier,
        commitment,
        one_time,
        signed: false,
        sign,
        identity,
        state_len: key.state_len(),
        show: Box::new(move |payer, at| {
            Account::from_address(*at, shown.clone()).initialize(payer)
        }),
        approve: Box::new(move |at, nonce| {
            prepare::approval(&Account::from_address(*at, approved.clone()), nonce, update)
        }),
        // Vector's SDK gives the Migrate first, then the Initialize instructions that show the key later.
        moves: Box::new(move |account, payer| {
            let mut all = Account::from_address(*account, moved.clone()).migrate(payer, &moved)?;
            Ok(all.remove(0))
        }),
    }
}


// The key of an account that `program` speaks for, the one with `tag` among that program's accounts.
// Nothing signs for it here: the program's own instruction in the transaction is its word, and its move is to this same key again.
pub fn program(program: &Address, tag: u8) -> Party {
    let key = ProgramKey {
        program: *program,
        tag,
    };
    make(PROGRAM, key, (), Box::new(|_: &[u8]| Ok(vec![])), false)
}


// a Winternitz key, kept in the library's own file at `path`, whose signature names `next`: the key the account moves to in the same transaction.
// The library records each attempt in the file before it signs, and gives the same signature again for the same message and none for any other.
pub fn winternitz(
    path: &Path,
    next: [u8; vector_winternitz::PUBLIC_KEY_LEN],
    creating: bool,
) -> Result<Party, SignError> {
    let sealer = sealed::folder_key(path)?;
    let mut signer = match (creating, path.exists()) {
        (true, false) => solana_winternitz::SigningKey::create_sealed(path, sealer)?,
        _ => solana_winternitz::SigningKey::open_sealed(path, sealer)?,
    };
    let signed = signer.next_leaf() > 0;
    let key = vector_winternitz::Winternitz::new(signer.verifying_key().to_bytes());
    let sign = Box::new(move |message: &[u8]| {
        let message: &[u8; 32] = message
            .try_into()
            .map_err(|_| SignError::from("a Winternitz key signs 32 bytes"))?;
        Ok(signer.sign(message)?.to_bytes().to_vec())
    });
    let update = vector_winternitz::NextKey(next);
    let mut party = make(KINDS[WINTERNITZ], key, update, sign, true);
    party.signed = signed;
    Ok(party)
}



/// the public key of the Winternitz key in the file at `path`, which is made first when `creating` and it is not there.
pub fn winternitz_public(
    path: &Path,
    creating: bool,
) -> Result<[u8; vector_winternitz::PUBLIC_KEY_LEN], SignError> {
    let sealer = sealed::folder_key(path)?;
    let signer = match (creating, path.exists()) {
        (true, false) => solana_winternitz::SigningKey::create_sealed(path, sealer)?,
        _ => solana_winternitz::SigningKey::open_sealed(path, sealer)?,
    };
    Ok(signer.verifying_key().to_bytes())
}



// whether the Winternitz key in the file at `path` has signed: the library recorded an attempt in it, which spends the key.
pub fn winternitz_signed(path: &Path) -> Result<bool, SignError> {
    let sealer = sealed::folder_key(path)?;
    Ok(solana_winternitz::SigningKey::open_sealed(path, sealer)?.next_leaf() > 0)
}



// Whether a signature was refused because the Winternitz key has already signed another message.
pub fn refused(error: &SignError) -> bool {
    matches!(
        error.downcast_ref::<solana_winternitz::SigningError>(),
        Some(solana_winternitz::SigningError::Exhausted)
    )
}


// What vt says when a Winternitz key refuses: its signed transaction still waits while the tunnel's nonce is the one in the record, and can no longer land otherwise.
pub fn refusal(recorded: Option<[u8; 32]>, nonce: &[u8; 32]) -> &'static str {
    match recorded == Some(*nonce) {
        true => WINTERNITZ_WAITS,
        false => WINTERNITZ_SPENT,
    }
}


// whether an XMSS key may sign: not beside a Winternitz key, since each try opens it at its next leaf, so a second try sgins another message.
pub fn beside_winternitz(xmss: bool, winternitz: bool) -> Result<(), &'static str> {
    match xmss && winternitz {
        true => Err(WINTERNITZ_XMSS),
        false => Ok(()),
    }
}



///the place of a scheme among the four, by the name the commands take for it.
pub fn named(scheme: &str) -> Option<usize> {
    SCHEMES.iter().position(|known| *known == scheme)
}


//the key file of the scheme at place `at` in `home`, with `name` before the scheme's own file name.
pub fn key_path(at: usize, home: &Path, name: &str) -> PathBuf {
    home.join(format!("{name}{}", FILES[at]))
}


// The key of the scheme at place `at`, kept in the file at `path`. When `creating`, a key that is not there yet is made first.
pub fn party(at: usize, path: &Path, creating: bool) -> Result<Party, SignError> {
    match at {
        0 => {
            let seed = key_file(path, 32, creating, || Ok(keys::random::<32>()?.to_vec()))?;
            let (key, private) = keys::mldsa44_from_seed(seed.as_slice().try_into()?);
            let sign = Box::new(move |message: &[u8]| keys::mldsa44_sign(&private, message));
            Ok(make(SCHEMES[at], key, (), sign, false))
        }
        1 => {
            let len = vector_falcon512::PUBLIC_KEY_LEN;
            let bytes = key_file(path, 0, creating, || {
                let (public, secret) = keys::falcon512_new();
                Ok([public, secret].concat())
            })?;
            if bytes.len() <= len {
                return Err("the Falcon-512 key file is too short".into());
            }
            let (key, secret) = keys::falcon512_from_bytes(&bytes[..len], &bytes[len..])?;
            let sign = Box::new(move |message: &[u8]| keys::falcon512_sign(&secret, message));
            Ok(make(SCHEMES[at], key, (), sign, false))
        }
        2 => {
            let len = mayo2::SECRET_KEY_BYTES;
            let seed = key_file(path, len, creating, || {
                Ok(keys::random::<{ mayo2::SECRET_KEY_BYTES }>()?.to_vec())
            })?;
            let (key, secret) = keys::mayo2_from_seed(seed.as_slice().try_into()?);
            let sign = Box::new(move |message: &[u8]| {
                Ok(keys::mayo2_sign(&secret, message, &keys::random()?))
            });
            Ok(make(SCHEMES[at], key, (), sign, false))
        }
        _ => {
            // the key file is the library's own, made once and locked while this key is held.
            let sealer = sealed::folder_key(path)?;
            let mut signer = match (creating, path.exists()) {
                (true, false) => xmss::SigningKey::create_sealed(path, sealer)?,
                _ => xmss::SigningKey::open_sealed(path, sealer)?,
            };
            let key = keys::xmss_key(&signer);
            let leaf = Leaf(signer.next_leaf());
            let sign = Box::new(move |message: &[u8]| keys::xmss_sign(&mut signer, message));
            Ok(make(SCHEMES[at], key, leaf, sign, true))
        }
    }
}



/// reaads a key file, or makes it once with `make` when `creating` and it is not there. A length of 0 means any length.
fn key_file(
    path: &Path,
    len: usize,
    creating: bool,
    make: impl FnOnce() -> Result<Vec<u8>, SignError>,
) -> Result<Vec<u8>, SignError> {
    if creating && !path.exists() {
        sealed::write_new(path, &make()?)?;
    }
    let bytes = std::fs::read(path)
        .map_err(|_| format!("no key at {}, run vt account create", path.display()))?;
    let bytes = sealed::opened(path, bytes, (len != 0).then_some(len))?;
    if len != 0 && bytes.len() != len {
        return Err(format!("{} holds {} bytes, not {len}", path.display(), bytes.len()).into());
    }
    Ok(bytes)
}

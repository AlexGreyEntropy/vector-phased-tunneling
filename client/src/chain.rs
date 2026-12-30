// A person's secret hash chain for the tunnel: a random seed, and a counter of the values already revealed. It is like a tear-off calendar: each sheet fits the one torn off before it.
// The tunnel stores the chain end, and each moment transaction reveals the value one step before it, so nobody can know the next value before the person shows it.
// The counter is written to disk before a valuue is used.



use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};


use sha2::{Digest, Sha256};


use crate::{keys, sealed};


pub const CHAIN_LEN: u32 = 1000;



// the value `k` steps from the seed: the seed hashed `k` times.
pub fn value(seed: &[u8; 32], k: u32) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


// How many steps from the seed the value just before `end` is, and that value. None if `end` is not on the chain or is the seed itself.
pub fn before(seed: &[u8; 32], end: &[u8; 32]) -> Option<(u32, [u8; 32])> {
    let mut value = *seed;
    for k in 1..=CHAIN_LEN {
        let previous = value;
        value = Sha256::digest(value).into();
        if value == *end {
            return Some((k - 1, previous));
        }
    }
    None
}



// A failure to seal or open the chain file, as an I/O error of the file.
fn unsealed(error: sealed::Error) -> std::io::Error {
    std::io::Error::other(error.to_string())
}



fn spent() -> std::io::Error {
    std::io::Error::other("the stored chain end is not on this chain, or nothing is left before it")
}


/// the value just before `end` on a chain whose seed is public, as the chain of a program person is. Nothing is kept for it.
pub fn public_before(seed: &[u8; 32], end: &[u8; 32]) -> std::io::Result<[u8; 32]> {
    before(seed, end).map(|(_, value)| value).ok_or_else(spent)
}



/// The file holds the seed (32 bytes) and how many values are used (u32 LE), sealed with the key of its folder.
pub struct ChainFile {
    path: PathBuf,
    seed: [u8; 32],
    used: u32,
}



impl ChainFile {
    pub fn create(path: &Path) -> std::io::Result<Self> {
        let file = Self {
            path: path.to_path_buf(),
            seed: keys::random()?,
            used: 0,
        };
        sealed::write_new(path, &file.bytes()).map_err(unsealed)?;
        Ok(file)
    }

    pub fn open(path: &Path) -> std::io::Result<Self> {
        let bytes = sealed::opened(path, std::fs::read(path)?, Some(36)).map_err(unsealed)?;
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a chain file");
        let (seed, used) = bytes.split_first_chunk::<32>().ok_or_else(bad)?;
        let used: [u8; 4] = used.try_into().map_err(|_| bad())?;
        Ok(Self {
            path: path.to_path_buf(),
            seed: *seed,
            used: u32::from_le_bytes(used),
        })
    }

    pub fn end(&self) -> [u8; 32] {
        value(&self.seed, CHAIN_LEN)
    }

    pub fn used(&self) -> u32 {
        self.used
    }

    //The value just before `end`, the chain end the tunnel stores. It never trusts the counter, which only shwos how far along the chain the tunnel is, so a value that never landed is given again.
    // The counter is written first, into a new file of this process alone, which then takkes the place of the old one, so a stop at any point leaves a whole file with the seed.
    pub fn value_before(&mut self, end: &[u8; 32]) -> std::io::Result<[u8; 32]> {
        let (steps, value) = before(&self.seed, end).ok_or_else(spent)?;
        self.used = CHAIN_LEN - steps;
        let next = self
            .path
            .with_extension(format!("next{}", std::process::id()));
        let sealed = sealed::sealed_for(&self.path, &self.bytes()).map_err(unsealed)?;
        // A file or a link already standing at the new file's name is refused.
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&next)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::AlreadyExists => std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} is there already, nothing was written", next.display()),
                ),
                _ => error,
            })?;
        out.write_all(&sealed)?;
        out.sync_all()?;
        std::fs::rename(&next, &self.path)?;
        Ok(value)
    }

    fn bytes(&self) -> Vec<u8> {
        [&self.seed[..], &self.used.to_le_bytes()].concat()
    }
}

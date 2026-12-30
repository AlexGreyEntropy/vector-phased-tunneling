//Key files kept encrypted with a passphrase: each key folder has a folder file made with scrypt, and every key file in it is sealed with AES-256-GCM. Think of a locked drawer in a locked room: the passphrase opens the room, and the room's key opens each drawer.
// The key of a file comes from the folder's key and the file's own salt through HKDF-SHA256, and every write takes a frresh salt and a fresh nonce.


use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, OpenOptions, Permissions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};


use aes_gcm::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;


use crate::keys;


pub type Error = Box<dyn std::error::Error + Send + Sync>;



/// The file in each key folder that holds the scrypt settings, the folder's salt and a check of the passphrase.
pub const FOLDER_FILE: &str = "folder.salt";



// The file in each key folder that lists the plain key files the folder held when vt first opened it, sealed like a key file.
pub const LIST_FILE: &str = "folder.keys";



const FOLDER_MAGIC: &[u8; 4] = b"VTF1";
// The folder file of a folder whose list is written: the same layout under another magic, which its check covers.
const MARKED_MAGIC: &[u8; 4] = b"VTF2";
const KEY_MAGIC: &[u8; 4] = b"VTK1";
const LIST_HEAD: &str = "vt key list 1";
// scrypt with N = 2^17, r = 8, p = 1, kept in the folder file as three bytes.
const SETTINGS: [u8; 3] = [17, 8, 1];
const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
const HEAD: usize = KEY_MAGIC.len() + SALT + NONCE;
const FOLDER_HEAD: usize = FOLDER_MAGIC.len() + SETTINGS.len() + SALT + NONCE;
const FOLDER_LEN: usize = FOLDER_HEAD + 32 + TAG;
const INFO: &[u8] = b"vector-tunneling key file 1";


// How many bytes a sealed key file holds beyond its plain content: its head and the tag.
pub const SEALED_MORE: usize = HEAD + TAG;


// the list of a folder: the name of each plain key file with the SHA-256 of its bytes.
type List = HashMap<Vec<u8>, [u8; 32]>;


/// The key a passphrase gives one key folder.
pub struct FolderKey {
    home: PathBuf,
    key: Zeroizing<[u8; 32]>,
    marked: bool,
    listed: OnceLock<List>,
}



fn scrypt_key(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = scrypt::Params::new(
        SETTINGS[0],
        u32::from(SETTINGS[1]),
        u32::from(SETTINGS[2]),
        32,
    )
    .map_err(|_| "the scrypt settings are refused")?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase, salt, &params, &mut key[..]).map_err(|_| "scrypt gave no key")?;
    Ok(key)
}



fn cipher(key: &[u8]) -> Result<Aes256Gcm, Error> {
    Aes256Gcm::new_from_slice(key).map_err(|_| "not an AES-256 key".into())
}



/// The name a sealed file's check covers: the file's own name, without its folder.
fn name_of(path: &Path) -> Result<&[u8], Error> {
    path.file_name()
        .map(|name| name.as_encoded_bytes())
        .ok_or_else(|| format!("{} names no file", path.display()).into())
}



fn does_not_open(path: &Path) -> Error {
    format!(
        "{} does not open with the key of its folder, nothing was read",
        path.display()
    )
    .into()
}



fn unknown_settings(home: &Path) -> Error {
    format!(
        "{}/folder.salt: unknown settings, nothing was read",
        home.display()
    )
    .into()
}



// Writes the bytes into a new file of this process beside `path`, which then takes the place of `path`, and syncs the folder.
fn write_beside(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".next{}", std::process::id()));
    let next = path.with_file_name(name);
    // A file or a link already standing at that name is refused.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)
        .map_err(|error| -> Error {
            match error.kind() {
                ErrorKind::AlreadyExists => {
                    format!("{} is there already, nothing was written", next.display()).into()
                }
                _ => error.into(),
            }
        })?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&next, path)?;
    File::open(folder_of(path))?.sync_all()?;
    Ok(())
}



// Whether `name` is a name vt gives a key file: a key of one of the five kinds, alone or of a tunnel's account, a chain or a link key.
fn is_key_file(name: &str) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if crate::party::FILES.contains(&name) {
        return true;
    }
    if let Some(rest) = name.strip_prefix("chain") {
        return number(rest);
    }
    if let Some(rest) = name
        .strip_prefix("tunnel")
        .and_then(|rest| rest.strip_suffix(".link"))
    {
        return number(rest);
    }
    let Some(rest) = name.strip_prefix("account") else {
        return false;
    };
    crate::party::FILES.iter().any(|end| {
        rest.strip_suffix(end)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|numbers| {
                let parts: Vec<&str> = numbers.split('-').collect();
                parts.len() == 3 && parts.iter().all(|part| number(part))
            })
    })
}



impl FolderKey {
    // The key of the folder `home` from its folder file, or None when the folder has no folder file yet.
    // A wrong passphrase fails the check before any key file is read.
    pub fn open(home: &Path, passphrase: &[u8]) -> Result<Option<Self>, Error> {
        let bytes = match std::fs::read(home.join(FOLDER_FILE)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if bytes.len() != FOLDER_LEN
            || (&bytes[..4] != FOLDER_MAGIC && &bytes[..4] != MARKED_MAGIC)
            || bytes[4..7] != SETTINGS
        {
            return Err(unknown_settings(home));
        }
        let salt = &bytes[7..7 + SALT];
        let nonce = &bytes[7 + SALT..FOLDER_HEAD];
        let (check, tag) = bytes[FOLDER_HEAD..].split_at(32);
        let key = scrypt_key(passphrase, salt)?;
        let mut opened = check.to_vec();
        let checked = cipher(&key[..])?.decrypt_in_place_detached(
            GenericArray::from_slice(nonce),
            &bytes[..FOLDER_HEAD],
            &mut opened,
            GenericArray::from_slice(tag),
        );
        if checked.is_err() || opened != [0u8; 32] {
            return Err(format!(
                "the passphrase does not open {}, nothing was read",
                home.display()
            )
            .into());
        }
        Ok(Some(Self {
            home: home.to_path_buf(),
            key,
            marked: &bytes[..4] == MARKED_MAGIC,
            listed: OnceLock::new(),
        }))
    }

    /// makes the folder file of `home` for `passphrase`, once: an existing folder file is never written over.
    pub fn create(home: &Path, passphrase: &[u8]) -> Result<Self, Error> {
        let salt: [u8; SALT] = keys::random()?;
        let nonce: [u8; NONCE] = keys::random()?;
        let key = scrypt_key(passphrase, &salt)?;
        let mut bytes = Vec::with_capacity(FOLDER_LEN);
        bytes.extend_from_slice(FOLDER_MAGIC);
        bytes.extend_from_slice(&SETTINGS);
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&nonce);
        let mut check = [0u8; 32];
        let tag = cipher(&key[..])?
            .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &bytes, &mut check)
            .map_err(|_| "the folder file was not sealed")?;
        bytes.extend_from_slice(&check);
        bytes.extend_from_slice(&tag);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(home.join(FOLDER_FILE))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(Self {
            home: home.to_path_buf(),
            key,
            marked: false,
            listed: OnceLock::new(),
        })
    }

    // Writes the folder file again under the magic that says the list is written: the same settings and salt, a fresh nonce and its check sealed again.
    fn mark(&self) -> Result<(), Error> {
        let path = self.home.join(FOLDER_FILE);
        let old = std::fs::read(&path)?;
        if old.len() != FOLDER_LEN {
            return Err(unknown_settings(&self.home));
        }
        let nonce: [u8; NONCE] = keys::random()?;
        let mut bytes = Vec::with_capacity(FOLDER_LEN);
        bytes.extend_from_slice(MARKED_MAGIC);
        bytes.extend_from_slice(&old[4..7 + SALT]);
        bytes.extend_from_slice(&nonce);
        let mut check = [0u8; 32];
        let tag = cipher(&self.key[..])?
            .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &bytes, &mut check)
            .map_err(|_| "the folder file was not sealed")?;
        bytes.extend_from_slice(&check);
        bytes.extend_from_slice(&tag);
        write_beside(&path, &bytes)
    }

    // the plain key files the folder holds now, by name, each with the SHA-256 of its bytes. A file that opens with this key is encrypted and is not listed.
    fn make_list(&self) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, Error> {
        let mut list = BTreeMap::new();
        for entry in std::fs::read_dir(&self.home)? {
            let entry = entry?;
            let name = entry.file_name();
            if !entry.file_type()?.is_file() || !name.to_str().is_some_and(is_key_file) {
                continue;
            }
            let path = entry.path();
            let bytes = std::fs::read(&path)?;
            if self.unseal(&path, &bytes).is_ok() {
                continue;
            }
            list.insert(
                name.as_encoded_bytes().to_vec(),
                Sha256::digest(&bytes).into(),
            );
        }
        Ok(list)
    }

    // Writes the list sealed in folder.keys: its first line, then one line for each file with its name and its SHA-256 in hex.
    fn write_list(&self, list: &BTreeMap<Vec<u8>, [u8; 32]>) -> Result<(), Error> {
        let mut text = format!("{LIST_HEAD}\n").into_bytes();
        for (name, hash) in list {
            text.extend_from_slice(name);
            text.push(b' ');
            for byte in hash {
                text.extend_from_slice(format!("{byte:02x}").as_bytes());
            }
            text.push(b'\n');
        }
        let path = self.home.join(LIST_FILE);
        write_beside(&path, &self.seal(&path, &text)?)
    }

    // The list of the folder, or None when it has none. A list that does not open with this key, or holds no list, is refused.
    fn read_list(&self) -> Result<Option<List>, Error> {
        let path = self.home.join(LIST_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let text = self.unseal(&path, &bytes)?;
        let unknown = || -> Error {
            format!(
                "{}/folder.keys: unknown list, nothing was read",
                self.home.display()
            )
            .into()
        };
        let mut lines = text.split(|byte| *byte == b'\n');
        if lines.next() != Some(LIST_HEAD.as_bytes()) {
            return Err(unknown());
        }
        let mut list = HashMap::new();
        for line in lines.filter(|line| !line.is_empty()) {
            let at = line
                .iter()
                .rposition(|byte| *byte == b' ')
                .ok_or_else(unknown)?;
            let (name, hex) = (&line[..at], &line[at + 1..]);
            if name.is_empty() || hex.len() != 64 {
                return Err(unknown());
            }
            let mut hash = [0u8; 32];
            for (place, pair) in hex.chunks(2).enumerate() {
                let pair = std::str::from_utf8(pair).map_err(|_| unknown())?;
                hash[place] = u8::from_str_radix(pair, 16).map_err(|_| unknown())?;
            }
            list.insert(name.to_vec(), hash);
        }
        Ok(Some(list))
    }

    // a plain key file is read only when it is on the list of its folder and unchanged since it was listed.
    fn check_listed(&self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        let name = name_of(path)?;
        let shown = String::from_utf8_lossy(name);
        match self.listed.get().and_then(|list| list.get(name)) {
            None => Err(format!(
                "{shown} is not on the list of {}, nothing was read",
                self.home.display()
            )
            .into()),
            Some(hash) if *hash != <[u8; 32]>::from(Sha256::digest(bytes)) => Err(format!(
                "{shown} of {} has changed since it was listed, nothing was read",
                self.home.display()
            )
            .into()),
            Some(_) => Ok(()),
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    // The AES key of one file: HKDF-SHA256 over the folder's key with the file's own salt.
    fn file_cipher(&self, salt: &[u8]) -> Result<Aes256Gcm, Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(salt), &self.key[..])
            .expand(INFO, &mut key[..])
            .map_err(|_| "HKDF gave no key")?;
        cipher(&key[..])
    }

    // the bytes of the key file at `path` holding `plain`: the magic, a fresh salt and nonce, the sealed content and its tag.
    pub fn seal(&self, path: &Path, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let salt: [u8; SALT] = keys::random()?;
        let nonce: [u8; NONCE] = keys::random()?;
        let mut sealed = Vec::with_capacity(plain.len() + SEALED_MORE);
        sealed.extend_from_slice(KEY_MAGIC);
        sealed.extend_from_slice(&salt);
        sealed.extend_from_slice(&nonce);
        let covered = [&sealed[..], name_of(path)?].concat();
        let mut body = plain.to_vec();
        let tag = self
            .file_cipher(&salt)?
            .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &covered, &mut body)
            .map_err(|_| format!("{} was not sealed", path.display()))?;
        sealed.extend_from_slice(&body);
        sealed.extend_from_slice(&tag);
        Ok(sealed)
    }

    /// The content of the sealed key file at `path`. A changed byte, another folder's key or another name fails the check.
    pub fn unseal(&self, path: &Path, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        if bytes.len() < SEALED_MORE || !bytes.starts_with(KEY_MAGIC) {
            return Err(does_not_open(path));
        }
        let (head, rest) = bytes.split_at(HEAD);
        let (body, tag) = rest.split_at(rest.len() - TAG);
        let salt = &head[KEY_MAGIC.len()..KEY_MAGIC.len() + SALT];
        let nonce = &head[KEY_MAGIC.len() + SALT..];
        let covered = [head, name_of(path)?].concat();
        let mut opened = body.to_vec();
        self.file_cipher(salt)?
            .decrypt_in_place_detached(
                GenericArray::from_slice(nonce),
                &covered,
                &mut opened,
                GenericArray::from_slice(tag),
            )
            .map_err(|_| does_not_open(path))?;
        Ok(opened)
    }
}


// Whether `bytes` are a sealed key file, which starts with its magic.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(KEY_MAGIC)
}


//whether a file of the folder `home`, other than its folder file, is a sealed key file.
pub fn holds_sealed(home: &Path) -> Result<bool, Error> {
    for entry in std::fs::read_dir(home)? {
        let entry = entry?;
        if entry.file_name() == FOLDER_FILE || !entry.file_type()?.is_file() {
            continue;
        }
        let mut start = [0u8; 4];
        let mut file = File::open(entry.path())?;
        if file.read_exact(&mut start).is_ok() && is_sealed(&start) {
            return Ok(true);
        }
    }
    Ok(false)
}


// The folder keys of this run, by the folder each one opens.
fn keys_of_run() -> MutexGuard<'static, HashMap<PathBuf, Arc<FolderKey>>> {
    static KEYS: OnceLock<Mutex<HashMap<PathBuf, Arc<FolderKey>>>> = OnceLock::new();
    KEYS.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}


fn canonical(folder: &Path) -> PathBuf {
    std::fs::canonicalize(folder).unwrap_or_else(|_| folder.to_path_buf())
}



// keeps `key` for the rest of the run, so every key file of its folder is sealed and opened with it.
pub fn register(key: FolderKey) -> Arc<FolderKey> {
    let key = Arc::new(key);
    keys_of_run().insert(canonical(&key.home), key.clone());
    key
}


///The key of the folder that holds the file at `path`. A folder the run did not open gets no new key file.
pub fn folder_key(path: &Path) -> Result<Arc<FolderKey>, Error> {
    let folder = canonical(folder_of(path));
    keys_of_run().get(&folder).cloned().ok_or_else(|| {
        format!(
            "no passphrase was given for {}, nothing was written",
            folder.display()
        )
        .into()
    })
}


fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}



/// The key of the folder that holds the plain file at `path`. A folder the run did not open gives nothing to read.
fn reading_key(path: &Path) -> Result<Arc<FolderKey>, Error> {
    let folder = canonical(folder_of(path));
    keys_of_run().get(&folder).cloned().ok_or_else(|| {
        format!(
            "no passphrase was given for {}, nothing was read",
            folder.display()
        )
        .into()
    })
}



//Lets go of every folder key of the run, which wipes each key once nothing else holds it.
pub fn forget_all() {
    keys_of_run().clear();
}



// opens the folder `home` with `passphrase`, or makes its first folder file once `again` gives the same passphrase.
// A folder that holds sealed key files but no folder file is refused, since a new salt could never open them.
pub fn unlock(
    home: &Path,
    passphrase: &[u8],
    again: &mut dyn FnMut() -> Result<Zeroizing<Vec<u8>>, Error>,
) -> Result<Arc<FolderKey>, Error> {
    if let Some(key) = FolderKey::open(home, passphrase)? {
        return Ok(register(listed(key)?));
    }
    if holds_sealed(home)? {
        return Err(format!(
            "{} holds encrypted key files but no folder.salt, nothing was read",
            home.display()
        )
        .into());
    }
    if again()?.as_slice() != passphrase {
        return Err("the two passphrases differ, nothing was written".into());
    }
    match FolderKey::create(home, passphrase) {
        Ok(key) => Ok(register(listed(key)?)),
        //Another command made the folder file first, so it is opened instead.
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == ErrorKind::AlreadyExists) =>
        {
            match FolderKey::open(home, passphrase)? {
                Some(key) => Ok(register(listed(key)?)),
                None => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}


// the list of the folder, read, or made at its first opening by this vt from the plain key files it holds, then the folder file is marked.
// A marked folder without its list is refused.
fn listed(key: FolderKey) -> Result<FolderKey, Error> {
    let list = match (key.read_list()?, key.marked) {
        (Some(list), true) => list,
        (Some(list), false) => {
            key.mark()?;
            list
        }
        (None, true) => {
            return Err(format!(
                "{} has lost its folder.keys, nothing was read",
                key.home.display()
            )
            .into())
        }
        (None, false) => {
            let list = key.make_list()?;
            key.write_list(&list)?;
            key.mark()?;
            println!(
                "{}: folder.keys now lists the {} key files in it that are not encrypted",
                key.home.display(),
                list.len()
            );
            list.into_iter().collect()
        }
    };
    let _ = key.listed.set(list);
    Ok(key)
}


// Writes a new key file once, sealed with its folder's key, that only its owner can read.
pub fn write_new(path: &Path, plain: &[u8]) -> Result<(), Error> {
    let sealed = folder_key(path)?.seal(path, plain)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&sealed)?;
    Ok(file.sync_all()?)
}



// Writes the key file at `path` sealed again, in place of what it held, and makes it its owner's alone.
// A link standing in its place is refused..
pub fn write_over(path: &Path, plain: &[u8]) -> Result<(), Error> {
    let sealed = folder_key(path)?.seal(path, plain)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(&sealed)?;
    Ok(file.sync_all()?)
}


// The sealed bytes of `plain` for the key file at `path`, for a file that is written elsewhere first and then takes its place...
pub fn sealed_for(path: &Path, plain: &[u8]) -> Result<Vec<u8>, Error> {
    folder_key(path)?.seal(path, plain)
}


// Says once in a run that the key file at `path` is not encrypted.
fn plain_once(path: &Path) {
    static SAID: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let mut said = SAID
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if said.insert(path.to_path_buf()) {
        println!("{} is not encrypted", path.display());
    }
}


// The content of the key file at `path` read as `bytes`: opened when it is sealed, as it is when it is a plain file made before.
// `plain_len` is the length of the plain content when it is fixed.
pub fn opened(path: &Path, bytes: Vec<u8>, plain_len: Option<usize>) -> Result<Vec<u8>, Error> {
    match plain_len {
        // A file of the plain length is a plain file, whatever its first bytes are.
        Some(len) if bytes.len() == len => {
            reading_key(path)?.check_listed(path, &bytes)?;
            plain_once(path);
            Ok(bytes)
        }
        Some(len) if is_sealed(&bytes) && bytes.len() != len + SEALED_MORE => {
            Err(does_not_open(path))
        }
        _ if is_sealed(&bytes) => folder_key(path)?.unseal(path, &bytes),
        Some(_) => {
            reading_key(path)?.check_listed(path, &bytes)?;
            Ok(bytes)
        }
        None => {
            reading_key(path)?.check_listed(path, &bytes)?;
            plain_once(path);
            Ok(bytes)
        }
    }
}


// The Winternitz and XMSS libraries seal their whole record with the folder's key at every write, and read a plain record made before as it is...
impl solana_winternitz::Seal for FolderKey {
    fn seal(&self, path: &Path, record: &[u8]) -> Result<Vec<u8>, String> {
        FolderKey::seal(self, path, record).map_err(|error| error.to_string())
    }

    fn open(&self, path: &Path, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
        if is_sealed(&bytes) {
            return self.unseal(path, &bytes).map_err(|error| error.to_string());
        }
        self.check_listed(path, &bytes)
            .map_err(|error| error.to_string())?;
        plain_once(path);
        Ok(bytes)
    }
}

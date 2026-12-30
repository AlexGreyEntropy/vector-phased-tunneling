// What vt asks of the person at the terminal: the passphrase of the key folders, not shown while it is typed, like a PIN at a cash machine, and the typed confirmations.
// With no terminal the passphrase comes from the file VT_PASSPHRASE_FILE names, which only its owner can read and whcih lies outside every key folder.


use std::{
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};


use zeroize::Zeroizing;


pub type Error = Box<dyn std::error::Error + Send + Sync>;



const PROMPT: &str = "passphrase for the key folders (not shown): ";
pub const AGAIN: &str = "the same passphrase again (not shown): ";


fn cancelled() -> Error {
    "cancelled, nothing was read".into()
}



fn non_printable() -> Error {
    "the passphrase holds a non-printable key, nothing was read".into()
}



//Whether a person types at a terminal, which the standard input tells.
pub fn terminal() -> bool {
    // SAFETY: isatty only looks at file descriptor 0.
    unsafe { libc::isatty(0) == 1 }
}


// The terminal while it neither shows what is typed nor waits for a whole line, set back as it was when this is dropped.
struct Unshown {
    before: libc::termios,
}


impl Unshown {
    fn on() -> Result<Self, Error> {
        // SAFETY: a termios of zeros is a valid place for tcgetattr to write into.
        let mut before: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr writes the settings of descriptor 0 into `before`.
        if unsafe { libc::tcgetattr(0, &mut before) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut quiet = before;
        quiet.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        quiet.c_cc[libc::VMIN] = 1;
        quiet.c_cc[libc::VTIME] = 0;
        // SAFETY: tcsetattr reads the settings from `quiet`, which lives for the call.
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { before })
    }
}


impl Drop for Unshown {
    fn drop(&mut self) {
        // SAFETY: tcsetattr reads the settings saved in `before`.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.before) };
    }
}


// One byte from the termianl, read past the standard library's buffer so nothing typed waits there.
fn byte() -> Result<Option<u8>, Error> {
    let mut one = [0u8; 1];
    loop {
        // SAFETY: read writes at most one byte into `one`, which lives for the call.
        let read = unsafe { libc::read(0, one.as_mut_ptr().cast(), 1) };
        match read {
            1 => return Ok(Some(one[0])),
            0 => return Ok(None),
            _ => {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error.into());
                }
            }
        }
    }
}


// a passphrase typed at the terminal after `prompt`, key by key and never shown.
pub fn hidden(prompt: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let unshown = Unshown::on()?;
    print!("{prompt}");
    std::io::stdout().flush()?;
    let ended = keys(byte);
    drop(unshown);
    println!();
    let typed = ended?;
    let control = std::str::from_utf8(&typed)
        .is_ok_and(|text| text.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c)));
    if control {
        return Err(non_printable());
    }
    if typed.is_empty() {
        return Err("the passphrase is empty, nothing was read".into());
    }
    Ok(typed)
}


// the keys typed after the prompt, read one at a time from `next`.
// Enter ends them, backspace takes the last character away, Ctrl-C or Ctrl-D cancels them and any other control key refsues them.
fn keys(mut next: impl FnMut() -> Result<Option<u8>, Error>) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut typed = Zeroizing::new(Vec::with_capacity(1024));
    loop {
        match next() {
            Err(error) => return Err(error),
            Ok(None) | Ok(Some(0x03)) | Ok(Some(0x04)) => return Err(cancelled()),
            Ok(Some(b'\r')) | Ok(Some(b'\n')) => return Ok(typed),
            Ok(Some(0x7f)) | Ok(Some(0x08)) => {
                while typed.last().is_some_and(|byte| byte & 0xc0 == 0x80) {
                    typed.pop();
                }
                typed.pop();
            }
            Ok(Some(byte)) if byte < 0x20 => return Err(non_printable()),
            Ok(Some(byte)) => typed.push(byte),
        }
    }
}


// the passphrase of a run: asked at the terminal, or read from the file VT_PASSPHRASE_FILE names when there is no terminal.
pub fn passphrase(folders: &[PathBuf]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if terminal() {
        return hidden(PROMPT);
    }
    let Some(file) = std::env::var_os("VT_PASSPHRASE_FILE") else {
        return Err("there is no terminal: set VT_PASSPHRASE_FILE to a file that holds the passphrase, nothing was read".into());
    };
    from_file(Path::new(&file), folders)
}


// The first line of the passphrase file, for this process's own user.
pub fn from_file(file: &Path, folders: &[PathBuf]) -> Result<Zeroizing<Vec<u8>>, Error> {
    // SAFETY: getuid reads the user id of this process and cannot fail.
    checked_file(file, folders, unsafe { libc::getuid() })
}


//the first line of the passphrase file, without its end. The file must be its owner's alone, `owner` must own it and it must lie outside every folder in `folders`.
pub fn checked_file(
    file: &Path,
    folders: &[PathBuf],
    owner: u32,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let shown = file.display();
    let unread = || -> Error { format!("{shown} cannot be read, nothing was read").into() };
    let meta = std::fs::metadata(file).map_err(|_| unread())?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{shown} can be read or written by others, nothing was read").into());
    }
    if meta.uid() != owner {
        return Err(format!("{shown} belongs to another user, nothing was read").into());
    }
    let at = std::fs::canonicalize(file).map_err(|_| unread())?;
    for folder in folders {
        if std::fs::canonicalize(folder).is_ok_and(|inside| at.starts_with(inside)) {
            return Err(format!(
                "{shown} is inside the key folder {}, nothing was read",
                folder.display()
            )
            .into());
        }
    }
    let bytes = Zeroizing::new(std::fs::read(file).map_err(|_| unread())?);
    let line = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() {
        return Err(format!("the passphrase in {shown} is empty, nothing was read").into());
    }
    Ok(Zeroizing::new(line.to_vec()))
}



// Asks a question of `lines` and gives the line typed back. At a terminal, whatever was typed before the question is thrown away first.
pub fn asked(lines: &[String]) -> Result<String, Error> {
    if terminal() {
        // SAFETY: tcflush only drops the input waiting on descriptor 0.
        unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    }
    for line in lines {
        println!("{line}");
    }
    let mut typed = String::new();
    std::io::stdin().read_line(&mut typed)?;
    Ok(typed)
}



// the room of the typed passphrase, checked without a terminal.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_passphrase_has_room_for_1024_bytes_from_its_first_key() {
        let mut typed_keys = b"short pass\r".iter().copied();
        let typed = keys(|| Ok(typed_keys.next())).unwrap();
        assert_eq!(&typed[..], b"short pass");
        assert!(typed.capacity() >= 1024, "room {}", typed.capacity());
    }
}

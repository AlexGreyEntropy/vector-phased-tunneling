// the policy of a key folder whose key signs a withdrawal, kept in policy.json: version 1, the largest amount and the receivers.
// vt refuses an amount above it or a receiver not on the list, and signs no withdrawal at all without a valid policy. It is like the limit and the list of payees of a bank account.



use std::{os::unix::fs::PermissionsExt, path::Path, str::FromStr};


use serde_json::Value;
use solana_address::Address;


pub const FILE: &str = "policy.json";



// checks a withdrawal of `lamports` to `to` against the policy of `folder`, before anything is sent.
pub fn check(folder: &Path, lamports: u64, to: &Address) -> Result<(), String> {
    let path = folder.join(FILE);
    let file = path.display();
    let invalid = || format!("{file}: no valid version 1 policy, nothing was sent");
    let Ok(meta) = std::fs::metadata(&path) else {
        return Err(invalid());
    };
    // a policy that others can write could be changed by them, so it allows nothing.
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(format!("{file} can be written by others, nothing was sent"));
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Err(invalid());
    };
    let (largest, receivers) = parse(&text).ok_or_else(invalid)?;
    if !receivers.contains(to) {
        return Err(format!(
            "{to} is not a receiver {file} lists, nothing was sent"
        ));
    }
    if lamports > largest {
        return Err(format!(
            "{lamports} lamports is more than the {largest} that {file} allows, nothing was sent"
        ));
    }
    Ok(())
}


// the largest amount and the receivers of a version 1 policy, or None when the text is no such policy.
fn parse(text: &str) -> Option<(u64, Vec<Address>)> {
    let policy: Value = serde_json::from_str(text).ok()?;
    if policy.get("version")?.as_u64()? != 1 {
        return None;
    }
    let largest = policy.get("maxLamports")?.as_u64()?;
    let receivers = policy
        .get("recipients")?
        .as_array()?
        .iter()
        .map(|receiver| Address::from_str(receiver.as_str()?).ok())
        .collect::<Option<Vec<Address>>>()?;
    Some((largest, receivers))
}

// The rounds of drand quicknet, from drand's public endpoint. A round is like the draw of a public lottery: unknown before, and anyone can check it after.
// The program checks each round with quicknet's own signature, so this only fetcches it.



use serde_json::Value;



pub const QUICKNET: &str =
    "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/";



pub struct Beacon {
    pub round: u64,
    pub signature: [u8; 48],
}


// a reply of the endpoint: its round and its 48-byte signature, in hex.
pub fn parse(json: &str) -> Result<Beacon, String> {
    let reply: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let round = reply["round"].as_u64().ok_or("no round")?;
    let hex = reply["signature"].as_str().ok_or("no signature")?;
    if hex.len() != 96 {
        return Err("a signature that is not 48 bytes".into());
    }
    let mut signature = [0; 48];
    for (byte, digits) in signature.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let digits = std::str::from_utf8(digits).map_err(|e| e.to_string())?;
        *byte = u8::from_str_radix(digits, 16).map_err(|e| e.to_string())?;
    }
    Ok(Beacon { round, signature })
}


// `latest`, or a round number.
pub async fn fetch(client: &reqwest::Client, round: &str) -> Result<Beacon, String> {
    let reply = client
        .get(format!("{QUICKNET}{round}"))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    parse(&reply.text().await.map_err(|e| e.to_string())?)
}



// Whether quicknet signed this round: the check the program makes, run here before a chain value is used.
pub fn checks_out(beacon: &Beacon) -> bool {
    solana_quicknet::Proof::new(beacon.round, &beacon.signature).verify()
}

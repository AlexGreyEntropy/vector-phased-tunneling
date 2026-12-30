// The four post-quantum keys: ML-DSA-44, Falcon-512, MAYO-2 and XMSS.
// Each one is made, kept and used to sign with the library Blueshift's own tests use for it.
// XMSS signs only trhough its key file, which records each leaf on disk before the signature is returned.


use std::io::Read;



use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer},
};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use solana_xmss as xmss;
use vector_falcon512::Falcon512;
use vector_mayo2::Mayo2;
use vector_mldsa44::MlDsa44;
use vector_signer::SignError;
use vector_xmss::Xmss;


///Bytes from the system's random source.
pub fn random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}



pub fn mldsa44_from_seed(seed: &[u8; 32]) -> (MlDsa44, ml_dsa_44::PrivateKey) {
    let (public, private) = ml_dsa_44::KG::keygen_from_seed(seed);
    (MlDsa44::new(public.into_bytes()), private)
}



// the ML-DSA-44 verifier checks the signature with an empty context.
pub fn mldsa44_sign(private: &ml_dsa_44::PrivateKey, message: &[u8]) -> Result<Vec<u8>, SignError> {
    Ok(private.try_sign(message, &[])?.to_vec())
}



// a new Falcon-512 key: its public and secret byets, to be kept in a file.
pub fn falcon512_new() -> (Vec<u8>, Vec<u8>) {
    let (public, secret) = falcon512::keypair();
    (public.as_bytes().to_vec(), secret.as_bytes().to_vec())
}


pub fn falcon512_from_bytes(
    public: &[u8],
    secret: &[u8],
) -> Result<(Falcon512, falcon512::SecretKey), SignError> {
    let wire: &[u8; vector_falcon512::PUBLIC_KEY_LEN] = public
        .try_into()
        .map_err(|_| "not a Falcon-512 public key")?;
    let key =
        Falcon512::try_from(wire).map_err(|_| "a Falcon-512 public key the verifier refuses")?;
    let secret =
        falcon512::SecretKey::from_bytes(secret).map_err(|_| "not a Falcon-512 secret key")?;
    Ok((key, secret))
}



//The SDK pads the compressed signature to the length its verifier reads.
pub fn falcon512_sign(secret: &falcon512::SecretKey, message: &[u8]) -> Result<Vec<u8>, SignError> {
    Ok(falcon512::detached_sign(message, secret)
        .as_bytes()
        .to_vec())
}



pub fn mayo2_from_seed(seed: &[u8; mayo2::SECRET_KEY_BYTES]) -> (Mayo2, mayo2::SecretKey) {
    let (secret, public) = mayo2::keypair_from_seed(seed);
    (Mayo2::new(*public.as_bytes()), secret)
}



// `randomness` must be fresh for every signature.
pub fn mayo2_sign(
    secret: &mayo2::SecretKey,
    message: &[u8],
    randomness: &[u8; mayo2::R_BYTES],
) -> Vec<u8> {
    mayo2::sign_with_randomness(secret, message, randomness)
        .as_bytes()
        .to_vec()
}



pub fn xmss_key(signer: &xmss::SigningKey) -> Xmss {
    Xmss::new(signer.verifying_key().to_bytes())
}


// the message is the 32-byte hash the XMSS key signs. The key file spends its next leaf.
pub fn xmss_sign(signer: &mut xmss::SigningKey, message: &[u8]) -> Result<Vec<u8>, SignError> {
    let message: &[u8; 32] = message.try_into().map_err(|_| "XMSS signs 32 bytes")?;
    Ok(signer.sign(message)?.to_bytes().to_vec())
}

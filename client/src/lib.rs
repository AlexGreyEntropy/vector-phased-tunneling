// the cllient for Vector accounts on Edgenet.
// It builds the transactions, signs them with the post-quantum keys and sends them as V2 transactions.
// Blueshift's Vector SDK makes every Vector instruction and the digest the keys sign.


pub mod ask;
pub mod chain;
pub mod drand;
pub mod keys;
pub mod moment;
pub mod ops;
pub mod party;
pub mod peer;
pub mod policy;
pub mod prepare;
pub mod sealed;
pub mod store;
pub mod v2;

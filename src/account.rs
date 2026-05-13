//! ICP ledger account identifier from `(principal, subaccount)`.
//!
//! Per the [ledger specification](https://internetcomputer.org/docs/references/ledger):
//! - `h = SHA224(b"\x0Aaccount-id" || principal_bytes || subaccount_32)`
//! - `account_identifier = BE32(CRC32(h)) || h` (32 bytes: 4-byte checksum, then 28-byte hash)
//!
//! The domain separator is the byte `0x0A` (length of `"account-id"`) followed by ASCII `account-id`.

use ic_principal::Principal;
use sha2::{Digest, Sha224};

const DOMAIN: &[u8] = b"\x0Aaccount-id";

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let principal_text = args
        .first()
        .ok_or_else(|| anyhow::anyhow!("usage: account <principal> <subaccount_hex>"))?;
    let sub_hex = args
        .get(1)
        .ok_or_else(|| anyhow::anyhow!("usage: account <principal> <subaccount_hex>"))?;

    if args.len() > 2 {
        anyhow::bail!("too many arguments (expected principal and subaccount hex)");
    }

    let principal = Principal::from_text(principal_text)
        .map_err(|e| anyhow::anyhow!("invalid principal: {e}"))?;
    let subaccount = parse_hex32(sub_hex)?;

    let mut preimage = Vec::with_capacity(DOMAIN.len() + principal.as_slice().len() + 32);
    preimage.extend_from_slice(DOMAIN);
    preimage.extend_from_slice(principal.as_slice());
    preimage.extend_from_slice(&subaccount);

    let h = Sha224::digest(&preimage);
    let c = crc32fast::hash(h.as_ref());

    let mut account_id = [0u8; 32];
    account_id[0..4].copy_from_slice(&c.to_be_bytes());
    account_id[4..32].copy_from_slice(&h);

    println!("principal: {principal_text}");
    println!("subaccount_hex: {}", hex::encode(subaccount));
    println!("preimage_hex: {}", hex::encode(&preimage));
    println!("sha224_hex: {}", hex::encode(&h[..]));
    println!("crc32: {c}");
    println!("account_id_hex: {}", hex::encode(account_id));

    Ok(())
}

/// Subaccount as 32 bytes. Hex shorter than 64 digits is **left-padded with `0`**, so the value
/// sits in the least-significant bytes (same as writing a smaller integer into a fixed 32-byte
/// field). Empty string is the default all-zero subaccount.
fn parse_hex32(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    anyhow::ensure!(
        s.len() <= 64,
        "subaccount hex must be at most 64 hex characters (32 bytes)"
    );
    anyhow::ensure!(
        s.chars().all(|c| c.is_ascii_hexdigit()),
        "subaccount hex must contain only hex digits"
    );
    let padded = format!("{:0>64}", s);
    let v = hex::decode(&padded).map_err(|e| anyhow::anyhow!("invalid hex: {e}"))?;
    let a: [u8; 32] = v
        .try_into()
        .map_err(|_| anyhow::anyhow!("subaccount must decode to exactly 32 bytes"))?;
    Ok(a)
}

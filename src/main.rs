use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use ic_principal::Principal;
use k256::{
    ecdsa::{SigningKey, VerifyingKey},
    elliptic_curve::pkcs8::EncodePublicKey as _,
};
use std::time::Instant;

const TARGET_PREFIX: &str = "keirf";
const REPORT_PREFIX: &str = "kei";
const DERIVATION_PATH: &str = "m/44'/223'/0'/0/0";

fn random_entropy() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("getrandom failed");
    b
}

fn increment_be(mut b: [u8; 16]) -> [u8; 16] {
    for i in (0..16).rev() {
        let (next, carry) = b[i].overflowing_add(1);
        b[i] = next;
        if !carry {
            break;
        }
    }
    b
}

fn main() -> anyhow::Result<()> {
    let mut entropy = random_entropy();
    let path: DerivationPath = DERIVATION_PATH.parse()?;
    let mut attempts: u64 = 0;
    let started_at = Instant::now();

    loop {
        let mnemonic = Mnemonic::from_entropy(&entropy)?;
        let seed = mnemonic.to_seed("");
        let xprv = XPrv::derive_from_path(seed, &path)?;
        let privkey = xprv.private_key().to_bytes();
        let signing_key = SigningKey::from_bytes(&privkey)?;

        let verifying_key: VerifyingKey = signing_key.verifying_key().clone();

        // IC self-authenticating principal uses DER-encoded SubjectPublicKeyInfo bytes.
        let pub_uncompressed = verifying_key.to_encoded_point(false);
        let public_key = k256::PublicKey::from_sec1_bytes(pub_uncompressed.as_bytes())?;
        let der = public_key.to_public_key_der()?;
        let principal = Principal::self_authenticating(der.as_bytes());
        let principal_text = principal.to_text();

        if attempts == 0 {
            println!("first_iteration_mnemonic: {}", mnemonic);
            println!("first_iteration_identifier: {}", principal_text);
        }

        if principal_text.starts_with(REPORT_PREFIX) {
            let secs = started_at.elapsed().as_secs_f64().max(1e-9);
            let rate = (attempts as f64) / secs;
            println!("attempts: {attempts} rate: {:.0}/s (id: {principal_text})", rate);
        }

        if principal_text.starts_with(TARGET_PREFIX) {
            let pub_compressed = verifying_key.to_encoded_point(true);

            println!("found!");
            println!("entropy_hex: {}", hex::encode(entropy));
            println!("mnemonic: {}", mnemonic);
            println!("derivation_path: {DERIVATION_PATH}");
            println!("private_key_hex: {}", hex::encode(privkey));
            println!("public_key_sec1_uncompressed_hex: {}", hex::encode(pub_uncompressed.as_bytes()));
            println!("public_key_sec1_compressed_hex: {}", hex::encode(pub_compressed.as_bytes()));
            println!("public_key_spki_der_hex: {}", hex::encode(der.as_bytes()));
            println!("icp_identifier: {}", principal_text);
            break;
        }

        attempts += 1;
        entropy = increment_be(entropy);
    }

    Ok(())
}

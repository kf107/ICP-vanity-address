use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use ic_principal::Principal;
use k256::{
    ecdsa::{SigningKey, VerifyingKey},
    elliptic_curve::pkcs8::EncodePublicKey as _,
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Instant,
};

const DERIVATION_PATH: &str = "m/44'/223'/0'/0/0";

fn random_entropy() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("getrandom failed");
    b
}

fn is_base32_char(c: char) -> bool {
    c.is_ascii_lowercase() || matches!(c, '2'..='7')
}

fn normalize_target_prefix(input: &str) -> anyhow::Result<String> {
    let compact: String = input.chars().filter(|&c| c != '-').collect();
    if compact.is_empty() {
        anyhow::bail!("target prefix is empty after removing dashes");
    }

    if !compact.chars().all(is_base32_char) {
        anyhow::bail!("target prefix must contain only RFC4648 base32 chars: a-z,2-7 (dashes optional)");
    }

    let mut dashed = String::with_capacity(compact.len() + (compact.len() / 5));
    for (i, ch) in compact.chars().enumerate() {
        if i > 0 && i % 5 == 0 {
            dashed.push('-');
        }
        dashed.push(ch);
    }
    Ok(dashed)
}

struct FoundResult {
    attempts: u64,
    entropy: [u8; 16],
    mnemonic: String,
    privkey: Vec<u8>,
    pub_uncompressed: Vec<u8>,
    pub_compressed: Vec<u8>,
    pub_spki_der: Vec<u8>,
    principal: String,
}

fn format_dhm(total_seconds: f64) -> String {
    let mut minutes = (total_seconds / 60.0).round() as u64;
    let days = minutes / (24 * 60);
    minutes %= 24 * 60;
    let hours = minutes / 60;
    minutes %= 60;
    format!("{days}d {hours}h {minutes}m")
}

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let raw_target = args
        .first()
        .ok_or_else(|| anyhow::anyhow!("No prefix provided"))?
        .to_ascii_lowercase();
    let target_prefix = normalize_target_prefix(&raw_target)?;
    let report_prefix = target_prefix.chars().take(3).collect::<String>();
    let target_char_count = target_prefix.chars().filter(|&c| c != '-').count() as i32;
    let expected_attempts = 32_f64.powi(target_char_count);

    println!("Searching for {target_prefix}");

    let base_entropy = random_entropy();
    let base_counter = u128::from_be_bytes(base_entropy);
    let path: DerivationPath = DERIVATION_PATH.parse()?;
    let thread_count = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let stride = thread_count as u128;

    let attempts = Arc::new(AtomicU64::new(0));
    let found = Arc::new(AtomicBool::new(false));
    let first_iteration_printed = Arc::new(AtomicBool::new(false));
    let result: Arc<Mutex<Option<FoundResult>>> = Arc::new(Mutex::new(None));
    let started_at = Instant::now();
    let mut handles = Vec::with_capacity(thread_count);

    for tid in 0..thread_count {
        let path = path.clone();
        let target_prefix = target_prefix.clone();
        let report_prefix = report_prefix.clone();
        let expected_attempts = expected_attempts;
        let attempts = Arc::clone(&attempts);
        let found = Arc::clone(&found);
        let first_iteration_printed = Arc::clone(&first_iteration_printed);
        let result = Arc::clone(&result);
        let started_at = started_at;

        let handle = thread::spawn(move || -> anyhow::Result<()> {
            let mut counter = base_counter.wrapping_add(tid as u128);

            while !found.load(Ordering::Relaxed) {
                let entropy = counter.to_be_bytes();
                counter = counter.wrapping_add(stride);

                let mnemonic = Mnemonic::from_entropy(&entropy)?;
                let seed = mnemonic.to_seed("");
                let xprv = XPrv::derive_from_path(seed, &path)?;
                let privkey = xprv.private_key().to_bytes();
                let signing_key = SigningKey::from_bytes(&privkey)?;

                let verifying_key: VerifyingKey = signing_key.verifying_key().clone();
                let pub_uncompressed = verifying_key.to_encoded_point(false);
                let public_key = k256::PublicKey::from_sec1_bytes(pub_uncompressed.as_bytes())?;
                let der = public_key.to_public_key_der()?;
                let principal = Principal::self_authenticating(der.as_bytes());
                let principal_text = principal.to_text();
                let current_attempts = attempts.fetch_add(1, Ordering::Relaxed) + 1;

                if first_iteration_printed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    println!("test_iteration_mnemonic: {}", mnemonic);
                    println!("test_iteration_identifier: {}", principal_text);
                    println!(
                        "(Can be used to check seed phrase derives correct identifier in your wallet)"
                    );
                }

                if principal_text.starts_with(&report_prefix) {
                    let secs = started_at.elapsed().as_secs_f64().max(1e-9);
                    let rate = (current_attempts as f64) / secs;
                    let expected_seconds = expected_attempts / rate.max(1e-9);
                    println!(
                        "tries: {current_attempts} rate: {:.0}/s exp: {} (id: {principal_text})",
                        rate,
                        format_dhm(expected_seconds)
                    );
                }

                if principal_text.starts_with(&target_prefix)
                    && found
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    let pub_compressed = verifying_key.to_encoded_point(true);
                    let found_result = FoundResult {
                        attempts: current_attempts,
                        entropy,
                        mnemonic: mnemonic.to_string(),
                        privkey: privkey.to_vec(),
                        pub_uncompressed: pub_uncompressed.as_bytes().to_vec(),
                        pub_compressed: pub_compressed.as_bytes().to_vec(),
                        pub_spki_der: der.as_bytes().to_vec(),
                        principal: principal_text,
                    };
                    let mut lock = result.lock().expect("result mutex poisoned");
                    *lock = Some(found_result);
                    break;
                }
            }
            Ok(())
        });
        handles.push(handle);
    }

    for handle in handles {
        let thread_result = handle
            .join()
            .map_err(|_| anyhow::anyhow!("worker thread panicked"))?;
        thread_result?;
    }

    if let Some(found_result) = result.lock().expect("result mutex poisoned").take() {
        println!("found!");
        println!("attempts: {}", found_result.attempts);
        println!("entropy_hex: {}", hex::encode(found_result.entropy));
        println!("mnemonic: {}", found_result.mnemonic);
        println!("derivation_path: {DERIVATION_PATH}");
        println!("private_key_hex: {}", hex::encode(found_result.privkey));
        println!(
            "public_key_sec1_uncompressed_hex: {}",
            hex::encode(found_result.pub_uncompressed)
        );
        println!(
            "public_key_sec1_compressed_hex: {}",
            hex::encode(found_result.pub_compressed)
        );
        println!("public_key_spki_der_hex: {}", hex::encode(found_result.pub_spki_der));
        println!("icp_identifier: {}", found_result.principal);
    } else {
        anyhow::bail!("search ended without a result");
    }

    Ok(())
}

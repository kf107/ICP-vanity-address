mod account;
mod vanity;

use std::env;

fn main() -> anyhow::Result<()> {
    let argv: Vec<String> = env::args().skip(1).collect();
    let (tool, rest) = argv
        .split_first()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No tool specified.\n\
                 Usage: icp-address-tools <tool> [args...]\n\
                 Tools:\n\
                   account <principal> <subaccount_hex>  — ICP ledger account id (subaccount hex, ≤64 digits, left-padded with zeros)\n\
                   vanity <prefix>  — search for a self-authenticating principal with the given prefix"
            )
        })?;

    match tool.as_str() {
        "account" => account::run(rest),
        "vanity" => vanity::run(rest),
        other => anyhow::bail!("unknown tool: {other}"),
    }
}

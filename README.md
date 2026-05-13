# ICP address tools

The Rust package and release binary are named **`icp-address-tools`**.

It is a small CLI with multiple subcommands:

| Tool | Purpose |
|------|---------|
| **`vanity`** | Search for a self-authenticating ICP principal whose textual form starts with a chosen prefix (wallet-style BIP-39 / BIP-44 derivation). |
| **`account`** | Compute the **ICP ledger account identifier** (32-byte blob as hex) from a controlling **principal** and a **32-byte subaccount** given as hex. |

Invoke the binary as:

```text
icp-address-tools <tool> [args...]
```

If you omit the tool name, the program prints a short usage message and exits with an error.

## Requirements

- Rust toolchain (stable; the crate uses `edition = "2024"`)

## Build

```bash
cargo build --release
```

The binary is `target/release/icp-address-tools`.

---

## Tool: `account`

Computes the ledger **account identifier** for `(principal, subaccount)` using the [ledger specification](https://internetcomputer.org/docs/references/ledger):

- `h = SHA224(b"\x0Aaccount-id" || principal_bytes || subaccount_32)`
- `account_identifier = BE32(CRC32(h)) || h` (4-byte CRC in big-endian, then 28-byte hash; 32 bytes total)

### Usage

```bash
cargo run --release -- account <principal> <subaccount_hex>
# or:
./target/release/icp-address-tools account <principal> <subaccount_hex>
```

- **`<principal>`** — textual principal (e.g. from a wallet or `dfx identity get-principal`).
- **`<subaccount_hex>`** — up to **64** hex digits (32 bytes). Shorter values are **left-padded with zeros** to 64 digits so the numeric value sits in the least-significant bytes (empty means the default all-zero subaccount).

Hex is expected **without** a `0x` prefix (matching `dfx ledger`); an optional `0x` prefix is accepted for convenience.

### Example

```bash
./target/release/icp-address-tools account rwlgt-iiaaa-aaaaa-aaaaa-cai 1
```

### Output

The tool prints the principal, normalized subaccount hex, preimage hex, SHA-224 hex, CRC32 value, and the final **`account_id_hex`** (64 hex characters).

---

## Tool: `vanity`

Searches for Internet Computer **self-authenticating principals** with a chosen textual **prefix**.

Instead of searching raw private keys directly, it uses wallet-style derivation:

1. entropy (16 bytes iterated in a multithreaded search)
2. BIP-39 mnemonic
3. BIP-39 seed
4. BIP-32 master/child key derivation
5. BIP-44 path `m/44'/223'/0'/0/0`
6. secp256k1 public key → ICP principal

The search uses one worker thread per CPU (from `available_parallelism()`).

### Usage

```bash
cargo run --release -- vanity <prefix>
# or:
./target/release/icp-address-tools vanity <prefix>
```

If the prefix is missing, `vanity` exits with: `No prefix provided`.

### Prefix rules

- Allowed characters: `a-z` and `2-7`
- Dashes are optional in input
- Input is normalized to 5-character groups with dashes
  - Example: `keirfb` → `keirf-b`
  - Example: `keir-fb` → `keirf-b`

### Vanity output

At startup:

- `Searching for <normalized-prefix>`
- `test_iteration_mnemonic: ...`
- `test_iteration_identifier: ...`
- `(Can be used to check seed phrase derives correct identifier in your wallet)`

During search, partial reports look like:

`tries: <n> rate: <r>/s exp: <Xd Yh Zm> (id: <principal>)`

When found:

- `found!`
- `attempts`
- `entropy_hex`
- `mnemonic`
- `derivation_path`
- `private_key_hex`
- `public_key_sec1_uncompressed_hex`
- `public_key_sec1_compressed_hex`
- `public_key_spki_der_hex`
- `icp_identifier`

---

## Notes

- **`vanity`:** Expected time is probabilistic. The `exp` value is computed from `32^N / rate`, where `N` is the number of non-dash prefix characters. Stopping with `Ctrl+C` exits normally.
- **`account`:** The result matches the account identifier used by the ICP ledger canister for the same principal and subaccount blob.

# ICP Vanity Address Searcher

`ICP-vanity-address` is a Rust CLI tool that searches for Internet Computer (ICP) self-authenticating principals with a chosen prefix.

Instead of searching raw private keys directly, it uses wallet-style derivation:

1. entropy
2. BIP-39 mnemonic
3. BIP-39 seed
4. BIP-32 master/child key derivation
5. BIP-44 path `m/44'/223'/0'/0/0`
6. secp256k1 public key -> ICP principal

The search is multithreaded across available CPU cores.

## Features

- Multithreaded CPU vanity search
- Prefix input validation for ICP/base32 text (`a-z`, `2-7`, optional `-`)
- Automatic dash normalization (groups of 5 chars)
- Prints a test mnemonic/identifier pair at startup
- Prints partial matches (based on first 3 chars of target) with live rate and expected time
- Prints full match details when found

## Requirements

- Rust toolchain (stable)

## Build

```bash
cargo build --release
```

## Usage

```bash
cargo run --release -- <prefix>
```

Example:

```bash
cargo run --release -- keirf-b
```

If no argument is provided, the program exits with:

`No prefix provided`

## Prefix Rules

- Allowed characters: `a-z` and `2-7`
- Dashes are optional in input
- Input is normalized to 5-character groups with dashes
  - Example: `keirfb` -> `keirf-b`
  - Example: `keir-fb` -> `keirf-b`

## Output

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

## Notes

- Expected time is probabilistic. The `exp` value is computed from `32^N / rate`, where `N` is the number of non-dash prefix characters.
- Stopping with `Ctrl+C` exits normally.

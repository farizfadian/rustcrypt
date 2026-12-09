# CLAUDE.md - Complete Development Context for RustCrypt

> **IMPORTANT**: This file contains ALL context needed for Claude AI to understand and work on RustCrypt.
> If you're a new Claude session or different account, READ THIS FILE FIRST.

---

## 🎯 Project Summary (TL;DR)

**RustCrypt** is a Jasypt-like encryption library for Rust, the 5th member of a cross-language encryption family.

```
Owner       : Fariz Fadian (github.com/farizfadian)
Repository  : github.com/farizfadian/rustcrypt
Crate       : rustcrypt-jasypt (crates.io)  ->  use rustcrypt_jasypt::...
Binary      : rustcrypt
Env var     : RUSTCRYPT_PASSWORD
Language    : Rust 2021, MSRV 1.75
License     : MIT
Dependencies: pure Rust (RustCrypto: aes, aes-gcm, cbc, des, md-5, sha2, pbkdf2) - NO OpenSSL
Created     : September 2026
Status      : ✅ PUBLISHED & TESTED (v1.0.1, 2026-12-10; v1.0.0 was 2026-09-22)
Install     : cargo add rustcrypt-jasypt   |   cargo install rustcrypt-jasypt (CLI)
Registry    : crates.io (token: CARGO_REGISTRY_TOKEN GitHub secret)
Release     : Auto-publish via GitHub Actions on tag push (v*)
```

---

## 🔗 Cross-Language Family (ALL SAME ENC() FORMAT!)

```
┌─────────────────────────────────────────────────────────────────┐
│                 Jasypt Encryption Library Family                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│   🐹 GoCrypt    github.com/farizfadian/gocrypt     (Go)         │
│   🐍 PyCrypt    github.com/farizfadian/pycrypt     (Python)     │
│   📦 NodeCrypt  github.com/farizfadian/nodecrypt   (Node.js)    │
│   🐘 PHPCrypt   github.com/farizfadian/phpcrypt    (PHP)        │
│   🦀 RustCrypt  github.com/farizfadian/rustcrypt   (Rust)       │
│   ☕ JavaCrypt  github.com/farizfadian/javacrypt   (Java)       │
│   ☕ Jasypt     jasypt.org                         (original)   │
│                                                                  │
│   SAME MODE ON BOTH SIDES: default, --jasypt, --jasypt-strong   │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

**GoCrypt is the reference implementation.** When in doubt, match GoCrypt byte-for-byte.
Never "improve" a wire format on your own: a value encrypted by any member must decrypt in every other member.

An `ENC(...)` value does not record its mode. The six family libraries read all three modes from each other. Java Jasypt itself reads only the `--jasypt` mode.

A seventh repository, `github.com/farizfadian/crypt-family-compat`, runs all six libraries and Java Jasypt 1.9.3 against each other in CI (workflow `Matrix`: every push, weekly, and on demand) and holds the shared `SPEC.md` and the golden vectors. It installs every member from its release, pinned by checksum, so its own session has to raise the RustCrypt pin after a RustCrypt release. To test an unreleased commit of this repository against the whole family before tagging: `gh workflow run matrix.yml -R farizfadian/crypt-family-compat -f sources='rustcrypt=git@main'` (check first that no Matrix run is in progress, the workflow cancels it).

---

## 🏗️ Java Interop Context

Typical deployment: a Go or Rust API and a Java service (for example JasperReport for PDF/Excel) read the SAME encrypted config. If the Java side reads it with Jasypt itself, any Rust service in such a setup must use `JasyptEncryptor`. If the Java side uses JavaCrypt (`io.github.farizfadian:javacrypt` 1.0.0, on Maven Central since 2026-12-08), it can read all three modes and `Encryptor` is the better choice.

```rust
// ✅ CORRECT when Java Jasypt must read the value
let enc = JasyptEncryptor::new(password)?;

// ❌ WRONG for Jasypt - it cannot read AES-GCM (JavaCrypt can)
let enc = Encryptor::new(password)?;
```

---

## 📁 Project Structure

```
rustcrypt/
├── Cargo.toml                 # crate rustcrypt-jasypt; features config (default), cli (default)
├── Cargo.lock                 # committed, lockfile v3, MSRV-compatible pins (see "MSRV")
├── src/
│   ├── lib.rs                 # crate docs (doctests) + re-exports
│   ├── error.rs               # Error enum (thiserror, #[non_exhaustive]) + Result alias
│   ├── kdf.rs                 # pbkdf2_sha256(), pbkdf1_md5()
│   ├── prefix.rs              # ENC_PREFIX/SUFFIX, is_encrypted, regex, StringEncryptor trait,
│   │                          #   impl_string_encryptor! macro (inherent methods + trait impl)
│   ├── encryptor.rs           # Encryptor (AES-GCM 128/192/256)
│   ├── jasypt.rs              # JasyptEncryptor (MD5+DES) + JasyptStrongEncryptor (PBKDF2+AES-CBC)
│   ├── config_loader.rs       # ConfigLoader<E = Encryptor>   [feature "config"]
│   ├── golden.rs              # #[cfg(test)] fixed-salt comparison against GoCrypt vectors
│   └── bin/rustcrypt.rs       # CLI (clap derive)            [feature "cli"]
├── tests/
│   ├── roundtrip.rs           # round trips, wrong password, tampering, error paths (22 tests)
│   ├── cross_language.rs      # GoCrypt golden vectors + #[ignore] live gocrypt-cli round trips
│   ├── config_loader.rs       # env/yaml/json/set_to_env (14 tests)
│   ├── cli.rs                 # assert_cmd end-to-end (17 tests)
│   └── fixtures/gocrypt_vectors.json   # generated by scripts/gen-vectors (GoCrypt v1.0.0)
├── examples/                  # basic.rs, jasypt_compat.rs, config_loader.rs
├── scripts/
│   ├── gen-vectors/           # Go: regenerates the fixture from the real gocrypt module
│   ├── cross-check.ps1        # round trips vs gocrypt-cli / pycrypt / nodecrypt on PATH
│   └── raw-release-assets.sh  # release archives -> GoCrypt-style raw binaries + checksums.txt
├── .github/workflows/         # ci.yml (3 OS x stable/1.75 + audit), release.yml (5 targets + publish),
│                              #   raw-binaries.yml (unpacked binaries; called by release.yml or by hand)
├── README.md, CHANGELOG.md, CONTRIBUTING.md, SECURITY.md, LICENSE
└── CLAUDE.md                  # this file
```

---

## 🔐 Three Encryptors

| Type | Algorithm | Java Jasypt reads it? | Notes |
|------|-----------|-----------------------|-------|
| `Encryptor` | AES-256-GCM | ❌ NO | family-internal, authenticated; from Java only through JavaCrypt |
| `JasyptEncryptor` | PBEWithMD5AndDES | ✅ YES | Jasypt default, Java interop |
| `JasyptStrongEncryptor` | PBEWithHmacSHA256AndAES_256 (family format) | ❌ NO | family only, see Known Issues; from Java only through JavaCrypt |

## 📐 Wire Formats (MUST match GoCrypt exactly)

All outputs are **standard base64 with padding**. All outputs are wrapped as `ENC(<base64>)` by the `*_with_prefix` variants. Empty password → `Error::EmptyPassword`. Empty plaintext/ciphertext → `Error::EmptyValue`.

### `Encryptor` - AES-256-GCM (family-internal, NOT Java-compatible)

| Parameter | Default | Configurable |
|---|---|---|
| KDF | PBKDF2-HMAC-SHA256 | — |
| Iterations | `10000` | `with_iterations(n)` |
| Salt size | `16` bytes, random | `with_salt_size(n)` |
| Key size | `32` bytes (AES-256) | `with_key_size(16\|24\|32)` (returns `Result`) |
| Nonce | `12` bytes, random | — |
| AEAD | AES-GCM, tag 16 bytes appended to ciphertext, no AAD | — |
| **Output** | `base64( salt ‖ nonce ‖ ciphertext ‖ tag )` | |

Decrypt: reject if decoded length `< salt_size + 12`. Any GCM auth failure → `Error::DecryptionFailed` (no details leaked). Non-UTF-8 plaintext → `Error::DecryptionFailed`.

### `JasyptEncryptor` - PBEWithMD5AndDES (Java Jasypt default, ✅ compatible)

| Parameter | Value |
|---|---|
| KDF | PBKDF1 with MD5: `h = md5(password ‖ salt)`, then `h = md5(h)` repeated `iterations-1` more times (total `iterations` MD5 calls) |
| Iterations | `1000` (Jasypt default), `with_iterations(n)` |
| Salt size | `8` bytes, random |
| Key / IV | first 8 bytes of `h` = DES key, bytes 8..16 = IV |
| Cipher | DES-CBC, PKCS5 padding (block 8) |
| **Output** | `base64( salt ‖ ciphertext )` |

Decrypt: reject if decoded length `< 16` or ciphertext length not a multiple of 8 → `Error::InvalidJasyptData`. Invalid padding → `Error::DecryptionFailed`.

DES-CBC has no integrity check: a wrong password may yield garbage instead of an error (same caveat as the other family libraries; RustCrypt additionally rejects non-UTF-8 garbage).

### `JasyptStrongEncryptor` - "PBEWithHmacSHA256AndAES_256" (family format)

| Parameter | Value |
|---|---|
| KDF | PBKDF2-HMAC-SHA256, `iterations` = `1000` (`with_iterations`), derive **48 bytes** |
| Salt size | `16` bytes, random (`with_salt_size`) |
| Key / IV | derived[0..32] = AES-256 key, derived[32..48] = IV |
| Cipher | AES-256-CBC, PKCS7 padding (block 16) |
| **Output** | `base64( salt ‖ ciphertext )` |

Decrypt: reject if decoded length `< salt_size + 16` or ciphertext not a multiple of 16 → `Error::InvalidJasyptData`. Invalid padding → `Error::DecryptionFailed`.

⚠️ This is the format used by GoCrypt/PyCrypt/NodeCrypt/PHPCrypt/JavaCrypt and is self-consistent across the family, but it is **not byte-identical to Java Jasypt's real `PBEWithHmacSHA256AndAES_256`** (real Jasypt uses a random IV prepended: `salt ‖ iv ‖ ct`). **Match GoCrypt anyway.** Any move to the true Jasypt layout is a coordinated release across all six libraries.

### Shared helpers

```
ENC_PREFIX = "ENC("
ENC_SUFFIX = ")"
regex for scanning text: ENC\(([^)]+)\)
```

- `is_encrypted(&str) -> bool` - trimmed value starts with `ENC(` and ends with `)`
- `decrypt_prefixed(&str)` - trims whitespace, validates wrapper, decrypts inner
- `decrypt_all_in_string(&str) -> Result<String>` - replace every match; a failing match keeps the original text and the last error is returned after processing everything (GoCrypt semantics)
- `decrypt_all_in_string_lossy(&str) -> String` - never fails, failing matches kept verbatim (NodeCrypt/PyCrypt semantics; used by `rustcrypt decrypt-file`)
- `decrypt_map(&HashMap<String,String>)` - decrypt values that `is_encrypted`, pass others through; first error aborts with `Error::KeyDecrypt { key, source }`

---

## 💻 Commands

```bash
# Toolchain on Fariz's machine is NOT on the default PATH of Git Bash (see "Local environment")
export PATH="$HOME/.cargo/bin:$HOME/scoop/apps/mingw/current/bin:$PATH"

# Full gate (what CI runs)
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --all-features --locked
cargo test --no-default-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
cargo build --no-default-features --locked
cargo +1.75.0 check --all-targets --all-features --locked        # MSRV
cargo publish --dry-run --locked

# Live cross-language round trips (needs gocrypt-cli)
GOCRYPT_CLI=/path/to/gocrypt-cli cargo test --test cross_language -- --ignored
powershell -ExecutionPolicy Bypass -File scripts/cross-check.ps1

# Regenerate golden vectors (needs Go; uses the published gocrypt module)
cd scripts/gen-vectors && go run . -commit <gocrypt commit> -out ../../tests/fixtures/gocrypt_vectors.json

# CLI
cargo run -- encrypt -p password -v "secret" --jasypt
cargo run -- decrypt -p password -v "ENC(...)"
cargo run -- encrypt-file -p password -i .env.plain -o .env.encrypted
```

---

## 📝 API Reference

```rust
use rustcrypt_jasypt::{Encryptor, JasyptEncryptor, JasyptStrongEncryptor, ConfigLoader,
                       StringEncryptor, Error, Result, is_encrypted};

// Create (builders return Self; with_key_size returns Result)
let enc = JasyptEncryptor::new(password)?.with_iterations(1_000);

// Encrypt/Decrypt (inherent methods; the trait is only needed for generic code)
let encrypted = enc.encrypt_with_prefix(plaintext)?;   // ENC(...)
let plaintext = enc.decrypt_prefixed("ENC(...)")?;

// Batch
let decrypted_map = enc.decrypt_map(&config_map)?;
let text = enc.decrypt_all_in_string(&config_text)?;

// Config
let loader = ConfigLoader::new(password)?;                                    // AES-256-GCM
let loader = ConfigLoader::with_encryptor(JasyptEncryptor::new(password)?);   // configs shared with Java
let config = loader.load_env_file(".env")?;
let cfg: MyStruct = loader.load_json("config.json")?;
loader.set_to_env(".env")?;
```

---

## 🧪 Testing Status

| Suite | Count | Notes |
|-------|-------|-------|
| unit (lib) | 28 | KDF vectors, prefix helpers, error Display, 5 golden fixed-salt tests |
| tests/roundtrip.rs | 22 | all encryptors, tamper/wrong-password/short/misaligned, key sizes 16/24/32 |
| tests/cross_language.rs | 4 + 2 ignored | 12 GoCrypt vectors; ignored tests shell out to gocrypt-cli |
| tests/config_loader.rs | 14 | env/yaml/json/set_to_env, Jasypt + boxed encryptors |
| tests/cli.rs | 17 | assert_cmd end-to-end incl. encrypt-file/decrypt-file, help text of the strong mode |
| doctests | 12 | crate docs + type docs (9 without default features) |

Cross-language: ✅ RustCrypt decrypts every GoCrypt v1.0.0 vector; ✅ gocrypt-cli decrypts RustCrypt output (all 3 modes); fixed-salt outputs are byte-identical to GoCrypt.

### What has actually been run against other implementations

Only the rows below were executed. A matching layout on paper is not a test: PyCrypt 1.0.0 looked right and was not.

| Counterpart | Mode | Result |
|-------------|------|--------|
| GoCrypt v1.0.0 | all three, both directions | ✅ golden vectors in CI, live `gocrypt-cli` round trips (2026-09) |
| Java Jasypt 1.9.3 (JDK 25) | `--jasypt`, both directions | ✅ 2026-11-19, including non-ASCII plaintext and a non-ASCII password |
| Java Jasypt 1.9.3 | default and `--jasypt-strong` | ❌ by design: Jasypt cannot read either (confirmed 2026-11-19) |
| JDK only (`AES/GCM/NoPadding` + `PBKDF2WithHmacSHA256`) | default, both directions | ✅ 2026-11-19, including a non-ASCII password |
| JavaCrypt 1.0.0 (released jar, sha256 checked) | all three, both directions | ✅ 2026-12-08 on Windows with JDK 25, against the released `rustcrypt` 1.0.0: 36 round trips through arguments (three ASCII values) and 6 through `encrypt-file` / `decrypt-file` with a non-ASCII password and value. JavaCrypt's CI repeats live round trips against `rustcrypt` 1.0.0 on Linux, Windows and macOS |
| crypt-family-compat matrix (all six members + Jasypt 1.9.3, from their releases) | all three, every pair in both directions | ✅ 2026-12-08, Linux, run 47925768115: 1470 cells, 1220 PASS, 0 FAIL, 0 SKIP, 250 expected "no" (counted from that run's `matrix.json` on 2026-12-10). `rustcrypt` 1.0.0 is in 390 cells: 350 PASS; the other 40 are Jasypt with the default and strong modes. Repeated on 2026-12-10 with `rustcrypt` 1.0.1 built from commit `c2f9237` (the commit tagged `v1.0.1`), run 48397824788: the same counts |
| NodeCrypt | default, NodeCrypt → RustCrypt | ✅ 2026-11-19 (manual run by Fariz, NodeCrypt version not recorded) |
| PyCrypt | default | ❌ with PyCrypt 1.0.0 (16-byte GCM nonce); fixed in PyCrypt 1.0.1, which its own session reports as checked against RustCrypt |
| PHPCrypt | any | not run from this repository. PHPCrypt 1.0.1's CI `interop` job runs live round trips against the released `rustcrypt` 1.0.0, all three modes, both directions, according to its own `CLAUDE.md` |

On Windows, `java.exe` receives its arguments in the system code page, so a non-ASCII password or value has to reach JavaCrypt through `JAVACRYPT_PASSWORD` and the file commands. That is an argument-encoding limit of the JVM, not a format difference.

---

## 🧰 Local environment (Fariz's Windows laptop)

- Default toolchain is now `stable-x86_64-pc-windows-msvc` (MSVC Build Tools 14.51 + Windows SDK 10.0.26100 installed 2026-09-08); `cargo test` passes with it. The GNU toolchain below is still installed as a fallback.
- rustup's bundled MinGW lacks `as.exe`, which `dlltool` needs for raw-dylib imports (`windows-sys`, `getrandom`). Fix in place: full MinGW-w64 via `scoop install mingw` (`~/scoop/apps/mingw/current/bin` must precede the rustup self-contained dir on PATH).
- Toolchains: `stable` (1.98) and `1.75.0` (MSRV checks). Go 1.25 is installed (`scripts/gen-vectors`, building gocrypt-cli).
- The MinGW/dlltool workaround is only needed when building with the GNU toolchain (`cargo +stable-gnu ...`).
- Git `core.autocrlf` is on; `.gitattributes` forces LF in the repo.

## 📌 MSRV & dependency pins

- `rust-version = "1.75"`. The 2025/2026 RustCrypto line (`aes 0.9`, `aes-gcm 0.11`, `cbc 0.2`, `des 0.9`, `cipher 0.5`, `md-5 0.11`, `sha2 0.11`, `pbkdf2 0.13`) needs Rust 1.85, so the crate uses `aes 0.8`, `aes-gcm 0.10`, `cbc 0.1`, `des 0.8`, `cipher 0.4`, `md-5 0.10`, `sha2 0.10`, `pbkdf2 0.12`, `rand_core 0.6`. Bumping MSRV to 1.85 unlocks the new line.
- `clap` must stay `4.5.x` (4.6 needs 1.85); `assert_cmd` ≥ 2.2 needs 1.85. Cargo.lock (v3) pins compatible versions; regenerate with `cargo generate-lockfile --config 'resolver.incompatible-rust-versions="fallback"'`.
- `serde_yaml` is intentionally NOT used (deprecated upstream; the YAML loader is a flat line parser like GoCrypt's).

---

## ⚠️ Known Issues

1. `JasyptStrongEncryptor` format ≠ real Java Jasypt strong format (see Wire Formats). Do not fix unilaterally.
2. `JasyptEncryptor`: DES/MD5 are weak; no integrity check (wrong password → error or garbage).
3. `ConfigLoader::set_to_env` mutates the process environment (single-threaded start-up only). Implemented with a documented `unsafe` block so the crate is ready for edition 2024.
4. `load_yaml` is a flat `key: value` parser (GoCrypt parity), nesting is flattened.

---

## 📦 Publish & Release Status

| Item | Status |
|------|--------|
| Published | ✅ v1.0.1 on crates.io (2026-12-10) + GitHub Release with 5 archives, 5 raw binaries and `checksums.txt`. v1.0.0 (2026-09-22) stays available |
| Install | `cargo add rustcrypt-jasypt` / `cargo install rustcrypt-jasypt` |
| CI | ✅ GitHub Actions (ubuntu/windows/macos × stable/1.75, clippy, doc, audit, publish dry-run) |
| Release | ✅ Workflow ready: on `git tag v*` + push → GitHub Release with 5 archives + 5 raw binaries (`rustcrypt-windows-amd64.exe`, ...) + `checksums.txt` → `cargo publish` |
| Token | `CARGO_REGISTRY_TOKEN` (crates.io API token) as GitHub Actions secret in farizfadian/rustcrypt |
| Cross-language tested | ✅ GoCrypt and JavaCrypt 1.0.0 (all modes, both directions), Java Jasypt 1.9.3 (`--jasypt`, both directions). Others: see the table under "Testing Status" |

### Publish log
- 2026-09-22: tag v1.0.0 pushed -> Release workflow run 35660085477 green (checks, GitHub Release with 5 binaries + sha256, cargo publish). crates.io: https://crates.io/crates/rustcrypt-jasypt/1.0.0 | docs: https://docs.rs/rustcrypt-jasypt/1.0.0
- 2026-12-10 (UTC+7; 2026-12-09 20:35 UTC): tag v1.0.1 pushed on commit `c2f9237` -> Release workflow run 48399332755 green. First run of the whole chain from a tag: checks, GitHub Release, 5 archives, raw binaries + `checksums.txt` (16 assets), cargo publish. Maintenance release: `serde_json` floor 1.0.157 (RUSTSEC-2026-0650), `--jasypt-strong` help text, docs with JavaCrypt; wire formats and API unchanged.
  - Before the tag, on that commit: full local gate, CI 8/8, and the crypt-family-compat Matrix with `rustcrypt=git@main` (run 48397824788: 1470 cells, 0 FAIL, 0 SKIP).
  - After the release: the downloaded `rustcrypt-windows-amd64.exe` matches `checksums.txt`; 45 round trips with it against `gocrypt-cli` 1.0.0 and `rustcrypt` 1.0.0 (three modes, both directions) passed; `cargo install rustcrypt-jasypt --version 1.0.1 --locked` builds from crates.io.
  - crates.io: https://crates.io/crates/rustcrypt-jasypt/1.0.1 | docs: https://docs.rs/rustcrypt-jasypt/1.0.1
  - PHPCrypt's CI and the compat matrix pin `rustcrypt` v1.0.0 by tag and sha256, JavaCrypt's CI by tag (`RUSTCRYPT_VERSION`). None fetches "latest", so they keep working; their own sessions raise the pins. Until the compat pin is raised, its push and weekly runs test `rustcrypt` 1.0.0. The released 1.0.1 binaries themselves were run only on Windows (see above); the matrix ran 1.0.1 built from source.

### How to release a new version
```bash
# bump version in Cargo.toml + CHANGELOG.md, commit, then:
git tag v1.x.x
git push origin v1.x.x
```

---

## 📋 Full Context Reference

For complete cross-language context, see:
the maintainer's private family context document (`JASYPT-MULTI-LANGUAGE-CONTEXT.md`, kept outside this repository)

---

<p align="center"><b>An idea from <a href="https://github.com/farizfadian">Fariz</a> and made with love by <a href="https://claude.ai">Claude AI</a></b></p>

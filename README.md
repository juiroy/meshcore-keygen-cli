# meshcore-keygen-cli

> **Disclaimer:** This code was largely vibe-coded with AI (Claude). It is provided as-is with absolutely no warranty. Use at your own risk. See [LICENSE](LICENSE).

High-performance Ed25519 vanity key generator for MeshCore. Uses native libsodium bindings (`sodium-native`) with multi-threaded parallel search via Node.js worker threads.

Outputs keys in **noble/RFC8032** format, ready to use with `@noble/ed25519` and compatible libraries.

## Install

```bash
npm install
```

Requires Node.js 18+. The `sodium-native` package includes prebuilt binaries for most platforms (macOS, Linux, Windows — x64 & arm64).

## Usage

### Single prefix

```bash
node keygen.js CAFE
```

Finds one key whose public key hex starts with `CAFE` and saves it to `results/CAFE.json`.

### Batch mode

Create a file with prefixes, one per line. Optionally specify how many keys to collect per prefix:

```
# prefixes.txt
# prefix [limit]  — limit defaults to 1

DEAD 3
BEEF 3
CAFE 5
DEADBEEF
```

Run:

```bash
node keygen.js --file prefixes.txt
```

- Keys are saved **immediately** as they're found (no waiting for all prefixes)
- Results go to `results/<PREFIX>.json` — one file per prefix, containing an array of all found keys
- Search stops when all prefixes have reached their limits

### Benchmark

```bash
node keygen.js --benchmark
```

Measures single-threaded key generation rate and estimates multi-threaded throughput.

### Help

```bash
node keygen.js --help
```

## Output format

Each `results/<PREFIX>.json` contains an array of key objects:

```json
[
  {
    "publicKey": "CAFE1A2B3C...",
    "privateKey": "7F3A...",
    "format": "noble/RFC8032",
    "foundAt": "2025-01-22T13:00:00.000Z"
  }
]
```

**Private key format**: noble/RFC8032 expanded key (clamped scalar + SHA-512 prefix, 64 bytes hex). This is the format used by `@noble/ed25519` and MeshCore web clients — not the libsodium seed format.

## Performance

The generator uses all available CPU cores. Typical throughput on Apple M-series:

| Cores | Keys/sec |
|-------|----------|
| 8     | ~800K    |
| 16    | ~1.5M   |

### Search difficulty

| Prefix length | Avg attempts | Est. time @ 1.5M keys/sec |
|---------------|-------------|---------------------------|
| 2 (e.g. `AA`) | 256 | instant |
| 4 (e.g. `DEAD`) | 65K | instant |
| 6 (e.g. `C0FFEE`) | 16M | ~11s |
| 8 (e.g. `DEADBEEF`) | 4.3B | ~48min |

## Prefix file format

```
# Comments start with #
# Empty lines are ignored

AA 100      # find 100 keys starting with AA
AABB 5      # find 5 keys starting with AABB
DEADBEEF    # find 1 key (default limit)
```

- Prefixes must be valid hexadecimal (0-9, A-F)
- Max prefix length: 8 characters
- Duplicates are automatically deduplicated

# vanigo — GPU‑accelerated vanity address generator for ETH & Noble (macOS Metal)

`vanigo` is a fast, deterministic vanity address finder written in Go with optional GPU offload via Apple Metal 3 (Objective‑C `.m`, no C++). It supports both **Ethereum** and **Noble (Cosmos‑style Bech32)** and provides resumable checkpoints, a clean CLI, and CPU re‑verification of GPU hits.

## Highlights

- **Correctness**: Any private key returned deterministically re‑derives the exact printed address (CPU verifies all GPU hits).
- **Performance**: ECC key walking on CPU, hashing/matching on GPU. Single cached PSO/queue, `dispatchThreads` with thread‑width tuning, and pooled host buffers.
- **Reliability**: Graceful pause/resume/quit, periodic checkpointing (`--state`), and optional CPU back‑check of GPU negatives (`--verify`).
- **UX**: One‑line pattern header, live **throughput**, **ETA** (counts up when overdue), and **P(no hit)**.
- **Safety**: Private key is written only to a per‑address JSON file; it is **never printed to stdout**.

---

## Algorithms (source of truth)

### Ethereum
- Input: 64‑byte `X||Y` (big‑endian), i.e., uncompressed pubkey without `0x04`.
- Hash: **Keccak‑256** (legacy Keccak padding: `0x01` then trailing `0x80`).
- Address: last 20 bytes of digest.
- Matching: lowercase hex string (no EIP‑55 checksum).

### Noble (Cosmos‑style)
- Compress pubkey (33 bytes): `0x02` if Y even else `0x03`; `X` big‑endian.
- Hash: `RIPEMD160(SHA256(compressed_pubkey))` → 20 bytes (call this `addr20`).
- Bech32:
  - HRP = `noble`.
  - Convert `addr20` 8‑bit → 5‑bit with **pad=true**.
  - `polymod` over `hrpExpand('noble') + data + six zeros`; checksum = `polymod ^ 1`.
- GPU matcher compares:
  - prefix against **data‑part**.
  - suffix against tail of **data‑part** optionally **extended** by the first `--checksum-span` (0..6) checksum chars.

Alphabet: ETH hex (0‑9a‑f); Noble Bech32 lower `qpzry9x8gf2tvdw0s3jn54khce6mua7l`.

---

## Build

Requires Go **1.23.x**. For maximum CPU speed use libsecp256k1 via CGO:

```bash
go build -tags=secp_cgo ./cmd/vanigo
```

> macOS Sequoia 15.2 on Apple Silicon (M‑series) with Metal 3 is supported. The Metal bridge is Objective‑C `.m` only (no `.mm`).

---

## Usage

```bash
# ETH, CPU only
./vanigo --chain=eth --prefix=0abc

# Noble, GPU match with checksum suffix extension
./vanigo --chain=noble --gpu --prefix=q --suffix=um --checksum-span=2

# Larger GPU batches on M4, 8 CPU walkers
./vanigo --gpu --workers=8 --batch=262144 --chunk=32768 --chain=eth --prefix=0000
```

### Flags

- `--chain`           : `eth` or `noble` (default `eth`)
- `--prefix`          : match at start (normalized lowercase)
- `--suffix`          : match at end (normalized lowercase)
- `--checksum-span`   : **Noble only**, allow suffix to extend into checksum (0..6; default 0)
- `--gpu`             : enable Metal hashing/matching
- `--workers`         : CPU ECC workers (recommend 6–8 on M4 10‑core)
- `--chunk`           : keys per worker chunk pushed to the batch
- `--batch`           : maximum keys per GPU launch
- `--verify`          : if GPU reports **no hit**, double‑check on CPU (fatal on mismatch)
- `--state`           : checkpoint file path (auto‑created)
- `--out`             : output directory for results (default `./vanigo`)

### Output

On a hit, `vanigo` writes a JSON file named by the display address:

```json
{
  "chain": "eth" | "noble",
  "address": "0x... or noble1...",
  "priv_hex": "<64 lowercase hex>",
  "addr20_hex": "<40 lowercase hex>",
  "prefix": "<prefix>",
  "suffix": "<suffix>",
  "checksum_span": 0..6
}
```

Private keys are **not printed** to stdout.

---

## How it works

- **Engine/Walker** (`internal/engine/walker`): deterministic key‑space walker with per‑worker `stride` partitioning. Each producer yields a `chunk` with `(priv[32], X[32], Y[32])` arrays.
- **Pipeline/Searcher**: batches `X||Y` into a single host buffer (64 bytes per key), coalesces up to `--batch`, and calls a **Backend**.
  - A **snapshot** of candidate privs is kept per batch to correctly map `idx → priv`.
  - Optional truncation to the exact copied count handles short batches without off‑by‑one.
- **Backends**:
  - **Metal** (`internal/backend/metal`): two kernels `eth_match` and `noble_match`. Singletons for device/queue/PSO via `dispatch_once`. Launch uses `dispatchThreads` with thread‑width × 4 threadgroup size.
  - **CPU** (`internal/backend/cpu`): reference path and negative‑result verifier.
- **Verify** (`internal/verify`): re‑derive uncompressed pubkey → `Chain.Derive(X,Y)` → `(addr20, display)`; compare with GPU bytes, fail on mismatch.
- **Matcher** (`internal/matcher`): validates alphabet, normalizes to lowercase, computes base and **P(no hit)**.

---

## Troubleshooting

- **GPU index mismatch**: If a hit re‑derives to a different address, ensure the **batch’s priv snapshot** is used and that you **truncate** the priv slice to the exact packed count.
- **Metal build errors**: The bridge uses **forward declarations** for `eth_msl()`/`noble_msl()`. Pipelines & queue are cached; avoid rebuilding per dispatch.
- **Keccak differs from SHA3**: Ensure legacy Keccak padding (`0x01` then trailing `0x80`) and selecting the **last 20 bytes**.
- **Bech32 checksum span**: Clamp `--checksum-span` to `[0..6]`. Remember suffix may consume data‑part then spill into the checksum head.
- **Performance**: Prefer `--batch >= 65536`, `--workers 6–8`. If you see stalls, confirm zero‑length MTLBuffers aren’t created for empty prefix/suffix.

---

## License

MIT.
# vanigo

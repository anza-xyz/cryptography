# solana-slh-dsa

FIPS 205 (SLH-DSA) written from scratch in Rust: all 12 parameter sets (SHA2 and SHAKE, 128/192/256, `s` and `f`),
pure / pre-hash / internal interfaces, no dependency on any hash crate (SHA-2, SHA-3 and SHAKE are in-tree).

* **Correctness**: passes the NIST ACVP-Server vectors for `keyGen`, `sigGen` (internal, external pure, pre-hash,
  deterministic and hedged) and `sigVer` (`cargo test --release`; vectors are downloaded on first run into
  `tests/kat/data`).
* **Performance**: every hash call in the algorithm is *batched* (`hash::Hasher`), so WOTS+ chains, FORS/XMSS leaves and
  tree levels hash in parallel lanes. Backends are picked at runtime and each one is cross-checked against the portable
  code on first use (falling back to portable if it ever disagrees):

  | target | SHA-256 | SHA-512 | Keccak-f[1600] |
  |---|---|---|---|
  | AArch64 | SHA-2 extension, 4 blocks interleaved | SHA-512 extension | SHA-3 extension (EOR3/RAX1/XAR/BCAX), 2 states |
  | x86-64 | AVX-512 multi-buffer (16 blocks) or SHA-NI (2 blocks interleaved), whichever a startup timing run finds faster; AVX2 multi-buffer (8 blocks) without SHA-NI | AVX-512 (8 blocks) or AVX2 (4 blocks) multi-buffer | AVX-512 (8 states) or AVX2 (4 states) |
  | anything else | portable | portable | portable |

* **Signer** is portable (same code everywhere, hardware paths are optional accelerations) and can run on several
  threads (`sign_mt`, `sign_with_randomness_mt`, `keygen_from_seeds_mt`; `0` threads = all cores). The signature is
  byte-identical for any thread count. A persistent pool runs one parallel phase over all FORS trees and all
  hypertree subtrees (they depend only on public digest indices); the signing leaf's WOTS+ chain values are recorded
  while its leaf is generated, so the WOTS+ signatures need no extra hashing.
  **Verifier** offers `verify_batch`, which spreads many signatures over the same pool.
* **Constant time (signing)**: control flow and memory indices depend only on public data (parameter set, message
  length, and the digest-derived tree/leaf/FORS indices and WOTS+ digits, all of which the signature reveals). The
  number of hash calls is identical for every key, message and randomness; a unit test counts compressions and
  permutations to enforce this. Secret buffers (key bytes, `PRF` outputs, chain values, HMAC pads, Keccak state) are
  wiped after use, and `SigningKey` wipes itself on drop. Wiping is best effort: the compiler may keep copies in
  registers or spill slots that Rust cannot reach. Verification makes no constant-time claim.

## Benchmarks (Apple M4 Max, 12 P + 4 E cores, median)

Compared with RustCrypto `slh-dsa` 0.2, `fips205` 0.5 (constant-time, `no_std`) and PQClean's C code through
`pqcrypto-sphincsplus` (round-3.1 SPHINCS+ "simple", same hash work as FIPS 205). Full keygen/sign/verify matrix:
`cargo run --release -p solana-slh-dsa-bench`; raw kernel throughput: `--bin micro`; thread scaling: `--bin threads`;
batch verification: `--bin verify_mt`.

**Single thread** (every one of the 36 set/operation pairs is 1.3x-1.9x faster than the best other library; sample):

| parameter set | sign (ours) | sign (RustCrypto) | verify (ours) | verify (RustCrypto) | verify (PQClean C) |
|---|---:|---:|---:|---:|---:|
| sha2-128f | **2.0 ms** | 2.83 ms | **121 µs** | 180 µs | 899 µs |
| sha2-128s | **39 ms** | 59 ms | **42 µs** | 62 µs | 294 µs |
| sha2-256s | **78 ms** | 108 ms | **111 µs** | 153 µs | 612 µs |
| shake-128f | **7.5 ms** | 13.0 ms | **445 µs** | 778 µs | 1.03 ms |
| shake-256s | **231 ms** | 427 ms | **326 µs** | 586 µs | 755 µs |

**Multi-core, apples to apples: throughput.** None of the other libraries (RustCrypto `slh-dsa`, `fips205`, PQClean)
can use more than one thread for a single operation, so the fair multi-core comparison is total throughput with
16 threads each handling independent messages (`cargo run --release -p solana-slh-dsa-bench --bin throughput`). Here "ours"
uses its plain single-thread API from every thread:

| parameter set | op | ours | RustCrypto | PQClean (C) | fips205 | ours / RustCrypto |
|---|---|---:|---:|---:|---:|---:|
| sha2-128f | sign/s | **6075** | 4278 | 857 | 507 | 1.42x |
| sha2-128f | verify/s | **92208** | 67784 | 13813 | 8698 | 1.36x |
| sha2-128s | sign/s | **300** | 208 | 39 | 24 | 1.44x |
| sha2-128s | verify/s | **242650** | 208270 | 41694 | 26087 | 1.17x |
| sha2-256s | sign/s | **154** | 112 | 23 | 15 | 1.38x |
| sha2-256s | verify/s | **112256** | 77856 | 18425 | 11129 | 1.44x |
| shake-128f | sign/s | **1687** | 931 | 708 | 365 | 1.81x |
| shake-128f | verify/s | **26452** | 14905 | 12292 | 6112 | 1.77x |
| shake-256s | sign/s | **52** | 28 | 22 | 11 | 1.86x |
| shake-256s | verify/s | **35074** | 20586 | 16799 | 8763 | 1.72x |

So the multi-core advantage in throughput is the same ~1.2-1.9x as in the single-thread table.

**Single-signature latency (`sign_mt`) is an additional capability of this crate**, not a like-for-like comparison:
one signature split over all 16 cores, e.g. sha2-128f 2.3 ms to 0.30 ms, sha2-128s 43 ms to 3.8 ms, shake-256s
242 ms to 21 ms (best runs: 227 µs for sha2-128f). The output is byte-identical to the single-thread one. It lowers
latency but costs some throughput (see the `ours-mt` rows of the throughput benchmark), so use it only when latency
matters. Batch verification (`verify_batch`) scales close to linearly: sha2-128s 21k/s on one thread, 250k/s on 16.

## Benchmarks (x86-64: AMD EPYC 9275F, Zen 5, 24 cores / 48 threads, median)

Same harness. The x86 kernels are multi-buffer: each SIMD lane hashes its own block, so SHA-256/SHA-512/Keccak
batches use plain integer AVX-512 (`vprold`, `vpternlogq`) instead of the SHA extensions. On Zen 5 the 16-lane
SHA-256 kernel does a block in ~10 ns against ~15.5 ns for SHA-NI, and the 8-lane SHA-512 kernel ~24 ns against
~210 ns portable (`cargo run --release -p solana-slh-dsa-bench --bin micro` prints the kernel rates and the selected
backends). **Single thread** (sample):

| parameter set | sign (ours) | sign (RustCrypto) | sign (PQClean C) | verify (ours) | verify (RustCrypto) | verify (PQClean C) |
|---|---:|---:|---:|---:|---:|---:|
| sha2-128f | **1.46 ms** | 5.93 ms | 5.08 ms | **110 µs** | 349 µs | 432 µs |
| sha2-128s | **30.2 ms** | 123 ms | 107 ms | **41 µs** | 129 µs | 162 µs |
| sha2-256s | **55.9 ms** | 234 ms | 180 ms | **124 µs** | 314 µs | 347 µs |
| shake-128f | **2.86 ms** | 27.0 ms | 11.0 ms | **224 µs** | 1.60 ms | 779 µs |
| shake-256s | **93.1 ms** | 861 ms | 338 ms | **169 µs** | 1.21 ms | 578 µs |

**Throughput, 48 threads** of independent messages (`--bin throughput 48`):

| parameter set | sign/s (ours) | sign/s (RustCrypto) | verify/s (ours) | verify/s (RustCrypto) |
|---|---:|---:|---:|---:|
| sha2-128f | **22279** | 6926 | **314085** | 119210 |
| sha2-128s | **1067** | 331 | **764815** | 339741 |
| sha2-256s | **588** | 154 | **271357** | 116725 |
| shake-128f | **10588** | 917 | **140399** | 15207 |
| shake-256s | **321** | 29 | **178671** | 21689 |

## Status / caveats

* `SLH_BACKEND=<name>` forces a hash backend (`portable`, `arm-sha2`, `arm-sha512`, `neon`, `sha-ni`, `avx2`,
  `avx512`; on x86-64 `avx2`/`avx512` select the multi-buffer SHA-256, SHA-512 and Keccak kernels together); a forced backend that is unsupported or fails its self-test panics instead of falling back. Run the
  test suite with `SLH_BACKEND=portable` to check the whole library against the portable reference.

* The x86-64 numbers are from one AMD Zen 5 machine; no Intel CPU has been measured. The SHA-256 backend is chosen by
  timing rather than by feature flags because the winner depends on the core: on Zen 5 SHA-NI is limited by the
  throughput of `sha256rnds2`, while Intel cores with a faster SHA unit (and 512-bit rotates on a single port) are
  expected to prefer SHA-NI. Every kernel is self-tested against the portable code on first use, and CI
  (`.github/workflows/ci.yml`) runs the full KAT suite on x86-64 with `SLH_REQUIRE_HW=1`, which fails if a hardware
  kernel is missing or rejected.
* The Apple M4 tables predate the x86 work. Two changes from it also run on AArch64 and were not re-timed there:
  WOTS+ public keys (`T_l`) are now hashed several leaves side by side, and verification advances WOTS+ chains in
  16 lanes refilled longest-chain-first instead of step by step. Batch sizes (`LEAF_BATCH`, `FORS_BATCH`) are only
  raised on x86-64.
* On AArch64 the SHA-256 and Keccak kernels are within a few tens of percent of the instruction throughput of the
  M4, so further single-thread gains need fewer hash calls, which the standard does not allow.
* The constant-time property is established by code review and the hash-work test; there is no dudect-style
  timing measurement yet.
* Regenerating tables: `scripts/gen_sha2_consts.py`, `scripts/gen_keccak_neon.py`, `scripts/gen_keccak_x86.py`.

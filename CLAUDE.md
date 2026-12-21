# CLAUDE.md

External OpenSSL provider (module `mldsanative`, provider name
`mldsa-native-provider`) serving **ML-DSA-44/65/87 signatures only**, with all
ML-DSA arithmetic from [mldsa-native](https://github.com/pq-code-package/mldsa-native).
Supports OpenSSL 3.2+. The repo is **public** and AI-generated: every push publishes.

## Hard constraints

- Crypto comes **only** from mldsa-native. Never delegate to OpenSSL's own ML-DSA
  (EVP) or any other crypto library. The only OpenSSL crypto used is `RAND_bytes`
  for entropy.
- **No KEM**, no other algorithms. Anything outside ML-DSA belongs in another
  project (combinations, for example, belong in hybrid-provider).
- `third_party/mldsa-native` is a **pinned submodule and stays pristine**. The
  provider's configuration goes in `mldsa_glue/mldsa_provider_config.h` and is
  injected with `-DMLD_CONFIG_FILE=...`. KAT vectors are included from the
  submodule, not copied. Pin it to upstream **release** commits only. To bump
  it, check out the release tag in the submodule, update
  `MLDSA_NATIVE_RELEASE` and `MLDSA_NATIVE_RELEASE_COMMIT` in `CMakeLists.txt`,
  rebuild, run all tests on 3.4 and 3.5+, and commit the new pin together with
  those two lines.
- Wire formats must stay byte-compatible with OpenSSL's default provider
  (SPKI, PKCS#8 seed/private-key forms, OIDs `2.16.840.1.101.3.4.3.17/.18/.19`).

## Layout

| Path | What |
|---|---|
| `mldsa_native_prov.{c,h}` | provider entry, algorithm tables, gettable params (version and build info), <3.5 OID/sigid + TLS-SIGALG registration |
| `mldsa_native_keymgmt.c` | keygen, import/export, seed handling |
| `mldsa_native_sig.c` | sign/verify, one-shot and `EVP_DigestSign` streaming; context string, deterministic, message-encoding params |
| `mldsa_native_encoder.c` / `_decoder.c` | DER/PEM SPKI + PKCS#8 (incl. encrypted), text output |
| `mldsa_glue/` | multi-level wrapper around mldsa-native + its config |
| `test/` | `kat`, `interop`, `tls`, `ietf_interop` (ctest), `benchmark.sh` |
| `ci/` | perf gate vs oqs-provider (`bench_regression.c`, `bench_vs_oqs.sh`) |
| `docs/` | COMPARISON, INTEROP, PERFORMANCE; `USAGE.md` = provider selection |
| `experiments/` | one-off studies (e.g. size/speed vs a minimal oqs-provider); not shipped |

## Build and test

```sh
git submodule update --init --recursive
O=/path/to/openssl-prefix        # must match the libcrypto you run against
cmake -S . -B build -DOPENSSL_ROOT_DIR=$O -DOPENSSL_INCLUDE_DIR=$O/include \
  -DOPENSSL_CRYPTO_LIBRARY=$O/lib64/libcrypto.so -DOPENSSL_SSL_LIBRARY=$O/lib64/libssl.so
cmake --build build -j
LD_LIBRARY_PATH=$O/lib64 ctest --test-dir build --output-on-failure
LD_LIBRARY_PATH=$O/lib64 OPENSSL_MODULES=build $O/bin/openssl list -providers -verbose -provider mldsanative
```

- **Always pin the crypto library explicitly.** Otherwise CMake's FindOpenSSL can
  mix one OpenSSL's headers with the system libcrypto, and the result builds but
  misbehaves.
- Use one build directory per OpenSSL version (`build-32`, `build-34`,
  `build-35`, `build-40`, …).
- `interop`, `tls` and `ietf_interop` skip (exit 77) where they cannot run: below
  3.5, or `ietf_interop` without network. The KAT runs everywhere. A skip is not a
  pass: when a change touches behaviour below 3.5, test on a 3.4 build too.
- `ietf_interop` tests against the current IETF pqc-certificates corpus
  (`PQC_CERTS_REF` selects a commit). Corpus data can be wrong: a failed check
  is only a NOTE if it passes for another implementation and, on 3.5+, the
  default provider confirms the file itself is faulty; otherwise it is a FAIL.
  Notes appear in the test output and the GitHub job summary, so read them
  instead of assuming a green run means nothing was found. Below 3.5 there is no
  OpenSSL cross-check, so a FAIL on a 3.5 leg outranks a NOTE on a 3.4 leg.
- **Backend:** `-DMLDSA_NATIVE_BACKEND=AUTO|NATIVE|PORTABLE`. The x86_64 asm in
  mldsa-native is gated on `__AVX2__`, so AVX2/BMI2 flags must reach the
  amalgamation and asm sources, or the build silently ships portable C (about
  4–9× slower). Check the active backend in the provider's `build info` line.

## Version

The provider reports `<ours>[-dev]-<mldsa-native release>`, e.g.
`0.1.0-dev-2.1.0`; the build info appends the backend. All parts are set at the
top of `CMakeLists.txt`: `MLDSANATIVE_VERSION`, `MLDSANATIVE_PRERELEASE` (`dev`
until a release; empty it in the release commit), and the pinned upstream
release with its commit. If the submodule is not at that commit, configure
warns and the version names the commit actually built instead (e.g.
`0.1.0-dev-6d661fd1`).

## Behaviour by OpenSSL version

- **< 3.5** (no ML-DSA in the core): the provider also registers the OIDs and
  sigids, advertises the TLS-SIGALG capability, and adds encrypted-PKCS#8 and
  text encoders, so X.509, CSRs and TLS work.
- **3.5+**: it adds none of that and leaves those parts to the default provider.
  There is no "give way to the default provider" logic; which provider is used is
  up to the user through property queries (see `USAGE.md`).

## CI

- `ci.yml`: x86_64 + aarch64 × openssl-3.2 / openssl-3.5, building OpenSSL from
  source (cached).
- `bench-regression.yml`: nightly. Gates against oqs-provider (pinned commit and
  liboqs version) and the default provider, and opens or closes `perf-regression`
  issues automatically. Those issues are bot output, not tasks.

## Downstream users: treat as an external interface

hybrid-provider builds this repo into its demo Docker image (pinned to a
commit; build args `MLDSA_NATIVE_PROVIDER_REF`, `MLDSA_NATIVE_BACKEND`) and uses
`mldsanative` as a role provider in its tests. Don't rename the module or provider
name, the CMake options, or the build from a recursive clone without saying so in
the PR.

## Writing rules (docs, comments, commits, PRs)

- Don't cite mldsa-native's formal verification or constant-time properties as
  arguments for *this provider*. They cover the crypto core, not the provider's
  whole code path.
- Comparisons with other providers report measured results.
- Keep the "AI-generated — not for production use" notice in the README.

## Working conventions

- Use a feature branch and a PR into `main`. Don't commit or push unless asked.
- OpenSSL provider pitfalls already hit here: a decoder's `does_selection`
  receives the provctx; never call `d2i_X509_PUBKEY` inside a decoder (it
  re-enters decoding); `PKCS8_encrypt_ex` needs `<openssl/pkcs12.h>`.

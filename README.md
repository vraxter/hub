# Vraxter Hub (`github.com/vraxter/hub`)

Official **Apache-2.0** cryptographically signed skill catalog, zero-dependency Go client library, offline mirror CLI (`vxhub`), and static Astro web explorer for **Vraxter Core `v1.0.0`**.

---

## Dual-Signature Trust Architecture

Vraxter Hub enforces defense-in-depth supply-chain verification before a single WASM byte reaches `vraxterd`:

1. **Catalog Signature (`index.json` + `index.json.sig`)**: `registry/index.json` is serialized deterministically using **RFC 8785 (JCS)** (preserving exact 64-bit integer precision) and signed raw with the Hub root Ed25519 key (`registry/keys/hub-root.pub`).
2. **Anti-Rollback & Anti-Downgrade**: `index.json` carries a strictly monotonic `sequence` (`uint64`). Clients reject stale or replayed catalogs (`sequence < lastSeenSequence`) and SemVer downgrades.
3. **Bundle & Author Verification**: Every `.vxpkg` archive is verified in constant time against `bundle_sha256` and `bundle_size_bytes`, safely unpacked under strict size and path caps, and cryptographically verified against the skill author's Ed25519 public key (`author_pubkey`) and internal `wasm_sha256` — 100 % compatible with `vraxter-core v1.0.0`.
4. **Atomic Installation**: `client.InstallAtomic` stages `<name>.manifest.json` and `<name>.wasm` in the target `--skills-dir`, calls `fsync()`, and atomically renames both files into place.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`registry/`](registry/) | Single source of truth: `keys/hub-root.pub`, `keys/authors/*.pub`, RFC 8785 canonical `index.json`, Ed25519 `index.json.sig`, and signed `.vxpkg` packages. |
| [`client/`](client/) | Zero-dependency Go library (`github.com/vraxter/hub/client`) supporting `https://` (TLS >= 1.2, anti-downgrade redirects) and air-gapped `file://` registries, `Search`, `Resolve`, `FetchAndVerify`, and atomic `InstallAtomic`. |
| [`cmd/vxhub/`](cmd/vxhub/) | Static zero-CGO CLI (`keygen`, `build`, `verify`, `serve`) for signing catalogs, auditing mirrors offline, and serving air-gapped read-only HTTP mirrors. |
| [`web/`](web/) | Static Astro explorer (`output: 'static'`) in the Vraxter **Obsidian & Copper** palette built directly from `../registry/index.json` with zero runtime backend. |

---

## Quickstart

### 1. Audit the Signed Registry Offline (`vxhub verify`)

```bash
cd cmd/vxhub
CGO_ENABLED=0 go build -trimpath -o ../../bin/vxhub .
cd ../..

./bin/vxhub verify --registry ./registry --pubkey ./registry/keys/hub-root.pub
```

### 2. Rebuild & Re-Sign the Catalog (`vxhub build`)

```bash
# Generate an offline Hub root keypair (keep hub.key offline / never commit)
./bin/vxhub keygen --out-priv /secure/hub.key --out-pub ./registry/keys/hub-root.pub

# Scan packages, verify every internal author signature, emit canonical JCS index.json + index.json.sig
./bin/vxhub build \
  --packages-dir ./registry/packages \
  --author-keys-dir ./registry/keys/authors \
  --key /secure/hub.key \
  --sequence 1 \
  --out-dir ./registry
```

### 3. Embed `github.com/vraxter/hub/client` (Online HTTPS or Air-Gap `file://`)

```go
pubKey, _ := client.LoadPublicKey("./registry/keys/hub-root.pub")
hub, _ := client.New(client.Config{
    RegistryURL:      "file:///var/lib/vraxter-mirror/registry", // or "https://hub.vraxter.io/registry"
    PinnedHubKeys:    []ed25519.PublicKey{pubKey},
    LastSeenSequence: 1,
})

// Search, verify Hub + Author Ed25519 + SHA-256, and install atomically into vraxterd --skills-dir
res, err := hub.InstallFromHub(ctx, "tls-cert-audit", "1.0.0", "", "/opt/vraxter/skills")
```

### 4. Build & Serve an Air-Gapped Mirror + Static Web Panel

```bash
cd web && npm install && npm run build && cd ..

./bin/vxhub serve \
  --registry ./registry \
  --web-dist ./web/dist \
  --addr 127.0.0.1:8080
```

---

## License & Security

- Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
- Report security issues privately per [SECURITY.md](SECURITY.md) (`security@vraxter.io`).
- See [CONTRIBUTING.md](CONTRIBUTING.md) for skill submission and CI requirements.

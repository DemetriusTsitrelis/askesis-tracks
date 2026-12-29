# Catalog Signing

Every `catalog-v*` release signs `registry.json` with an **ed25519** key. The Askesis app embeds the **public** key (`CATALOG_SIGNING_PUBLIC_KEY` in `electron/trackCatalog.ts`) and prefers the newest release whose `registry.json.sig` verifies; when no signed release verifies, it falls back to the SHA-256-pinned release baked into the app. A forged or tampered catalog therefore can only cause a *downgrade to a previously signed release*, never a substitution — per-asset SHA-256 checks in `registry.json` still gate every track file.

## Key locations

| Key | Location |
| --- | --- |
| Private | `~/projects/askesis-tracks/catalog-signing-key.pem` on the maintainer machine (gitignored, `chmod 0600`) **and** GitHub Actions secret `CATALOG_SIGNING_KEY` on this repo |
| Public | Embedded in the Askesis app source (`electron/trackCatalog.ts`) — 32 bytes, no PKI/cert needed |

The private key never enters the repo, CI logs, or app builds. Keep an offline backup: losing it strands future catalogs on the pinned fallback until a new keypair ships with an app release.

## How the workflow uses it

`.github/workflows/publish-catalog-release.yml` runs `scripts/sign-registry.mjs` on `catalog-*` tag pushes:

1. Builds `registry.json` (deterministic, pretty-printed).
2. Signs the exact file bytes; emits `registry.json.sig` (raw 64-byte ed25519 signature) and `registry.json.sha256` alongside it.
3. If `CATALOG_SIGNING_KEY` is absent, the release still publishes — unsigned — and the app simply stays on the pinned path.

To (re)set the secret:

```bash
gh secret set CATALOG_SIGNING_KEY -R DemetriusTsitrelis/askesis-tracks < catalog-signing-key.pem
```

## Rotation

1. Generate a fresh pair (prints the base64 public key, writes the private key with `0600`):
   ```bash
   node -e "const c=require('crypto'),fs=require('fs');const k=c.generateKeyPairSync('ed25519');fs.writeFileSync('catalog-signing-key.pem',k.privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});console.log(k.publicKey.export({format:'der',type:'spki'}).toString('base64'))"
   ```
2. Update `CATALOG_SIGNING_PUBLIC_KEY` in Askesis `electron/trackCatalog.ts` and cut an app release.
3. Replace the `CATALOG_SIGNING_KEY` secret with the new private key and tag the next `catalog-v*`.

Old app builds keep working via the pinned fallback until they upgrade; there is no cross-signing or key chain — at most one embedded key per app build.

#!/usr/bin/env node
// Signs registry.json with the catalog ed25519 private key and writes
// registry.json.sig (base64). The key comes from the CATALOG_SIGNING_KEY
// GitHub Actions secret (PKCS8 PEM); never commit it to the repository.
//
// Generate a keypair locally with:
//   node -e "const c=require('crypto'),fs=require('fs');const k=c.generateKeyPairSync('ed25519');fs.writeFileSync('catalog-signing-key.pem',k.privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});console.log(k.publicKey.export({format:'der',type:'spki'}).toString('base64'))"
//
// Usage: CATALOG_SIGNING_KEY="$(cat catalog-signing-key.pem)" node scripts/sign-registry.mjs [registry-path]

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const registryPath = process.argv[2] || 'registry.json';
const pem = process.env.CATALOG_SIGNING_KEY;

if (!pem) {
  console.error('CATALOG_SIGNING_KEY env var is required (PKCS8 PEM private key).');
  process.exit(1);
}
if (!fs.existsSync(registryPath)) {
  console.error(`${registryPath} not found — run scripts/validate-and-build.mjs first.`);
  process.exit(1);
}

const privateKey = crypto.createPrivateKey(pem);
const data = fs.readFileSync(registryPath);
const signature = crypto.sign(null, data, privateKey);
const sigPath = `${registryPath}.sig`;
fs.writeFileSync(sigPath, signature.toString('base64') + '\n');

const pubB64 = crypto
  .createPublicKey(privateKey)
  .export({ format: 'der', type: 'spki' })
  .toString('base64');
console.log(`Signed ${registryPath} -> ${path.basename(sigPath)}`);
console.log(`Public key (must match CATALOG_SIGNING_PUBLIC_KEY in the app): ${pubB64}`);

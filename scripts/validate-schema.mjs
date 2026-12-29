#!/usr/bin/env node
// JSON Schema validation for every track pack — same schema + options the app
// uses at install time (electron/trackCatalog.ts). Requires ajv (npm install
// --no-save ajv@8) — kept out of the zero-dependency validate-and-build.mjs so
// local builds stay fast; CI and the release workflow run this explicitly.
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import Ajv from 'ajv';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const schema = JSON.parse(fs.readFileSync(path.join(root, 'schema', 'track.schema.json'), 'utf8'));
const validate = new Ajv({ allErrors: true, allowUnionTypes: true }).compile(schema);

let failed = 0;
let checked = 0;
for (const id of fs.readdirSync(path.join(root, 'tracks')).sort()) {
  const p = path.join(root, 'tracks', id, 'track.json');
  if (!fs.existsSync(p)) continue;
  checked++;
  const data = JSON.parse(fs.readFileSync(p, 'utf8'));
  if (!validate(data)) {
    console.error(`Schema error in ${id}:`, (validate.errors || []).slice(0, 5));
    failed++;
  }
}
if (failed > 0) process.exit(1);
console.log(`Ajv schema validation passed for ${checked} tracks.`);

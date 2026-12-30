#!/usr/bin/env node
// Repin compose `image:` digests to the images CI built for a given commit.
//
//   node scripts/repin-images.mjs [ref]
//
// ref defaults to the last commit that triggered container-images.yml (any
// change under images/, tracks/*&#47;stack/, or the workflow itself). For every
// GHCR image in the workflow matrix we resolve the `sha-<short12>` tag's
// manifest digest and rewrite the `@sha256:` pin + `# sha-` annotation in the
// compose files that reference it.
import { execSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { imageContexts, REPO_ROOT } from './imageContexts.mjs';

const ref = process.argv[2] ||
  execSync(
    'git log -1 --format=%H -- images tracks .github/workflows/container-images.yml',
    { cwd: REPO_ROOT, encoding: 'utf8' }
  ).trim();
const fullSha = execSync(`git rev-parse ${ref}`, { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
const shortSha = fullSha.slice(0, 12);
console.log(`Repinning to build sha-${shortSha} (${fullSha})`);

const owner = (() => {
  for (const dir of fs.readdirSync(path.join(REPO_ROOT, 'tracks'))) {
    const f = path.join(REPO_ROOT, 'tracks', dir, 'stack', 'compose.yaml');
    if (!fs.existsSync(f)) continue;
    const m = fs.readFileSync(f, 'utf8').match(/image:\s*ghcr\.io\/([\w.-]+)\/askesis-tracks\//);
    if (m) return m[1];
  }
  throw new Error('no ghcr pin found in any compose file');
})();

async function resolveDigest(image) {
  const repo = `${owner}/askesis-tracks/${image}`;
  const tok = await (
    await fetch(`https://ghcr.io/token?scope=repository:${repo}:pull`)
  ).json();
  const res = await fetch(
    `https://ghcr.io/v2/${repo}/manifests/sha-${shortSha}`,
    {
      headers: {
        authorization: `Bearer ${tok.token}`,
        accept:
          'application/vnd.oci.image.index.v1+json, ' +
          'application/vnd.docker.distribution.manifest.list.v2+json, ' +
          'application/vnd.docker.distribution.manifest.v2+json',
      },
    }
  );
  if (!res.ok) throw new Error(`${image}: sha-${shortSha} -> HTTP ${res.status}`);
  return res.headers.get('docker-content-digest');
}

const contexts = imageContexts();
const digests = new Map();
for (const image of contexts.keys()) {
  digests.set(image, await resolveDigest(image));
  console.log(`  ${image} -> ${digests.get(image).slice(0, 19)}…`);
}

let touched = 0;
const tracksDir = path.join(REPO_ROOT, 'tracks');
for (const dir of fs.readdirSync(tracksDir)) {
  const f = path.join(tracksDir, dir, 'stack', 'compose.yaml');
  if (!fs.existsSync(f)) continue;
  let text = fs.readFileSync(f, 'utf8');
  const next = text.replace(
    /(image:\s*ghcr\.io\/[\w.-]+\/askesis-tracks\/([\w.-]+))@sha256:[0-9a-f]{64}(\s*#\s*sha-[0-9a-f]{7,12})?/g,
    (whole, base, image) =>
      digests.has(image) ? `${base}@${digests.get(image)} # sha-${shortSha}` : whole
  );
  if (next !== text) {
    fs.writeFileSync(f, next);
    touched++;
    console.log(`repinned ${dir}/stack/compose.yaml`);
  }
}
console.log(`Done — ${touched} compose file(s) updated to build sha-${shortSha}.`);

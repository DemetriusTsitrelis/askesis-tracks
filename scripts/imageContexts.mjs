// Shared map of GHCR image name -> build context dir, parsed from the
// container-images.yml workflow matrix so validator + repin tooling stay in
// sync with CI.
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const WORKFLOW = path.join(REPO_ROOT, '.github', 'workflows', 'container-images.yml');

export function imageContexts() {
  const text = fs.readFileSync(WORKFLOW, 'utf8');
  const map = new Map();
  const re = /- image_name:\s*(\S+)\s*\n\s*context:\s*(\S+)/g;
  for (const m of text.matchAll(re)) map.set(m[1], m[2]);
  return map;
}

export { REPO_ROOT };

#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const track = JSON.parse(fs.readFileSync(path.join(root, 'tracks/ace/track.json'), 'utf8'));
const step = track.labs.flatMap((lab) => lab.steps).find((item) =>
  item.verification?.expectContains === 'ACE_VERIFIED' &&
  item.verification.command.includes('impersonate-service-account')
);
assert.ok(step, 'impersonation step exists');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'askesis-ace-test-'));
fs.writeFileSync(path.join(dir, 'gcloud'), `#!/bin/sh
if [ "$1 $2 $3" = 'config get-value project' ]; then echo test-project; exit 0; fi
if [ "$1 $2 $3" = 'config get-value core/account' ]; then echo learner@example.test; exit 0; fi
if [ "$1 $2 $3" = 'iam service-accounts add-iam-policy-binding' ]; then exit 0; fi
if [ "$1 $2" = 'storage cat' ] &&
   [ "$3" = 'gs://test-project-ace-lab/hello.txt' ] &&
   [ "$4" = '--impersonate-service-account=ace-reader@test-project.iam.gserviceaccount.com' ]; then
  [ "$ACE_MOCK_DENY" != 1 ] || exit 1
  echo 'hello from ACE lab'; exit 0
fi
exit 2
`, { mode: 0o755 });
const run = (command, deny) => spawnSync('bash', ['-c', command], {
  cwd: dir,
  env: { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}`, ACE_MOCK_DENY: deny ? '1' : '0' },
  encoding: 'utf8',
});

try {
  for (const command of [step.commands[0].command, step.verification.command]) {
    assert.equal(run(command, false).status, 0, 'impersonated object read must succeed');
    assert.notEqual(run(command, true).status, 0, 'failed object read must not report success');
  }
  assert.match(run(step.verification.command, false).stdout, /ACE_VERIFIED/);
  console.log('ACE impersonation regression tests passed.');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

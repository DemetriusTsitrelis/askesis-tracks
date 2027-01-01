#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const track = JSON.parse(fs.readFileSync(path.join(root, 'tracks/az-104/track.json'), 'utf8'));
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'askesis-az104-test-'));
const bin = path.join(temp, 'bin');
const stateDir = path.join(temp, 'state');
const mockFile = path.join(temp, 'azure.json');
fs.mkdirSync(bin);
fs.writeFileSync(mockFile, JSON.stringify({ groups: {}, calls: [] }));
fs.writeFileSync(path.join(bin, 'az'), `#!/usr/bin/env node
const fs = require('fs');
const file = process.env.AZ104_MOCK_FILE;
const state = JSON.parse(fs.readFileSync(file, 'utf8'));
const args = process.argv.slice(2);
if (args[0] === '--subscription') args.splice(0, 2);
const pos = (flag) => args[args.indexOf(flag) + 1];
state.calls.push(args);
let result = '', status = 0;
if (args[0] === 'account' && args[1] === 'show') result = process.env.AZ104_MOCK_SUB;
else if (args[0] === 'group' && args[1] === 'exists') result = String(Boolean(state.groups[pos('--name')]));
else if (args[0] === 'group' && args[1] === 'show') {
  const group = state.groups[pos('--name')];
  if (group) result = group.owner;
  else status = 1;
} else if (args[0] === 'group' && args[1] === 'create') {
  const owner = args.find((x) => x.startsWith('askesisOwner=')).split('=')[1];
  if (process.env.AZ104_MOCK_GROUP_FAIL !== 'before') state.groups[pos('--name')] = { owner };
  if (process.env.AZ104_MOCK_GROUP_FAIL) status = 1;
} else if (args[0] === 'group' && args[1] === 'delete') {
  delete state.groups[pos('--name')];
} else if (args[0] === 'ad' && args[1] === 'signed-in-user') result = 'learner@example.test';
else if (args[0] === 'ad' && args[1] === 'user' && args[2] === 'create') result = '00000000-0000-0000-0000-000000000001';
else if (args[0] === 'ad' && args[1] === 'user' && args[2] === 'delete' && process.env.AZ104_MOCK_USER_DELETE_FAIL) status = 1;
else if (args[0] === 'storage' && args[1] === 'account' && args[2] === 'list') result = '';
else if (args[0] === 'storage' && args[1] === 'account' && args[2] === 'create') {
  if (process.env.AZ104_MOCK_STORAGE_FAIL === '1') status = 1;
}
fs.writeFileSync(file, JSON.stringify(state));
if (result) console.log(result);
process.exit(status);
`, { mode: 0o755 });
fs.writeFileSync(path.join(bin, 'openssl'), `#!/bin/sh
if [ "$3" = 16 ]; then printf '%s\\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; else printf '%s\\n' aaaaaaaa; fi
`, { mode: 0o755 });

const env = {
  ...process.env,
  PATH: `${bin}${path.delimiter}${process.env.PATH}`,
  ASKESIS_AZ104_STATE_DIR: stateDir,
  AZ104_MOCK_FILE: mockFile,
  AZ104_MOCK_SUB: 'subscription-a',
};
const run = (command, extra = {}) => spawnSync('bash', ['-c', command], {
  cwd: temp, env: { ...env, ...extra }, encoding: 'utf8',
});
const data = () => JSON.parse(fs.readFileSync(mockFile, 'utf8'));
const writeData = (value) => fs.writeFileSync(mockFile, JSON.stringify(value));
const step = (lab, index) => track.labs[lab - 1].steps[index].commands[0].command;
const teardown = (lab) => track.labs[lab - 1].teardownCommands.at(-1).command;

try {
  assert.notEqual(run(step(1, 1)).status, 0, 'later steps must require an owned group');
  assert.equal(run(step(1, 0)).status, 0, 'lab 1 setup');
  assert.equal(run(step(2, 0)).status, 0, 'lab 2 setup');
  const lab1 = fs.readFileSync(path.join(stateDir, 'az104-lab1.state'), 'utf8').split('\n')[0];
  const lab2 = fs.readFileSync(path.join(stateDir, 'az104-lab2.state'), 'utf8').split('\n')[0];
  assert.notEqual(lab1, lab2);
  assert.ok(data().groups[lab1] && data().groups[lab2]);
  assert.notEqual(run(step(1, 1), { AZ104_MOCK_STORAGE_FAIL: '1' }).status, 0);
  assert.equal(run(step(1, 1)).status, 0);
  assert.equal(run(step(1, 2)).status, 0, 'storage account must work in a separate shell');
  const calls = data().calls;
  const storageCreate = calls.find((args) => args[0] === 'storage' && args[1] === 'account' && args[2] === 'create');
  const containerCreate = calls.find((args) => args[0] === 'storage' && args[1] === 'container');
  assert.equal(storageCreate[storageCreate.indexOf('--name') + 1], containerCreate[containerCreate.indexOf('--account-name') + 1]);
  assert.equal(storageCreate[storageCreate.indexOf('--location') + 1], 'eastus');

  assert.notEqual(run(teardown(1), { AZ104_MOCK_SUB: 'subscription-b' }).status, 0);
  assert.ok(data().groups[lab1], 'wrong subscription must not delete resources');
  const changed = data();
  changed.groups[lab1].owner = 'not-ours';
  writeData(changed);
  assert.notEqual(run(teardown(1)).status, 0);
  assert.ok(data().groups[lab1], 'owner mismatch must not delete resources');
  const restored = data();
  restored.groups[lab1].owner = lab1.split('-').at(-1);
  writeData(restored);
  assert.equal(run(teardown(1)).status, 0);
  assert.equal(data().groups[lab1], undefined);
  assert.ok(data().groups[lab2], 'teardown must not affect other lab groups');

  assert.notEqual(run(step(5, 0), { AZ104_MOCK_STORAGE_FAIL: '1' }).status, 0);
  assert.equal(data().calls.some((args) => args[0] === 'monitor' && args[1] === 'action-group'), false);

  assert.equal(run(step(3, 0)).status, 0);
  const lab3 = fs.readFileSync(path.join(stateDir, 'az104-lab3.state'), 'utf8').split('\n')[0];
  assert.ok(fs.existsSync(path.join(stateDir, 'az104-lab3.user')));
  assert.notEqual(run(teardown(3)).status, 0);
  assert.ok(data().groups[lab3], 'recorded Entra objects must be cleaned up before the group');
  const deleteUser = track.labs[2].teardownCommands[2].command;
  assert.notEqual(run(deleteUser, { AZ104_MOCK_USER_DELETE_FAIL: '1' }).status, 0);
  assert.ok(fs.existsSync(path.join(stateDir, 'az104-lab3.user')), 'failed deletion must preserve the marker');
  assert.equal(run(deleteUser).status, 0);
  assert.equal(run(teardown(3)).status, 0);

  assert.equal(run(step(4, 0)).status, 0);
  assert.equal(run(step(4, 1)).status, 0, 'plan name must survive separate shells');
  const planCalls = data().calls;
  const plan = planCalls.find((args) => args[0] === 'appservice' && args[1] === 'plan' && args[2] === 'create');
  const app = planCalls.find((args) => args[0] === 'webapp' && args[1] === 'create');
  assert.equal(plan[plan.indexOf('--name') + 1], app[app.indexOf('--plan') + 1]);

  const collision = 'rg-az104-lab6-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const before = data();
  before.groups[collision] = { owner: 'unrelated' };
  writeData(before);
  assert.notEqual(run(step(6, 0)).status, 0);
  assert.equal(data().groups[collision].owner, 'unrelated', 'an existing group must not be adopted');
  const cleared = data();
  delete cleared.groups[collision];
  writeData(cleared);
  assert.notEqual(run(step(6, 0), { AZ104_MOCK_GROUP_FAIL: 'after' }).status, 0);
  assert.ok(data().groups[collision], 'creation may have succeeded despite a client failure');
  assert.equal(run(step(6, 0)).status, 0, 'rerun recovers an owned group after a partial failure');
  assert.equal(data().calls.filter((args) => args[0] === 'group' && args[1] === 'create' && args.includes(collision)).length, 1);
  console.log('AZ-104 isolated resource lifecycle tests passed.');
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}

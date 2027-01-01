#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'askesis-localization-test-'));
const trackPath = path.join(fixture, 'tracks/az-104/track.json');
fs.mkdirSync(path.dirname(trackPath), { recursive: true });
fs.mkdirSync(path.join(fixture, 'scripts'));
for (const name of ['validate-and-build.mjs', 'imageContexts.mjs']) {
  fs.copyFileSync(path.join(root, 'scripts', name), path.join(fixture, 'scripts', name));
}
const original = JSON.parse(fs.readFileSync(path.join(root, 'tracks/az-104/track.json'), 'utf8'));

function validate(change, expectedError) {
  const track = structuredClone(original);
  change(track);
  fs.writeFileSync(trackPath, JSON.stringify(track));
  const result = spawnSync(process.execPath, [path.join(fixture, 'scripts/validate-and-build.mjs')], {
    cwd: fixture,
    env: { ...process.env, CATALOG_REF: '0'.repeat(40) },
    encoding: 'utf8',
  });
  if (expectedError) {
    assert.notEqual(result.status, 0, `expected validation error: ${expectedError}`);
    assert.match(result.stderr, expectedError);
  } else {
    assert.equal(result.status, 0, result.stderr);
  }
}

try {
  const labId = original.labs[0].id;
  validate((track) => {
    track.localizations.es.labs[labId] = { title: 'Título parcial' };
  });
  validate((track) => {
    track.localizations.es.labs[labId].prerequisites = [];
  }, /prerequisites must contain one non-empty string/);
  validate((track) => {
    track.localizations.es.labs[labId].teardownNote = ' ';
  }, /teardownNote must be a non-empty string/);
  validate((track) => {
    const questions = track.localizations.es.diagnosticTrapQuestions;
    questions[Object.keys(questions)[0]].options[0].label = { es: 'incorrect' };
  }, /localized question .* option label must be a string/);
  validate((track) => {
    const entries = track.localizations.es.decisionPractice;
    const entry = entries[Object.keys(entries)[0]];
    entry.scenarios[Object.keys(entry.scenarios)[0]].options[0].explanation = 42;
  }, /localized scenario .* option explanation must be a string/);
  console.log('Localization validator regression tests passed.');
} finally {
  fs.rmSync(fixture, { recursive: true, force: true });
}

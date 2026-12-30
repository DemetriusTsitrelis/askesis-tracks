#!/usr/bin/env node
// Regression tests for the sap-c03 lab-owned credential store (step 2.1.3).
// Extracts the embedded python setup/teardown heredocs from track.json and
// exercises them in isolated fixture HOMEs against a fake `aws` binary —
// no live cloud calls, no user config touched.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const track = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'tracks/sap-c03/track.json'), 'utf8')
);
const lab = track.labs.find((l) => l.steps?.some((s) => s.id === '2.1.3'));
const step = lab.steps.find((s) => s.id === '2.1.3');
const setupCmd = step.commands[0].command;
const teardownCmd = lab.teardownCommands[0].command;

function extractPython(cmd) {
  const m = cmd.match(/python3 - <<'PY'\n([\s\S]*?)\nPY/);
  if (!m) throw new Error('python heredoc not found');
  return m[1];
}
const SETUP_PY = extractPython(setupCmd);
const TD_PY = extractPython(teardownCmd);

const FX = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-store-test-'));
const BIN = path.join(FX, 'bin');
fs.mkdirSync(BIN, { recursive: true });
fs.writeFileSync(
  path.join(BIN, 'aws'),
  `#!/bin/bash
if [ "$MOCK_AWS_FAIL" = assume-role ] && [ "$1" = sts ]; then echo "STS DENIED" >&2; exit 1; fi
if [ "$1" = iam ]; then echo 'arn:aws:iam::111111111111:role/sap-c03-dev-role'; exit 0; fi
if [ "$1" = sts ]; then printf '{"Credentials":{"AccessKeyId":"ASIA_NEW","SecretAccessKey":"sekrit","SessionToken":"tok","Expiration":"2030-01-01T00:00:00Z"}}'; exit 0; fi
exit 1
`,
  { mode: 0o755 }
);

let passed = 0;
let failed = 0;
function check(name, cond, detail = '') {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.log(`  FAIL ${name} ${detail}`);
  }
}
function mkHome(name, files = {}) {
  const h = path.join(FX, name);
  fs.mkdirSync(h, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const fp = path.join(h, rel);
    fs.mkdirSync(path.dirname(fp), { recursive: true });
    fs.writeFileSync(fp, content);
  }
  return h;
}
function runPy(home, py, extraEnv = {}) {
  return spawnSync('python3', ['-'], {
    input: py,
    encoding: 'utf8',
    env: { HOME: home, PATH: `${BIN}:/usr/bin:/bin`, ...extraEnv },
  });
}
const rd = (p) => fs.readFileSync(p, 'utf8');
const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8);
const exists = (p) => fs.existsSync(p);

try {
  // 1. Happy path: script installed with marker, profile appended once
  {
    const h = mkHome('happy', { '.aws/config': '[default]\nregion = x\n' });
    const r = runPy(h, SETUP_PY);
    const conf = rd(path.join(h, '.aws/config'));
    const sp = path.join(h, '.aws/sap-c03/credential-process.sh');
    check('setup rc=0 + success marker', r.status === 0 && r.stdout.includes('ASSUMED_PROFILE_WRITTEN'));
    check('profile appended', conf.includes('[profile sap-assumed]'));
    check('credential_process quoted', /credential_process = ".*credential-process\.sh"/.test(conf));
    check('lab-owned marker in config', conf.includes('sap_c03_lab_owned = true'));
    check('script mode 700', exists(sp) && mode(sp) === '700');
    check('script pins sap-lab (no recursion)', rd(sp).includes('--profile sap-lab'));
    check('script carries ownership marker', rd(sp).includes('lab-managed'));
  }

  // 2. Foreign config profile with a TAB separator -> refused, nothing written
  {
    const h = mkHome('tab', { '.aws/config': '[profile\tsap-assumed]\ncredential_process = /foreign\n' });
    const r = runPy(h, SETUP_PY);
    check('tab-separated profile refused', r.status === 1 && r.stderr.includes('refusing'));
    check('config untouched', rd(path.join(h, '.aws/config')).includes('/foreign'));
    check('no script written before checks', !exists(path.join(h, '.aws/sap-c03/credential-process.sh')));
  }

  // 3. Quoted foreign credentials section -> refused
  {
    const h = mkHome('quoted', { '.aws/credentials': '["sap-assumed"]\nk=v\n' });
    const r = runPy(h, SETUP_PY);
    check('quoted credentials section refused', r.status === 1 && r.stderr.includes('refusing'));
    check('no script written', !exists(path.join(h, '.aws/sap-c03/credential-process.sh')));
  }

  // 4. Foreign credential-process script -> refused and preserved
  {
    const h = mkHome('foreign-script', {
      '.aws/sap-c03/credential-process.sh': '#!/bin/bash\necho user-script\n',
    });
    const r = runPy(h, SETUP_PY);
    check('foreign script refused', r.status === 1 && r.stderr.includes('refusing'));
    check('foreign script preserved', rd(path.join(h, '.aws/sap-c03/credential-process.sh')).includes('user-script'));
  }

  // 5. Re-run over lab-owned script refreshes it
  {
    const h = mkHome('refresh', {
      '.aws/sap-c03/credential-process.sh': '#!/bin/bash\n# sap-c03 lab-managed credential process\nold\n',
    });
    const r = runPy(h, SETUP_PY);
    const sp = rd(path.join(h, '.aws/sap-c03/credential-process.sh'));
    check('lab-owned script refreshed', r.status === 0 && !sp.includes('\nold\n') && sp.includes('sts assume-role'));
  }

  // 6. assume-role failure -> exits before any file op
  {
    const h = mkHome('assume-fail');
    const r = runPy(h, SETUP_PY, { MOCK_AWS_FAIL: 'assume-role' });
    check('assume-role failure exits nonzero', r.status === 1);
    check('no script on failure', !exists(path.join(h, '.aws/sap-c03/credential-process.sh')));
    check('no profile on failure', !exists(path.join(h, '.aws/config')) || !rd(path.join(h, '.aws/config')).includes('sap-assumed'));
  }

  // 7. Short append: os.write fails mid-append -> config rolled back intact
  {
    const h = mkHome('short-append', { '.aws/config': '[default]\nregion = x\n' });
    const harness = `import os, sys
_real = os.write
def flaky(fd, data):
    try:
        target = os.readlink('/proc/self/fd/%d' % fd)
    except OSError:
        target = ''
    if target.endswith('/.aws/config') and os.lseek(fd, 0, os.SEEK_CUR) > 0:
        _real(fd, bytes(data[:8]))
        raise OSError('File too large')
    return _real(fd, data)
os.write = flaky
try:
    exec(compile(open('/dev/stdin').read(), 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    print('SYS_EXIT:', e.code)
`;
    const r = spawnSync('python3', ['-'], {
      input: harness.replace("open('/dev/stdin').read()", JSON.stringify(SETUP_PY)),
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('short append refused', r.stdout.includes('rolled back'));
    check('config restored byte-for-byte', conf === '[default]\nregion = x\n', `got: ${JSON.stringify(conf)}`);
    check('no partial profile left', !conf.includes('sap-assumed'));
  }

  // 8. Teardown: missing ~/.aws -> clean exit, nothing created
  {
    const h = mkHome('no-aws');
    const r = runPy(h, TD_PY);
    check('teardown without ~/.aws exits 0', r.status === 0);
    check('teardown creates no files', !exists(path.join(h, '.aws')));
  }

  // 9. Teardown: marked section removed in place; foreign dir content preserved
  {
    const h = mkHome('td-foreign', {
      '.aws/sap-c03/foreign.txt': 'keep me',
      '.aws/config': '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n[default]\nregion = y\n',
      '.aws/credentials': '[sap-assumed]\naws_access_key_id = FOREIGN\n',
    });
    const r = runPy(h, TD_PY);
    check('marked config section removed', !rd(path.join(h, '.aws/config')).includes('sap-assumed'));
    check('foreign credentials section kept', rd(path.join(h, '.aws/credentials')).includes('FOREIGN'));
    check('foreign dir content preserved', exists(path.join(h, '.aws/sap-c03/foreign.txt')));
    check('default section kept', rd(path.join(h, '.aws/config')).includes('[default]'));
  }

  // 10. Teardown happy path: marked script removed, empty dir dropped
  {
    const h = mkHome('td-clean', {
      '.aws/sap-c03/credential-process.sh': '#!/bin/bash\n# sap-c03 lab-managed credential process\n',
      '.aws/config': '[default]\nr=1\n\n[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n',
    });
    const r = runPy(h, TD_PY);
    check('lab dir removed when empty', !exists(path.join(h, '.aws/sap-c03')));
    check('config section removed', !rd(path.join(h, '.aws/config')).includes('sap-assumed'));
  }

  // 11. Teardown: concurrent non-cooperative writer -> refused, update kept
  {
    const h = mkHome('td-race', {
      '.aws/config': '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n',
    });
    // Inject a delay between the first read and the re-read, and write from a
    // second process during the window — teardown must refuse and keep it.
    const racy = TD_PY.replace(
      'raw1 = os.read(lock_fd, 1 << 24)',
      'import time; time.sleep(1.2)\n        raw1 = os.read(lock_fd, 1 << 24)'
    );
    const writer = `import time
time.sleep(0.5)
p = ${JSON.stringify(path.join(h, '.aws/config'))}
with open(p, 'a') as f:
    f.write('[profile other]\\nregion = injected\\n')
`;
    const { spawn } = await import('child_process');
    const wp = spawn('python3', ['-c', writer], { stdio: 'ignore' });
    const r = runPy(h, racy);
    await new Promise((res) => wp.on('exit', res));
    check('concurrent update refuses teardown write', r.stderr.includes('changed during update') || r.stdout.includes('changed during update'));
    check('concurrent update preserved', rd(path.join(h, '.aws/config')).includes('profile other'));
  }

  // 12. Symlinked config: teardown writes through the link, link survives
  {
    const h = mkHome('td-link');
    const target = path.join(FX, 'dotfiles-aws-config');
    fs.writeFileSync(target, '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n');
    fs.mkdirSync(path.join(h, '.aws'), { recursive: true });
    fs.symlinkSync(target, path.join(h, '.aws/config'));
    const r = runPy(h, TD_PY);
    check('symlink teardown removes section', !rd(target).includes('sap-assumed'));
    check('symlink preserved', fs.lstatSync(path.join(h, '.aws/config')).isSymbolicLink());
  }
} finally {
  fs.rmSync(FX, { recursive: true, force: true });
}

console.log(`\ncredential-store regression: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

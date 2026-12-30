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

  // 7. Write failure mid-swap: temp write dies, original config untouched
  {
    const h = mkHome('write-fail', { '.aws/config': '[default]\nregion = x\n' });
    const harness = `import os, sys
_real_fdopen = os.fdopen
class _Dead:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def write(self, s): raise OSError('File too large')
def fdopen(fd, *a, **k):
    try:
        target = os.readlink('/proc/self/fd/%d' % fd)
    except OSError:
        target = ''
    if target.startswith(os.path.dirname(os.environ['CONFIG_PATH']) + '/.aws.'):
        return _Dead()
    return _real_fdopen(fd, *a, **k)
os.fdopen = fdopen
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    print('SYS_EXIT:', e.code)
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin`, CONFIG_PATH: path.join(h, '.aws/config') },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('temp write failure exits nonzero', r.status === 1);
    check('original config untouched', conf === '[default]\nregion = x\n', `got: ${JSON.stringify(conf)}`);
    check('no temp litter in .aws', fs.readdirSync(path.join(h, '.aws')).filter(f => f.startsWith('.aws.')).length === 0);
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

  // 11. Teardown: concurrent non-cooperative writer -> CAS detects, update kept
  {
    const h = mkHome('td-race', {
      '.aws/config': '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n',
    });
    // Inject the competing write inside mkstemp — between the first read and
    // the pre-swap re-read — so the CAS retry must merge it, not lose it.
    const patched = TD_PY.replace(
      'import os, sys, tempfile',
      `import os, sys, tempfile
_orig_mkstemp = tempfile.mkstemp
def _inject(*a, **k):
    res = _orig_mkstemp(*a, **k)
    p = ${JSON.stringify(path.join(h, '.aws/config'))}
    if k.get('dir', '').startswith(os.path.dirname(p)) and not os.environ.get('_INJECTED'):
        os.environ['_INJECTED'] = '1'
        with open(p, 'a') as f:
            f.write('[profile other]\\nregion = injected\\n')
    return res
tempfile.mkstemp = _inject`
    );
    const r = runPy(h, patched);
    const conf = rd(path.join(h, '.aws/config'));
    check('race: teardown converges (rc=0)', r.status === 0, `rc=${r.status} err=${r.stderr.slice(0, 200)}`);
    check('race: lab section still removed', !conf.includes('sap-assumed'));
    check('race: concurrent update preserved', conf.includes('profile other') && conf.includes('injected'));
  }

  // 12. Rerun over its own marked profile refreshes instead of refusing
  {
    const h = mkHome('rerun', {
      '.aws/config': '[default]\nr=1\n\n[profile sap-assumed]\ncredential_process = "/old/path.sh"\nsap_c03_lab_owned = true\n',
      '.aws/sap-c03/credential-process.sh': '#!/bin/bash\n# sap-c03 lab-managed credential process\nold\n',
    });
    const r = runPy(h, SETUP_PY);
    const conf = rd(path.join(h, '.aws/config'));
    check('rerun over own profile succeeds', r.status === 0 && r.stdout.includes('WRITTEN'), `rc=${r.status}`);
    check('rerun refreshes script', rd(path.join(h, '.aws/sap-c03/credential-process.sh')).includes('sts assume-role'));
    check('rerun keeps single marked section', conf.split('sap-assumed').length === 2 && conf.includes('sap_c03_lab_owned'));
  }

  // 13. Refusal leaves no empty lab dir behind
  {
    const h = mkHome('no-residue', {
      '.aws/credentials': '[sap-assumed]\naws_access_key_id = FOREIGN\n',
    });
    const r = runPy(h, SETUP_PY);
    check('refused run exits nonzero', r.status === 1);
    check('refused run leaves no lab dir', !exists(path.join(h, '.aws/sap-c03')));
  }

  // 14. Teardown preserves comments + unrelated lines in shared config
  {
    const h = mkHome('td-comments', {
      '.aws/config': '# my comment\n[default]\nregion = x\n; another comment\n\n[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n\n[profile keep]\n# keep this\nregion = y\n',
    });
    const r = runPy(h, TD_PY);
    const conf = rd(path.join(h, '.aws/config'));
    check('comments preserved', conf.includes('# my comment') && conf.includes('# keep this'));
    check('other sections preserved', conf.includes('[profile keep]') && conf.includes('[default]'));
    check('marked section gone', !conf.includes('sap-assumed'));
  }

  // 15. >16 MiB config: whole file handled, tail preserved
  {
    const h = mkHome('td-huge');
    const tail = '[profile tail]\nregion = z\n';
    const big = '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n' +
      '# pad\n' + 'x'.repeat(17 * 1024 * 1024) + '\n' + tail;
    fs.mkdirSync(path.join(h, '.aws'), { recursive: true });
    fs.writeFileSync(path.join(h, '.aws/config'), big);
    const r = runPy(h, TD_PY);
    const conf = rd(path.join(h, '.aws/config'));
    check('huge file: section removed', !conf.includes('sap-assumed'));
    check('huge file: tail preserved', conf.endsWith(tail));
  }

  // 16. Symlinked config: teardown writes through the link, link survives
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

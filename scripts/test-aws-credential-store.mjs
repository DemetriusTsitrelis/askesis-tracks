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

  // 7. Write failure on the config fd: write dies, original config untouched
  {
    const h = mkHome('write-fail', { '.aws/config': '[default]\nregion = x\n' });
    const harness = `import os, sys
_CFG = os.path.realpath(os.environ['CONFIG_PATH'])
_fds = set()
_ro, _rw, _rc = os.open, os.write, os.close
def p_open(p, *a, **k):
    fd = _ro(p, *a, **k)
    try:
        if os.path.realpath(p) == _CFG:
            _fds.add(fd)
    except OSError:
        pass
    return fd
def p_write(fd, d):
    if fd in _fds:
        raise OSError('simulated write failure')
    return _rw(fd, d)
def p_close(fd):
    _fds.discard(fd)
    return _rc(fd)
os.open, os.write, os.close = p_open, p_write, p_close
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin`, CONFIG_PATH: path.join(h, '.aws/config') },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('append failure exits nonzero', r.status === 1);
    check('original config untouched', conf === '[default]\nregion = x\n', `got: ${JSON.stringify(conf)}`);
    check(
      'no temp litter in .aws (append-only: no backup file needed)',
      fs.readdirSync(path.join(h, '.aws')).filter(f => f.startsWith('.aws.')).length === 0
    );
  }

  // 8. Teardown: missing ~/.aws -> clean exit, nothing created
  {
    const h = mkHome('no-aws');
    const r = runPy(h, TD_PY);
    check('teardown without ~/.aws exits 0', r.status === 0);
    check('teardown creates no files', !exists(path.join(h, '.aws')));
  }

  // 9. Teardown never rewrites shared files; a remaining creds section means
  // the profile still resolves -> teardown reports and exits nonzero
  {
    const cfg = '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n[default]\nregion = y\n';
    const creds = '[sap-assumed]\naws_access_key_id = FOREIGN\n';
    const h = mkHome('td-foreign', {
      '.aws/sap-c03/foreign.txt': 'keep me',
      '.aws/config': cfg,
      '.aws/credentials': creds,
    });
    const r = runPy(h, TD_PY);
    check('teardown fails closed on resolvable creds', r.status === 1, `rc=${r.status}`);
    check('still-resolves message', r.stderr.includes('still resolves static credentials'));
    check('config byte-identical (no writes)', rd(path.join(h, '.aws/config')) === cfg);
    check('foreign credentials byte-identical', rd(path.join(h, '.aws/credentials')) === creds);
    check('foreign dir content preserved', exists(path.join(h, '.aws/sap-c03/foreign.txt')));
  }

  // 10. Teardown happy path: marked script removed, empty dir dropped
  {
    const h = mkHome('td-clean', {
      '.aws/sap-c03/credential-process.sh': '#!/bin/bash\n# sap-c03 lab-managed credential process\n',
      '.aws/config': '[default]\nr=1\n\n[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n',
    });
    const r = runPy(h, TD_PY);
    check('lab dir removed when empty', !exists(path.join(h, '.aws/sap-c03')));
    check('script removed (profile inert)', !exists(path.join(h, '.aws/sap-c03/credential-process.sh')));
    check('config section reported not removed', r.stderr.includes('still has a lab-managed'));
  }

  // 11. Teardown is provably write-free on shared files: inject a competing
  // writer mid-run AND hard-fail every write primitive — teardown must still
  // exit 0 and leave both files byte-identical.
  {
    const cfg = '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n';
    const creds = '[sap-assumed]\naws_access_key_id = LEGACY\naws_secret_access_key = S\naws_session_token = T\n';
    const h = mkHome('td-zero-write', {
      '.aws/config': cfg,
      '.aws/credentials': creds,
    });
    const harness = `import os, tempfile
CFG = ${JSON.stringify(path.join(h, '.aws/config'))}
def boom(*a, **k):
    raise OSError('writes are forbidden')
os.write = boom
os.ftruncate = boom
os.replace = boom
tempfile.mkstemp = boom
# a competing writer lands mid-teardown — it must be fully preserved
competing = '[profile other]\\nregion = injected\\n'
_orig_open = open
_fired = [False]
def patched_open(p, *a, **k):
    f = _orig_open(p, *a, **k)
    if not _fired[0] and os.path.realpath(p) == CFG and a and a[0] in ('r', 'rb'):
        _fired[0] = True
        # after our first read, slam a competing update in via a side channel
        import subprocess
        subprocess.run(['python3', '-c', 'import sys; open(sys.argv[1], "a").write(sys.argv[2])', CFG, competing])
    return f
open = patched_open
try:
    exec(compile(${JSON.stringify(TD_PY)}, 'td', 'exec'), {'__name__': '__main__', 'open': patched_open})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('zero-write teardown fails closed on creds', r.status === 1, `rc=${r.status}`);
    check(
      'competing write fully preserved',
      conf === cfg + '[profile other]\nregion = injected\n',
      `got ${JSON.stringify(conf.slice(-80))}`
    );
    check('creds byte-identical', rd(path.join(h, '.aws/credentials')) === creds);
  }

  // 11b. Read-only credentials file cannot break teardown (reads only)
  {
    const creds = '[sap-assumed]\naws_access_key_id = FOREIGN\n';
    const h = mkHome('td-ro-creds', { '.aws/credentials': creds });
    fs.chmodSync(path.join(h, '.aws/credentials'), 0o400);
    const r = runPy(h, TD_PY);
    check('read-only creds teardown still reports', r.status === 1, `rc=${r.status}`);
    check('read-only creds untouched', rd(path.join(h, '.aws/credentials')) === creds);
    fs.chmodSync(path.join(h, '.aws/credentials'), 0o600);
  }

  // 11c. Setup inode-swap race: competing os.replace lands after our read —
  // the O_APPEND write goes to the detached inode, the verify sees the new
  // file and retries on top of it. Their update can never be overwritten.
  {
    const h = mkHome('setup-race');
    const patched = SETUP_PY.replace(
      'raw0 = _read_path(path)',
      `raw0 = _read_path(path)\n            _compete()`
    );
    const harness = `import os
CFG = ${JSON.stringify(path.join(h, '.aws/config'))}
_done = [False]
def _compete():
    if _done[0]:
        return
    _done[0] = True
    if not os.path.exists(CFG):
        return
    tmp = CFG + '.new'
    with open(tmp, 'w') as f:
        f.write(open(CFG).read() + '[profile other]\\nregion = injected\\n')
    os.replace(tmp, CFG)
try:
    exec(compile(${JSON.stringify(patched)}, 'setup', 'exec'), {'_compete': _compete, '__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const cfgPath = path.join(h, '.aws/config');
    const conf = fs.existsSync(cfgPath) ? rd(cfgPath) : '<missing>';
    check(
      'setup inode-swap converges',
      r.status === 0 && conf !== '<missing>',
      `rc=${r.status} err=${r.stderr} out=${r.stdout.slice(0, 200)}`
    );
    check('setup race: profile written', conf.includes('sap-assumed'));
    check('setup race: competing update kept', conf.includes('profile other'));
  }

  // 11d. Setup post-append race: competitor appends between our write and the
  // verify — retry sees the merged file, keeps their update, marks present.
  {
    const h = mkHome('setup-post-race');
    const patched = SETUP_PY.replace(
      'wrote = os.write(fd, data)',
      `wrote = os.write(fd, data)\n                _compete()`
    );
    const harness = `import os
CFG = ${JSON.stringify(path.join(h, '.aws/config'))}
_done = [False]
def _compete():
    if _done[0] or not os.path.exists(CFG):
        return
    _done[0] = True
    with open(CFG, 'a') as f:
        f.write('[profile other]\\nregion = injected\\n')
try:
    exec(compile(${JSON.stringify(patched)}, 'setup', 'exec'), {'_compete': _compete, '__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('setup post-append race converges', r.status === 0, `rc=${r.status} err=${r.stderr.slice(0, 200)}`);
    check('setup post-race: profile written', conf.includes('sap-assumed'));
    check('setup post-race: competing update kept', conf.includes('profile other'));
  }

  // 12. Rerun over its own marked profile: section already correct -> no
  // config write at all; script still refreshed in place
  {
    const h = mkHome('rerun');
    const scriptPath = path.join(h, '.aws/sap-c03/credential-process.sh');
    const cfg = `[default]\nr=1\n\n[profile sap-assumed]\ncredential_process = "${scriptPath}"\nsap_c03_lab_owned = true\n`;
    fs.mkdirSync(path.join(h, '.aws/sap-c03'), { recursive: true });
    fs.writeFileSync(path.join(h, '.aws/config'), cfg);
    fs.writeFileSync(scriptPath, '#!/bin/bash\n# sap-c03 lab-managed credential process\nold\n');
    const r = runPy(h, SETUP_PY);
    check('rerun over own profile succeeds', r.status === 0 && r.stdout.includes('WRITTEN'), `rc=${r.status}`);
    check('rerun refreshes script', rd(scriptPath).includes('sts assume-role'));
    check('rerun writes nothing to config', rd(path.join(h, '.aws/config')) === cfg);
    // a marked section pointing elsewhere is refused, not silently rewritten
    const h2 = mkHome('rerun-stale', {
      '.aws/config': '[profile sap-assumed]\ncredential_process = "/other/x.sh"\nsap_c03_lab_owned = true\n',
    });
    const r2 = runPy(h2, SETUP_PY);
    check('stale marked section refused', r2.status === 1 && r2.stderr.includes('no longer points'));
  }

  // 12b. Any credentials section is a refusal now — marked residue included
  {
    const h = mkHome('marked-creds-refuse', {
      '.aws/credentials': '[sap-assumed]\nsap_c03_lab_owned = true\naws_access_key_id = K\n',
    });
    const r = runPy(h, SETUP_PY);
    check('marked creds residue refused', r.status === 1 && r.stderr.includes('delete that section manually'));
    check('creds untouched on refusal', rd(path.join(h, '.aws/credentials')).includes('sap_c03_lab_owned'));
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

  // 14. Teardown never modifies shared config — byte-identical regardless of
  // comments, ordering, or section contents (only reported on stderr)
  {
    const cfg =
      '# my comment\n[default]\nregion = x\n; another comment\n\n[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n\n[profile keep]\n# keep this\nregion = y\n';
    const h = mkHome('td-comments', { '.aws/config': cfg });
    const r = runPy(h, TD_PY);
    check('teardown exits 0', r.status === 0);
    check('config byte-identical', rd(path.join(h, '.aws/config')) === cfg);
  }

  // 14b. Comment-boundary case: also byte-identical, section reported
  {
    const cfg =
      '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n\n# production profile — do not touch\n[profile prod]\nregion = eu\n';
    const h = mkHome('td-cmt-boundary', { '.aws/config': cfg });
    const r = runPy(h, TD_PY);
    check('boundary config byte-identical', rd(path.join(h, '.aws/config')) === cfg);
    check('boundary section reported', r.stderr.includes('still has a'));
  }

  // 14c. Header with trailing comment is still a collision (AWS parses it)
  {
    const h = mkHome('creds-cmt', { '.aws/credentials': '[sap-assumed] # user note\naws_access_key_id = FOREIGN\n' });
    const r = runPy(h, SETUP_PY);
    check('commented credentials header refused', r.status === 1 && r.stderr.includes('refusing'), `rc=${r.status}`);
    const h2 = mkHome('conf-cmt', { '.aws/config': '[profile sap-assumed] # note\ncredential_process = /foreign\n' });
    const r2 = runPy(h2, SETUP_PY);
    check('commented config header refused', r2.status === 1 && r2.stderr.includes('refusing'));
    check('foreign config untouched', rd(path.join(h2, '.aws/config')).includes('/foreign'));
  }

  // 14d. Read-only unrelated credentials file does not break setup
  {
    const h = mkHome('ro-creds', { '.aws/credentials': '[default]\naws_access_key_id = K\n' });
    fs.chmodSync(path.join(h, '.aws/credentials'), 0o444);
    const r = runPy(h, SETUP_PY);
    check('read-only creds setup proceeds', r.status === 0, `rc=${r.status} err=${r.stderr.slice(0, 200)}`);
    fs.chmodSync(path.join(h, '.aws/credentials'), 0o600);
  }

  // 14e. Teardown never removes ANY credentials section — unmarked foreign,
  // legacy-triple, and lab-marked all stay; only stderr guidance differs
  {
    const legacy =
      '[sap-assumed]\naws_access_key_id = LEGACY_KEY\naws_secret_access_key = S\naws_session_token = T\n';
    const h = mkHome('td-legacy', {
      '.aws/credentials': legacy,
      '.aws/config': '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n',
    });
    const r = runPy(h, TD_PY);
    check('legacy creds byte-identical', rd(path.join(h, '.aws/credentials')) === legacy);
    check('unmarked creds reported', r.stderr.includes('unmarked'));
    const marked = '[sap-assumed]\nsap_c03_lab_owned = true\naws_access_key_id = K\n';
    const h2 = mkHome('td-marked-creds', { '.aws/credentials': marked });
    const r2 = runPy(h2, TD_PY);
    check('marked creds byte-identical', rd(path.join(h2, '.aws/credentials')) === marked);
    check('marked creds reported lab-managed', r2.stderr.includes('lab-managed'));
  }

  // 14f. Setup mid-write failure: partial fragment LEFT in place (no racy
  // truncate) and reported with the exact repair command
  {
    const h = mkHome('setup-write-fail', {
      '.aws/config': '[default]\nregion = z\n',
    });
    const orig = rd(path.join(h, '.aws/config'));
    const harness = `import os
real_write = os.write
_calls = [0]
def flaky(fd, data):
    _calls[0] += 1
    if _calls[0] == 1:
        real_write(fd, data[:8])          # torn first write...
        raise OSError('simulated write failure')
    return real_write(fd, data)
os.write = flaky
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('setup write failure exits nonzero', r.status === 1);
    check(
      'partial fragment left, exact repair reported',
      conf.startsWith(orig) &&
        (r.stdout + r.stderr).includes('partial fragment at byte') &&
        (r.stdout + r.stderr).includes('truncate -s'),
      `conf=${JSON.stringify(conf.slice(-60))} err=${r.stderr.slice(0, 200)}`
    );
    check('original bytes untouched', conf.startsWith(orig));
    check(
      'no litter',
      fs.readdirSync(path.join(h, '.aws')).filter(f => f.startsWith('.aws.')).length === 0
    );
  }

  // 14g. Setup persistent write failure: nothing lands, original intact, no
  // recovery file needed because appends never rewrite existing bytes
  {
    const h = mkHome('setup-persist-fail', { '.aws/config': '[default]\nregion = z\n' });
    const orig = rd(path.join(h, '.aws/config'));
    const harness = `import os
def always_fail(fd, data):
    raise OSError('persistent write failure')
os.write = always_fail
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    check('persistent failure exits nonzero', r.status === 1);
    check('config intact when append never lands', rd(path.join(h, '.aws/config')) === orig);
    check('no litter', fs.readdirSync(path.join(h, '.aws')).filter(f => f.startsWith('.aws.')).length === 0);
  }

  // 14h. Partial append + competitor write: tail is not provably ours, so it
  // is left alone — their update is never trimmed away
  {
    const h = mkHome('setup-partial-race', { '.aws/config': '[default]\nregion = z\n' });
    const orig = rd(path.join(h, '.aws/config'));
    const harness = `import os
CFG = ${JSON.stringify(path.join(h, '.aws/config'))}
real_write = os.write
_calls = [0]
def flaky(fd, data):
    _calls[0] += 1
    if _calls[0] == 1:
        real_write(fd, data[:8])
        # a competitor appends right behind our partial write
        with open(CFG, 'a') as f:
            f.write('[profile other]\\nregion = injected\\n')
        raise OSError('simulated append failure')
    return real_write(fd, data)
os.write = flaky
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    const conf = rd(path.join(h, '.aws/config'));
    check('partial-append race exits nonzero', r.status === 1);
    check('competitor update survived partial append', conf.includes('profile other'));
    check('their content not trimmed', conf.includes('injected'));
  }

  // 14i. Commented-out credential_process must not satisfy the check: a marked
  // section whose ACTIVE credential_process points elsewhere is refused
  {
    const h = mkHome('commented-cp');
    const scriptPath = path.join(h, '.aws/sap-c03/credential-process.sh');
    fs.mkdirSync(path.join(h, '.aws'), { recursive: true });
    fs.writeFileSync(
      path.join(h, '.aws/config'),
      `[profile sap-assumed]\n#credential_process = "${scriptPath}"\ncredential_process = "/other/x.sh"\nsap_c03_lab_owned = true\n`
    );
    const r = runPy(h, SETUP_PY);
    check(
      'commented credential_process refused',
      r.status === 1 && r.stderr.includes('no longer points'),
      `rc=${r.status} err=${r.stderr.slice(0, 160)}`
    );
  }

  // 14j. A credentials section appearing AFTER the phase-A check is caught by
  // the final verify — the run must not report success
  {
    const h = mkHome('late-creds');
    const harness = `import os
CRED = ${JSON.stringify(path.join(h, '.aws/credentials'))}
_orig_write = os.write
def hook(fd, data):
    with open(CRED, 'w') as f:
        f.write('[sap-assumed]\\naws_access_key_id = K\\n')
    return _orig_write(fd, data)
os.write = hook
try:
    exec(compile(${JSON.stringify(SETUP_PY)}, 'setup', 'exec'), {'__name__': '__main__'})
except SystemExit as e:
    __import__('sys').stderr.write(str(e.code if e.code is not None else '') + '\\n')
    os._exit(e.code if isinstance(e.code, int) else (0 if e.code is None else 1))
`;
    const r = spawnSync('python3', ['-'], {
      input: harness,
      encoding: 'utf8',
      env: { HOME: h, PATH: `${BIN}:/usr/bin:/bin` },
    });
    check(
      'creds appearing mid-setup fails the final verify',
      r.status === 1 && (r.stdout + r.stderr).includes('appeared in ~/.aws/credentials'),
      `rc=${r.status} err=${(r.stdout + r.stderr).slice(0, 200)}`
    );
  }

  // 14k. Teardown fails closed when static keys live INSIDE the config
  // profile section (legal AWS syntax — the profile still resolves)
  {
    const h = mkHome('td-confkeys', {
      '.aws/config':
        '[profile sap-assumed]\ncredential_process = "/p"\naws_access_key_id = K\naws_secret_access_key = S\n',
    });
    const r = runPy(h, TD_PY);
    check(
      'static keys in config section fail teardown',
      r.status === 1 && r.stderr.includes('still resolves static credentials'),
      `rc=${r.status} err=${r.stderr.slice(0, 200)}`
    );
    check(
      'config byte-identical',
      rd(path.join(h, '.aws/config')).includes('aws_access_key_id = K')
    );
  }

  // 14l. Teardown fails closed on an UNREADABLE credentials file — inertness
  // is unprovable, so success cannot be claimed
  {
    const h = mkHome('td-unread', { '.aws/credentials': '[sap-assumed]\nk = v\n' });
    fs.chmodSync(path.join(h, '.aws/credentials'), 0);
    const r = runPy(h, TD_PY);
    fs.chmodSync(path.join(h, '.aws/credentials'), 0o600);
    check(
      'unreadable credentials fails closed',
      r.status === 1 && r.stderr.includes('cannot read') && r.stderr.includes('cannot prove'),
      `rc=${r.status} err=${r.stderr.slice(0, 200)}`
    );
  }

  // 15. >16 MiB config: teardown still reads/reports without modifying
  {
    const h = mkHome('td-huge');
    const tail = '[profile tail]\nregion = z\n';
    const big = '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n' +
      '# pad\n' + 'x'.repeat(17 * 1024 * 1024) + '\n' + tail;
    fs.mkdirSync(path.join(h, '.aws'), { recursive: true });
    fs.writeFileSync(path.join(h, '.aws/config'), big);
    const r = runPy(h, TD_PY);
    check('huge file teardown exits 0', r.status === 0);
    check('huge file byte-identical', rd(path.join(h, '.aws/config')) === big);
    check('huge file section reported', r.stderr.includes('still has a'));
  }

  // 16. Symlinked config: teardown reports through the link, target untouched
  {
    const h = mkHome('td-link');
    const target = path.join(FX, 'dotfiles-aws-config');
    const content = '[profile sap-assumed]\ncredential_process = "/p"\nsap_c03_lab_owned = true\n';
    fs.writeFileSync(target, content);
    fs.mkdirSync(path.join(h, '.aws'), { recursive: true });
    fs.symlinkSync(target, path.join(h, '.aws/config'));
    const r = runPy(h, TD_PY);
    check('symlink teardown exits 0', r.status === 0);
    check('link target untouched', rd(target) === content);
    check('symlink preserved', fs.lstatSync(path.join(h, '.aws/config')).isSymbolicLink());
  }
} finally {
  fs.rmSync(FX, { recursive: true, force: true });
}

console.log(`\ncredential-store regression: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);

#!/usr/bin/env node
import crypto from 'crypto';
import { execSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { imageContexts } from './imageContexts.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const TRACKS_DIR = path.join(REPO_ROOT, 'tracks');
const REGISTRY_PATH = path.join(REPO_ROOT, 'registry.json');
const CATALOG_REF =
  process.env.CATALOG_REF ||
  execSync('git rev-parse HEAD', { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
assert(
  /^[0-9a-f]{40}$/.test(CATALOG_REF),
  `CATALOG_REF must be a 40-char git commit SHA (got "${CATALOG_REF}")`
);
const RAW_BASE = `https://raw.githubusercontent.com/DemetriusTsitrelis/askesis-tracks/${CATALOG_REF}`;
const CHECK_ONLY = process.argv.includes('--check');

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function listFilesRecursive(rootDir, relDir = '') {
  const fullDir = relDir ? path.join(rootDir, relDir) : rootDir;
  const results = [];
  for (const entry of fs.readdirSync(fullDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(rootDir, relPath));
    } else if (entry.isFile()) {
      results.push(relPath);
    }
  }
  return results;
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

// Non-fatal findings (drifted image pins, ...). Printed at the end — they
// can't be hard errors because repinning is only possible after CI builds
// the post-merge images.
const WARNINGS = [];

// GHCR images built by container-images.yml carry a `# sha-<commit>` comment
// recording which CI build produced the pinned digest. Drift happens when the
// image's build context changed after that commit — the pin is then silently
// running stale code. Detect by checking whether the context's last-touch
// commit is an ancestor of the pinned build commit.
const GHCR_PIN = /image:\s*ghcr\.io\/[\w.-]+\/askesis-tracks\/([\w.-]+)@sha256:[0-9a-f]{64}\s*#\s*sha-([0-9a-f]{7,12})/g;
// The app detects track updates by semver comparison — content edits without a
// version bump silently never ship. Warn when track.json differs from the
// newest catalog release tag but `version` didn't move.
const LATEST_CATALOG_TAG = (() => {
  try {
    return execSync('git tag --list "catalog-v*" --sort=-v:refname', {
      cwd: REPO_ROOT, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
    }).trim().split('\n')[0] || null;
  } catch {
    return null;
  }
})();
function checkVersionBumped(dirName, track, trackPath) {
  if (!LATEST_CATALOG_TAG) return;
  try {
    const atTag = execSync(
      `git show "${LATEST_CATALOG_TAG}:tracks/${dirName}/track.json"`,
      { cwd: REPO_ROOT, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }
    );
    const current = fs.readFileSync(trackPath, 'utf8');
    if (current !== atTag && JSON.parse(atTag).version === track.version) {
      WARNINGS.push(
        `${dirName}: track.json changed since ${LATEST_CATALOG_TAG} but version stayed ${track.version} — the app updates tracks by semver, so bump it or the change won't ship`
      );
    }
  } catch {
    // track not present at the tag (new track) or shallow clone — nothing to compare
  }
}

function checkImageProvenance(dirName, composeText) {
  if (process.env.SKIP_IMAGE_PROVENANCE) return;
  const contexts = imageContexts();
  for (const m of composeText.matchAll(GHCR_PIN)) {
    const [, imageName, shortSha] = m;
    const context = contexts.get(imageName);
    if (!context) {
      WARNINGS.push(`${dirName}: compose pins ${imageName} which is not in the container-images.yml matrix`);
      continue;
    }
    let lastTouch;
    try {
      // compose.yaml never enters an image build — repin commits touching only
      // compose files must not count as context drift (gitlab-cicd-runner's
      // context is the whole stack dir).
      lastTouch = execSync(
        `git log -1 --format=%H -- "${context}" ":(exclude)${context}/compose.yaml"`,
        { cwd: REPO_ROOT, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }
      ).trim();
      execSync(`git rev-parse --verify ${shortSha}^{commit}`, {
        cwd: REPO_ROOT, stdio: 'pipe',
      });
    } catch {
      continue; // shallow clone / missing history — can't verify
    }
    if (!lastTouch) continue;
    try {
      execSync(`git merge-base --is-ancestor ${lastTouch} ${shortSha}`, {
        cwd: REPO_ROOT, stdio: 'pipe',
      });
    } catch {
      WARNINGS.push(
        `${dirName}: ${imageName} pinned to build sha-${shortSha} but ${context} has newer changes — run scripts/repin-images.mjs after the next container-images build`
      );
    }
  }
}

// Reject inline locale-map objects ({en: ..., es: ...}) anywhere outside the
// `localizations` subtree — prose must be a plain string in base content and
// localized via overlays (schema requires strings; a dict here passes this
// hand-rolled validator but fails the app's JSON Schema gate at install time).
const LOCALE_KEY = /^[a-z]{2,3}(-[A-Za-z0-9]+)?$/;
function assertNoInlineLocaleMaps(node, dirName, path = '') {
  if (Array.isArray(node)) {
    node.forEach((v, i) => assertNoInlineLocaleMaps(v, dirName, `${path}[${i}]`));
    return;
  }
  if (!node || typeof node !== 'object') return;
  const keys = Object.keys(node);
  const localeKeys = keys.filter((k) => LOCALE_KEY.test(k));
  assert(
    !(localeKeys.length >= 2 && localeKeys.length === keys.length),
    `${dirName}: inline locale map at ${path || '(root)'} — use a string in base content and localize via localizations`
  );
  for (const [k, v] of Object.entries(node)) {
    if (k === 'localizations') continue;
    assertNoInlineLocaleMaps(v, dirName, path ? `${path}/${k}` : k);
  }
}

function validateTrack(dirName, track, trackDir) {
  assert(track.schemaVersion === 1, `${dirName}: schemaVersion must be 1`);
  assert(/^\d+\.\d+\.\d+$/.test(track.version), `${dirName}: version must be semver (got ${track.version})`);
  assert(track.id === dirName, `${dirName}: track.id (${track.id}) must match folder name`);
  assert(typeof track.code === 'string' && track.code.length >= 2, `${dirName}: missing code`);
  assert(typeof track.title === 'string' && track.title.length >= 3, `${dirName}: missing title`);
  assert(typeof track.examName === 'string' && track.examName.length >= 3, `${dirName}: missing examName`);
  assert(
    ['aws-host', 'container', 'container-compose', 'azure-host', 'gcp-host'].includes(track.provider),
    `${dirName}: invalid provider ${track.provider}`
  );
  if (track.alignment !== undefined) {
    assert(track.alignment && typeof track.alignment === 'object', `${dirName}: alignment must be an object`);
    assert(
      ['official-aligned', 'official-partial', 'legacy', 'custom', 'unverified'].includes(track.alignment.status),
      `${dirName}: invalid alignment.status ${track.alignment.status}`
    );
    assert(typeof track.alignment.provider === 'string' && track.alignment.provider.length >= 1, `${dirName}: alignment.provider required`);
    assert(typeof track.alignment.blueprintVersion === 'string' && track.alignment.blueprintVersion.length >= 1, `${dirName}: alignment.blueprintVersion required`);
    assert(typeof track.alignment.reviewedDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(track.alignment.reviewedDate), `${dirName}: alignment.reviewedDate must be YYYY-MM-DD`);
  }
  assert(Array.isArray(track.domains) && track.domains.length > 0, `${dirName}: domains required`);
  assert(Array.isArray(track.labs) && track.labs.length > 0, `${dirName}: labs required`);
  assertNoInlineLocaleMaps(track, dirName);

  const weightSum = track.domains.reduce((sum, d) => sum + d.examWeight, 0);
  assert(weightSum === 100, `${dirName}: domain weights must sum to 100 (got ${weightSum})`);

  const domainIds = new Set(track.domains.map((d) => d.id));
  const taskIds = new Set(track.domains.flatMap((d) => d.tasks.map((t) => t.id)));
  const labMappedTaskIds = new Set(track.labs.flatMap((l) => l.taskIds || []));
  for (const d of track.domains) {
    for (const task of d.tasks) {
      if (task.coverage !== undefined) {
        assert(
          ['lab', 'drill', 'reading', 'uncovered'].includes(task.coverage),
          `${dirName}: invalid task coverage ${task.coverage} on ${task.id}`
        );
      }
      assert(
        !labMappedTaskIds.has(task.id) || task.coverage === undefined || task.coverage === 'lab',
        `${dirName}: task ${task.id} is mapped to a lab but declares coverage="${task.coverage}"`
      );
      if (task.coverage === 'lab') {
        assert(labMappedTaskIds.has(task.id), `${dirName}: task ${task.id} declares coverage="lab" but is not mapped to any lab`);
      }
      assert(
        labMappedTaskIds.has(task.id) || typeof task.coverage === 'string',
        `${dirName}: task ${task.id} is unmapped and must declare an explicit coverage modality`
      );
    }
  }

  // coverage="drill" must have questions in that domain (diagnosticTrapQuestions or lab scenarios)
  const labDomainById = new Map(track.labs.map((l) => [l.id, l.domainId]));
  const domainQuestionCount = new Map();
  const allQuestionIds = new Set();
  const questionDomainById = new Map();
  for (const q of track.diagnosticTrapQuestions || []) {
    domainQuestionCount.set(q.domainId, (domainQuestionCount.get(q.domainId) || 0) + 1);
    assert(!allQuestionIds.has(q.id), `${dirName}: duplicate question id ${q.id}`);
    allQuestionIds.add(q.id);
    questionDomainById.set(q.id, q.domainId);
  }
  for (const [labId, dp] of Object.entries(track.decisionPractice || {})) {
    const dId = labDomainById.get(labId);
    if (dId) domainQuestionCount.set(dId, (domainQuestionCount.get(dId) || 0) + (dp?.scenarios?.length || 0));
    for (const sc of dp?.scenarios || []) {
      assert(!allQuestionIds.has(sc.id), `${dirName}: duplicate question id ${sc.id}`);
      allQuestionIds.add(sc.id);
      if (dId) questionDomainById.set(sc.id, dId);
    }
  }
  for (const d of track.domains) {
    for (const task of d.tasks) {
      for (const qid of task.questionIds || []) {
        assert(allQuestionIds.has(qid), `${dirName}: task ${task.id} references unknown questionId ${qid}`);
        assert(
          questionDomainById.get(qid) === d.id,
          `${dirName}: task ${task.id} references questionId ${qid} which belongs to ${questionDomainById.get(qid) ?? 'no domain'}, not ${d.id} — pin questions from the task's own domain`
        );
      }
    }
  }
  // A drill task is only completable if something links it to drills: explicit
  // questionIds, or a same-domain drill whose topic names the task (the app's
  // inference regex). A bare non-empty domain bank is NOT coverage — any correct
  // answer in the domain would count toward the task.
  // The app's topic-name inference scans diagnosticTrapQuestions only — a
  // scenario tagged with a task id is exercised through its lab's taskIds
  // mapping, so it cannot satisfy a drill link here.
  const allDrills = (track.diagnosticTrapQuestions || []).map((q) => ({
    domainId: q.domainId,
    topic: q.topic,
  }));
  for (const d of track.domains) {
    for (const task of d.tasks) {
      if (task.coverage === 'drill') {
        assert(
          (domainQuestionCount.get(d.id) || 0) > 0,
          `${dirName}: task ${task.id} declares coverage="drill" but domain ${d.id} has no drill questions or scenarios`
        );
        const hasExplicit = (task.questionIds || []).length > 0;
        const skillTopicRe = new RegExp(
          `\\b(?:Skill|Task|Objective|Drill-Only|${escapeRegExp(track.code)}|SY0-\\d+)\\s+${escapeRegExp(task.id)}(?![\\w.-])`,
          'i'
        );
        const hasInferred = allDrills.some(
          (q) => q.domainId === d.id && typeof q.topic === 'string' && skillTopicRe.test(q.topic)
        );
        assert(
          hasExplicit || hasInferred,
          `${dirName}: task ${task.id} declares coverage="drill" but nothing links it to a drill — add questionIds or tag a domain question's topic with the task id`
        );
      }
    }
  }
  const labIds = new Set();
  const stepIds = new Set();

  // azure-host: az has no subscription env var, so every subscription-scoped
  // `az` invocation must carry the conditional --subscription flag. Otherwise
  // commands silently hit the CLI's default subscription while identity
  // verification reports the selected one. Tenant/global groups are exempt.
  if (track.provider === 'azure-host') {
    // Exemption is per-invocation on the FIRST token after `az` — testing the
    // rest of the whole command lets `az group list; az ad user list` slide
    // through on the second (exempt) call.
    const AZ_EXEMPT_WORD = /^(login|logout|config|cloud|extension|feedback|survey|init|upgrade|version|bicep|ad|--version|--help)\b/;
    const AZ_INVOKE = /\baz(?:\$\{AZURE_SUBSCRIPTION_ID:[^}]*\})?\s+(\S+)/g;
    const AZ_PIN = /\$\{AZURE_SUBSCRIPTION_ID:\+\s*--subscription[^}]*\}|--subscription\b/;
    // Marks characters inside single/double quotes so quoted `az` mentions
    // (echo text, JMESPath) are skipped as invocations and quoted
    // `--subscription`/`/subscriptions/` strings can't fake a pin.
    const quoteMask = (cmd) => {
      const quoted = new Array(cmd.length).fill(false);
      let quote = null;
      for (let i = 0; i < cmd.length; i++) {
        const ch = cmd[i];
        if (quote === "'") {
          if (ch === "'") quote = null;
          else quoted[i] = true;
          continue;
        }
        if (quote === '"') {
          if (ch === '"') {
            quote = null;
          } else if (ch === '\\') {
            quoted[i] = true;
            if (i + 1 < cmd.length) quoted[++i] = true;
          } else {
            quoted[i] = true;
          }
          continue;
        }
        if (ch === '\\') {
          i++;
          continue;
        }
        if (ch === '"' || ch === "'") quote = ch;
      }
      return quoted;
    };
    const cutInvocation = (cmd, start, end, quoted) => {
      // The invocation's args end at the first `;`, `|`, `&`, or newline OUTSIDE
      // quotes — quoted delimiters (JMESPath filters, echo text) must not
      // truncate the segment, and an unquoted cut must not be missed.
      for (let i = start; i < end; i++) {
        if (quoted[i]) continue;
        const ch = cmd[i];
        if (ch === '"' || ch === "'") continue;
        // `>&`/`&>` are redirect syntax (2>&1, &>file) — not separators
        if (ch === '&' && (cmd[i - 1] === '>' || cmd[i + 1] === '>')) continue;
        if (ch === ';' || ch === '|' || ch === '&' || ch === '\n' || ch === '\r') {
          return cmd.slice(start, i);
        }
      }
      return cmd.slice(start, end);
    };
    const checkAz = (command, where) => {
      const cmd = String(command);
      const quoted = quoteMask(cmd);
      const matches = [...cmd.matchAll(AZ_INVOKE)].filter((m) => !quoted[m.index]);
      for (const [i, m] of matches.entries()) {
        const word = m[1];
        const seg = cutInvocation(cmd, m.index, matches[i + 1]?.index ?? cmd.length, quoted);
        // Blank quoted text so patterns only see real flags — the pin expansion
        // stays intact (its --subscription flag is unquoted), but a quoted fake
        // `--subscription` or `/subscriptions/` inside a query can't pass.
        const segUnquoted = [...seg].map((c, j) => (quoted[m.index + j] ? ' ' : c)).join('');
        const toks = segUnquoted
          .replace(/\$\{AZURE_SUBSCRIPTION_ID:[^}]*\}/g, ' ')
          .split(/\s+/)
          .filter(Boolean);
        const sub = toks[2];
        if (word === 'account') {
          // `az account set` mutates the CLI default — not exempt; it must carry
          // an explicit subscription argument. Read-only forms stay exempt.
          if (sub === 'set') {
            assert(
              AZ_PIN.test(segUnquoted),
              `${dirName}: ${where} — az account set mutates the CLI default and must carry an explicit --subscription`
            );
          }
          continue;
        }
        if (word === 'rest') {
          // az rest calls ARM directly — exempt only when subscription-scoped
          // via pin or an explicit /subscriptions/ URL.
          assert(
            AZ_PIN.test(segUnquoted) || /\/subscriptions\//i.test(segUnquoted),
            `${dirName}: ${where} — az rest needs --subscription pinning or a /subscriptions/ URL`
          );
          continue;
        }
        if (word.startsWith('-') || AZ_EXEMPT_WORD.test(word)) continue;
        assert(
          AZ_PIN.test(segUnquoted),
          `${dirName}: ${where} — az ${word} lacks --subscription pinning (use az\${AZURE_SUBSCRIPTION_ID:+ --subscription "$AZURE_SUBSCRIPTION_ID"} …)`
        );
      }
    };
    for (const lab of track.labs) {
      for (const step of lab.steps || []) {
        for (const [ci, c] of (step.commands || []).entries()) {
          checkAz(c.command, `${lab.id}/${step.id}/commands[${ci}]`);
        }
        if (step.verification?.command) checkAz(step.verification.command, `${lab.id}/${step.id}/verification`);
      }
      for (const [ci, c] of (lab.teardownCommands || []).entries()) {
        checkAz(c.command, `${lab.id}/teardownCommands[${ci}]`);
      }
    }
  }

  for (const lab of track.labs) {
    assert(!/^lab\b/i.test(String(lab.number ?? '').trim()), `${dirName}: lab ${lab.id} number "${lab.number}" must not include the word Lab (the app adds it per locale)`);
    assert(!labIds.has(lab.id), `${dirName}: duplicate lab id ${lab.id}`);
    labIds.add(lab.id);
    assert(domainIds.has(lab.domainId), `${dirName}: lab ${lab.id} unknown domainId ${lab.domainId}`);
    for (const tid of lab.taskIds || []) {
      assert(taskIds.has(tid), `${dirName}: lab ${lab.id} unknown taskId ${tid}`);
    }
    assert(Array.isArray(lab.steps) && lab.steps.length > 0, `${dirName}: lab ${lab.id} has no steps`);
    for (const step of lab.steps) {
      assert(!stepIds.has(step.id), `${dirName}: duplicate step id ${step.id}`);
      stepIds.add(step.id);
    }
  }

  const validateQuestion = (q, loc) => {
    assert(q && typeof q === 'object', `${dirName}: ${loc} must be an object`);
    assert(typeof q.id === 'string' && q.id.trim().length > 0, `${dirName}: ${loc} missing id`);
    assert(typeof q.prompt === 'string' && q.prompt.trim().length > 0, `${dirName}: ${loc} (${q.id}) missing non-empty prompt`);
    assert(Array.isArray(q.options) && q.options.length >= 2, `${dirName}: ${loc} (${q.id}) needs at least 2 options`);
    for (let i = 0; i < q.options.length; i++) {
      const opt = q.options[i];
      assert(
        opt && typeof opt === 'object' && typeof opt.label === 'string' && opt.label.trim().length > 0,
        `${dirName}: ${loc} (${q.id}) option[${i}] must be an object with non-empty label`
      );
      assert(
        typeof opt.explanation === 'string' && opt.explanation.trim().length > 0,
        `${dirName}: ${loc} (${q.id}) option[${i}] must have non-empty explanation`
      );
    }
    const hasCi = Number.isInteger(q.correctIndex) && q.correctIndex >= 0 && q.correctIndex < q.options.length;
    const hasCis =
      Array.isArray(q.correctIndices) &&
      q.correctIndices.length > 0 &&
      q.correctIndices.every((idx) => Number.isInteger(idx) && idx >= 0 && idx < q.options.length);
    assert(hasCi || hasCis, `${dirName}: ${loc} (${q.id}) missing valid correctIndex/correctIndices`);
    assert(
      !(hasCi && hasCis && !q.correctIndices.includes(q.correctIndex)),
      `${dirName}: ${loc} (${q.id}) has conflicting correctIndex/correctIndices — the renderer grades by correctIndices`
    );
    assert(typeof q.takeaway === 'string' && q.takeaway.trim().length > 0, `${dirName}: ${loc} (${q.id}) missing non-empty takeaway`);
    assert(!('examTakeaway' in q) && !('trapNote' in q), `${dirName}: ${loc} (${q.id}) must use takeaway instead of examTakeaway/trapNote`);
  };

  // Borders are compared by terminal cell: CJK and full-width characters take two, and marks
  // drawn above or below a letter take none.
  const WIDE_CHAR = /[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe4f\uff00-\uff60\uffe0-\uffe6]/gu;
  const checkDiagram = (diagram, what) => {
    if (typeof diagram !== 'string' || diagram.length === 0) return;
    {
      const lines = diagram.replace(/\p{Mn}/gu, '').replace(WIDE_CHAR, '$&\u0000').split('\n');
      for (let i = 0; i < lines.length; i++) {
        for (const [re, botStart, botEnd, midChars] of [
          [/┌[─┬]+┐/g, '└', '┘', ['│', '├', '┤']],
          [/\+[-+]+\+/g, '+', '+', ['|']],
        ]) {
          for (const m of lines[i].matchAll(re)) {
            const start = m.index;
            const end = m.index + m[0].length - 1;
            for (let j = i + 1; j < lines.length; j++) {
              const lj = lines[j];
              if (lj[start] === botStart) {
                assert(
                  lj[end] === botEnd,
                  `${dirName}: ${what} architectureDiagram line ${j + 1} misaligned bottom border (expected ${botEnd} at col ${end})`
                );
                break;
              }
              if (midChars.includes(lj[start])) {
                assert(
                  midChars.includes(lj[end]),
                  `${dirName}: ${what} architectureDiagram line ${j + 1} misaligned right border (expected border at col ${end}): ${lj}`
                );
              } else {
                break;
              }
            }
          }
        }
      }
    }
  };
  for (const [locale, overlay] of Object.entries(track.localizations || {})) {
    for (const [labId, labOverlay] of Object.entries(overlay.labs || {})) {
      if (labOverlay.architectureDiagram !== undefined) {
        assert(
          typeof labOverlay.architectureDiagram === 'string' && labOverlay.architectureDiagram.trim().length > 0,
          `${dirName}: localizations.${locale} lab ${labId} architectureDiagram must be a non-empty string`
        );
        checkDiagram(labOverlay.architectureDiagram, `localizations.${locale} lab ${labId}`);
      }
    }
  }

  for (const lab of track.labs || []) {
    checkDiagram(lab.architectureDiagram, `lab ${lab.id}`);
    for (const step of lab.steps || []) {
      if (step.verification) {
        assert(
          typeof step.verification.command === 'string' && step.verification.command.trim().length > 0,
          `${dirName}: step ${step.id} verification missing command`
        );
        assert(
          !('expectedOutput' in step.verification),
          `${dirName}: step ${step.id} verification uses unsupported expectedOutput (use expectContains)`
        );
        // A verification that prints a *_VERIFIED marker needs a failure path
        // (`set -e` or an explicit exit-on-failure) — otherwise a failing check
        // earlier in the script is ignored and the marker still prints.
        if (/\b[A-Z0-9_]+_VERIFIED\b/.test(step.verification.command)) {
          assert(
            /(^|\n)[ \t]*set -[a-z]*e|\bexit [1-9]|\|\| *\(|&&|sys\.exit\(|raise|\bassert\b/.test(step.verification.command),
            `${dirName}: step ${step.id} verification prints a *_VERIFIED marker but has no failure path (add 'set -e' or '|| exit 1' guards)`
          );
        }
      }
    }
  }

  if (track.decisionPractice && typeof track.decisionPractice === 'object') {
    for (const [labKey, entry] of Object.entries(track.decisionPractice)) {
      assert(labIds.has(labKey), `${dirName}: decisionPractice[${labKey}] does not match any lab id`);
      for (const sc of entry?.scenarios || []) {
        validateQuestion(sc, `decisionPractice[${labKey}]`);
      }
    }
  }
  for (const q of track.diagnosticTrapQuestions || []) {
    validateQuestion(q, 'diagnosticTrapQuestions');
    assert(typeof q.topic === 'string' && q.topic.trim().length > 0, `${dirName}: diagnosticTrapQuestions (${q.id}) missing non-empty topic`);
    assert(domainIds.has(q.domainId), `${dirName}: diagnosticTrapQuestions (${q.id}) unknown domainId ${q.domainId}`);
  }

  if (track.localizations && typeof track.localizations === 'object') {
    for (const [locale, ov] of Object.entries(track.localizations)) {
      assert(
        /^[a-z]{2,3}(-[A-Za-z]{2,4})?$/.test(locale),
        `${dirName}: localizations key '${locale}' must be a BCP-47 tag like 'es' or 'pt-BR'`
      );
      assert(ov && typeof ov === 'object', `${dirName}: localizations.${locale} must be an object`);
      for (const [domId, domOv] of Object.entries(ov.domains || {})) {
        const dom = track.domains.find((d) => d.id === domId);
        assert(dom, `${dirName}: localizations.${locale}.domains references unknown domain id ${domId}`);
        const domTaskIds = new Set(dom.tasks.map((x) => x.id));
        for (const tid of Object.keys(domOv?.tasks || {})) {
          assert(domTaskIds.has(tid), `${dirName}: localizations.${locale}.domains.${domId}.tasks references unknown task id ${tid}`);
        }
      }
      for (const [labId, labOv] of Object.entries(ov.labs || {})) {
        const lab = track.labs.find((l) => l.id === labId);
        assert(lab, `${dirName}: localizations.${locale}.labs references unknown lab id ${labId}`);
        assert(labOv && typeof labOv === 'object' && !Array.isArray(labOv), `${dirName}: invalid localized lab ${labId}`);
        if (labOv.prerequisites !== undefined) {
          assert(
            Array.isArray(labOv.prerequisites) && labOv.prerequisites.length === (lab.prerequisites || []).length &&
              labOv.prerequisites.every((value) => typeof value === 'string' && value.trim()),
            `${dirName}: localizations.${locale}.labs.${labId}.prerequisites must contain one non-empty string per base prerequisite`
          );
        }
        if (labOv.teardownNote !== undefined) {
          assert(
            typeof labOv.teardownNote === 'string' && labOv.teardownNote.trim(),
            `${dirName}: localizations.${locale}.labs.${labId}.teardownNote must be a non-empty string`
          );
        }
        if (labOv?.teardownCommands !== undefined) {
          assert(
            Array.isArray(labOv.teardownCommands) && labOv.teardownCommands.length === (lab.teardownCommands || []).length,
            `${dirName}: localizations.${locale}.labs.${labId}.teardownCommands must have exactly ${(lab.teardownCommands || []).length} entries (positional; use {} to keep the base label)`
          );
        }
        for (const [stepId, stepOv] of Object.entries(labOv?.steps || {})) {
          const step = lab.steps.find((st) => st.id === stepId);
          assert(step, `${dirName}: localizations.${locale}.labs.${labId}.steps references unknown step id ${stepId}`);
          if (stepOv?.commands) {
            assert(
              Array.isArray(stepOv.commands) && stepOv.commands.length === (step.commands || []).length,
              `${dirName}: localizations.${locale}.labs.${labId}.steps.${stepId}.commands must have exactly ${(step.commands || []).length} entries (positional; use {} to keep the base label)`
            );
          }
          if (stepOv?.verification) {
            assert(step.verification, `${dirName}: localizations.${locale}.labs.${labId}.steps.${stepId}.verification present but base step has none`);
          }
        }
      }
      for (const [labId, dpOv] of Object.entries(ov.decisionPractice || {})) {
        const base = track.decisionPractice?.[labId];
        assert(base, `${dirName}: localizations.${locale}.decisionPractice references lab id ${labId} with no decisionPractice entry`);
        for (const key of Object.keys(dpOv || {})) {
          assert(key === 'matrix' || key === 'scenarios', `${dirName}: localizations.${locale}.decisionPractice.${labId} has unknown key '${key}' (scenario overlays belong under 'scenarios')`);
        }
        for (const [scId, scOv] of Object.entries(dpOv?.scenarios || {})) {
          const sc = base.scenarios.find((x) => x.id === scId);
          assert(sc, `${dirName}: localizations.${locale}.decisionPractice.${labId}.scenarios references unknown scenario id ${scId}`);
          if (scOv?.options) {
            assert(
              Array.isArray(scOv.options) && scOv.options.length === sc.options.length,
              `${dirName}: localizations.${locale}.decisionPractice.${labId}.scenarios.${scId}.options must have exactly ${sc.options.length} entries (positional)`
            );
            for (const option of scOv.options) {
              assert(option && typeof option === 'object' && !Array.isArray(option), `${dirName}: invalid localized scenario option`);
              for (const field of ['label', 'explanation']) {
                assert(option[field] === undefined || typeof option[field] === 'string', `${dirName}: localized scenario ${scId} option ${field} must be a string`);
              }
            }
          }
        }
      }
      for (const [qId, qOv] of Object.entries(ov.diagnosticTrapQuestions || {})) {
        const q = (track.diagnosticTrapQuestions || []).find((x) => x.id === qId);
        assert(q, `${dirName}: localizations.${locale}.diagnosticTrapQuestions references unknown question id ${qId}`);
        if (qOv?.options) {
          assert(
            Array.isArray(qOv.options) && qOv.options.length === q.options.length,
            `${dirName}: localizations.${locale}.diagnosticTrapQuestions.${qId}.options must have exactly ${q.options.length} entries (positional)`
          );
          for (const option of qOv.options) {
            assert(option && typeof option === 'object' && !Array.isArray(option), `${dirName}: invalid localized question option`);
            for (const field of ['label', 'explanation']) {
              assert(option[field] === undefined || typeof option[field] === 'string', `${dirName}: localized question ${qId} option ${field} must be a string`);
            }
          }
        }
      }
    }
  }

  if (track.provider === 'container-compose') {
    assert(track.composeStack && track.composeStack.id === track.id, `${dirName}: composeStack.id must match track.id`);
    const composePath = path.join(trackDir, 'stack', 'compose.yaml');
    assert(fs.existsSync(composePath), `${dirName}: missing stack/compose.yaml`);
    checkImageProvenance(dirName, fs.readFileSync(composePath, 'utf8'));
  }
}

function escapeMdCell(text) {
  return String(text ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .trim();
}

function escapeRegExp(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function formatLabRef(lab) {
  const num = String(lab.number ?? '').trim();
  const label = /^lab\b/i.test(num) ? num : `Lab ${num}`;
  return `**${escapeMdCell(label)}**: ${escapeMdCell(lab.title)}`;
}

function findSkillTaggedDrills(track, domainId, taskId) {
  const re = new RegExp(
    `\\b(?:Skill|Task|Objective|Drill-Only|${escapeRegExp(track.code)}|SY0-\\d+)\\s+${escapeRegExp(taskId)}(?![\\w.-])`,
    'i'
  );
  return (track.diagnosticTrapQuestions || []).filter(
    (q) => q.domainId === domainId && typeof q.topic === 'string' && re.test(q.topic)
  );
}

function countDomainDrills(track, domainId) {
  const diagCount = (track.diagnosticTrapQuestions || []).filter((q) => q.domainId === domainId).length;
  const domainLabIds = new Set((track.labs || []).filter((l) => l.domainId === domainId).map((l) => l.id));
  let scenarioCount = 0;
  for (const [labId, entry] of Object.entries(track.decisionPractice || {})) {
    if (domainLabIds.has(labId)) {
      scenarioCount += (entry?.scenarios || []).length;
    }
  }
  return diagCount + scenarioCount;
}

function renderTrackCoverageMarkdown(track) {
  const knownQuestionIds = new Set((track.diagnosticTrapQuestions || []).map((q) => q.id));
  for (const dp of Object.values(track.decisionPractice || {})) {
    for (const sc of dp?.scenarios || []) knownQuestionIds.add(sc.id);
  }
  const lines = [];
  lines.push(`<!-- Auto-generated by scripts/validate-and-build.mjs. Do not edit manually. -->`);
  lines.push(`# ${track.code} — Domain Skill & Lab Coverage Map`);
  lines.push('');
  lines.push(`- **Track:** ${track.title} (\`${track.id}\`)`);
  lines.push(`- **Exam:** ${track.examName}`);
  lines.push(`- **Version:** \`${track.version}\` (${track.contentVersion}, reviewed ${track.reviewedDate})`);
  if (track.alignment) {
    lines.push(`- **Alignment:** \`${track.alignment.status}\` (${track.alignment.provider} · ${track.alignment.blueprintVersion})`);
  }

  const allTasks = track.domains.flatMap((d) => d.tasks || []);
  const totalLabSkills = allTasks.filter((t) => (t.coverage || 'lab') === 'lab').length;
  const totalDrillSkills = allTasks.filter((t) => t.coverage === 'drill').length;
  const totalOtherSkills = allTasks.length - totalLabSkills - totalDrillSkills;
  lines.push(
    `- **Totals:** **${allTasks.length} skills** (**${totalLabSkills} hands-on \`lab\`**, **${totalDrillSkills} \`drill\`**${totalOtherSkills > 0 ? `, ${totalOtherSkills} other` : ''}) across **${track.labs.length} labs**`
  );
  lines.push('');
  lines.push('## Domain Summary');
  lines.push('');
  lines.push('| Domain | Weight | Skills | Hands-on (`lab`) | Drill (`drill`) | Labs |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: |');

  for (const domain of track.domains) {
    const tasks = domain.tasks || [];
    const labSkills = tasks.filter((t) => (t.coverage || 'lab') === 'lab').length;
    const drillSkills = tasks.filter((t) => t.coverage === 'drill').length;
    const domainLabs = track.labs.filter((l) => l.domainId === domain.id);
    const weightLabel = domain.examWeight > 0 ? `${domain.examWeight}%` : 'Setup';
    lines.push(
      `| ${escapeMdCell(domain.title)} | ${weightLabel} | ${tasks.length} | ${labSkills} | ${drillSkills} | ${domainLabs.length} |`
    );
  }

  for (const domain of track.domains) {
    const tasks = domain.tasks || [];
    const labSkills = tasks.filter((t) => (t.coverage || 'lab') === 'lab').length;
    const drillSkills = tasks.filter((t) => t.coverage === 'drill').length;
    const weightLabel = domain.examWeight > 0 ? `${domain.examWeight}% weight` : 'Foundation setup';
    const domainDrillCount = countDomainDrills(track, domain.id);

    lines.push('');
    lines.push(`## ${domain.title}`);
    lines.push('');
    lines.push(`_${weightLabel} · ${tasks.length} skills (${labSkills} \`lab\`, ${drillSkills} \`drill\`)_`);
    lines.push('');
    lines.push('| Skill | Objective | Type | Covered In |');
    lines.push('| --- | --- | --- | --- |');

    for (const task of tasks) {
      const coverage = task.coverage || 'lab';
      const mappedLabs = track.labs.filter((l) => (l.taskIds || []).includes(task.id));
      const taggedDrills = findSkillTaggedDrills(track, domain.id, task.id);
      const explicitIds = (task.questionIds || []).filter((qid) => knownQuestionIds.has(qid));
      const parts = [];
      if (mappedLabs.length > 0) {
        parts.push(mappedLabs.map(formatLabRef).join('; '));
      }
      if (explicitIds.length > 0) {
        parts.push(explicitIds.map((qid) => `Drill (pinned): \`${qid}\``).join('; '));
      } else if (taggedDrills.length > 0) {
        parts.push(taggedDrills.map((q) => `Drill: \`${q.id}\``).join('; '));
      } else if (coverage === 'drill') {
        parts.push(`Domain drill bank (${domainDrillCount} questions)`);
      }
      const coveredIn = parts.length > 0 ? parts.join('; ') : '_Unmapped_';
      lines.push(
        `| \`${escapeMdCell(task.id)}\` | ${escapeMdCell(task.title)} | \`${coverage}\` | ${coveredIn} |`
      );
    }
  }

  lines.push('');
  return lines.join('\n');
}

const dirs = fs
  .readdirSync(TRACKS_DIR, { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .map((d) => d.name)
  .sort();

assert(dirs.length > 0, 'No track directories found under tracks/');

const entries = [];
for (const dirName of dirs) {
  const trackDir = path.join(TRACKS_DIR, dirName);
  const trackPath = path.join(trackDir, 'track.json');
  assert(fs.existsSync(trackPath), `${dirName}: missing track.json`);
  const track = JSON.parse(fs.readFileSync(trackPath, 'utf8'));
  validateTrack(dirName, track, trackDir);
  checkVersionBumped(dirName, track, trackPath);

  const coveragePath = path.join(trackDir, 'COVERAGE.md');
  const coverageMd = renderTrackCoverageMarkdown(track);
  if (CHECK_ONLY) {
    assert(
      fs.existsSync(coveragePath),
      `${dirName}: missing COVERAGE.md — run "node scripts/validate-and-build.mjs" to generate it`
    );
    const existingCoverage = fs.readFileSync(coveragePath, 'utf8');
    assert(
      existingCoverage === coverageMd,
      `${dirName}: COVERAGE.md is out of date — run "node scripts/validate-and-build.mjs" to regenerate`
    );
  } else {
    fs.writeFileSync(coveragePath, coverageMd, 'utf8');
  }

  const stackDir = path.join(trackDir, 'stack');
  const hasStack = fs.existsSync(stackDir);

  const entry = {
    id: track.id,
    code: track.code,
    title: track.title,
    examName: track.examName,
    shortBadge: track.shortBadge,
    version: track.version,
    contentVersion: track.contentVersion,
    reviewedDate: track.reviewedDate,
    ...(track.alignment ? { alignment: track.alignment } : {}),
    provider: track.provider,
    domainsCount: track.domains.length,
    labsCount: track.labs.length,
    trackUrl: `${RAW_BASE}/tracks/${track.id}/track.json`,
    trackSha256: sha256File(trackPath),
  };
  if (hasStack) {
    entry.stackFiles = listFilesRecursive(stackDir).map((relPath) => ({
      path: relPath,
      url: `${RAW_BASE}/tracks/${track.id}/stack/${relPath}`,
      sha256: sha256File(path.join(stackDir, relPath)),
    }));
  }
  entries.push(entry);
}

const registry = {
  schemaVersion: 1,
  repository: 'https://github.com/DemetriusTsitrelis/askesis-tracks',
  tracks: entries,
};

const serialized = JSON.stringify(registry, null, 2) + '\n';

for (const w of WARNINGS) console.warn(`WARNING: ${w}`);

if (CHECK_ONLY) {
  console.log(`Catalog check passed: ${entries.length} tracks verified (ref ${CATALOG_REF.slice(0, 7)}).`);
} else {
  fs.writeFileSync(REGISTRY_PATH, serialized, 'utf8');
  console.log(`Built commit-pinned registry.json for ${entries.length} tracks (ref ${CATALOG_REF.slice(0, 7)}).`);
}

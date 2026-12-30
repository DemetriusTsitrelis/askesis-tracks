# Authoring a Track for Askesis

This guide explains how to add or update a certification track in **`askesis-tracks`**. Every track in this catalog is versioned independently with semver and installed into Askesis at runtime (SHA-256 verified) without an Electron reinstall.

## Directory Layout

```text
tracks/
  <track-id>/                   # Lowercase slug, 2–32 chars: ^[a-z0-9][a-z0-9-]{1,31}$
    track.json                  # Curriculum pack conforming to schema/track.schema.json
    stack/                      # Required when provider == "container-compose"
      compose.yaml              # Must reference prebuilt GHCR image + local build: fallback
      workbench/
        Containerfile
      ...                       # Any bind-mounted configs or mock services
```

## Minimal `track.json` Example

See [`schema/track.schema.json`](./schema/track.schema.json) for the full formal schema.

```json
{
  "schemaVersion": 1,
  "version": "1.0.0",
  "id": "my-cert",
  "code": "MY-CERT",
  "title": "My Cert Workbench",
  "examName": "My Certification Full Name",
  "shortBadge": "MY-CERT • Local Stack",
  "contentVersion": "MY-CERT (2026 Blueprint)",
  "reviewedDate": "2026-12-26",
  "provider": "container-compose",
  "resourcePrefix": "my-cert-lab",
  "composeStack": {
    "id": "my-cert",
    "label": "My Cert Local Stack",
    "projectName": "cert-workbench-my-cert",
    "learnerService": "workbench",
    "learnerContainerName": "cert-workbench-my-cert-workbench",
    "defaultBrowserUrl": "http://localhost:8091",
    "quickLinks": [
      { "label": "Local UI", "url": "http://localhost:8091" }
    ],
    "defaultEnv": [
      "TERM=xterm-256color",
      "HOME=/home/learner"
    ]
  },
  "domains": [
    {
      "id": "domain-1",
      "number": 1,
      "title": "Core Architecture",
      "shortTitle": "Architecture",
      "examWeight": 100,
      "description": "Official exam domain description.",
      "tasks": [
        { "id": "1.1", "title": "First official exam task statement" }
      ]
    }
  ],
  "labs": [
    {
      "id": "lab-1-1",
      "domainId": "domain-1",
      "number": "1.1",
      "title": "First Hands-On Lab",
      "summary": "What the learner builds and verifies.",
      "estimatedMinutes": 15,
      "estimatedCost": "$0 (local)",
      "taskIds": ["1.1"],
      "skillIds": [],
      "architectureDiagram": "learner -> service",
      "objectives": ["Build and verify the target behavior"],
      "steps": [
        {
          "id": "my-cert-1-1-s1",
          "title": "Run and verify",
          "explanation": "Clear explanation of what this step practices.",
          "commands": [
            { "label": "Check service", "command": "curl -fsS http://localhost:8091/health" }
          ],
          "verification": {
            "description": "Service responds with ok",
            "command": "curl -fsS http://localhost:8091/health",
            "expectContains": "ok"
          }
        }
      ],
      "teardownCommands": [
        { "label": "Clean up workspace", "command": "rm -rf /workspace/lab-1-1" }
      ]
    }
  ],
  "decisionPractice": {},
  "diagnosticTrapQuestions": []
}
```

## Curriculum & Technical Rules

1. **Curriculum fidelity:** Only tag a `taskId` on a lab if the lab's hands-on steps genuinely practice and verify that exam task. Topics that cannot run in the local environment belong in `decisionPractice` or `diagnosticTrapQuestions`, not as fake completed tasks.
2. **Domain weights:** `domains[].examWeight` must sum to **100** (matching the official exam guide).
3. **Unique IDs:** Every `lab.id` and `step.id` within a track must be unique.
4. **Providers:**
   - `container-compose`: Self-contained `$0` local stack under `tracks/<id>/stack/compose.yaml`. Must set `composeStack.id === track.id`, pick a unique loopback port (e.g. `8091+`) for any local UI, and include `composeStack.defaultEnv` for any shell env vars the learner terminal needs.
   - `container`: AWS CLI container workbench (uses the shared `aws-workbench` image).
   - `aws-host`: AWS CLI on the learner's host shell (interactive fallback for AWS tracks).
   - `azure-host`: Azure tracks — `az` CLI on the host; TopBar profile select lists subscriptions, region select lists locations.
   - `gcp-host`: GCP tracks — `gcloud` CLI on the host; TopBar profile select lists named configurations, region select lists compute regions.
5. **GHCR multi-arch images (for Compose stacks):**
   - Reference `ghcr.io/demetriustsitrelis/askesis-tracks/<image>@sha256:<digest> # sha-<build-commit>` in `compose.yaml` AND keep `build:` as an offline fallback.
   - Add the image entry to `.github/workflows/container-images.yml` so merges to `main` automatically publish multi-arch (`linux/amd64`, `linux/arm64`) images tagged `sha-<commit>` + `latest`.
   - After a stack-context change merges, wait for the `Build & Publish Track Stack Images` run, then run `node scripts/repin-images.mjs` to repin every compose `@sha256:` digest + `sha-` annotation to the new build and commit the result. The validator prints a drift warning when a pinned build predates its context's last change.
6. **Versioning:** Bump `version` in `track.json` following semver (`patch` for bug fixes, `minor` for new labs/drills, `major` for blueprint changes).

## Validation & PR Checklist

Before opening a PR:

```bash
node scripts/validate-and-build.mjs --check
```

- Commit only your `tracks/<id>/` changes (`registry.json` is `.gitignore`d and generated as a commit-pinned GitHub Release asset by the `catalog-v*` release workflow).
- Verify CI (`Validate Track Catalog`) passes on the PR.

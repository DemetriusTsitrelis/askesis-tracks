# Askesis Tracks Catalog

Versioned certification track packs (curriculum, labs, decision practice, exam drills, shared runtime images, and local Compose stacks) for **[Askesis](https://github.com/DemetriusTsitrelis/askesis)**.

## Available Tracks

| Track | Exam | Domains & Weights | Runtime | Cost Model |
| --- | --- | --- | --- | --- |
| **SAP-C03** | AWS Certified Solutions Architect – Professional | 5 domains (`25/25/15/15/20%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox + `$50` budget guard |
| **SCS-C03** | AWS Certified Security – Specialty | 6 domains (`100%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox + `$50` budget guard |
| **AIP-C01** | AWS Certified Generative AI Developer – Professional | 5 domains (`100%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox (Bedrock) + `$50` budget guard |
| **CKS** | Certified Kubernetes Security Specialist | 6 domains (`15/15/10/20/20/20%`) | Local Compose (`k3s` + Trivy + cosign + Audit Log) | `$0` (100% local containers) |
| **ICA** | Istio Certified Associate | 5 domains (`7/40/20/20/13%`) | Local Compose (`k3s` + `istioctl` + Local Mesh UI) | `$0` (100% local containers) |
| **CCAR-F** | Claude Certified Architect – Foundations | 5 domains (`27/18/20/20/15%`) | Local Compose (Node.js 22 + Python 3 + Mock Messages API `:8090`) | `$0` (100% local containers) |

See **[ROADMAP_TRACKS.md](./ROADMAP_TRACKS.md)** for the backlog of candidate future certification tracks (AI Engineering, AI Security, Blue Team, CI/CD & DevSecOps, CNCF/Linux, and Multi-Cloud).

## How It Works

Each track lives under `tracks/<id>/` with its own independent semver (`version` in `track.json`), and shared runtime images live under `images/`:

```text
images/
  aws-workbench/        # Shared multi-arch AWS CLI v2 + jq + Python image (GHCR)
tracks/
  <id>/
    track.json          # Versioned ExamTrack curriculum pack (schemaVersion: 1)
    stack/              # Optional local container-compose stack
      compose.yaml      # References prebuilt GHCR images (with build: fallback)
      ...
registry.json           # Generated catalog index with SHA-256 checksums
schema/track.schema.json
scripts/validate-and-build.mjs
```

Askesis fetches `registry.json`, compares installed vs. available track versions, verifies SHA-256 checksums, and installs or updates tracks into the user's local `userData/tracks/<id>/` directory without requiring an Electron reinstall.

## Updating or Adding a Track

See **[CONTRIBUTING.md](./CONTRIBUTING.md)** for the full authoring guide, minimal `track.json` template, Compose/GHCR conventions, and PR checklist.

Quick commands:

1. Edit or create `tracks/<id>/track.json` (and bump its semver `version`).
2. Run `node scripts/validate-and-build.mjs` to validate all invariants (domain weights = 100%, unique IDs, valid task references) and regenerate `registry.json`.
3. Open a PR — CI runs `node scripts/validate-and-build.mjs --check`.

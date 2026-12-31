# Askesis Tracks Catalog

Versioned certification track packs (curriculum, labs, decision practice, exam drills, shared runtime images, and local Compose stacks) for **[Askesis](https://github.com/DemetriusTsitrelis/askesis)**.

## Available Tracks

| Track | Exam | Domains & Weights | Runtime | Cost Model |
| --- | --- | --- | --- | --- |
| **SAP-C03** | AWS Certified Solutions Architect – Professional | 5 domains (`25/25/15/15/20%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox + `$50` budget guard |
| **SCS-C03** | AWS Certified Security – Specialty | 6 domains (`100%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox + `$50` budget guard |
| **AIP-C01** | AWS Certified Generative AI Developer – Professional | 5 domains (`100%`) | OCI Container (`aws-workbench`) or Host | AWS Sandbox (Bedrock) + `$50` budget guard |
| **CKS** | Certified Kubernetes Security Specialist | 6 domains (`15/15/10/20/20/20%`) | Local Compose (`k3s` + Trivy + cosign + Audit Log) | `$0` (100% local containers) |
| **ICA** | Istio Certified Associate | 4 domains (`20/35/25/20%`) + Module 0 | Local Compose (`k3s` + `istioctl` + Local Mesh UI) | `$0` (100% local containers) |
| **CCAR-F** | Claude Certified Architect – Foundations | 5 domains (`27/18/20/20/15%`) | Local Compose (Node.js 24 + Python 3.13 + Mock Messages API `:8090`) | `$0` (100% local containers) |
| **CCAR-P** | Claude Certified Architect – Professional | 7 domains (`100%`) | Local Compose (Node.js 24 + Python 3.13 + Mock Enterprise Gateway `:8091`) | `$0` (100% local containers) |
| **LCAE** | LangChain Certified Agent Engineer | 4 domains (`25/25/25/25%`) | Local Compose (Python 3.13 + `lcae_kit` + Agent Server & Trace UI `:8092`) | `$0` (100% local containers) |
| **SecAI+** | CompTIA SecAI+ (`CY0-001`) | 4 domains (`100%`) | Local Compose (Defensive AI Security Gateway, RAG ACL & MCP Policy UI `:8093`) | `$0` (100% local containers) |
| **SY0-801** | CompTIA Security+ (`SY0-801 / V8`) | 5 domains (`16/24/19/27/14%`) | Local Compose (PKI/TLS/SSH Hardening, Log Triage & SecOps UI `:8094`) | `$0` (100% local containers) |
| **GitLab CI/CD** | GitLab Certified CI/CD & DevSecOps | 6 domains (`100%`) | Local Compose (Real GitLab CE `linux/amd64` + GitLab Runner + Python 3.13 Workbench `:8095`) | `$0` (100% local containers) |
| **Helm** | Helm & Kubernetes Packaging | 6 domains (`100%`) | Local Compose (`k3s` + `helm` v3 + Local OCI Registry & Status UI `:8096`) | `$0` (100% local containers) |
| **Terraform 004** | HashiCorp Certified: Terraform Associate (`004`) | 5 domains (`100%`) | Local Compose (Terraform 1.17 + Floci AWS Emulator `:4566` + HTTP State Backend `:8097`) | `$0` (100% local containers) |
| **AZ-104** | Microsoft Certified: Azure Administrator Associate | 5 domains (`20/20/25/20/15%`) | Host (`az` CLI) | Azure Sandbox subscription + small `$0.05` labs |
| **ACE** | Google Cloud Certified: Associate Cloud Engineer | 4 domains (`20/30/20/30%`) | Host (`gcloud` CLI) | GCP project + free-tier-eligible `e2-micro` |
| **AZ-900 ES** | Microsoft Certified: Azure Fundamentals (español) | 3 domains (`30/40/30%`) | Host (`az` CLI) | Azure Sandbox subscription + `$0`–`$0.02` labs |

See **[ROADMAP_TRACKS.md](./ROADMAP_TRACKS.md)** for the backlog of candidate future certification tracks (AI Engineering, AI Security, Blue Team, CI/CD & DevSecOps, CNCF/Linux, and Multi-Cloud).

## How It Works

Each track lives under `tracks/<id>/` with its own independent semver (`version` in `track.json`), and shared runtime images live under `images/`:

```text
images/
  aws-workbench/        # Shared multi-arch AWS CLI v2 + jq + Python image (GHCR)
  azure-workbench/      # Shared multi-arch Azure CLI + jq + Python image (GHCR)
  gcp-workbench/        # Shared multi-arch Google Cloud CLI + jq + Python image (GHCR)
tracks/
  <id>/
    track.json          # Versioned ExamTrack curriculum pack (schemaVersion: 1)
    stack/              # Optional local container-compose stack
      compose.yaml      # References prebuilt GHCR images (with build: fallback)
      ...
schema/track.schema.json
scripts/validate-and-build.mjs
```

Askesis fetches `registry.json` published on GitHub Releases (`catalog-vX.Y.Z`), preferring the newest release whose `registry.json.sig` verifies against the ed25519 public key embedded in the app (see [SIGNING.md](./SIGNING.md)); it falls back to the SHA-256-pinned release baked into the app when no signed catalog verifies. It then compares installed vs. available track versions, verifies per-asset SHA-256 checksums, and installs or updates tracks into the user's local `userData/tracks/<id>/` directory without requiring an Electron reinstall.

## Updating or Adding a Track

See **[CONTRIBUTING.md](./CONTRIBUTING.md)** for the full authoring guide, minimal `track.json` template, Compose/GHCR conventions, and PR checklist.

Quick commands:

1. Edit or create `tracks/<id>/track.json` (and bump its semver `version`).
2. Run `node scripts/validate-and-build.mjs --check` to validate all invariants (domain weights = 100%, unique IDs, valid task references, answer keys).
3. Open a PR — CI runs `node scripts/validate-and-build.mjs --check`. When ready to publish, push a `catalog-vX.Y.Z` tag and the release workflow builds and publishes the commit-pinned `registry.json` and `registry.json.sha256` release assets.

## Third-Party Notices & Trademarks

Local Compose tracks pull third-party open-source container images (such as Floci, k3s, GitLab CE, NGINX, BusyBox, and Distribution Registry) directly from upstream registries under their respective licenses, and custom GHCR workbench images bundle open-source CLI utilities. See **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)** for full attribution and license details.

Askesis and `askesis-tracks` are independent study tools and are **not** affiliated with, sponsored by, or endorsed by AWS, HashiCorp/IBM, Anthropic, CompTIA, GitLab, LangChain, CNCF, or Floci. All product names and exam codes are trademarks of their respective owners.

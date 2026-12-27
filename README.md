# Askesis Tracks Catalog

Versioned certification track packs (curriculum, labs, decision practice, exam drills, and local Compose stacks) for **[Askesis](https://github.com/DemetriusTsitrelis/askesis)**.

## How It Works

Each track lives under `tracks/<id>/` with its own independent semver (`version` in `track.json`):

```text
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

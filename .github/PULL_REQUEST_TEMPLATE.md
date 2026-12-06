## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Link any related issue, e.g., Closes #123 -->

## Type of Change

- [ ] Bug fix (non-breaking change)
- [ ] New feature / subsystem enhancement
- [ ] Build / CI / packaging / SBOM improvement
- [ ] Documentation / GitHub Pages showcase update

## Verification

Run locally before requesting review and summarize results below:

- [ ] `./bin/htp doctor` & `./bin/htp-setup validate`
- [ ] `PYTHONPATH=src pytest -v` (includes `tests/test_manifests.py` & `tests/test_public_hygiene.py`)
- [ ] `cargo test --manifest-path cosmic/applets/Cargo.toml` (and `--features cosmic-gui`)
- [ ] `bash -n` on modified shell scripts / `.hook.chroot` files
- [ ] `node --check site/app.js` (if `site/` was modified)

## Hygiene & Governance Checklist

- [ ] Preserves 100% first-party **Hack the Planet OS** / Pop!_OS 24.04 COSMIC branding (zero legacy third-party distro references, zero Snap).
- [ ] Mutating commands/scripts default safely to `--dry-run`.
- [ ] Fail-closed `scope.yaml` enforcement and `air_gap_default: true` invariants remain intact.
- [ ] Zero local host paths, usernames, private keys, or API tokens committed.
- [ ] Zero external CDNs added to `site/`.
- [ ] Version remains pinned at `0.0.1-alpha` unless explicitly approved.
- [ ] `README.md` and `docs/` updated to match any behavioral or CLI changes.

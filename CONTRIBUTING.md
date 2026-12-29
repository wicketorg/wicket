# Contributing

## Development

See [docs/how-to/develop.md](docs/how-to/develop.md) for local setup and [AGENTS.md](AGENTS.md) for repository conventions and required checks.

## Releases

### Versioning

- Tags use SemVer: `vMAJOR.MINOR.PATCH`, with optional `-alpha.N` or `-rc.N` pre-release suffixes.
- During `0.x`, minor bumps may include features or breaking changes (document them in `CHANGELOG.md`); patch bumps are backward-compatible fixes.
- Strict SemVer applies starting at `v1.0.0`.

### Prepare and cut a release

1. Update `CHANGELOG.md` on `main`:
   - Move the entries under `## [Unreleased]` into a new section with the exact literal tag and ISO date:
     ```markdown
     ## [vX.Y.Z] - YYYY-MM-DD
     ```
   - Ensure the section body is non-empty. Pre-releases use the exact tag including the suffix (for example, `## [v0.1.0-rc.1] - YYYY-MM-DD`).
   - Update link references at the bottom of `CHANGELOG.md` if used.
2. Commit and merge the `CHANGELOG.md` change to `main`.
3. Create and push an annotated tag on that commit on `main`:
   ```sh
   git switch main
   git pull --ff-only
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

Pushing a `v*` tag triggers `.github/workflows/release.yml`, which validates the tag and `CHANGELOG.md`, runs CI and security scans, builds static binaries and multi-arch container images, attaches SLSA build provenance attestations, publishes to GitHub Releases and `ghcr.io/wicketorg/wicket`, and deploys the website to Cloudflare Workers (for non-prerelease tags, including `0.x` releases). See [docs/reference/ci.md](docs/reference/ci.md) for details.

For the first release only, set the `ghcr.io/wicketorg/wicket` package visibility to **Public** in GitHub Packages after the workflow finishes.

### Verify a release

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify wicket_vX.Y.Z_linux_amd64.tar.gz --repo wicketorg/wicket
gh attestation verify oci://ghcr.io/wicketorg/wicket:vX.Y.Z --repo wicketorg/wicket
./wicket version
```

Confirm the container starts cleanly and passes its healthcheck.

### Rollback

Never delete or re-point a published SemVer tag. That breaks checksums and build provenance attestations. If a release is broken, mark the GitHub Release with a warning or pre-release status and roll forward with a patch release (`vX.Y.(Z+1)`).

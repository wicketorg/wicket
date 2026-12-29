# hax ProVerif proof libraries

These files are copied verbatim from `pereq-dev/hax` (`hax-lib/proof-libs/proverif/`) so `make proverif` runs offline and in CI without fetching `hax`:

- Repository: `https://github.com/pereq-dev/hax`
- Commit: `9eb0656b8b37579cc6e76070ea0fdae854ef0c84`
- License: Apache-2.0 (see `LICENSE` in this directory)
- Files:
  - `primitives.pvl`
  - `result.pvl`
  - `cryptolib.pvl`

Update these files together whenever regenerating `formal/proverif/generated/*.pvl` with a newer `hax` commit via `make hax`.

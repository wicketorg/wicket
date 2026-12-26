#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	printf 'usage: %s <tag> [changelog-path]\n' "$0" >&2
	exit 1
fi

tag=$1
changelog=${2:-CHANGELOG.md}

if ! printf '%s\n' "$tag" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|rc)\.[0-9]+)?$'; then
	printf 'error: invalid release tag "%s" (expected vX.Y.Z or vX.Y.Z-(alpha|rc).N)\n' "$tag" >&2
	exit 1
fi

if [ ! -f "$changelog" ]; then
	printf 'error: changelog file not found: %s\n' "$changelog" >&2
	exit 1
fi

LC_ALL=C awk -v tag="$tag" '
BEGIN {
	prefix = "## [" tag "] - "
	found = 0
	in_section = 0
	failed = 0
	body = ""
}
{
	line = $0
	sub(/\r$/, "", line)

	if (in_section) {
		if (index(line, "## [") == 1 || line ~ /^\[.*\]: /) {
			in_section = 0
		} else {
			body = body line "\n"
			next
		}
	}

	if (index(line, prefix) == 1) {
		rest = substr(line, length(prefix) + 1)
		if (rest ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) {
			if (found) {
				printf "error: duplicate changelog heading for tag %s\n", tag > "/dev/stderr"
				failed = 1
				exit 1
			}
			found = 1
			in_section = 1
		}
	}
}
END {
	if (failed) {
		exit 1
	}
	if (!found) {
		printf "error: missing changelog heading \"## [%s] - YYYY-MM-DD\"\n", tag > "/dev/stderr"
		exit 1
	}
	sub(/^[[:space:]]*\n/, "", body)
	while (body ~ /^\n/) {
		sub(/^\n/, "", body)
	}
	while (body ~ /\n[[:space:]]*\n$/) {
		sub(/\n[[:space:]]*\n$/, "\n", body)
	}
	if (body !~ /[^[:space:]]/) {
		printf "error: changelog section for tag %s is empty\n", tag > "/dev/stderr"
		exit 1
	}
	printf "%s", body
}
' "$changelog"

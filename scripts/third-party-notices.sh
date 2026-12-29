#!/usr/bin/env bash
# Writes the licence notices for every module compiled into the release binary,
# and says where to get the source of each one (required by, for example, MPL-2.0).
#
# Usage: scripts/third-party-notices.sh <output file>
set -euo pipefail

out=${1:?usage: $0 <output file>}
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0

go mod download
modules=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/... | sort -u)

mkdir -p "$(dirname "$out")"
{
	echo "Third-party notices for vault-plugin-secrets-proxmox"
	echo
	echo "The plugin binary contains the Go standard library and the modules below."
	echo "Each module is used unmodified. Its source is available at the address shown."

	printf '\n%s\nGo standard library %s\nSource: https://go.dev/dl/\n\n' "$(printf '=%.0s' {1..78})" "$(go env GOVERSION)"
	cat "$(go env GOROOT)/LICENSE"

	while read -r path version dir; do
		# The module proxy writes an upper-case letter as "!" and the lower-case letter.
		escaped=$(printf '%s' "$path" | awk '{ for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (c ~ /[A-Z]/) printf "!%s", tolower(c); else printf "%s", c } }')
		printf '\n%s\n%s %s\nSource: https://proxy.golang.org/%s/@v/%s.zip\n' "$(printf '=%.0s' {1..78})" "$path" "$version" "$escaped" "$version"

		files=$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) ! -iname '*.docs' | sort)
		if [ -z "$files" ]; then
			echo "error: no licence file found for $path $version" >&2
			exit 1
		fi
		while read -r file; do
			printf '\n--- %s ---\n\n' "$(basename "$file")"
			cat "$file"
		done <<<"$files"
	done <<<"$modules"
} >"$out"

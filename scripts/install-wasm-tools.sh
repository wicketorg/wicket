#!/bin/sh
set -eu

WASM_PACK_VERSION="0.15.2"
WASM_BINDGEN_VERSION="0.2.130"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

case "$(uname -m)" in
	x86_64)
		arch="x86_64"
		wasm_pack_sha256="2de6f571dc0dcaa5e141930310b2ac63be16d93712f74897c110399a16203adf"
		wasm_bindgen_sha256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"
		;;
	aarch64 | arm64)
		arch="aarch64"
		wasm_pack_sha256="67add01f837e0f1596606dd03aa7ff923dbc66abc2504ae2b480c31d6702307a"
		wasm_bindgen_sha256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d"
		;;
	*)
		printf 'unsupported architecture: %s\n' "$(uname -m)" >&2
		exit 1
		;;
esac

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

mkdir -p "$INSTALL_DIR"

install_tool() {
	bin_name=$1
	version=$2
	dir_name=$3
	url=$4
	expected_sha256=$5

	if [ -x "${INSTALL_DIR}/${bin_name}" ] &&
		[ "$("${INSTALL_DIR}/${bin_name}" --version 2>/dev/null || true)" = "${bin_name} ${version}" ]; then
		return 0
	fi

	archive="${tmp_dir}/${bin_name}.tar.gz"
	extract_dir="${tmp_dir}/${bin_name}"

	curl -fSL -o "$archive" "$url"
	printf '%s  %s\n' "$expected_sha256" "$archive" | sha256sum -c -
	mkdir -p "$extract_dir"
	tar -xzf "$archive" -C "$extract_dir"
	mv "${extract_dir}/${dir_name}/${bin_name}" "${INSTALL_DIR}/${bin_name}"
	chmod 755 "${INSTALL_DIR}/${bin_name}"
}

install_tool \
	"wasm-pack" \
	"$WASM_PACK_VERSION" \
	"wasm-pack-v${WASM_PACK_VERSION}-${arch}-unknown-linux-musl" \
	"https://github.com/wasm-bindgen/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-${arch}-unknown-linux-musl.tar.gz" \
	"$wasm_pack_sha256"

install_tool \
	"wasm-bindgen" \
	"$WASM_BINDGEN_VERSION" \
	"wasm-bindgen-${WASM_BINDGEN_VERSION}-${arch}-unknown-linux-musl" \
	"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/wasm-bindgen-${WASM_BINDGEN_VERSION}-${arch}-unknown-linux-musl.tar.gz" \
	"$wasm_bindgen_sha256"

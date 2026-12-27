#!/bin/sh
set -eu

DEV_DIR="data/dev"
START_PORT=8441

validate_name() {
	name=$1
	case "$name" in
		"" | *"
"*)
			return 1
			;;
	esac
	printf '%s\n' "$name" | LC_ALL=C grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
}

validate_port() {
	port=$1
	case "$port" in
		"" | *"
"*)
			return 1
			;;
	esac
	if ! printf '%s\n' "$port" | LC_ALL=C grep -Eq '^[1-9][0-9]{0,4}$'; then
		return 1
	fi
	[ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}

allocate_port() {
	node -e '
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const devDir = process.argv[1];
const startPort = Number(process.argv[2]);
const claimed = new Set();

if (fs.existsSync(devDir)) {
  for (const entry of fs.readdirSync(devDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const pf = path.join(devDir, entry.name, "port");
    if (!fs.existsSync(pf)) continue;
    const val = fs.readFileSync(pf, "utf8").trim();
    if (/^[1-9][0-9]{0,4}$/.test(val)) {
      claimed.add(Number(val));
    }
  }
}

function canBind(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", () => resolve(false));
    srv.listen({ host: "127.0.0.1", port, exclusive: true }, () => {
      srv.close(() => resolve(true));
    });
  });
}

(async () => {
  for (let p = startPort; p <= 65535; p++) {
    if (claimed.has(p)) continue;
    if (await canBind(p)) {
      process.stdout.write(String(p) + "\n");
      process.exit(0);
    }
  }
  process.stderr.write("error: no free port available on 127.0.0.1 starting at " + startPort + "\n");
  process.exit(1);
})();
' "$DEV_DIR" "$START_PORT"
}

cmd_start() {
	if [ "$#" -eq 4 ]; then
		name=$1
		port=$2
		cert_file=$3
		key_file=$4
	else
		name=${WICKET_DEV_NAME:-}
		port=${WICKET_DEV_PORT:-}
		cert_file=${1:-}
		key_file=${2:-}
	fi

	if [ -z "$name" ]; then
		printf 'error: NAME is required (usage: make dev-instance NAME=<name> [PORT=<port>])\n' >&2
		exit 1
	fi
	if ! validate_name "$name"; then
		printf 'error: invalid NAME "%s" (must be a lowercase DNS label: ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$)\n' "$name" >&2
		exit 1
	fi

	instance_dir="${DEV_DIR}/${name}"
	port_file="${instance_dir}/port"

	if [ -n "$port" ]; then
		if ! validate_port "$port"; then
			printf 'error: invalid PORT "%s" (must be an integer in 1..65535)\n' "$port" >&2
			exit 1
		fi
		mkdir -p "$instance_dir"
		printf '%s\n' "$port" > "$port_file"
	elif [ -f "$port_file" ]; then
		port=$(tr -d ' \t\r\n' < "$port_file")
		if ! validate_port "$port"; then
			printf 'error: invalid saved port "%s" in %s (pass PORT=<port> or run make dev-reset NAME=%s)\n' "$port" "$port_file" "$name" >&2
			exit 1
		fi
	else
		port=$(allocate_port)
		mkdir -p "$instance_dir"
		printf '%s\n' "$port" > "$port_file"
	fi

	kek_file="${instance_dir}/kek.key"
	if [ ! -f "$kek_file" ]; then
		mkdir -p "$instance_dir"
		tmp_kek="${kek_file}.tmp.$$"
		old_umask=$(umask)
		umask 077
		if ! go run ./cmd/wicket keygen > "$tmp_kek"; then
			rm -f "$tmp_kek"
			umask "$old_umask"
			exit 1
		fi
		umask "$old_umask"
		chmod 600 "$tmp_kek"
		mv "$tmp_kek" "$kek_file"
	fi

	if [ ! -f web/dist/index.html ]; then
		(cd web && node --run build)
	fi

	url="https://${name}.wicket.localhost:${port}"
	printf 'Instance: %s\n' "$name"
	printf 'URL:      %s\n' "$url"

	unset WICKET_DOMAIN
	unset WICKET_KEY_ENCRYPTION_KEY
	WICKET_KEY_ENCRYPTION_KEY_FILE="$kek_file" exec go run ./cmd/wicket serve \
		--data-dir "$instance_dir" \
		--listen "127.0.0.1:${port}" \
		--public-url "$url" \
		--tls-cert "$cert_file" \
		--tls-key "$key_file" \
		--allow-private-peers
}

cmd_reset() {
	if [ "$#" -ge 1 ]; then
		name=$1
	else
		name=${WICKET_DEV_NAME:-}
	fi
	if [ -n "$name" ]; then
		if ! validate_name "$name"; then
			printf 'error: invalid NAME "%s" (must be a lowercase DNS label: ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$)\n' "$name" >&2
			exit 1
		fi
		rm -rf "${DEV_DIR}/${name}"
		printf 'Removed %s/%s\n' "$DEV_DIR" "$name"
	else
		rm -rf "$DEV_DIR"
		printf 'Removed %s (kept data/dev-certs)\n' "$DEV_DIR"
	fi
}

case "${1:-}" in
	start)
		shift
		cmd_start "$@"
		;;
	reset)
		shift
		cmd_reset "$@"
		;;
	*)
		printf 'usage: %s <start|reset> ...\n' "$0" >&2
		exit 1
		;;
esac

#!/usr/bin/env bash
# Update the application in an existing module-40 installation.
set -euo pipefail
umask 077

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
installation=/opt/gateway-panel
state=/var/lib/gateway/db.sqlite
config=/etc/gateway/gateway.toml
service=gateway-panel.service
check_only=false

case "${1:-}" in
    --check) check_only=true ;;
    -h|--help)
        echo "Usage: sudo bash $0 [--check]"
        exit 0 ;;
    "") ;;
    *) echo "Usage: sudo bash $0 [--check]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "Usage: sudo bash $0 [--check]" >&2; exit 2; }
fail() { echo "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "Run as root."
[[ -d "$installation/app" && ! -L "$installation" && ! -L "$installation/app" &&
   -x "$installation/venv/bin/python" && -f "$state" && -r "$config" ]] ||
    fail "Could not find a standard module-40 installation."
cmp -s "$installation/requirements.txt" "$repo/panel/requirements.txt" &&
    diff -qr "$installation/migrations" "$repo/panel/migrations" ||
    fail "The installed requirements and SQL migrations must match this release."

exec 9>/run/lock/gateway-panel-update.lock
flock -n 9 || fail "A panel update is already running."
stage="$(mktemp -d /opt/gateway-panel-update.XXXXXXXX)"
chmod 0755 "$stage"
backup=
stopped=false
replaced=false

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if "$stopped"; then
        local recover=true
        echo "Update failed. Restoring the previous panel." >&2
        if "$replaced"; then
            systemctl stop "$service" || recover=false
            mv -T -- "$installation/app" "$stage/failed-app" || recover=false
        fi
        if [[ -d "$stage/previous-app" ]]; then
            mv -T -- "$stage/previous-app" "$installation/app" || recover=false
        fi
        if "$recover"; then
            systemctl start "$service" || recover=false
        fi
        if ! "$recover"; then
            echo "Automatic recovery failed. Backup: $backup. Working files: $stage." >&2
            exit 1
        fi
    fi
    rm -rf -- "$stage"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

rsync -rp --chmod=D755,F644 --exclude '__pycache__/' --exclude '*.pyc' "$repo/panel/app/" "$stage/app/"
ln -s -- "$installation/migrations" "$stage/migrations"
install -d -m 0700 -o gateway -g gateway "$stage/check"

# Use SQLite's backup API so the copy includes committed changes in the WAL.
runuser -u gateway -- /usr/bin/python3 -I - "$state" <<'PY' > "$stage/db.sqlite"
import sqlite3
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as work:
    snapshot = Path(work) / "db.sqlite"
    src = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
    dst = sqlite3.connect(snapshot)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    sys.stdout.buffer.write(snapshot.read_bytes())
PY
install -m 0600 -o gateway -g gateway "$stage/db.sqlite" "$stage/check/db.sqlite"

(
    cd "$stage"
    runuser -u gateway -- env GATEWAY_DB="$stage/check/db.sqlite" GATEWAY_TOML="$config" \
        PYTHONDONTWRITEBYTECODE=1 "$installation/venv/bin/python" - <<'PY'
from app.main import app
from app.routers.views import templates

routes = {route.path for route in app.routes}
assert {"/", "/login", "/peers", "/hosts", "/lan-egress", "/users", "/settings", "/audit"} <= routes
for name in templates.env.list_templates(extensions=("html",)):
    templates.get_template(name)
print("Panel loaded and templates compiled using a database backup.")
PY
)
if "$check_only"; then
    exit 0
fi

systemctl is-active --quiet "$service" || fail "$service must be running to update it in place."
env_data="$(systemctl show --property=Environment --value "$service")"
install -d -m 0700 /var/backups/gateway-panel
backup="$(mktemp -d /var/backups/gateway-panel/release.XXXXXXXX)"
cp -a -- "$installation/app" "$backup/app"
install -m 0600 "$stage/db.sqlite" "$backup/db.sqlite"
echo "Backup: $backup"

stopped=true
systemctl stop "$service"
mv -T -- "$installation/app" "$stage/previous-app"
mv -T -- "$stage/app" "$installation/app"
replaced=true
systemctl start "$service"

/usr/bin/python3 -I - 3<<<"$env_data" <<'PY'
import shlex
import ssl
import sys
import time
import urllib.request

with open(3) as handle:
    env = dict(item.split("=", 1) for item in shlex.split(handle.read()) if "=" in item)
host = env.get("GATEWAY_BIND_ADDR", "127.0.0.1")
host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
if ":" in host:
    host = f"[{host}]"
port = int(env.get("GATEWAY_BIND_PORT", "8443"))
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
)
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    for scheme in ("http", "https"):
        try:
            with opener.open(f"{scheme}://{host}:{port}/login", timeout=1) as response:
                if response.status == 200 and b'id="sign-in-title"' in response.read(131072):
                    sys.exit(0)
        except OSError:
            pass
    time.sleep(0.5)
sys.exit("The updated panel did not serve its login page.")
PY
stopped=false
echo "Panel updated. Backup retained at $backup."

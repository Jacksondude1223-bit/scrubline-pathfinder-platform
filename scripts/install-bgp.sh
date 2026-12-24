#!/bin/bash
set -euo pipefail
if [[ ${EUID} -ne 0 || $# -ne 1 ]]; then
  echo "Usage: sudo scripts/install-bgp.sh /path/to/bgp.json" >&2
  exit 2
fi
config=$(realpath "$1")
source_dir=$(cd "$(dirname "$0")/.." && pwd)
test -s "$config"
test -s /etc/scrubline/node.env
if systemctl is-active --quiet bird.service || systemctl is-active --quiet frr.service; then
  echo "An existing routing daemon is active. Review it before installing this instance." >&2
  exit 1
fi
if test -e /etc/systemd/system/scrubline-bird.service; then
  echo "The routing integration is already installed. Use the existing services to manage it." >&2
  exit 1
fi
python3 - "$source_dir" "$config" <<'PY'
import importlib.util, json, pathlib, sys
spec=importlib.util.spec_from_file_location("routing", pathlib.Path(sys.argv[1])/"scripts/bird-reconcile.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.settings(json.loads(pathlib.Path(sys.argv[2]).read_text()))
PY
systemctl mask bird.service
DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --no-install-recommends bird2
install -d -m 0755 /usr/local/libexec
install -d -m 0750 /var/lib/scrubline-bgp
install -m 0755 "$source_dir/scripts/bird-reconcile.py" /usr/local/libexec/scrubline-bird-reconcile
install -m 0644 "$source_dir/deploy/scrubline-bird.service" /etc/systemd/system/scrubline-bird.service
install -m 0644 "$source_dir/deploy/scrubline-bgp-sync.service" /etc/systemd/system/scrubline-bgp-sync.service
install -m 0600 "$config" /etc/scrubline/bgp.json
/usr/local/libexec/scrubline-bird-reconcile --bootstrap
/usr/sbin/bird -p -c /etc/bird/scrubline.conf
systemd-analyze verify /etc/systemd/system/scrubline-bird.service /etc/systemd/system/scrubline-bgp-sync.service
systemctl daemon-reload
systemctl enable --now scrubline-bird.service scrubline-bgp-sync.service
systemctl is-active scrubline-bird.service scrubline-bgp-sync.service
birdc -s /run/scrubline-bird/control.sock show protocols

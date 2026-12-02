#!/bin/sh
# Install webfilter as a systemd service under /opt/webfilter.
# Usage: sudo ./install.sh /path/to/webfilter [--capture]
set -eu
BIN=${1:?usage: install.sh /path/to/webfilter [--capture]}
CAPTURE=${2:-}
DEST=/opt/webfilter

id webfilter >/dev/null 2>&1 || useradd --system --home-dir "$DEST" --shell /usr/sbin/nologin webfilter
install -d -o webfilter -g webfilter "$DEST" "$DEST/config" "$DEST/policies"
install -m 0755 "$BIN" "$DEST/webfilter"
here=$(dirname "$0")
install -m 0644 "$here/webfilter.service" /etc/systemd/system/webfilter.service
if [ "$CAPTURE" = "--capture" ]; then
    install -d /etc/systemd/system/webfilter.service.d
    install -m 0644 "$here/capture.conf" /etc/systemd/system/webfilter.service.d/capture.conf
fi
# First run writes config/settings.json and policies/default.json.
su -s /bin/sh webfilter -c "cd $DEST && ./webfilter config validate --settings config/settings.json" >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable --now webfilter
echo "webfilter installed; management UI on port 8000. CA certificate: $DEST/certs/ca.crt"

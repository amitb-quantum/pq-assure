#!/usr/bin/env bash
# Web server for the pq-assure calibration server (Ubuntu 26.04 LTS). Run on the server, after
# harden.sh, as: sudo ./control/setup.sh
#
# Installs nginx and certbot, stops if nginx does not have OpenSSL 3.5 or later, gets a Let's
# Encrypt certificate over HTTP-01 and puts the configuration and page in place. Safe to run
# again. Running it accepts the Let's Encrypt subscriber agreement; no email address is given.
set -euo pipefail

NAME=pq.quantum-clarity.com
HERE=$(cd "$(dirname "$0")" && pwd)

die() {
    echo "setup.sh: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || die "run with sudo"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y --no-install-recommends install nginx certbot

# Every OpenSSL version nginx reports (built with, and running with if different).
versions=$(nginx -V 2>&1 | grep -E '(built|running) with OpenSSL' | grep -oE 'OpenSSL [0-9]+\.[0-9]+\.[0-9]+' | awk '{print $2}')
[ -n "$versions" ] || die "nginx -V names no OpenSSL version; stop"
for version in $versions; do
    dpkg --compare-versions "$version" ge 3.5 || die "nginx has OpenSSL $version, need 3.5 or later; stop"
done

address=$(getent ahostsv4 "$NAME" | awk 'NR==1 {print $1}')
ip -4 -o addr show scope global | grep -qF " ${address:-none}/" ||
    die "$NAME resolves to ${address:-nothing}, which is not this server"

install -d -m 755 /var/www/pq /var/www/acme /etc/nginx/pq-tls
install -m 644 "$HERE/nginx/nginx.conf" /etc/nginx/nginx.conf
install -m 644 "$HERE/www/index.html" /var/www/pq/index.html

# Reload nginx after every renewal, so that it serves the new certificate.
install -d -m 755 /etc/letsencrypt/renewal-hooks/deploy
cat >/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh <<'HOOK'
#!/bin/sh
nginx -t && systemctl reload nginx.service
HOOK
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh

nginx -t
systemctl enable nginx.service
systemctl restart nginx.service

if [ ! -s "/etc/letsencrypt/live/$NAME/fullchain.pem" ]; then
    request=(certonly --webroot -w /var/www/acme -d "$NAME" --non-interactive
        --agree-tos --register-unsafely-without-email --key-type ecdsa)
    # Rehearse against the staging service first; failures there do not use up real limits.
    certbot "${request[@]}" --dry-run
    certbot "${request[@]}"
fi

install -m 644 "$HERE/nginx/tls.conf" /etc/nginx/pq-tls/tls.conf
nginx -t
systemctl restart nginx.service
systemctl enable --now certbot.timer

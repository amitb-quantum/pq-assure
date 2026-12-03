#!/usr/bin/env bash
# Hardening for the pq-assure calibration server (Ubuntu 26.04 LTS). Run on the server.
#
#   harden.sh prepare    (as root)  admin user, firewall, updates. Root login still works.
#   harden.sh lockdown   (with sudo, from the admin user's own login)  key-only SSH
#                                   (Secure Shell), root login off.
#   harden.sh status     (as root)  show the result.
#
# lockdown refuses to run unless the admin user invoked it through sudo, which shows that the
# new login works before the old one is closed. Safe to run again.
set -euo pipefail

ADMIN=pqadmin

die() {
    echo "harden.sh: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || die "run as root or with sudo"

create_admin() {
    id "$ADMIN" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$ADMIN"
    install -d -m 700 -o "$ADMIN" -g "$ADMIN" "/home/$ADMIN/.ssh"
    [ -s /root/.ssh/authorized_keys ] || [ -s "/home/$ADMIN/.ssh/authorized_keys" ] ||
        die "no public key to give the admin user"
    if [ -s /root/.ssh/authorized_keys ]; then
        install -m 600 -o "$ADMIN" -g "$ADMIN" /root/.ssh/authorized_keys \
            "/home/$ADMIN/.ssh/authorized_keys"
    fi
    # The account has no password, so sudo cannot ask for one.
    local rule
    rule=$(mktemp)
    echo "$ADMIN ALL=(ALL:ALL) NOPASSWD: ALL" >"$rule"
    visudo -cf "$rule" >/dev/null
    install -m 440 "$rule" /etc/sudoers.d/90-pq-admin
    rm -f "$rule"
}

firewall() {
    grep -q '^IPV6=yes' /etc/default/ufw || die "ufw is not set to filter IPv6"
    # ufw lets two multicast discovery protocols in by default. This server uses neither.
    sed -i -E '/^-A ufw6?-before-input .*--dport (5353|1900) /d' \
        /etc/ufw/before.rules /etc/ufw/before6.rules
    ufw default deny incoming
    ufw default allow outgoing
    ufw default deny routed
    ufw allow 22/tcp
    ufw allow 80/tcp
    ufw allow 443/tcp
    ufw --force enable
    ufw reload
}

updates() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get -y -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs
    apt-get -y install unattended-upgrades
    cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    # Restart by itself when a security update needs it, at 11:00 server time.
    cat >/etc/apt/apt.conf.d/52pq-unattended-upgrades <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "11:00";
EOF
    systemctl enable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer
}

lockdown() {
    [ "${SUDO_USER:-}" = "$ADMIN" ] || die "log in as $ADMIN and run: sudo ./harden.sh lockdown"
    # sshd keeps the first value it reads, so this file must sort before any other.
    cat >/etc/ssh/sshd_config.d/00-pq-hardening.conf <<EOF
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers $ADMIN
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
EOF
    sshd -t
    systemctl reload ssh.service
}

status() {
    echo "== sshd"
    sshd -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowusers) '
    echo "== firewall"
    ufw status verbose
    echo "== listening beyond this machine"
    ss -H -tuln | awk '$5 !~ /^(127\.|\[::1\])/'
    echo "== updates"
    systemctl is-enabled unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer
    apt-config dump | grep -E 'Periodic|Automatic-Reboot'
}

case "${1:-}" in
prepare)
    create_admin
    firewall
    updates
    ;;
lockdown) lockdown ;;
status) status ;;
*) die "usage: harden.sh prepare|lockdown|status" ;;
esac

PHASE 1 — phase1.sh

Safely lock kernel, block networking, and prepare for secure installation

#!/bin/bash
set -e

echo "=== PHASE 1: Kernel Lockdown + Network Firewall + Pre-Setup ==="

# ------------------------------
# 1. Strict iptables lockdown
# ------------------------------
echo "[+] Applying iptables lockdown..."

iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

iptables -A INPUT -p tcp --dport 22 -j DROP
iptables -A INPUT -p icmp -j DROP

iptables -A INPUT -s 192.168.100.1 -j DROP
iptables -A OUTPUT -d 192.168.100.1 -j DROP

iptables -A INPUT  -p udp --dport 443   -j DROP
iptables -A OUTPUT -p udp --dport 443   -j DROP
iptables -A INPUT  -p udp --dport 19302 -j DROP
iptables -A OUTPUT -p udp --dport 19302 -j DROP

ebtables -A INPUT   -p arp --arp-ip-src 192.168.100.1 -j DROP
ebtables -A FORWARD -p arp --arp-ip-src 192.168.100.1 -j DROP

systemctl stop ssh || true
systemctl disable ssh || true
systemctl stop sshd || true
systemctl disable sshd || true

iptables-save > /etc/iptables/rules.v4

echo "[+] Firewall locked."

# ------------------------------
# 2. Kernel Lockdown Setup
# ------------------------------
echo "[+] Enabling kernel lockdown (confidentiality mode)..."

if ! grep -q "lockdown=confidentiality" /etc/default/grub; then
    sed -i 's/GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="lockdown=confidentiality /' /etc/default/grub
fi

update-grub

echo "[+] Kernel lockdown enabled. Reboot required."

# ------------------------------
# 3. Install base tools (offline safe)
# ------------------------------
echo "[+] Installing core security packages..."

apt-get update
apt-get install -y \
    tpm2-tools \
    apparmor apparmor-utils \
    ebtables iptables \
    cryptsetup \
    ima-evm-utils \
    rkhunter chkrootkit \
    unbound unbound-anchor

echo "[PHASE 1 COMPLETE — REBOOT NOW]"
sleep 3
reboot

🚀 PHASE 2 — phase2.sh

Configures Unbound + TPM2 sealed keys + AppArmor profile + resolv.conf lock

#!/bin/bash
set -e

echo "=== PHASE 2: Unbound + TPM2 Sealed Keys + AppArmor Conf ==="

# ------------------------------
# 1. Disable systemd-resolved
# ------------------------------
echo "[+] Disabling systemd-resolved..."

systemctl stop systemd-resolved || true
systemctl disable systemd-resolved || true
rm -f /etc/resolv.conf

echo "nameserver 127.0.0.1" > /etc/resolv.conf
chattr +i /etc/resolv.conf

# ------------------------------
# 2. Prepare TPM key directories
# ------------------------------
echo "[+] Preparing directories for TPM sealed keys..."

mkdir -p /etc/unbound/tpm
mkdir -p /run/unbound/keys
chmod 700 /run/unbound/keys

# ------------------------------
# 3. Generate DNSSEC key + seal with TPM
# ------------------------------
echo "[+] Generating DNSSEC key and sealing into TPM..."

# Original key (RAM only)
openssl genrsa -out /run/unbound/keys/root.key 4096
chmod 400 /run/unbound/keys/root.key

# Seal into TPM
tpm2_createprimary -c /etc/unbound/tpm/primary.ctx
tpm2_create -C /etc/unbound/tpm/primary.ctx -G rsa2048 -u /etc/unbound/tpm/key.pub -r /etc/unbound/tpm/key.priv -i /run/unbound/keys/root.key
tpm2_load -C /etc/unbound/tpm/primary.ctx -u /etc/unbound/tpm/key.pub -r /etc/unbound/tpm/key.priv -c /etc/unbound/tpm/root.sealed

rm /run/unbound/keys/root.key

# ------------------------------
# 4. Unbound config
# ------------------------------
echo "[+] Writing Unbound config..."

tee /etc/unbound/unbound.conf <<EOF
server:
    interface: 127.0.0.1
    username: "unbound"
    directory: "/etc/unbound"

    qname-minimisation: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes

    auto-trust-anchor-file: "/run/unbound/keys/root.key"

remote-control:
    control-enable: no
EOF

# ------------------------------
# 5. AppArmor profile
# ------------------------------
echo "[+] Setting AppArmor rules for Unbound..."

tee /etc/apparmor.d/local/usr.sbin.unbound <<EOF
/run/unbound/keys/* r,
/etc/unbound/tpm/* r,
capability ipc_lock,
EOF

apparmor_parser -r /etc/apparmor.d/usr.sbin.unbound

# ------------------------------
# 6. Systemd unseal + start mechanism
# ------------------------------
echo "[+] Creating unseal + start service..."

tee /usr/local/bin/unbound-unseal-start.sh <<'EOF'
#!/bin/bash
set -e
tpm2_unseal -c /etc/unbound/tpm/root.sealed > /run/unbound/keys/root.key
chmod 400 /run/unbound/keys/root.key
chown unbound:unbound /run/unbound/keys/root.key
systemctl start unbound
EOF

chmod +x /usr/local/bin/unbound-unseal-start.sh

tee /etc/systemd/system/unbound-tpm.service <<EOF
[Unit]
Description=Unseal DNSSEC keys and start Unbound
After=network.target tpm2-abrmd.service local-fs.target
Before=unbound.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/unbound-unseal-start.sh

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable unbound-tpm.service

echo "[PHASE 2 COMPLETE — REBOOT NOW]"

🚀 PHASE 3 — phase3.sh

IMA/EVM integrity + lockdown verification + final hardening

#!/bin/bash
set -e

echo "=== PHASE 3: IMA + EVM + Final Hardening ==="

# ------------------------------
# 1. Enable IMA/EVM appraisals
# ------------------------------
echo "[+] Enabling IMA/EVM integrity policies..."

if ! grep -q "ima_appraise=fix" /etc/default/grub; then
    sed -i 's/GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="ima_appraise=fix ima_policy=tcb /' /etc/default/grub
fi

update-grub

# ------------------------------
# 2. Disable dangerous memory access
# ------------------------------
echo "[+] Locking /dev/mem and /dev/kmem..."

chmod 000 /dev/mem || true
chmod 000 /dev/kmem || true

# ------------------------------
# 3. Disable core dumps
# ------------------------------
echo "* hard core 0" >> /etc/security/limits.conf

# ------------------------------
# 4. Verify Unbound is running + keys unsealed
# ------------------------------
echo "[+] Checking Unbound status..."
systemctl status unbound --no-pager

echo "[+] Checking keys directory:"
ls -l /run/unbound/keys

# ------------------------------
# 5. Final message
# ------------------------------
echo "=== PHASE 3 COMPLETE ==="
echo "System is now locked, DNS is running entirely under Unbound with TPM-sealed keys."

✅ DONE

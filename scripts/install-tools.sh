#!/usr/bin/env bash
#
# install-tools.sh — install the external security tools Scythe drives, from the
# BlackArch repo, on an Arch-based system (Arch, CachyOS, Manjaro, ...).
#
# Scythe only builds command lines and runs whatever is on PATH; it never
# installs anything itself. This script enables the BlackArch repo (if it is not
# already configured) and pacman-installs the packages that back Scythe's tool
# registry.
#
# Run it yourself — it needs sudo and changes your system. The package list is
# best-effort: every name is checked against your synced repos first, and any
# that is unknown (renamed, or only in the AUR) is skipped and reported, so a
# single missing package never aborts the whole install.
#
set -euo pipefail

if ! command -v pacman >/dev/null 2>&1; then
    echo "error: this script needs pacman (an Arch-based system)." >&2
    exit 1
fi

confirm() {
    local reply
    read -rp "$1 [y/N] " reply
    [[ $reply == [yY] || $reply == [yY][eE][sS] ]]
}

# 1. Enable the BlackArch repo if it is not already in pacman.conf.
if ! grep -q '^\[blackarch\]' /etc/pacman.conf; then
    echo ">> The BlackArch repo is not configured in /etc/pacman.conf."
    echo "   It can be added with the official bootstrap script, strap.sh."
    confirm "   Download and inspect strap.sh now?" || { echo "Aborted."; exit 1; }

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL https://blackarch.org/strap.sh -o "$tmp/strap.sh"
    echo "   Saved to $tmp/strap.sh (sha1sum below)."
    sha1sum "$tmp/strap.sh"
    echo "   Compare that against the SHA1 published at https://blackarch.org/downloads.html"
    echo "   before running it — strap.sh runs as root and edits pacman.conf + keyring."
    confirm "   Run strap.sh as root now?" || { echo "Aborted. strap.sh left at $tmp/strap.sh"; trap - EXIT; exit 1; }
    sudo bash "$tmp/strap.sh"
    rm -rf "$tmp"
    trap - EXIT
fi

# 2. Packages backing Scythe's tool registry.
#    curl-only endpoints (api_fuzzer, api_schema_analyzer, graphql_scanner,
#    jwt_analyzer) and the internal engines (browser-agent, burpsuite-alternative,
#    http-framework) need no package and are intentionally absent.
PACKAGES=(
    # recon / network
    amass anew arp-scan autorecon dnsenum dnsrecon dnsx enum4linux enum4linux-ng
    fierce masscan naabu nbtscan netexec nmap rustscan subfinder theharvester whois
    # web
    arjun cewl dalfox dirb dirsearch dotdotpwn feroxbuster ffuf gau gobuster
    hakrawler httpx jaeles katana-pd nikto nuclei paramspider qsreplace sqlmap sslscan
    testssl.sh uro wafw00f waybackurls wfuzz whatweb wpscan x8 xsser zaproxy
    # passwords / smb
    hashcat hashid hashpump hydra john medusa responder smbmap smbclient
    # binary / RE / exploit  (binutils -> strings+objdump, metasploit -> msfvenom)
    angr binutils binwalk checksec foremost gdb gdb-peda ghidra metasploit
    one_gadget pwninit python-pwntools radare2 ropgadget ropper steghide
    perl-image-exiftool tinyxxd volatility volatility3
    # cloud / container
    checkov clair docker-bench-security falco kube-bench kube-hunter pacu prowler
    scout-suite terrascan trivy
)

# Tools with no single pacman package — install by hand if you need them:
#   libc-database  git clone https://github.com/niklasb/libc-database
#   cloudmapper    pip/git  https://github.com/duo-labs/cloudmapper

echo ">> Refreshing package databases..."
sudo pacman -Sy

echo ">> Resolving which packages exist in your repos..."
avail=()
missing=()
for p in "${PACKAGES[@]}"; do
    if pacman -Si -- "$p" >/dev/null 2>&1; then
        avail+=("$p")
    else
        missing+=("$p")
    fi
done

if ((${#missing[@]})); then
    echo "!! Not found, skipped (look in the AUR or under another name):"
    printf '     %s\n' "${missing[@]}"
fi

echo ">> Installing ${#avail[@]} packages with pacman --needed..."
sudo pacman -S --needed -- "${avail[@]}"

echo ">> Done. Scythe runs whatever lands on PATH — start it and check:"
echo "     scythe-server & curl -s http://127.0.0.1:8888/health"

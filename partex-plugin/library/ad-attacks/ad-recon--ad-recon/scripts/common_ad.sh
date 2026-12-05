#!/bin/bash
# common_ad.sh — Shared functions for ad-recon scripts
# Compatible with: macOS + Kali Linux (attack machine targeting Windows AD)
# Sourced by ad_enum.sh

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${CYAN}[*]${NC} $1" >&2; }
ok()   { echo -e "${GREEN}[+]${NC} $1" >&2; }
warn() { echo -e "${YELLOW}[!]${NC} $1" >&2; }
err()  { echo -e "${RED}[-]${NC} $1" >&2; }

has_tool() {
  command -v "$1" &>/dev/null
}

require_tool() {
  if ! has_tool "$1"; then
    warn "$1 not found — skipping"
    return 1
  fi
  return 0
}

phase_done() {
  local phase="$1"
  local out="$2"
  [ -f "$out/.phase_${phase}.done" ]
}

mark_done() {
  local phase="$1"
  local out="$2"
  touch "$out/.phase_${phase}.done"
}

count_lines() {
  [ -f "$1" ] && wc -l < "$1" | tr -d ' ' || echo "0"
}

find_wordlist() {
  local name="$1"
  for f in \
    "/usr/share/wordlists/$name" \
    "/usr/share/seclists/Passwords/$name" \
    "$HOME/SecLists/Passwords/$name" \
    "$HOME/wordlists/$name" \
    "/opt/wordlists/$name"; do
    [ -f "$f" ] && echo "$f" && return 0
  done
  return 1
}

find_seclists() {
  for d in \
    "$HOME/SecLists" \
    "$HOME/Documents/Hacking/SecLists" \
    "/usr/share/seclists" \
    "/usr/share/SecLists" \
    "/opt/SecLists"; do
    [ -d "$d" ] && echo "$d" && return 0
  done
  return 1
}

find_rockyou() {
  for f in \
    "/usr/share/wordlists/rockyou.txt" \
    "$HOME/wordlists/rockyou.txt" \
    "/opt/wordlists/rockyou.txt"; do
    [ -f "$f" ] && echo "$f" && return 0
  done
  for f in "/usr/share/wordlists/rockyou.txt.gz"; do
    if [ -f "$f" ]; then
      warn "rockyou.txt is compressed at $f — decompress with: gunzip $f"
    fi
  done
  return 1
}

find_cme() {
  if has_tool netexec; then
    echo "netexec"
  elif has_tool crackmapexec; then
    echo "crackmapexec"
  else
    echo ""
  fi
}

build_impacket_cred() {
  local domain="$1"
  local user="$2"
  local password="$3"
  local hash="$4"

  if [ -n "$hash" ]; then
    echo "$domain/$user -hashes $hash"
  elif [ -n "$password" ]; then
    echo "$domain/$user:$password"
  else
    echo "$domain/"
  fi
}

emit_summary() {
  local json="$1"
  echo "---AD_SUMMARY_JSON---"
  echo "$json"
  echo "---END_SUMMARY---"
}

check_dc_connectivity() {
  local dc_ip="$1"
  if ping -c 1 -W 2 "$dc_ip" &>/dev/null; then
    ok "DC $dc_ip is reachable"
    return 0
  else
    err "DC $dc_ip is NOT reachable — check VPN/network connection"
    return 1
  fi
}

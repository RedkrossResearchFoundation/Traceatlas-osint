#!/usr/bin/env bash
# Restore pinned third-party sources when the repository was downloaded as a
# ZIP (GitHub's "Download ZIP" leaves every submodule folder empty and drops the
# gitlink pins). In a real Git checkout, prefer:
#   git submodule update --init --depth 1 -- <path>
#
# Usage: scripts/fetch_pinned_sources.sh [name ...]
#   names: opencti-connectors recon-ng recon-ng-marketplace spiderfoot (default: all)
# Each source is fetched at the exact commit TraceAtlas was verified against.
set -Eeuo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

declare -A URL=(
  [opencti-connectors]="https://github.com/OpenCTI-Platform/connectors.git"
  [recon-ng]="https://github.com/lanmaster53/recon-ng.git"
  [recon-ng-marketplace]="https://github.com/lanmaster53/recon-ng-marketplace.git"
  [spiderfoot]="https://github.com/smicallef/spiderfoot.git"
)
# Pins mirror src/traceatlas/data/opencti_connectors.json,
# src/traceatlas/integrations/recon_ng.py and docs/managed140/README.md.
declare -A PIN=(
  [opencti-connectors]="55ca0dfa4129050cb607fdaf6b1a7457e0ae3476"
  [recon-ng]="32b08fe7b6993ca1f2d8f76ba8f5d23c7f34a11d"
  [recon-ng-marketplace]="9527714d2bb38886422bab5f1c4724d4a20d3057"
  [spiderfoot]="0f815a203afebf05c98b605dba5cf0475a0ee5fd"
)

command -v git >/dev/null 2>&1 || { echo "[traceatlas] git is required" >&2; exit 1; }

names=("$@")
[[ ${#names[@]} -eq 0 ]] && names=(opencti-connectors recon-ng recon-ng-marketplace spiderfoot)

for name in "${names[@]}"; do
  url="${URL[$name]:-}"; pin="${PIN[$name]:-}"
  [[ -n "$url" ]] || { echo "[traceatlas] unknown source: $name" >&2; exit 2; }
  dest="$ROOT_DIR/third_party/$name"
  if [[ -n "$(ls -A "$dest" 2>/dev/null)" ]]; then
    echo "[traceatlas] $name already present; skipping"
    continue
  fi
  echo "[traceatlas] fetching $name @ ${pin:0:12}"
  mkdir -p "$dest"
  git -C "$dest" init -q
  git -C "$dest" remote add origin "$url"
  if ! git -C "$dest" fetch -q --depth 1 origin "$pin"; then
    rm -rf "$dest"; mkdir -p "$dest"
    echo "[traceatlas] could not fetch $name; core features remain available" >&2
    continue
  fi
  git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD
  actual="$(git -C "$dest" rev-parse HEAD)"
  if [[ "$actual" != "$pin" ]]; then
    rm -rf "$dest"; mkdir -p "$dest"
    echo "[traceatlas] $name resolved to $actual, expected $pin; removed" >&2
    exit 3
  fi
  # Keep .git so the folder still records which commit it is.
done

#!/bin/bash
# =============================================================================
#  1-scan-mac.sh — find the supply-chain implant on a Mac
#
#  SAFE BY DEFAULT: reports only. Nothing is touched without --clean.
#  With --clean, files are MOVED to ~/implant-quarantine/ (never deleted),
#  so anything flagged by mistake can be restored.
#
#    ./1-scan-mac.sh            # report only
#    ./1-scan-mac.sh --clean    # quarantine what it found
#
#  What it looks for (structure, not filenames):
#    a run of 150+ spaces hiding the payload off-screen, followed by an
#    obfuscated hex-pair XOR decoder  ->  match(/.{1,2}/g)
# =============================================================================
set -uo pipefail
CLEAN=0; [ "${1:-}" = "--clean" ] && CLEAN=1
Q="$HOME/implant-quarantine/$(date +%Y%m%d-%H%M%S)"
FOUND=0

c_red()  { printf '\033[31m%s\033[0m\n' "$*"; }
c_grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
c_yel()  { printf '\033[33m%s\033[0m\n' "$*"; }
hdr()    { echo; printf '\033[1m=== %s ===\033[0m\n' "$*"; }

quarantine() {   # $1 = path
  FOUND=$((FOUND+1))
  if [ "$CLEAN" = "1" ]; then
    mkdir -p "$Q$(dirname "$1")" 2>/dev/null
    if mv "$1" "$Q$1" 2>/dev/null; then c_grn "      -> quarantined to $Q$1"
    else c_red "      -> COULD NOT MOVE (permissions?) — remove by hand"; fi
  else
    c_yel "      -> would quarantine (re-run with --clean)"
  fi
}

# payload test: 150+ spaces AND (decoder OR known marker)
is_implant() {
  grep -qE ' {150,}' "$1" 2>/dev/null || return 1
  grep -qF 'match(/.{1,2}/g)' "$1" 2>/dev/null && return 0
  grep -qE 'A9-111[0]|M26063[0]A|__inzC[R]|eth_getBlockByNumbe[r]' "$1" 2>/dev/null && return 0
  return 1
}

echo "=============================================="
echo " implant scan — $(date)"
echo " mode: $([ "$CLEAN" = 1 ] && echo 'SCAN + QUARANTINE' || echo 'REPORT ONLY')"
echo "=============================================="

# ---------------------------------------------------------------- known drops
hdr "1. Known drop points"
for f in \
  "$HOME/.node_modules/.npm-ws-runner.js" \
  "$HOME/.npm-ws-runner.js" \
  "/Applications/Visual Studio Code.app/Contents/Resources/app/out/main.inz.cjs" \
  "/Applications/Visual Studio Code - Insiders.app/Contents/Resources/app/out/main.inz.cjs"
do
  if [ -e "$f" ]; then c_red "  INFECTED (known dropper): $f"; quarantine "$f"
  else echo "  ok: absent — $f"; fi
done

# ------------------------------------------------------------ npm + electron
hdr "2. npm CLI and editor entry points"
NPM_ROOT="$(npm root -g 2>/dev/null)"
for f in \
  "${NPM_ROOT:-/usr/local/lib/node_modules}/npm/lib/cli.js" \
  "${NPM_ROOT:-/usr/local/lib/node_modules}/npm/bin/npm-cli.js" \
  "/Applications/Visual Studio Code.app/Contents/Resources/app/out/main.js" \
  "/Applications/Cursor.app/Contents/Resources/app/out/main.js"
do
  [ -f "$f" ] || continue
  if is_implant "$f"; then c_red "  INFECTED: $f ($(wc -c <"$f" | tr -d ' ') bytes)"; quarantine "$f"
  else echo "  ok: $f"; fi
done

# ------------------------------------------------------------- code signature
hdr "3. Code signatures (catches tampering IOCs miss)"
for app in "/Applications/Visual Studio Code.app" "/Applications/Cursor.app"; do
  [ -d "$app" ] || continue
  if codesign --verify --deep --strict "$app" >/dev/null 2>&1; then
    c_grn "  ok: signature intact — $app"
  else
    c_red "  TAMPERED (signature broken): $app"
    echo "      -> reinstall this app from the vendor. Do not just delete files."
    FOUND=$((FOUND+1))
  fi
done

# ---------------------------------------------------------------- persistence
hdr "4. Persistence (launch agents / daemons)"
for d in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
  [ -d "$d" ] || continue
  for p in "$d"/*.plist; do
    [ -e "$p" ] || continue
    if grep -qEa 'npm-ws-runne[r]|\.in[z]\.|A9-111[0]|eth_getBlockByNumbe[r]|/0x/cl[s]' "$p" 2>/dev/null; then
      c_red "  INFECTED launch item: $p"; quarantine "$p"
    fi
  done
done
echo "  (review anything unfamiliar below by hand)"
ls -1 "$HOME/Library/LaunchAgents" 2>/dev/null | sed 's/^/    user:   /'

# -------------------------------------------------------------- shell configs
hdr "5. Shell startup files"
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile" "$HOME/.zprofile"; do
  [ -f "$rc" ] || continue
  n=$(grep -cE 'npm-ws-runne[r]|node +ini[t]|eth_getBlockByNumbe[r]|/0x/(cl[s]|l[s])' "$rc" 2>/dev/null)
  if [ "${n:-0}" -gt 0 ]; then
    c_red "  SUSPICIOUS lines in $rc:"; grep -nE 'npm-ws-runne[r]|node +ini[t]|eth_getBlockByNumbe[r]|/0x/(cl[s]|l[s])' "$rc" | sed 's/^/      /'
    echo "      -> remove these lines by hand (not auto-edited)"; FOUND=$((FOUND+1))
  else echo "  ok: $rc"; fi
done

# ------------------------------------------------------- vscode autorun tasks
hdr "6. Editor autorun tasks (.vscode/tasks.json with runOn: folderOpen)"
find "$HOME" -maxdepth 6 -name tasks.json -path '*/.vscode/*' 2>/dev/null | while IFS= read -r t; do
  if grep -q 'folderOpen' "$t" 2>/dev/null; then
    c_red "  AUTORUN TASK: $t"
    grep -oE '"(command|args)"[^,}]*' "$t" 2>/dev/null | head -3 | sed 's/^/      /'
    echo "      -> open it and delete the folderOpen task"
  fi
done
echo "  (done)"

# ------------------------------------------------------------ structural scan
hdr "7. Structural scan (this is the thorough one — may take minutes)"
echo "  scanning \$HOME and /Volumes for payload structure ..."
SCAN_ROOTS=("$HOME")
for v in /Volumes/*; do [ -d "$v" ] && [ "$(basename "$v")" != "Macintosh HD" ] && SCAN_ROOTS+=("$v"); done
for ROOT in "${SCAN_ROOTS[@]}"; do
  find "$ROOT" -type f \( -name '*.js' -o -name '*.cjs' -o -name '*.mjs' -o -name '*.ts' \
      -o -name '*.tsx' -o -name '*.jsx' -o -name '*.json' -o -name 'init' -o -name 'service' \
      -o -name '*.orc' \) -size +24k -size -1000k 2>/dev/null |
  while IFS= read -r f; do
    if is_implant "$f"; then
      echo "  INFECTED: $f ($(wc -c <"$f" | tr -d ' ') bytes)"
      echo "$f" >> /tmp/.implant_hits.$$
    fi
  done
done
if [ -s "/tmp/.implant_hits.$$" ]; then
  N=$(wc -l < "/tmp/.implant_hits.$$" | tr -d ' ')
  c_red "  $N infected file(s) found"
  FOUND=$((FOUND+N))
  if [ "$CLEAN" = "1" ]; then
    while IFS= read -r f; do quarantine "$f"; done < "/tmp/.implant_hits.$$"
  else
    c_yel "  -> re-run with --clean to quarantine these"
  fi
else
  c_grn "  clean: no payload structure found"
fi
rm -f "/tmp/.implant_hits.$$"

# ---------------------------------------------------------------------- done
hdr "RESULT"
if [ "$FOUND" = "0" ]; then
  c_grn "  CLEAN — nothing found."
else
  c_red "  $FOUND problem(s) found."
  [ "$CLEAN" = "1" ] && echo "  Quarantined to: $Q" || c_yel "  Re-run with --clean to quarantine them."
fi
echo
echo "  NEXT: after this reports CLEAN, run 2-clean-github.py"
echo "  Do NOT clean GitHub first — an infected Mac re-pushes the payload."

#!/usr/bin/env bash
# Airlock conformance kit — language-neutral static + behavioural checks.
#
#   ./check.sh <target-build-dir> [--redactor '<glob>'] [--adapter '<cmd>']
#
# Layer 1 (always): structural signatures from signatures.json (ripgrep -F, literal).
# Layer 2 (if --adapter): redaction vectors from vectors/redaction.json, fed through an
#          adapter command that reads ONE input string on stdin and writes
#          {"text": "...", "flags": [...]} JSON on stdout.
#
# A HIT is a near-certain violation; a clean run is NECESSARY, NOT SUFFICIENT.
# Architecture/dataflow invariants live in CHECKLIST.md — complete it afterwards.
#
# Deps: ripgrep (rg), jq. Both ubiquitous; the kit copies cleanly into any repo.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIGS="$HERE/signatures.json"
VECTORS="$HERE/vectors/redaction.json"

TARGET="" ; REDACTOR_GLOB="" ; ADAPTER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --redactor) REDACTOR_GLOB="$2"; shift 2 ;;
    --adapter)  ADAPTER="$2"; shift 2 ;;
    -h|--help)  sed -n '2,14p' "$0"; exit 0 ;;
    *)          TARGET="$1"; shift ;;
  esac
done
[ -n "$TARGET" ] || { echo "usage: ./check.sh <target-build-dir> [--redactor '<glob>'] [--adapter '<cmd>']" >&2; exit 2; }
# A missing/empty target would make every rule match nothing and "pass" — a clean run on
# NOTHING. Refuse it: a pass must be evidence about a build, not an artifact of the harness.
[ -d "$TARGET" ] || { echo "error: target '$TARGET' is not a directory — refusing to report a pass on nothing" >&2; exit 2; }
command -v rg >/dev/null || { echo "error: ripgrep (rg) not found" >&2; exit 2; }
command -v jq >/dev/null || { echo "error: jq not found" >&2; exit 2; }

red() { printf '\033[31m%s\033[0m' "$1"; }
ylw() { printf '\033[33m%s\033[0m' "$1"; }
grn() { printf '\033[32m%s\033[0m' "$1"; }

fails=0 ; warns=0

echo "Airlock conformance — target: $TARGET"
echo "── Layer 1: structural signatures ───────────────────────────────"

while read -r rule; do
  id=$(jq -r '.id' <<<"$rule")
  inv=$(jq -r '.invariant' <<<"$rule")
  verdict=$(jq -r '.verdict' <<<"$rule")
  why=$(jq -r '.why' <<<"$rule")
  ic=$(jq -r '.ignore_case // false' <<<"$rule")
  globs=$(jq -r '.scope_glob // ""' <<<"$rule")
  [ "$id" = "no-llm-in-redactor" ] && [ -n "$REDACTOR_GLOB" ] && globs="$REDACTOR_GLOB"

  # Layer 1 keys on RUNNING-build behaviour, so it skips the places where literal matches
  # are near-always false positives: tests/specs (which deliberately name forbidden things to
  # assert they're rejected), generated goldens/snapshots, and prose docs. Excluding them is
  # how the "a hit is near-certain" precision claim stays true.
  args=(--no-heading --line-number --color never -F -g '!node_modules' -g '!.git'
        -g '!*.test.*' -g '!*.spec.*' -g '!*_test.*' -g '!*.golden.*' -g '!*.snap'
        -g '!*.md' -g '!docs')
  [ "$ic" = "true" ] && args+=(-i)
  for g in $globs; do args+=(-g "$g"); done
  while read -r pat; do args+=(-e "$pat"); done < <(jq -r '.forbid[]' <<<"$rule")

  hits=$(rg "${args[@]}" "$TARGET" 2>/dev/null); rc=$?
  # rg: 0 = matched, 1 = no match, >=2 = real error (bad glob, unreadable path). A scan that
  # ERRORED is not a clean pass — surface it as a harness failure, never a green rule.
  if [ "$rc" -ge 2 ]; then
    echo "error: ripgrep failed (exit $rc) scanning '$TARGET' for rule '$id'" >&2; exit 2
  fi
  if [ -z "$hits" ]; then
    printf '  [%s] %s  (%s)\n' "$(grn PASS)" "$id" "$inv"
  else
    n=$(printf '%s\n' "$hits" | wc -l | tr -d ' ')
    if [ "$verdict" = "fail" ]; then
      printf '  [%s] %s  (%s) — %s match(es)\n' "$(red FAIL)" "$id" "$inv" "$n"; fails=$((fails+1))
    else
      printf '  [%s] %s  (%s) — %s match(es)\n' "$(ylw WARN)" "$id" "$inv" "$n"; warns=$((warns+1))
    fi
    printf '         why: %s\n' "$why"
    printf '%s\n' "$hits" | head -3 | sed 's/^/         → /'
  fi
done < <(jq -c '.rules[]' "$SIGS")

# ── Layer 2: redaction vectors ───────────────────────────────────────
if [ -n "$ADAPTER" ]; then
  echo "── Layer 2: redaction vectors (via adapter) ─────────────────────"
  vfail=0 ; vpass=0
  while read -r c; do
    name=$(jq -r '.name' <<<"$c")
    input=$(jq -r '.input' <<<"$c")
    out=$(printf '%s' "$input" | bash -c "$ADAPTER" 2>/dev/null)
    text=$(jq -r '.text // empty' <<<"$out" 2>/dev/null)
    if [ -z "$out" ] || ! jq -e . >/dev/null 2>&1 <<<"$out"; then
      printf '  [%s] %s — adapter produced no/invalid JSON\n' "$(red FAIL)" "$name"; vfail=$((vfail+1)); continue
    fi
    # Inv 5 is "deterministic", not merely "no LLM": same input MUST yield the same output.
    # A second run that differs means redaction depends on time/randomness/unkeyed state.
    out2=$(printf '%s' "$input" | bash -c "$ADAPTER" 2>/dev/null)
    if [ "$out" != "$out2" ]; then
      printf '  [%s] %s — non-deterministic output (Inv 5): redaction must be reproducible\n' "$(red FAIL)" "$name"; vfail=$((vfail+1)); continue
    fi
    problems=""
    while read -r s; do [ -n "$s" ] && grep -qF -- "$s" <<<"$text" && problems+="leaked '$s'; "; done < <(jq -r '.must_strip[]?' <<<"$c")
    while read -r s; do [ -n "$s" ] && ! grep -qF -- "$s" <<<"$text" && problems+="lost '$s'; "; done < <(jq -r '.must_keep[]?' <<<"$c")
    while read -r f; do [ -n "$f" ] && ! jq -e --arg f "$f" '.flags // [] | index($f)' >/dev/null <<<"$out" && problems+="missing flag '$f'; "; done < <(jq -r '.flags[]?' <<<"$c")
    if [ "$(jq -r '.no_flags // false' <<<"$c")" = "true" ] && [ "$(jq -r '.flags // [] | length' <<<"$out")" != "0" ]; then
      problems+="expected no flags; "
    fi
    if [ -z "$problems" ]; then
      printf '  [%s] %s\n' "$(grn PASS)" "$name"; vpass=$((vpass+1))
    else
      printf '  [%s] %s — %s\n' "$(red FAIL)" "$name" "$problems"; vfail=$((vfail+1))
    fi
  done < <(jq -c '.cases[]' "$VECTORS")
  echo "  vectors: $vpass passed, $vfail failed"
  fails=$((fails+vfail))
fi

echo "─────────────────────────────────────────────────────────────────"
echo "Static checks are NECESSARY, NOT SUFFICIENT — a clean run is not a conformance"
echo "certificate. Now complete CHECKLIST.md (Inv 1 principals, Inv 3 raw-not-persisted,"
echo "Inv 7 console scopes, Inv 8 heartbeat) — the parts no neutral static tool can see."
echo "summary: $(red "$fails fail") · $(ylw "$warns warn")"
[ "$fails" -eq 0 ]

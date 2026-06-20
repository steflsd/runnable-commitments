#!/usr/bin/env bash
# Airlock conformance — Layer 4 (deployment) SKETCH.
#
#   ./deployment.sh <infra-dir>
#
# The property that matters most — Airlock and the agent are GENUINELY SEPARATE principals,
# so an injected agent can't reach the source credentials at runtime — is a *deployment*
# fact. Layers 1–3 are blind to it (see CHECKLIST.md "Layer 4"). But when the deployment is
# infrastructure-as-code, one piece becomes mechanizable: no single principal should hold
# BOTH source-credential-read AND handoff-read.
#
# This is a SKETCH for the common AWS/Terraform shape, and a STARTING POINT to adapt to your
# stack (CloudFormation, Pulumi, k8s RBAC, GCP IAM…). It is HEURISTIC and warn-only:
#   - It flags any IAM policy block that co-locates a secret-read action and an object-read
#     action. That is the dangerous SHAPE. The collector legitimately reads creds and may read
#     its own OPERATIONAL STATE (cursor/heartbeat) — but it must NOT read the handoff feed, and
#     the agent must hold no secret-read at all. So a hit means: CONFIRM the object-read is
#     operational-state-only, never the handoff. A clean run is necessary, not sufficient.
#   - It cannot see grants split across separate policy documents attached to one role, nor
#     trust-policy / assume-role wiring. Those stay manual.
#
# Deps: awk, grep (both ubiquitous). No exit-code failure — Layer 4 is adjudicated by a human.
set -uo pipefail

TARGET="${1:-}"
[ -n "$TARGET" ] || { echo "usage: ./deployment.sh <infra-dir>" >&2; exit 2; }
[ -d "$TARGET" ] || { echo "error: $TARGET is not a directory" >&2; exit 2; }

ylw() { printf '\033[33m%s\033[0m' "$1"; }
grn() { printf '\033[32m%s\033[0m' "$1"; }

# Action families. SECRET = read a source credential; OBJECT = read the handoff/snapshots.
# NOTE kms:Decrypt is deliberately NOT a secret action: every reader of encrypted snapshots
# needs it, so including it would false-positive on the agent — the one principal that must
# stay clean. Keep this list to grants that actually read a source credential.
SECRET_RE='ssm:GetParameter|secretsmanager:GetSecretValue|secretsmanager:GetSecret'
OBJECT_RE='s3:GetObject'

echo "Airlock conformance — Layer 4 (deployment, sketch) — infra: $TARGET"
echo "── IAM blocks holding source-credential-read AND object-read ─────"

# Walk every *.tf and split into top-level `data \"aws_iam_policy_document\"` /
# `resource \"aws_iam_role_policy\"|\"aws_iam_policy\"` blocks by brace depth, flagging any
# single block that mentions both action families.
hits=$(
  find "$TARGET" -type f -name '*.tf' 2>/dev/null | while read -r f; do
    awk -v FNAME="$f" -v SR="$SECRET_RE" -v OR="$OBJECT_RE" '
      function reset(){ inblk=0; depth=0; sec=0; obj=0; name="" }
      BEGIN{ reset() }
      {
        if (!inblk && $0 ~ /(data|resource)[ \t]+"aws_iam_(policy_document|role_policy|policy)"/) {
          inblk=1; depth=0; sec=0; obj=0
          name=$0; sub(/[^"]*"[^"]*"[ \t]+"/, "", name); sub(/".*/, "", name)
        }
        if (inblk) {
          o=gsub(/{/,"{"); c=gsub(/}/,"}"); depth += o - c
          if ($0 ~ SR) sec=1
          if ($0 ~ OR) obj=1
          if (depth <= 0 && (o + c) > 0) {
            if (sec && obj) printf "%s\t%s\n", FNAME, (name==""?"(unnamed)":name)
            reset()
          }
        }
      }
    ' "$f"
  done
)

if [ -z "$hits" ]; then
  printf '  [%s] no co-grant blocks found (necessary, not sufficient — grants may be\n' "$(grn PASS)"
  printf '         split across policies, or the wiring may be outside IaC). Do the checklist.\n'
else
  while IFS=$'\t' read -r file blk; do
    [ -n "$file" ] || continue
    printf '  [%s] %s :: %s — holds source-credential-read AND object-read.\n' "$(ylw CONFIRM)" "$file" "$blk"
    printf '         Confirm the object-read is OPERATIONAL STATE ONLY (its own cursor/heartbeat).\n'
    printf '         If this principal can read the HANDOFF feed, that is the co-grant to REJECT —\n'
    printf '         even for the collector. The agent must hold no source-read at all.\n'
  done <<<"$hits"
fi

echo "─────────────────────────────────────────────────────────────────"
echo "Layer 4 is human-adjudicated: for each CONFIRM, verify the object-read is operational"
echo "state, not the handoff feed; and that the AGENT principal has NO source-read grant at all"
echo "(CHECKLIST.md → Layer 4)."

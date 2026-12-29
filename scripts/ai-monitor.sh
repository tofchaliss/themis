#!/usr/bin/env bash
# ai-monitor.sh — how the AI is doing: speed, failures, declines, cost, and how often a person
# accepts what it proposed, per prompt version. Read-only.
#
# It reads two databases and joins them here, because they are apart on purpose: what the AI did
# (`intelligence`, the invocation log) and what a person decided (`governance`, the proposals).
# The join is the Finding, the stance and the time: Governance records a proposal within seconds
# of the answer. Governance's session holds the AI rows in a TEMP table; nothing is stored.
#
# Usage:
#   PGBASE="postgres://themis:PASSWORD@localhost:5432" ./scripts/ai-monitor.sh [DAYS]
#     DAYS: how far back to look (default 7)
# Limits, each a setting:
#   AI_MAX_P95_SECONDS=30      slowest acceptable time for 95 of 100 recommendations
#   AI_MAX_ERROR_PERCENT=2     share of calls that may fail
# Exit: 0 all good · 1 at least one warning · 2 the report could not be made.
set -uo pipefail

DAYS="${1:-7}"
MAX_P95="${AI_MAX_P95_SECONDS:-30}"
MAX_ERR="${AI_MAX_ERROR_PERCENT:-2}"
INTELLIGENCE="${THEMIS_INTELLIGENCE_URL:-http://localhost:8086}"

die() { echo "ai-monitor: $1" >&2; exit 2; }
for n in "$DAYS" "$MAX_P95" "$MAX_ERR"; do
  case "$n" in ''|*[!0-9]*) die "\"$n\" is not a whole number" ;; esac
done
for tool in psql curl; do command -v "$tool" >/dev/null || die "$tool is required"; done
[ -n "${PGBASE:-}" ] || die "set PGBASE, e.g. PGBASE=\"postgres://themis:\$PW@localhost:5432\""

WORK="$(mktemp -d -t ai-monitor.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
sql() { psql "$PGBASE/$1?sslmode=disable" -X -q -v ON_ERROR_STOP=1 "${@:2}"; }

WARNINGS=0
hdr()  { printf '\n\033[1m%s\033[0m\n' "$1"; }
warn() { WARNINGS=$((WARNINGS + 1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; }

[ "$(sql intelligence -Atc "SELECT count(*) FROM information_schema.columns
     WHERE table_name = 'invocation_log' AND column_name = 'prompt_cut'")" = 1 ] ||
  die "the AI database has no monitoring columns yet (or cannot be read): restart the updated Intelligence node with THEMIS_INTELLIGENCE_MIGRATE=1"

SINCE="now() - interval '$DAYS days'"
FAILED="reason IN ('provider_error', 'schema_invalid')"

printf '\n\033[1mTHEMIS — AI monitor\033[0m  %s   (last %s days)\n' "$(date '+%Y-%m-%d %H:%M')" "$DAYS"

hdr "Speed, failures and cost, per prompt version"
# A guard or a missing subject answers in no time without asking a model, so it is left out of
# the speed. A call the model never answered stays in: it is the slowest of all.
sql intelligence -c "
  SELECT capability, left(prompt_version, 8) AS prompt, model, count(*) AS calls,
         count(*) FILTER (WHERE reason = 'ok') AS answered,
         count(*) FILTER (WHERE reason IN ('insufficient', 'no_subject')) AS declined,
         count(*) FILTER (WHERE $FAILED) AS failed,
         count(*) FILTER (WHERE prompt_cut) AS cut,
         round((percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) FILTER (WHERE model <> '' OR $FAILED) / 1000)::numeric, 1) AS typical_s,
         round((percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) FILTER (WHERE model <> '' OR $FAILED) / 1000)::numeric, 1) AS p95_s,
         round(avg(tokens) FILTER (WHERE tokens > 0)) AS avg_tokens
  FROM invocation_log WHERE occurred_at > $SINCE
  GROUP BY 1, 2, 3 ORDER BY 1, count(*) DESC" || die "the invocation log could not be read"

hdr "What you decided on the AI's proposals, per prompt version"
sql intelligence -c "\\copy (SELECT subject_id, stance, left(prompt_version, 8), confidence, occurred_at
  FROM invocation_log WHERE subject_id <> '' AND stance <> '' AND reason = 'ok') TO '$WORK/ai.csv' CSV" ||
  die "the invocation log could not be read"
sql governance > "$WORK/decisions" <<SQL || die "the proposals could not be read"
CREATE TEMP TABLE ai (finding_id text, stance text, prompt text, confidence float8, at timestamptz);
\\copy ai FROM '$WORK/ai.csv' CSV
SELECT coalesce(a.prompt, '(not measured)') AS prompt, count(*) AS proposed,
       count(*) FILTER (WHERE p.status = 'accepted') AS accepted,
       count(*) FILTER (WHERE p.status = 'rejected') AS rejected,
       count(*) FILTER (WHERE p.status = 'proposed') AS waiting,
       round(100.0 * count(*) FILTER (WHERE p.status = 'accepted')
             / nullif(count(*) FILTER (WHERE p.status IN ('accepted', 'rejected')), 0)) AS "accepted_%",
       round(avg(a.confidence) FILTER (WHERE p.status = 'accepted')::numeric, 2) AS confidence_accepted,
       round(avg(a.confidence) FILTER (WHERE p.status = 'rejected')::numeric, 2) AS confidence_rejected
FROM finding_proposals p
LEFT JOIN LATERAL (
  SELECT * FROM ai WHERE ai.finding_id = p.finding_id AND ai.stance = p.stance
    AND ai.at BETWEEN p.raised_at - interval '1 minute' AND p.raised_at + interval '10 seconds'
  ORDER BY ai.at DESC LIMIT 1) a ON true
WHERE p.proposer_kind = 'ai' AND p.raised_at > $SINCE
GROUP BY 1 ORDER BY 2 DESC;
SQL
cat "$WORK/decisions"
echo "  (not measured) = proposed before monitoring was switched on, or not by the Ask the AI button"

hdr "Warnings"
READY="$(curl -s --max-time 5 "$INTELLIGENCE/readyz" || true)"
case "$READY" in
  *'"ready"'*) ok "the AI service is ready" ;;
  *)           warn "the AI service is not ready: ${READY:-no answer from $INTELLIGENCE}" ;;
esac

ROW="$(sql intelligence -AtF ' ' -c "
  SELECT count(*), count(*) FILTER (WHERE $FAILED), count(*) FILTER (WHERE prompt_cut),
         count(*) FILTER (WHERE reason = 'budget_exhausted'),
         coalesce(ceil(percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms)
           FILTER (WHERE capability = 'recommend_position' AND (model <> '' OR $FAILED)) / 1000), -1)
  FROM invocation_log WHERE occurred_at > $SINCE")" || die "the invocation log could not be read"
read -r CALLS ERRORS CUTS BUDGET P95 <<<"$ROW"

if [ "$CALLS" = 0 ]; then
  ok "no AI calls in this period, so there is nothing else to check"
else
  if [ "$CUTS" -gt 0 ]; then
    warn "$CUTS question(s) were cut by the model server; those answers were refused. Give the model a larger context (num_ctx)"
  else
    ok "no question was cut"
  fi
  if [ $((ERRORS * 100)) -gt $((CALLS * MAX_ERR)) ]; then
    warn "$ERRORS of $CALLS calls failed (limit $MAX_ERR%); the reasons:"
    sql intelligence -Atc "SELECT '      ' || count(*) || ' x ' || reason || CASE WHEN prompt_cut THEN ' (question cut)' ELSE '' END
      FROM invocation_log WHERE occurred_at > $SINCE AND $FAILED GROUP BY reason, prompt_cut ORDER BY count(*) DESC"
  else
    ok "$ERRORS of $CALLS calls failed (limit $MAX_ERR%)"
  fi
  if [ "$P95" = -1 ]; then
    ok "no timed recommendation yet"
  elif [ "$P95" -gt "$MAX_P95" ]; then
    warn "recommendations are slow: 95 of 100 finish within $P95 s (limit $MAX_P95 s)"
  else
    ok "95 of 100 recommendations finish within $P95 s (limit $MAX_P95 s)"
  fi
  if [ "$BUDGET" -gt 0 ]; then warn "$BUDGET call(s) were refused because the token budget was used up"; fi
fi

echo
[ "$WARNINGS" = 0 ]

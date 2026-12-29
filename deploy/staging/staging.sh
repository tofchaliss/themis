#!/usr/bin/env bash
# staging.sh — build the Themis image and run a staging copy beside the live nodes.
#
# Usage (as root, from the repo root on the VM):
#   sudo ./deploy/staging/staging.sh build [commit|branch]  build an image from one commit (default: HEAD)
#   sudo ./deploy/staging/staging.sh up [image]             start staging on that image (default: last built)
#   sudo ./deploy/staging/staging.sh smoke                  upload a sample SBOM, wait for its finding, ask the AI
#   sudo ./deploy/staging/staging.sh eval [args]            copy the golden set from live, run the AI evaluation
#   sudo ./deploy/staging/staging.sh status                 what runs, from which commit
#   sudo ./deploy/staging/staging.sh down                   stop staging; its data stays
#
# It never writes to live. From live it only READS the model settings in /etc/themis and, for `eval`,
# the golden set. See compose.yaml for how staging is kept apart.
#
# Settings live in /etc/themis-staging (root only). To try another model or response format in
# staging, put the line in /etc/themis-staging/override.env and run `up` again.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LIVE_ENV="${THEMIS_ENV_DIR:-/etc/themis}"
export STAGING_ENV="${THEMIS_STAGING_ENV_DIR:-/etc/themis-staging}"
NODES="registry evidence knowledge governance communication intelligence dashboard"

die() { echo "staging: $*" >&2; exit 1; }
usage() { sed -n '5,10p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
image_id() { docker image inspect --format '{{.Id}}' "$1" 2> /dev/null; }
revision() { docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1"; }
compose() { docker compose -f "$HERE/compose.yaml" "$@"; }

# setting <file> <NAME>: the last value given for NAME, without surrounding quotes; empty if none.
setting() {
  local v
  v="$(sed -n "s/^$2=//p" "$1" 2> /dev/null | tail -1)"
  v="${v#[\"\']}"; printf '%s' "${v%[\"\']}"
}
# effective <NAME>: what the staging node really uses; override.env wins over model.env.
effective() {
  local v; v="$(setting "$STAGING_ENV/override.env" "$1")"
  if [ -n "$v" ]; then printf '%s' "$v"; else setting "$STAGING_ENV/model.env" "$1"; fi
}

load_image() { # the image staging was started on, for every command after `up`
  [ -f "$STAGING_ENV/image" ] || die "staging was never started; run: up"
  THEMIS_IMAGE="$(cat "$STAGING_ENV/image")"; export THEMIS_IMAGE
}

do_build() {
  local sha ctx tag
  sha="$(git -C "$REPO" rev-parse --verify --quiet "${1:-HEAD}^{commit}")" ||
    die "no commit or branch '${1:-HEAD}' here (for a branch on GitHub: git fetch, then origin/<branch>)"
  # A clean copy of exactly that commit: local edits and leftover files cannot get into an image,
  # and the live checkout is not touched.
  ctx="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: ctx is local
  trap "rm -rf '$ctx'" EXIT
  git clone --quiet --local --no-checkout "$REPO" "$ctx/src"
  git -C "$ctx/src" -c advice.detachedHead=false checkout --quiet "$sha"
  [ -f "$ctx/src/Dockerfile" ] || die "commit ${sha:0:12} is older than the Dockerfile and cannot be built as an image"
  tag="themis:${sha:0:12}"
  docker build --build-arg "REVISION=$sha" -t "$tag" "$ctx/src"
  mkdir -p "$STAGING_ENV"; chmod 700 "$STAGING_ENV"
  echo "$tag" > "$STAGING_ENV/last-built"
  echo "built $tag  $(image_id "$tag")"
}

write_file() { (umask 077; cat > "$STAGING_ENV/$1.new"; mv "$STAGING_ENV/$1.new" "$STAGING_ENV/$1"); }

# First start only: a database password. Keys are minted once the database runs.
write_secrets() {
  local pw base n db
  if [ -f "$STAGING_ENV/postgres.env" ]; then return; fi
  if docker volume inspect themis-staging_pgdata > /dev/null 2>&1; then
    die "staging data exists but its password file $STAGING_ENV/postgres.env is gone. To start over: docker volume rm themis-staging_pgdata"
  fi
  pw="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
  base="postgres://themis:$pw@postgres:5432"
  for n in $NODES; do
    db="$n"; if [ "$n" = registry ]; then db=evidence; fi
    {
      if [ "$n" != dashboard ]; then echo "THEMIS_DATABASE_DSN=$base/$db?sslmode=disable"; fi
      if [ "$n" != dashboard ] && [ "$n" != registry ]; then echo "THEMIS_BUS_DATABASE_DSN=$base/bus?sslmode=disable"; fi
      echo "THEMIS_AUTH_DATABASE_DSN=$base/auth?sslmode=disable"
    } | write_file "$n.env"
  done
  # Written last: this file marks the set as complete.
  printf 'POSTGRES_USER=themis\nPOSTGRES_PASSWORD=%s\n' "$pw" | write_file postgres.env
}

# Every `up` takes the model settings from live again, so staging tests what production uses.
write_model() {
  local live="$LIVE_ENV/intelligence.env" name v url hostport
  [ -f "$live" ] || die "$live not found: staging copies the live model settings from it"
  (umask 077; touch "$STAGING_ENV/override.env")
  for name in THEMIS_OLLAMA_URL THEMIS_INTELLIGENCE_MODEL THEMIS_INTELLIGENCE_MODEL_ESCALATION \
    THEMIS_INTELLIGENCE_MODEL_ECONOMY THEMIS_INTELLIGENCE_EMBED_MODEL THEMIS_INTELLIGENCE_PROVIDER \
    THEMIS_LLM_API_KEY THEMIS_LLM_RESPONSE_FORMAT THEMIS_LLM_TIMEOUT THEMIS_INTELLIGENCE_TIMEOUT; do
    if [ "$name" = THEMIS_INTELLIGENCE_TIMEOUT ]; then v="$(setting "$LIVE_ENV/governance.env" "$name")"; else v="$(setting "$live" "$name")"; fi
    case "$v" in *\'*) die "$name in $LIVE_ENV contains a single quote, which staging cannot copy" ;; esac
    if [ -n "$v" ]; then echo "$name='$v'"; fi
  done | write_file model.env

  url="$(effective THEMIS_OLLAMA_URL)"; url="${url:-http://localhost:11434}"; url="${url%/}"
  PROFILES=()
  # `localhost` inside a container is the container. Send it through the bridge in compose.yaml.
  if [[ "$url" =~ ^http://(localhost|127\.0\.0\.1)(:([0-9]+))?(/.*)?$ ]]; then
    hostport="127.0.0.1:${BASH_REMATCH[3]:-80}"
    url="http://model:11434${BASH_REMATCH[4]:-}"
    export MODEL_HOSTPORT="$hostport"
    PROFILES=(--profile local-model)
  fi
  MODEL_URL="$url"; export MODEL_URL
}

mint_keys() {
  local n scope key out
  # Smallest scope each node needs, as on live (INSTALLATION.md, step 4a-bis).
  for n in knowledge:read governance:admin communication:read intelligence:read dashboard:admin operator:admin; do
    scope="${n#*:}"; n="${n%:*}"
    if [ -f "$STAGING_ENV/$n.env" ] && grep -q '^THEMIS_API_KEY=' "$STAGING_ENV/$n.env"; then continue; fi
    out="$(compose run --rm authadmin create-key --name "staging-$n" --scopes "$scope" < /dev/null)" || die "could not create the key for $n"
    key="$(grep -oE 'thm_[A-Za-z0-9_-]+' <<< "$out" | tail -1)"
    [ -n "$key" ] || die "no key in the answer for $n"
    { if [ -f "$STAGING_ENV/$n.env" ]; then cat "$STAGING_ENV/$n.env"; fi; echo "THEMIS_API_KEY=$key"; } | write_file "$n.env"
  done
}

wait_ready() { # <node:port>...
  local pair i
  for pair in "$@"; do
    for ((i = 0; ; i++)); do
      if curl -sf --max-time 3 "http://127.0.0.1:${pair#*:}/readyz" 2> /dev/null | grep -q '"ready"'; then echo "  ready: ${pair%:*}"; break; fi
      if [ "$i" -ge 60 ]; then
        compose logs --tail 15 "${pair%:*}" >&2
        die "${pair%:*} did not become ready in a minute; its last log lines are above"
      fi
      sleep 1
    done
  done
}

do_up() {
  local tag="${1:-}"
  if [ -z "$tag" ]; then tag="$(cat "$STAGING_ENV/last-built" 2> /dev/null)" || die "no image yet; run: build"; fi
  # The ID, not the tag: a tag can be moved to another image, an ID cannot.
  THEMIS_IMAGE="$(image_id "$tag")" || die "no image '$tag' on this machine"
  export THEMIS_IMAGE
  mkdir -p "$STAGING_ENV"; chmod 700 "$STAGING_ENV"
  write_secrets
  write_model
  echo "$THEMIS_IMAGE" | write_file image
  echo "starting staging on $tag, commit $(revision "$THEMIS_IMAGE" | cut -c1-12)"
  compose up -d --wait postgres
  mint_keys
  # Evidence creates the shared event log; the readers of that log start after it.
  compose up -d registry evidence
  wait_ready registry:18082 evidence:18081
  compose "${PROFILES[@]}" up -d
  wait_ready knowledge:18085 governance:18083 communication:18084 intelligence:18086 dashboard:18090
  echo "staging is up. Open it from your computer:"
  echo "  ssh -N -L 18090:127.0.0.1:18090 <user>@<vm-host>    then http://localhost:18090"
}

do_status() {
  load_image
  echo "image:  $THEMIS_IMAGE"
  echo "commit: $(revision "$THEMIS_IMAGE")"
  echo "model:  $(effective THEMIS_INTELLIGENCE_MODEL)"
  compose --profile local-model ps --all --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
}

api() { curl -sS --fail-with-body -H "X-API-Key: $THEMIS_API_KEY" "$@"; }

do_smoke() {
  local id out rel finding="" i tmp reason
  load_image
  command -v jq > /dev/null || die "jq is required"
  THEMIS_API_KEY="$(setting "$STAGING_ENV/operator.env" THEMIS_API_KEY)"; export THEMIS_API_KEY
  id="$(date +%Y%m%d%H%M%S)"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  # The time in the document makes every run new content; Evidence refuses identical bytes twice.
  printf '{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"component":{"type":"application","name":"smoke-%s","version":"1.0.0"}},"components":[{"type":"library","name":"log4j-core","group":"org.apache.logging.log4j","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}' "$id" > "$tmp/sbom.json"
  echo "1. uploading an SBOM with log4j-core 2.14.1"
  out="$("$REPO/scripts/gf-upload-sbom.sh" -f "$tmp/sbom.json" -p "smoke-$id" -j smoke -v 1.0.0 -R http://127.0.0.1:18082 -E http://127.0.0.1:18081)" || die "upload failed: $out"
  rel="$(grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' <<< "$out" | tail -1)"
  echo "2. waiting for its findings (release $rel)"
  for ((i = 0; i < 90; i++)); do
    finding="$(api "http://127.0.0.1:18083/api/v1/releases/$rel/posture" 2> /dev/null | jq -r '[.. | objects | select(.cve? == "CVE-2021-44228")][0] | (.finding_id // .id) // empty' 2> /dev/null || true)"
    if [ -n "$finding" ]; then break; fi
    sleep 2
  done
  [ -n "$finding" ] || die "no Log4Shell finding after 3 minutes. Look at: docker logs themis-staging-knowledge-1"
  echo "   CVE-2021-44228 found, finding $finding"
  echo "3. asking the AI (this uses the model server that live uses)"
  api -X POST -D "$tmp/head" -o "$tmp/body" "http://127.0.0.1:18083/api/v1/findings/$finding/recommend" || die "the AI request failed: $(cat "$tmp/body")"
  reason="$(tr -d '\r' < "$tmp/head" | sed -n 's/^[Xx]-[Tt]hemis-[Aa][Ii]-[Rr]eason: //p')"
  [ -s "$tmp/body" ] || die "the pipeline works, but the AI gave no answer: ${reason:-no reason stated}"
  echo "   the AI answered; its suggestion waits on the finding for a person"
  echo "smoke test passed"
}

do_eval() {
  load_image; write_model
  local n model
  # Read-only on live: the golden set is the one thing staging needs from it.
  { echo "BEGIN; TRUNCATE golden_entries;"
    (cd / && runuser -u postgres -- pg_dump --data-only --table=golden_entries intelligence)
    echo "COMMIT;"
  } | compose exec -T postgres psql -XAtq -v ON_ERROR_STOP=1 -U themis -d intelligence > /dev/null || die "could not copy the golden set from live"
  n="$(compose exec -T postgres psql -XAtq -U themis -d intelligence -c 'SELECT count(*) FROM golden_entries' < /dev/null)"
  model="$(effective THEMIS_INTELLIGENCE_MODEL)"
  echo "golden set: $n cases from live; model: $model; commit $(revision "$THEMIS_IMAGE" | cut -c1-12)"
  compose "${PROFILES[@]}" run --rm -e "THEMIS_LLM_URL=$MODEL_URL" -e "THEMIS_LLM_MODEL=$model" \
    -e "THEMIS_EVAL_FINGERPRINT=$(revision "$THEMIS_IMAGE")" eval run "$@"
}

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
for t in docker curl git; do command -v "$t" > /dev/null || die "$t is required"; done
docker compose version > /dev/null 2>&1 || die "docker compose is required (Ubuntu: apt-get install docker.io docker-compose-v2 docker-buildx)"
cmd="${1:-}"; shift || true
case "$cmd" in
  build) do_build "$@" ;;
  up) do_up "$@" ;;
  smoke) do_smoke ;;
  eval) do_eval "$@" ;;
  status) do_status ;;
  down) load_image; compose --profile local-model down; echo "staging stopped; its data is kept" ;;
  *) usage ;;
esac

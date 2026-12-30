#!/usr/bin/env bash
# backup.sh — back up the Themis databases, prove the backup restores, and restore it.
#
# Usage (as root, on the machine that runs PostgreSQL and the themis@ units):
#   sudo ./scripts/backup.sh backup            stop the nodes, dump, start them again
#   sudo ./scripts/backup.sh check   <folder>  restore into throwaway databases, compare, time it
#   sudo ./scripts/backup.sh restore <folder>  dry run: say what a real restore would do
#   sudo ./scripts/backup.sh restore <folder> --apply
#
# WHY THE NODES STOP DURING A BACKUP. Themis is seven databases, and an event lives in two of them:
# the sender's outbox and the shared `bus` log, whose read position is also in `bus`. pg_dump is
# consistent inside ONE database only. Dump `bus` first and an event sent a second later is marked
# sent but is in no log; dump it last and a reader's position is ahead of the data it wrote. Either
# way the restored estate silently misses an event. With the nodes stopped, all seven agree.
#
# WHAT IS NEVER LOST. `restore --apply` does not drop anything: the current databases are renamed
# to <name>_before_<time>, and it refuses while a node is running. `check` creates only databases
# named themis_check_* and removes only those.
#
# The folder is readable by root only: it holds the env files of /etc/themis, with passwords and
# keys. Copy it to another machine; a backup on the same disk does not survive that disk.
set -euo pipefail

DBS="evidence knowledge governance communication bus auth intelligence"
ROOT_DIR="${THEMIS_BACKUP_DIR:-/var/backups/themis}" # where backup folders go
ENV_DIR="${THEMIS_ENV_DIR:-/etc/themis}"             # the env files saved with the data
OWNER="${THEMIS_DB_OWNER:-themis}"                   # role that owns restored databases
CHECK_PREFIX="themis_check_"
JOBS=3 # databases dumped or restored at once

die() { echo "backup: $*" >&2; exit 1; }
usage() { sed -n '4,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
pg() { runuser -u postgres -- "$@"; }
sql() { (cd / && pg psql -XAtq -v ON_ERROR_STOP=1 -d "$1" -c "$2"); }
exists() { [ "$(sql postgres "SELECT count(*) FROM pg_database WHERE datname = '$1'")" = 1 ]; }
running_units() { systemctl list-units --plain --no-legend --state=active,activating 'themis@*' | awk '{print $1}'; }

# One "table|rows" line per table: exact counts, so a restore is compared with the data itself.
counts() {
  local q
  q="$(sql "$1" "SELECT string_agg(format('SELECT %L, count(*) FROM %I.%I', schemaname||'.'||tablename, schemaname, tablename), ' UNION ALL ')
                 FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')")" || return 1
  if [ -n "$q" ]; then sql "$1" "$q" | LC_ALL=C sort; fi
}

dump_one() {
  # Explicit returns: `each` runs in a condition, where bash switches `set -e` off, and a failed
  # dump would otherwise be written down as a good backup.
  (cd / && pg pg_dump -Fc -d "$2") > "$1/$2.dump" || return 1
  counts "$2" > "$1/$2.counts" || return 1
}

# load_one <folder> <db> <target>: the target must exist and be empty.
load_one() {
  (cd / && pg pg_restore --exit-on-error --no-owner --role="$OWNER" -d "$3") < "$1/$2.dump" || return 1
  sql "$3" "ANALYZE" || return 1
  diff <(counts "$3") "$1/$2.counts" > /dev/null || { echo "backup: $2: restored row counts differ from the backup" >&2; return 1; }
}

# each <function> <args with {} for the database>: run for every database, JOBS at a time.
each() {
  local fn="$1" db failed=0 n=0; shift
  for db in $PRESENT; do
    "$fn" "${@//\{\}/$db}" & n=$((n + 1))
    if [ "$n" -ge "$JOBS" ]; then wait -n || failed=1; n=$((n - 1)); fi
  done
  while [ "$n" -gt 0 ]; do wait -n || failed=1; n=$((n - 1)); done
  return "$failed"
}

need_space() { # <folder on the target disk> <bytes>
  local free; free="$(df -PB1 "$1" | awk 'NR==2{print $4}')"
  [ "$free" -gt "$2" ] || die "not enough disk under $1: need $(numfmt --to=iec "$2"), free $(numfmt --to=iec "$free")"
}

open_backup() { # sets SRC and PRESENT, after checking every file against its checksum
  [ -n "${1:-}" ] || usage
  SRC="$(cd "$1" 2>/dev/null && pwd)" || die "no such folder: $1"
  [ -f "$SRC/SHA256SUMS" ] || die "$SRC is not a complete backup (no SHA256SUMS)"
  (cd "$SRC" && sha256sum --quiet -c SHA256SUMS) || die "a file in $SRC changed since the backup"
  PRESENT="$(cat "$SRC/databases")"
}

STOPPED=""
start_again() {
  if [ -n "$STOPPED" ]; then
    # shellcheck disable=SC2086 # a list of unit names
    systemctl start $STOPPED && echo "nodes started again after $((SECONDS - DOWN_AT)) s"
    STOPPED=""
  fi
}

do_backup() {
  local db size=0 dest tmp
  PRESENT=""
  for db in $DBS; do
    if exists "$db"; then
      PRESENT="$PRESENT $db"; size=$((size + $(sql postgres "SELECT pg_database_size('$db')")))
    else echo "note: no database '$db' here, skipped"; fi
  done
  [ -n "$PRESENT" ] || die "no Themis database found"
  umask 077
  mkdir -p "$ROOT_DIR"; need_space "$ROOT_DIR" "$size"
  dest="$ROOT_DIR/$(date +%Y%m%d-%H%M%S)"; tmp="$dest.partial"
  mkdir "$tmp"

  trap start_again EXIT
  STOPPED="$(running_units | tr '\n' ' ')"; DOWN_AT=$SECONDS
  if [ -n "$STOPPED" ]; then
    echo "stopping: $STOPPED"
    # shellcheck disable=SC2086
    systemctl stop $STOPPED
  fi
  each dump_one "$tmp" "{}" || die "a dump failed; $tmp is incomplete"
  start_again

  echo "$PRESENT" | xargs > "$tmp/databases"
  if [ -d "$ENV_DIR" ]; then tar -C "$ENV_DIR" -czf "$tmp/env.tar.gz" .; fi
  (cd "$tmp" && sha256sum -- * > SHA256SUMS)
  mv "$tmp" "$dest"
  echo "backup written: $dest ($(du -sh "$dest" | cut -f1))"
  echo "prove it restores: sudo ./scripts/backup.sh check $dest"
}

drop_checks() {
  local db
  for db in $PRESENT; do sql postgres "DROP DATABASE IF EXISTS ${CHECK_PREFIX}$db"; done
}

do_check() {
  local db t0 data
  open_backup "${1:-}"
  for db in $PRESENT; do
    if exists "$CHECK_PREFIX$db"; then die "$CHECK_PREFIX$db already exists: another check is running, or one was killed; drop it first"; fi
  done
  # A restored database is larger than its compressed dump; 10 times is a safe upper guess.
  data="$(sql postgres 'SHOW data_directory')"
  need_space "$data" "$(($(cat "$SRC"/*.dump | wc -c) * 10))"
  t0=$SECONDS
  trap drop_checks EXIT
  for db in $PRESENT; do sql postgres "CREATE DATABASE $CHECK_PREFIX$db OWNER $OWNER"; done
  each load_one "$SRC" "{}" "$CHECK_PREFIX{}" || die "CHECK FAILED: this backup does not restore cleanly"
  echo "check passed: $(wc -w <<< "$PRESENT") databases, $(cat "$SRC"/*.counts | wc -l) tables, every row count matches, restored in $((SECONDS - t0)) s"
}

do_restore() {
  local db stamp t0
  open_backup "${1:-}"
  stamp="$(date +%Y%m%d_%H%M%S)"
  if [ "${2:-}" != "--apply" ]; then
    [ -z "${2:-}" ] || usage
    echo "dry run. With --apply, this would:"
    for db in $PRESENT; do
      if exists "$db"; then echo "  rename $db to ${db}_before_$stamp, then restore $db"; else echo "  create and restore $db"; fi
    done
    return
  fi
  [ -z "$(running_units)" ] || die "nodes are running. Stop them first: sudo systemctl stop 'themis@*'"
  t0=$SECONDS
  # Restore beside the current data first: a bad dump must fail before anything is renamed.
  for db in $PRESENT; do
    if exists "themis_new_$db"; then die "themis_new_$db already exists from an earlier failed restore; drop it first"; fi
  done
  for db in $PRESENT; do sql postgres "CREATE DATABASE themis_new_$db OWNER $OWNER"; done
  each load_one "$SRC" "{}" "themis_new_{}" || die "restore failed; the current databases are untouched (drop themis_new_* before trying again)"
  for db in $PRESENT; do
    if exists "$db"; then sql postgres "ALTER DATABASE $db RENAME TO ${db}_before_$stamp"; fi
    sql postgres "ALTER DATABASE themis_new_$db RENAME TO $db"
  done
  echo "restored in $((SECONDS - t0)) s. The previous data is kept as *_before_$stamp."
  echo "env files are NOT put back; they are in $SRC/env.tar.gz"
  echo "start the nodes: sudo systemctl start 'themis@*'  (list the ones you use)"
}

[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
for t in psql pg_dump pg_restore runuser systemctl sha256sum; do command -v "$t" > /dev/null || die "$t is required"; done
case "${1:-}" in
  backup) do_backup ;;
  check) do_check "${2:-}" ;;
  restore) do_restore "${2:-}" "${3:-}" ;;
  *) usage ;;
esac

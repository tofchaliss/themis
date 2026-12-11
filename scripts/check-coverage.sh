#!/usr/bin/env bash
set -euo pipefail

module="github.com/themis-project/themis"

declare -a domain_pkgs=(
	kernel/value
	kernel/id
	kernel/event
	registry/domain
	registry/app
	knowledge/domain
	knowledge/app
	governance/domain
	governance/app
	communication/domain
	communication/app
	intelligence/domain
	intelligence/app
	evidence/domain
	evidence/app
	evidence/adapters/parser
	evidence/adapters/trust
	evidence/adapters/subjectref
	domain
	usecase/ingestion
	usecase/correlation
	usecase/enrichment
	usecase/triage
	usecase/vexgen
	usecase/watch
	adapter/parser
	adapter/trust
	adapter/notify
)
declare -a infra_pkgs=(
	evidence/adapters/http
	evidence/adapters/store
	evidence/adapters/report
	knowledge/adapters/feed
	knowledge/adapters/store
	knowledge/adapters/evidence
	knowledge/adapters/registry
	knowledge/adapters/governance
	knowledge/adapters/inbound
	knowledge/adapters/vex
	knowledge/adapters/http
	governance/adapters/store
	governance/adapters/harness
	governance/adapters/http
	governance/adapters/inbound
	governance/adapters/intelligence
	governance/adapters/registry
	governance/adapters/knowledge
	governance/adapters/evidence
	communication/adapters/serializer
	communication/adapters/store
	communication/adapters/governance
	communication/adapters/knowledge
	communication/adapters/registry
	communication/adapters/inbound
	communication/adapters/http
	communication/adapters/delivery
	intelligence/adapters/provider
	intelligence/adapters/embed
	intelligence/adapters/engine
	intelligence/adapters/index
	intelligence/adapters/inbound
	intelligence/adapters/readapi
	intelligence/adapters/admission
	intelligence/adapters/store
	intelligence/adapters/http
	platform/eventbus
	platform/observability
	platform/auth
	platform/health
	dashboard/proxy
	dashboard/session
	dashboard/userstore
	registry/adapters/store
	registry/adapters/http
	adapter/osv
	adapter/store
	adapter/api
	adapter/epsskev
	adapter/exploitdb
	adapter/redhat
	adapter/assetgraph
	adapter/vexfeed
	infrastructure/db
	infrastructure/queue
	infrastructure/http
	infrastructure/config
	infrastructure/metrics
	infrastructure/cli
)

failed=0

threshold_for() {
	local pkg_path="$1"
	case "$pkg_path" in
		usecase/enrichment) echo 90; return ;;
		adapter/osv) echo 90; return ;;
		adapter/epsskev|adapter/exploitdb|adapter/redhat) echo 85; return ;;
		adapter/api) echo 80; return ;;
		# Aggregate stores: behavior proven by integration tests (idempotency,
		# concurrency, outbox retry, FK membership, migration up/down); remaining
		# uncovered lines are DB-error branches needing pool-fault injection (an
		# injectable pgxpool interface — follow-up).
		#
		# evidence/adapters/store is the exception, and it sits at the ADAPTER tier
		# (90%) rather than this one: EDR-INTAKE-01's bot-intake Group 2 gate (task
		# 2.11) names 90% for it, and the branches that kept it at 80 are now covered
		# deterministically by a CANCELLED CONTEXT — every read, both receipt sweeps,
		# `Save`'s Begin and the relay's outbox read, asserted as "a read that could not
		# be performed is never reported as an absence". What still needs an injectable
		# pool is only the fault arriving AFTER a statement has succeeded inside the
		# transaction (the dedup-resolve, outbox-insert and commit paths) plus two
		# row-scan branches the NOT NULL schema makes unconstructible — about 6% of the
		# package, which is the headroom this tier leaves. It is therefore absent from
		# this list and falls through to infra_pkgs below.
		registry/adapters/store) echo 80; return ;;
		knowledge/adapters/store) echo 80; return ;;
		governance/adapters/store) echo 80; return ;;
		# Governance's harness intake adapter (EDR-HARNESS-01): every admissibility
		# refusal that DECIDES anything is covered — verify-A-egress-B, PASS over an
		# invalid report, audit/raw mismatch, dropped egress witness, wrong seal reason,
		# the tuple guards, and the pre-replay record refusals. The uncovered residue is
		# record-plane I/O-failure branches and deep replay refusals that each need a
		# separately forged runtime record, plus two post-condition branches in
		# anchorStateAtIntake that Resolve's own call order makes unreachable
		# (VerifyAnchorRecord has already loaded and matched the registry). Raising this
		# to the 90% adapter tier is forge work with its own scope — tracked in
		# docs/BACKLOG.md as HARNESS-COV-1, not waved away here.
		communication/adapters/store) echo 80; return ;;
		intelligence/adapters/store) echo 80; return ;;
		# The dashboard's own login table (EDR-GUI-01 D3 amendment): same aggregate-store
		# tier and the same reason — behavior proven by integration tests (migration
		# up/down, seed-once-never-overwrite, the stamp bump that ends other sessions),
		# with the uncovered residue being DB-error branches that need pool-fault injection.
		dashboard/userstore) echo 80; return ;;
	esac
	for pkg in "${domain_pkgs[@]}"; do
		if [[ "$pkg" == "$pkg_path" ]]; then
			echo 100
			return
		fi
	done
	for pkg in "${infra_pkgs[@]}"; do
		if [[ "$pkg" == "$pkg_path" ]]; then
			echo 90
			return
		fi
	done
	echo "unknown package: ${pkg_path} (register it in scripts/check-coverage.sh)" >&2
	exit 2
}

check_threshold() {
	local pkg_path="$1"
	local threshold="$2"
	local import_path="${module}/internal/${pkg_path}"
	local output
	local pct

	output="$(go test -tags=integration -cover -covermode=atomic "./internal/${pkg_path}/..." 2>&1)"
	pct="$(echo "$output" | grep -oE 'coverage: [0-9.]+% of statements' | head -1 | grep -oE '[0-9.]+' || true)"

	if [[ -z "$pct" ]]; then
		echo "FAIL ${import_path}: no coverage data"
		failed=1
		return
	fi

	if awk -v pct="$pct" -v threshold="$threshold" 'BEGIN { exit !(pct + 0 >= threshold + 0) }'; then
		echo "OK   ${import_path}: ${pct}% (threshold ${threshold}%)"
	else
		echo "FAIL ${import_path}: ${pct}% (threshold ${threshold}%)"
		failed=1
	fi
}

coverage_percent_from_profile() {
	local pkg_path="$1"
	local prefix="${module}/internal/${pkg_path}/"
	awk -v prefix="$prefix" '
		$1 ~ prefix && $1 !~ prefix "gen/" {
			n = $2
			c = $3
			total += n
			if (c > 0) {
				covered += n
			}
		}
		END {
			if (total == 0) {
				print "none"
			} else {
				printf "%.1f", (covered * 100) / total
			}
		}
	' coverage.out
}

check_threshold_from_profile() {
	local pkg_path="$1"
	local threshold="$2"
	local import_path="${module}/internal/${pkg_path}"
	local pct

	if [[ ! -f coverage.out ]]; then
		echo "FAIL ${import_path}: coverage.out not found"
		failed=1
		return
	fi

	pct="$(coverage_percent_from_profile "$pkg_path")"

	# Not measured in this run (e.g. a greenfield-scoped coverage profile that omits
	# the frozen legacy packages). Skip rather than fail — a full-repo run measures
	# every registered package, so nothing is skipped there.
	if [[ "$pct" == "none" ]]; then
		echo "SKIP ${import_path}: not in coverage profile (scoped run)"
		return
	fi

	if awk -v pct="$pct" -v threshold="$threshold" 'BEGIN { exit !(pct + 0 >= threshold + 0) }'; then
		echo "OK   ${import_path}: ${pct}% (threshold ${threshold}%)"
	else
		echo "FAIL ${import_path}: ${pct}% (threshold ${threshold}%)"
		failed=1
	fi
}

# Task-group mode: check only the package(s) passed as arguments.
if [[ $# -gt 0 ]]; then
	for pkg_path in "$@"; do
		check_threshold "$pkg_path" "$(threshold_for "$pkg_path")"
	done
	if [[ "$failed" -ne 0 ]]; then
		exit 1
	fi
	echo "Package coverage threshold(s) satisfied."
	exit 0
fi

# Full-repo mode: used by `make coverage` after generating coverage.out.
if [[ ! -f coverage.txt ]]; then
	echo "coverage.txt not found; run make coverage first" >&2
	exit 1
fi

if [[ ! -f coverage.out ]]; then
	echo "coverage.out not found; run make coverage first" >&2
	exit 1
fi

for pkg in "${domain_pkgs[@]}"; do
	check_threshold_from_profile "$pkg" "$(threshold_for "$pkg")"
done

for pkg in "${infra_pkgs[@]}"; do
	check_threshold_from_profile "$pkg" "$(threshold_for "$pkg")"
done

if [[ "$failed" -ne 0 ]]; then
	exit 1
fi

echo "All package coverage thresholds satisfied."

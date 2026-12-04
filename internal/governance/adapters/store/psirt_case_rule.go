package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The case rule and the case signals (EDR-PSIRT-02 step I5 part 2).

var (
	_ app.CaseRuleStore      = (*Store)(nil)
	_ app.CaseSignalStore    = (*Store)(nil)
	_ app.CaseSignalRecorder = (*Store)(nil)
)

const caseRuleColumns = `version, enabled, on_severity, on_known_exploited, set_by, set_at, note`

func scanCaseRule(row pgx.Row) (domain.CaseRuleVersion, error) {
	var v domain.CaseRuleVersion
	err := row.Scan(&v.Version, &v.Rule.Enabled, &v.Rule.OnSeverity, &v.Rule.OnKnownExploited, &v.SetBy, &v.SetAt, &v.Note)
	v.SetAt = v.SetAt.UTC()
	return v, err
}

// CaseRuleInForce returns the newest setting; false when the rule was never set (it is off).
func (s *Store) CaseRuleInForce(ctx context.Context) (domain.CaseRuleVersion, bool, error) {
	v, err := scanCaseRule(s.pool.QueryRow(ctx, `SELECT `+caseRuleColumns+` FROM psirt_case_rules ORDER BY version DESC LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.CaseRuleVersion{}, false, nil
	}
	if err != nil {
		return domain.CaseRuleVersion{}, false, err
	}
	return v, true, nil
}

// SaveCaseRule appends a setting and returns it with the version it was given.
func (s *Store) SaveCaseRule(ctx context.Context, v domain.CaseRuleVersion) (domain.CaseRuleVersion, error) {
	return scanCaseRule(s.pool.QueryRow(ctx, `
		INSERT INTO psirt_case_rules (enabled, on_severity, on_known_exploited, set_by, set_at, note)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING `+caseRuleColumns,
		v.Rule.Enabled, v.Rule.OnSeverity, v.Rule.OnKnownExploited, v.SetBy, v.SetAt.UTC(), v.Note))
}

// CaseRuleHistory lists the settings, newest first.
func (s *Store) CaseRuleHistory(ctx context.Context, limit int) ([]domain.CaseRuleVersion, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+caseRuleColumns+` FROM psirt_case_rules ORDER BY version DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.CaseRuleVersion, error) { return scanCaseRule(row) })
}

// CaseSignalState reads what the Findings of one Faultline say now, in the inbox transaction
// when one rides the context: so it is read before the enrichment of the same envelope is
// applied.
func (s *Store) CaseSignalState(ctx context.Context, faultlineID string) (app.CaseSignalState, error) {
	var st app.CaseSignalState
	err := s.exec(ctx).QueryRow(ctx, `
		SELECT COALESCE(max(cve), ''), count(*), COALESCE(bool_or(signal_kev), false), COALESCE(max(base_score), 0)
		FROM findings WHERE faultline_id = $1`, faultlineID).Scan(&st.CVE, &st.Findings, &st.KnownExploited, &st.BaseScore)
	return st, err
}

// NoteCaseSignal records a signal when somebody will read it: the CVE has a case, or the rule
// in force is on. The same signal still waiting is not recorded again, so a release with many
// components of one Finding, or a redelivered envelope, leaves one row.
func (s *Store) NoteCaseSignal(ctx context.Context, sig domain.CaseSignal) error {
	_, err := s.exec(ctx).Exec(ctx, `
		INSERT INTO psirt_case_signals (cve, finding_id, kind, from_value, to_value)
		SELECT $1, $2, $3, $4, $5
		WHERE (EXISTS (SELECT 1 FROM psirt_cases WHERE issue_kind = 'cve' AND issue_key = $1)
		       OR COALESCE((SELECT enabled FROM psirt_case_rules ORDER BY version DESC LIMIT 1), false))
		  AND NOT EXISTS (SELECT 1 FROM psirt_case_signals
		                  WHERE settled_at IS NULL AND cve = $1 AND finding_id = $2 AND kind = $3
		                    AND from_value = $4 AND to_value = $5)`,
		strings.ToUpper(strings.TrimSpace(sig.CVE)), string(sig.FindingID), sig.Kind, sig.From, sig.To)
	return err
}

// PendingCaseSignals lists the open signals, oldest first.
func (s *Store) PendingCaseSignals(ctx context.Context, limit int) ([]domain.CaseSignal, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, cve, finding_id, kind, from_value, to_value, noted_at
		FROM psirt_case_signals WHERE settled_at IS NULL ORDER BY noted_at, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.CaseSignal, error) {
		var sig domain.CaseSignal
		var finding string
		err := row.Scan(&sig.ID, &sig.CVE, &finding, &sig.Kind, &sig.From, &sig.To, &sig.NotedAt)
		sig.FindingID, sig.NotedAt = domain.FindingID(finding), sig.NotedAt.UTC()
		return sig, err
	})
}

// SettleCaseSignal closes one open signal with what came of it. A signal already closed is
// left as it is.
func (s *Store) SettleCaseSignal(ctx context.Context, id int64, outcome, reason string, caseID domain.CaseID, at time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE psirt_case_signals SET settled_at = $2, outcome = $3, reason = $4, case_id = $5
		WHERE id = $1 AND settled_at IS NULL`, id, at.UTC(), outcome, reason, string(caseID))
	return err
}

// CaseSignals lists the newest signals first; cve "" is every CVE.
func (s *Store) CaseSignals(ctx context.Context, cve string, limit int) ([]app.CaseSignalRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, cve, finding_id, kind, from_value, to_value, noted_at, settled_at, COALESCE(outcome, ''), reason, case_id
		FROM psirt_case_signals WHERE ($1 = '' OR cve = $1) ORDER BY id DESC LIMIT $2`, cve, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.CaseSignalRecord, error) {
		var r app.CaseSignalRecord
		var finding, caseID string
		var settled *time.Time
		err := row.Scan(&r.ID, &r.CVE, &finding, &r.Kind, &r.From, &r.To, &r.NotedAt, &settled, &r.Outcome, &r.Reason, &caseID)
		r.FindingID, r.CaseID, r.NotedAt = domain.FindingID(finding), domain.CaseID(caseID), r.NotedAt.UTC()
		if settled != nil {
			r.Settled, r.SettledAt = true, settled.UTC()
		}
		return r, err
	})
}

// CaseRuleFindings reads what the rule needs about every Finding of one CVE: the stage, the
// score priority and the deadline read (the owner-set one when a person set it), whether the
// CVE is known exploited, and the live components with the engine's answer.
func (s *Store) CaseRuleFindings(ctx context.Context, cve string) ([]domain.CaseRuleFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, release_id, stage, COALESCE(owner_base_score, base_score), owner_base_score IS NOT NULL, signal_kev
		FROM findings WHERE cve = $1 ORDER BY id`, cve)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.CaseRuleFinding, error) {
		var f domain.CaseRuleFinding
		var id, stage string
		err := row.Scan(&id, &f.ReleaseID, &stage, &f.BaseScore, &f.OwnerSet, &f.KnownExploited)
		f.FindingID, f.Stage = domain.FindingID(id), domain.Stage(stage)
		return f, err
	})
	if err != nil || len(out) == 0 {
		return nil, err
	}
	index := make(map[domain.FindingID]int, len(out))
	for i := range out {
		index[out[i].FindingID] = i
	}
	comps, err := s.pool.Query(ctx, `
		SELECT c.finding_id, c.purl, c.name, c.version, c.ecosystem, c.claim_class, c.verdict_state, c.verdict_reason_code
		FROM finding_components c
		JOIN findings f ON f.id = c.finding_id
		WHERE f.cve = $1 AND c.retired_at IS NULL
		ORDER BY c.finding_id, c.purl`, cve)
	if err != nil {
		return nil, err
	}
	defer comps.Close()
	for comps.Next() {
		var fid string
		var c domain.MatchedComponent
		if err := comps.Scan(&fid, &c.PURL, &c.Name, &c.Version, &c.Ecosystem, &c.ClaimClass, &c.VerdictState, &c.VerdictReasonCode); err != nil {
			return nil, err
		}
		// A Finding opened between the two reads is not in the list: its component is left out
		// with it, never put on another Finding.
		if i, ok := index[domain.FindingID(fid)]; ok {
			out[i].Components = append(out[i].Components, c)
		}
	}
	return out, comps.Err()
}

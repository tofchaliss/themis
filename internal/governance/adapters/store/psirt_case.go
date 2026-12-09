package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The PSIRT Case store (EDR-PSIRT-02 step I5). A case is written whole in one transaction and
// nothing of it is ever deleted: the history only grows, an exposure is ended and a disposition
// is superseded.

var _ app.CaseStore = (*Store)(nil)

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// SaveCase writes the case whole. A case with Version 0 is new: a second case for the same
// issue answers app.ErrCaseExists. Any other is guarded by its Version and answers
// app.ErrConcurrent when another writer was first. It returns the case as stored.
func (s *Store) SaveCase(ctx context.Context, c domain.Case) (domain.Case, error) {
	// A case is written by a person's act over the API, never inside an inbox envelope, so the
	// write owns its transaction.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Case{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	saved, err := saveCaseTx(ctx, tx, c)
	if err != nil {
		return domain.Case{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Case{}, err
	}
	return saved, nil
}

// saveCaseTx writes the case inside tx, on SaveCase's rules.
func saveCaseTx(ctx context.Context, tx pgx.Tx, c domain.Case) (domain.Case, error) {
	var err error
	updated := c.Opening.At
	if n := len(c.History); n > 0 {
		updated = c.History[n-1].At
	}
	if c.Version == 0 {
		_, err = tx.Exec(ctx, `
			INSERT INTO psirt_cases (id, issue_kind, issue_key, state, owner,
				opened_how, opened_by, opened_at, opened_on, opened_note, opened_rule, opened_trigger, opened_value, opened_read_from,
				closed_reason, closed_evidence, closed_duplicate_of, closed_by, closed_at, version, updated_at, issue_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,1,$20,$21)`,
			string(c.ID), c.Issue.Kind, c.Issue.Key, string(c.State), c.Owner,
			c.Opening.How, c.Opening.By, c.Opening.At.UTC(), c.Opening.On, c.Opening.Note, c.Opening.Rule, c.Opening.Trigger,
			c.Opening.Value, c.Opening.ReadFrom,
			string(c.Closure.Reason), c.Closure.Evidence, string(c.Closure.DuplicateOf), c.Closure.By, timeOrNil(c.Closure.At), updated.UTC(),
			string(c.IssueID))
		if isUniqueViolation(err) {
			return domain.Case{}, app.ErrCaseExists
		}
		if err != nil {
			return domain.Case{}, err
		}
	} else {
		tag, err := tx.Exec(ctx, `
			UPDATE psirt_cases SET state = $3, owner = $4, closed_reason = $5, closed_evidence = $6, closed_duplicate_of = $7,
			       closed_by = $8, closed_at = $9, version = version + 1, updated_at = $10
			 WHERE id = $1 AND version = $2`,
			string(c.ID), c.Version, string(c.State), c.Owner, string(c.Closure.Reason), c.Closure.Evidence,
			string(c.Closure.DuplicateOf), c.Closure.By, timeOrNil(c.Closure.At), updated.UTC())
		if err != nil {
			return domain.Case{}, err
		}
		if tag.RowsAffected() == 0 {
			return domain.Case{}, app.ErrConcurrent
		}
	}
	var notes []app.OutboxNote
	for _, e := range c.History {
		tag, err := tx.Exec(ctx, `
			INSERT INTO psirt_case_events (case_id, seq, at, actor, kind, product_id, from_value, to_value, note)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (case_id, seq) DO NOTHING`,
			string(c.ID), e.Seq, e.At.UTC(), e.Actor, e.Kind, e.ProductID, e.From, e.To, e.Note)
		if err != nil {
			return domain.Case{}, err
		}
		// A lifecycle entry written now tells its event (F1): one per history row, never again
		// for a row already stored.
		if n, ok := app.CaseLifecycleNote(c, e); ok && tag.RowsAffected() == 1 {
			notes = append(notes, n)
		}
	}
	for _, w := range c.Workstreams {
		if _, err := tx.Exec(ctx, `
			INSERT INTO psirt_workstreams (case_id, product_id, product_name, owner, state, ticket, added_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (case_id, product_id) DO UPDATE SET
				product_name = EXCLUDED.product_name, owner = EXCLUDED.owner, state = EXCLUDED.state, ticket = EXCLUDED.ticket`,
			string(c.ID), w.ProductID, w.ProductName, w.Owner, string(w.State), w.Ticket, w.AddedAt.UTC()); err != nil {
			return domain.Case{}, err
		}
		for _, e := range w.Exposures {
			if _, err := tx.Exec(ctx, `
				INSERT INTO psirt_exposures (case_id, product_id, release_id, component_key, component_name, component_purl,
					evidence, version_status, finding_id, added_at, ended_at, cve,
					ref, report_id, outcome, outcome_by, outcome_at, outcome_reason, replaces, replaced_by, identity_source, linked_from)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
				ON CONFLICT (case_id, product_id, release_id, component_key, cve, ref) DO UPDATE SET
					component_name = EXCLUDED.component_name, component_purl = EXCLUDED.component_purl, evidence = EXCLUDED.evidence,
					version_status = EXCLUDED.version_status, finding_id = EXCLUDED.finding_id, ended_at = EXCLUDED.ended_at,
					outcome = EXCLUDED.outcome, outcome_by = EXCLUDED.outcome_by, outcome_at = EXCLUDED.outcome_at,
					outcome_reason = EXCLUDED.outcome_reason, replaced_by = EXCLUDED.replaced_by, linked_from = EXCLUDED.linked_from`,
				string(c.ID), w.ProductID, e.ReleaseID, e.ComponentKey, e.ComponentName, e.ComponentPURL,
				string(e.Evidence), string(e.VersionStatus), string(e.FindingID), e.AddedAt.UTC(), timeOrNil(e.EndedAt), exposureCVE(c, e),
				e.Ref, string(e.Report), string(e.Outcome), e.OutcomeBy, timeOrNil(e.OutcomeAt), e.OutcomeReason, e.Replaces, e.ReplacedBy,
				e.IdentitySource, string(e.LinkedFrom)); err != nil {
				return domain.Case{}, err
			}
		}
	}
	for _, d := range c.Dispositions {
		refs := d.EvidenceRefs
		if refs == nil {
			refs = []string{}
		}
		// A disposition is never edited: the one thing a later save may write is when it was
		// superseded.
		if _, err := tx.Exec(ctx, `
			INSERT INTO psirt_workstream_dispositions (case_id, product_id, version, state_at_close, reason, evidence_refs, source,
				recorded_by, recorded_at, superseded_at, code)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			ON CONFLICT (case_id, product_id, version) DO UPDATE SET superseded_at = EXCLUDED.superseded_at`,
			string(c.ID), d.ProductID, d.Version, string(d.StateAtClose), d.Reason, refs, d.Source,
			d.RecordedBy, d.RecordedAt.UTC(), timeOrNil(d.SupersededAt), string(d.Code)); err != nil {
			return domain.Case{}, err
		}
	}
	for _, n := range notes {
		if err := insertJSONNote(ctx, tx, string(c.ID), n); err != nil {
			return domain.Case{}, err
		}
	}
	c.Version++
	return c, nil
}

// insertJSONNote marshals a note's event and writes it to the outbox under subject.
func insertJSONNote(ctx context.Context, tx pgx.Tx, subject string, n app.OutboxNote) error {
	payload, err := json.Marshal(n.Event)
	if err != nil {
		return err
	}
	return insertNote(ctx, tx, subject, n, payload)
}

// exposureCVE is the CVE an exposure is stored under: its own, or the case's for one built
// before an issue could hold a second CVE. A report-sourced exposure names no CVE.
func exposureCVE(c domain.Case, e domain.Exposure) string {
	if e.CVE != "" || e.IsReport() {
		return e.CVE
	}
	return c.Issue.Key
}

const caseColumns = `id, issue_kind, issue_key, state, owner,
	opened_how, opened_by, opened_at, opened_on, opened_note, opened_rule, opened_trigger, opened_value, opened_read_from,
	closed_reason, closed_evidence, closed_duplicate_of, closed_by, closed_at, version, issue_id`

// GetCase loads one case whole; found is false when there is none.
func (s *Store) GetCase(ctx context.Context, id domain.CaseID) (domain.Case, bool, error) {
	return s.loadCase(ctx, `id = $1`, string(id))
}

// CaseByIssue loads the case that reads a CVE (step I9): the nearest case up the merges from
// the issue that holds the CVE in force. found is false when no case reads it.
func (s *Store) CaseByIssue(ctx context.Context, issue domain.CaseIssue) (domain.Case, bool, error) {
	var id string
	err := s.pool.QueryRow(ctx, caseOfCVEs("$1::text[]"), []string{issue.Key}).Scan(new(string), &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Case{}, false, nil
	}
	if err != nil {
		return domain.Case{}, false, err
	}
	return s.GetCase(ctx, domain.CaseID(id))
}

func (s *Store) loadCase(ctx context.Context, where string, args ...any) (domain.Case, bool, error) {
	q := s.pool
	var (
		c                            domain.Case
		id, state, reason, duplicate string
		closedAt                     *time.Time
		issueID                      string
	)
	err := q.QueryRow(ctx, `SELECT `+caseColumns+` FROM psirt_cases WHERE `+where, args...).Scan(
		&id, &c.Issue.Kind, &c.Issue.Key, &state, &c.Owner,
		&c.Opening.How, &c.Opening.By, &c.Opening.At, &c.Opening.On, &c.Opening.Note, &c.Opening.Rule, &c.Opening.Trigger,
		&c.Opening.Value, &c.Opening.ReadFrom,
		&reason, &c.Closure.Evidence, &duplicate, &c.Closure.By, &closedAt, &c.Version, &issueID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Case{}, false, nil
	}
	if err != nil {
		return domain.Case{}, false, err
	}
	c.ID, c.IssueID, c.State, c.Opening.At = domain.CaseID(id), domain.IssueID(issueID), domain.CaseState(state), c.Opening.At.UTC()
	c.Closure.Reason, c.Closure.DuplicateOf, c.Closure.At = domain.CaseClosureReason(reason), domain.CaseID(duplicate), utcOrZero(closedAt)

	events, err := q.Query(ctx, `SELECT seq, at, actor, kind, product_id, from_value, to_value, note
		FROM psirt_case_events WHERE case_id = $1 ORDER BY seq`, id)
	if err != nil {
		return domain.Case{}, false, err
	}
	c.History, err = pgx.CollectRows(events, func(row pgx.CollectableRow) (domain.CaseEvent, error) {
		var e domain.CaseEvent
		err := row.Scan(&e.Seq, &e.At, &e.Actor, &e.Kind, &e.ProductID, &e.From, &e.To, &e.Note)
		e.At = e.At.UTC()
		return e, err
	})
	if err != nil {
		return domain.Case{}, false, err
	}

	// The order is the domain's: workstreams by product name, exposures by release and component.
	streams, err := q.Query(ctx, `SELECT product_id, product_name, owner, state, ticket, added_at
		FROM psirt_workstreams WHERE case_id = $1 ORDER BY product_name COLLATE "C", product_id COLLATE "C"`, id)
	if err != nil {
		return domain.Case{}, false, err
	}
	c.Workstreams, err = pgx.CollectRows(streams, func(row pgx.CollectableRow) (domain.Workstream, error) {
		var (
			w  domain.Workstream
			st string
		)
		err := row.Scan(&w.ProductID, &w.ProductName, &w.Owner, &st, &w.Ticket, &w.AddedAt)
		w.State, w.AddedAt = domain.WorkstreamState(st), w.AddedAt.UTC()
		return w, err
	})
	if err != nil {
		return domain.Case{}, false, err
	}
	at := make(map[string]int, len(c.Workstreams))
	for i, w := range c.Workstreams {
		at[w.ProductID] = i
	}
	exposures, err := q.Query(ctx, `SELECT product_id, release_id, component_key, component_name, component_purl,
		       evidence, version_status, finding_id, added_at, ended_at, cve,
		       ref, report_id, outcome, outcome_by, outcome_at, outcome_reason, replaces, replaced_by, identity_source, linked_from
		FROM psirt_exposures WHERE case_id = $1
		ORDER BY release_id COLLATE "C", component_key COLLATE "C", cve COLLATE "C", ref COLLATE "C"`, id)
	if err != nil {
		return domain.Case{}, false, err
	}
	defer exposures.Close()
	for exposures.Next() {
		var (
			e                                                   domain.Exposure
			product, ev, vs, findingID, report, outcome, linked string
			ended, outcomeAt                                    *time.Time
		)
		if err := exposures.Scan(&product, &e.ReleaseID, &e.ComponentKey, &e.ComponentName, &e.ComponentPURL,
			&ev, &vs, &findingID, &e.AddedAt, &ended, &e.CVE,
			&e.Ref, &report, &outcome, &e.OutcomeBy, &outcomeAt, &e.OutcomeReason, &e.Replaces, &e.ReplacedBy, &e.IdentitySource, &linked); err != nil {
			return domain.Case{}, false, err
		}
		e.LinkedFrom = domain.CaseID(linked)
		e.Report, e.Outcome, e.OutcomeAt = domain.ReportID(report), domain.ReportOutcome(outcome), utcOrZero(outcomeAt)
		e.Evidence, e.VersionStatus, e.FindingID = domain.ExposureEvidence(ev), domain.VersionStatus(vs), domain.FindingID(findingID)
		e.AddedAt, e.EndedAt = e.AddedAt.UTC(), utcOrZero(ended)
		w := &c.Workstreams[at[product]]
		w.Exposures = append(w.Exposures, e)
	}
	if err := exposures.Err(); err != nil {
		return domain.Case{}, false, err
	}

	dispositions, err := q.Query(ctx, `SELECT product_id, version, code, state_at_close, reason, evidence_refs, source,
		       recorded_by, recorded_at, superseded_at
		FROM psirt_workstream_dispositions WHERE case_id = $1 ORDER BY recorded_at, version, product_id COLLATE "C"`, id)
	if err != nil {
		return domain.Case{}, false, err
	}
	c.Dispositions, err = pgx.CollectRows(dispositions, func(row pgx.CollectableRow) (domain.WorkstreamDisposition, error) {
		var (
			d          domain.WorkstreamDisposition
			st, code   string
			refs       []string
			superseded *time.Time
		)
		err := row.Scan(&d.ProductID, &d.Version, &code, &st, &d.Reason, &refs, &d.Source, &d.RecordedBy, &d.RecordedAt, &superseded)
		d.Code, d.StateAtClose, d.RecordedAt, d.SupersededAt = domain.DispositionCode(code), domain.WorkstreamState(st), d.RecordedAt.UTC(), utcOrZero(superseded)
		if len(refs) > 0 {
			d.EvidenceRefs = refs
		}
		return d, err
	})
	if err != nil {
		return domain.Case{}, false, err
	}
	return c, true, nil
}

// ListCases lists the cases as one line each, the ones that need attention first: open before
// closed, then the newest opening. state "" lists every state; cve "" every issue.
func (s *Store) ListCases(ctx context.Context, state domain.CaseState, cve string) ([]app.CaseSummary, error) {
	cves := []string{}
	if cve != "" {
		cves = []string{cve}
	}
	return s.listCases(ctx, `($1 = '' OR c.state = $1) AND
		($2 = '' OR c.id IN (SELECT case_id FROM (`+caseOfCVEs("$3::text[]")+`) f))`, string(state), cve, cves)
}

// listCases lists the cases the where clause keeps, open ones first, then the newest opening.
// The clause names the case table c.
func (s *Store) listCases(ctx context.Context, where string, args ...any) ([]app.CaseSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.issue_id, c.issue_kind, c.issue_key, c.state, c.owner, c.opened_how, c.opened_at, c.closed_reason, c.closed_at, c.updated_at,
		       (SELECT count(*) FROM psirt_workstreams w WHERE w.case_id = c.id),
		       (SELECT count(*) FROM psirt_workstreams w WHERE w.case_id = c.id AND w.state <> 'done'),
		       (SELECT count(*) FROM psirt_exposures e WHERE e.case_id = c.id AND e.ended_at IS NULL),
		       (SELECT count(DISTINCT e.finding_id) FROM psirt_exposures e
		         WHERE e.case_id = c.id AND e.ended_at IS NULL AND e.finding_id <> '')
		  FROM psirt_cases c
		 WHERE `+where+`
		 ORDER BY (c.state = 'closed'), c.opened_at DESC, c.id`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.CaseSummary, error) {
		var (
			c                 app.CaseSummary
			id, state, reason string
			issueID           string
			closedAt          *time.Time
		)
		err := row.Scan(&id, &issueID, &c.Issue.Kind, &c.Issue.Key, &state, &c.Owner, &c.OpenedHow, &c.OpenedAt, &reason, &closedAt, &c.UpdatedAt,
			&c.Workstreams, &c.WorkstreamsNotDone, &c.Exposures, &c.Findings)
		c.ID, c.IssueID, c.State, c.ClosedReason = domain.CaseID(id), domain.IssueID(issueID), domain.CaseState(state), domain.CaseClosureReason(reason)
		c.OpenedAt, c.ClosedAt, c.UpdatedAt = c.OpenedAt.UTC(), utcOrZero(closedAt), c.UpdatedAt.UTC()
		return c, err
	})
}

// FindingsByCVE lists the ids of every Finding of one CVE: one per release that carries it.
func (s *Store) FindingsByCVE(ctx context.Context, cve string) ([]domain.FindingID, error) {
	rows, err := s.querier(ctx).Query(ctx, `SELECT id FROM findings WHERE cve = $1 ORDER BY id`, cve)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.FindingID, error) {
		var id string
		err := row.Scan(&id)
		return domain.FindingID(id), err
	})
}

// SaveTriage appends a person's triage state for an issue. Nothing is overwritten: the newest
// row is the state in force.
func (s *Store) SaveTriage(ctx context.Context, t domain.Triage) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO psirt_triage_states (issue_kind, issue_key, state, set_by, set_at, note) VALUES ($1,$2,$3,$4,$5,$6)`,
		t.Issue.Kind, t.Issue.Key, string(t.State), t.By, t.At.UTC(), t.Note)
	return err
}

// Triages returns the triage state in force of each CVE that has one. No keys lists every
// issue a person has set a state for.
func (s *Store) Triages(ctx context.Context, cves []string) ([]domain.Triage, error) {
	if cves == nil {
		cves = []string{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (issue_kind, issue_key) issue_kind, issue_key, state, set_by, set_at, note
		  FROM psirt_triage_states
		 WHERE issue_kind = 'cve' AND (cardinality($1::text[]) = 0 OR issue_key = ANY($1))
		 ORDER BY issue_kind, issue_key, id DESC`, cves)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Triage, error) {
		var (
			t  domain.Triage
			st string
		)
		err := row.Scan(&t.Issue.Kind, &t.Issue.Key, &st, &t.By, &t.At, &t.Note)
		t.State, t.At = domain.TriageState(st), t.At.UTC()
		return t, err
	})
}

// OverviewCases returns the case of each of the given CVEs that has one (EDR-PSIRT-02 D8).
func (s *Store) OverviewCases(ctx context.Context, cves []string) ([]app.OverviewCase, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.cve, c.id, c.state FROM (`+caseOfCVEs("$1::text[]")+`) f JOIN psirt_cases c ON c.id = f.case_id ORDER BY f.cve`, cves)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.OverviewCase, error) {
		var (
			c         app.OverviewCase
			id, state string
		)
		err := row.Scan(&c.CVE, &id, &state)
		c.ID, c.State = domain.CaseID(id), domain.CaseState(state)
		return c, err
	})
}

// OverviewFindings returns every Finding of the given CVEs with the stance of its Position in
// force: "" while the Finding is undecided, which the materialized row stores as NULL.
func (s *Store) OverviewFindings(ctx context.Context, cves []string) ([]app.OverviewFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT cve, id, release_id, stage, COALESCE(current_stance, '') FROM findings
		 WHERE cve = ANY($1) AND `+notWithdrawn("findings")+` ORDER BY cve, release_id, id`, cves)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.OverviewFinding, error) {
		var (
			f         app.OverviewFinding
			id, stage string
		)
		err := row.Scan(&f.CVE, &id, &f.ReleaseID, &stage, &f.Stance)
		f.FindingID, f.Stage = domain.FindingID(id), domain.Stage(stage)
		return f, err
	})
}

// OverviewCounters counts the cases, each measure on its own (D8): the open case records, the
// distinct issues that have one, and the cases in remediation coordination.
func (s *Store) OverviewCounters(ctx context.Context) (app.OverviewCounters, error) {
	var c app.OverviewCounters
	// An issue is counted once with the issues merged into it: the open cases of a merged pair
	// are two cases and one issue (D8, D14).
	err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE up(case_id, id, depth) AS (
			SELECT c.id, CASE WHEN c.issue_id = '' THEN c.id ELSE c.issue_id END, 0 FROM psirt_cases c WHERE c.state <> 'closed'
			UNION ALL
			SELECT up.case_id, m.survivor_id, up.depth + 1 FROM psirt_issue_merges m JOIN up ON m.absorbed_id = up.id
			 WHERE m.split_at IS NULL AND up.depth < $1),
		roots AS (SELECT DISTINCT ON (case_id) case_id, id FROM up ORDER BY case_id, depth DESC)
		SELECT count(*) FILTER (WHERE state <> 'closed'),
		       (SELECT count(DISTINCT id) FROM roots),
		       count(*) FILTER (WHERE state = 'remediation_coordination')
		  FROM psirt_cases`, mergeDepthLimit).Scan(&c.OpenCases, &c.IssuesWithOpenCase, &c.InRemediationCoordination)
	return c, err
}

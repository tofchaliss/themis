package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The report store (EDR-PSIRT-02 step I9 part 2). A report, its identifier on an issue and the
// obligation it raises are written in one transaction, so a report never lands without an
// investigation being asked for.

var _ app.ReportStore = (*Store)(nil)

// FileReport writes one filing and returns the id of its obligation.
func (s *Store) FileReport(ctx context.Context, f app.ReportFiling) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	x := f.Join
	if f.NewIssue != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO psirt_issues (id, created_by, created_at) VALUES ($1,$2,$3)`,
			string(f.NewIssue.ID), f.NewIssue.CreatedBy, f.NewIssue.CreatedAt.UTC()); err != nil {
			return 0, err
		}
		x = f.NewIssue.Founding()
	}
	if _, err := s.insertIdentifier(ctx, tx, f.IssueID, x); err != nil {
		if isUniqueViolation(err) {
			_ = tx.Rollback(ctx)
			return 0, s.identifierTaken(ctx, x.Kind, x.Key)
		}
		return 0, err
	}
	r := f.Report
	unplaced := f.Unplaced
	if unplaced == nil {
		unplaced = []string{}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO psirt_reports (id, title, body, reporter, received_at, named_product, named_release, named_component,
			unplaced, issue_id, effect, filed_by, filed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		string(r.ID), r.Title, r.Body, r.Reporter, timeOrNil(r.ReceivedAt), r.NamedProduct, r.NamedRelease, r.NamedComponent,
		unplaced, string(f.IssueID), f.Effect, r.FiledBy, r.FiledAt.UTC()); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO psirt_issue_case_required (issue_id, report_id, raised_by, raised_at) VALUES ($1,$2,$3,$4) RETURNING id`,
		string(f.IssueID), string(r.ID), r.FiledBy, r.FiledAt.UTC()).Scan(&id); err != nil {
		return 0, err
	}
	if f.Required != nil {
		if err := insertJSONNote(ctx, tx, string(f.IssueID), *f.Required); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit(ctx)
}

// GetReport loads one report as filed.
func (s *Store) GetReport(ctx context.Context, id domain.ReportID) (app.StoredReport, bool, error) {
	var (
		r          app.StoredReport
		rid, issue string
		received   *time.Time
		unplaced   []string
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id, title, body, reporter, received_at, named_product, named_release, named_component, unplaced, issue_id, effect,
		       filed_by, filed_at
		  FROM psirt_reports WHERE id = $1`, string(id)).Scan(
		&rid, &r.Report.Title, &r.Report.Body, &r.Report.Reporter, &received, &r.Report.NamedProduct, &r.Report.NamedRelease,
		&r.Report.NamedComponent, &unplaced, &issue, &r.Effect, &r.Report.FiledBy, &r.Report.FiledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return app.StoredReport{}, false, nil
	}
	if err != nil {
		return app.StoredReport{}, false, err
	}
	r.Report.ID, r.IssueID, r.Report.ReceivedAt, r.Report.FiledAt = domain.ReportID(rid), domain.IssueID(issue), utcOrZero(received), r.Report.FiledAt.UTC()
	if len(unplaced) > 0 {
		r.Unplaced = unplaced
	}
	return r, true, nil
}

// ReportDuplicates finds the issues a report naming a product, a release or a component may be
// about: cases with an exposure in force on the release or of the component, cases with a
// workstream for the product, and earlier reports that named any of them. An empty value is
// not asked.
func (s *Store) ReportDuplicates(ctx context.Context, product, release, component string) ([]app.DuplicateRow, error) {
	rows, err := s.pool.Query(ctx, `
		WITH cases AS (
			SELECT c.id, CASE WHEN c.issue_id = '' THEN c.id ELSE c.issue_id END AS issue_id, c.state, c.issue_key FROM psirt_cases c)
		SELECT c.issue_id, c.id, c.state, c.issue_key, 'release' FROM cases c
		 WHERE $2 <> '' AND EXISTS (SELECT 1 FROM psirt_exposures e WHERE e.case_id = c.id AND e.release_id = $2 AND e.ended_at IS NULL)
		UNION
		SELECT c.issue_id, c.id, c.state, c.issue_key, 'component' FROM cases c
		 WHERE $3 <> '' AND EXISTS (SELECT 1 FROM psirt_exposures e WHERE e.case_id = c.id AND e.ended_at IS NULL
		       AND (lower(e.component_name) = lower($3) OR e.component_key IN ($3, 'name:' || $3)))
		UNION
		SELECT c.issue_id, c.id, c.state, c.issue_key, 'product' FROM cases c
		 WHERE $1 <> '' AND EXISTS (SELECT 1 FROM psirt_workstreams w WHERE w.case_id = c.id AND w.product_id = $1)
		UNION
		SELECT r.issue_id, coalesce(c.id, ''), coalesce(c.state, ''), r.title, 'earlier report'
		  FROM psirt_reports r LEFT JOIN cases c ON c.issue_id = r.issue_id
		 WHERE ($1 <> '' AND r.named_product = $1) OR ($2 <> '' AND r.named_release = $2)
		    OR ($3 <> '' AND lower(r.named_component) = lower($3))
		ORDER BY 1, 5, 2`, product, release, component)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.DuplicateRow, error) {
		var (
			d                           app.DuplicateRow
			issue, caseID, state, label string
		)
		err := row.Scan(&issue, &caseID, &state, &label, &d.Why)
		d.IssueID, d.CaseID, d.CaseState, d.Label = domain.IssueID(issue), domain.CaseID(caseID), domain.CaseState(state), label
		return d, err
	})
}

// CaseOfIssue loads the nearest case up the merges from the issue: its own, else the case of the
// issue it was merged into, and so on.
func (s *Store) CaseOfIssue(ctx context.Context, id domain.IssueID) (domain.Case, bool, error) {
	var caseID string
	err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE up(id, depth) AS (
			SELECT $1::text, 0
			UNION ALL
			SELECT m.survivor_id, up.depth + 1 FROM psirt_issue_merges m JOIN up ON m.absorbed_id = up.id
			 WHERE m.split_at IS NULL AND up.depth < $2)
		SELECT c.id FROM up JOIN psirt_cases c ON c.issue_id = up.id
		 WHERE NOT EXISTS (SELECT 1 FROM psirt_case_consolidations k WHERE k.duplicate_case = c.id AND k.undone_at IS NULL)
		 ORDER BY up.depth, c.opened_at DESC LIMIT 1`,
		string(id), mergeDepthLimit).Scan(&caseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Case{}, false, nil
	}
	if err != nil {
		return domain.Case{}, false, err
	}
	return s.loadCase(ctx, `id = $1`, caseID)
}

const caseRequiredColumns = `q.id, q.issue_id, q.report_id, q.raised_by, q.raised_at, q.met_by, q.met_at, q.met_case`

func scanCaseRequired(row pgx.Row, more ...any) (domain.CaseRequired, error) {
	var (
		r                      domain.CaseRequired
		issue, report, metCase string
		met                    *time.Time
	)
	err := row.Scan(append([]any{&r.ID, &issue, &report, &r.RaisedBy, &r.RaisedAt, &r.MetBy, &met, &metCase}, more...)...)
	r.IssueID, r.ReportID, r.MetCase = domain.IssueID(issue), domain.ReportID(report), domain.CaseID(metCase)
	r.RaisedAt, r.MetAt = r.RaisedAt.UTC(), utcOrZero(met)
	return r, err
}

// OpenCaseRequired lists the obligations of the issues that no case has met yet, oldest first.
func (s *Store) OpenCaseRequired(ctx context.Context, issues []domain.IssueID) ([]domain.CaseRequired, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+caseRequiredColumns+` FROM psirt_issue_case_required q
		 WHERE q.issue_id = ANY($1) AND q.met_at IS NULL ORDER BY q.id`, issueKeys(issues))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.CaseRequired, error) { return scanCaseRequired(row) })
}

// MeetCaseRequired records that a case took the obligations' reports. One already met stays as
// it was.
func (s *Store) MeetCaseRequired(ctx context.Context, ids []int64, c domain.CaseID, by string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE psirt_issue_case_required SET met_by = $3, met_at = $4, met_case = $2
		 WHERE id = ANY($1) AND met_at IS NULL`, ids, string(c), by, at.UTC())
	return err
}

// CaseRequiredQueue lists every obligation no case has met, with the report's title, oldest
// first.
func (s *Store) CaseRequiredQueue(ctx context.Context) ([]app.CaseRequiredItem, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+caseRequiredColumns+`, r.title
		  FROM psirt_issue_case_required q JOIN psirt_reports r ON r.id = q.report_id
		 WHERE q.met_at IS NULL ORDER BY q.raised_at, q.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (app.CaseRequiredItem, error) {
		var it app.CaseRequiredItem
		r, err := scanCaseRequired(row, &it.Title)
		it.CaseRequired = r
		return it, err
	})
}

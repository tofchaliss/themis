package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/governance/app"
	"github.com/themis-project/themis/internal/governance/domain"
)

// The Security Issue store (EDR-PSIRT-02 step I9 part 1). Nothing is ever deleted: a split ends
// a row and keeps it.

var _ app.IssueStore = (*Store)(nil)

// mergeDepthLimit bounds every walk over the merges. The service refuses a merge that would
// make a loop; the bound keeps a read finite whatever the rows say.
const mergeDepthLimit = 64

// identifierTaken answers who holds an identifier in force, for a refused write.
func (s *Store) identifierTaken(ctx context.Context, kind, key string) error {
	holder, found, err := s.IssueByIdentifier(ctx, kind, key)
	if err != nil {
		return err
	}
	if !found {
		return app.ErrConcurrent
	}
	return &app.IdentifierTakenError{Kind: kind, Key: key, Issue: holder}
}

func (s *Store) insertIdentifier(ctx context.Context, q pgx.Tx, issue domain.IssueID, id domain.IssueIdentifier) (int64, error) {
	var seq int64
	err := q.QueryRow(ctx, `
		INSERT INTO psirt_issue_identifiers (issue_id, kind, key, source, statement, founding, joined_by, joined_at, reason)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		string(issue), id.Kind, id.Key, id.Source, id.Statement, id.Founding, id.JoinedBy, id.JoinedAt.UTC(), id.Reason).Scan(&seq)
	return seq, err
}

// CreateIssue writes a new issue with its founding identifier, in one transaction.
func (s *Store) CreateIssue(ctx context.Context, i domain.Issue) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO psirt_issues (id, created_by, created_at) VALUES ($1,$2,$3)`,
		string(i.ID), i.CreatedBy, i.CreatedAt.UTC()); err != nil {
		return err
	}
	for _, id := range i.Identifiers {
		if _, err := s.insertIdentifier(ctx, tx, i.ID, id); err != nil {
			if isUniqueViolation(err) {
				_ = tx.Rollback(ctx)
				return s.identifierTaken(ctx, id.Kind, id.Key)
			}
			return err
		}
	}
	return tx.Commit(ctx)
}

// GetIssue loads one issue with every identifier it ever held, in the order they were joined.
func (s *Store) GetIssue(ctx context.Context, id domain.IssueID) (domain.Issue, bool, error) {
	var i domain.Issue
	err := s.pool.QueryRow(ctx, `SELECT id, created_by, created_at FROM psirt_issues WHERE id = $1`, string(id)).
		Scan(&i.ID, &i.CreatedBy, &i.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Issue{}, false, nil
	}
	if err != nil {
		return domain.Issue{}, false, err
	}
	i.CreatedAt = i.CreatedAt.UTC()
	rows, err := s.pool.Query(ctx, `
		SELECT id, kind, key, source, statement, founding, joined_by, joined_at, reason, ended_by, ended_at, ended_reason
		  FROM psirt_issue_identifiers WHERE issue_id = $1 ORDER BY id`, string(id))
	if err != nil {
		return domain.Issue{}, false, err
	}
	i.Identifiers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.IssueIdentifier, error) {
		var (
			x     domain.IssueIdentifier
			ended *time.Time
		)
		err := row.Scan(&x.Seq, &x.Kind, &x.Key, &x.Source, &x.Statement, &x.Founding, &x.JoinedBy, &x.JoinedAt, &x.Reason,
			&x.EndedBy, &ended, &x.EndedReason)
		x.JoinedAt, x.EndedAt = x.JoinedAt.UTC(), utcOrZero(ended)
		return x, err
	})
	if err != nil {
		return domain.Issue{}, false, err
	}
	return i, true, nil
}

// IssueByIdentifier names the issue that holds the identifier in force, merges not followed.
func (s *Store) IssueByIdentifier(ctx context.Context, kind, key string) (domain.IssueID, bool, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		SELECT issue_id FROM psirt_issue_identifiers WHERE kind = $1 AND key = $2 AND ended_at IS NULL`, kind, key).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return domain.IssueID(id), true, nil
}

// AddIdentifier writes a joined identifier and returns it with its Seq.
func (s *Store) AddIdentifier(ctx context.Context, issue domain.IssueID, id domain.IssueIdentifier) (domain.IssueIdentifier, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.IssueIdentifier{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seq, err := s.insertIdentifier(ctx, tx, issue, id)
	if isUniqueViolation(err) {
		_ = tx.Rollback(ctx)
		return domain.IssueIdentifier{}, s.identifierTaken(ctx, id.Kind, id.Key)
	}
	if err != nil {
		return domain.IssueIdentifier{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.IssueIdentifier{}, err
	}
	id.Seq = seq
	return id, nil
}

// EndIdentifier writes a split of one joined identifier.
func (s *Store) EndIdentifier(ctx context.Context, issue domain.IssueID, id domain.IssueIdentifier) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE psirt_issue_identifiers SET ended_by = $3, ended_at = $4, ended_reason = $5
		 WHERE issue_id = $1 AND id = $2 AND ended_at IS NULL AND NOT founding`,
		string(issue), id.Seq, id.EndedBy, id.EndedAt.UTC(), id.EndedReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return app.ErrConcurrent
	}
	return nil
}

const mergeColumns = `id, survivor_id, absorbed_id, merged_by, merged_at, reason, split_by, split_at, split_reason`

func scanMerge(row pgx.Row) (domain.IssueMerge, error) {
	var (
		m                  domain.IssueMerge
		survivor, absorbed string
		split              *time.Time
	)
	err := row.Scan(&m.ID, &survivor, &absorbed, &m.By, &m.At, &m.Reason, &m.SplitBy, &split, &m.SplitReason)
	m.Survivor, m.Absorbed, m.At, m.SplitAt = domain.IssueID(survivor), domain.IssueID(absorbed), m.At.UTC(), utcOrZero(split)
	return m, err
}

// SaveMerge writes a merge and returns it with its ID.
func (s *Store) SaveMerge(ctx context.Context, m domain.IssueMerge) (domain.IssueMerge, error) {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO psirt_issue_merges (survivor_id, absorbed_id, merged_by, merged_at, reason)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		string(m.Survivor), string(m.Absorbed), m.By, m.At.UTC(), m.Reason).Scan(&m.ID)
	if isUniqueViolation(err) {
		up, _, err := s.IssueSurvivor(ctx, m.Absorbed)
		if err != nil {
			return domain.IssueMerge{}, err
		}
		return domain.IssueMerge{}, &app.IssueAbsorbedError{Issue: m.Absorbed, Survivor: up}
	}
	if err != nil {
		return domain.IssueMerge{}, err
	}
	return m, nil
}

// GetMerge loads one merge.
func (s *Store) GetMerge(ctx context.Context, id int64) (domain.IssueMerge, bool, error) {
	m, err := scanMerge(s.pool.QueryRow(ctx, `SELECT `+mergeColumns+` FROM psirt_issue_merges WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.IssueMerge{}, false, nil
	}
	if err != nil {
		return domain.IssueMerge{}, false, err
	}
	return m, true, nil
}

// SplitMerge writes a merge's split.
func (s *Store) SplitMerge(ctx context.Context, m domain.IssueMerge) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE psirt_issue_merges SET split_by = $2, split_at = $3, split_reason = $4 WHERE id = $1 AND split_at IS NULL`,
		m.ID, m.SplitBy, m.SplitAt.UTC(), m.SplitReason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return app.ErrConcurrent
	}
	return nil
}

// IssueSurvivor names the issue that absorbed id.
func (s *Store) IssueSurvivor(ctx context.Context, id domain.IssueID) (domain.IssueID, bool, error) {
	var up string
	err := s.pool.QueryRow(ctx, `SELECT survivor_id FROM psirt_issue_merges WHERE absorbed_id = $1 AND split_at IS NULL`,
		string(id)).Scan(&up)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return domain.IssueID(up), true, nil
}

func collectIssueIDs(rows pgx.Rows, err error) ([]domain.IssueID, error) {
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.IssueID, error) {
		var id string
		err := row.Scan(&id)
		return domain.IssueID(id), err
	})
}

// IssueFamily lists root and every issue absorbed into it, directly or not, root first.
func (s *Store) IssueFamily(ctx context.Context, root domain.IssueID) ([]domain.IssueID, error) {
	return collectIssueIDs(s.pool.Query(ctx, `
		WITH RECURSIVE down(id, depth) AS (
			SELECT $1::text, 0
			UNION ALL
			SELECT m.absorbed_id, down.depth + 1 FROM psirt_issue_merges m JOIN down ON m.survivor_id = down.id
			 WHERE m.split_at IS NULL AND down.depth < $2)
		SELECT id FROM down GROUP BY id ORDER BY min(depth), id`, string(root), mergeDepthLimit))
}

// IssueMerges lists every merge, in force or split, that names one of the issues, oldest first.
func (s *Store) IssueMerges(ctx context.Context, ids []domain.IssueID) ([]domain.IssueMerge, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mergeColumns+` FROM psirt_issue_merges
		 WHERE survivor_id = ANY($1) OR absorbed_id = ANY($1) ORDER BY id`, issueKeys(ids))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.IssueMerge, error) { return scanMerge(row) })
}

func issueKeys(ids []domain.IssueID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// IssueCases lists the cases of the issues, open ones first.
func (s *Store) IssueCases(ctx context.Context, ids []domain.IssueID) ([]app.CaseSummary, error) {
	return s.listCases(ctx, `c.issue_id = ANY($1)`, issueKeys(ids))
}

// IssueCVEs lists the CVEs a case on the issue reads: its own CVEs in force, then those of every
// issue absorbed into it that has no case of its own, or whose case a consolidation closed into
// another (D14). The founding CVE comes first.
func (s *Store) IssueCVEs(ctx context.Context, id domain.IssueID) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE down(id, depth) AS (
			SELECT $1::text, 0
			UNION ALL
			SELECT m.absorbed_id, down.depth + 1 FROM psirt_issue_merges m JOIN down ON m.survivor_id = down.id
			 WHERE m.split_at IS NULL AND down.depth < $2
			   AND NOT EXISTS (SELECT 1 FROM psirt_cases c WHERE c.issue_id = m.absorbed_id
			                   AND NOT EXISTS (SELECT 1 FROM psirt_case_consolidations k WHERE k.duplicate_case = c.id AND k.undone_at IS NULL)))
		SELECT i.key FROM down JOIN psirt_issue_identifiers i ON i.issue_id = down.id
		 WHERE i.kind = 'cve' AND i.ended_at IS NULL
		 GROUP BY i.key ORDER BY min(down.depth), bool_or(i.founding) DESC, min(i.id)`, string(id), mergeDepthLimit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// References lists what the issues and their cases point at (app.PSIRTReferences): the CVEs
// and advisories held in force, and every CVE a case or an exposure was ever about.
func (s *Store) References(ctx context.Context) (app.PSIRTReferences, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT key FROM psirt_issue_identifiers WHERE kind = 'cve' AND ended_at IS NULL
		UNION SELECT issue_key FROM psirt_cases WHERE issue_kind = 'cve'
		UNION SELECT cve FROM psirt_exposures WHERE cve <> ''
		ORDER BY 1`)
	if err != nil {
		return app.PSIRTReferences{}, err
	}
	cves, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return app.PSIRTReferences{}, err
	}
	rows, err = s.pool.Query(ctx, `
		SELECT DISTINCT source, key FROM psirt_issue_identifiers WHERE kind = 'advisory' AND ended_at IS NULL
		ORDER BY 1, 2`)
	if err != nil {
		return app.PSIRTReferences{}, err
	}
	advisories, err := pgx.CollectRows(rows, pgx.RowToStructByPos[app.AdvisoryRef])
	if err != nil {
		return app.PSIRTReferences{}, err
	}
	return app.PSIRTReferences{CVEs: cves, Advisories: advisories}, nil
}

// caseOfCVEs is the query that picks, for each CVE of the text array named by param, the case
// that reads it: the nearest case up the merges from the issue that holds the CVE in force. A
// case whose own CVE is the one asked is found with no identifier at all, so a case written
// before issues existed is still found. A duplicate a consolidation closed is never the answer:
// its survivor is, up the merges. It answers (cve, case_id), one row per CVE that has one.
func caseOfCVEs(param string) string {
	return `
	WITH RECURSIVE up(cve, id, depth) AS (
		SELECT key, issue_id, 0 FROM psirt_issue_identifiers WHERE kind = 'cve' AND key = ANY(` + param + `) AND ended_at IS NULL
		UNION ALL
		SELECT up.cve, m.survivor_id, up.depth + 1 FROM psirt_issue_merges m JOIN up ON m.absorbed_id = up.id
		 WHERE m.split_at IS NULL AND up.depth < ` + strconv.Itoa(mergeDepthLimit) + `),
	found(cve, case_id, depth, opened_at) AS (
		SELECT up.cve, c.id, up.depth, c.opened_at FROM up JOIN psirt_cases c ON c.issue_id = up.id
		 WHERE NOT EXISTS (SELECT 1 FROM psirt_case_consolidations k WHERE k.duplicate_case = c.id AND k.undone_at IS NULL)
		UNION ALL
		SELECT c.issue_key, c.id, -1, c.opened_at FROM psirt_cases c WHERE c.issue_kind = 'cve' AND c.issue_key = ANY(` + param + `)
		   AND NOT EXISTS (SELECT 1 FROM psirt_case_consolidations k WHERE k.duplicate_case = c.id AND k.undone_at IS NULL))
	SELECT DISTINCT ON (cve) cve, case_id FROM found ORDER BY cve, depth, opened_at DESC`
}

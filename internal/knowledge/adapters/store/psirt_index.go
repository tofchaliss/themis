package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The PSIRT source records, their history and the world CVE index (EDR-PSIRT-02 step I1),
// migration 000015. A statement row is immutable once written except for Themis's own
// observation columns; "which statement is current" is the partial unique index. The enrichment
// queue (step I2, migration 000016) is those observation columns on the current rows.

var (
	_ app.SourceRecordStore = (*Store)(nil)
	_ app.WorldIndexStore   = (*Store)(nil)
	_ app.EnrichQueueStore  = (*Store)(nil)
)

// ApplyStatements stores a batch of statements in ONE transaction, each by the rule of
// domain.DecideStatement. It is idempotent: the same batch again moves last_seen_at and writes
// no history row. A write never touches another source's record — the key carries the source.
func (s *Store) ApplyStatements(ctx context.Context, writes []app.StatementWrite, seenAt time.Time) (app.ApplyCounts, error) {
	var counts app.ApplyCounts
	if len(writes) == 0 {
		return counts, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return counts, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, w := range writes {
		outcome, known, err := applyStatement(ctx, tx, w, seenAt.UTC())
		if err != nil {
			return app.ApplyCounts{}, err
		}
		switch {
		case !known:
			counts.Skipped++
		case outcome == domain.StatementCreated:
			counts.Created++
		case outcome == domain.StatementRevised:
			counts.Revised++
		case outcome == domain.StatementUnchanged:
			counts.Unchanged++
		case outcome == domain.StatementHistory:
			counts.History++
		default:
			counts.Repeated++
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return app.ApplyCounts{}, err
	}
	return counts, nil
}

// applyStatement applies one statement. known is false when the write is KnownOnly and Themis
// holds no record for it: nothing is written.
func applyStatement(ctx context.Context, tx pgx.Tx, w app.StatementWrite, seenAt time.Time) (domain.StatementOutcome, bool, error) {
	st := w.Statement
	// One writer per source record at a time, so two runs cannot both insert a current row.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"psirt-source-record\x1f"+st.Source+"\x1f"+st.SourceID); err != nil {
		return "", false, err
	}
	var (
		currentID      int64
		currentDigest  string
		currentContent string
		currentSeen    time.Time
	)
	err := tx.QueryRow(ctx, `SELECT statement_id, digest, content, first_seen_at FROM psirt_source_statements
		WHERE source = $1 AND source_id = $2 AND superseded_at IS NULL`, st.Source, st.SourceID).
		Scan(&currentID, &currentDigest, &currentContent, &currentSeen)
	hasCurrent := true
	if errors.Is(err, pgx.ErrNoRows) {
		hasCurrent = false
	} else if err != nil {
		return "", false, err
	}
	if !hasCurrent && w.KnownOnly {
		return "", false, nil
	}
	digest := st.Digest()
	incoming := domain.StatementOrder{Modified: st.Modified, Published: st.Published, FirstSeen: seenAt}
	var current domain.StatementOrder
	lastWritten := currentDigest
	if hasCurrent && digest != currentDigest {
		cur, err := domain.ParseSourceStatement([]byte(currentContent))
		if err != nil {
			return "", false, err
		}
		current = domain.StatementOrder{Modified: cur.Modified, Published: cur.Published, FirstSeen: currentSeen.UTC()}
		if err := tx.QueryRow(ctx, `SELECT digest FROM psirt_source_statements
			WHERE source = $1 AND source_id = $2 ORDER BY statement_id DESC LIMIT 1`, st.Source, st.SourceID).Scan(&lastWritten); err != nil {
			return "", false, err
		}
	}
	outcome := domain.DecideStatement(digest, incoming, hasCurrent, currentDigest, current, lastWritten)
	switch outcome {
	case domain.StatementUnchanged:
		_, err = tx.Exec(ctx, `UPDATE psirt_source_statements SET last_seen_at = $2, read_count = read_count + 1
			WHERE statement_id = $1`, currentID, seenAt)
	case domain.StatementRepeated:
		_, err = tx.Exec(ctx, `UPDATE psirt_source_statements SET last_seen_at = $3, read_count = read_count + 1
			WHERE statement_id = (SELECT max(statement_id) FROM psirt_source_statements WHERE source = $1 AND source_id = $2)`,
			st.Source, st.SourceID, seenAt)
	case domain.StatementRevised:
		if _, err = tx.Exec(ctx, `UPDATE psirt_source_statements SET superseded_at = $2 WHERE statement_id = $1`, currentID, seenAt); err == nil {
			err = insertStatement(ctx, tx, st, digest, seenAt, nil, w.Enrich)
		}
	case domain.StatementHistory:
		// Older than the current statement: history from the moment it is written, and
		// history never waits in the queue.
		err = insertStatement(ctx, tx, st, digest, seenAt, &seenAt, false)
	default: // created
		err = insertStatement(ctx, tx, st, digest, seenAt, nil, w.Enrich)
	}
	return outcome, true, err
}

// insertStatement writes one history row, its assertions, and an index line for every CVE it
// names that no source had named before. enrich puts the new row into the enrichment queue.
func insertStatement(ctx context.Context, tx pgx.Tx, st domain.SourceStatement, digest string, seenAt time.Time, supersededAt *time.Time, enrich bool) error {
	state := domain.EnrichNone
	if enrich {
		state = domain.EnrichPending
	}
	var id int64
	err := tx.QueryRow(ctx, `INSERT INTO psirt_source_statements
		(source, source_id, digest, content, published_at, modified_at, status, score, severity, first_seen_at, last_seen_at, superseded_at, enrichment_state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, $12) RETURNING statement_id`,
		st.Source, st.SourceID, digest, string(st.Canonical()), instantOrNull(st.Published), instantOrNull(st.Modified),
		st.Status, st.Score, st.Severity, seenAt, supersededAt, state).Scan(&id)
	if err != nil {
		return err
	}
	for _, cve := range st.CVEs {
		if _, err := tx.Exec(ctx, `INSERT INTO psirt_statement_cves (statement_id, cve_id) VALUES ($1, $2)`, id, cve); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO psirt_index_lines (cve_id, first_named_source, first_named_statement_id, first_named_at)
			VALUES ($1, $2, $3, $4) ON CONFLICT (cve_id) DO NOTHING`, cve, st.Source, id, seenAt); err != nil {
			return err
		}
	}
	return nil
}

// instantOrNull is the query-column copy of a stated time: NULL when the source stated none or
// stated one that cannot be ordered. The digested text stays in content either way.
func instantOrNull(t domain.StatedTime) *time.Time {
	if !t.Ordered {
		return nil
	}
	v := t.Instant
	return &v
}

// worldRecordsSQL selects every current link of the CVEs a sub-select names: the lines of a
// window, each with all its sources.
const worldRecordsSQL = `
	SELECT a.cve_id, st.statement_id, st.content, st.first_seen_at, st.last_seen_at, l.first_named_source, l.first_named_at,
	       st.enrichment_state IN ('pending', 'recheck')
	  FROM psirt_statement_cves a
	  JOIN psirt_source_statements st ON st.statement_id = a.statement_id AND st.superseded_at IS NULL
	  JOIN psirt_index_lines l ON l.cve_id = a.cve_id
	 WHERE a.cve_id IN (%s)
	 ORDER BY a.cve_id, st.source, st.source_id`

func (s *Store) worldRecords(ctx context.Context, which string, arg any) ([]app.WorldRecord, error) {
	rows, err := s.pool.Query(ctx, fmt.Sprintf(worldRecordsSQL, which), arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.WorldRecord
	for rows.Next() {
		var (
			r       app.WorldRecord
			content string
		)
		if err := rows.Scan(&r.CVE, &r.StatementID, &content, &r.FirstSeenAt, &r.LastSeenAt, &r.FirstNamedBy, &r.FirstNamedAt, &r.Waiting); err != nil {
			return nil, err
		}
		if r.Statement, err = domain.ParseSourceStatement([]byte(content)); err != nil {
			return nil, err
		}
		r.FirstSeenAt, r.LastSeenAt, r.FirstNamedAt = r.FirstSeenAt.UTC(), r.LastSeenAt.UTC(), r.FirstNamedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// WorldRecordsPublishedSince returns every current link of every CVE that some current source
// record published at or after since: the lines of a window, each with all its sources.
func (s *Store) WorldRecordsPublishedSince(ctx context.Context, since time.Time) ([]app.WorldRecord, error) {
	return s.worldRecords(ctx, `
		SELECT a2.cve_id FROM psirt_statement_cves a2
		  JOIN psirt_source_statements s2 ON s2.statement_id = a2.statement_id
		 WHERE s2.superseded_at IS NULL AND s2.published_at >= $1`, since)
}

// WorldRecordsModifiedSince is the same for every CVE that some current source record changed
// at or after since.
func (s *Store) WorldRecordsModifiedSince(ctx context.Context, since time.Time) ([]app.WorldRecord, error) {
	return s.worldRecords(ctx, `
		SELECT a2.cve_id FROM psirt_statement_cves a2
		  JOIN psirt_source_statements s2 ON s2.statement_id = a2.statement_id
		 WHERE s2.superseded_at IS NULL AND s2.modified_at >= $1`, since)
}

// WorldRecordsOf is the same for the given CVEs, whatever their dates.
func (s *Store) WorldRecordsOf(ctx context.Context, cves []string) ([]app.WorldRecord, error) {
	if len(cves) == 0 {
		return nil, nil
	}
	return s.worldRecords(ctx, `SELECT unnest($1::text[])`, cves)
}

// CardedCVEs returns which of the given CVEs the estate holds a card for, in one query.
func (s *Store) CardedCVEs(ctx context.Context, cves []string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT cve FROM faultlines WHERE cve = ANY($1)`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out[cve] = struct{}{}
	}
	return out, rows.Err()
}

// KnownExploitedCVEs returns which of the given CVEs the estate's card says are known
// exploited (the reconciled view's KEV signal), in one query.
func (s *Store) KnownExploitedCVEs(ctx context.Context, cves []string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT cve FROM faultlines WHERE cve = ANY($1) AND COALESCE((view->>'kev')::boolean, false)`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out[cve] = struct{}{}
	}
	return out, rows.Err()
}

// IngestCheckpoint returns one walk's checkpoint; found is false before its first stored slice.
func (s *Store) IngestCheckpoint(ctx context.Context, source string, walk app.IngestWalk) (app.IngestCheckpoint, bool, error) {
	cp := app.IngestCheckpoint{Source: source, Walk: walk}
	err := s.pool.QueryRow(ctx, `SELECT covered_from, covered_up_to FROM psirt_ingest_checkpoints
		WHERE source = $1 AND walk = $2`, source, string(walk)).Scan(&cp.CoveredFrom, &cp.CoveredUpTo)
	if errors.Is(err, pgx.ErrNoRows) {
		return app.IngestCheckpoint{}, false, nil
	}
	if err != nil {
		return app.IngestCheckpoint{}, false, err
	}
	cp.CoveredFrom, cp.CoveredUpTo = cp.CoveredFrom.UTC(), cp.CoveredUpTo.UTC()
	return cp, true, nil
}

// SaveIngestCheckpoint upserts a walk's checkpoint. Once a walk has a checkpoint its start is
// kept and its upper bound only ever moves forward, whatever the caller passes: a checkpoint
// that went back would hide a gap.
func (s *Store) SaveIngestCheckpoint(ctx context.Context, cp app.IngestCheckpoint) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO psirt_ingest_checkpoints (source, walk, covered_from, covered_up_to, updated_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (source, walk) DO UPDATE
		  SET covered_up_to = GREATEST(psirt_ingest_checkpoints.covered_up_to, EXCLUDED.covered_up_to),
		      updated_at = now()`,
		cp.Source, string(cp.Walk), cp.CoveredFrom.UTC(), cp.CoveredUpTo.UTC())
	return err
}

// ExtendIngestCheckpointBack moves a walk's covered start back to from, for the history run
// (PSIRT-BACKFILL-1); it never moves it forward, and the upper bound is untouched.
func (s *Store) ExtendIngestCheckpointBack(ctx context.Context, source string, walk app.IngestWalk, from time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE psirt_ingest_checkpoints
		   SET covered_from = LEAST(covered_from, $3), updated_at = now()
		 WHERE source = $1 AND walk = $2`, source, string(walk), from.UTC())
	return err
}

// RequeueForEnrichment puts every current record of source that is not waiting back into the
// enrichment queue, due now, for the history run's identity step (PSIRT-IDENTITY-BACKFILL-1).
// Only Themis's own observation columns move; no history row is written.
func (s *Store) RequeueForEnrichment(ctx context.Context, source string) (int, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE psirt_source_statements
		   SET enrichment_state = 'pending', enrichment_next_at = NULL, enrichment_failures = 0, enrichment_error = ''
		 WHERE source = $1 AND superseded_at IS NULL AND enrichment_state NOT IN ('pending', 'recheck')`, source)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// IngestCheckpoints returns every checkpoint, by source then walk.
func (s *Store) IngestCheckpoints(ctx context.Context) ([]app.IngestCheckpoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT source, walk, covered_from, covered_up_to FROM psirt_ingest_checkpoints ORDER BY source, walk`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.IngestCheckpoint
	for rows.Next() {
		var cp app.IngestCheckpoint
		var walk string
		if err := rows.Scan(&cp.Source, &walk, &cp.CoveredFrom, &cp.CoveredUpTo); err != nil {
			return nil, err
		}
		cp.Walk, cp.CoveredFrom, cp.CoveredUpTo = app.IngestWalk(walk), cp.CoveredFrom.UTC(), cp.CoveredUpTo.UTC()
		out = append(out, cp)
	}
	return out, rows.Err()
}

const ingestHealthColumns = `source, last_attempt_at, last_success_at, last_reconciled_at, last_error, consecutive_failures`

func scanIngestHealth(row pgx.Row) (app.IngestHealth, error) {
	var h app.IngestHealth
	var attempt, success, reconciled *time.Time
	if err := row.Scan(&h.Source, &attempt, &success, &reconciled, &h.LastError, &h.ConsecutiveFailures); err != nil {
		return app.IngestHealth{}, err
	}
	h.LastAttemptAt, h.LastSuccessAt, h.LastReconciledAt = timeOrZero(attempt), timeOrZero(success), timeOrZero(reconciled)
	return h, nil
}

func timeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func zeroAsNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	v := t.UTC()
	return &v
}

// IngestHealth returns one source's run state; found is false before its first run.
func (s *Store) IngestHealth(ctx context.Context, source string) (app.IngestHealth, bool, error) {
	h, err := scanIngestHealth(s.pool.QueryRow(ctx, `SELECT `+ingestHealthColumns+` FROM psirt_ingest_health WHERE source = $1`, source))
	if errors.Is(err, pgx.ErrNoRows) {
		return app.IngestHealth{}, false, nil
	}
	return h, err == nil, err
}

// SaveIngestHealth upserts one source's run state.
func (s *Store) SaveIngestHealth(ctx context.Context, h app.IngestHealth) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO psirt_ingest_health (`+ingestHealthColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (source) DO UPDATE
		  SET last_attempt_at = EXCLUDED.last_attempt_at, last_success_at = EXCLUDED.last_success_at,
		      last_reconciled_at = EXCLUDED.last_reconciled_at, last_error = EXCLUDED.last_error,
		      consecutive_failures = EXCLUDED.consecutive_failures`,
		h.Source, zeroAsNull(h.LastAttemptAt), zeroAsNull(h.LastSuccessAt), zeroAsNull(h.LastReconciledAt), h.LastError, h.ConsecutiveFailures)
	return err
}

// IngestHealthRows returns every source's run state, by source.
func (s *Store) IngestHealthRows(ctx context.Context) ([]app.IngestHealth, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+ingestHealthColumns+` FROM psirt_ingest_health ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.IngestHealth
	for rows.Next() {
		h, err := scanIngestHealth(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// EnrichDue returns up to limit waiting records due at now, in the total order of D3.7: scored
// before unscored; the record's own score, descending; published, descending; modified,
// descending; the CVE id, ascending. A record that names several CVEs is one item per CVE, and
// each item says how many CVEs its record names and whether the CVE's own record (one whose
// source id is the CVE id) is already stored by any source.
func (s *Store) EnrichDue(ctx context.Context, now time.Time, limit int) ([]app.EnrichItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT st.statement_id, a.cve_id, st.content, st.enrichment_state, st.enrichment_failures,
		       (SELECT count(*) FROM psirt_statement_cves n WHERE n.statement_id = st.statement_id),
		       EXISTS (SELECT 1 FROM psirt_statement_cves o
		                 JOIN psirt_source_statements os ON os.statement_id = o.statement_id
		                WHERE o.cve_id = a.cve_id AND os.superseded_at IS NULL AND upper(os.source_id) = a.cve_id)
		  FROM psirt_source_statements st
		  JOIN psirt_statement_cves a ON a.statement_id = st.statement_id
		 WHERE st.superseded_at IS NULL
		   AND st.enrichment_state IN ('pending', 'recheck')
		   AND (st.enrichment_next_at IS NULL OR st.enrichment_next_at <= $1)
		 ORDER BY (st.score > 0) DESC, st.score DESC, st.published_at DESC NULLS LAST,
		          st.modified_at DESC NULLS LAST, a.cve_id ASC
		 LIMIT $2`, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.EnrichItem
	for rows.Next() {
		var (
			it      app.EnrichItem
			content string
		)
		if err := rows.Scan(&it.StatementID, &it.CVE, &content, &it.State, &it.Failures, &it.Siblings, &it.HasOwnRecord); err != nil {
			return nil, err
		}
		if it.Target, err = domain.ParseSourceStatement([]byte(content)); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// SaveEnrichResult writes what one lookup left on its waiting record. Only Themis's own
// observation columns move; the statement's content and digest are untouched. A record
// superseded while it was asked about is left as it is: its successor waits in its own right.
func (s *Store) SaveEnrichResult(ctx context.Context, r app.EnrichResult) error {
	_, err := s.pool.Exec(ctx, `UPDATE psirt_source_statements
		   SET enrichment_state = $2, enrichment_failures = $3, enrichment_error = $4,
		       enrichment_at = $5, enrichment_next_at = $6
		 WHERE statement_id = $1 AND superseded_at IS NULL`,
		r.StatementID, r.State, r.Failures, r.Error, r.At.UTC(), zeroAsNull(r.NextAt))
	return err
}

// EnrichCounts returns the size of the queue.
func (s *Store) EnrichCounts(ctx context.Context) (app.EnrichCounts, error) {
	var c app.EnrichCounts
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE enrichment_state = 'pending'),
		       count(*) FILTER (WHERE enrichment_state = 'recheck'),
		       count(*) FILTER (WHERE enrichment_failures > 0)
		  FROM psirt_source_statements
		 WHERE superseded_at IS NULL AND enrichment_state IN ('pending', 'recheck')`).
		Scan(&c.Pending, &c.Recheck, &c.Failing)
	return c, err
}

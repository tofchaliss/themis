package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/knowledge/app"
	"github.com/themis-project/themis/internal/knowledge/domain"
)

// The alias list and the stored associations of the PSIRT ladder (EDR-PSIRT-02 step I3),
// migration 000017. An alias statement is never rewritten: a later statement about the same
// pair ends it. An association is never deleted: it is retired, and reactivated under the id
// it was born with.

var (
	_ app.CandidateStore    = (*Store)(nil)
	_ app.AssociationReader = (*Store)(nil)
	_ app.AliasStore        = (*Store)(nil)
)

// IndexNames returns, per CVE of the index, what its live source records say it affects. A
// record that is rejected or withdrawn names nothing, and a CVE none of whose live records
// names anything is left out. The canonical content omits an absent list, so both keys are
// read as optional.
//
// The names of the CVE's own records are kept apart from the names of the records that only
// name the CVE (a vendor advisory), with whether an own record is live and its earliest
// publication time: the pass ties an advisory's names only while the CVE is new. Every live
// record is read for that, also one that names nothing, because an own record without names
// is still what says the CVE is old.
func (s *Store) IndexNames(ctx context.Context) ([]app.IndexLineNames, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.cve_id, st.source_id, st.published_at,
		       ARRAY(SELECT jsonb_array_elements_text(st.content::jsonb -> 'affected')),
		       ARRAY(SELECT jsonb_array_elements_text(st.content::jsonb -> 'packages'))
		  FROM psirt_statement_cves a
		  JOIN psirt_source_statements st ON st.statement_id = a.statement_id
		 WHERE st.superseded_at IS NULL AND st.status = $1
		 ORDER BY a.cve_id, st.source, st.source_id`, domain.SourceStatusPublished)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.IndexLineNames
	// keep drops the last line when no record of it named anything.
	keep := func() {
		if n := len(out); n > 0 {
			if l := out[n-1]; len(l.Affected)+len(l.Packages)+len(l.NamedAffected)+len(l.NamedPackages) == 0 {
				out = out[:n-1]
			}
		}
	}
	for rows.Next() {
		var (
			cve, sourceID      string
			published          *time.Time
			affected, packages []string
		)
		if err := rows.Scan(&cve, &sourceID, &published, &affected, &packages); err != nil {
			return nil, err
		}
		if n := len(out); n == 0 || out[n-1].CVE != cve {
			keep()
			out = append(out, app.IndexLineNames{CVE: cve})
		}
		line := &out[len(out)-1]
		if !(domain.SourceStatement{SourceID: sourceID}).OwnRecordOf(cve) {
			line.NamedAffected = append(line.NamedAffected, affected...)
			line.NamedPackages = append(line.NamedPackages, packages...)
			continue
		}
		line.HasOwnRecord = true
		if published != nil && (line.OwnPublished.IsZero() || published.Before(line.OwnPublished)) {
			line.OwnPublished = published.UTC()
		}
		line.Affected = append(line.Affected, affected...)
		line.Packages = append(line.Packages, packages...)
	}
	keep()
	return out, rows.Err()
}

// IndexEngineTies returns the engine's live (not retired) matches of the CVEs that have an
// index line: rung 1 of the ladder, read from Knowledge's own correlation.
func (s *Store) IndexEngineTies(ctx context.Context) ([]app.EngineTie, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.cve, m.release_id, m.component_purl, m.component_name
		  FROM faultline_matches m
		  JOIN faultlines f ON f.id = m.faultline_id
		  JOIN psirt_index_lines l ON l.cve_id = f.cve
		 WHERE m.retired_at IS NULL
		 ORDER BY f.cve, m.release_id, m.component_purl`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.EngineTie
	for rows.Next() {
		var t app.EngineTie
		if err := rows.Scan(&t.CVE, &t.ReleaseID, &t.ComponentPURL, &t.ComponentName); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// associationColumns are the columns of psirt_associations under the alias "a". Every query
// that scans an association selects them and then ONE more expression: the reason code of the
// engine's own match, or ” where the query does not read the match table.
const associationColumns = `a.association_id, a.cve_id, a.release_id, a.component_key, a.component_name, a.component_purl,
	a.component_identity, a.product_id, a.product_name, a.rung, a.previous_rung, a.matched_on, a.matched_field,
	a.source_vendor, a.source_name, a.first_associated_at, a.rung_since, a.retired_at, a.retire_cause,
	a.check_requested_at, a.check_requested_by, a.judged_at, a.judged_code, a.judged_reason,
	a.judged_card_version, a.judged_inventory_version, a.judged_generation, a.judge_pending`

func scanAssociations(rows pgx.Rows) ([]domain.Association, error) {
	defer rows.Close()
	var out []domain.Association
	for rows.Next() {
		var (
			a                          domain.Association
			retired, requested, judged *time.Time
		)
		if err := rows.Scan(&a.ID, &a.Key.CVE, &a.Key.ReleaseID, &a.Key.ComponentKey, &a.ComponentName, &a.ComponentPURL,
			&a.ComponentIdentity, &a.ProductID, &a.ProductName, &a.Evidence.Rung, &a.PreviousRung, &a.Evidence.MatchedOn, &a.Evidence.Field,
			&a.Evidence.SourceVendor, &a.Evidence.SourceName, &a.FirstAssociatedAt, &a.RungSince, &retired, &a.RetireCause,
			&requested, &a.CheckRequestedBy, &judged, &a.Judgement.Code, &a.Judgement.Reason,
			&a.Judgement.CardVersion, &a.Judgement.InventoryVersion, &a.Judgement.Generation, &a.Judgement.Pending,
			&a.EngineCode); err != nil {
			return nil, err
		}
		a.FirstAssociatedAt, a.RungSince, a.RetiredAt = a.FirstAssociatedAt.UTC(), a.RungSince.UTC(), timeOrZero(retired)
		a.CheckRequestedAt, a.Judgement.JudgedAt = timeOrZero(requested), timeOrZero(judged)
		out = append(out, a)
	}
	return out, rows.Err()
}

// Associations returns every stored association, retired ones included.
func (s *Store) Associations(ctx context.Context) ([]domain.Association, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+associationColumns+`, '' FROM psirt_associations a ORDER BY a.association_id`)
	if err != nil {
		return nil, err
	}
	return scanAssociations(rows)
}

// ActiveAssociations returns the associations in force of the given CVEs. A tie on rung 1 is
// read with the reason code of the engine's own live match of that component (step I4 part 2):
// the version verdict of a match is the match table's, and is never copied onto the tie.
func (s *Store) ActiveAssociations(ctx context.Context, cves []string) ([]domain.Association, error) {
	if len(cves) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+associationColumns+`, COALESCE(m.verdict_reason_code, '')
		  FROM psirt_associations a
		  LEFT JOIN faultlines f ON a.rung = $2 AND f.cve = a.cve_id
		  LEFT JOIN faultline_matches m ON m.faultline_id = f.id AND m.release_id = a.release_id
		       AND m.component_purl = a.component_purl AND m.retired_at IS NULL
		 WHERE a.cve_id = ANY($1) AND a.retired_at IS NULL
		 ORDER BY a.cve_id, a.rung, a.product_name, a.component_name, a.release_id, a.association_id`, cves, domain.RungMatch)
	if err != nil {
		return nil, err
	}
	return scanAssociations(rows)
}

// AssociatedSince returns the CVEs that have a tie in force first found at or after since:
// what is new to the estate in a window, whatever the publish date (EDR-PSIRT-02 D8).
func (s *Store) AssociatedSince(ctx context.Context, since time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT cve_id FROM psirt_associations
		 WHERE retired_at IS NULL AND first_associated_at >= $1 ORDER BY cve_id`, since.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ApplyAssociationChanges writes the changes of one pass in ONE transaction: a pass is seen
// whole or not at all. A new row gets its id here, once; an update or a retirement writes the
// row it names and never another, so an id keeps meaning one association for its whole life.
func (s *Store) ApplyAssociationChanges(ctx context.Context, changes []domain.AssociationChange) error {
	if len(changes) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := &pgx.Batch{}
	entered := make([]domain.Association, 0, len(changes))
	for i := range changes {
		c := changes[i]
		a := c.Association
		if c.Kind != domain.ChangeRetire {
			entered = append(entered, a)
		}
		if c.Kind == domain.ChangeCreate {
			idx := len(entered) - 1
			batch.Queue(`
				INSERT INTO psirt_associations (cve_id, release_id, component_key, component_name, component_purl,
				       component_identity, product_id, product_name, rung, previous_rung, matched_on, matched_field,
				       source_vendor, source_name, first_associated_at, rung_since, retired_at, retire_cause)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
				RETURNING association_id`,
				a.Key.CVE, a.Key.ReleaseID, a.Key.ComponentKey, a.ComponentName, a.ComponentPURL,
				a.ComponentIdentity, a.ProductID, a.ProductName, a.Evidence.Rung, a.PreviousRung, a.Evidence.MatchedOn, a.Evidence.Field,
				a.Evidence.SourceVendor, a.Evidence.SourceName, a.FirstAssociatedAt, a.RungSince, zeroAsNull(a.RetiredAt), a.RetireCause).
				QueryRow(func(row pgx.Row) error { return row.Scan(&entered[idx].ID) })
			continue
		}
		batch.Queue(`
			UPDATE psirt_associations
			   SET component_name = $2, component_purl = $3, component_identity = $4, product_id = $5, product_name = $6,
			       rung = $7, previous_rung = $8, matched_on = $9, matched_field = $10, source_vendor = $11, source_name = $12,
			       rung_since = $13, retired_at = $14, retire_cause = $15
			 WHERE association_id = $1`,
			a.ID, a.ComponentName, a.ComponentPURL, a.ComponentIdentity, a.ProductID, a.ProductName,
			a.Evidence.Rung, a.PreviousRung, a.Evidence.MatchedOn, a.Evidence.Field, a.Evidence.SourceVendor, a.Evidence.SourceName,
			a.RungSince, zeroAsNull(a.RetiredAt), a.RetireCause)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return err
	}
	// The state each tie is in after the pass, recorded once ever in the same transaction
	// (D9): a new tie, a change of rung and a reactivation all land here, and a state the tie
	// already entered stores and tells nothing.
	for _, a := range entered {
		if err := s.enterAssociationState(ctx, tx, a); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

const aliasColumns = `alias_id, source_vendor, source_name, component_identity, state, actor_id, set_at, reason, ended_at, ended_by, end_cause`

func scanAlias(row pgx.Row) (domain.Alias, error) {
	var (
		a     domain.Alias
		ended *time.Time
	)
	err := row.Scan(&a.ID, &a.Pair.SourceVendor, &a.Pair.SourceName, &a.Pair.ComponentIdentity, &a.State, &a.ActorID, &a.SetAt, &a.Reason,
		&ended, &a.EndedBy, &a.EndCause)
	a.SetAt, a.EndedAt = a.SetAt.UTC(), timeOrZero(ended)
	return a, err
}

// SetAlias records a statement and ends the one in force for the same pair, in one
// transaction, so one statement per pair is in force at every moment and the history stays.
func (s *Store) SetAlias(ctx context.Context, a domain.Alias) (domain.Alias, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Alias{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		UPDATE psirt_aliases SET ended_at = $4, ended_by = $5, end_cause = $6
		 WHERE source_vendor = $1 AND source_name = $2 AND component_identity = $3 AND ended_at IS NULL`,
		a.Pair.SourceVendor, a.Pair.SourceName, a.Pair.ComponentIdentity, a.SetAt, a.ActorID, domain.AliasEndSuperseded); err != nil {
		return domain.Alias{}, err
	}
	saved, err := scanAlias(tx.QueryRow(ctx, `
		INSERT INTO psirt_aliases (source_vendor, source_name, component_identity, state, actor_id, set_at, reason)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING `+aliasColumns,
		a.Pair.SourceVendor, a.Pair.SourceName, a.Pair.ComponentIdentity, a.State, a.ActorID, a.SetAt, a.Reason))
	if err != nil {
		return domain.Alias{}, err
	}
	return saved, tx.Commit(ctx)
}

// Aliases lists the statements in force, newest first; with includeEnded also the ended ones.
func (s *Store) Aliases(ctx context.Context, includeEnded bool) ([]domain.Alias, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aliasColumns+` FROM psirt_aliases
		 WHERE $1 OR ended_at IS NULL ORDER BY set_at DESC, alias_id DESC`, includeEnded)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Alias
	for rows.Next() {
		a, err := scanAlias(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AliasesInForce returns the statements that count: what a pass asks the alias book.
func (s *Store) AliasesInForce(ctx context.Context) ([]domain.Alias, error) {
	return s.Aliases(ctx, false)
}

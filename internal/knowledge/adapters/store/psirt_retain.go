package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/knowledge/app"
)

var _ app.PSIRTRetainStore = (*Store)(nil)

// PruneIndex removes the PSIRT source records whose last activity is before cutoff, with every
// version and link, and the index lines only they name (EDR-PSIRT-02 O1, O5; PSIRT-RETAIN-1).
//
// A record's last activity is the newest of its current version's published date, modified date
// and last read, so a record a backfill stores today is kept 13 months from today whatever its
// publish date. Never removed, whatever the age:
//   - a line with any tie (psirt_associations, in force or retired: its history is a trail), a
//     card (faultlines), a card fetch (psirt_card_gathers), or a CVE Governance points at;
//   - a record that names such a line in any version, or first named a line that stays, or is
//     an advisory Governance points at.
//
// The two sets are settled in rounds: a line goes only if every record that names it goes, and
// a record goes only if every line it names goes. All of it is one transaction.
func (s *Store) PruneIndex(ctx context.Context, cutoff time.Time, keep app.PSIRTReferences) (app.PruneReport, error) {
	var rep app.PruneReport
	advSources, advIDs := make([]string, 0, len(keep.Advisories)), make([]string, 0, len(keep.Advisories))
	for _, a := range keep.Advisories {
		advSources, advIDs = append(advSources, a.Source), append(advIDs, a.ID)
	}
	cves := append([]string{}, keep.CVEs...)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			CREATE TEMP TABLE prune_rec ON COMMIT DROP AS
			SELECT st.source, st.source_id FROM psirt_source_statements st
			 WHERE st.superseded_at IS NULL
			   AND GREATEST(COALESCE(st.published_at, '-infinity'), COALESCE(st.modified_at, '-infinity'), st.last_seen_at) < $1
			   AND NOT EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS k(source, id)
			                    WHERE k.source = st.source AND k.id = st.source_id)`,
			cutoff, advSources, advIDs); err != nil {
			return err
		}
		// What each record names: every CVE any of its versions links, and every line it first named.
		if _, err := tx.Exec(ctx, `
			CREATE TEMP TABLE prune_names ON COMMIT DROP AS
			SELECT DISTINCT st.source, st.source_id, c.cve_id
			  FROM psirt_source_statements st JOIN psirt_statement_cves c ON c.statement_id = st.statement_id
			 WHERE EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id)
			UNION
			SELECT st.source, st.source_id, l.cve_id
			  FROM psirt_index_lines l JOIN psirt_source_statements st ON st.statement_id = l.first_named_statement_id
			 WHERE EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			CREATE TEMP TABLE prune_cve ON COMMIT DROP AS
			SELECT DISTINCT n.cve_id FROM prune_names n
			 WHERE NOT (n.cve_id = ANY($1::text[]))
			   AND NOT EXISTS (SELECT 1 FROM psirt_associations a WHERE a.cve_id = n.cve_id)
			   AND NOT EXISTS (SELECT 1 FROM faultlines f WHERE f.cve = n.cve_id)
			   AND NOT EXISTS (SELECT 1 FROM psirt_card_gathers g WHERE g.cve_id = n.cve_id)`, cves); err != nil {
			return err
		}
		// Each round only shrinks the two sets, so the rounds end.
		for {
			// A line some kept record names, or first named by one, stays.
			lines, err := tx.Exec(ctx, `
				DELETE FROM prune_cve p WHERE EXISTS (
					SELECT 1 FROM psirt_statement_cves c JOIN psirt_source_statements st ON st.statement_id = c.statement_id
					 WHERE c.cve_id = p.cve_id
					   AND NOT EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id))
				OR EXISTS (
					SELECT 1 FROM psirt_index_lines l JOIN psirt_source_statements st ON st.statement_id = l.first_named_statement_id
					 WHERE l.cve_id = p.cve_id
					   AND NOT EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id))`)
			if err != nil {
				return err
			}
			// A record that names a line that stays, stays.
			records, err := tx.Exec(ctx, `
				DELETE FROM prune_rec r WHERE EXISTS (
					SELECT 1 FROM prune_names n
					 WHERE n.source = r.source AND n.source_id = r.source_id
					   AND NOT EXISTS (SELECT 1 FROM prune_cve p WHERE p.cve_id = n.cve_id))`)
			if err != nil {
				return err
			}
			if lines.RowsAffected() == 0 && records.RowsAffected() == 0 {
				break
			}
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM prune_rec`).Scan(&rep.Records); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM psirt_statement_cves c USING psirt_source_statements st
			 WHERE c.statement_id = st.statement_id
			   AND EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id)`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM psirt_index_lines l WHERE EXISTS (SELECT 1 FROM prune_cve p WHERE p.cve_id = l.cve_id)`)
		if err != nil {
			return err
		}
		rep.Lines = int(tag.RowsAffected())
		tag, err = tx.Exec(ctx, `
			DELETE FROM psirt_source_statements st
			 WHERE EXISTS (SELECT 1 FROM prune_rec r WHERE r.source = st.source AND r.source_id = st.source_id)`)
		rep.Statements = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return app.PruneReport{}, err
	}
	return rep, nil
}

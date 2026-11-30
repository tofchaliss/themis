package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/themis-project/themis/internal/registry/app"
	"github.com/themis-project/themis/internal/registry/domain"
)

var _ app.BuildConnectionStore = (*Store)(nil)

// AppendBuildConnection records one change of a Product's build connection (EDR-REBUILD-01
// D47) as its next revision. Insert only. The revision is taken inside the insert, and the
// unique constraint on (product, revision) makes two writers at once fail one of them.
func (s *Store) AppendBuildConnection(ctx context.Context, r domain.BuildConnectionRecord) (domain.BuildConnectionRecord, error) {
	var connection *string
	if !r.Removed {
		text := string(r.Connection)
		connection = &text
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO registry_build_connections (product_id, revision, connection, removed, actor, via, recorded_at)
		SELECT $1, COALESCE(MAX(revision), 0) + 1, $2, $3, $4, $5, $6
		FROM registry_build_connections WHERE product_id = $1
		RETURNING revision`,
		r.ProductID, connection, r.Removed, r.Actor, r.Via, r.At).Scan(&r.Revision)
	if err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	return r, nil
}

// BuildConnectionHistory lists one Product's records, newest first.
func (s *Store) BuildConnectionHistory(ctx context.Context, productID string) ([]domain.BuildConnectionRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT product_id, revision, connection, removed, actor, via, recorded_at FROM registry_build_connections
		WHERE product_id = $1 ORDER BY revision DESC`, productID)
	if err != nil {
		return nil, err
	}
	return scanBuildConnections(rows)
}

// CurrentBuildConnections lists the latest record of every Product whose latest record is not
// a removal, ordered by product id.
func (s *Store) CurrentBuildConnections(ctx context.Context) ([]domain.BuildConnectionRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT product_id, revision, connection, removed, actor, via, recorded_at FROM (
			SELECT DISTINCT ON (product_id) * FROM registry_build_connections
			ORDER BY product_id, revision DESC) latest
		WHERE NOT removed ORDER BY product_id`)
	if err != nil {
		return nil, err
	}
	return scanBuildConnections(rows)
}

func scanBuildConnections(rows pgx.Rows) ([]domain.BuildConnectionRecord, error) {
	defer rows.Close()
	var out []domain.BuildConnectionRecord
	for rows.Next() {
		var r domain.BuildConnectionRecord
		var connection *string
		if err := rows.Scan(&r.ProductID, &r.Revision, &connection, &r.Removed, &r.Actor, &r.Via, &r.At); err != nil {
			return nil, err
		}
		if connection != nil {
			r.Connection = []byte(*connection)
		}
		r.At = r.At.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

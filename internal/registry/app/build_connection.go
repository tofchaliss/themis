package app

import (
	"context"
	"errors"
	"time"

	"github.com/themis-project/themis/internal/registry/domain"
)

// The build connection of a Product (EDR-REBUILD-01 D47). Registry stores it and serves it;
// a build connector reads it. Registry contacts no build server and starts nothing.

var (
	// ErrBuildConnectionsUnavailable is returned when no build connection store is wired.
	ErrBuildConnectionsUnavailable = errors.New("registry: build connections are not enabled on this node")
	// ErrNoBuildConnection is returned when the connection to remove does not exist.
	ErrNoBuildConnection = errors.New("registry: this product has no build connection")
)

// BuildConnectionStore is the append-only build connection store.
type BuildConnectionStore interface {
	// AppendBuildConnection records one change as the Product's next revision and returns the
	// record with that revision set.
	AppendBuildConnection(ctx context.Context, r domain.BuildConnectionRecord) (domain.BuildConnectionRecord, error)
	// BuildConnectionHistory lists one Product's records, newest first.
	BuildConnectionHistory(ctx context.Context, productID string) ([]domain.BuildConnectionRecord, error)
	// CurrentBuildConnections lists the latest record of every Product that has a connection
	// now (a removed one is left out), ordered by product id.
	CurrentBuildConnections(ctx context.Context) ([]domain.BuildConnectionRecord, error)
}

// WithBuildConnections wires the build connection store and the clock that stamps each change.
func (s *RegistryService) WithBuildConnections(store BuildConnectionStore, now func() time.Time) *RegistryService {
	s.connections, s.connectionClock = store, now
	return s
}

// SetBuildConnection records a new connection value for a Product.
func (s *RegistryService) SetBuildConnection(ctx context.Context, productID string, raw []byte, actor, via string) (domain.BuildConnectionRecord, error) {
	if s.connections == nil {
		return domain.BuildConnectionRecord{}, ErrBuildConnectionsUnavailable
	}
	rec, err := domain.NewBuildConnectionRecord(productID, raw, actor, via, s.connectionClock())
	if err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	if err := s.exists(ctx, domain.TagProduct, productID); err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	return s.connections.AppendBuildConnection(ctx, rec)
}

// RemoveBuildConnection records the removal of a Product's connection. A connector then starts
// no build for the Product. ErrNoBuildConnection when there is none.
func (s *RegistryService) RemoveBuildConnection(ctx context.Context, productID, actor, via string) (domain.BuildConnectionRecord, error) {
	if s.connections == nil {
		return domain.BuildConnectionRecord{}, ErrBuildConnectionsUnavailable
	}
	rec, err := domain.NewBuildConnectionRemoval(productID, actor, via, s.connectionClock())
	if err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	if err := s.exists(ctx, domain.TagProduct, productID); err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	hist, err := s.connections.BuildConnectionHistory(ctx, productID)
	if err != nil {
		return domain.BuildConnectionRecord{}, err
	}
	if len(hist) == 0 || hist[0].Removed {
		return domain.BuildConnectionRecord{}, ErrNoBuildConnection
	}
	return s.connections.AppendBuildConnection(ctx, rec)
}

// BuildConnectionHistory lists one Product's recorded changes, newest first.
func (s *RegistryService) BuildConnectionHistory(ctx context.Context, productID string) ([]domain.BuildConnectionRecord, error) {
	if s.connections == nil {
		return nil, ErrBuildConnectionsUnavailable
	}
	if err := s.exists(ctx, domain.TagProduct, productID); err != nil {
		return nil, err
	}
	return s.connections.BuildConnectionHistory(ctx, productID)
}

// BuildConnections lists the connection in force of every Product that has one. It is what a
// build connector reads.
func (s *RegistryService) BuildConnections(ctx context.Context) ([]domain.BuildConnectionRecord, error) {
	if s.connections == nil {
		return nil, ErrBuildConnectionsUnavailable
	}
	return s.connections.CurrentBuildConnections(ctx)
}

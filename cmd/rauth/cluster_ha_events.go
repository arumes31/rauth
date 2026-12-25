package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"rauth/internal/hahealth"
)

// haEventKeep caps the persisted HA change history per cluster.
const haEventKeep = 200

type haEventStore struct {
	pool    *pgxpool.Pool
	cluster string
}

func (s *haEventStore) record(e hahealth.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO cluster_ha_events(cluster_id,observed_at,kind,from_value,to_value) VALUES($1,$2,$3,$4,$5)`, s.cluster, e.At, e.Kind, e.From, e.To); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM cluster_ha_events WHERE cluster_id=$1 AND id NOT IN (SELECT id FROM cluster_ha_events WHERE cluster_id=$1 ORDER BY id DESC LIMIT $2)`, s.cluster, haEventKeep)
		return err
	})
	if err != nil {
		slog.Warn("HA event not persisted", "kind", e.Kind, "error", err)
	}
}

// recent returns the newest events, oldest first.
func (s *haEventStore) recent(ctx context.Context) ([]hahealth.Event, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT observed_at,kind,from_value,to_value FROM (SELECT * FROM cluster_ha_events WHERE cluster_id=$1 ORDER BY id DESC LIMIT $2) e ORDER BY id`, s.cluster, hahealth.MaxEvents)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (hahealth.Event, error) {
		var e hahealth.Event
		return e, row.Scan(&e.At, &e.Kind, &e.From, &e.To)
	})
}

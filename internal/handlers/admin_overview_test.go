package handlers

import (
	"testing"
	"time"

	"rauth/internal/eventstore"
)

func TestBuildHeadline(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	p := func(ago time.Duration, action string, n uint64) eventstore.TrafficPoint {
		return eventstore.TrafficPoint{Time: now.Add(-ago), Action: action, Count: n}
	}
	if h := buildHeadline([]eventstore.TrafficPoint{p(30*time.Hour, "authenticated", 5)}, now, 30*time.Minute); h != nil {
		t.Fatalf("no traffic today should hide the headline, got %+v", h)
	}
	h := buildHeadline([]eventstore.TrafficPoint{
		p(time.Hour, "authenticated", 6), p(2*time.Hour, "bypass", 3), p(3*time.Hour, "blocked", 1),
		p(30*time.Hour, "authenticated", 1), p(30*time.Hour, "login_required", 1),
		p(72*time.Hour, "blocked", 100), // older than the comparison window
	}, now, 30*time.Minute)
	if h == nil || h.Total != 10 || h.AllowRate != 90 || !h.HasPrior || h.Change != 40 || h.AbsChange() != 40 {
		t.Fatalf("unexpected headline %+v", h)
	}
	h = buildHeadline([]eventstore.TrafficPoint{p(time.Hour, "blocked", 1), p(30*time.Hour, "bypass", 1)}, now, 30*time.Minute)
	if h.Change != -100 || h.AbsChange() != 100 {
		t.Fatalf("unexpected drop %+v", h)
	}
}

func TestBuildSparkline(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	bars := buildSparkline([]int{0, 1, 0, 0, 0, 0, 4}, now)
	if len(bars) != 7 || bars[6].Day != "Mon 14 Dec" || bars[0].Day != "Tue 8 Dec" {
		t.Fatalf("bad labels %+v", bars)
	}
	if bars[0].Height != 0 || bars[1].Height != 25 || bars[6].Height != 100 {
		t.Fatalf("bad heights %+v", bars)
	}
	if b := buildSparkline(make([]int, 7), now); b[0].Height != 0 {
		t.Fatalf("all zero must stay flat %+v", b)
	}
}

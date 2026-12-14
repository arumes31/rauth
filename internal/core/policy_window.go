package core

import (
	"errors"
	"strings"
	"sync"
	"time"
)

var errWindow = errors.New("time window must be HH:MM-HH:MM with different start and end and a valid IANA time zone")

// parseClock returns minutes after midnight for a canonical "HH:MM".
func parseClock(raw string) (int, bool) {
	if len(raw) != 5 || raw[2] != ':' {
		return 0, false
	}
	t, err := time.Parse("15:04", raw)
	if err != nil {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

var windowZones sync.Map // zone name -> *time.Location

func windowLocation(name string) (*time.Location, error) {
	if loc, ok := windowZones.Load(name); ok {
		return loc.(*time.Location), nil
	}
	// LoadLocation itself rejects "..", absolute and backslash names.
	if name == "" || name == "Local" || len(name) > 64 || strings.HasPrefix(name, "/") {
		return nil, errWindow
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, errWindow
	}
	windowZones.Store(name, loc)
	return loc, nil
}

// DefaultWindowZone is the server's IANA zone, pinned at save time so every
// node evaluates the window in the same zone. Falls back to UTC.
func DefaultWindowZone() string {
	if name := time.Local.String(); name != "Local" && name != "" {
		if _, err := windowLocation(name); err == nil {
			return name
		}
	}
	return "UTC"
}

func normalizeWindow(p *RulePolicy) error {
	if p.WindowStart == "" && p.WindowEnd == "" {
		if p.WindowZone != "" {
			return errWindow
		}
		return nil
	}
	start, ok1 := parseClock(p.WindowStart)
	end, ok2 := parseClock(p.WindowEnd)
	if !ok1 || !ok2 || start == end {
		return errWindow
	}
	if _, err := windowLocation(p.WindowZone); err != nil {
		return err
	}
	return nil
}

// windowAllows reports whether now falls inside [start, end) in the rule's
// zone; start > end is an overnight window. An unreadable window denies.
func (p RulePolicy) windowAllows(now time.Time) bool {
	start, ok1 := parseClock(p.WindowStart)
	end, ok2 := parseClock(p.WindowEnd)
	loc, err := windowLocation(p.WindowZone)
	if !ok1 || !ok2 || err != nil || start == end {
		return false
	}
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	if start < end {
		return minute >= start && minute < end
	}
	return minute >= start || minute < end
}

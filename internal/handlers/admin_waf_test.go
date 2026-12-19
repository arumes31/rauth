package handlers

import (
	"rauth/internal/core"
	"strings"
	"testing"
)

func TestWAFCustomIDStaysValidAndUnique(t *testing.T) {
	var rules []core.WAFRule
	name := strings.Repeat("Very long rule name ", 5)
	for range 15 {
		id := wafCustomID(name, rules)
		if len(id) > 48 {
			t.Fatalf("id too long: %q", id)
		}
		for _, r := range rules {
			if r.ID == id {
				t.Fatalf("duplicate id %q", id)
			}
		}
		rules = append(rules, core.WAFRule{ID: id})
	}
	if got := wafCustomID("!!!", nil); got != "custom-rule" {
		t.Fatalf("empty slug: %q", got)
	}
}

package core

import (
	"testing"
	"time"
)

func TestRulePolicyWindowAllows(t *testing.T) {
	at := func(clock string) time.Time {
		parsed, err := time.Parse("2006-01-02 15:04:05", "2026-03-10 "+clock)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.UTC()
	}
	day := RulePolicy{WindowStart: "08:00", WindowEnd: "17:30", WindowZone: "UTC"}
	night := RulePolicy{WindowStart: "22:00", WindowEnd: "06:00", WindowZone: "UTC"}
	cases := []struct {
		name   string
		policy RulePolicy
		now    time.Time
		want   bool
	}{
		{"day start inclusive", day, at("08:00:00"), true},
		{"day before start", day, at("07:59:59"), false},
		{"day inside", day, at("12:00:00"), true},
		{"day last minute", day, at("17:29:59"), true},
		{"day end exclusive", day, at("17:30:00"), false},
		{"night start inclusive", night, at("22:00:00"), true},
		{"night before midnight", night, at("23:59:59"), true},
		{"night midnight", night, at("00:00:00"), true},
		{"night before end", night, at("05:59:00"), true},
		{"night end exclusive", night, at("06:00:00"), false},
		{"night midday", night, at("12:00:00"), false},
		{"zone applied", RulePolicy{WindowStart: "08:00", WindowEnd: "09:00", WindowZone: "Asia/Tokyo"}, at("23:30:00"), true}, // 08:30 JST
		{"start equals end denies", RulePolicy{WindowStart: "08:00", WindowEnd: "08:00", WindowZone: "UTC"}, at("08:00:00"), false},
		{"bad zone denies", RulePolicy{WindowStart: "08:00", WindowEnd: "09:00", WindowZone: "Nowhere/City"}, at("08:30:00"), false},
		{"bad clock denies", RulePolicy{WindowStart: "8:00", WindowEnd: "09:00", WindowZone: "UTC"}, at("08:30:00"), false},
	}
	for _, tc := range cases {
		if got := tc.policy.windowAllows(tc.now); got != tc.want {
			t.Errorf("%s: windowAllows = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNormalizeRulePolicyWindow(t *testing.T) {
	valid := []RulePolicy{
		{},
		{WindowStart: "00:00", WindowEnd: "23:59", WindowZone: "UTC"},
		{WindowStart: "22:00", WindowEnd: "06:00", WindowZone: "Europe/Vienna"},
	}
	for _, p := range valid {
		if _, err := NormalizeRulePolicy(p); err != nil {
			t.Errorf("%+v: unexpected error %v", p, err)
		}
	}
	invalid := []RulePolicy{
		{WindowStart: "08:00", WindowZone: "UTC"},
		{WindowStart: "08:00", WindowEnd: "08:00", WindowZone: "UTC"},
		{WindowStart: "24:00", WindowEnd: "08:00", WindowZone: "UTC"},
		{WindowStart: "08:00", WindowEnd: "09:60", WindowZone: "UTC"},
		{WindowStart: "8:00", WindowEnd: "09:00", WindowZone: "UTC"},
		{WindowStart: "08:00", WindowEnd: "09:00"},
		{WindowStart: "08:00", WindowEnd: "09:00", WindowZone: "Local"},
		{WindowStart: "08:00", WindowEnd: "09:00", WindowZone: "../etc/passwd"},
		{WindowStart: "08:00", WindowEnd: "09:00", WindowZone: "/etc/localtime"},
		{WindowZone: "UTC"},
	}
	for _, p := range invalid {
		if _, err := NormalizeRulePolicy(p); err == nil {
			t.Errorf("%+v: expected error", p)
		}
	}
	if err := ValidateRuleAction(BypassAllow, RulePolicy{RequirePasskey: true}); err == nil {
		t.Error("passkey on a Public rule must be rejected")
	}
	if err := ValidateRuleAction(BypassDeny, RulePolicy{RequirePasskey: true}); err != nil {
		t.Error(err)
	}
	if !(RulePolicy{RequirePasskey: true}).Restricted() || !(RulePolicy{WindowStart: "08:00"}).Restricted() {
		t.Error("passkey and window rules must be evaluated before session authorization")
	}
}

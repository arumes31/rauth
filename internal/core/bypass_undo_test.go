package core

import (
	"strings"
	"testing"
	"time"
)

func TestRuleUndoToken(t *testing.T) {
	old := ServerSecret
	ServerSecret = "undo-test-secret-undo-test-secret"
	t.Cleanup(func() { ServerSecret = old })
	now := time.Unix(1_800_000_000, 0)
	rule := BypassRule{Rule: "app.example.com/admin", Action: BypassDeny, Note: "n", RulePolicy: RulePolicy{RequirePasskey: true}}
	token, err := SealRuleUndo(rule, "root", now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenRuleUndo(token, "root", now.Add(RuleUndoTTL))
	if err != nil || got.Rule != rule.Rule || got.Action != rule.Action || !got.RequirePasskey || got.Note != "n" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := OpenRuleUndo(token, "other", now); err == nil {
		t.Error("another admin must not restore the rule")
	}
	if _, err := OpenRuleUndo(token, "root", now.Add(RuleUndoTTL+time.Second)); err == nil {
		t.Error("expired token accepted")
	}
	payload, sig, _ := strings.Cut(token, ".")
	if _, err := OpenRuleUndo(payload+"x."+sig, "root", now); err == nil {
		t.Error("tampered token accepted")
	}
	if _, err := OpenRuleUndo(payload, "root", now); err == nil {
		t.Error("unsigned token accepted")
	}
}

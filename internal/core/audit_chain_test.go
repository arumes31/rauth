package core

import "testing"

func TestVerifyAuditRows(t *testing.T) {
	chain := func(n int) []auditChainRow {
		var rows []auditChainRow
		var prev []byte
		for i := 1; i <= n; i++ {
			r := auditChainRow{id: int64(i), ts: int64(i), action: "A", username: "u", ip: "1.2.3.4", details: `{"k": 1}`, prev: prev}
			r.hash = auditHash(prev, r.ts, r.action, r.username, r.ip, r.details)
			prev = r.hash
			rows = append(rows, r)
		}
		return rows
	}
	legacy := auditChainRow{id: 0, action: "OLD"}

	tests := []struct {
		name   string
		rows   func() []auditChainRow
		want   AuditChainStatus
		wantOK bool
	}{
		{"intact", func() []auditChainRow { return chain(3) }, AuditChainStatus{Checked: 3}, true},
		{"legacy rows before chain", func() []auditChainRow { return append([]auditChainRow{legacy}, chain(2)...) }, AuditChainStatus{Checked: 2}, true},
		{"only legacy rows", func() []auditChainRow { return []auditChainRow{legacy} }, AuditChainStatus{}, false},
		{"pruned head is anchored", func() []auditChainRow { return chain(4)[2:] }, AuditChainStatus{Checked: 2}, true},
		{"edited content", func() []auditChainRow { r := chain(3); r[1].username = "evil"; return r }, AuditChainStatus{Checked: 1, BrokenID: 2}, false},
		{"deleted middle row", func() []auditChainRow { r := chain(3); return []auditChainRow{r[0], r[2]} }, AuditChainStatus{Checked: 1, BrokenID: 3}, false},
		{"unchained row after chain", func() []auditChainRow {
			r := chain(2)
			return []auditChainRow{r[0], {id: 9, action: "X"}, r[1]}
		}, AuditChainStatus{Checked: 2, Unchained: 1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := verifyAuditRows(tt.rows())
			if got != tt.want || got.OK() != tt.wantOK {
				t.Fatalf("got %+v ok=%v, want %+v ok=%v", got, got.OK(), tt.want, tt.wantOK)
			}
		})
	}
}

func TestAuditChainInPostgres(t *testing.T) {
	setupPG(t)
	for i := 0; i < 3; i++ {
		LogAudit("CHAIN", "u", "1.2.3.4", map[string]interface{}{"n": i, "z": "a", "a": []int{1}})
	}
	st, err := VerifyAuditChain(Ctx, 100)
	if err != nil || !st.OK() || st.Checked != 3 {
		t.Fatalf("intact chain: %+v %v", st, err)
	}
	logs, err := FilterAuditLogs(AuditFilter{Actor: "u", ActionPrefix: "CHA"}, 10)
	if err != nil || len(logs) != 3 {
		t.Fatalf("filter: %d %v", len(logs), err)
	}
	if _, err := PG.Exec(Ctx, "UPDATE audit_logs SET username = 'x' WHERE id = (SELECT min(id) + 1 FROM audit_logs)"); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditChain(Ctx, 0); err == nil {
		t.Fatal("window 0 accepted")
	}
	if st, _ := VerifyAuditChain(Ctx, 100); st.BrokenID == 0 {
		t.Fatalf("tampering not detected: %+v", st)
	}
}

func TestAuditText(t *testing.T) {
	if got := auditText("a\x00b\xffc"); got != "a�bc" {
		t.Fatalf("got %q", got)
	}
}

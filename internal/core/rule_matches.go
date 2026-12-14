package core

import (
	"sync"
	"time"
)

// Last-match times per rule text, kept in memory on this node only.
// shortcut: per node and since process start; aggregate through the cluster
// event store if rule usage across nodes is needed.
var ruleMatches = struct {
	sync.Mutex
	at map[string]int64
}{at: map[string]int64{}}

// maxRuleMatches bounds the map; rule texts of deleted rules can linger.
const maxRuleMatches = 4 * maxBypassRules

// RecordRuleMatch notes that a forward-auth request selected this rule.
func RecordRuleMatch(rule string) {
	if rule == "" {
		return
	}
	now := time.Now().Unix()
	ruleMatches.Lock()
	defer ruleMatches.Unlock()
	if _, ok := ruleMatches.at[rule]; !ok && len(ruleMatches.at) >= maxRuleMatches {
		ruleMatches.at = map[string]int64{}
	}
	ruleMatches.at[rule] = now
}

// LastRuleMatch returns the Unix time of the rule's last match (0 if none).
func LastRuleMatch(rule string) int64 {
	ruleMatches.Lock()
	defer ruleMatches.Unlock()
	return ruleMatches.at[rule]
}

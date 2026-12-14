package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// RuleUndoTTL bounds how long a deleted rule can be restored from its token.
const RuleUndoTTL = 60 * time.Second

var ErrRuleUndo = errors.New("this undo has expired; add the rule again instead")

type ruleUndo struct {
	Rule    string     `json:"rule"`
	Action  string     `json:"action"`
	Note    string     `json:"note,omitempty"`
	Policy  RulePolicy `json:"policy"`
	Admin   string     `json:"admin"`
	Expires int64      `json:"exp"`
}

func ruleUndoMAC(payload string) []byte {
	mac := hmac.New(sha256.New, hkdfKey(ServerSecret, "rauth-bypass-undo-v1"))
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

// SealRuleUndo returns a short-lived token that lets the same admin restore a
// rule they just deleted. It is signed server-side, so the restored state
// cannot be altered by the client.
func SealRuleUndo(r BypassRule, admin string, now time.Time) (string, error) {
	body, err := json.Marshal(ruleUndo{Rule: r.Rule, Action: r.Action, Note: r.Note, Policy: r.RulePolicy, Admin: admin, Expires: now.Add(RuleUndoTTL).Unix()})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(ruleUndoMAC(payload)), nil
}

// OpenRuleUndo verifies a token from SealRuleUndo for this admin.
func OpenRuleUndo(token, admin string, now time.Time) (BypassRule, error) {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || len(token) > 8192 {
		return BypassRule{}, ErrRuleUndo
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, ruleUndoMAC(payload)) {
		return BypassRule{}, ErrRuleUndo
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return BypassRule{}, ErrRuleUndo
	}
	var u ruleUndo
	if json.Unmarshal(body, &u) != nil || u.Admin != admin || now.Unix() > u.Expires {
		return BypassRule{}, ErrRuleUndo
	}
	return BypassRule{Rule: u.Rule, Action: u.Action, Note: u.Note, RulePolicy: u.Policy}, nil
}

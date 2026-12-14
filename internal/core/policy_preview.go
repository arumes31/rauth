package core

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
)

type PolicyPreview struct {
	URL     string `json:"url"`
	Source  string `json:"source"`
	Country string `json:"country"`
	Rule    string `json:"rule"`
	Public  bool   `json:"public"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	FeedID  string `json:"feed_id,omitempty"`
	Passkey bool   `json:"passkey,omitempty"`
	DryRun  bool   `json:"dry_run,omitempty"`
}

func PreviewURLPolicy(rawURL, clientIP string) (PolicyPreview, error) {
	return PreviewURLPolicyForContext(context.Background(), rawURL, clientIP)
}
func PreviewURLPolicyForContext(ctx context.Context, rawURL, clientIP string) (PolicyPreview, error) {
	if len(rawURL) > 2048 {
		return PolicyPreview{}, errors.New("URL is too long")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return PolicyPreview{}, errors.New("enter an HTTP or HTTPS URL without credentials")
	}
	ip, err := netip.ParseAddr(clientIP)
	if err != nil || ip.Zone() != "" {
		return PolicyPreview{}, errors.New("enter a valid client IP address")
	}
	p := PolicyPreview{URL: ProtectedRequestURL(u.Scheme, u.Host, u.RequestURI()), Source: ip.Unmap().String(), Allowed: true}
	p.Country = CountryCodeForContext(ctx, p.Source)
	rule, found, err := SelectBypassRuleForContext(ctx, u.Host, u.RequestURI())
	if err != nil {
		p.Allowed = false
		p.Reason = "policy_target_invalid"
		return p, nil
	}
	if !found {
		p.Reason = "login_required"
		return p, nil
	}
	p.Rule = rule.Rule
	p.Public = rule.Allows()
	decision := EvaluateRuleForContext(ctx, rule.RulePolicy, p.Source)
	p.Allowed = decision.Allowed
	p.Reason = decision.Reason
	p.FeedID = decision.FeedID
	p.Passkey, p.DryRun = rule.RequirePasskey, rule.DryRun
	// Same reason text the live feed records for this request.
	if !p.Allowed && rule.DryRun && decision.Reason != "policy_invalid" && decision.Reason != "invalid_client_ip" {
		p.Allowed = true
		p.Reason = "would_deny_" + decision.Reason
		return p, nil
	}
	if p.Allowed {
		if p.Public {
			p.Reason = "public"
		} else {
			p.Reason = "login_required"
		}
	}
	return p, nil
}

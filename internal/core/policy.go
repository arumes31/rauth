package core

import (
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

const (
	CountryAll      = "all"
	CountrySelected = "selected"
)

// invalidRulePolicy marks a stored policy that could not be read. Its mode is
// neither all nor selected, so it counts as restricted and evaluate denies
// every client with "policy_invalid".
var invalidRulePolicy = RulePolicy{CountryMode: "invalid"}

// RulePolicy restricts the winning URL rule before session authorization.
// Zero values preserve the behavior of rules created before policies existed.
type RulePolicy struct {
	DefaultFeedConfigured bool     `json:"default_feed_configured,omitempty"`
	CountryMode           string   `json:"country_mode,omitempty"`
	AllowedCountries      []string `json:"allowed_countries,omitempty"`
	AllowPrivateNetworks  bool     `json:"allow_private_networks,omitempty"`
	BlockedFeedIDs        []string `json:"blocked_feed_ids,omitempty"`
	// Worker policy schema v2 fields. They stay omitempty so a rule without
	// them serializes exactly as in schema 1 (old nodes decode strictly).
	RequirePasskey bool   `json:"require_passkey,omitempty"`
	WindowStart    string `json:"window_start,omitempty"`
	WindowEnd      string `json:"window_end,omitempty"`
	WindowZone     string `json:"window_zone,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
}

// Session auth_method values stamped at sign-in.
const (
	AuthMethodPassword = "password"
	AuthMethodPasskey  = "passkey"
)

// NeedsSchemaV2 reports whether the policy uses fields schema 1 nodes cannot read.
func (p RulePolicy) NeedsSchemaV2() bool {
	return p.RequirePasskey || p.WindowStart != "" || p.WindowEnd != "" || p.WindowZone != "" || p.DryRun
}

var errPasskeyPublic = userError("a passkey requirement needs a Login required rule: Public rules allow anonymous access")

// ValidateRuleAction rejects policy fields that contradict the rule's action.
func ValidateRuleAction(action string, p RulePolicy) error {
	if action != BypassDeny && p.RequirePasskey {
		return errPasskeyPublic
	}
	return nil
}

type CountryOption struct{ Code, Name string }

var policyCountries = buildPolicyCountries()

// Deprecated alpha-2 aliases from Unicode CLDR territoryAlias. Some split
// territories (for example SU) cannot be canonicalized to a single successor.
const obsoleteCountryAliases = " AN BU CS CT DD DY FQ FX HV JT MI NH NQ NT PC PU PZ QU RH SU TP UK VD WK YD YU ZR "

func buildPolicyCountries() []CountryOption {
	var out []CountryOption
	names := display.English.Regions()
	for a := 'A'; a <= 'Z'; a++ {
		for b := 'A'; b <= 'Z'; b++ {
			code := string([]rune{a, b})
			region, err := language.ParseRegion(code)
			if !strings.Contains(obsoleteCountryAliases, " "+code+" ") && err == nil && region.IsCountry() && !region.IsPrivateUse() && region.String() == code && region.Canonicalize() == region {
				out = append(out, CountryOption{code, names.Name(region)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func PolicyCountries() []CountryOption { return append([]CountryOption(nil), policyCountries...) }

func NormalizeRulePolicy(p RulePolicy) (RulePolicy, error) {
	p.CountryMode = strings.ToLower(strings.TrimSpace(p.CountryMode))
	if p.CountryMode == "" {
		p.CountryMode = CountryAll
	}
	if p.CountryMode != CountryAll && p.CountryMode != CountrySelected {
		return RulePolicy{}, userError("country mode must be all or selected")
	}
	if len(p.AllowedCountries) > len(policyCountries) {
		return RulePolicy{}, userError("too many selected countries")
	}
	selected := map[string]bool{}
	for _, raw := range p.AllowedCountries {
		code := strings.ToUpper(strings.TrimSpace(raw))
		valid := false
		for _, option := range policyCountries {
			if option.Code == code {
				valid = true
				break
			}
		}
		if !valid {
			return RulePolicy{}, userErrorf("invalid country code %q", raw)
		}
		selected[code] = true
	}
	p.AllowedCountries = nil
	if p.CountryMode == CountrySelected {
		if len(selected) == 0 {
			return RulePolicy{}, userError("select at least one allowed country")
		}
		for code := range selected {
			p.AllowedCountries = append(p.AllowedCountries, code)
		}
		sort.Strings(p.AllowedCountries)
	}
	ids, err := normalizeFeedIDs(p.BlockedFeedIDs)
	if err != nil {
		return RulePolicy{}, err
	}
	p.BlockedFeedIDs = ids
	if err := normalizeWindow(&p); err != nil {
		return RulePolicy{}, err
	}
	return p, nil
}

// Restricted reports whether the rule must be evaluated before session
// authorization. Dry-run rules are evaluated too (and only logged).
func (p RulePolicy) Restricted() bool {
	return (p.CountryMode != "" && p.CountryMode != CountryAll) || len(p.BlockedFeedIDs) > 0 || p.RequirePasskey || p.WindowStart != ""
}

func (p RulePolicy) CountrySummary() string {
	if p.CountryMode == "" || p.CountryMode == CountryAll {
		return "All countries"
	}
	out := "Only " + strings.Join(p.AllowedCountries, ", ")
	if p.AllowPrivateNetworks {
		out += "; private networks allowed"
	}
	return out
}

// PolicyDecision describes authorization restrictions, not application status.
type PolicyDecision struct {
	Allowed bool
	Reason  string
	FeedID  string
}

// Denies reports whether the decision refuses the request. Dry run only softens
// the rule's own restrictions; a policy that cannot be read still fails closed.
func (d PolicyDecision) Denies(dryRun bool) bool {
	return !d.Allowed && (!dryRun || d.Reason == "policy_invalid" || d.Reason == "invalid_client_ip")
}

func (p RulePolicy) Evaluate(clientIP, country string) PolicyDecision {
	return p.evaluate(clientIP, country, activeFeeds.Load())
}
func (p RulePolicy) evaluate(clientIP, country string, feeds *feedSnapshot) PolicyDecision {
	if p.WindowStart != "" && !p.windowAllows(time.Now()) {
		return PolicyDecision{Allowed: false, Reason: "outside_time_window"}
	}
	if len(p.BlockedFeedIDs) > 0 {
		ip, err := netip.ParseAddr(clientIP)
		if err != nil || ip.Zone() != "" {
			return PolicyDecision{Allowed: false, Reason: "invalid_client_ip"}
		}
		result := matchSnapshotFeeds(feeds, p.BlockedFeedIDs, ip.Unmap())
		if !result.Allowed {
			return result
		}
	}
	if p.CountryMode == "" || p.CountryMode == CountryAll {
		return PolicyDecision{Allowed: true}
	}
	if p.CountryMode != CountrySelected {
		return PolicyDecision{Allowed: false, Reason: "policy_invalid"}
	}
	ip, err := netip.ParseAddr(clientIP)
	if err != nil || ip.Zone() != "" {
		return PolicyDecision{Allowed: false, Reason: "invalid_client_ip"}
	}
	ip = ip.Unmap()
	if privateNetworkLabel(net.IP(ip.AsSlice())) != "" {
		if p.AllowPrivateNetworks {
			return PolicyDecision{Allowed: true}
		}
		return PolicyDecision{Allowed: false, Reason: "country_blocked"}
	}
	for _, allowed := range p.AllowedCountries {
		if strings.EqualFold(allowed, country) {
			return PolicyDecision{Allowed: true}
		}
	}
	return PolicyDecision{Allowed: false, Reason: "country_blocked"}
}

func (p RulePolicy) CountryCodes() string { return strings.Join(p.AllowedCountries, ",") }

// HasRestrictedBypassRulesForHost limits policy enforcement to a known target.
// Reading a claimed host here can only cause a denial; allowing a public rule
// still requires trusted, overwritten proxy metadata.
func HasRestrictedBypassRulesForHost(rawHost string) bool {
	return activeBypass.Load().restrictedForHost(rawHost)
}

func (s *bypassSet) restrictedForHost(rawHost string) bool {
	return len(s.restrictedRules(rawHost)) > 0
}

func (s *bypassSet) restrictedRules(rawHost string) []BypassRule {
	names := namedHosts(rawHost)
	var rules []BypassRule
	for _, list := range [][]BypassRule{s.env, s.ui} {
		for _, rule := range list {
			if rule.Restricted() && slices.ContainsFunc(names, rule.matchesHost) {
				rules = append(rules, rule)
			}
		}
	}
	return rules
}

func (p RulePolicy) FeedCodes() string { return strings.Join(p.BlockedFeedIDs, ",") }

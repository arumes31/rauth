package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"rauth/internal/clusterpolicy"
	"sort"
	"strings"
)

const MaxIPFeeds = clusterpolicy.MaxFeeds
const MaxFeedBytes = int(clusterpolicy.MaxFeedBytes)

// A normalized IPv6 prefix takes at most 39 address bytes plus "/128\n".
const MaxWorkerFeedPrefixes = MaxFeedBytes / 44
const MaxFeedPrefixes = MaxWorkerFeedPrefixes

// compiledIPFeed is immutable after construction. Prefix lengths are indexed
// separately so matching does not scan the complete downloaded list.
type compiledIPFeed struct {
	prefixes map[int]map[netip.Addr]struct{}
	lengths  []int
	count    int
}

func parseFeed(body []byte, allowEmpty bool) (*compiledIPFeed, []byte, error) {
	index, err := indexFeed(body, allowEmpty, MaxFeedPrefixes)
	if err != nil {
		return nil, nil, err
	}
	values := make([]string, 0, index.count)
	for bits, addresses := range index.prefixes {
		for addr := range addresses {
			values = append(values, netip.PrefixFrom(addr, bits).String())
		}
	}
	sort.Strings(values)
	return index, []byte(strings.Join(values, "\n")), nil
}

// Stored feeds only need the lookup index. Avoid sorting and re-encoding them on reload.
func indexFeed(body []byte, allowEmpty bool, limit int) (*compiledIPFeed, error) {
	if len(body) > MaxFeedBytes {
		return nil, userError("feed exceeds download size limit")
	}
	index := &compiledIPFeed{prefixes: map[int]map[netip.Addr]struct{}{}}
	// Search engines publish their crawler ranges as JSON
	// ({"prefixes":[{"ipv4Prefix":"..."}]}); read those prefixes as lines.
	if trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\ufeff"))); bytes.HasPrefix(trimmed, []byte("{")) {
		var doc struct {
			Prefixes json.RawMessage `json:"prefixes"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, userError("feed JSON is not a prefix list")
		}
		// Decode one range at a time so an array of empty objects cannot exhaust memory.
		decoder := json.NewDecoder(bytes.NewReader(doc.Prefixes))
		if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
			return nil, userError("feed JSON is not a prefix list")
		}
		var lines bytes.Buffer
		count := 0
		for decoder.More() {
			var p struct {
				IPv4 string `json:"ipv4Prefix"`
				IPv6 string `json:"ipv6Prefix"`
			}
			if err := decoder.Decode(&p); err != nil {
				return nil, userError("feed JSON is not a prefix list")
			}
			for _, v := range []string{p.IPv4, p.IPv6} {
				if v == "" {
					continue
				}
				if count >= MaxFeedPrefixes {
					return nil, userError("feed exceeds prefix limit")
				}
				count++
				lines.WriteString(v)
				lines.WriteByte('\n')
			}
		}
		body = lines.Bytes()
	}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 4096), 4096)
	line := 0
	for scanner.Scan() {
		line++
		value := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		// "#" and ";" start comments (Spamhaus uses "prefix ; SBL id").
		if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			address, e := netip.ParseAddr(value)
			if e != nil || address.Zone() != "" {
				return nil, userErrorf("invalid IP or CIDR on line %d", line)
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		address := prefix.Addr()
		if address.Zone() != "" {
			return nil, userErrorf("scoped IP on line %d", line)
		}
		if address.Is4In6() {
			if prefix.Bits() < 96 {
				return nil, userErrorf("ambiguous mapped IPv4 prefix on line %d", line)
			}
			prefix = netip.PrefixFrom(address.Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		bits := prefix.Bits()
		if _, exists := index.prefixes[bits][prefix.Addr()]; exists {
			continue
		}
		if index.count >= limit {
			return nil, userError("feed exceeds prefix limit")
		}
		index.count++
		if index.prefixes[bits] == nil {
			index.prefixes[bits] = map[netip.Addr]struct{}{}
			index.lengths = append(index.lengths, bits)
		}
		index.prefixes[bits][prefix.Addr()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, userError("feed contains an oversized or unreadable line")
	}
	if index.count == 0 && !allowEmpty {
		return nil, userError("empty feed requires explicit acceptance")
	}
	sort.Sort(sort.Reverse(sort.IntSlice(index.lengths)))
	return index, nil
}
func (f *compiledIPFeed) contains(address netip.Addr) bool {
	address = address.Unmap()
	for _, bits := range f.lengths {
		if bits > address.BitLen() {
			continue
		}
		network := netip.PrefixFrom(address, bits).Masked().Addr()
		if _, ok := f.prefixes[bits][network]; ok {
			return true
		}
	}
	return false
}

// tooWide rejects a downloaded feed holding a catch-all range, which would block
// every client. Stored snapshots skip it so one old entry cannot fail every load.
func (f *compiledIPFeed) tooWide() error {
	for bits, addresses := range f.prefixes {
		for address := range addresses {
			minBits := 16
			if address.Is4() {
				minBits = 8
			}
			if bits < minBits {
				return userErrorf("feed holds %s/%d, wider than /%d", address, bits, minBits)
			}
		}
	}
	return nil
}

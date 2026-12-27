package server

import "testing"

func TestSelectPreferredIPv6AndParsing(t *testing.T) {
	arrayJSON := []byte(`[
		{"IPAddress":"fe80::1234","SuffixOrigin":"Link","PrefixOrigin":"WellKnown","InterfaceMetric":5},
		{"IPAddress":"fd12:3456::1","SuffixOrigin":"Manual","PrefixOrigin":"Manual","InterfaceMetric":5},
		{"IPAddress":"240e:390:1111:2222::abcd","SuffixOrigin":"Random","PrefixOrigin":"RouterAdvertisement","InterfaceMetric":10},
		{"IPAddress":"240e:390:1111:2222::9999","SuffixOrigin":4,"PrefixOrigin":3,"InterfaceMetric":10},
		{"IPAddress":"240e:390:1111:2222::2222","SuffixOrigin":"Link","PrefixOrigin":"RouterAdvertisement","InterfaceMetric":50},
		{"IPAddress":"240e:390:1111:2222::1111","SuffixOrigin":"Link","PrefixOrigin":"RouterAdvertisement","InterfaceMetric":20}
	]`)
	cands := parseWindowsIPv6JSON(arrayJSON)
	got := selectPreferredIPv6(cands)
	if got != "[240e:390:1111:2222::1111]" {
		t.Fatalf("expected lowest-metric permanent global IPv6, got %q", got)
	}

	// Single JSON object emitted by PowerShell when only 1 address matches.
	singleJSON := []byte(`{"IPAddress":"2001:db8:cafe::1","SuffixOrigin":"Link","PrefixOrigin":"RouterAdvertisement","InterfaceMetric":25}`)
	gotSingle := selectPreferredIPv6(parseWindowsIPv6JSON(singleJSON))
	if gotSingle != "[2001:db8:cafe::1]" {
		t.Fatalf("expected single object IPv6, got %q", gotSingle)
	}

	// Only temporary address -> returns empty string.
	onlyTemp := []byte(`[{"IPAddress":"2001:db8::temp","SuffixOrigin":"Random","InterfaceMetric":10}]`)
	if gotTemp := selectPreferredIPv6(parseWindowsIPv6JSON(onlyTemp)); gotTemp != "" {
		t.Fatalf("expected empty when only temporary IPv6 exists, got %q", gotTemp)
	}
}

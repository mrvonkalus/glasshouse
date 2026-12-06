package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
)

type Query struct {
	IP   string `json:"ip"`
	CIDR string `json:"cidr"`
}

type Result struct {
	IPValid         bool    `json:"ipValid"`
	IPFamily        *int    `json:"ipFamily"`
	IPCanonical     *string `json:"ipCanonical"`
	IPZone          *string `json:"ipZone"`
	IPIs4In6        *bool   `json:"ipIs4In6"`
	IPError         *string `json:"ipError"`
	CIDRValid       bool    `json:"cidrValid"`
	CIDRFamily      *int    `json:"cidrFamily"`
	CIDRCanonical   *string `json:"cidrCanonical"`
	CIDRIsCanonical *bool   `json:"cidrIsCanonical"`
	CIDRError       *string `json:"cidrError"`
	PrefixContains  *bool   `json:"prefixContains"`
	MaskedContains  *bool   `json:"maskedContains"`
}

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }
func boolPtr(v bool) *bool    { return &v }

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "netip_oracle: failed reading stdin: %v\n", err)
		os.Exit(1)
	}

	var queries []Query
	if err := json.Unmarshal(raw, &queries); err != nil {
		fmt.Fprintf(os.Stderr, "netip_oracle: failed decoding JSON queries: %v\n", err)
		os.Exit(1)
	}

	results := make([]Result, len(queries))
	for i, q := range queries {
		var row Result

		addr, addrErr := netip.ParseAddr(q.IP)
		if addrErr == nil {
			row.IPValid = true
			if addr.Is4() {
				row.IPFamily = intPtr(4)
			} else {
				row.IPFamily = intPtr(6)
			}
			row.IPCanonical = strPtr(addr.String())
			if z := addr.Zone(); z != "" {
				row.IPZone = strPtr(z)
			}
			row.IPIs4In6 = boolPtr(addr.Is4In6())
		} else {
			row.IPError = strPtr(addrErr.Error())
		}

		prefix, prefErr := netip.ParsePrefix(q.CIDR)
		if prefErr == nil {
			row.CIDRValid = true
			if prefix.Addr().Is4() {
				row.CIDRFamily = intPtr(4)
			} else {
				row.CIDRFamily = intPtr(6)
			}
			masked := prefix.Masked()
			row.CIDRCanonical = strPtr(masked.String())
			row.CIDRIsCanonical = boolPtr(prefix == masked)

			if row.IPValid {
				row.PrefixContains = boolPtr(prefix.Contains(addr))
				row.MaskedContains = boolPtr(masked.Contains(addr))
			}
		} else {
			row.CIDRError = strPtr(prefErr.Error())
		}

		results[i] = row
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(results); err != nil {
		fmt.Fprintf(os.Stderr, "netip_oracle: failed encoding JSON results: %v\n", err)
		os.Exit(1)
	}
}

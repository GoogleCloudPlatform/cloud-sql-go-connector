// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cloudsql

import (
	"context"
	"fmt"
	"strings"

	"cloud.google.com/go/cloudsqlconn/errtype"
	"cloud.google.com/go/cloudsqlconn/instance"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
)

// DefaultResolver simply parses instance names.
var DefaultResolver = &ConnNameResolver{}

// ConnNameResolver simply parses instance names. Implements
// InstanceConnectionNameResolver
type ConnNameResolver struct {
}

// Resolve returns the instance name, possibly using DNS. This will return an
// instance.ConnName or an error if it was unable to resolve an instance name.
func (r *ConnNameResolver) Resolve(_ context.Context, icn string) (instanceName instance.ConnName, err error) {
	return instance.ParseConnName(icn)
}

// NetResolver groups the methods on net.Resolver that are used by the DNS
// resolver implementation. This allows an application to replace the default
// net.DefaultResolver with a custom implementation. For example: the
// application may need to connect to a specific DNS server using a specially
// configured instance of net.Resolver.
type NetResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
}

// NewDNSResolver returns a new dnsInstanceConnectionNameResolver with the
// provided resolver.
func NewDNSResolver(r NetResolver, client *sqladmin.Service) instance.ConnectionNameResolver {
	return &dnsInstanceConnectionNameResolver{
		dnsResolver: r,
		client:      client,
	}
}

// dnsInstanceConnectionNameResolver can resolve domain names into instance names using
// TXT records in DNS. Implements InstanceConnectionNameResolver
type dnsInstanceConnectionNameResolver struct {
	dnsResolver NetResolver
	client      *sqladmin.Service
}

// Resolve returns the instance name, possibly using DNS. This will return an
// instance.ConnName or an error if it was unable to resolve an instance name.
func (r *dnsInstanceConnectionNameResolver) Resolve(ctx context.Context, icn string) (instance.ConnName, error) {
	// Check if the connection name is an Instance
	cn, err := instance.ParseConnName(icn)
	if err == nil {
		return cn, nil
	}

	// Check that connection name is a valid DNS domain name.
	if !instance.IsValidDomain(icn) {
		return instance.ConnName{}, errtype.NewConfigError(
			"invalid connection name, expected PROJECT:REGION:INSTANCE "+
				"format or valid DNS domain name",
			icn,
		)
	}

	current := icn
	for depth := 0; depth < 10; depth++ {
		// Check if it matches the well-known DNS pattern directly
		if _, _, region, _, ok := instance.ParseInstanceDNSName(current); ok {
			dnsNameWithDot := current
			if !strings.HasSuffix(dnsNameWithDot, ".") {
				dnsNameWithDot += "."
			}
			db, err := retry50x(ctx, func(ctx2 context.Context) (*sqladmin.ConnectSettings, error) {
				if r.client == nil {
					return nil, fmt.Errorf("dnsresolver sqladmin api client is not initialized")
				}
				return r.client.Connect.Resolve(
					region, dnsNameWithDot).Context(ctx2).Do()
			}, exponentialBackoff)
			if err != nil {
				return instance.ConnName{}, err
			}

			// Return ConnName using the resolved connection name from the API response
			return instance.ParseConnNameWithDomainName(db.ConnectionName, icn)
		}

		// Check CNAME before TXT so a forged TXT record at a CNAME owner name
		// cannot preempt CNAME -> ResolveConnectSettings resolution. Preserve
		// any caller-supplied trailing dot so absolute FQDNs stay absolute
		// (no search domains) while relative names without a trailing dot may
		// use configured search domains.
		cnameVal, cnameErr := r.dnsResolver.LookupCNAME(ctx, current)
		if cnameErr == nil {
			normCname := NormalizeDNSName(cnameVal)
			normCurrent := NormalizeDNSName(current)
			if !strings.HasSuffix(current, ".") && strings.HasPrefix(normCname, normCurrent+".") {
				// LookupCNAME walks search domains for relative names and returns
				// matching A/AAAA owner names as canonical names; re-query as an
				// absolute FQDN so a search-domain match does not divert a
				// TXT-only lookup.
				absCname, absErr := r.dnsResolver.LookupCNAME(ctx, current+".")
				if absErr == nil {
					cnameVal = absCname
					normCname = NormalizeDNSName(cnameVal)
				} else {
					cnameErr = absErr
				}
			}
			if cnameErr == nil && normCname != normCurrent {
				cnameVal = strings.ToLower(cnameVal)
				if !instance.IsValidDomain(cnameVal) {
					return instance.ConnName{}, fmt.Errorf("invalid format for CNAME record for %q, lookup of %q", icn, current)
				}
				// Preserve any trailing dot returned by LookupCNAME so
				// subsequent CNAME-hop lookups remain absolute FQDNs.
				current = cnameVal
				continue
			}
		}

		// No CNAME found; attempt to query a TXT record.
		cn, txtErr := r.queryDNS(ctx, current, icn)
		if txtErr == nil {
			return cn, nil
		}

		if cnameErr != nil {
			return instance.ConnName{}, fmt.Errorf("no DNS record found for %q, lookup of %q. Lookup TXT error: %v Lookup CNAME error: %v", icn, current, txtErr, cnameErr)
		}
		return instance.ConnName{}, fmt.Errorf("no DNS record found for %q, lookup of %q. Lookup TXT error: %v Lookup CNAME record not found", icn, current, txtErr)
	}

	return instance.ConnName{}, errtype.NewConfigError(fmt.Sprintf("cname lookup limit exceeded (max 10) for %q", icn), icn)
}

// queryDNS attempts to resolve a TXT record for the domain name.
// The DNS TXT record's target field is used as instance name.
//
// This handles several conditions where the DNS records may be missing or
// invalid:
//   - The domain name resolves to 0 DNS records - return an error.
//   - Non-ICN TXT records (such as SPF or domain verification records) are
//     ignored; if no valid instance connection name is found, return an error.
//   - The domain name resolves to 2 or more distinct valid instance connection
//     names - fail closed and return an ambiguity error.
func (r *dnsInstanceConnectionNameResolver) queryDNS(ctx context.Context, lookupDomain, configuredDomain string) (instance.ConnName, error) {
	// Attempt to query the TXT records, preserving any trailing dot on lookupDomain.
	// This could return a partial error where both err != nil && len(records) > 0.
	records, err := r.dnsResolver.LookupTXT(ctx, lookupDomain)
	// If resolve failed and no records were found, return the error.
	if err != nil {
		return instance.ConnName{}, fmt.Errorf("unable to resolve TXT record for %q: %w", lookupDomain, err)
	}

	var perr error
	validByKey := make(map[string]instance.ConnName)
	for _, record := range records {
		// Parse the target as a CN while preserving the originally configured
		// domain name so TLS verification always validates the user-configured
		// domain rather than an untrusted CNAME target.
		cn, parseErr := instance.ParseConnNameWithDomainName(record, configuredDomain)
		if parseErr != nil {
			perr = fmt.Errorf("unable to parse TXT for %q -> %q : %w", lookupDomain, record, parseErr)
			continue
		}
		validByKey[cn.String()] = cn
	}

	if len(validByKey) == 1 {
		for _, cn := range validByKey {
			return cn, nil
		}
	}
	if len(validByKey) > 1 {
		return instance.ConnName{}, fmt.Errorf("multiple valid Cloud SQL instance connection names found in TXT records for %q", lookupDomain)
	}

	// If all the records failed to parse, return one of the parse errors
	if perr != nil {
		return instance.ConnName{}, perr
	}

	// No records were found, return an error.
	return instance.ConnName{}, fmt.Errorf("no valid TXT records found for %q", lookupDomain)
}

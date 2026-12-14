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
	"testing"

	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/mock"
)

type fakeResolver struct {
	txtEntries      map[string]string
	multiTxtEntries map[string][]string
	cnameEntries    map[string]string
	txtQueries      []string
	cnameQueries    []string
}

func (r *fakeResolver) LookupTXT(_ context.Context, name string) (addrs []string, err error) {
	r.txtQueries = append(r.txtQueries, name)
	if vals, ok := r.multiTxtEntries[name]; ok {
		return vals, nil
	}
	if val, ok := r.txtEntries[name]; ok {
		return []string{val}, nil
	}
	return nil, fmt.Errorf("no TXT resolution for %q", name)
}

func (r *fakeResolver) LookupHost(_ context.Context, name string) (addrs []string, err error) {
	return nil, fmt.Errorf("no host resolution for %q", name)
}

func (r *fakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	r.cnameQueries = append(r.cnameQueries, name)
	if val, ok := r.cnameEntries[name]; ok {
		return val, nil
	}
	return "", fmt.Errorf("no CNAME resolution for %q", name)
}

func TestDNSInstanceNameResolver_Lookup_Success_TxtRecord(t *testing.T) {
	want, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", "db.example.com")

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			txtEntries: map[string]string{
				"db.example.com": "my-project:my-region:my-instance",
			},
		},
	}
	got, err := r.Resolve(context.Background(), "db.example.com")
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}

}

func TestDNSInstanceNameResolver_Lookup_Fails_TxtRecordMissing(t *testing.T) {
	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{},
	}
	_, err := r.Resolve(context.Background(), "doesnt-exist.example.com")

	wantMsg := "unable to resolve TXT record for \"doesnt-exist.example.com\""
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("want = %v, got = %v", wantMsg, err)
	}
}

func TestDNSInstanceNameResolver_Lookup_Fails_TxtRecordMalformed(t *testing.T) {
	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			txtEntries: map[string]string{
				"malformed.example.com": "invalid-instance-name",
			},
		},
	}
	_, err := r.Resolve(context.Background(), "malformed.example.com")
	wantMsg := "unable to parse TXT for \"malformed.example.com\""
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("want = %v, got = %v", wantMsg, err)
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_DirectPSC(t *testing.T) {
	dnsName := "0123456789ab.fedcba9876543.europe-north2.sql-psc.goog"
	realConnName := "my-project:europe-north2:my-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName)

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(dnsName+".", "europe-north2", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{},
		client:      client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_DirectPSC_Permissive(t *testing.T) {
	// non-hex hash, short labels, region without hyphen
	dnsName := "g123.p.uscentral.sql-psc.goog"
	realConnName := "my-project:uscentral:my-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName)

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(dnsName+".", "uscentral", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{},
		client:      client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_CnamePSC(t *testing.T) {
	dnsName := "db.example.com"
	cnameTarget := "0123456789ab.fedcba9876543.europe-north2.sql-psc.goog"
	realConnName := "my-project:europe-north2:my-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName) // Preserves original dnsName!

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(cnameTarget+".", "europe-north2", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			cnameEntries: map[string]string{
				dnsName: cnameTarget,
			},
		},
		client: client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Fails_InvalidPattern(t *testing.T) {
	invalidDNSNames := []string{
		"0123456789ab.fedcba9876543.europe-north2.sql-psc.goog.com",   // wrong suffix domain
		"0123456789ab.fedcba9876543.europe-north2.sql-psc.goog.other", // wrong suffix
		"0123456789ab..europe-north2.sql-psc.goog",                    // empty project label
		"-abc.def.ghi.sql.goog",                                       // label starts with hyphen
		"abc-.def.ghi.sql.goog",                                       // label ends with hyphen
		"abc.def.ghi.sql-other.goog",                                  // invalid suffix type
	}

	for _, dnsName := range invalidDNSNames {
		r := dnsInstanceConnectionNameResolver{
			dnsResolver: &fakeResolver{},
		}
		_, err := r.Resolve(context.Background(), dnsName)
		if err == nil {
			t.Errorf("expected error for invalid DNS name: %q", dnsName)
		}
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_CnameChainPSC(t *testing.T) {
	dnsName := "name1.example.com"
	cname2 := "name2.example.com"
	cnameTarget := "0123456789ab.fedcba9876543.europe-north2.sql-psc.goog"
	realConnName := "my-project:europe-north2:my-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName) // Preserves original dnsName!

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(cnameTarget+".", "europe-north2", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			cnameEntries: map[string]string{
				dnsName: cname2,
				cname2:  cnameTarget,
			},
		},
		client: client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_CnameChainTxt(t *testing.T) {
	dnsName := "name1.example.com"
	cname2 := "name2.example.com"
	cname3 := "name3.example.com"
	// Preserves originally configured dnsName so TLS verification always
	// validates the user-configured domain rather than an untrusted CNAME target.
	want, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", dnsName)

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			cnameEntries: map[string]string{
				dnsName: cname2,
				cname2:  cname3,
			},
			txtEntries: map[string]string{
				cname3: "my-project:my-region:my-instance",
			},
		},
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Fails_CnameLoop(t *testing.T) {
	dnsName := "name1.example.com"
	cname2 := "name2.example.com"

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			cnameEntries: map[string]string{
				dnsName: cname2,
				cname2:  dnsName, // Loop!
			},
		},
	}
	_, err := r.Resolve(context.Background(), dnsName)
	if err == nil {
		t.Fatal("expected error due to CNAME loop")
	}
	wantMsg := "cname lookup limit exceeded"
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("want = %v, got = %v", wantMsg, err)
	}
}

func TestDNSInstanceNameResolver_Lookup_Success_GlobalCname(t *testing.T) {
	dnsName := "0123456789ab.fedcba9876543.global.sql-psc.goog"
	cnameTarget := "0123456789ab.fedcba9876543.europe-north2.sql-psc.goog"
	realConnName := "my-project:europe-north2:my-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName)

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(cnameTarget+".", "europe-north2", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{
			cnameEntries: map[string]string{
				dnsName: cnameTarget,
			},
		},
		client: client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatal("got error", err)
	}
	if got != want {
		t.Fatal("Got", got, "Want", want)
	}
}

func TestDNSInstanceNameResolver_Lookup_Fails_GlobalDirect(t *testing.T) {
	dnsName := "0123456789ab.fedcba9876543.global.sql-psc.goog"

	client, cleanup, err := mock.NewSQLAdminService(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	r := dnsInstanceConnectionNameResolver{
		dnsResolver: &fakeResolver{},
		client:      client,
	}
	_, err = r.Resolve(context.Background(), dnsName)
	if err == nil {
		t.Fatal("expected error")
	}
	wantMsg := "no DNS record found for"
	if !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("want = %v, got = %v", wantMsg, err)
	}
}

func TestDNSInstanceNameResolver_PreservesTrailingDot(t *testing.T) {
	t.Run("relative domain without trailing dot is passed through unchanged", func(t *testing.T) {
		fr := &fakeResolver{
			txtEntries: map[string]string{
				"db.example.com": "my-project:my-region:my-instance",
			},
		}
		r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
		got, err := r.Resolve(context.Background(), "db.example.com")
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if got.DomainName() != "db.example.com" {
			t.Fatalf("got DomainName %q, want %q", got.DomainName(), "db.example.com")
		}
		if len(fr.cnameQueries) != 1 || fr.cnameQueries[0] != "db.example.com" {
			t.Fatalf("LookupCNAME queries = %v, want [db.example.com]", fr.cnameQueries)
		}
		if len(fr.txtQueries) != 1 || fr.txtQueries[0] != "db.example.com" {
			t.Fatalf("LookupTXT queries = %v, want [db.example.com]", fr.txtQueries)
		}
	})

	t.Run("absolute domain with trailing dot stays absolute when no CNAME exists", func(t *testing.T) {
		// Go's net.Resolver.LookupCNAME returns the canonical name (with trailing dot)
		// when no CNAME record exists. Resolve must treat that as no-CNAME and query
		// TXT with the trailing dot preserved (without retrying without the dot).
		fr := &fakeResolver{
			cnameEntries: map[string]string{
				"db.example.com.": "db.example.com.",
			},
			txtEntries: map[string]string{
				"db.example.com.": "my-project:my-region:my-instance",
			},
		}
		r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
		got, err := r.Resolve(context.Background(), "db.example.com.")
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if got.DomainName() != "db.example.com." {
			t.Fatalf("got DomainName %q, want %q", got.DomainName(), "db.example.com.")
		}
		if len(fr.cnameQueries) != 1 || fr.cnameQueries[0] != "db.example.com." {
			t.Fatalf("LookupCNAME queries = %v, want [db.example.com.]", fr.cnameQueries)
		}
		if len(fr.txtQueries) != 1 || fr.txtQueries[0] != "db.example.com." {
			t.Fatalf("LookupTXT queries = %v, want [db.example.com.]", fr.txtQueries)
		}
	})

	t.Run("absolute domain and CNAME targets preserve trailing dot across hops", func(t *testing.T) {
		fr := &fakeResolver{
			cnameEntries: map[string]string{
				"write.cluster.global.sql-psc.goog.": "target.example.com.",
			},
			txtEntries: map[string]string{
				"target.example.com.": "my-project:my-region:my-instance",
			},
		}
		r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
		got, err := r.Resolve(context.Background(), "write.cluster.global.sql-psc.goog.")
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if got.DomainName() != "write.cluster.global.sql-psc.goog." {
			t.Fatalf("got DomainName %q, want %q", got.DomainName(), "write.cluster.global.sql-psc.goog.")
		}
		wantCname := []string{"write.cluster.global.sql-psc.goog.", "target.example.com."}
		if len(fr.cnameQueries) != len(wantCname) || fr.cnameQueries[0] != wantCname[0] || fr.cnameQueries[1] != wantCname[1] {
			t.Fatalf("LookupCNAME queries = %v, want %v", fr.cnameQueries, wantCname)
		}
		wantTxt := []string{"target.example.com."}
		if len(fr.txtQueries) != len(wantTxt) || fr.txtQueries[0] != wantTxt[0] {
			t.Fatalf("LookupTXT queries = %v, want %v", fr.txtQueries, wantTxt)
		}
	})
}

func TestDNSInstanceNameResolver_RejectsAmbiguousMultiTXT(t *testing.T) {
	t.Run("fails closed when multiple distinct valid ICNs exist", func(t *testing.T) {
		fr := &fakeResolver{
			multiTxtEntries: map[string][]string{
				"ambiguous.example.com": {
					"aaa-attacker:us-central1:rogue",
					"my-project:us-central1:victim",
				},
			},
		}
		r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
		_, err := r.Resolve(context.Background(), "ambiguous.example.com")
		if err == nil {
			t.Fatal("expected error for multiple distinct valid TXT records, got nil")
		}
		if !strings.Contains(err.Error(), "multiple valid Cloud SQL instance connection names") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("ignores non-ICN TXT records and deduplicates identical valid ICNs", func(t *testing.T) {
		want, _ := instance.ParseConnNameWithDomainName("my-project:us-central1:my-instance", "mixed.example.com")
		fr := &fakeResolver{
			multiTxtEntries: map[string][]string{
				"mixed.example.com": {
					"v=spf1 include:_spf.google.com ~all",
					"my-project:us-central1:my-instance",
					"my-project:us-central1:my-instance",
				},
			},
		}
		r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
		got, err := r.Resolve(context.Background(), "mixed.example.com")
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if got != want {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestDNSInstanceNameResolver_PrefersCNAMEOverTXT(t *testing.T) {
	dnsName := "db.example.com"
	cnameTarget := "0123456789ab.fedcba9876543.europe-north2.sql-psc.goog"
	realConnName := "victim-project:europe-north2:victim-instance"
	want, _ := instance.ParseConnNameWithDomainName(realConnName, dnsName)

	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.ResolveConnectSettingsSuccess(cnameTarget+".", "europe-north2", realConnName, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	fr := &fakeResolver{
		cnameEntries: map[string]string{
			dnsName: cnameTarget,
		},
		txtEntries: map[string]string{
			dnsName: "attacker-project:us-central1:rogue-instance",
		},
	}
	r := dnsInstanceConnectionNameResolver{
		dnsResolver: fr,
		client:      client,
	}
	got, err := r.Resolve(context.Background(), dnsName)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(fr.txtQueries) != 0 {
		t.Fatalf("expected 0 LookupTXT queries when CNAME exists, got %v", fr.txtQueries)
	}
}

func TestDNSInstanceNameResolver_LookupCNAMEEdgeCases(t *testing.T) {
	want, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", "db.example.com")
	equalStrings := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	tcs := []struct {
		desc         string
		cnameEntries map[string]string
		txtEntries   map[string]string
		wantCname    []string
		wantTxt      []string
	}{
		{
			desc: "dotless TXT-only domain ignores search-domain suffix match",
			cnameEntries: map[string]string{
				"db.example.com": "db.example.com.corp.internal.",
			},
			txtEntries: map[string]string{
				"db.example.com": "my-project:my-region:my-instance",
			},
			wantCname: []string{"db.example.com", "db.example.com."},
			wantTxt:   []string{"db.example.com"},
		},
		{
			desc: "dotless domain follows real CNAME returned by absolute lookup",
			cnameEntries: map[string]string{
				"db.example.com":  "db.example.com.corp.internal.",
				"db.example.com.": "target.example.net.",
			},
			txtEntries: map[string]string{
				"target.example.net.": "my-project:my-region:my-instance",
			},
			wantCname: []string{"db.example.com", "db.example.com.", "target.example.net."},
			wantTxt:   []string{"target.example.net."},
		},
		{
			desc: "dotless domain follows real CNAME sharing domain prefix",
			cnameEntries: map[string]string{
				"db.example.com":  "db.example.com.other.example.net.",
				"db.example.com.": "db.example.com.other.example.net.",
			},
			txtEntries: map[string]string{
				"db.example.com.other.example.net.": "my-project:my-region:my-instance",
			},
			wantCname: []string{"db.example.com", "db.example.com.", "db.example.com.other.example.net."},
			wantTxt:   []string{"db.example.com.other.example.net."},
		},
		{
			desc: "mixed-case CNAME target is lowercased while preserving trailing dot",
			cnameEntries: map[string]string{
				"db.example.com": "Target.Example.NET.",
			},
			txtEntries: map[string]string{
				"target.example.net.": "my-project:my-region:my-instance",
			},
			wantCname: []string{"db.example.com", "target.example.net."},
			wantTxt:   []string{"target.example.net."},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			fr := &fakeResolver{
				cnameEntries: tc.cnameEntries,
				txtEntries:   tc.txtEntries,
			}
			r := dnsInstanceConnectionNameResolver{dnsResolver: fr}
			got, err := r.Resolve(context.Background(), "db.example.com")
			if err != nil {
				t.Fatalf("Resolve failed: %v", err)
			}
			if got != want {
				t.Fatalf("got %v, want %v", got, want)
			}
			if !equalStrings(fr.cnameQueries, tc.wantCname) {
				t.Fatalf("LookupCNAME queries = %v, want %v", fr.cnameQueries, tc.wantCname)
			}
			if !equalStrings(fr.txtQueries, tc.wantTxt) {
				t.Fatalf("LookupTXT queries = %v, want %v", fr.txtQueries, tc.wantTxt)
			}
		})
	}
}

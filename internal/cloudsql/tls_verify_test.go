// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cloudsql

import (
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/mock"
)

func TestVerifyCertificate(t *testing.T) {
	tcs := []struct {
		desc       string
		serverName string // verify input server dns name
		icn        string // verify input instance connection name
		cn         string // cert CN
		san        string // cert SAN
		valid      bool   // wants validation to succeed
	}{
		{
			desc:  "cn match",
			icn:   "myProject:myRegion:myInstance",
			cn:    "myProject:myInstance",
			valid: true,
		},
		{
			desc:  "cn no match",
			icn:   "myProject:myRegion:badInstance",
			cn:    "myProject:myInstance",
			valid: false,
		},
		{
			desc:  "cn empty",
			icn:   "myProject:myRegion:myInstance",
			san:   "db.example.com",
			valid: false,
		},
		{
			desc:       "san match",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:myInstance",
			san:        "db.example.com",
			valid:      true,
		},
		{
			desc:       "san no match",
			serverName: "bad.example.com",
			icn:        "myProject:myRegion:myInstance",
			san:        "db.example.com",
			valid:      false,
		},
		{
			desc:       "san empty match",
			serverName: "empty.example.com",
			icn:        "myProject:myRegion:myInstance",
			cn:         "",
			valid:      false,
		},
		{
			desc:       "san match with cn present",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:myInstance",
			san:        "db.example.com",
			cn:         "myProject:myInstance",
			valid:      true,
		},
		{
			desc:       "san no match fallback to cn",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:myInstance",
			san:        "other.example.com",
			cn:         "myProject:myInstance",
			valid:      true,
		},
		{
			desc:       "san empty match fallback to cn",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:myInstance",
			cn:         "myProject:myInstance",
			valid:      true,
		},
		{
			desc:       "san no match fallback to cn and fail",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:badInstance",
			san:        "other.example.com",
			cn:         "myProject:myInstance",
			valid:      false,
		},
	}

	tlsCerts := mock.NewTLSCertificates("myProject", "myInstance", nil, time.Now().Add(time.Hour))

	for _, tc := range tcs {
		for _, useCAS := range []string{"legacy", "cas"} {
			t.Run(fmt.Sprintf(

				"%s %s", tc.desc, useCAS), func(t *testing.T) {
				var sans []string
				if tc.san != "" {
					sans = []string{tc.san}
				}
				var serverChain []*x509.Certificate
				if useCAS == "cas" {
					serverChain = tlsCerts.CreateCASServerChain(tc.cn, sans)
				} else {
					serverChain = tlsCerts.CreateServerChain(tc.cn, sans)
				}

				icn, _ := instance.ParseConnName(tc.icn)

				serverChainRaw := make([][]byte, len(serverChain))
				for i, cert := range serverChain {
					serverChainRaw[i] = cert.Raw
				}

				roots := x509.NewCertPool()
				for i := 1; i < len(serverChain); i++ {
					roots.AddCert(serverChain[i])
				}

				verifyFunc := verifyPeerCertificateFunc(tc.serverName, icn, roots, nil, useCAS == "cas", "")
				err := verifyFunc(serverChainRaw, nil)

				if err != nil && tc.valid {
					t.Fatalf("want no error, got %v", err)
				}
				if err == nil && !tc.valid {
					t.Fatal("want error, got no error")
				}

			})
		}
	}
}

func TestVerifyCertificateWithDomainNameAuthorization(t *testing.T) {
	tcs := []struct {
		desc            string
		domainName      string
		allowedDNSNames []string
		dbVersion       string
		icn             string
		cn              string
		san             string
		isCAS           bool
		valid           bool
	}{
		{
			desc:            "authorized domain name matches SAN under CAS",
			domainName:      "db.example.com",
			allowedDNSNames: []string{"abc.us-central1.sql.goog", "db.example.com"},
			icn:             "myProject:myRegion:myInstance",
			san:             "db.example.com",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "authorized domain name matches SAN case-insensitively with trailing dot",
			domainName:      "DB.EXAMPLE.COM",
			allowedDNSNames: []string{"db.example.com."},
			icn:             "myProject:myRegion:myInstance",
			san:             "db.example.com.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "trailing dot domain name matches dotless allowed DNS name",
			domainName:      "db.example.com.",
			allowedDNSNames: []string{"db.example.com"},
			icn:             "myProject:myRegion:myInstance",
			san:             "db.example.com",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "double trailing dot domain name rejected under CAS",
			domainName:      "db.example.com..",
			allowedDNSNames: []string{"db.example.com"},
			icn:             "myProject:myRegion:myInstance",
			san:             "db.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "single dot domain name rejected even if allowed list contains dot",
			domainName:      ".",
			allowedDNSNames: []string{"."},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             ".",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name with matching SAN rejected under shared CAS (no CN)",
			domainName:      "attacker.example.com",
			allowedDNSNames: []string{"victim.us-central1.sql.goog"},
			icn:             "myProject:myRegion:victim",
			san:             "attacker.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name with matching SAN and forged CN rejected under shared CAS",
			domainName:      "attacker.example.com",
			allowedDNSNames: []string{"victim.us-central1.sql.goog"},
			icn:             "myProject:myRegion:victim",
			cn:              "myProject:victim",
			san:             "attacker.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name with empty allowed list rejected under shared CAS",
			domainName:      "attacker.example.com",
			allowedDNSNames: nil,
			icn:             "myProject:myRegion:victim",
			san:             "attacker.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name under legacy internal CA passes only with matching CN",
			domainName:      "custom-txt.example.com",
			allowedDNSNames: nil,
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "custom-txt.example.com",
			isCAS:           false,
			valid:           true,
		},
		{
			desc:            "unauthorized domain name under legacy internal CA rejected when CN mismatches despite SAN match",
			domainName:      "attacker.example.com",
			allowedDNSNames: []string{"victim.us-central1.sql.goog"},
			icn:             "myProject:myRegion:victim",
			cn:              "myProject:attacker",
			san:             "attacker.example.com",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name under legacy internal CA rejected when CN is empty despite SAN match",
			domainName:      "attacker.example.com",
			allowedDNSNames: []string{"victim.us-central1.sql.goog"},
			icn:             "myProject:myRegion:victim",
			cn:              "",
			san:             "attacker.example.com",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception allows globalPrimaryDnsName with empty dnsNames under CAS",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception allows autopush globalPrimaryDnsName case-insensitively with trailing dot",
			domainName:      "PRIMARY.123456789.3DSAHUFQB8JG4.GLOBAL.SQL-PSA-AUTOPUSH.GOOG.",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa-autopush.goog.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception still rejects mismatched server cert SAN",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.999999999.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server custom domain not in metadata still rejected under CAS",
			domainName:      "db.example-customer.com",
			allowedDNSNames: []string{"victim.us-central1.sql.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:victim",
			san:             "db.example-customer.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "Postgres instance does not get SQL Server globalPrimaryDnsName exception",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "POSTGRES_15",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "MySQL instance does not get SQL Server globalPrimaryDnsName exception",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "MYSQL_8_0",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server subdomain spoof of globalPrimaryDnsName rejected under CAS",
			domainName:      "evil.primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "evil.primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized Google-managed write endpoint rejected under legacy internal CA despite matching CN",
			domainName:      "cluster1.victimproj.global.sql-psc.goog",
			allowedDNSNames: []string{"attacker.attackerproj.us-central1.sql-psc.goog"},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "attacker.attackerproj.us-central1.sql-psc.goog",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "unauthorized Google-managed regional DNS name rejected under legacy internal CA despite matching CN",
			domainName:      "victim.victimproj.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"attacker.attackerproj.us-central1.sql-psa.goog"},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "attacker.attackerproj.us-central1.sql-psa.goog",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "authorized Google-managed DNS name under legacy internal CA still falls back to matching CN when cert lacks SAN",
			domainName:      "victim.victimproj.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"victim.victimproj.us-central1.sql-psa.goog."},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "uid.myRegion.sql.goog",
			isCAS:           false,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception under legacy internal CA rejects CN fallback when server cert lacks globalPrimaryDnsName SAN",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "attacker.us-central1.sql.goog",
			isCAS:           false,
			valid:           false,
		},
	}

	tlsCerts := mock.NewTLSCertificates("myProject", "myInstance", nil, time.Now().Add(time.Hour))

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			var sans []string
			if tc.san != "" {
				sans = []string{tc.san}
			}
			var serverChain []*x509.Certificate
			if tc.isCAS {
				serverChain = tlsCerts.CreateCASServerChain(tc.cn, sans)
			} else {
				serverChain = tlsCerts.CreateServerChain(tc.cn, sans)
			}

			icn, err := instance.ParseConnNameWithDomainName(tc.icn, tc.domainName)
			if err != nil {
				t.Fatalf("ParseConnNameWithDomainName failed: %v", err)
			}

			serverChainRaw := make([][]byte, len(serverChain))
			for i, cert := range serverChain {
				serverChainRaw[i] = cert.Raw
			}

			roots := x509.NewCertPool()
			for i := 1; i < len(serverChain); i++ {
				roots.AddCert(serverChain[i])
			}

			verifyFunc := verifyPeerCertificateFunc(tc.domainName, icn, roots, tc.allowedDNSNames, tc.isCAS, tc.dbVersion)
			err = verifyFunc(serverChainRaw, nil)

			if err != nil && tc.valid {
				t.Fatalf("want no error, got %v", err)
			}
			if err == nil && !tc.valid {
				t.Fatal("want error, got no error")
			}
		})
	}
}

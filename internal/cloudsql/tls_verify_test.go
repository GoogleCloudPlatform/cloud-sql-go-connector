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
		rejectCAS  bool   // wants CAS validation to fail (no CN fallback)
	}{
		{
			desc:      "cn match",
			icn:       "myProject:myRegion:myInstance",
			cn:        "myProject:myInstance",
			valid:     true,
			rejectCAS: true,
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
			rejectCAS:  true,
		},
		{
			desc:       "san empty match fallback to cn",
			serverName: "db.example.com",
			icn:        "myProject:myRegion:myInstance",
			cn:         "myProject:myInstance",
			valid:      true,
			rejectCAS:  true,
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

				verifyFunc := verifyPeerCertificateFunc(verifyPeerCertOptions{
					serverName: tc.serverName,
					connName:   icn,
					roots:      roots,
					isCAS:      useCAS == "cas",
				})
				err := verifyFunc(serverChainRaw, nil)

				wantValid := tc.valid && !(useCAS == "cas" && tc.rejectCAS)
				if err != nil && wantValid {
					t.Fatalf("want no error, got %v", err)
				}
				if err == nil && !wantValid {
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
		serverName      string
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
			domainName:      "other.example.com",
			allowedDNSNames: []string{"instance-a.us-central1.sql.goog"},
			icn:             "myProject:myRegion:instance-a",
			san:             "other.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name with matching SAN and matching CN rejected under shared CAS",
			domainName:      "other.example.com",
			allowedDNSNames: []string{"instance-a.us-central1.sql.goog"},
			icn:             "myProject:myRegion:instance-a",
			cn:              "myProject:instance-a",
			san:             "other.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name with empty allowed list rejected under shared CAS",
			domainName:      "other.example.com",
			allowedDNSNames: nil,
			icn:             "myProject:myRegion:instance-a",
			san:             "other.example.com",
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
			domainName:      "other.example.com",
			allowedDNSNames: []string{"instance-a.us-central1.sql.goog"},
			icn:             "myProject:myRegion:instance-a",
			cn:              "myProject:instance-b",
			san:             "other.example.com",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "unauthorized domain name under legacy internal CA rejected when CN is empty despite SAN match",
			domainName:      "other.example.com",
			allowedDNSNames: []string{"instance-a.us-central1.sql.goog"},
			icn:             "myProject:myRegion:instance-a",
			cn:              "",
			san:             "other.example.com",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception allows globalPrimaryDnsName with matching project label under CAS",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception allows autopush globalPrimaryDnsName with matching project label case-insensitively",
			domainName:      "PRIMARY.123456789.3DSAHUFQB8JG4.GLOBAL.SQL-PSA-AUTOPUSH.GOOG.",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa-autopush.goog."},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa-autopush.goog.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception rejects mismatched project label under CAS",
			domainName:      "primary.123456789.project-a.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.project-b.us-central1.sql-psa.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.project-a.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception rejects mismatched project label under legacy internal CA",
			domainName:      "primary.123456789.project-a.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.project-b.us-central1.sql-psa.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "primary.123456789.project-a.global.sql-psa.goog.",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception rejects empty allowedDNSNames under CAS",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception allows empty allowedDNSNames under legacy internal CA with matching SAN",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           false,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception rejects global-only allowedDNSNames under CAS",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"cluster1.3dsahufqb8jg4.global.sql-psc.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception matches regional DNS name from serverName under CAS",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			serverName:      "inst.3dsahufqb8jg4.us-central1.sql.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           true,
		},
		{
			desc:            "SQL Server temporary exception still rejects mismatched server cert SAN",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.999999999.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server custom domain not in metadata still rejected under CAS",
			domainName:      "db.example-customer.com",
			allowedDNSNames: []string{"instance-a.us-central1.sql.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:instance-a",
			san:             "db.example-customer.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "Postgres instance does not get SQL Server globalPrimaryDnsName exception",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa.goog"},
			dbVersion:       "POSTGRES_15",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "MySQL instance does not get SQL Server globalPrimaryDnsName exception",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa.goog"},
			dbVersion:       "MYSQL_8_0",
			icn:             "myProject:myRegion:myInstance",
			san:             "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog.",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server subdomain prefix of globalPrimaryDnsName rejected under CAS",
			domainName:      "sub.primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.3dsahufqb8jg4.us-central1.sql-psa.goog"},
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			san:             "sub.primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "unauthorized Google-managed write endpoint rejected under legacy internal CA despite matching CN",
			domainName:      "cluster1.project-b.global.sql-psc.goog",
			allowedDNSNames: []string{"instance-a.project-a.us-central1.sql-psc.goog"},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "instance-a.project-a.us-central1.sql-psc.goog",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "unauthorized Google-managed regional DNS name rejected under legacy internal CA despite matching CN",
			domainName:      "instance-b.project-b.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"instance-a.project-a.us-central1.sql-psa.goog"},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "instance-a.project-a.us-central1.sql-psa.goog",
			isCAS:           false,
			valid:           false,
		},
		{
			desc:            "authorized Google-managed DNS name under legacy internal CA still falls back to matching CN when cert lacks SAN",
			domainName:      "instance-a.project-a.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"instance-a.project-a.us-central1.sql-psa.goog."},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "uid.myRegion.sql.goog",
			isCAS:           false,
			valid:           true,
		},
		{
			desc:            "authorized domain name with mismatched SAN rejected under CAS despite matching CN",
			domainName:      "db.example.com",
			allowedDNSNames: []string{"db.example.com"},
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "other.example.com",
			isCAS:           true,
			valid:           false,
		},
		{
			desc:            "SQL Server temporary exception under legacy internal CA rejects CN fallback when server cert lacks globalPrimaryDnsName SAN",
			domainName:      "primary.123456789.3dsahufqb8jg4.global.sql-psa.goog",
			allowedDNSNames: nil,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			icn:             "myProject:myRegion:myInstance",
			cn:              "myProject:myInstance",
			san:             "instance-a.us-central1.sql.goog",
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

			serverName := tc.serverName
			if serverName == "" {
				serverName = tc.domainName
			}
			verifyFunc := verifyPeerCertificateFunc(verifyPeerCertOptions{
				serverName:      serverName,
				connName:        icn,
				roots:           roots,
				allowedDNSNames: tc.allowedDNSNames,
				isCAS:           tc.isCAS,
				dbVersion:       tc.dbVersion,
			})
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

func TestVerifyCertificateCNFallbackWarning(t *testing.T) {
	tcs := []struct {
		desc            string
		icn             string
		domainName      string
		serverName      string
		allowedDNSNames []string
		isCAS           bool
		dbVersion       string
		cn              string
		san             string
		wantValid       bool
		wantWarn        bool
	}{
		{
			desc:            "unauthorized custom TXT on legacy internal CA warns on CN fallback",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "custom.example.com",
			serverName:      "custom.example.com",
			allowedDNSNames: []string{"inst.us-central1.sql.goog"},
			isCAS:           false,
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       true,
			wantWarn:        true,
		},
		{
			desc:            "authorized DNS domain missing from cert SAN warns on CN fallback",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "inst.us-central1.sql-psa.goog",
			serverName:      "inst.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"inst.us-central1.sql-psa.goog"},
			isCAS:           false,
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       true,
			wantWarn:        true,
		},
		{
			desc:            "authorized DNS domain matching cert SAN does not warn",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "custom.example.com",
			serverName:      "custom.example.com",
			allowedDNSNames: []string{"custom.example.com"},
			isCAS:           true,
			cn:              "myProject:myInstance",
			san:             "custom.example.com",
			wantValid:       true,
			wantWarn:        false,
		},
		{
			desc:            "plain instance connection name falling back to CN does not warn",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "",
			serverName:      "inst.us-central1.sql.goog",
			allowedDNSNames: []string{"inst.us-central1.sql.goog"},
			isCAS:           false,
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       true,
			wantWarn:        false,
		},
		{
			desc:            "unauthorized custom domain on CAS instance fails without warning",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "custom.example.com",
			serverName:      "custom.example.com",
			allowedDNSNames: []string{"inst.us-central1.sql.goog"},
			isCAS:           true,
			cn:              "myProject:myInstance",
			san:             "custom.example.com",
			wantValid:       false,
			wantWarn:        false,
		},
		{
			desc:            "unauthorized google-managed domain on legacy internal CA fails without warning",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "write.project-b.global.sql-psc.goog",
			serverName:      "write.project-b.global.sql-psc.goog",
			allowedDNSNames: []string{"inst.us-central1.sql.goog"},
			isCAS:           false,
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       false,
			wantWarn:        false,
		},
		{
			desc:            "authorized DNS domain missing from cert SAN on CAS instance fails without warning",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "inst.project-a.us-central1.sql-psa.goog",
			serverName:      "inst.project-a.us-central1.sql-psa.goog",
			allowedDNSNames: []string{"inst.project-a.us-central1.sql-psa.goog"},
			isCAS:           true,
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       false,
			wantWarn:        false,
		},
		{
			desc:            "temporary SQL Server global primary missing SAN fails without warning",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "primary.grp.proj.global.sql-psa.goog",
			serverName:      "primary.grp.proj.global.sql-psa.goog",
			allowedDNSNames: []string{"inst.proj.us-central1.sql-psa.goog"},
			isCAS:           false,
			dbVersion:       "SQLSERVER_2022_ENTERPRISE",
			cn:              "myProject:myInstance",
			san:             "",
			wantValid:       false,
			wantWarn:        false,
		},
		{
			desc:            "unauthorized custom domain with mismatched CN fails without warning",
			icn:             "myProject:myRegion:myInstance",
			domainName:      "custom.example.com",
			serverName:      "custom.example.com",
			allowedDNSNames: []string{"inst.us-central1.sql.goog"},
			isCAS:           false,
			cn:              "otherProject:otherInstance",
			san:             "",
			wantValid:       false,
			wantWarn:        false,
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

			var icn instance.ConnName
			var err error
			if tc.domainName != "" {
				icn, err = instance.ParseConnNameWithDomainName(tc.icn, tc.domainName)
			} else {
				icn, err = instance.ParseConnName(tc.icn)
			}
			if err != nil {
				t.Fatalf("parse conn name failed: %v", err)
			}

			serverChainRaw := make([][]byte, len(serverChain))
			for i, cert := range serverChain {
				serverChainRaw[i] = cert.Raw
			}

			roots := x509.NewCertPool()
			for i := 1; i < len(serverChain); i++ {
				roots.AddCert(serverChain[i])
			}

			var warnedDomain, warnedInst string
			var warnCount int
			verifyFunc := verifyPeerCertificateFunc(verifyPeerCertOptions{
				serverName:      tc.serverName,
				connName:        icn,
				roots:           roots,
				allowedDNSNames: tc.allowedDNSNames,
				isCAS:           tc.isCAS,
				dbVersion:       tc.dbVersion,
				onCNFallback: func(domainName, instanceName string) {
					warnCount++
					warnedDomain = domainName
					warnedInst = instanceName
				},
			})
			err = verifyFunc(serverChainRaw, nil)

			if tc.wantValid && err != nil {
				t.Fatalf("want no error, got %v", err)
			}
			if !tc.wantValid && err == nil {
				t.Fatal("want error, got no error")
			}
			if tc.wantWarn {
				if warnCount != 1 {
					t.Fatalf("warn count = %d, want 1", warnCount)
				}
				if warnedDomain != tc.domainName || warnedInst != tc.icn {
					t.Errorf("warned (%q, %q), want (%q, %q)", warnedDomain, warnedInst, tc.domainName, tc.icn)
				}
			} else if warnCount != 0 {
				t.Fatalf("warn count = %d, want 0", warnCount)
			}
		})
	}
}

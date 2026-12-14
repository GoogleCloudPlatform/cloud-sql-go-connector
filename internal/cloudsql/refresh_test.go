// Copyright 2020 Google LLC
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
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/cloudsqlconn/errtype"
	"cloud.google.com/go/cloudsqlconn/internal/mock"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
)

const testDialerID = "some-dialer-id"

func TestRefresh(t *testing.T) {
	wantPublicIP := "127.0.0.1"
	wantPrivateIP := "10.0.0.1"
	wantPSC := true
	wantDNS := "abcde.12345.us-central1.sql.goog"
	wantExpiry := time.Now().Add(time.Hour).UTC().Round(time.Second)
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(
		cn.Project(), cn.Region(), cn.Name(),
		mock.WithPublicIP(wantPublicIP),
		mock.WithPrivateIP(wantPrivateIP),
		mock.WithPSC(wantPSC),
		mock.WithDNS(wantDNS),
		mock.WithCertExpiry(wantExpiry),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("PerformRefresh unexpectedly failed with error: %v", err)
	}

	gotIP, err := rr.Addr(PublicIP)
	if err != nil {
		t.Fatalf("metadata IP addresses did not include public address: %v", err)
	}
	if wantPublicIP != gotIP {
		t.Fatalf("metadata IP mismatch, want = %v, got = %v", wantPublicIP, gotIP)
	}
	gotIP, err = rr.Addr(PrivateIP)
	if err != nil {
		t.Fatalf("metadata IP addresses did not include private address: %v", err)
	}
	if wantPrivateIP != gotIP {
		t.Fatalf("metadata IP mismatch, want = %v, got = %v", wantPrivateIP, gotIP)
	}
	gotPSCDNS, err := rr.Addr(PSC)
	if err != nil {
		t.Fatalf("metadata IP addresses did not include PSC endpoint: %v", err)
	}
	if wantDNS != gotPSCDNS {
		t.Fatalf("metadata IP mismatch, want = %v. got = %v", wantDNS, gotPSCDNS)
	}
	if cn != rr.ConnectionName {
		t.Fatalf(
			"connection name mismatch, want = %v, got = %v",
			cn.Name(), rr.ConnectionName,
		)
	}
	if wantExpiry != rr.Expiration {
		t.Fatalf("expiry mismatch, want = %v, got = %v", wantExpiry, rr.Expiration)
	}
}

func TestRefreshForCASInstances(t *testing.T) {
	wantDNS := "abcde.12345.us-central1.sql.goog"
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(
		cn.Project(), cn.Region(), cn.Name(),
		mock.WithPublicIP("127.0.0.1"),
		mock.WithServerCAMode("GOOGLE_MANAGED_CAS_CA"),
		mock.WithDNS(wantDNS),
		mock.WithCertExpiry(time.Now().Add(time.Hour).UTC().Round(time.Second)),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("PerformRefresh unexpectedly failed with error: %v", err)
	}

	if wantDNS != rr.DNSName {
		t.Fatalf("DNS mismatch, want = %v. got = %v", wantDNS, rr.DNSName)
	}
	if rr.ServerCAMode != "GOOGLE_MANAGED_CAS_CA" {
		t.Fatalf("server CA mode mismatch, want = GOOGLE_MANAGED_CAS_CA, got = %v", rr.ServerCAMode)
	}
	if len(rr.ServerCACert) < 2 {
		t.Fatalf("number of server cert mismatch, want 2, got %d", len(rr.ServerCACert))
	}
}

func TestRefreshCollectsAuthoritativeDNSNames(t *testing.T) {
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(
		cn.Project(), cn.Region(), cn.Name(),
		mock.WithPublicIP("127.0.0.1"),
		mock.WithServerCAMode("CUSTOMER_MANAGED_CAS_CA"),
		mock.WithDNS("legacy.us-central1.sql.goog."),
		mock.WithDNSMapping("psc.us-central1.sql-psc.goog", "INSTANCE", "PRIVATE_SERVICE_CONNECT"),
		mock.WithDNSMapping("write.us-central1.sql-psc.goog.", "CLUSTER", "PRIVATE_SERVICE_CONNECT"),
		mock.WithCustomSANs("custom1.example.com", "custom2.example.com"),
		mock.WithCertExpiry(time.Now().Add(time.Hour).UTC().Round(time.Second)),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("ConnectionInfo unexpectedly failed: %v", err)
	}

	for _, want := range []string{
		"psc.us-central1.sql-psc.goog",
		"write.us-central1.sql-psc.goog",
		"legacy.us-central1.sql.goog",
		"custom1.example.com",
		"custom2.example.com",
	} {
		if !IsAllowedDNSName(want, rr.DNSNames) {
			t.Errorf("expected %q in authoritative DNSNames %v", want, rr.DNSNames)
		}
	}
	if IsAllowedDNSName("unauthorized.example.com", rr.DNSNames) {
		t.Errorf("unexpected unauthorized.example.com in DNSNames %v", rr.DNSNames)
	}
}

func TestRefreshRetries50xResponses(t *testing.T) {
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name(),
		mock.WithEngineVersion("WANTED_VERSION"),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		// First a 500, then a 200 response
		mock.InstanceGet500(inst, 1),
		mock.InstanceGetSuccess(inst, 1),
		// First a 500, then a 200 response
		mock.CreateEphemeral500(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("PerformRefresh unexpectedly failed with error: %v", err)
	}
	if rr.DBVersion != "WANTED_VERSION" {
		t.Fatalf("DB version did not match expected, got = %v, want = %v",
			rr.DBVersion, "WANTED_VERSION",
		)
	}
}

func TestRefreshFailsFast(t *testing.T) {
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance")
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer cleanup()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	_, err = r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("expected no error, got = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// context is canceled
	_, err = r.ConnectionInfo(ctx, cn, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled error, got = %v", err)
	}
}

type tokenResp struct {
	tok *auth.Token
	err error
}

type fakeTokenProvider struct {
	responses []tokenResp
	mu        sync.Mutex
	ct        int
}

func (f *fakeTokenProvider) Token(context.Context) (*auth.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := f.responses[f.ct]
	f.ct++
	return resp.tok, resp.err
}

func (f *fakeTokenProvider) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ct
}

func TestRefreshAdjustsCertExpiry(t *testing.T) {
	certExpiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	t1 := time.Now().Add(59 * time.Minute).UTC().Truncate(time.Second)
	t2 := time.Now().Add(61 * time.Minute).UTC().Truncate(time.Second)
	tcs := []struct {
		desc       string
		resps      []tokenResp
		wantExpiry time.Time
	}{
		{
			desc: "when the token's expiration comes BEFORE the cert",
			resps: []tokenResp{
				{tok: &auth.Token{Expiry: t1}},
			},
			wantExpiry: t1,
		},
		{
			desc: "when the token's expiration comes AFTER the cert",
			resps: []tokenResp{
				{tok: &auth.Token{Expiry: t2}},
			},
			wantExpiry: certExpiry,
		},
		{
			desc: "when the token has no expiration",
			resps: []tokenResp{
				{tok: &auth.Token{}},
			},
			wantExpiry: certExpiry,
		},
	}
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance",
		mock.WithCertExpiry(certExpiry))
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 3),
		mock.CreateEphemeralSuccess(inst, 3),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer cleanup()

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			tp := &fakeTokenProvider{responses: tc.resps}
			r := newAdminAPIClient(nullLogger{}, client, RSAKey, tp, testDialerID)
			rr, err := r.ConnectionInfo(context.Background(), cn, true)
			if err != nil {
				t.Fatalf("want no error, got = %v", err)
			}
			if tc.wantExpiry != rr.Expiration {
				t.Fatalf("want = %v, got = %v", tc.wantExpiry, rr.Expiration)
			}
		})
	}
}

func TestRefreshWithIAMAuthErrors(t *testing.T) {
	tcs := []struct {
		desc      string
		resps     []tokenResp
		wantCount int
	}{
		{
			desc:      "when fetching a token fails",
			resps:     []tokenResp{{tok: nil, err: errors.New("fetch failed")}},
			wantCount: 1,
		},
	}
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance")
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 2),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer cleanup()

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			tp := &fakeTokenProvider{responses: tc.resps}
			r := newAdminAPIClient(nullLogger{}, client, RSAKey, tp, testDialerID)
			_, err := r.ConnectionInfo(context.Background(), cn, true)
			if err == nil {
				t.Fatalf("expected get failed error, got = %v", err)
			}
			if count := tp.count(); count != tc.wantCount {
				t.Fatalf("expected fake token source to be called %v time, got = %v", tc.wantCount, count)
			}
		})
	}
}

func TestRefreshMetadataConfigError(t *testing.T) {
	cn := testInstanceConnName()

	testCases := []struct {
		req     *mock.Request
		wantErr *errtype.ConfigError
		desc    string
	}{
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(
					cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("my-region"),
					mock.WithFirstGenBackend(),
				), 1),
			wantErr: &errtype.ConfigError{},
			desc:    "When the instance isn't Second generation",
		},
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("some-other-region")), 1),
			wantErr: &errtype.ConfigError{},
			desc:    "When the region does not match",
		},
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(
					cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("my-region"),
					mock.WithNoIPAddrs(),
				), 1),
			wantErr: &errtype.ConfigError{},
			desc:    "When the instance has no supported IP addresses",
		},
	}

	for i, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			client, cleanup, err := mock.NewSQLAdminService(
				context.Background(),
				tc.req,
			)
			if err != nil {
				t.Fatalf("failed to create test SQL admin service: %s", err)
			}
			defer cleanup()

			r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
			_, err = r.ConnectionInfo(context.Background(), cn, false)
			if !errors.As(err, &tc.wantErr) {
				t.Errorf("[%v] PerformRefresh failed with unexpected error, want = %T, got = %v", i, tc.wantErr, err)
			}
		})
	}
}

func TestRefreshMetadataRefreshError(t *testing.T) {
	cn := testInstanceConnName()

	testCases := []struct {
		req     *mock.Request
		wantErr *errtype.RefreshError
		desc    string
	}{
		{
			req: mock.CreateEphemeralSuccess(
				mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name()), 1),
			wantErr: &errtype.RefreshError{},
			desc:    "When the Metadata call fails",
		},
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(
					cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("my-region"),
					mock.WithCertSigner(func(_ *x509.Certificate, _ *rsa.PrivateKey) ([]byte, error) {
						return nil, nil
					}),
				), 1),
			wantErr: &errtype.RefreshError{},
			desc:    "When the server cert does not decode",
		},
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(
					cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("my-region"),
					mock.WithServerCaCert(nil),
				), 1),
			wantErr: &errtype.RefreshError{},
			desc:    "When the server CA cert is nil",
		},
		{
			req: mock.InstanceGetSuccess(
				mock.NewFakeCSQLInstance(
					cn.Project(), cn.Region(), cn.Name(),
					mock.WithRegion("my-region"),
					mock.WithCertSigner(func(_ *x509.Certificate, _ *rsa.PrivateKey) ([]byte, error) {
						certPEM := &bytes.Buffer{}
						pem.Encode(certPEM, &pem.Block{
							Type:  "CERTIFICATE",
							Bytes: []byte("hello"), // woops no cert
						})
						return certPEM.Bytes(), nil
					}),
				), 1),
			wantErr: &errtype.RefreshError{},
			desc:    "When the cert is not a valid X.509 cert",
		},
	}

	for i, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			client, cleanup, err := mock.NewSQLAdminService(
				context.Background(),
				tc.req,
			)
			if err != nil {
				t.Fatalf("failed to create test SQL admin service: %s", err)
			}
			defer cleanup()

			r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
			_, err = r.ConnectionInfo(context.Background(), cn, false)
			if !errors.As(err, &tc.wantErr) {
				t.Errorf("[%v] PerformRefresh failed with unexpected error, want = %T, got = %v", i, tc.wantErr, err)
			}
		})
	}
}

func TestRefreshWithFailedEphemeralCertCall(t *testing.T) {
	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name())

	testCases := []struct {
		reqs    []*mock.Request
		wantErr *errtype.RefreshError
		desc    string
	}{
		{
			reqs:    []*mock.Request{mock.InstanceGetSuccess(inst, 1)}, // no ephemeral cert call registered
			wantErr: &errtype.RefreshError{},
			desc:    "When the CreateEphemeralCert call fails",
		},
		{
			reqs: []*mock.Request{mock.InstanceGetSuccess(inst, 1),
				mock.CreateEphemeralSuccess(
					mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name(),
						mock.WithClientCertSigner(
							func(*x509.Certificate, *rsa.PrivateKey, *rsa.PublicKey) ([]byte, error) {
								return nil, nil
							}),
					), 1),
			},
			wantErr: &errtype.RefreshError{},
			desc:    "When decoding the cert fails", // SQL Admin API fail
		},
		{
			reqs: []*mock.Request{mock.InstanceGetSuccess(inst, 1),
				mock.CreateEphemeralSuccess(
					mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name(),
						mock.WithClientCertSigner(
							func(*x509.Certificate, *rsa.PrivateKey, *rsa.PublicKey) ([]byte, error) {
								certPEM := &bytes.Buffer{}
								pem.Encode(certPEM, &pem.Block{
									Type:  "CERTIFICATE",
									Bytes: []byte("hello"), // woops no cert
								})
								return certPEM.Bytes(), nil
							}),
					), 1),
			},
			wantErr: &errtype.RefreshError{},
			desc:    "When parsing the cert fails", // SQL Admin API fail
		},
	}
	for i, tc := range testCases {
		client, cleanup, err := mock.NewSQLAdminService(
			context.Background(),
			tc.reqs...,
		)
		if err != nil {
			t.Fatalf("failed to create test SQL admin service: %s", err)
		}
		defer cleanup()

		r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
		_, err = r.ConnectionInfo(context.Background(), cn, false)

		if !errors.As(err, &tc.wantErr) {
			t.Errorf("[%v] PerformRefresh failed with unexpected error, want = %T, got = %v", i, tc.wantErr, err)
		}
	}
}

func TestRefreshPSCAutoDNS(t *testing.T) {
	wantDNS1 := "abcde.12345.us-central1.sql-psc.goog"
	wantDNS2 := "abcde.12345.us-central1.sql.goog"

	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(
		cn.Project(), cn.Region(), cn.Name(),
		mock.WithPSC(true),
		mock.WithDNSMapping(wantDNS2, "INSTANCE", "PRIVATE_SERVICE_CONNECT"),
		mock.WithDNSMapping(wantDNS1, "INSTANCE", "PRIVATE_SERVICE_CONNECT"),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("PerformRefresh unexpectedly failed with error: %v", err)
	}

	gotPSCDNS, err := rr.Addrs(PSC)
	if err != nil {
		t.Fatalf("metadata IP addresses did not include PSC endpoint: %v", err)
	}

	if len(gotPSCDNS) != 2 {
		t.Fatalf("want 2 PSC DNS names, got %v", len(gotPSCDNS))
	}
	if gotPSCDNS[0] != wantDNS1 {
		t.Errorf("want first PSC DNS name to be %q, got %q", wantDNS1, gotPSCDNS[0])
	}
	if gotPSCDNS[1] != wantDNS2 {
		t.Errorf("want second PSC DNS name to be %q, got %q", wantDNS2, gotPSCDNS[1])
	}
	if rr.DNSName != wantDNS1 {
		t.Errorf("want serverName/DNSName to be %q, got %q", wantDNS1, rr.DNSName)
	}
}

func TestRefreshPSCAutoDNS_WithTrailingDots(t *testing.T) {
	wantDNS1 := "abcde.12345.us-central1.sql-psc.goog"
	wantDNS2 := "abcde.12345.us-central1.sql.goog"

	cn := testInstanceConnName()
	inst := mock.NewFakeCSQLInstance(
		cn.Project(), cn.Region(), cn.Name(),
		mock.WithPSC(true),
		mock.WithDNSMapping(wantDNS2+".", "INSTANCE", "PRIVATE_SERVICE_CONNECT"),
		mock.WithDNSMapping(wantDNS1+".", "INSTANCE", "PRIVATE_SERVICE_CONNECT"),
	)
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatalf("failed to create test SQL admin service: %s", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	r := newAdminAPIClient(nullLogger{}, client, RSAKey, nil, testDialerID)
	rr, err := r.ConnectionInfo(context.Background(), cn, false)
	if err != nil {
		t.Fatalf("PerformRefresh unexpectedly failed with error: %v", err)
	}

	gotPSCDNS, err := rr.Addrs(PSC)
	if err != nil {
		t.Fatalf("metadata IP addresses did not include PSC endpoint: %v", err)
	}

	if len(gotPSCDNS) != 2 {
		t.Fatalf("want 2 PSC DNS names, got %v", len(gotPSCDNS))
	}
	if gotPSCDNS[0] != wantDNS1 {
		t.Errorf("want first PSC DNS name to be %q, got %q", wantDNS1, gotPSCDNS[0])
	}
	if gotPSCDNS[1] != wantDNS2 {
		t.Errorf("want second PSC DNS name to be %q, got %q", wantDNS2, gotPSCDNS[1])
	}
	if rr.DNSName != wantDNS1 {
		t.Errorf("want serverName/DNSName to be %q, got %q", wantDNS1, rr.DNSName)
	}
}

func TestCollectAuthoritativeDNSNames_FiltersGoogleManagedCustomSANs(t *testing.T) {
	db := &sqladmin.ConnectSettings{
		DnsName: "legacy.us-central1.sql.goog.",
		DnsNames: []*sqladmin.DnsNameMapping{
			{Name: "instance-a.project-a.us-central1.sql-psc.goog"},
		},
		CustomSubjectAlternativeNames: []string{
			"db.customer.example.com",
			"cluster1.project-b.global.sql-psc.goog",
			"primary.grp.project-b.global.sql-psa.goog.",
			"primary.grp.project-b.global.sql-psa-autopush.goog",
			"INSTANCE-B.US-CENTRAL1.SQL.GOOG",
		},
	}

	got := collectAuthoritativeDNSNames(db)
	if !IsAllowedDNSName("instance-a.project-a.us-central1.sql-psc.goog", got) {
		t.Errorf("expected DnsNames entry to be allowed, got %v", got)
	}
	if !IsAllowedDNSName("legacy.us-central1.sql.goog", got) {
		t.Errorf("expected legacy DnsName entry to be allowed, got %v", got)
	}
	if !IsAllowedDNSName("db.customer.example.com", got) {
		t.Errorf("expected non-Google custom SAN to be allowed, got %v", got)
	}
	for _, filtered := range []string{
		"cluster1.project-b.global.sql-psc.goog",
		"primary.grp.project-b.global.sql-psa.goog",
		"primary.grp.project-b.global.sql-psa-autopush.goog",
		"instance-b.us-central1.sql.goog",
	} {
		if IsAllowedDNSName(filtered, got) {
			t.Errorf("expected Google-managed custom SAN %q to be filtered out, got %v", filtered, got)
		}
	}
}

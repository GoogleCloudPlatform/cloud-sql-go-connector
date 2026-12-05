// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cloudsqlconn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/cloudsqlconn/errtype"
	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/tel"
	"cloud.google.com/go/monitoring/apiv3/v2/monitoringpb"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

type countingTokenProvider struct {
	value string
	calls atomic.Int32
}

func (p *countingTokenProvider) Token(context.Context) (*auth.Token, error) {
	p.calls.Add(1)
	return &auth.Token{
		Value:  p.value,
		Expiry: time.Now().Add(time.Hour),
	}, nil
}

func newUniverseCreds(tp auth.TokenProvider, ud string) *auth.Credentials {
	opts := &auth.CredentialsOptions{TokenProvider: tp}
	if ud != "" {
		opts.UniverseDomainProvider = auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
			return ud, nil
		})
	}
	return auth.NewCredentials(opts)
}

type authRecordingMetricServer struct {
	monitoringpb.UnimplementedMetricServiceServer
	mu    sync.Mutex
	auths []string
}

func (s *authRecordingMetricServer) CreateServiceTimeSeries(ctx context.Context, _ *monitoringpb.CreateTimeSeriesRequest) (*emptypb.Empty, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	s.auths = append(s.auths, strings.Join(md.Get("authorization"), ","))
	s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func (s *authRecordingMetricServer) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auths...)
}

func TestMetricCredentialsPreservesUniverseDomain(t *testing.T) {
	const tpcUD = "tpc.example"
	tpcCreds := newUniverseCreds(&countingTokenProvider{value: "tpc-token"}, tpcUD)
	gduCreds := newUniverseCreds(&countingTokenProvider{value: "gdu-token"}, "")
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "ts-token"})

	tcs := []struct {
		desc   string
		envUD  string
		opts   []Option
		wantUD string
	}{
		{
			desc:   "WithCredentials keeps TPC universe in default dialer",
			opts:   []Option{WithCredentials(tpcCreds)},
			wantUD: tpcUD,
		},
		{
			desc:   "WithIAMAuthNCredentials keeps TPC universe in default dialer",
			opts:   []Option{WithIAMAuthNCredentials(tpcCreds, gduCreds)},
			wantUD: tpcUD,
		},
		{
			desc:   "WithCredentials keeps GDU universe under WithUniverseDomain",
			opts:   []Option{WithUniverseDomain(tpcUD), WithCredentials(gduCreds)},
			wantUD: "googleapis.com",
		},
		{
			desc:   "WithCredentials keeps GDU universe under env var",
			envUD:  tpcUD,
			opts:   []Option{WithCredentials(gduCreds)},
			wantUD: "googleapis.com",
		},
		{
			desc:   "WithTokenSource adopts configured universe",
			opts:   []Option{WithUniverseDomain(tpcUD), WithTokenSource(ts)},
			wantUD: tpcUD,
		},
		{
			desc:   "WithIAMAuthNTokenSources adopts configured universe",
			opts:   []Option{WithUniverseDomain(tpcUD), WithIAMAuthNTokenSources(ts, ts)},
			wantUD: tpcUD,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			t.Setenv(universeDomainEnvVar, tc.envUD)
			cfg := &dialerConfig{}
			for _, opt := range tc.opts {
				opt(cfg)
				if cfg.err != nil {
					t.Fatalf("option error: %v", cfg.err)
				}
			}
			got, err := metricCredentials(cfg, cfg.apiTokenProvider)
			if err != nil {
				t.Fatalf("metricCredentials: %v", err)
			}
			if got == nil {
				t.Fatal("metricCredentials returned nil")
			}
			ud, err := got.UniverseDomain(t.Context())
			if err != nil {
				t.Fatalf("UniverseDomain: %v", err)
			}
			if ud != tc.wantUD {
				t.Errorf("UniverseDomain = %q, want %q", ud, tc.wantUD)
			}
		})
	}
}

func TestBuiltInMetricsUniverseDomainValidation(t *testing.T) {
	const tpcUD = "tpc.example"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "ts-token"})

	tcs := []struct {
		desc         string
		envUD        string
		opts         func() []Option
		wantDialAddr string
		wantAuth     string
		wantRejected bool
	}{
		{
			desc: "WithCredentials TPC blocked in default universe",
			opts: func() []Option {
				return []Option{WithCredentials(newUniverseCreds(&countingTokenProvider{value: "tpc-secret"}, tpcUD))}
			},
			wantDialAddr: "monitoring.googleapis.com:443",
			wantRejected: true,
		},
		{
			desc: "WithIAMAuthNCredentials TPC apiCreds blocked in default universe",
			opts: func() []Option {
				return []Option{
					WithIAMAuthN(),
					WithIAMAuthNCredentials(
						newUniverseCreds(&countingTokenProvider{value: "tpc-secret"}, tpcUD),
						newUniverseCreds(&countingTokenProvider{value: "gdu-iam"}, ""),
					),
				}
			},
			wantDialAddr: "monitoring.googleapis.com:443",
			wantRejected: true,
		},
		{
			desc: "WithCredentials GDU blocked under WithUniverseDomain",
			opts: func() []Option {
				return []Option{
					WithUniverseDomain(tpcUD),
					WithCredentials(newUniverseCreds(&countingTokenProvider{value: "gdu-secret"}, "")),
				}
			},
			wantDialAddr: "monitoring.tpc.example:443",
			wantRejected: true,
		},
		{
			desc:  "WithCredentials GDU blocked under env var",
			envUD: tpcUD,
			opts: func() []Option {
				return []Option{
					WithCredentials(newUniverseCreds(&countingTokenProvider{value: "gdu-secret"}, "")),
				}
			},
			wantDialAddr: "monitoring.tpc.example:443",
			wantRejected: true,
		},
		{
			desc: "WithCredentials TPC succeeds under WithUniverseDomain",
			opts: func() []Option {
				return []Option{
					WithUniverseDomain(tpcUD),
					WithCredentials(newUniverseCreds(&countingTokenProvider{value: "tpc-token"}, tpcUD)),
				}
			},
			wantDialAddr: "monitoring.tpc.example:443",
			wantAuth:     "Bearer tpc-token",
		},
		{
			desc: "WithCredentials GDU succeeds in default universe",
			opts: func() []Option {
				return []Option{
					WithCredentials(newUniverseCreds(&countingTokenProvider{value: "gdu-token"}, "")),
				}
			},
			wantDialAddr: "monitoring.googleapis.com:443",
			wantAuth:     "Bearer gdu-token",
		},
		{
			desc: "WithTokenSource succeeds under WithUniverseDomain",
			opts: func() []Option {
				return []Option{WithUniverseDomain(tpcUD), WithTokenSource(ts)}
			},
			wantDialAddr: "monitoring.tpc.example:443",
			wantAuth:     "Bearer ts-token",
		},
		{
			desc: "WithIAMAuthNTokenSources succeeds under WithUniverseDomain",
			opts: func() []Option {
				return []Option{WithIAMAuthN(), WithUniverseDomain(tpcUD), WithIAMAuthNTokenSources(ts, ts)}
			},
			wantDialAddr: "monitoring.tpc.example:443",
			wantAuth:     "Bearer ts-token",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			t.Setenv(universeDomainEnvVar, tc.envUD)
			// Keep default endpoint selection deterministic on hosts with
			// client certificates (which would otherwise pick *.mtls.*).
			t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
			t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

			var adminHits atomic.Int32
			adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				adminHits.Add(1)
				http.Error(w, "unexpected admin request", http.StatusInternalServerError)
			}))
			defer adminSrv.Close()

			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			metricSrv := &authRecordingMetricServer{}
			grpcSrv := grpc.NewServer()
			monitoringpb.RegisterMetricServiceServer(grpcSrv, metricSrv)
			go func() { _ = grpcSrv.Serve(lis) }()
			defer grpcSrv.Stop()

			var (
				mu     sync.Mutex
				dialed []string
			)
			dialLocal := func(ctx context.Context, target string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, target)
				mu.Unlock()
				return (&net.Dialer{}).DialContext(ctx, "tcp", lis.Addr().String())
			}

			logger := &recordingDebugLogger{}
			opts := append([]Option{
				WithContextDebugLogger(logger),
				WithBuiltInMetrics(true),
				WithAdminAPIEndpoint(adminSrv.URL + "/"),
				WithLazyRefresh(),
				WithRSAKey(key),
				withMetricClientOptions(
					option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
					option.WithGRPCDialOption(grpc.WithContextDialer(dialLocal)),
				),
			}, tc.opts()...)

			ctx := t.Context()
			d, err := NewDialer(ctx, opts...)
			if err != nil {
				t.Fatalf("NewDialer: %v", err)
			}
			if d.mClient == nil {
				_ = d.Close()
				t.Fatal("expected non-nil metric client")
			}

			if tc.wantRejected {
				// Mirror the real failure sequence: Dial fails closed on
				// sqladmin universe validation and records failure metrics,
				// then Close flushes the recorder.
				_, dialErr := d.Dial(ctx, "my-project:my-region:my-instance")
				if dialErr == nil {
					_ = d.Close()
					t.Fatal("expected Dial to fail on universe mismatch")
				}
				if !strings.Contains(dialErr.Error(), "does not match the universe domain") {
					_ = d.Close()
					t.Fatalf("Dial error = %v, want universe mismatch", dialErr)
				}
				if got := adminHits.Load(); got != 0 {
					t.Errorf("sqladmin received %d requests, want 0", got)
				}
			} else {
				cn, err := instance.ParseConnName("my-project:my-region:my-instance")
				if err != nil {
					t.Fatal(err)
				}
				mr := d.metricRecorder(ctx, cn, tel.EnginePostgreSQL)
				mr.RecordOpenConnectionCount(ctx, tel.Attributes{
					IPType:        "public",
					AttemptStatus: tel.ConnectSuccess,
				})
			}

			// Close flushes buffered metrics synchronously.
			if err := d.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			grpcSrv.Stop()

			mu.Lock()
			gotDialed := append([]string(nil), dialed...)
			mu.Unlock()
			if len(gotDialed) == 0 {
				t.Fatal("metric client did not dial")
			}
			for _, addr := range gotDialed {
				if addr != tc.wantDialAddr {
					t.Errorf("metric client dialed %q, want %q", addr, tc.wantDialAddr)
				}
			}

			auths := metricSrv.snapshot()
			if tc.wantRejected {
				if len(auths) != 0 {
					t.Fatalf("monitoring server received %d request(s) (%q), want 0", len(auths), auths)
				}
				joined := strings.Join(logger.snapshot(), "\n")
				if !strings.Contains(joined, "does not match the universe domain") {
					t.Errorf("expected universe mismatch in debug log, got:\n%s", joined)
				}
			} else {
				if len(auths) == 0 {
					t.Fatalf("monitoring server received 0 requests, want >= 1; logs:\n%s", strings.Join(logger.snapshot(), "\n"))
				}
				for _, a := range auths {
					if a != tc.wantAuth {
						t.Errorf("authorization header = %q, want %q", a, tc.wantAuth)
					}
				}
			}
		})
	}
}

func TestWithIAMAuthNCredentialsUniverseDomainValidation(t *testing.T) {
	const (
		tpcUD   = "tpc.example"
		otherUD = "other.example"
	)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	saCreds, err := credentials.DetectDefault(&credentials.DetectOptions{
		Scopes:          []string{iamLoginScope},
		CredentialsJSON: serviceAccountJSONWithRealKey(t, tpcUD),
	})
	if err != nil {
		t.Fatalf("DetectDefault: %v", err)
	}
	sentinelErr := errors.New("universe lookup failed")
	errIAMTP := &countingTokenProvider{value: "should-not-mint"}

	tcs := []struct {
		desc          string
		envUD         string
		optionUD      string
		apiUD         string
		iamUD         string
		overrideIAM   *auth.Credentials
		wantConfigErr bool
		wantWrapErr   error
	}{
		{
			desc:          "GDU dialer rejects TPC iamCreds",
			apiUD:         "",
			iamUD:         tpcUD,
			wantConfigErr: true,
		},
		{
			desc:          "GDU dialer rejects TPC service account iamCreds",
			apiUD:         "",
			overrideIAM:   saCreds,
			wantConfigErr: true,
		},
		{
			desc:        "TPC dialer accepts matching TPC service account iamCreds",
			optionUD:    tpcUD,
			apiUD:       tpcUD,
			overrideIAM: saCreds,
		},
		{
			desc:          "TPC dialer via option rejects GDU iamCreds",
			optionUD:      tpcUD,
			apiUD:         tpcUD,
			iamUD:         "",
			wantConfigErr: true,
		},
		{
			desc:          "TPC dialer via env var rejects GDU iamCreds",
			envUD:         tpcUD,
			apiUD:         tpcUD,
			iamUD:         "",
			wantConfigErr: true,
		},
		{
			desc:          "WithUniverseDomain overrides env var and rejects env-universe iamCreds",
			envUD:         otherUD,
			optionUD:      tpcUD,
			apiUD:         tpcUD,
			iamUD:         otherUD,
			wantConfigErr: true,
		},
		{
			desc:     "WithUniverseDomain overrides env var and accepts option-universe iamCreds",
			envUD:    otherUD,
			optionUD: tpcUD,
			apiUD:    tpcUD,
			iamUD:    tpcUD,
		},
		{
			desc:  "matching GDU credentials succeed",
			apiUD: "",
			iamUD: "",
		},
		{
			desc:     "matching TPC credentials via option succeed",
			optionUD: tpcUD,
			apiUD:    tpcUD,
			iamUD:    tpcUD,
		},
		{
			desc:  "matching TPC credentials via env var succeed",
			envUD: tpcUD,
			apiUD: tpcUD,
			iamUD: tpcUD,
		},
		{
			desc:  "iamCreds UniverseDomain error fails closed",
			apiUD: "",
			overrideIAM: auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: errIAMTP,
				UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
					return "", sentinelErr
				}),
			}),
			wantWrapErr: sentinelErr,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			t.Setenv(universeDomainEnvVar, tc.envUD)
			apiTP := &countingTokenProvider{value: "api-token"}
			iamTP := &countingTokenProvider{value: "iam-token"}
			apiCreds := newUniverseCreds(apiTP, tc.apiUD)
			iamCreds := tc.overrideIAM
			if iamCreds == nil {
				iamCreds = newUniverseCreds(iamTP, tc.iamUD)
			}

			opts := []Option{
				WithIAMAuthN(),
				WithIAMAuthNCredentials(apiCreds, iamCreds),
				WithRSAKey(key),
			}
			if tc.optionUD != "" {
				opts = append(opts, WithUniverseDomain(tc.optionUD))
			}

			d, err := NewDialer(t.Context(), opts...)
			if tc.wantConfigErr {
				if err == nil {
					_ = d.Close()
					t.Fatal("NewDialer succeeded, want ConfigError")
				}
				var cfgErr *errtype.ConfigError
				if !errors.As(err, &cfgErr) {
					t.Errorf("error type = %T (%v), want *errtype.ConfigError", err, err)
				}
				if !strings.Contains(err.Error(), "does not match the universe domain") {
					t.Errorf("error = %q, want universe mismatch message", err.Error())
				}
				if apiTP.calls.Load() != 0 || iamTP.calls.Load() != 0 {
					t.Errorf("tokens minted: api=%d iam=%d, want 0/0", apiTP.calls.Load(), iamTP.calls.Load())
				}
				return
			}
			if tc.wantWrapErr != nil {
				if !errors.Is(err, tc.wantWrapErr) {
					if d != nil {
						_ = d.Close()
					}
					t.Fatalf("error = %v, want errors.Is(_, %v)", err, tc.wantWrapErr)
				}
				if apiTP.calls.Load() != 0 || iamTP.calls.Load() != 0 || errIAMTP.calls.Load() != 0 {
					t.Errorf("tokens minted: api=%d iam=%d errIAM=%d, want 0/0/0", apiTP.calls.Load(), iamTP.calls.Load(), errIAMTP.calls.Load())
				}
				return
			}
			if err != nil {
				t.Fatalf("NewDialer unexpected error: %v", err)
			}
			_ = d.Close()
		})
	}
}

func TestWithIAMAuthNCredentialsDoesNotLeakOnGenerateEphemeralCert(t *testing.T) {
	t.Setenv(universeDomainEnvVar, "")
	var (
		mu             sync.Mutex
		leakedTokens   []string
		adminHTTPCount atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adminHTTPCount.Add(1)
		if strings.HasSuffix(r.URL.Path, ":generateEphemeralCert") {
			body, _ := io.ReadAll(r.Body)
			var req sqladmin.GenerateEphemeralCertRequest
			if err := json.Unmarshal(body, &req); err == nil && req.AccessToken != "" {
				mu.Lock()
				leakedTokens = append(leakedTokens, req.AccessToken)
				mu.Unlock()
			}
		}
		http.Error(w, "stop", http.StatusForbidden)
	}))
	defer srv.Close()

	apiTP := &countingTokenProvider{value: "gdu-api-token"}
	iamTP := &countingTokenProvider{value: "sovereign-iam-token"}
	gduAPI := newUniverseCreds(apiTP, "")
	tpcIAM := newUniverseCreds(iamTP, "tpc.example")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	d, err := NewDialer(t.Context(),
		WithIAMAuthN(),
		WithIAMAuthNCredentials(gduAPI, tpcIAM),
		WithAdminAPIEndpoint(srv.URL+"/"),
		WithLazyRefresh(),
		WithRSAKey(key),
	)
	if err == nil {
		// On unpatched main, Dial proceeds to POST the sovereign IAM login
		// token inside GenerateEphemeralCertRequest.AccessToken.
		_, _ = d.Dial(t.Context(), "my-project:my-region:my-instance")
		_ = d.Close()
		mu.Lock()
		got := append([]string(nil), leakedTokens...)
		mu.Unlock()
		t.Fatalf("NewDialer accepted mismatched iamCreds (adminHits=%d, leakedAccessTokens=%q)", adminHTTPCount.Load(), got)
	}
	var cfgErr *errtype.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("error type = %T (%v), want *errtype.ConfigError", err, err)
	}
	if iamTP.calls.Load() != 0 {
		t.Errorf("iamCreds.Token called %d times, want 0", iamTP.calls.Load())
	}
	if adminHTTPCount.Load() != 0 {
		t.Errorf("sqladmin received %d requests, want 0", adminHTTPCount.Load())
	}
}

func TestWithCredentialsNilReturnsConfigError(t *testing.T) {
	valid := newUniverseCreds(&countingTokenProvider{value: "tok"}, "")
	tcs := []struct {
		desc string
		opts []Option
	}{
		{
			desc: "WithCredentials(nil)",
			opts: []Option{WithCredentials(nil)},
		},
		{
			desc: "WithIAMAuthNCredentials(nil, valid)",
			opts: []Option{WithIAMAuthN(), WithIAMAuthNCredentials(nil, valid)},
		},
		{
			desc: "WithIAMAuthNCredentials(valid, nil)",
			opts: []Option{WithIAMAuthN(), WithIAMAuthNCredentials(valid, nil)},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			t.Setenv(universeDomainEnvVar, "")
			d, err := NewDialer(t.Context(), tc.opts...)
			if err == nil {
				_ = d.Close()
				t.Fatal("NewDialer succeeded, want ConfigError")
			}
			var cfgErr *errtype.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Errorf("error type = %T (%v), want *errtype.ConfigError", err, err)
			}
		})
	}
}

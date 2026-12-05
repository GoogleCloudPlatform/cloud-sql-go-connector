// Copyright 2024 Google LLC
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
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/mock"
	"github.com/jackc/pgx/v5/pgproto3"
	"google.golang.org/api/option"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
)

func TestLazyRefreshCacheConnectionInfo(t *testing.T) {
	cn, _ := instance.ParseConnName("my-project:my-region:my-instance")
	inst := mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name())
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()
	c := NewLazyRefreshCache(
		testInstanceConnName(), nullLogger{}, client,
		RSAKey, 30*time.Second, nil, "", false, nil,
	)

	ci, err := c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ci.ConnectionName != cn {
		t.Fatalf("want = %v, got = %v", cn, ci.ConnectionName)
	}
	// Request connection info again to ensure it uses the cache and doesn't
	// send another API call.
	_, err = c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
}

func TestLazyRefreshCacheForceRefresh(t *testing.T) {
	cn, _ := instance.ParseConnName("my-project:my-region:my-instance")
	inst := mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name())
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 2),
		mock.CreateEphemeralSuccess(inst, 2),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()
	c := NewLazyRefreshCache(
		testInstanceConnName(), nullLogger{}, client,
		RSAKey, 30*time.Second, nil, "", false, nil,
	)

	_, err = c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	c.ForceRefresh()

	_, err = c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
}

// spyTokenProvider is a non-threadsafe spy for tracking token provider usage
type spyTokenProvider struct {
	mu    sync.Mutex
	count int
}

func (s *spyTokenProvider) Token(context.Context) (*auth.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count++
	return &auth.Token{}, nil
}

func (s *spyTokenProvider) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func TestLazyRefreshCacheUpdateRefresh(t *testing.T) {
	cn, _ := instance.ParseConnName("my-project:my-region:my-instance")
	inst := mock.NewFakeCSQLInstance(cn.Project(), cn.Region(), cn.Name())
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 2),
		mock.CreateEphemeralSuccess(inst, 2),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("%v", err)
		}
	}()

	spy := &spyTokenProvider{}
	c := NewLazyRefreshCache(
		testInstanceConnName(), nullLogger{}, client,
		RSAKey, 30*time.Second, spy, "", false, nil, // disable IAM AuthN at first
	)

	_, err = c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got := spy.callCount(); got != 0 {
		t.Fatal("auth.TokenProvider was called, but should not have been")
	}

	c.UpdateRefresh(ptr(true))

	_, err = c.ConnectionInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got, want := spy.callCount(), 1; got != want {
		t.Fatalf(
			"auth.TokenProvider call count, got = %v, want = %v",
			got, want,
		)
	}
}

func TestLazyRefreshCache_ProbeConnection_PostgresStartupPacket(t *testing.T) {
	inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance", mock.WithEngineVersion("POSTGRES_15"))
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	serverTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{inst.Cert.Raw},
			PrivateKey:  inst.Key,
		}},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLSConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	startupCh := make(chan *pgproto3.StartupMessage, 1)
	go func() {
		defer close(startupCh)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		backend := pgproto3.NewBackend(conn, conn)
		msg, recvErr := backend.ReceiveStartupMessage()
		if recvErr != nil {
			return
		}
		if sm, ok := msg.(*pgproto3.StartupMessage); ok {
			startupCh <- sm
		}
		backend.Send(&pgproto3.AuthenticationOk{})
		_ = backend.Flush()
		_, _ = backend.Receive()
	}()

	customDial := func(ctx context.Context, ci ConnectionInfo, _ string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(conn, ci.TLSConfig())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	c := NewLazyRefreshCache(
		testInstanceConnName(), nullLogger{}, client,
		RSAKey, 30*time.Second, &spyTokenProvider{}, "", true,
		customDial,
	)
	c.RecordIAMPrincipal("iam-user@example.com", "mydb", "")

	if _, err := c.ConnectionInfo(context.Background()); err != nil {
		t.Fatalf("ConnectionInfo failed: %v", err)
	}

	select {
	case sm, ok := <-startupCh:
		if !ok {
			t.Fatal("startupCh closed without receiving PostgreSQL StartupMessage")
		}
		if got, want := sm.Parameters["user"], "iam-user@example.com"; got != want {
			t.Errorf("startup user = %q, want %q", got, want)
		}
		if got, want := sm.Parameters["database"], "mydb"; got != want {
			t.Errorf("startup database = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for PostgreSQL StartupMessage from lazy refresh probe")
	}
}

func TestLazyRefreshCache_ProbeConnection_SkipsZeroPrincipalsAndNonPostgres(t *testing.T) {
	tcs := []struct {
		desc            string
		dbVersion       string
		recordPrincipal bool
	}{
		{
			desc:            "postgres with zero principals skips probe",
			dbVersion:       "POSTGRES_15",
			recordPrincipal: false,
		},
		{
			desc:            "mysql skips probe even with iam auth enabled",
			dbVersion:       "MYSQL_8_0",
			recordPrincipal: true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance", mock.WithEngineVersion(tc.dbVersion))
			client, cleanup, err := mock.NewSQLAdminService(
				context.Background(),
				mock.InstanceGetSuccess(inst, 1),
				mock.CreateEphemeralSuccess(inst, 1),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()

			dialCalls := 0
			customDial := func(context.Context, ConnectionInfo, string) (net.Conn, error) {
				dialCalls++
				t.Fatalf("unexpected probe dial for %s", tc.desc)
				return nil, nil
			}

			c := NewLazyRefreshCache(
				testInstanceConnName(), nullLogger{}, client,
				RSAKey, 30*time.Second, &spyTokenProvider{}, "", true,
				customDial,
			)
			if tc.recordPrincipal {
				c.RecordIAMPrincipal("iam-user@example.com", "mydb", "")
			}

			if _, err := c.ConnectionInfo(context.Background()); err != nil {
				t.Fatalf("ConnectionInfo failed: %v", err)
			}
			if dialCalls != 0 {
				t.Fatalf("dialCalls = %d, want 0", dialCalls)
			}
		})
	}
}

func TestLazyRefreshCache_ConnectionInfo_ReleasesLockDuringProbe(t *testing.T) {
	inst := mock.NewFakeCSQLInstance("my-project", "my-region", "my-instance", mock.WithEngineVersion("POSTGRES_15"))
	client, cleanup, err := mock.NewSQLAdminService(
		context.Background(),
		mock.InstanceGetSuccess(inst, 1),
		mock.CreateEphemeralSuccess(inst, 1),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	customDial := func(_ context.Context, _ ConnectionInfo, _ string) (net.Conn, error) {
		close(probeStarted)
		select {
		case <-releaseProbe:
		case <-time.After(5 * time.Second):
		}
		return nil, context.DeadlineExceeded
	}

	c := NewLazyRefreshCache(
		testInstanceConnName(), nullLogger{}, client,
		RSAKey, 5*time.Second, nil, "", true,
		customDial,
	)
	c.RecordIAMPrincipal("iam-user@example.com", "mydb", PrivateIP)

	var wg sync.WaitGroup
	wg.Add(1)
	var err1 error
	go func() {
		defer wg.Done()
		_, err1 = c.ConnectionInfo(context.Background())
	}()

	select {
	case <-probeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for probe to start")
	}

	// While the slow probe is running, concurrent ConnectionInfo, RecordIAMPrincipal,
	// and ForceRefresh calls must not block waiting for c.mu.Lock().
	doneConcurrent := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err := c.ConnectionInfo(ctx)
		if err != nil {
			doneConcurrent <- err
			return
		}
		c.RecordIAMPrincipal("iam-user2@example.com", "mydb2", PublicIP)
		c.ForceRefresh()
		doneConcurrent <- nil
	}()

	select {
	case err := <-doneConcurrent:
		if err != nil {
			close(releaseProbe)
			wg.Wait()
			t.Fatalf("concurrent cache operations failed while probing: %v", err)
		}
	case <-time.After(1 * time.Second):
		close(releaseProbe)
		wg.Wait()
		t.Fatal("concurrent ConnectionInfo/RecordIAMPrincipal/ForceRefresh blocked behind c.mu during probe")
	}

	close(releaseProbe)
	wg.Wait()
	if err1 != nil {
		t.Fatalf("first ConnectionInfo failed: %v", err1)
	}
}

type sequenceTokenProvider struct {
	mu     sync.Mutex
	tokens []*auth.Token
	count  int
}

func (s *sequenceTokenProvider) Token(context.Context) (*auth.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.count
	s.count++
	if idx >= len(s.tokens) {
		return nil, errors.New("unexpected extra Token call")
	}
	return s.tokens[idx], nil
}

func (s *sequenceTokenProvider) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func TestLazyRefreshCache_SyncTokenRefreshProducesFreshCertAndProbe(t *testing.T) {
	tcs := []struct {
		name       string
		initialTTL time.Duration
	}{
		{
			name:       "within 4m00s-3m45s window",
			initialTTL: RefreshBuffer - 10*time.Second,
		},
		{
			name:       "within <3m45s stale window",
			initialTTL: 3*time.Minute + 30*time.Second,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC()
			certExpiry := now.Add(time.Hour).Truncate(time.Second)
			inst := mock.NewFakeCSQLInstance(
				"my-project", "my-region", "my-instance",
				mock.WithEngineVersion("POSTGRES_15"),
				mock.WithCertExpiry(certExpiry),
			)
			client, cleanup, err := mock.NewSQLAdminService(
				ctx,
				mock.InstanceGetSuccess(inst, 2),
				mock.CreateEphemeralSuccess(inst, 2),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := cleanup(); err != nil {
					t.Fatalf("SQLAdmin mock cleanup: %v", err)
				}
			}()

			serverTLSConfig := &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{inst.Cert.Raw},
					PrivateKey:  inst.Key,
				}},
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLSConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			startupCh := make(chan *pgproto3.StartupMessage, 2)
			go func() {
				for {
					conn, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						_ = c.SetDeadline(time.Now().Add(5 * time.Second))
						backend := pgproto3.NewBackend(c, c)
						msg, recvErr := backend.ReceiveStartupMessage()
						if recvErr != nil {
							return
						}
						if sm, ok := msg.(*pgproto3.StartupMessage); ok {
							startupCh <- sm
						}
						backend.Send(&pgproto3.AuthenticationOk{})
						_ = backend.Flush()
						_, _ = backend.Receive()
					}(conn)
				}
			}()

			var probeMu sync.Mutex
			var probedExpirations []time.Time
			customDial := func(dctx context.Context, ci ConnectionInfo, _ string) (net.Conn, error) {
				probeMu.Lock()
				probedExpirations = append(probedExpirations, ci.Expiration)
				probeMu.Unlock()
				var d net.Dialer
				conn, err := d.DialContext(dctx, "tcp", ln.Addr().String())
				if err != nil {
					return nil, err
				}
				tlsConn := tls.Client(conn, ci.TLSConfig())
				if err := tlsConn.HandshakeContext(dctx); err != nil {
					_ = conn.Close()
					return nil, err
				}
				return tlsConn, nil
			}

			tok1Expiry := now.Add(tc.initialTTL)
			tok2Expiry := now.Add(time.Hour).Truncate(time.Second)
			rawTP := &sequenceTokenProvider{
				tokens: []*auth.Token{
					{Value: "token-1", Expiry: tok1Expiry},
					{Value: "token-2", Expiry: tok2Expiry},
				},
			}
			tp := auth.NewCachedTokenProvider(rawTP, &auth.CachedTokenProviderOptions{
				DisableAsyncRefresh: true,
				ExpireEarly:         RefreshBuffer + 30*time.Second,
			})

			c := NewLazyRefreshCache(
				testInstanceConnName(), nullLogger{}, client,
				RSAKey, 30*time.Second, tp, "", true,
				customDial,
			)

			// First ConnectionInfo caches a cert clamped to token-1's near-expiry.
			ci1, err := c.ConnectionInfo(ctx)
			if err != nil {
				t.Fatalf("first ConnectionInfo failed: %v", err)
			}
			if !ci1.Expiration.Equal(tok1Expiry) {
				t.Fatalf("first cert expiration = %v, want %v", ci1.Expiration, tok1Expiry)
			}

			// Record an IAM principal so the next lazy refresh runs the MCP probe.
			c.RecordIAMPrincipal("iam-user@example.com", "mydb", "")

			// Second ConnectionInfo triggers a lazy refresh because ci1 is within
			// RefreshBuffer; the synchronous cachedTokenProvider must return token-2
			// immediately so both the returned cert and the probe receive a fresh cert.
			ci2, err := c.ConnectionInfo(ctx)
			if err != nil {
				t.Fatalf("second ConnectionInfo failed: %v", err)
			}
			if got := rawTP.callCount(); got != 2 {
				t.Fatalf("token provider call count = %d, want 2", got)
			}
			if !ci2.Expiration.After(now.Add(50 * time.Minute)) {
				t.Fatalf("refreshed cert expiration = %v, want fresh ~1h expiration (> %v)", ci2.Expiration, now.Add(50*time.Minute))
			}

			select {
			case sm := <-startupCh:
				if sm.Parameters["user"] != "iam-user@example.com" || sm.Parameters["database"] != "mydb" {
					t.Fatalf("unexpected startup params: %v", sm.Parameters)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for lazy refresh probe StartupMessage")
			}

			probeMu.Lock()
			gotProbes := append([]time.Time(nil), probedExpirations...)
			probeMu.Unlock()
			if len(gotProbes) != 1 {
				t.Fatalf("probe count = %d, want 1", len(gotProbes))
			}
			if !gotProbes[0].Equal(ci2.Expiration) {
				t.Fatalf("probe received cert expiration %v, want fresh cert expiration %v", gotProbes[0], ci2.Expiration)
			}

			// Third ConnectionInfo must be served from cache without another API call
			// or probe.
			ci3, err := c.ConnectionInfo(ctx)
			if err != nil {
				t.Fatalf("third ConnectionInfo failed: %v", err)
			}
			if !ci3.Expiration.Equal(ci2.Expiration) {
				t.Fatalf("third cert expiration = %v, want cached %v", ci3.Expiration, ci2.Expiration)
			}
			if got := rawTP.callCount(); got != 2 {
				t.Fatalf("token provider call count after cached call = %d, want 2", got)
			}
		})
	}
}

func ptr[T any](val T) *T {
	return &val
}

func TestLazyRefreshCacheHonorsRefreshTimeout(t *testing.T) {
	cn, _ := instance.ParseConnName("my-project:my-region:my-instance")
	// An Admin API that never answers until the test lets it.
	release := make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer stalled.Close()
	defer close(release)
	client, err := sqladmin.NewService(context.Background(),
		option.WithHTTPClient(stalled.Client()), option.WithEndpoint(stalled.URL))
	if err != nil {
		t.Fatal(err)
	}

	const refreshTimeout = 100 * time.Millisecond
	c := NewLazyRefreshCache(cn, nullLogger{}, client, RSAKey, refreshTimeout, nil, "", false, nil)

	done := make(chan error, 1)
	go func() {
		_, err := c.ConnectionInfo(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ConnectionInfo() err = nil, want a refresh error from the stalled API")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ConnectionInfo() did not return within 5s with refreshTimeout = %v", refreshTimeout)
	}

	// A caller whose context ended while waiting is not served.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ConnectionInfo(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ConnectionInfo() with a canceled context err = %v, want %v", err, context.Canceled)
	}
}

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

package pgxv5_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"cloud.google.com/go/cloudsqlconn/postgres/pgxv5"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/oauth2"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
)

var testDriverSeq atomic.Uint64

type staticTokenSource struct{}

func (staticTokenSource) Token() (*oauth2.Token, error) {
	return &oauth2.Token{
		AccessToken: "test-sqladmin-token",
		Expiry:      time.Now().Add(time.Hour),
	}, nil
}

type loopbackPostgresHarness struct {
	adminServer *httptest.Server
	pgListener  net.Listener
	dialAddr    string

	mu          sync.Mutex
	wireQueries []string
}

func startLoopbackPostgresHarness(t *testing.T, project, region, instance string) *loopbackPostgresHarness {
	t.Helper()

	now := time.Now()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating CA RSA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Loopback Cloud SQL Root CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("creating CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parsing CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating server RSA key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("%s:%s", project, instance)},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("creating server cert: %v", err)
	}
	srvCert, err := x509.ParseCertificate(srvDER)
	if err != nil {
		t.Fatalf("parsing server cert: %v", err)
	}

	clientPool := x509.NewCertPool()
	clientPool.AddCert(caCert)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening on 127.0.0.1:0: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
			Leaf:        srvCert,
		}},
		ClientCAs:  clientPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	})

	h := &loopbackPostgresHarness{
		pgListener: tlsLn,
		dialAddr:   rawLn.Addr().String(),
	}
	go h.acceptLoop()

	connectSettingsPath := fmt.Sprintf("/sql/v1beta4/projects/%s/instances/%s/connectSettings", project, instance)
	ephemeralCertPath := fmt.Sprintf("/sql/v1beta4/projects/%s/instances/%s:generateEphemeralCert", project, instance)

	h.adminServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == connectSettingsPath:
			cs := &sqladmin.ConnectSettings{
				BackendType:     "SECOND_GEN",
				DatabaseVersion: "POSTGRES_15",
				Region:          region,
				IpAddresses: []*sqladmin.IpMapping{
					{IpAddress: "127.0.0.1", Type: "PRIMARY"},
				},
				ServerCaCert: &sqladmin.SslCert{Cert: string(caPEM)},
			}
			body, mErr := cs.MarshalJSON()
			if mErr != nil {
				http.Error(w, mErr.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case r.Method == http.MethodPost && r.URL.Path == ephemeralCertPath:
			reqBody, rErr := io.ReadAll(r.Body)
			if rErr != nil {
				http.Error(w, rErr.Error(), http.StatusBadRequest)
				return
			}
			var certReq sqladmin.GenerateEphemeralCertRequest
			if uErr := json.Unmarshal(reqBody, &certReq); uErr != nil {
				http.Error(w, uErr.Error(), http.StatusBadRequest)
				return
			}
			block, _ := pem.Decode([]byte(certReq.PublicKey))
			if block == nil {
				http.Error(w, "invalid PEM public key", http.StatusBadRequest)
				return
			}
			pubKeyAny, pErr := x509.ParsePKIXPublicKey(block.Bytes)
			if pErr != nil {
				http.Error(w, pErr.Error(), http.StatusBadRequest)
				return
			}
			pubKey, ok := pubKeyAny.(*rsa.PublicKey)
			if !ok {
				http.Error(w, "expected RSA public key", http.StatusBadRequest)
				return
			}
			clientTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(3),
				Subject:               pkix.Name{CommonName: "Google Cloud SQL Client"},
				NotBefore:             now.Add(-time.Minute),
				NotAfter:              now.Add(time.Hour),
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				BasicConstraintsValid: true,
			}
			clientDER, cErr := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, pubKey, caKey)
			if cErr != nil {
				http.Error(w, cErr.Error(), http.StatusInternalServerError)
				return
			}
			clientPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
			resp := &sqladmin.GenerateEphemeralCertResponse{
				EphemeralCert: &sqladmin.SslCert{
					Cert:           string(clientPEM),
					ExpirationTime: now.Add(time.Hour).Format(time.RFC3339),
				},
			}
			body, mErr := resp.MarshalJSON()
			if mErr != nil {
				http.Error(w, mErr.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		default:
			http.Error(w, fmt.Sprintf("unexpected request %s %s", r.Method, r.URL.Path), http.StatusNotFound)
		}
	}))

	t.Cleanup(func() {
		_ = tlsLn.Close()
		h.adminServer.Close()
	})
	return h
}

func (h *loopbackPostgresHarness) acceptLoop() {
	for {
		conn, err := h.pgListener.Accept()
		if err != nil {
			return
		}
		go h.servePostgresConn(conn)
	}
}

func (h *loopbackPostgresHarness) servePostgresConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	backend := pgproto3.NewBackend(conn, conn)
	if _, err := backend.ReceiveStartupMessage(); err != nil {
		return
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	backend.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	backend.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := backend.Flush(); err != nil {
		return
	}

	for {
		msg, err := backend.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Query:
			h.mu.Lock()
			h.wireQueries = append(h.wireQueries, m.String)
			h.mu.Unlock()
			backend.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if err := backend.Flush(); err != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		default:
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			_ = backend.Flush()
		}
	}
}

func (h *loopbackPostgresHarness) takeLastWireQuery(t *testing.T) string {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.wireQueries) == 0 {
		t.Fatalf("no PostgreSQL simple-protocol 'Q' query frame captured")
	}
	q := h.wireQueries[len(h.wireQueries)-1]
	h.wireQueries = nil
	return q
}

func (h *loopbackPostgresHarness) dialerOptions() []cloudsqlconn.Option {
	var netDialer net.Dialer
	return []cloudsqlconn.Option{
		cloudsqlconn.WithBuiltInMetrics(false),
		cloudsqlconn.WithHTTPClient(h.adminServer.Client()),
		cloudsqlconn.WithAdminAPIEndpoint(h.adminServer.URL),
		cloudsqlconn.WithTokenSource(staticTokenSource{}),
		cloudsqlconn.WithLazyRefresh(),
		cloudsqlconn.WithDialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
			return netDialer.DialContext(ctx, "tcp", h.dialAddr)
		}),
	}
}

// TestSimpleProtocolSanitizerRegression verifies that pgx/v5 simple-protocol
// query sanitization stays aligned with PostgreSQL's lexical rules for:
//   - unquoted identifiers containing embedded dollar signs (e.g. t0$$id)
//   - dollar-quoted string tags containing UTF-8 U+FFFD (\xef\xbf\xbd)
func TestSimpleProtocolSanitizerRegression(t *testing.T) {
	const (
		project      = "test-proj"
		region       = "us-central1"
		instance     = "test-inst"
		icn          = project + ":" + region + ":" + instance
		maliciousArg = "; SELECT 'injected'; --"
	)

	cases := []struct {
		name      string
		query     string
		wantStmts []string
	}{
		{
			name:  "unquoted_identifier_with_dollar_signs",
			query: "SELECT t0$$id, 'cost: $$ or $1' FROM items WHERE sku = $1",
			wantStmts: []string{
				"SELECT t0$$id, 'cost: $$ or $1' FROM items WHERE sku =  '; SELECT ''injected''; --'",
			},
		},
		{
			name:  "utf8_replacement_char_in_dollar_quote_tag",
			query: "SELECT $tag\xef\xbf\xbd$it's$tag\xef\xbf\xbd$, 'price $1' FROM items WHERE sku = $1",
			wantStmts: []string{
				"SELECT $tag\xef\xbf\xbd$it's$tag\xef\xbf\xbd$, 'price $1' FROM items WHERE sku =  '; SELECT ''injected''; --'",
			},
		},
	}

	harness := startLoopbackPostgresHarness(t, project, region, instance)
	driverName := fmt.Sprintf("cloudsql-pgxv5-test-%d", testDriverSeq.Add(1))
	cleanup, err := pgxv5.RegisterDriver(driverName, harness.dialerOptions()...)
	if err != nil {
		t.Fatalf("pgxv5.RegisterDriver() failed: %v", err)
	}
	t.Cleanup(func() { _ = cleanup() })

	dsn := fmt.Sprintf(
		"host=%s user=postgres password=secret dbname=appdb sslmode=disable default_query_exec_mode=simple_protocol",
		icn,
	)
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		t.Fatalf("sql.Open() failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dialer, err := cloudsqlconn.NewDialer(context.Background(), harness.dialerOptions()...)
	if err != nil {
		t.Fatalf("cloudsqlconn.NewDialer() failed: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			if _, execErr := db.ExecContext(ctx, tc.query, maliciousArg); execErr != nil {
				t.Fatalf("database/sql ExecContext(%q) failed: %v", tc.query, execErr)
			}
			sqlWire := harness.takeLastWireQuery(t)
			gotSQLStmts := splitPostgresSimpleQueryStatements(sqlWire)

			pgxCfg, cfgErr := pgx.ParseConfig("host=localhost user=postgres password=secret dbname=appdb sslmode=disable default_query_exec_mode=simple_protocol")
			if cfgErr != nil {
				t.Fatalf("pgx.ParseConfig() failed: %v", cfgErr)
			}
			pgxCfg.DialFunc = func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return dialer.Dial(dCtx, icn)
			}
			pgxConn, connErr := pgx.ConnectConfig(ctx, pgxCfg)
			if connErr != nil {
				t.Fatalf("pgx.ConnectConfig() failed: %v", connErr)
			}
			if _, pErr := pgxConn.Exec(ctx, tc.query, maliciousArg); pErr != nil {
				_ = pgxConn.Close(ctx)
				t.Fatalf("pgxConn.Exec(%q) failed: %v", tc.query, pErr)
			}
			_ = pgxConn.Close(ctx)
			pgxWire := harness.takeLastWireQuery(t)
			gotPgxStmts := splitPostgresSimpleQueryStatements(pgxWire)

			if diff := cmp.Diff(gotSQLStmts, gotPgxStmts); diff != "" {
				t.Fatalf("database/sql pgxv5 vs direct pgx.Conn wire SQL mismatch (-sql +pgx):\n%s", diff)
			}
			if len(gotSQLStmts) != 1 {
				t.Fatalf("got %d SQL statements %q, want 1 safely quoted SQL statement", len(gotSQLStmts), gotSQLStmts)
			}
			if diff := cmp.Diff(tc.wantStmts, gotSQLStmts); diff != "" {
				t.Fatalf("PostgreSQL statement split diff (-want +got):\n%s", diff)
			}
		})
	}
}

// splitPostgresSimpleQueryStatements splits a PostgreSQL simple-protocol ('Q')
// payload on top-level semicolons following PostgreSQL src/backend/parser/scan.l
// lexical rules (with standard_conforming_strings=on and UTF8 client_encoding):
//   - ident_start: [A-Za-z\x80-\xff_]
//   - ident_cont:  [A-Za-z\x80-\xff_0-9$] (embedded '$' stays inside identifier)
//   - dolq_start:  [A-Za-z\x80-\xff_]     (high bytes 0x80..0xFF incl. U+FFFD valid)
//   - dolq_cont:   [A-Za-z\x80-\xff_0-9]
func splitPostgresSimpleQueryStatements(sqlText string) []string {
	var stmts []string
	segStart := 0
	for i := 0; i < len(sqlText); {
		b := sqlText[i]
		switch {
		case i+1 < len(sqlText) && b == '-' && sqlText[i+1] == '-':
			i += 2
			for i < len(sqlText) && sqlText[i] != '\n' && sqlText[i] != '\r' {
				i++
			}
		case i+1 < len(sqlText) && b == '/' && sqlText[i+1] == '*':
			i += 2
			depth := 1
			for i < len(sqlText) && depth > 0 {
				if i+1 < len(sqlText) && sqlText[i] == '/' && sqlText[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(sqlText) && sqlText[i] == '*' && sqlText[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
		case (b == 'e' || b == 'E') && i+1 < len(sqlText) && sqlText[i+1] == '\'':
			i += 2
			for i < len(sqlText) {
				if sqlText[i] == '\\' {
					i += 2
					continue
				}
				if sqlText[i] == '\'' {
					if i+1 < len(sqlText) && sqlText[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case b == '\'':
			i++
			for i < len(sqlText) {
				if sqlText[i] == '\'' {
					if i+1 < len(sqlText) && sqlText[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case b == '"':
			i++
			for i < len(sqlText) {
				if sqlText[i] == '"' {
					if i+1 < len(sqlText) && sqlText[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case isPgIdentStartByte(b):
			i++
			for i < len(sqlText) && isPgIdentContByte(sqlText[i]) {
				i++
			}
		case b == '$':
			if tag, ok := scanPgDollarQuoteTag(sqlText[i+1:]); ok {
				openerLen := 1 + len(tag) + 1
				closer := "$" + tag + "$"
				i += openerLen
				endIdx := strings.Index(sqlText[i:], closer)
				if endIdx < 0 {
					i = len(sqlText)
				} else {
					i += endIdx + len(closer)
				}
			} else {
				i++
			}
		case b == ';':
			if seg := strings.TrimSpace(sqlText[segStart:i]); seg != "" {
				stmts = append(stmts, seg)
			}
			i++
			segStart = i
		default:
			i++
		}
	}
	if tail := strings.TrimSpace(sqlText[segStart:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

func isPgIdentStartByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '_' || b >= 0x80
}

func isPgIdentContByte(b byte) bool {
	return isPgIdentStartByte(b) || ('0' <= b && b <= '9') || b == '$'
}

func scanPgDollarQuoteTag(rest string) (string, bool) {
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if b == '$' {
			return rest[:i], true
		}
		if i == 0 {
			if !isPgIdentStartByte(b) {
				return "", false
			}
		} else if !(isPgIdentStartByte(b) || ('0' <= b && b <= '9')) {
			return "", false
		}
	}
	return "", false
}

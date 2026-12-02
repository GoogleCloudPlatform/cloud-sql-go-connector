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
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/cloudsqlconn/errtype"
	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/mock"
	"cloud.google.com/go/cloudsqlconn/internal/sqldataclient"
	sqlpb "cloud.google.com/go/sql/apiv1beta4/sqlpb"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	sqladmin "google.golang.org/api/sqladmin/v1beta4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

func startMockServer(t *testing.T, handler func(sqlpb.SqlDataService_StreamSqlDataServer) error) (string, func()) {
	lis, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	s := grpc.NewServer(
		grpc.MaxRecvMsgSize(100*1024*1024),
		grpc.MaxSendMsgSize(100*1024*1024),
	)
	fakeServer := &mock.FakeSQLDataServiceServer{
		OnStreamSQLData: handler,
	}
	sqlpb.RegisterSqlDataServiceServer(s, fakeServer)
	go func() {
		_ = s.Serve(lis)
	}()
	return lis.Addr().String(), func() { s.Stop() }
}

func TestDialerWithSqlData(t *testing.T) {
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		// Read initial connection settings
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if req.GetStartSession() == nil {
			return fmt.Errorf("expected StartSession, got %v", req)
		}
		// Echo loop
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}

			data := req.GetData()
			if data != nil {
				// Echo back
				err := stream.Send(&sqlpb.StreamSqlDataResponse{
					Message: &sqlpb.StreamSqlDataResponse_Data{
						Data: &sqlpb.DataPacket{
							Data: data.GetData(),
						},
					},
				})
				if err != nil {
					return err
				}
			}
		}
	}

	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	// 3. Initialize Dialer
	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// 4. Connect
	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	// 5. Send/Receive Data
	msg := []byte("hello world")
	_, err = conn.Write(msg)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	buf := make([]byte, len(msg))
	_, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	err = conn.Close()
	if err != nil {
		t.Fatalf("close failed: %v", err)
	}

	if string(buf) != string(msg) {
		t.Errorf("Got %q, want %q", string(buf), string(msg))
	}
}

func TestDialerWithSqlData_AutoIAMAuthN(t *testing.T) {
	tcs := []struct {
		desc        string
		dialOpts    []DialOption
		wantAuthVal uint64
		hasAuthType bool
	}{
		{
			desc:        "Auto IAM enabled via WithDialIAMAuthN(true)",
			dialOpts:    []DialOption{WithSQLData(), WithDialIAMAuthN(true)},
			wantAuthVal: 2, // AUTO_IAM_AUTHENTICATION
			hasAuthType: true,
		},
		{
			desc:        "Auto IAM enabled with WithConnectTunnel and WithDialIAMAuthN(true)",
			dialOpts:    []DialOption{WithConnectTunnel(), WithDialIAMAuthN(true)},
			wantAuthVal: 2, // AUTO_IAM_AUTHENTICATION
			hasAuthType: true,
		},
		{
			desc:        "Auto IAM disabled via WithDialIAMAuthN(false)",
			dialOpts:    []DialOption{WithSQLData(), WithDialIAMAuthN(false)},
			wantAuthVal: 0,
			hasAuthType: false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			errCh := make(chan error, 1)
			var gotStartSession *sqlpb.StartSession
			handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
				defer close(errCh)
				req, err := stream.Recv()
				if err != nil {
					errCh <- err
					return err
				}
				gotStartSession = req.GetStartSession()
				if gotStartSession == nil {
					err := fmt.Errorf("expected StartSession in first message, got %v", req)
					errCh <- err
					return err
				}
				return nil
			}

			addr, cleanup := startMockServer(t, handler)
			defer cleanup()

			ctx := context.Background()
			d, err := NewDialer(ctx,
				WithTokenSource(mock.EmptyTokenSource{}),
				WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
			)
			if err != nil {
				t.Fatalf("NewDialer failed: %v", err)
			}
			defer d.Close()

			conn, err := d.Dial(ctx, "proj:reg:inst", tc.dialOpts...)
			if err != nil {
				t.Fatalf("Dial failed: %v", err)
			}
			defer conn.Close()

			if err := <-errCh; err != nil {
				t.Fatalf("server error: %v", err)
			}

			startSession := gotStartSession
			if startSession == nil {
				t.Fatal("expected StartSession message, got nil")
			}

			// Parse unknown fields from StartSession looking for field 4 (authentication_type)
			raw := startSession.ProtoReflect().GetUnknown()
			var gotAuthVal uint64
			var foundAuthType bool
			for len(raw) > 0 {
				num, typ, n := protowire.ConsumeField(raw)
				if n < 0 {
					t.Fatalf("failed to parse unknown fields: %v", protowire.ParseError(n))
				}
				if num == 4 && typ == protowire.VarintType {
					val, _ := protowire.ConsumeVarint(raw[protowire.SizeTag(num):])
					gotAuthVal = val
					foundAuthType = true
				}
				raw = raw[n:]
			}

			if foundAuthType != tc.hasAuthType {
				t.Errorf("foundAuthType = %v, want %v", foundAuthType, tc.hasAuthType)
			}
			if foundAuthType && gotAuthVal != tc.wantAuthVal {
				t.Errorf("got authentication_type = %d, want %d", gotAuthVal, tc.wantAuthVal)
			}
		})
	}
}

func TestDialerWithSqlData_ConnectionFailure(t *testing.T) {
	handler := func(_ sqlpb.SqlDataService_StreamSqlDataServer) error {
		return fmt.Errorf("simulated connection failure")
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		// If Dial fails, that's also acceptable (e.g. if Send fails synchronously)
		return
	}
	defer conn.Close()

	// If Dial succeeded, Read must fail
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read expected error, got nil")
	}
}

func TestDialerWithSqlData_StreamInterruption(t *testing.T) {
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		// Handshake
		if _, err := stream.Recv(); err != nil {
			return err
		}
		// Receive one data message
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		// Echo it back
		if data := req.GetData(); data != nil {
			err := stream.Send(&sqlpb.StreamSqlDataResponse{
				Message: &sqlpb.StreamSqlDataResponse_Data{
					Data: &sqlpb.DataPacket{
						Data: data.GetData(),
					},
				},
			})

			if err != nil {
				return err
			}
		}

		// Then fail
		return fmt.Errorf("simulated interruption")
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)

	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	// Next read should fail
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read expected error, got nil")
	}
}

func TestDialerWithSqlData_ClientCancellation(t *testing.T) {
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			data := req.GetData()
			if data != nil {
				err := stream.Send(&sqlpb.StreamSqlDataResponse{
					Message: &sqlpb.StreamSqlDataResponse_Data{
						Data: &sqlpb.DataPacket{
							Data: data.GetData(),
						},
					},
				})
				if err != nil {
					return err
				}
			}
		}
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// Use a cancellable context for Dial.
	dialCtx, cancel := context.WithCancel(context.Background())
	conn, err := d.Dial(dialCtx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	cancel()

	// Read/Write should still work because cancel only affects dialing
	msg := []byte("hello")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write failed after cancel: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read failed after cancel: %v", err)
	}
	if string(buf) != string(msg) {
		t.Errorf("Got %q, want %q", string(buf), string(msg))
	}
}

func TestDialerWithSqlData_ConcurrentConnections(t *testing.T) {
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			data := req.GetData()
			if data != nil {
				err := stream.Send(&sqlpb.StreamSqlDataResponse{
					Message: &sqlpb.StreamSqlDataResponse_Data{
						Data: &sqlpb.DataPacket{
							Data: data.GetData(),
						},
					},
				})
				if err != nil {
					return err
				}
			}
		}
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
			if err != nil {
				t.Errorf("Dial failed: %v", err)
				return
			}
			defer conn.Close()

			msg := []byte("hello")
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("Write failed: %v", err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Errorf("Read failed: %v", err)
				return
			}
			if string(buf) != string(msg) {
				t.Errorf("Got %q, want %q", string(buf), string(msg))
			}
		}()
	}
	wg.Wait()
}

func TestDialerWithSqlData_HeadersAndSequence(t *testing.T) {
	errCh := make(chan error, 1)
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		defer close(errCh)
		md, ok := metadata.FromIncomingContext(stream.Context())
		if !ok {
			err := fmt.Errorf("no metadata")
			errCh <- err
			return err
		}

		// 1. Assert x-goog-user-project
		userProjects := md.Get("x-goog-user-project")
		foundProj := false
		for _, p := range userProjects {
			if p == "quotaProj" {
				foundProj = true
				break
			}
		}
		if !foundProj {
			err := fmt.Errorf("metadata x-goog-user-project mismatch: got %v, want to contain quotaProj", userProjects)
			errCh <- err
			return err
		}

		// 1b. Assert user-agent
		userAgents := md.Get("user-agent")
		foundUA := false
		for _, ua := range userAgents {
			if strings.Contains(ua, "userAgent") {
				foundUA = true
				break
			}
		}
		if !foundUA {
			err := fmt.Errorf("metadata user-agent mismatch: got %v, want to contain userAgent", userAgents)
			errCh <- err
			return err
		}

		// 2. Assert x-goog-request-params (location_id)
		params := md.Get("x-goog-request-params")
		// NOTE: Current implementation of connectNoIP does NOT explicitly set this header in the context
		// passed to StreamSqlData. Unless GAPIC does it (which is unlikely for client-streaming init),
		// this might fail.
		// We expect location_id=locations/reg
		foundLocation := false
		for _, p := range params {
			if strings.Contains(p, "location_id=locations/reg") {
				foundLocation = true
				break
			}
		}
		if !foundLocation {
			err := fmt.Errorf("metadata x-goog-request-params mismatch: got %v, want location_id=locations/reg", params)
			errCh <- err
			return err
		}

		// 3. Verify StartSession in first message
		req, err := stream.Recv()
		if err != nil {
			errCh <- err
			return err
		}
		settings := req.GetStartSession()
		if settings == nil {
			err := fmt.Errorf("expected StartSession in first message, got %v", req)
			errCh <- err
			return err
		}

		// Verify instance ID
		inst := settings.GetInstanceId()
		if inst != "projects/proj/instances/inst" {
			err := fmt.Errorf("StartSession instance mismatch: got %q, want projects/proj/instances/inst", inst)
			errCh <- err
			return err
		}

		return nil
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := NewDialer(ctx,
		WithQuotaProject("quotaProj"),
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData()),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "quotaProj", nullLogger{}, true, 45*time.Minute, "userAgent")))

	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	// Wait for server verification
	if err := <-errCh; err != nil {
		t.Fatalf("Server verification failed: %v", err)
	}
	conn.Close()
}

func TestDialerWithSqlData_LargePayload(t *testing.T) {
	// 10MB payload
	payloadSize := 10 * 1024 * 1024
	largeData := make([]byte, payloadSize)
	for i := range largeData {
		largeData[i] = byte(i % 256)
	}

	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		// Handshake
		if _, err := stream.Recv(); err != nil {
			return err
		}
		// Echo loop
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			data := req.GetData()
			if data != nil {
				err := stream.Send(&sqlpb.StreamSqlDataResponse{
					Message: &sqlpb.StreamSqlDataResponse_Data{
						Data: &sqlpb.DataPacket{
							Data: data.GetData(),
						},
					},
				})
				if err != nil {
					return err
				}
			}
		}
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	go func() {
		if _, err := conn.Write(largeData); err != nil {
			t.Errorf("Write failed: %v", err)
		}
	}()

	recvBuf := make([]byte, payloadSize)
	if _, err := io.ReadFull(conn, recvBuf); err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	for i := range recvBuf {
		if recvBuf[i] != largeData[i] {
			t.Fatalf("Received data mismatch at index %d", i)
		}
	}
}

func TestDialerWithSqlDataTimeout(t *testing.T) {
	// A handler that blocks on Recv, so it never completes.
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		_, _ = stream.Recv() // read initial settings
		time.Sleep(5 * time.Second)
		return nil
	}

	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	// Set a short timeout
	dialTimeout := 500 * time.Millisecond
	d, err := newTestDialer(ctx, addr, dialTimeout)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// 4. Connect
	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		// If dial failed, check the error
		if !strings.Contains(strings.ToLower(err.Error()), "deadline") {
			t.Fatalf("expected deadline exceeded error during dial, got: %v", err)
		}
		return
	}
	defer conn.Close()

	// If Dial succeeded, Read should fail due to timeout
	_, err = conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected Read to fail due to timeout, but it succeeded")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "deadline") {
		t.Fatalf("expected deadline exceeded error during read, got: %v", err)
	}
}

func TestDialerWithSqlData_DialCancellation(t *testing.T) {
	handler := func(_ sqlpb.SqlDataService_StreamSqlDataServer) error {
		return nil
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := newTestDialer(ctx, addr, 45*time.Minute)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// Use a context that is already cancelled.
	dialCtx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = d.Dial(dialCtx, "proj:reg:inst", WithSQLData())
	if err == nil {
		t.Fatal("Dial expected error with cancelled context, got nil")
	}
	if !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("Expected context canceled error, got: %v", err)
	}
}

func newTestDialer(ctx context.Context, addr string, dialTimeout time.Duration) (*Dialer, error) {
	opts := []Option{
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData()),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, dialTimeout, "")),
	}

	return NewDialer(ctx, opts...)
}

func TestDialerWithSqlData_ResourceExhaustedCooldown(t *testing.T) {
	var callCount int
	var mu sync.Mutex
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		mu.Lock()
		callCount++
		mu.Unlock()
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return status.Error(codes.ResourceExhausted, "resource busy")
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	cooldown := 500 * time.Millisecond
	d, err := NewDialer(ctx,
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData()),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
		WithResourceExhaustedCooldownPeriod(cooldown),
	)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// First dial might succeed, if so we must read to get the error
	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err == nil {
		defer conn.Close()
		_, err = conn.Read(make([]byte, 1))
	}
	if err == nil {
		t.Fatal("expected Dial or Read to fail")
	}
	if !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("expected resource busy error, got: %v", err)
	}

	mu.Lock()
	if callCount != 1 {
		t.Errorf("expected 1 call to server, got %d", callCount)
	}
	mu.Unlock()

	// Second dial immediately should fail with ResourceExhaustedError (cooldown active)
	// and should NOT call the server
	_, err = d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err == nil {
		t.Fatal("expected Dial to fail during cooldown")
	}
	var reErr *errtype.ResourceExhaustedError
	if !errors.As(err, &reErr) {
		t.Fatalf("expected ResourceExhaustedError, got: %T (%v)", err, err)
	}
	if !strings.Contains(err.Error(), "cooldown active") {
		t.Errorf("expected cooldown active message, got: %v", err)
	}

	mu.Lock()
	if callCount != 1 {
		t.Errorf("expected still 1 call to server (cooldown should prevent call), got %d", callCount)
	}
	mu.Unlock()

	// Wait for cooldown to expire (max backoff for attempt 1 is cooldown * 1.618)
	time.Sleep(2 * cooldown)

	// Third dial might succeed, if so we must read to get the error
	conn2, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err == nil {
		defer conn2.Close()
		_, err = conn2.Read(make([]byte, 1))
	}
	if err == nil {
		t.Fatal("expected Dial or Read to fail after cooldown")
	}
	if errors.As(err, &reErr) {
		t.Fatalf("expected server error, got cooldown error: %v", err)
	}
	if !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("expected resource busy error from server, got: %v", err)
	}

	mu.Lock()
	if callCount != 2 {
		t.Errorf("expected 2 calls to server after cooldown, got %d", callCount)
	}
	mu.Unlock()
}

func TestDialerWithSqlData_ResourceExhaustedCooldown_StreamError(t *testing.T) {
	var callCount int
	var mu sync.Mutex
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		mu.Lock()
		callCount++
		mu.Unlock()
		// Handshake
		if _, err := stream.Recv(); err != nil {
			return err
		}
		// Return error on first actual data stream read (or just close stream with error)
		return status.Error(codes.ResourceExhausted, "resource busy")
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	cooldown := 500 * time.Millisecond
	d, err := NewDialer(ctx,
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData()),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
		WithResourceExhaustedCooldownPeriod(cooldown),
	)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	// First dial should succeed (handshake succeeds)
	conn, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer conn.Close()

	// First read should fail with ResourceExhausted
	_, err = conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected Read to fail")
	}
	if !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("expected resource busy error, got: %v", err)
	}

	mu.Lock()
	if callCount != 1 {
		t.Errorf("expected 1 call to server, got %d", callCount)
	}
	mu.Unlock()

	// Second dial immediately should fail with ResourceExhaustedError (cooldown active)
	_, err = d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err == nil {
		t.Fatal("expected Dial to fail during cooldown")
	}
	var reErr *errtype.ResourceExhaustedError
	if !errors.As(err, &reErr) {
		t.Fatalf("expected ResourceExhaustedError, got: %T (%v)", err, err)
	}

	mu.Lock()
	if callCount != 1 {
		t.Errorf("expected still 1 call to server, got %d", callCount)
	}
	mu.Unlock()

	// Wait for cooldown to expire (max backoff for attempt 1 is cooldown * 1.618)
	time.Sleep(2 * cooldown)

	// Third dial should call the server again
	conn2, err := d.Dial(ctx, "proj:reg:inst", WithSQLData())
	if err != nil {
		t.Fatalf("Dial failed after cooldown: %v", err)
	}
	defer conn2.Close()

	// Perform a read to ensure the server handler has run and failed
	_, err = conn2.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected Read to fail after cooldown")
	}
	if !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("expected resource busy error, got: %v", err)
	}

	mu.Lock()
	if callCount != 2 {
		t.Errorf("expected 2 calls to server after cooldown, got %d", callCount)
	}
	mu.Unlock()
}

func TestDialerWithSqlData_ResourceExhaustedBackoff(t *testing.T) {
	var succeed bool
	var succeedMu sync.Mutex
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		// Read initial connection settings (StartSession)
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if req.GetStartSession() == nil {
			return fmt.Errorf("expected StartSession, got %v", req)
		}

		succeedMu.Lock()
		s := succeed
		succeedMu.Unlock()

		if !s {
			return status.Error(codes.ResourceExhausted, "resource busy")
		}

		// Echo loop
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}

			data := req.GetData()
			if data != nil {
				// Echo back
				err := stream.Send(&sqlpb.StreamSqlDataResponse{
					Message: &sqlpb.StreamSqlDataResponse_Data{
						Data: &sqlpb.DataPacket{
							Data: data.GetData(),
						},
					},
				})
				if err != nil {
					return err
				}
			}
		}
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	cooldown := 500 * time.Millisecond
	d, err := NewDialer(ctx,
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData()),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
		WithResourceExhaustedCooldownPeriod(cooldown),
	)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	instName := "proj:reg:inst"
	cn, _ := instance.ParseConnName(instName)
	key := createKey(cn)

	// Helper to get state
	getState := func() *sqlDataConnState {
		d.lock.RLock()
		state := d.sqlDataConnState[key]
		d.lock.RUnlock()
		return state
	}

	// 1. Initial State
	state := getState()
	if state != nil {
		t.Fatalf("expected state to be nil before first dial, got: %+v", state)
	}

	// 2. First failure (Dial succeeds, Read fails)
	conn, err := d.Dial(ctx, instName, WithSQLData())
	if err != nil {
		t.Fatalf("first Dial failed: %v", err)
	}
	_, err = conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected Read to fail")
	}
	conn.Close()

	state = getState()
	if state == nil {
		t.Fatal("expected state to be initialized after failure")
	}
	state.mu.Lock()
	counter := state.backoffCounter
	cooldownUntil := state.cooldownUntil
	state.mu.Unlock()

	if counter != 1 {
		t.Errorf("expected backoffCounter to be 1, got: %d", counter)
	}
	if cooldownUntil.Before(time.Now()) {
		t.Errorf("expected cooldownUntil to be in the future, got: %v", cooldownUntil)
	}
	firstCooldownDuration := time.Until(cooldownUntil)
	if firstCooldownDuration < 400*time.Millisecond || firstCooldownDuration > 900*time.Millisecond {
		t.Errorf("expected first cooldown duration to be ~500ms-809ms, got: %v", firstCooldownDuration)
	}

	// 3. Second failure (Dial should fail immediately due to cooldown)
	_, err = d.Dial(ctx, instName, WithSQLData())
	if err == nil {
		t.Fatal("expected Dial to fail during cooldown")
	}

	state.mu.Lock()
	counter = state.backoffCounter
	state.mu.Unlock()
	if counter != 1 {
		t.Errorf("expected backoffCounter to remain 1 during cooldown Dial, got: %d", counter)
	}

	// Wait for cooldown to expire
	time.Sleep(firstCooldownDuration + 50*time.Millisecond)

	// Now dial again, should call server and fail again on read, incrementing counter to 2
	conn2, err := d.Dial(ctx, instName, WithSQLData())
	if err != nil {
		t.Fatalf("second Dial failed: %v", err)
	}
	_, err = conn2.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("expected second Read to fail")
	}
	conn2.Close()

	state.mu.Lock()
	counter = state.backoffCounter
	cooldownUntil = state.cooldownUntil
	state.mu.Unlock()

	if counter != 2 {
		t.Errorf("expected backoffCounter to be 2, got: %d", counter)
	}
	secondCooldownDuration := time.Until(cooldownUntil)
	if secondCooldownDuration < 700*time.Millisecond || secondCooldownDuration > 1400*time.Millisecond {
		t.Errorf("expected second cooldown duration to be ~809ms-1309ms, got: %v", secondCooldownDuration)
	}

	// Wait for second cooldown to expire
	time.Sleep(secondCooldownDuration + 50*time.Millisecond)

	// 4. Success (Dial succeeds, Write/Read succeeds)
	succeedMu.Lock()
	succeed = true
	succeedMu.Unlock()

	conn3, err := d.Dial(ctx, instName, WithSQLData())
	if err != nil {
		t.Fatalf("third Dial failed: %v", err)
	}
	defer conn3.Close()

	// Write and Read to ensure it is successful
	want := []byte("test")
	if _, err := conn3.Write(want); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn3, got); err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	// Verify state is reset
	state = getState()
	if state == nil {
		t.Fatal("expected state to exist")
	}
	state.mu.Lock()
	counter = state.backoffCounter
	cooldownUntil = state.cooldownUntil
	state.mu.Unlock()

	if counter != 0 {
		t.Errorf("expected backoffCounter to be reset to 0, got: %d", counter)
	}
	if !cooldownUntil.IsZero() {
		t.Errorf("expected cooldownUntil to be cleared (zero time), got: %v", cooldownUntil)
	}
}

func TestDialerWithConnectTunnel_NoFallbackOnPreconditionFailed(t *testing.T) {
	handler := func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		return status.Error(codes.FailedPrecondition, "Instance does not allow connect tunnel.")
	}
	addr, cleanup := startMockServer(t, handler)
	defer cleanup()

	ctx := context.Background()
	d, err := NewDialer(ctx,
		WithTokenSource(mock.EmptyTokenSource{}),
		WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
	)
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	conn, err := d.Dial(ctx, "proj:reg:inst", WithConnectTunnel())
	if err == nil {
		defer conn.Close()
		_, err = conn.Read(make([]byte, 1))
	}
	if err == nil {
		t.Fatal("expected error from FailedPrecondition without fallback, got nil")
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("got error code %v (%v), want %v", status.Code(err), err, codes.FailedPrecondition)
	}
	if !strings.Contains(err.Error(), "Instance does not allow connect tunnel.") {
		t.Errorf("got error %v, want to contain 'Instance does not allow connect tunnel.'", err)
	}
}

func TestDialerWithSqlDataAndConnectTunnel_Error(t *testing.T) {
	ctx := context.Background()

	_, err := NewDialer(ctx,
		WithTokenSource(mock.EmptyTokenSource{}),
		WithDefaultDialOptions(WithSQLData(), WithConnectTunnel()),
	)
	var cfgErr *errtype.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError when passing WithSQLData and WithConnectTunnel in NewDialer, got: %v", err)
	}

	d, err := NewDialer(ctx, WithTokenSource(mock.EmptyTokenSource{}))
	if err != nil {
		t.Fatalf("NewDialer failed: %v", err)
	}
	defer d.Close()

	if _, err := d.Dial(ctx, "proj:reg:inst", WithSQLData(), WithConnectTunnel()); !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError when passing WithSQLData and WithConnectTunnel in Dial, got: %v", err)
	}
	if _, err := d.Dial(ctx, "proj:reg:inst", WithConnectTunnel(), WithSQLData()); !errors.As(err, &cfgErr) {
		t.Fatalf("expected ConfigError when passing WithConnectTunnel and WithSQLData in Dial, got: %v", err)
	}
}

// metadataTokenProvider returns tokens marked the way the auth library marks
// tokens from the Compute Engine metadata server, as on GCE and GKE. The auth
// library does not check the universe domain of such tokens.
type metadataTokenProvider struct{}

func (metadataTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{
		Value:    "metadata-token",
		Metadata: map[string]interface{}{"auth.google.tokenSource": "compute-metadata"},
	}, nil
}

// TestDialerWithSqlData_UniverseDomain checks that the SQL Data API client
// stays in the configured universe: it dials sqladmin.UNIVERSE_DOMAIN:443
// unless WithSQLDataEndpoint is set, and it opens no stream when the
// credentials belong to another universe.
func TestDialerWithSqlData_UniverseDomain(t *testing.T) {
	const ud = "tpc.example"
	saJSON := serviceAccountJSONWithRealKey(t, ud)
	saCreds, err := credentials.DetectDefault(&credentials.DetectOptions{
		Scopes:          []string{sqladmin.SqlserviceAdminScope},
		CredentialsJSON: saJSON,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Credentials without a universe domain belong to googleapis.com.
	defaultUniverseCreds := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: sentinelTokenProvider{},
	})
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "sentinel"})

	tcs := []struct {
		desc  string
		envUD string
		opts  []Option
		// wantAddr is the address the SQL Data API client dials.
		wantAddr string
		// wantRejected is true when the credentials must not be sent.
		wantRejected bool
	}{
		{
			desc:     "default universe",
			opts:     []Option{WithTokenSource(ts)},
			wantAddr: "sqladmin.googleapis.com:443",
		},
		{
			desc:     "WithUniverseDomain and service account key",
			opts:     []Option{WithUniverseDomain(ud), WithCredentialsJSON(saJSON)},
			wantAddr: "sqladmin.tpc.example:443",
		},
		{
			desc:     "env var and service account key",
			envUD:    ud,
			opts:     []Option{WithCredentialsJSON(saJSON)},
			wantAddr: "sqladmin.tpc.example:443",
		},
		{
			desc:     "WithUniverseDomain and WithCredentials",
			opts:     []Option{WithUniverseDomain(ud), WithCredentials(saCreds)},
			wantAddr: "sqladmin.tpc.example:443",
		},
		{
			desc:     "WithUniverseDomain and WithTokenSource",
			opts:     []Option{WithUniverseDomain(ud), WithTokenSource(ts)},
			wantAddr: "sqladmin.tpc.example:443",
		},
		{
			desc:  "env var and metadata server token",
			envUD: ud,
			opts: []Option{WithCredentials(auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: metadataTokenProvider{},
			}))},
			wantAddr: "sqladmin.tpc.example:443",
		},
		{
			desc:     "WithSQLDataEndpoint overrides the universe domain",
			opts:     []Option{WithUniverseDomain(ud), WithCredentialsJSON(saJSON), WithSQLDataEndpoint("sqldata.example:1234")},
			wantAddr: "sqldata.example:1234",
		},
		{
			desc:         "WithUniverseDomain and default universe credentials",
			opts:         []Option{WithUniverseDomain(ud), WithCredentials(defaultUniverseCreds)},
			wantAddr:     "sqladmin.tpc.example:443",
			wantRejected: true,
		},
		{
			desc:         "service account key from another universe",
			opts:         []Option{WithCredentialsJSON(saJSON)},
			wantAddr:     "sqladmin.googleapis.com:443",
			wantRejected: true,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			t.Setenv(universeDomainEnvVar, tc.envUD)

			var (
				mu     sync.Mutex
				dialed []string
				// auths holds the authorization header of each stream.
				auths []string
			)
			received := make(chan struct{}, 1)
			addr, cleanup := startMockServer(t, func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
				md, _ := metadata.FromIncomingContext(stream.Context())
				mu.Lock()
				auths = append(auths, strings.Join(md.Get("authorization"), ","))
				mu.Unlock()
				select {
				case received <- struct{}{}:
				default:
				}
				return nil
			})
			defer cleanup()
			// Send every connection to the local server, whatever the
			// address the client dials.
			dialLocal := func(ctx context.Context, target string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, target)
				mu.Unlock()
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			}
			opts := append([]Option{withSQLDataClientOptions(
				option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
				option.WithGRPCDialOption(grpc.WithContextDialer(dialLocal)),
			)}, tc.opts...)

			ctx := context.Background()
			d, err := NewDialer(ctx, opts...)
			if err != nil {
				t.Fatalf("NewDialer failed: %v", err)
			}
			defer d.Close()

			conn, err := d.Dial(ctx, "proj:reg:inst", WithConnectTunnel())
			if tc.wantRejected {
				if err == nil {
					conn.Close()
					t.Fatal("Dial succeeded, want a universe domain mismatch error")
				}
				if !strings.Contains(err.Error(), "does not match the universe domain") {
					t.Fatalf("Dial error = %v, want a universe domain mismatch error", err)
				}
				// Stop the client and the server so that anything sent
				// has been received.
				d.Close()
				cleanup()
			} else {
				if err != nil {
					t.Fatalf("Dial failed: %v", err)
				}
				defer conn.Close()
				select {
				case <-received:
				case <-time.After(10 * time.Second):
					t.Fatal("the server did not receive a stream")
				}
			}

			mu.Lock()
			defer mu.Unlock()
			if len(dialed) == 0 {
				t.Fatal("the client did not dial the SQL Data API")
			}
			for _, a := range dialed {
				if a != tc.wantAddr {
					t.Errorf("dialed %q, want %q", a, tc.wantAddr)
				}
			}
			if tc.wantRejected {
				if len(auths) != 0 {
					t.Errorf("the server received %d stream(s), want none", len(auths))
				}
			} else if len(auths) != 1 || !strings.HasPrefix(auths[0], "Bearer ") || auths[0] == "Bearer " {
				t.Errorf("authorization headers = %q, want one bearer token", auths)
			}
		})
	}
}

type staticDomainResolver struct {
	cn instance.ConnName
}

func (r staticDomainResolver) Resolve(_ context.Context, _ string) (instance.ConnName, error) {
	return r.cn, nil
}

func TestDialerWithSqlData_DomainVerification(t *testing.T) {
	ctx := context.Background()

	echoHandler := func(streamCalled *atomic.Int32) func(sqlpb.SqlDataService_StreamSqlDataServer) error {
		return func(stream sqlpb.SqlDataService_StreamSqlDataServer) error {
			streamCalled.Add(1)
			if _, err := stream.Recv(); err != nil {
				return err
			}
			for {
				req, err := stream.Recv()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				if data := req.GetData(); data != nil {
					if err := stream.Send(&sqlpb.StreamSqlDataResponse{
						Message: &sqlpb.StreamSqlDataResponse_Data{
							Data: &sqlpb.DataPacket{Data: data.GetData()},
						},
					}); err != nil {
						return err
					}
				}
			}
		}
	}

	t.Run("authorized domain succeeds and caches metadata", func(t *testing.T) {
		var streamCalls atomic.Int32
		addr, cleanupServer := startMockServer(t, echoHandler(&streamCalls))
		defer cleanupServer()

		inst := mock.NewFakeCSQLInstance("proj", "reg", "inst",
			mock.WithDNSMapping("write.cluster.global.sql-psc.goog.", "CLUSTER", "PRIVATE_SERVICE_CONNECT"),
		)
		// Expect exactly 1 Connect.Get call across 2 dials (second dial hits cache).
		client, cleanupAPI, err := mock.NewSQLAdminService(ctx, mock.InstanceGetSuccess(inst, 1))
		if err != nil {
			t.Fatalf("NewSQLAdminService failed: %v", err)
		}
		defer func() {
			if err := cleanupAPI(); err != nil {
				t.Errorf("API cleanup error: %v", err)
			}
		}()

		cn, err := instance.ParseConnNameWithDomainName("proj:reg:inst", "write.cluster.global.sql-psc.goog")
		if err != nil {
			t.Fatalf("ParseConnNameWithDomainName failed: %v", err)
		}

		d, err := NewDialer(ctx,
			WithTokenSource(mock.EmptyTokenSource{}),
			WithResolver(staticDomainResolver{cn: cn}),
			WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
		)
		if err != nil {
			t.Fatalf("NewDialer failed: %v", err)
		}
		defer d.Close()
		d.sqladmin = client

		for i := 0; i < 2; i++ {
			conn, err := d.Dial(ctx, "write.cluster.global.sql-psc.goog", WithConnectTunnel())
			if err != nil {
				t.Fatalf("Dial %d failed: %v", i, err)
			}
			msg := []byte("ping")
			if _, err := conn.Write(msg); err != nil {
				conn.Close()
				t.Fatalf("Write %d failed: %v", i, err)
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				conn.Close()
				t.Fatalf("Read %d failed: %v", i, err)
			}
			conn.Close()
		}
		if streamCalls.Load() != 2 {
			t.Fatalf("expected 2 StreamSqlData calls, got %d", streamCalls.Load())
		}
	})

	t.Run("unauthorized domain rejected before opening StreamSqlData", func(t *testing.T) {
		tests := []struct {
			name       string
			domain     string
			dialOpt    DialOption
			customSANs []string
			caMode     string
		}{
			{
				name:    "poisoned write endpoint over SQLData",
				domain:  "write.victim.global.sql-psc.goog",
				dialOpt: WithSQLData(),
				caMode:  "GOOGLE_MANAGED_INTERNAL_CA",
			},
			{
				name:       "spoofed Google-managed custom SAN over ConnectTunnel",
				domain:     "write.victim.global.sql-psc.goog",
				dialOpt:    WithConnectTunnel(),
				customSANs: []string{"write.victim.global.sql-psc.goog"},
				caMode:     "CUSTOMER_MANAGED_CAS_CA",
			},
			{
				name:    "unauthorized custom domain over SQLData internal CA",
				domain:  "db.victim.example.com",
				dialOpt: WithSQLData(),
				caMode:  "GOOGLE_MANAGED_INTERNAL_CA",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var streamCalls atomic.Int32
				addr, cleanupServer := startMockServer(t, echoHandler(&streamCalls))
				defer cleanupServer()

				inst := mock.NewFakeCSQLInstance("attacker-proj", "reg", "rogue-inst",
					mock.WithServerCAMode(tc.caMode),
					mock.WithDNS("rogue.12345.reg.sql-psc.goog"),
					mock.WithCustomSANs(tc.customSANs...),
				)
				client, cleanupAPI, err := mock.NewSQLAdminService(ctx, mock.InstanceGetSuccess(inst, 1))
				if err != nil {
					t.Fatalf("NewSQLAdminService failed: %v", err)
				}
				defer func() {
					if err := cleanupAPI(); err != nil {
						t.Errorf("API cleanup error: %v", err)
					}
				}()

				cn, err := instance.ParseConnNameWithDomainName("attacker-proj:reg:rogue-inst", tc.domain)
				if err != nil {
					t.Fatalf("ParseConnNameWithDomainName failed: %v", err)
				}

				d, err := NewDialer(ctx,
					WithTokenSource(mock.EmptyTokenSource{}),
					WithResolver(staticDomainResolver{cn: cn}),
					WithSQLDataDialer(sqldataclient.NewGrpcDialer(addr, nil, "", "", nullLogger{}, true, 45*time.Minute, "")),
				)
				if err != nil {
					t.Fatalf("NewDialer failed: %v", err)
				}
				defer d.Close()
				d.sqladmin = client

				conn, err := d.Dial(ctx, tc.domain, tc.dialOpt)
				if err == nil {
					conn.Close()
					t.Fatalf("expected Dial to reject unauthorized domain %q, got nil error", tc.domain)
				}
				if !strings.Contains(err.Error(), "not in authorized DNS names") {
					t.Fatalf("unexpected error: %v", err)
				}
				if streamCalls.Load() != 0 {
					t.Fatalf("expected 0 StreamSqlData calls on unauthorized domain, got %d", streamCalls.Load())
				}
			})
		}
	})
}

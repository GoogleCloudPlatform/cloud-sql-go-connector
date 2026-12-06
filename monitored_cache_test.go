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

package cloudsqlconn

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/cloudsqlconn/instance"
	"cloud.google.com/go/cloudsqlconn/internal/cloudsql"
)

type testLog struct {
	t *testing.T
}

func (l *testLog) Debugf(_ context.Context, f string, args ...interface{}) {
	l.t.Logf(f, args...)
}

func TestMonitoredCache_purgeClosedConns(t *testing.T) {
	cn, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", "db.example.com")
	r := cloudsql.NewDNSResolver(&mockNetResolver{txtEntries: map[string]string{"db.example.com": "my-project:my-region:my-instance"}}, nil)
	c := newMonitoredCache(&spyConnectionInfoCache{}, cn, 10*time.Millisecond, r, &testLog{t: t})

	// Add connections
	c.mu.Lock()
	c.openConns = []*instrumentedConn{
		{closed: false},
		{closed: true},
	}
	c.mu.Unlock()

	// wait for the resolver to run
	time.Sleep(100 * time.Millisecond)
	c.mu.Lock()
	if got := len(c.openConns); got != 1 {
		t.Fatalf("got %d, want 1. Expected openConns to only contain open connections", got)
	}
	c.mu.Unlock()

}

func TestMonitoredCache_checkDomainName_instanceChanged(t *testing.T) {
	cn, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", "update.example.com")
	r := &changingResolver{}
	c := newMonitoredCache(&spyConnectionInfoCache{}, cn, 10*time.Millisecond, r, &testLog{t: t})

	// Dont' change the instance yet. Check that the connection is open.
	// wait for the resolver to run
	time.Sleep(100 * time.Millisecond)
	if c.isClosed() {
		t.Fatal("got cache closed, want cache open")
	}
	// update the domain name
	r.stage.Store(1)

	// wait for the resolver to run
	time.Sleep(100 * time.Millisecond)
	if !c.isClosed() {
		t.Fatal("got cache open, want cache closed")
	}

}

func TestMonitoredCache_Close(t *testing.T) {
	cn, _ := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", "update.example.com")
	var closeFuncCalls atomic.Int32

	r := &changingResolver{}

	c := newMonitoredCache(&spyConnectionInfoCache{}, cn, 10*time.Millisecond, r, &testLog{t: t})
	inc := func() {
		closeFuncCalls.Add(1)
	}

	c.mu.Lock()
	// set up the state as if there were 2 open connections.
	c.openConns = []*instrumentedConn{
		{
			closed:       false,
			closeFunc:    inc,
			stopReporter: func() {},
			Conn:         &mockConn{},
		},
		{
			closed:       false,
			closeFunc:    inc,
			stopReporter: func() {},
			Conn:         &mockConn{},
		},
		{
			closed:       true,
			closeFunc:    inc,
			stopReporter: func() {},
			Conn:         &mockConn{},
		},
	}
	c.openConnsCount.Store(2)
	c.mu.Unlock()

	c.Close()
	if !c.isClosed() {
		t.Fatal("got cache open, want cache closed")
	}
	// wait for closeFunc() to be called.
	time.Sleep(100 * time.Millisecond)
	if got := closeFuncCalls.Load(); got != 2 {
		t.Fatalf("got %d, want 2", got)
	}

}

func TestMonitoredCache_OptimizationForImmutableNames(t *testing.T) {
	tcs := []struct {
		desc           string
		domainName     string
		failoverPeriod time.Duration
		wantTicker     bool
	}{
		{
			desc:           "custom DNS name",
			domainName:     "db.example.com",
			failoverPeriod: 10 * time.Millisecond,
			wantTicker:     true,
		},
		{
			desc:           "custom DNS name with polling disabled",
			domainName:     "db.example.com",
			failoverPeriod: 0,
			wantTicker:     false,
		},
		{
			desc:           "immutable instance DNS name",
			domainName:     "0123456789ab.fedcba9876543.us-central1.sql-psc.goog",
			failoverPeriod: 10 * time.Millisecond,
			wantTicker:     false,
		},
		{
			desc:           "mutable global instance DNS name",
			domainName:     "0123456789ab.fedcba9876543.global.sql-psc.goog",
			failoverPeriod: 10 * time.Millisecond,
			wantTicker:     true,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			cn, err := instance.ParseConnNameWithDomainName("my-project:my-region:my-instance", tc.domainName)
			if err != nil {
				t.Fatalf("ParseConnNameWithDomainName failed: %v", err)
			}
			c := newMonitoredCache(&spyConnectionInfoCache{}, cn, tc.failoverPeriod, nil, &testLog{t: t})
			defer c.Close()

			hasTicker := c.domainNameTicker != nil
			if hasTicker != tc.wantTicker {
				t.Errorf("got ticker = %v, want %v", hasTicker, tc.wantTicker)
			}
		})
	}
}

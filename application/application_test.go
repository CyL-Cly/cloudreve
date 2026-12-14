package application

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent/enttest"
	"github.com/cloudreve/Cloudreve/v4/pkg/conf"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/eventhub"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/stretchr/testify/require"
)

type closeTestConfig struct {
	conf.ConfigProvider
	system conf.System
}

func (c *closeTestConfig) System() *conf.System { return &c.system }

type closeTestEventHub struct {
	eventhub.EventHub
	closed chan struct{}
	once   sync.Once
}

func (h *closeTestEventHub) Close() {
	h.once.Do(func() { close(h.closed) })
}

type closeTestDep struct {
	dependency.Dep
	hub           eventhub.EventHub
	shutdownCalls atomic.Int32
}

func (d *closeTestDep) EventHub() eventhub.EventHub { return d.hub }
func (d *closeTestDep) Shutdown(context.Context) error {
	d.shutdownCalls.Add(1)
	return nil
}

func TestCloseDrainsHTTPBeforeClosingDatabase(t *testing.T) {
	client := enttest.Open(t, "sqlite3", filepath.Join(t.TempDir(), "graceful-close.db"))
	t.Cleanup(func() { _ = client.Close() })

	started := make(chan struct{})
	allowFinish := make(chan struct{})
	type requestResult struct {
		status int
		err    error
	}
	requestFinished := make(chan requestResult, 1)
	var startOnce sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startOnce.Do(func() { close(started) })
		<-allowFinish
		if _, err := client.User.Query().Count(r.Context()); err != nil {
			requestFinished <- requestResult{status: http.StatusInternalServerError, err: err}
			http.Error(w, "database unavailable", http.StatusInternalServerError)
			return
		}
		requestFinished <- requestResult{status: http.StatusOK}
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewUnstartedServer(handler)
	t.Cleanup(ts.Close)
	hub := &closeTestEventHub{closed: make(chan struct{})}
	dep := &closeTestDep{hub: hub}
	s := &server{
		dep:      dep,
		logger:   logging.NewConsoleLogger(logging.LevelError),
		dbClient: client,
		config:   &closeTestConfig{},
		server:   ts.Config,
	}
	ts.Start()

	responseErr := make(chan error, 1)
	go func() {
		resp, err := http.Get(ts.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		responseErr <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	closeReturned := make(chan struct{})
	go func() {
		s.Close()
		close(closeReturned)
	}()

	select {
	case <-hub.closed:
		// Close has begun shutting down HTTP; release the in-flight request.
	case <-time.After(5 * time.Second):
		t.Fatal("server close did not begin")
	}
	close(allowFinish)

	var result requestResult
	select {
	case result = <-requestFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request did not finish")
	}
	select {
	case <-closeReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("server close did not return")
	}
	require.NoError(t, <-responseErr)
	require.Equal(t, http.StatusOK, result.status)
	require.NoError(t, result.err, fmt.Sprintf("database closed before the in-flight request completed (status %d)", result.status))
	require.Equal(t, int32(1), dep.shutdownCalls.Load())
}

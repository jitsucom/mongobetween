package config

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/datadog-go/statsd"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.uber.org/zap"
)

type offlineDialer struct{}

func (offlineDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("offline")
}

type trackedWriter struct {
	statsdWriterWrapper
	closed atomic.Bool
}

func (w *trackedWriter) Close() error {
	w.closed.Store(true)
	return nil
}

func TestProxiesRollback(t *testing.T) {
	for _, tc := range []struct {
		name            string
		invalidUpstream bool
		ping            bool
		wantClosed      int32
	}{
		{"later connection fails before cloning metrics", true, false, 1},
		{"later metrics clone fails after both connections", false, false, 2},
		{"failed ping disconnects the current client", false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Writer-backed StatsD clients cannot be cloned. A premature clone
			// would mask the invalid upstream error in the first case.
			writer := &trackedWriter{}
			sd, err := statsd.NewWithWriter(writer)
			require.NoError(t, err)
			defer func() { require.NoError(t, sd.Close()) }()
			var closed atomic.Int32
			opts := func() *options.ClientOptions {
				return options.Client().SetDialer(offlineDialer{}).SetServerSelectionTimeout(50 * time.Millisecond).
					SetServerMonitor(&event.ServerMonitor{
						TopologyClosed: func(*event.TopologyClosedEvent) { closed.Add(1) },
					})
			}
			c := Config{statsd: sd, ping: tc.ping, clients: []client{
				{address: ":27017", opts: opts()},
				{address: ":27018", opts: opts(), label: "second"},
			}}
			if tc.invalidUpstream {
				c.clients[0].label = "first"
				c.clients[1].opts.ApplyURI("invalid")
			}
			proxies, err := c.Proxies(zap.NewNop())
			require.Error(t, err)
			require.Nil(t, proxies)
			if tc.invalidUpstream {
				require.ErrorContains(t, err, "scheme")
			}
			require.Equal(t, tc.wantClosed, closed.Load())
			require.False(t, writer.closed.Load(), "the caller owns the shared StatsD client")
		})
	}
}

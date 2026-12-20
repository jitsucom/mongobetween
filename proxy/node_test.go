package proxy

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNodeDrivers(t *testing.T) {
	if os.Getenv("MONGOBETWEEN_TEST_NODE") != "1" {
		t.Skip("set MONGOBETWEEN_TEST_NODE=1 after npm ci --prefix integration")
	}
	mc := setupMongoContainer(t, ctx)
	defer cleanupContainers(t, ctx, []*mongoContainer{mc})
	filter := NewFilter(nil, nil, nil, nil, []string{"test.users"}, nil)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	p := setupProxyWithFilter(t, mc.uri, listener.Addr().(*net.TCPAddr).Port, filter)
	defer p.Kill()
	go p.accept(listener)

	testCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	uri := "mongodb://" + listener.Addr().String()
	out, err := exec.CommandContext(testCtx, "node", "../integration/drivers.mjs", uri).CombinedOutput()
	require.NoError(t, err, "%s", out)
}

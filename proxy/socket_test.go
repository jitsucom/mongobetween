package proxy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestUnixSocketUnlink(t *testing.T) {
	dir := t.TempDir()
	p := &Proxy{network: "unix", address: dir, unlink: true, log: zap.NewNop(), quit: make(chan interface{})}
	// A directory cannot be unlinked, even when tests run as root.
	err := p.listen()
	require.ErrorContains(t, err, "cannot unlink Unix socket")
	require.ErrorContains(t, err, dir)
	require.DirExists(t, dir)

	// The socket may not exist on first startup.
	p.address = filepath.Join(dir, "m.sock")
	p.Shutdown()
	require.NoError(t, p.listen())
	_, err = os.Stat(p.address)
	require.ErrorIs(t, err, os.ErrNotExist)
}

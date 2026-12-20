package proxy

import (
	"fmt"
	"os"
	"runtime"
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
	t.Chdir(dir)
	p.address = "m.sock"
	p.Shutdown()
	require.NoError(t, p.listen())
	_, err = os.Stat(p.address)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestAbstractUnixSocketSkipsUnlink(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("Linux abstract sockets")
	}
	t.Chdir(t.TempDir())
	name := fmt.Sprintf("mongobetween-%d", os.Getpid())
	// A same-named directory would cause unlink to fail for the @ spelling.
	require.NoError(t, os.Mkdir("@"+name, 0700))
	for _, prefix := range []string{"@", "\x00"} {
		p := &Proxy{network: "unix", address: prefix + name, unlink: true, log: zap.NewNop(), quit: make(chan interface{})}
		p.Shutdown()
		require.NoError(t, p.listen())
	}
	require.DirExists(t, "@"+name)
}

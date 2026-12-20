package proxy

import (
	"fmt"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DataDog/datadog-go/statsd"
	"go.uber.org/zap"

	"github.com/coinbase/mongobetween/mongo"
	"github.com/coinbase/mongobetween/util"
)

const restartSleep = 1 * time.Second

type Proxy struct {
	log        *zap.Logger
	statsd     *statsd.Client
	ownsStatsd bool

	network string
	address string
	unlink  bool

	upstream *mongo.Mongo
	filter   *Filter
	auth     *AuthConfig

	quit chan interface{}
	kill chan interface{}
}

func NewProxy(log *zap.Logger, sd *statsd.Client, label, network, address string, unlink bool, upstream *mongo.Mongo, filter *Filter, auth *AuthConfig) (*Proxy, error) {
	if upstream == nil {
		return nil, fmt.Errorf("missing MongoDB upstream for address %s", address)
	}
	if label != "" {
		log = log.With(zap.String("cluster", label))

		var err error
		sd, err = util.StatsdWithTags(sd, []string{fmt.Sprintf("cluster:%s", label)})
		if err != nil {
			return nil, err
		}
	}
	if auth != nil && auth.Enabled {
		log.Info("Proxy authentication enabled", zap.Int("users", len(auth.Users)))
	}
	return &Proxy{
		log:        log,
		statsd:     sd,
		ownsStatsd: label != "" && sd != nil,

		network: network,
		address: address,
		unlink:  unlink,

		upstream: upstream,
		filter:   filter,
		auth:     auth,

		quit: make(chan interface{}),
		kill: make(chan interface{}),
	}, nil
}

// Close releases a proxy's dedicated upstream and tagged StatsD client.
// Call only before Run or after it returns. The shared StatsD client belongs to Config.
func (p *Proxy) Close() {
	p.upstream.Close()
	if p.ownsStatsd {
		if err := p.statsd.Close(); err != nil {
			p.log.Warn("Failed to close listener StatsD client", zap.Error(err))
		}
	}
}

func (p *Proxy) Run() error {
	return p.run()
}

func (p *Proxy) Shutdown() {
	defer func() {
		_ = recover() // "close of closed channel" panic if Shutdown() was already called
	}()
	close(p.quit)
}

func (p *Proxy) Kill() {
	p.Shutdown()

	defer func() {
		_ = recover() // "close of closed channel" panic if Kill() was already called
	}()
	close(p.kill)
}

func (p *Proxy) run() error {
	defer func() {
		if r := recover(); r != nil {
			p.log.Error("Crashed", zap.String("panic", fmt.Sprintf("%v", r)), zap.String("stack", string(debug.Stack())))

			time.Sleep(restartSleep)

			p.log.Info("Restarting", zap.Duration("sleep", restartSleep))
			go func() {
				err := p.run()
				if err != nil {
					p.log.Error("Error restarting", zap.Error(err))
				}
			}()
		}
	}()

	return p.listen()
}

func (p *Proxy) listen() error {
	if strings.Contains(p.network, "unix") {
		oldUmask := syscall.Umask(0)
		defer syscall.Umask(oldUmask)
		// Linux abstract Unix sockets have no filesystem entry to unlink.
		abstract := (runtime.GOOS == "linux" || runtime.GOOS == "android") &&
			(strings.HasPrefix(p.address, "@") || strings.HasPrefix(p.address, "\x00"))
		if p.unlink && !abstract {
			if err := syscall.Unlink(p.address); err != nil && err != syscall.ENOENT {
				return fmt.Errorf("cannot unlink Unix socket %q (check socket ownership and directory permissions): %w", p.address, err)
			}
		}
	}

	l, err := net.Listen(p.network, p.address)
	if err != nil {
		return err
	}
	defer func() {
		_ = l.Close()
	}()
	go func() {
		<-p.quit
		err := l.Close()
		if err != nil {
			p.log.Info("Error closing listener", zap.Error(err))
		}
	}()

	p.accept(l)
	return nil
}

func (p *Proxy) accept(l net.Listener) {
	var wg sync.WaitGroup
	defer func() {
		p.log.Info("Waiting for open connections")
		wg.Wait()
	}()

	opened, closed := util.StatsdBackgroundGauge(p.statsd, "open_connections", []string{})

	for {
		c, err := l.Accept()
		if err != nil {
			select {
			case <-p.quit:
				return
			default:
				p.log.Error("Failed to accept incoming connection", zap.Error(err))
				continue
			}
		}

		log := p.log
		remoteAddr := c.RemoteAddr().String()
		if remoteAddr != "" {
			log = p.log.With(zap.String("remote_address", remoteAddr))
		}

		done := make(chan interface{})

		wg.Add(1)
		opened("connection_opened", []string{})
		go func() {
			log.Info("Accept")
			handleConnection(log, p.statsd, c, p.upstream, p.filter, p.auth, p.kill)

			_ = c.Close()
			log.Info("Close")

			close(done)
			wg.Done()
			closed("connection_closed", []string{})
		}()

		go func() {
			select {
			case <-done:
				// closed
			case <-p.kill:
				err := c.Close()
				if err == nil {
					log.Warn("Force closed connection")
				}
			}
		}()
	}
}

package mongo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"github.com/DataDog/datadog-go/statsd"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/address"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/mnet"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/topology"
	"go.uber.org/zap"
)

const pingTimeout = 60 * time.Second
const disconnectTimeout = 10 * time.Second

type Mongo struct {
	log     *zap.Logger
	metrics *metricsHelper
	opts    *options.ClientOptions

	mu           sync.RWMutex
	client       *mongo.Client
	topology     *topology.Topology
	cursors      *cursorCache
	transactions *transactionCache

	roundTripCtx    context.Context
	roundTripCancel func()
}

func extractTopology(c *mongo.Client) *topology.Topology {
	e := reflect.ValueOf(c).Elem()
	d := e.FieldByName("deployment")
	d = reflect.NewAt(d.Type(), unsafe.Pointer(d.UnsafeAddr())).Elem() // #nosec G103
	return d.Interface().(*topology.Topology)
}

func Connect(log *zap.Logger, sd *statsd.Client, opts *options.ClientOptions, ping bool) (*Mongo, error) {
	// timeout shouldn't be hit if ping == false, as Connect doesn't block the current goroutine
	ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
	defer cancel()
	maxPoolSize := 20
	if envMaxPoolSize := os.Getenv("MONGOBETWEEN_MAX_POOL_SIZE"); envMaxPoolSize != "" {
		var err error
		maxPoolSize, err = strconv.Atoi(envMaxPoolSize)
		if err != nil {
			log.Warn("Invalid MONGOBETWEEN_MAX_POOL_SIZE environment variable, using default value", zap.String("value", envMaxPoolSize), zap.Error(err))
			maxPoolSize = 20
		}
	}
	maxConnecting := uint64(maxPoolSize / 4)
	if maxConnecting < 2 {
		maxConnecting = 2
	}
	minPoolSize := uint64(maxPoolSize / 2)
	if minPoolSize < 1 {
		minPoolSize = 1
	}
	opts.SetMaxConnecting(maxConnecting)
	opts.SetMaxConnIdleTime(30 * time.Minute)
	opts.SetMinPoolSize(minPoolSize)
	opts.SetMaxPoolSize(uint64(maxPoolSize))
	var err error
	log.Info("Connect")
	c, err := mongo.Connect(opts)
	if err != nil {
		return nil, err
	}

	if ping {
		log.Info("Ping")
		err = c.Ping(ctx, readpref.Primary())
		if err != nil {
			disconnect(log, c)
			return nil, err
		}
		log.Info("Pong")
	}

	t := extractTopology(c)
	rtCtx, rtCancel := context.WithCancel(context.Background())
	go topologyMonitor(rtCtx, log, t)
	m := Mongo{
		log:             log,
		metrics:         newMetricsHelper(sd),
		opts:            opts,
		client:          c,
		topology:        t,
		cursors:         newCursorCache(),
		transactions:    newTransactionCache(),
		roundTripCtx:    rtCtx,
		roundTripCancel: rtCancel,
	}
	go m.cacheMonitor()

	return &m, nil
}

func (m *Mongo) Description() description.Topology {
	return m.topology.Description()
}

func (m *Mongo) cacheGauge(name string, count float64) {
	m.metrics.Gauge(name, count, nil)
}

func (m *Mongo) cacheMonitor() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		m.cacheGauge("cursors", float64(m.cursors.count()))
		m.cacheGauge("transactions", float64(m.transactions.count()))
		select {
		case <-m.roundTripCtx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Mongo) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.client == nil {
		// already closed
		return
	}

	m.roundTripCancel()
	m.cursors.c.Stop()
	m.transactions.c.Stop()
	disconnect(m.log, m.client)
	m.client = nil
}

func disconnect(log *zap.Logger, client *mongo.Client) {
	log.Info("Disconnect")
	ctx, cancel := context.WithTimeout(context.Background(), disconnectTimeout)
	defer cancel()
	if err := client.Disconnect(ctx); err != nil {
		log.Info("Error disconnecting", zap.Error(err))
	}
}

func (m *Mongo) RoundTrip(msg *Message, tags []string) (_ *Message, err error) {
	// Take lock briefly to check state and get references
	m.mu.RLock()
	if m.client == nil {
		m.mu.RUnlock()
		return nil, errors.New("connection closed")
	}
	tplg := m.topology
	roundTripCtx := m.roundTripCtx
	m.mu.RUnlock()

	var addr address.Address
	defer func() {
		if err != nil {
			cursorID, _ := msg.Op.CursorID()
			command, collection := msg.Op.CommandAndCollection()
			m.log.Error(
				"Round trip error",
				zap.Error(err),
				zap.Int64("cursor_id", cursorID),
				zap.Int32("op_code", int32(msg.Op.OpCode())),
				zap.String("address", addr.String()),
				zap.String("command", string(command)),
				zap.String("collection", collection),
			)
		}
	}()

	// CursorID is pinned to a server by CursorID-collection name key
	// Transaction is pinned to a server by the issued lsid
	requestCursorID, _ := msg.Op.CursorID()
	requestCommand, collection := msg.Op.CommandAndCollection()
	transactionDetails := msg.Op.TransactionDetails()
	readPref, _ := msg.Op.ReadPref()
	server, err := m.selectServerWithTopology(tplg, roundTripCtx, requestCursorID, collection, transactionDetails, readPref)
	if err != nil {
		return nil, err
	}

	conn, err := m.checkoutConnection(roundTripCtx, server)
	if err != nil {
		return nil, err
	}

	addr = conn.Address()
	tags = append(
		tags,
		addressTag(conn.Address().String()),
	)

	defer func() {
		err := conn.Close()
		if err != nil {
			m.log.Error("Error closing Mongo connection", zap.Error(err), zap.String("address", addr.String()))
		}
	}()

	// see https://github.com/mongodb/mongo-go-driver/blob/v1.7.2/x/mongo/driver/operation.go#L430-L432
	ep, ok := server.(driver.ErrorProcessor)
	if !ok {
		return nil, errors.New("server ErrorProcessor type assertion failed")
	}

	unacknowledged := msg.Op.Unacknowledged()
	wm, err := m.roundTrip(roundTripCtx, conn, msg.Wm, unacknowledged, tags)
	if err != nil {
		m.processError(err, ep, addr, conn)
		return nil, err
	}
	if unacknowledged {
		return &Message{}, nil
	}

	op, err := Decode(wm)
	if err != nil {
		return nil, err
	}

	// check if an error is returned in the server response
	opErr := op.Error()
	if opErr != nil {
		// process the error, but don't return it as we still want to forward the response to the client
		m.processError(opErr, ep, addr, conn)
	}

	if responseCursorID, ok := op.CursorID(); ok {
		if responseCursorID != 0 {
			m.cursors.add(responseCursorID, collection, server)
		} else if requestCursorID != 0 {
			m.cursors.remove(requestCursorID, collection)
		}
	}

	if transactionDetails != nil {
		if transactionDetails.IsStartTransaction {
			m.transactions.add(transactionDetails.LsID, server)
		} else {
			if requestCommand == AbortTransaction || requestCommand == CommitTransaction {
				m.log.Debug("Removing transaction from the cache", zap.String("reqCommand", string(requestCommand)))
				m.transactions.remove(transactionDetails.LsID)
			}
		}
	}

	return &Message{
		Wm: wm,
		Op: op,
	}, nil
}

func (m *Mongo) selectServerWithTopology(topology *topology.Topology, ctx context.Context, requestCursorID int64, collection string, transDetails *TransactionDetails, rp *readpref.ReadPref) (server driver.Server, err error) {
	done := m.metrics.TimingScope("server_selection", func(err error) []string {
		return []string{successTag(err == nil)}
	})
	defer func() { done(err) }()

	// Check for a pinned server based on current transaction lsid first
	if transDetails != nil {
		if server, ok := m.transactions.peek(transDetails.LsID); ok {
			m.log.Debug("found cached transaction", zap.String("lsid", fmt.Sprintf("%+v", transDetails)))
			return server, nil
		}
	}

	// Search for pinned cursor then
	if requestCursorID != 0 {
		server, ok := m.cursors.peek(requestCursorID, collection)
		if ok {
			m.log.Debug("Cached cursorID has been found", zap.Int64("cursor", requestCursorID), zap.String("collection", collection))
			return server, nil
		}
	}

	// Select a server using the provided read preference
	// If no read preference was provided, default to primary
	if rp == nil {
		rp = readpref.Primary()
	}
	selector := &Composite{Selectors: []description.ServerSelector{
		&ReadPref{rp, false}, // use client's read preference (ignored by sharded clusters)
		&Latency{15 * time.Millisecond},
	}}
	return topology.SelectServer(ctx, selector)
}

func (m *Mongo) checkoutConnection(ctx context.Context, server driver.Server) (conn *mnet.Connection, err error) {
	done := m.metrics.TimingScope("checkout_connection", func(err error) []string {
		addr := ""
		if conn != nil {
			addr = conn.Address().String()
		}
		return []string{addressTag(addr), successTag(err == nil)}
	})
	defer func() { done(err) }()

	conn, err = server.Connection(ctx)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

// see https://github.com/mongodb/mongo-go-driver/blob/v1.7.2/x/mongo/driver/operation.go#L664-L681
func (m *Mongo) roundTrip(ctx context.Context, conn *mnet.Connection, req []byte, unacknowledged bool, tags []string) (res []byte, err error) {
	if m.metrics.enabled {
		start := time.Now()
		defer func() {
			tags = append(tags, successTag(err == nil))
			m.metrics.Distribution("request_size", float64(len(req)), tags)
			if err == nil && !unacknowledged {
				m.metrics.Distribution("response_size", float64(len(res)), tags)
			}
			m.metrics.Timing("round_trip", time.Since(start), tags)
		}()
	}

	if err = conn.Write(ctx, req); err != nil {
		return nil, wrapNetworkError(err)
	}

	if unacknowledged {
		return nil, nil
	}

	if res, err = conn.Read(ctx); err != nil {
		return nil, wrapNetworkError(err)
	}

	return res, nil
}

func wrapNetworkError(err error) error {
	labels := []string{driver.NetworkError}
	return driver.Error{Message: err.Error(), Labels: labels, Wrapped: err}
}

// Process the error with the given ErrorProcessor, returning true if processing causes the topology to change
func (m *Mongo) processError(err error, ep driver.ErrorProcessor, addr address.Address, conn *mnet.Connection) { // gather fields for logging
	fields := []zap.Field{
		zap.String("address", addr.String()),
		zap.Error(err),
	}
	if derr, ok := err.(driver.Error); ok {
		fields = append(fields, zap.Int32("error_code", derr.Code))
		fields = append(fields, zap.Strings("error_labels", derr.Labels))
		fields = append(fields, zap.NamedError("error_wrapped", derr.Wrapped))
	}
	if werr, ok := err.(driver.WriteConcernError); ok {
		fields = append(fields, zap.Int64("error_code", werr.Code))
	}

	before := m.Description()
	ep.ProcessError(err, conn)

	// log if the error changed the topology
	if errorChangesTopology(err) {
		after := m.Description()
		fields = append(fields, topologyChangedFields(&before, &after)...)
		m.log.Error("Topology changing error", fields...)
	}
}

// see https://github.com/mongodb/mongo-go-driver/blob/v1.7.2/x/mongo/driver/topology/server.go#L432-L505
func errorChangesTopology(err error) bool {
	if cerr, ok := err.(driver.Error); ok && (cerr.NodeIsRecovering() || cerr.NotPrimary()) {
		return true
	}
	if wcerr, ok := err.(driver.WriteConcernError); ok && (wcerr.NodeIsRecovering() || wcerr.NotPrimary()) {
		return true
	}

	wrappedConnErr := unwrapConnectionError(err)
	if wrappedConnErr == nil {
		return false
	}

	// Ignore transient timeout errors.
	if netErr, ok := wrappedConnErr.(net.Error); ok && netErr.Timeout() {
		return false
	}
	if wrappedConnErr == context.Canceled || wrappedConnErr == context.DeadlineExceeded {
		return false
	}

	return true
}

// see https://github.com/mongodb/mongo-go-driver/blob/v1.7.2/x/mongo/driver/topology/server.go#L949-L969
func unwrapConnectionError(err error) error {
	connErr, ok := err.(topology.ConnectionError)
	if ok {
		return connErr.Wrapped
	}

	driverErr, ok := err.(driver.Error)
	if !ok || !driverErr.NetworkError() {
		return nil
	}

	connErr, ok = driverErr.Wrapped.(topology.ConnectionError)
	if ok {
		return connErr.Wrapped
	}

	return nil
}

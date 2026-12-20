package mongo

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// https://github.com/mongodb/mongo/blob/ca57a4d640aee04ef373a50b24e79d85f0bb91a0/src/mongo/client/constants.h#L50
const resultFlagAwaitCapable = wiremessage.ReplyFlag(8)

// The proxy supports MongoDB 4.4 commands. Do not expose newer upstream
// features (e.g. bulkWrite) that the proxy cannot route and filter yet.
const proxyMaxWireVersion int32 = 9

func handshakeVersion(t description.Topology) (int32, bool) {
	if t.Kind == description.TopologyKindLoadBalanced {
		// The Go driver does not monitor load balancers. Preserve the previous
		// limit when there is no upstream version to negotiate.
		return 8, true
	}
	version := proxyMaxWireVersion
	known := false
	for _, s := range t.Servers {
		if s.WireVersion == nil || s.Kind == description.Unknown {
			continue
		}
		if s.WireVersion.Max < version {
			version = s.WireVersion.Max
		}
		// An arbiter or uninitialized replica member alone cannot serve requests.
		switch s.Kind {
		case description.ServerKindRSMember:
			// The driver also uses RSMember for hidden secondaries. These
			// are selectable only when explicitly connected to a single host.
			known = known || t.Kind == description.TopologyKindSingle
		case description.ServerKindStandalone, description.ServerKindMongos,
			description.ServerKindRSPrimary, description.ServerKindRSSecondary:
			known = true
		}
	}
	return version, known
}

// A direct connection can select an uninitialized replica member even with
// nearest read preference. Return no candidates until discovery has a usable
// wire version so SelectServer keeps waiting under the same timeout.
func selectHandshakeServer(t description.Topology, candidates []description.Server) ([]description.Server, error) {
	nearest := &ReadPref{ReadPref: readpref.Nearest()}
	selected, err := nearest.SelectServer(t, candidates)
	if err != nil {
		return nil, err
	}
	t.Servers = selected
	if _, known := handshakeVersion(t); !known {
		return nil, nil
	}
	return selected, nil
}

// HandshakeResponse answers from the selected upstream's local SDAM view.
// Without -ping the listener can start before the first topology update.
// Guessing mongos here would enable retryable writes against a standalone.
func (m *Mongo) HandshakeResponse(op Operation, proxyAuth bool) (*Message, error) {
	t := m.Description()
	version, known := handshakeVersion(t)
	if !known {
		ctx, cancel := context.WithTimeout(m.roundTripCtx, 5*time.Second)
		defer cancel()
		if _, err := m.topology.SelectServer(ctx, Func(selectHandshakeServer)); err != nil {
			return nil, err
		}
		t = m.Description()
		version, known = handshakeVersion(t)
		if !known {
			return nil, errors.New("no upstream wire version available for handshake")
		}
	}
	return handshakeResponse(op, t.Kind, version, proxyAuth)
}

// IsMasterResponse preserves the legacy OP_QUERY helper for callers without
// an upstream description. Live connections use Mongo.HandshakeResponse.
func IsMasterResponse(responseTo int32, kind description.TopologyKind) (*Message, error) {
	return handshakeResponse(&opQuery{reqID: responseTo}, kind, 8, false)
}

func handshakeResponse(op Operation, kind description.TopologyKind, version int32, proxyAuth bool) (*Message, error) {
	var request bsoncore.Document
	switch req := op.(type) {
	case *opQuery:
		request = req.commandBody()
	case *opMsg:
		request, _ = req.Document()
	}
	primaryKey := "ismaster"
	if handshakeCommand(request) == Hello {
		primaryKey = "isWritablePrimary"
	}
	// No topologyVersion: monitoring is polling only. Never expose upstream
	// hosts or ask the client to use exhaust/streaming heartbeats.
	doc := bson.D{
		{Key: primaryKey, Value: true},
		{Key: "helloOk", Value: true},
		{Key: "maxBsonObjectSize", Value: 16777216},
		{Key: "maxMessageSizeBytes", Value: 48000000},
		{Key: "maxWriteBatchSize", Value: 100000},
		{Key: "localTime", Value: time.Now()},
		{Key: "logicalSessionTimeoutMinutes", Value: 30},
		{Key: "maxWireVersion", Value: version},
		{Key: "minWireVersion", Value: 0},
		{Key: "ok", Value: 1.0},
	}
	if kind == description.TopologyKindSingle {
		doc = append(doc, bson.E{Key: "readOnly", Value: false})
	} else {
		// Hide replica set members behind a single mongos endpoint.
		doc = append(doc, bson.E{Key: "msg", Value: "isdbgrid"})
	}
	// Advertise the proxy mechanism uniformly, without checking whether a
	// requested user exists or forwarding an authentication query upstream.
	if proxyAuth && request.Lookup("saslSupportedMechs").Data != nil {
		doc = append(doc, bson.E{Key: "saslSupportedMechs", Value: bson.A{"SCRAM-SHA-256"}})
	}
	imd, err := bson.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if op.OpCode() == wiremessage.OpMsg {
		return BuildOpMsgResponse(op.RequestID(), imd)
	}
	reply := opReply{
		flags:       resultFlagAwaitCapable,
		numReturned: 1,
		documents:   []bsoncore.Document{imd},
	}
	return &Message{Wm: reply.Encode(op.RequestID()), Op: &reply}, nil
}

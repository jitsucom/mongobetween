package mongo

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/description"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

func TestIsMasterSingle(t *testing.T) {
	im, err := IsMasterResponse(10, description.TopologyKindSingle)
	assert.Nil(t, err)

	op, err := Decode(im.Wm)
	assert.Nil(t, err)

	assert.Equal(t, wiremessage.OpReply, op.OpCode())

	reply := op.(*opReply)
	assert.Equal(t, 1, len(reply.documents))
	doc := reply.documents[0]

	ismaster, ok := doc.Lookup("ismaster").BooleanOK()
	assert.True(t, ok)
	assert.True(t, ismaster)

	_, err = doc.LookupErr("msg")
	assert.Equal(t, bsoncore.ErrElementNotFound, err)
}

func TestIsMasterSharded(t *testing.T) {
	im, err := IsMasterResponse(10, description.TopologyKindSharded)
	assert.Nil(t, err)

	op, err := Decode(im.Wm)
	assert.Nil(t, err)

	assert.Equal(t, wiremessage.OpReply, op.OpCode())

	reply := op.(*opReply)
	assert.Equal(t, 1, len(reply.documents))
	doc := reply.documents[0]

	ismaster, ok := doc.Lookup("ismaster").BooleanOK()
	assert.True(t, ok)
	assert.True(t, ismaster)

	msg, ok := doc.Lookup("msg").StringValueOK()
	assert.True(t, ok)
	assert.Equal(t, "isdbgrid", msg)
}

func TestHandshakeVersion(t *testing.T) {
	server := func(max int32) description.Server {
		return description.Server{Kind: description.ServerKindMongos, WireVersion: &description.VersionRange{Max: max}}
	}
	for _, tc := range []struct {
		name    string
		servers []description.Server
		want    int32
	}{
		{"4.2", []description.Server{server(8)}, 8},
		{"4.4", []description.Server{server(9)}, 9},
		{"modern", []description.Server{server(25)}, 9},
		{"rolling upgrade", []description.Server{server(25), server(8)}, 8},
		{"unavailable peer", []description.Server{{}, server(25)}, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, ok := handshakeVersion(description.Topology{Kind: description.TopologyKindSharded, Servers: tc.servers})
			require.True(t, ok)
			assert.Equal(t, tc.want, v)
		})
	}
	for _, kind := range []description.ServerKind{
		description.Unknown, description.ServerKindRSGhost, description.ServerKindRSArbiter, description.ServerKindRSMember,
	} {
		peer := server(25)
		peer.Kind = kind
		_, known := handshakeVersion(description.Topology{Servers: []description.Server{peer}})
		assert.False(t, known, kind.String())
	}
	hidden := server(25)
	hidden.Kind = description.ServerKindRSMember
	v, known := handshakeVersion(description.Topology{Kind: description.TopologyKindSingle, Servers: []description.Server{hidden}})
	assert.True(t, known)
	assert.Equal(t, int32(9), v)
	v, known = handshakeVersion(description.Topology{Kind: description.TopologyKindLoadBalanced})
	assert.True(t, known)
	assert.Equal(t, int32(8), v)
}

func TestDirectHandshakeWaitsForDiscovery(t *testing.T) {
	topo := description.Topology{Kind: description.TopologyKindSingle}
	peer := description.Server{Kind: description.ServerKindRSGhost, WireVersion: &description.VersionRange{Max: 25}}
	for _, kind := range []description.ServerKind{description.ServerKindRSGhost, description.ServerKindRSArbiter} {
		peer.Kind = kind
		selected, err := selectHandshakeServer(topo, []description.Server{peer})
		require.NoError(t, err)
		require.Empty(t, selected)
	}
	for _, kind := range []description.ServerKind{description.ServerKindRSPrimary, description.ServerKindRSMember} {
		peer.Kind = kind
		selected, err := selectHandshakeServer(topo, []description.Server{peer})
		require.NoError(t, err)
		require.Equal(t, []description.Server{peer}, selected)
	}
	peer.WireVersion = nil
	selected, err := selectHandshakeServer(topo, []description.Server{peer})
	require.NoError(t, err)
	require.Empty(t, selected)
}

func TestHandshakeResponse(t *testing.T) {
	for _, tc := range []struct {
		command string
		value   any
		key     string
	}{
		{"isMaster", true, "ismaster"},
		{"ismaster", 1, "ismaster"},
		{"hello", int64(1), "isWritablePrimary"},
		{"hello", 1.0, "isWritablePrimary"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			doc, err := bson.Marshal(bson.D{{Key: tc.command, Value: tc.value}, {Key: "$db", Value: "admin"}})
			require.NoError(t, err)
			for _, op := range []Operation{
				&opQuery{reqID: 42, fullCollectionName: "admin.$cmd", query: doc},
				&opMsg{reqID: 42, sections: []opMsgSection{&opMsgSectionSingle{msg: doc}}},
			} {
				require.True(t, op.IsIsMaster())
				res, err := handshakeResponse(op, description.TopologyKindReplicaSetWithPrimary, 9, false)
				require.NoError(t, err)
				_, _, responseTo, _, _, ok := wiremessage.ReadHeader(res.Wm)
				require.True(t, ok)
				assert.Equal(t, int32(42), responseTo)
				decoded, err := Decode(res.Wm)
				require.NoError(t, err)
				var reply bsoncore.Document
				if op.OpCode() == wiremessage.OpMsg {
					require.IsType(t, &opMsg{}, decoded)
					reply, ok = decoded.(*opMsg).Document()
					require.True(t, ok)
				} else {
					require.IsType(t, &opReply{}, decoded)
					reply = decoded.(*opReply).documents[0]
				}
				assert.True(t, reply.Lookup(tc.key).Boolean())
				assert.True(t, reply.Lookup("helloOk").Boolean())
				assert.Equal(t, int32(9), reply.Lookup("maxWireVersion").Int32())
				assert.Equal(t, "isdbgrid", reply.Lookup("msg").StringValue())
				for _, field := range []string{"hosts", "setName", "topologyVersion"} {
					assert.Nil(t, reply.Lookup(field).Data)
				}
			}
		})
	}
}

func TestHandshakeRequiresAdminCommand(t *testing.T) {
	for _, doc := range []bson.D{
		{{Key: "hello", Value: 1}, {Key: "$db", Value: "other"}},
		{{Key: "find", Value: "test"}, {Key: "hello", Value: 1}, {Key: "$db", Value: "admin"}},
		{{Key: "hello", Value: false}, {Key: "$db", Value: "admin"}},
	} {
		raw, err := bson.Marshal(doc)
		require.NoError(t, err)
		assert.False(t, NewOpMsg(raw, nil).Op.IsIsMaster())
	}
}

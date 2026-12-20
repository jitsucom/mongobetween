package proxy

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/coinbase/mongobetween/mongo"
)

func TestFilteredCommandsRequireKnownTargets(t *testing.T) {
	filter := NewFilter(nil, nil, nil, nil, []string{"test.users"}, nil)
	for _, tc := range []struct {
		name    string
		command bson.D
		allow   bool
	}{
		{"unrecognized", bson.D{{Key: "unsupported", Value: 1}}, false},
		{"argument is not the command", bson.D{{Key: "unsupported", Value: 1}, {Key: "find", Value: "users"}}, false},
		{"health", bson.D{{Key: "ping", Value: 1}}, true},
		{"create", bson.D{{Key: "create", Value: "users"}}, true},
		{"create outside scope", bson.D{{Key: "create", Value: "other"}}, false},
		{"database-wide", bson.D{{Key: "dropDatabase", Value: 1}}, false},
		{"getMore", bson.D{{Key: "getMore", Value: int64(1)}, {Key: "collection", Value: "users"}}, true},
		{"killCursors", bson.D{{Key: "killCursors", Value: "users"}}, true},
		{"aggregate", bson.D{{Key: "aggregate", Value: "users"}, {Key: "pipeline", Value: bson.A{bson.M{"$collStats": bson.M{}}}}}, true},
		{"nested target", bson.D{{Key: "aggregate", Value: "users"}, {Key: "pipeline", Value: bson.A{
			bson.M{"$facet": bson.M{"joined": bson.A{bson.M{"$lookup": bson.M{
				"from": "users", "pipeline": bson.A{bson.M{"$unionWith": "other"}},
			}}}}},
		}}}, false},
		{"other output database", bson.D{{Key: "aggregate", Value: "users"}, {Key: "pipeline", Value: bson.A{
			bson.M{"$merge": bson.M{"into": bson.M{"db": "other", "coll": "users"}}},
		}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := bson.Marshal(append(tc.command, bson.E{Key: "$db", Value: "test"}))
			require.NoError(t, err)
			cmds := mongo.CommandsAndCollections(raw)
			if tc.allow {
				require.NoError(t, filter.CheckAll(cmds))
			} else {
				require.Error(t, filter.CheckAll(cmds))
			}
		})
	}
	require.NoError(t, (&Filter{}).CheckAll(nil))
	require.Error(t, NewFilter(nil, []string{"drop"}, nil, nil, nil, nil).CheckAll(nil))
}

func TestConversationIDBounds(t *testing.T) {
	for _, invalid := range []any{int64(math.MaxInt32) + 1, int64(math.MinInt32) - 1, 0.5, math.NaN(), math.Inf(1)} {
		_, err := ParseConversationID(invalid)
		require.Error(t, err)
	}
	for _, valid := range []any{int64(42), 42, int32(42), 42.0, "42"} {
		got, err := ParseConversationID(valid)
		require.NoError(t, err)
		require.Equal(t, int32(42), got)
	}
}

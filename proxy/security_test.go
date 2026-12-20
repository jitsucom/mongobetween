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

func policyTargets(t *testing.T, cmd string, key string, arg any) []mongo.CommandCollection {
	t.Helper()
	doc, err := bson.Marshal(bson.D{
		{Key: cmd, Value: "users"},
		{Key: key, Value: arg},
		{Key: "$db", Value: "test"},
	})
	require.NoError(t, err)
	return mongo.CommandsAndCollections(doc)
}

func TestOutputPermissions(t *testing.T) {
	for _, tc := range []struct {
		cmd, key, change string
		value            any
	}{
		{"aggregate", "pipeline", "delete", bson.A{bson.M{"$out": "archive"}}},
		{"aggregate", "pipeline", "update", bson.A{bson.M{"$merge": bson.M{"into": "archive"}}}},
		{"mapReduce", "out", "delete", "archive"},
		{"mapReduce", "out", "update", bson.M{"reduce": "archive"}},
	} {
		t.Run(tc.cmd+"-"+tc.change, func(t *testing.T) {
			targets := policyTargets(t, tc.cmd, tc.key, tc.value)
			ops := []string{tc.cmd, "insert", tc.change}
			scope := []string{"test.users", "test.archive"}
			require.NoError(t, NewFilter(ops, nil, nil, nil, scope, nil).CheckAll(targets))
			require.Error(t, NewFilter(ops[:1], nil, nil, nil, nil, nil).CheckAll(targets))
			require.Error(t, NewFilter(nil, []string{tc.change}, nil, nil, nil, nil).CheckAll(targets))
			require.Error(t, NewFilter(nil, []string{"insert"}, nil, nil, nil, nil).CheckAll(targets))
			require.Error(t, NewFilter(nil, nil, nil, nil, scope[:1], nil).CheckAll(targets))
			require.Error(t, (*Filter)(nil).checkTargets(targets, true))
		})
	}
	inline := policyTargets(t, "mapReduce", "out", bson.M{"inline": 1})
	require.NoError(t, (*Filter)(nil).checkTargets(inline, true))
	other := policyTargets(t, "mapReduce", "out", bson.M{"replace": "archive", "db": "other"})
	require.Error(t, NewFilter(nil, nil, []string{"test"}, nil, nil, nil).CheckAll(other))
	for _, out := range []any{"", bson.M{}, bson.M{"merge": false}, bson.M{"inline": 1, "reduce": "archive"}, bson.M{"replace": "a", "merge": "b"}} {
		targets := policyTargets(t, "mapReduce", "out", out)
		require.Empty(t, targets)
		require.Error(t, (*Filter)(nil).checkTargets(targets, true))
	}
}

func TestLiteralPipelineInput(t *testing.T) {
	filter := NewFilter(nil, nil, nil, nil, []string{"test.users"}, nil)
	for _, stage := range []string{"$lookup", "$unionWith"} {
		input := bson.A{bson.M{"$documents": bson.A{bson.M{"name": "example"}}}}
		check := func(sub bson.A) error {
			args := bson.M{"pipeline": sub}
			if stage == "$lookup" {
				args["as"] = "joined"
			}
			return filter.checkTargets(policyTargets(t, "aggregate", "pipeline", bson.A{bson.M{stage: args}}), true)
		}
		require.NoError(t, check(input))
		require.Error(t, check(bson.A{}))
		require.Error(t, check(bson.A{bson.M{"$limit": 1}}))
		require.Error(t, check(append(input, bson.M{"$unionWith": "other"})))
	}
}

func TestDriverControlsUnderFilters(t *testing.T) {
	filter := NewFilter(nil, nil, []string{"test"}, nil, []string{"test.users"}, nil)
	for _, command := range []mongo.Command{mongo.EndSessions, mongo.CommitTransaction, mongo.AbortTransaction} {
		control := []mongo.CommandCollection{{Command: command, Database: "admin"}}
		require.NoError(t, filter.CheckAll(control))
		require.Error(t, NewFilter(nil, []string{string(command)}, []string{"test"}, nil, nil, nil).CheckAll(control))
		require.Error(t, NewFilter(nil, nil, nil, []string{"admin"}, nil, nil).CheckAll(control))
		control[0].Database = "other"
		require.Error(t, filter.CheckAll(control))
	}
	dbOnly := NewFilter(nil, nil, []string{"test"}, nil, nil, nil)
	for _, command := range []mongo.Command{mongo.Hello, mongo.IsMaster, mongo.Ismaster} {
		require.Error(t, dbOnly.CheckAll([]mongo.CommandCollection{{Command: command, Database: "test"}}))
	}
}

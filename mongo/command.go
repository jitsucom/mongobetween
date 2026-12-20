package mongo

import (
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// CommandCollection represents a command and its target collection.
type CommandCollection struct {
	Command    Command
	Database   string
	Collection string
}

type Command string

const (
	Unknown           Command = "unknown"
	AbortTransaction  Command = "abortTransaction"
	Aggregate         Command = "aggregate"
	CommitTransaction Command = "commitTransaction"
	Count             Command = "count"
	Create            Command = "create"
	CreateIndexes     Command = "createIndexes"
	Delete            Command = "delete"
	Distinct          Command = "distinct"
	Drop              Command = "drop"
	DropDatabase      Command = "dropDatabase"
	DropIndexes       Command = "dropIndexes"
	EndSessions       Command = "endSessions"
	Find              Command = "find"
	FindAndModify     Command = "findAndModify"
	GetMore           Command = "getMore"
	Insert            Command = "insert"
	Hello             Command = "hello"
	IsMaster          Command = "isMaster"
	Ismaster          Command = "ismaster"
	GetLastError      Command = "getlasterror"
	KillCursors       Command = "killCursors"
	Ping              Command = "ping"
	ListCollections   Command = "listCollections"
	ListIndexes       Command = "listIndexes"
	ListDatabases     Command = "listDatabases"
	MapReduce         Command = "mapReduce"
	Update            Command = "update"
	SaslStart         Command = "saslStart"
	SaslContinue      Command = "saslContinue"
)

func IsWrite(command Command) bool {
	switch command {
	case CommitTransaction, Create, CreateIndexes, Delete, Drop, DropIndexes, DropDatabase, FindAndModify, Insert, Update:
		return true
	}
	return false
}

// The first BSON element names the command. Other keys are arguments and
// cannot establish the operation or target of a request.
func CommandAndCollection(msg bsoncore.Document) (Command, string) {
	first, err := msg.IndexErr(0)
	if err != nil {
		return Unknown, ""
	}
	cmd := Command(first.Key())
	switch cmd {
	case "findandmodify":
		cmd = FindAndModify
	case "mapreduce":
		cmd = MapReduce
	}
	switch cmd {
	case AbortTransaction, CommitTransaction, DropDatabase, EndSessions, GetLastError,
		Hello, IsMaster, Ismaster, ListCollections, ListDatabases, Ping, SaslStart, SaslContinue:
		return cmd, ""
	case GetMore:
		if coll, ok := msg.Lookup("collection").StringValueOK(); ok && coll != "" {
			return cmd, coll
		}
	case Aggregate, Count, Create, CreateIndexes, Delete, Distinct, Drop, DropIndexes,
		Find, FindAndModify, Insert, KillCursors, ListIndexes, MapReduce, Update:
		if coll, ok := first.Value().StringValueOK(); ok && coll != "" {
			return cmd, coll
		}
		if cmd == Aggregate && IsIsMasterValueTruthy(first.Value()) {
			return Aggregate, ""
		}
	}
	return Unknown, ""
}

func IsIsMasterDoc(doc bsoncore.Document) bool {
	return handshakeCommand(doc) != Unknown
}

// Only the first key names the command. Handshakes are answered locally
// before authentication and collection filtering.
func handshakeCommand(doc bsoncore.Document) Command {
	first, err := doc.IndexErr(0)
	if err != nil {
		return Unknown
	}
	cmd := Command(first.Key())
	switch cmd {
	case Hello, IsMaster, Ismaster, GetLastError:
		if IsIsMasterValueTruthy(first.Value()) {
			return cmd
		}
	}
	return Unknown
}

func IsIsMasterValueTruthy(val bsoncore.Value) bool {
	if n, ok := val.AsInt64OK(); ok {
		return n > 0
	}
	b, _ := val.BooleanOK()
	return b
}

// CommandsAndCollections extracts all command/collection pairs from a BSON document.
// This handles commands that may reference multiple collections like aggregate with
// $lookup, $merge, $out, $unionWith stages.
func CommandsAndCollections(msg bsoncore.Document) []CommandCollection {
	db, _ := msg.Lookup("$db").StringValueOK()
	return commandTargets(msg, db)
}

func commandTargets(msg bsoncore.Document, database string) []CommandCollection {
	command, collection := CommandAndCollection(msg)
	if command == Unknown || database == "" {
		return nil
	}

	result := []CommandCollection{{
		Command:    command,
		Database:   database,
		Collection: collection,
	}}

	// Views can refer to other collections. Reject unsupported view definitions
	// under filters instead of treating them like ordinary collection creation.
	if command == Create && msg.Lookup("viewOn").Data != nil {
		return nil
	}
	if command == Aggregate {
		return pipelineTargets(result, msg.Lookup("pipeline"), database, 0)
	}

	// For mapReduce, check the out option
	if command == MapReduce {
		result = append(result, extractMapReduceOut(msg, database)...)
	}

	return result
}

// Keep policy checks bounded even when a pipeline contains sub-pipelines.
// A nil result means that the request cannot be authorized.
func pipelineTargets(result []CommandCollection, pipeline bsoncore.Value, db string, depth int) []CommandCollection {
	array, ok := pipeline.ArrayOK()
	if !ok || depth > 20 {
		return nil
	}
	values, err := array.Values()
	if err != nil {
		return nil
	}
	for _, val := range values {
		stage, ok := val.DocumentOK()
		if !ok {
			return nil
		}
		first, err := stage.IndexErr(0)
		if err != nil {
			return nil
		}
		name, arg := first.Key(), first.Value()
		obj, _ := arg.DocumentOK()
		var target bsoncore.Value
		switch name {
		case "$lookup", "$graphLookup":
			target = obj.Lookup("from")
		case "$unionWith":
			target = arg
		case "$merge":
			target = arg
			if obj != nil {
				target = obj.Lookup("into")
			}
		case "$out":
			target = arg
		case "$facet":
			facets, err := obj.Elements()
			if err != nil {
				return nil
			}
			for _, facet := range facets {
				result = pipelineTargets(result, facet.Value(), db, depth+1)
				if result == nil {
					return nil
				}
			}
			continue
		default:
			continue
		}

		targetDB := db
		coll, _ := target.StringValueOK()
		if ns, ok := target.DocumentOK(); ok {
			coll, _ = ns.Lookup("coll").StringValueOK()
			if otherDB, ok := ns.Lookup("db").StringValueOK(); ok {
				targetDB = otherDB
			}
		}
		if coll == "" || targetDB == "" {
			return nil
		}
		result = append(result, CommandCollection{Command: Aggregate, Database: targetDB, Collection: coll})
		if name == "$lookup" || name == "$unionWith" {
			if sub := obj.Lookup("pipeline"); sub.Data != nil {
				result = pipelineTargets(result, sub, targetDB, depth+1)
				if result == nil {
					return nil
				}
			}
		}
	}
	return result
}

// extractMapReduceOut parses the out option from a mapReduce command.
func extractMapReduceOut(msg bsoncore.Document, defaultDB string) []CommandCollection {
	var result []CommandCollection

	out := msg.Lookup("out")
	if out.Data == nil {
		return result
	}

	// out can be a string (collection name) or document
	if coll, ok := out.StringValueOK(); ok {
		result = append(result, CommandCollection{
			Command:    MapReduce,
			Database:   defaultDB,
			Collection: coll,
		})
	} else if outDoc, ok := out.DocumentOK(); ok {
		// Check for replace, merge, or reduce actions
		for _, action := range []string{"replace", "merge", "reduce"} {
			if coll, ok := outDoc.Lookup(action).StringValueOK(); ok {
				db := defaultDB
				if outDB, ok := outDoc.Lookup("db").StringValueOK(); ok {
					db = outDB
				}
				result = append(result, CommandCollection{
					Command:    MapReduce,
					Database:   db,
					Collection: coll,
				})
				break
			}
		}
	}

	return result
}

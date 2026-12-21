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
	case Hello, IsMaster, Ismaster:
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
	switch command {
	case ListCollections:
		// Drivers such as PyMongo check for an existing collection before
		// creating it. Only a literal {name: "…"} identifies a single target.
		// All other filters remain database-wide for collection policy checks.
		if !uniqueKeys(msg) {
			return nil
		}
		if filter, ok := msg.Lookup("filter").DocumentOK(); ok {
			fields, err := filter.Elements()
			if err == nil && len(fields) == 1 && fields[0].Key() == "name" {
				result[0].Collection, _ = fields[0].Value().StringValueOK()
			}
		}
	case Aggregate, MapReduce:
		if !uniqueKeys(msg) {
			return nil
		}
		if command == Aggregate {
			return pipelineTargets(result, msg.Lookup("pipeline"), database, 0)
		}
		return mapReduceTargets(result, msg.Lookup("out"), database)
	}
	return result
}

// Policy-bearing documents must have an unambiguous interpretation.
func uniqueKeys(doc bsoncore.Document) bool {
	fields, err := doc.Elements()
	if err != nil {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		key := field.Key()
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

// Output stages require permissions on the destination in addition to the
// originating command. Replacements remove old data, merges update it.
func outputTargets(result []CommandCollection, db, coll string, replace bool) []CommandCollection {
	if db == "" || coll == "" {
		return nil
	}
	change := Update
	if replace {
		change = Delete
	}
	return append(result,
		CommandCollection{Command: Insert, Database: db, Collection: coll},
		CommandCollection{Command: change, Database: db, Collection: coll})
}

func startsWithDocuments(pipeline bsoncore.Value) bool {
	array, ok := pipeline.ArrayOK()
	if !ok {
		return false
	}
	first, err := array.IndexErr(0)
	if err != nil {
		return false
	}
	stage, ok := first.DocumentOK()
	return ok && stage.Lookup("$documents").Data != nil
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
		fields, err := stage.Elements()
		if err != nil || len(fields) != 1 {
			return nil
		}
		name, arg := fields[0].Key(), fields[0].Value()
		obj, _ := arg.DocumentOK()
		var target bsoncore.Value
		switch name {
		case "$lookup", "$graphLookup":
			target = obj.Lookup("from")
		case "$unionWith":
			target = arg
			if obj != nil && obj.Lookup("coll").Data == nil {
				target = bsoncore.Value{}
			}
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

		if obj != nil && !uniqueKeys(obj) {
			return nil
		}
		targetDB := db
		coll, _ := target.StringValueOK()
		if ns, ok := target.DocumentOK(); ok {
			if !uniqueKeys(ns) {
				return nil
			}
			coll, _ = ns.Lookup("coll").StringValueOK()
			if other := ns.Lookup("db"); other.Data != nil {
				targetDB, _ = other.StringValueOK()
			}
		}
		if name == "$out" || name == "$merge" {
			result = outputTargets(result, targetDB, coll, name == "$out")
			if result == nil {
				return nil
			}
			continue
		}

		hasPipeline := name == "$lookup" || name == "$unionWith"
		sub := obj.Lookup("pipeline")
		if coll != "" && targetDB != "" {
			result = append(result, CommandCollection{Command: Aggregate, Database: targetDB, Collection: coll})
		} else if target.Data != nil || !hasPipeline || !startsWithDocuments(sub) {
			return nil
		}
		// Literal input has no collection, but later stages may read one.
		if hasPipeline && sub.Data != nil {
			result = pipelineTargets(result, sub, targetDB, depth+1)
			if result == nil {
				return nil
			}
		}
	}
	return result
}

func mapReduceTargets(result []CommandCollection, out bsoncore.Value, db string) []CommandCollection {
	if coll, ok := out.StringValueOK(); ok {
		return outputTargets(result, db, coll, true)
	}
	doc, ok := out.DocumentOK()
	if !ok || !uniqueKeys(doc) {
		return nil
	}
	var action string
	for _, key := range []string{"inline", "replace", "merge", "reduce"} {
		if doc.Lookup(key).Data != nil {
			if action != "" {
				return nil
			}
			action = key
		}
	}
	if action == "" {
		return nil
	}
	if action == "inline" {
		if !IsIsMasterValueTruthy(doc.Lookup(action)) {
			return nil
		}
		return result
	}
	if other := doc.Lookup("db"); other.Data != nil {
		db, _ = other.StringValueOK()
	}
	coll, _ := doc.Lookup(action).StringValueOK()
	return outputTargets(result, db, coll, action == "replace")
}

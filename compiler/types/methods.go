package types

// lookupMemberMethod returns the signature of a built-in method on recvType, if any.
func lookupMemberMethod(recv Type, member string) (*FuncType, bool) {
	switch x := recv.(type) {
	case *PrimitiveType:
		switch x.kind {
		case KindString:
			switch member {
			case "len", "length", "rune_count":
				return &FuncType{Return: TypInt}, true
			case "chars":
				return &FuncType{Return: NewGenericType(KindList, "List", TypChar)}, true
			case "bytes":
				return &FuncType{Return: TypBytes}, true
			case "substring":
				return &FuncType{Params: []Type{TypInt, TypInt}, Return: TypString}, true
			case "contains", "starts_with", "ends_with":
				return &FuncType{Params: []Type{TypString}, Return: TypBool}, true
			case "trim", "to_upper", "to_lower":
				return &FuncType{Return: TypString}, true
			case "split":
				return &FuncType{Params: []Type{TypString}, Return: NewGenericType(KindList, "List", TypString)}, true
			}
		case KindBytes:
			switch member {
			case "len", "length":
				return &FuncType{Return: TypInt}, true
			case "to_string":
				return &FuncType{Return: NewGenericType(KindResult, "Result", TypString, TypErrorValue)}, true
			case "slice":
				return &FuncType{Params: []Type{TypInt, TypInt}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)}, true
			case "concat":
				return &FuncType{Params: []Type{TypBytes}, Return: TypBytes}, true
			}
		case KindDuration:
			switch member {
			case "millis":
				return &FuncType{Return: TypInt}, true
			case "to_string":
				return &FuncType{Return: TypString}, true
			}
		case KindTimestamp:
			switch member {
			case "unix_millis":
				return &FuncType{Return: TypInt}, true
			case "add":
				return &FuncType{Params: []Type{TypDuration}, Return: TypTimestamp}, true
			case "diff":
				return &FuncType{Params: []Type{TypTimestamp}, Return: TypDuration}, true
			case "format_rfc3339", "to_string":
				return &FuncType{Return: TypString}, true
			}
		case KindUUID:
			if member == "to_string" {
				return &FuncType{Return: TypString}, true
			}
		case KindURL:
			switch member {
			case "scheme", "host", "path", "query", "to_string":
				return &FuncType{Return: TypString}, true
			case "port":
				return &FuncType{Return: TypInt}, true
			}
		case KindTaskGroup:
			switch member {
			case "spawn":
				return &FuncType{Params: []Type{&FuncType{Async: true, Return: TypUnit}}, Return: NewGenericType(KindTask, "Task", TypUnit)}, true
			case "wait":
				return &FuncType{Return: NewGenericType(KindResult, "Result", TypUnit, TypErrorValue)}, true
			case "cancel", "close":
				return &FuncType{Return: TypUnit}, true
			case "clone":
				return &FuncType{Return: TypTaskGroup}, true
			}
		case KindErrorValue:
			switch member {
			case "code", "message", "to_string":
				return &FuncType{Return: TypString}, true
			}
		case KindHookContext:
			switch member {
			case "has_role", "has_scope":
				return &FuncType{Params: []Type{TypString}, Return: TypBool}, true
			case "header", "query":
				return &FuncType{Params: []Type{TypString}, Return: TypString}, true
			}
		case KindValidatedBody:
			switch member {
			case "has":
				return &FuncType{Params: []Type{TypString}, Return: TypBool}, true
			case "get_string":
				return &FuncType{Params: []Type{TypString}, Return: NewGenericType(KindOption, "Option", TypString)}, true
			case "get_int":
				return &FuncType{Params: []Type{TypString}, Return: NewGenericType(KindOption, "Option", TypInt)}, true
			case "get_bool":
				return &FuncType{Params: []Type{TypString}, Return: NewGenericType(KindOption, "Option", TypBool)}, true
			}
		case KindI8, KindI16, KindI32, KindI64, KindInt, KindU8, KindU16, KindU32, KindU64, KindUInt:
			if member == "wrapping_add" || member == "wrapping_sub" {
				return &FuncType{Params: []Type{x}, Return: x}, true
			}
		}
	case *OpaqueType:
		return lookupOpaqueMethod(x, member)
	case *GenericType:
		switch x.kind {
		case KindArray, KindList:
			elem := x.Args[0]
			switch member {
			case "len", "length":
				return &FuncType{Return: TypInt}, true
			case "is_empty":
				return &FuncType{Return: TypBool}, true
			case "push":
				if x.kind == KindList {
					return &FuncType{Params: []Type{elem}, Return: TypUnit}, true
				}
			case "pop":
				if x.kind == KindList {
					return &FuncType{Return: NewGenericType(KindOption, "Option", elem)}, true
				}
			case "contains":
				return &FuncType{Params: []Type{elem}, Return: TypBool}, true
			case "get":
				return &FuncType{Params: []Type{TypInt}, Return: NewGenericType(KindOption, "Option", elem)}, true
			}
		case KindMap, KindOrderedMap:
			k, v := x.Args[0], x.Args[1]
			switch member {
			case "len", "length":
				return &FuncType{Return: TypInt}, true
			case "is_empty":
				return &FuncType{Return: TypBool}, true
			case "contains":
				return &FuncType{Params: []Type{k}, Return: TypBool}, true
			case "get":
				return &FuncType{Params: []Type{k}, Return: NewGenericType(KindOption, "Option", v)}, true
			case "insert":
				return &FuncType{Params: []Type{k, v}, Return: TypUnit}, true
			case "remove":
				return &FuncType{Params: []Type{k}, Return: NewGenericType(KindOption, "Option", v)}, true
			case "keys":
				return &FuncType{Return: NewGenericType(KindList, "List", k)}, true
			case "values":
				return &FuncType{Return: NewGenericType(KindList, "List", v)}, true
			case "clear":
				return &FuncType{Return: TypUnit}, true
			}
		case KindSet, KindOrderedSet:
			elem := x.Args[0]
			switch member {
			case "len", "length":
				return &FuncType{Return: TypInt}, true
			case "is_empty":
				return &FuncType{Return: TypBool}, true
			case "contains":
				return &FuncType{Params: []Type{elem}, Return: TypBool}, true
			case "insert":
				return &FuncType{Params: []Type{elem}, Return: TypBool}, true
			case "remove":
				return &FuncType{Params: []Type{elem}, Return: TypBool}, true
			case "values":
				return &FuncType{Return: NewGenericType(KindList, "List", elem)}, true
			case "clear":
				return &FuncType{Return: TypUnit}, true
			}
		case KindOption:
			inner := x.Args[0]
			switch member {
			case "is_some", "is_none":
				return &FuncType{Return: TypBool}, true
			case "unwrap":
				return &FuncType{Return: inner}, true
			case "unwrap_or":
				return &FuncType{Params: []Type{inner}, Return: inner}, true
			}
		case KindResult:
			okT, errT := x.Args[0], x.Args[1]
			switch member {
			case "is_ok", "is_err":
				return &FuncType{Return: TypBool}, true
			case "unwrap":
				return &FuncType{Return: okT}, true
			case "unwrap_or":
				return &FuncType{Params: []Type{okT}, Return: okT}, true
			case "unwrap_err":
				return &FuncType{Return: errT}, true
			}
		case KindChannel:
			elem := x.Args[0]
			switch member {
			case "send":
				return &FuncType{Async: true, Params: []Type{elem}, Return: NewGenericType(KindResult, "Result", TypUnit, TypErrorValue)}, true
			case "try_send":
				return &FuncType{Params: []Type{elem}, Return: NewGenericType(KindResult, "Result", TypBool, TypErrorValue)}, true
			case "recv":
				return &FuncType{Async: true, Return: NewGenericType(KindOption, "Option", elem)}, true
			case "try_recv":
				return &FuncType{Return: NewGenericType(KindOption, "Option", elem)}, true
			case "close":
				return &FuncType{Return: TypUnit}, true
			case "clone":
				return &FuncType{Return: x}, true
			}
		case KindMutex:
			inner := x.Args[0]
			switch member {
			case "lock":
				return &FuncType{Return: inner}, true
			case "try_lock":
				return &FuncType{Return: NewGenericType(KindOption, "Option", inner)}, true
			case "set":
				return &FuncType{Params: []Type{inner}, Return: TypUnit}, true
			case "unlock":
				return &FuncType{Return: TypUnit}, true
			case "clone":
				return &FuncType{Return: x}, true
			}
		case KindRwLock:
			inner := x.Args[0]
			switch member {
			case "rlock", "wlock", "lock":
				return &FuncType{Return: inner}, true
			case "set":
				return &FuncType{Params: []Type{inner}, Return: TypUnit}, true
			case "runlock", "unlock":
				return &FuncType{Return: TypUnit}, true
			case "clone":
				return &FuncType{Return: x}, true
			}
		case KindShared:
			inner := x.Args[0]
			switch member {
			case "clone":
				return &FuncType{Return: x}, true
			case "get":
				return &FuncType{Return: inner}, true
			case "downgrade":
				return &FuncType{Return: NewGenericType(KindWeak, "Weak", inner)}, true
			}
		case KindWeak:
			inner := x.Args[0]
			if member == "upgrade" {
				return &FuncType{Return: NewGenericType(KindOption, "Option", NewGenericType(KindShared, "Shared", inner))}, true
			}
		}
	}
	return nil, false
}

func lookupOpaqueMethod(x *OpaqueType, member string) (*FuncType, bool) {
	switch x.Module + "." + x.Name {
	case "security.auth.User", "security.auth.Identity":
		if member == "has_role" || member == "has_scope" {
			return &FuncType{Params: []Type{TypString}, Return: TypBool}, true
		}
	case "network.tls.Config":
		switch member {
		case "add_root_ca":
			return &FuncType{Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypUnit, TypErrorValue)}, true
		case "set_server_name":
			return &FuncType{Params: []Type{TypString}, Return: TypUnit}, true
		case "set_min_tls13":
			return &FuncType{Return: TypUnit}, true
		}
	case "network.tcp.Listener":
		switch member {
		case "addr":
			return &FuncType{Return: TypString}, true
		case "accept":
			return &FuncType{Async: true, Return: NewGenericType(KindResult, "Result", opaqueTCPConn, TypErrorValue)}, true
		case "close":
			return &FuncType{Return: TypUnit}, true
		}
	case "network.tcp.Conn":
		switch member {
		case "remote_addr":
			return &FuncType{Return: TypString}, true
		case "read":
			return &FuncType{Async: true, Params: []Type{TypInt}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)}, true
		case "write":
			return &FuncType{Async: true, Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypInt, TypErrorValue)}, true
		case "close":
			return &FuncType{Return: TypUnit}, true
		}
	case "network.http.Client":
		switch member {
		case "get":
			return &FuncType{Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueResponse, TypErrorValue)}, true
		case "post":
			return &FuncType{Async: true, Params: []Type{TypString, TypBytes}, Return: NewGenericType(KindResult, "Result", opaqueResponse, TypErrorValue)}, true
		case "close":
			return &FuncType{Return: TypUnit}, true
		}
	case "network.http.Response":
		switch member {
		case "status":
			return &FuncType{Return: TypInt}, true
		case "text":
			return &FuncType{Return: TypString}, true
		case "body":
			return &FuncType{Return: TypBytes}, true
		case "header":
			return &FuncType{Params: []Type{TypString}, Return: TypString}, true
		case "headers":
			return &FuncType{Return: NewGenericType(KindMap, "Map", TypString, TypString)}, true
		case "close":
			return &FuncType{Return: TypUnit}, true
		}
	case "network.websocket.Conn":
		switch member {
		case "send_text":
			return &FuncType{Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypUnit, TypErrorValue)}, true
		case "send_binary":
			return &FuncType{Async: true, Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypUnit, TypErrorValue)}, true
		case "recv":
			return &FuncType{Async: true, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)}, true
		case "close":
			return &FuncType{Return: TypUnit}, true
		}
	}
	return nil, false
}

// lookupBuiltinField returns the static field type for known built-in domain types.
func lookupBuiltinField(recv Type, member string) (Type, bool) {
	if pt, ok := recv.(*PrimitiveType); ok && pt.kind == KindHookContext {
		switch member {
		case "request_id", "stage", "route_id", "method", "path", "subject_id", "tenant", "role":
			return TypString, true
		case "authenticated":
			return TypBool, true
		case "status":
			return TypInt, true
		}
	}
	if op, ok := recv.(*OpaqueType); ok {
		switch op.Module + "." + op.Name {
		case "security.auth.User", "security.auth.Identity":
			switch member {
			case "id":
				return TypUUID, true
			case "tenant", "subject", "issuer", "session_id", "role":
				return TypString, true
			case "authenticated":
				return TypBool, true
			}
		case "network.http.Request":
			switch member {
			case "id", "method", "path", "content_type", "ip":
				return TypString, true
			}
		}
	}
	return nil, false
}

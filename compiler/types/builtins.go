package types

// GenericFuncScheme describes a built-in generic function signature such as
// Ok<T, E>(val: T) -> Result<T, E>, Err<T, E>(err: E) -> Result<T, E>,
// Some<T>(val: T) -> Option<T>, length<T>(x: T) -> Int.
type GenericFuncScheme struct {
	TypeParams      []*TypeParam
	Params          []Type
	Return          Type
	Async           bool
	VariadicDisplay bool
}

var (
	schemeTPEq     = &TypeParam{ID: 1, Name: "T", Bounds: []Interface{IfaceEq}}
	schemeTPSer    = &TypeParam{ID: 2, Name: "T", Bounds: []Interface{IfaceSerializable}}
	schemeTPHashEq = &TypeParam{ID: 3, Name: "T", Bounds: []Interface{IfaceHash, IfaceEq}}
	schemeTPMapK   = &TypeParam{ID: 4, Name: "K", Bounds: []Interface{IfaceHash, IfaceEq}}
	schemeTPMapV   = &TypeParam{ID: 5, Name: "V"}
	schemeTPVal    = &TypeParam{ID: 6, Name: "T"}
)

var (
	opaqueRequest  = &OpaqueType{Module: "network.http", Name: "Request"}
	opaqueResponse = &OpaqueType{Module: "network.http", Name: "Response", Closeable: true}
	opaqueClient   = &OpaqueType{Module: "network.http", Name: "Client"}
	opaqueListener = &OpaqueType{Module: "network.tcp", Name: "Listener", Closeable: true}
	opaqueTCPConn  = &OpaqueType{Module: "network.tcp", Name: "Conn", Closeable: true}
	opaqueTLSConf  = &OpaqueType{Module: "network.tls", Name: "Config"}
	opaqueWSConn   = &OpaqueType{Module: "network.websocket", Name: "Conn", Closeable: true}
	opaqueBuffer   = &OpaqueType{Module: "core.bytes", Name: "Buffer"}
	opaqueFile     = &OpaqueType{Module: "system.fs", Name: "File", Closeable: true}
	opaqueKey      = &OpaqueType{Module: "security.key", Name: "KeyHandle"}
	opaqueUser     = &OpaqueType{Module: "security.auth", Name: "User"}
	opaqueIdentity = &OpaqueType{Module: "security.auth", Name: "Identity"}
	opaqueDecision = &OpaqueType{Module: "security.policy", Name: "Decision"}
)

// StdlibBuiltinTypes maps stdlib module name -> symbol name -> canonical Type.
var StdlibBuiltinTypes = map[string]map[string]Type{
	"core": {
		"Error": TypErrorValue,
	},
	"core.result": {
		"Error": TypErrorValue,
	},
	"core.bytes": {
		"Bytes":  TypBytes,
		"Buffer": opaqueBuffer,
	},
	"core.time": {
		"Duration":  TypDuration,
		"Timestamp": TypTimestamp,
	},
	"core.uuid": {
		"UUID": TypUUID,
	},
	"core.concurrency": {
		"TaskGroup": TypTaskGroup,
	},
	"network.http": {
		"Request":  opaqueRequest,
		"Response": opaqueResponse,
		"Client":   opaqueClient,
	},
	"network.tcp": {
		"Listener": opaqueListener,
		"Conn":     opaqueTCPConn,
	},
	"network.tls": {
		"Config": opaqueTLSConf,
	},
	"network.url": {
		"URL": TypURL,
	},
	"network.websocket": {
		"Conn": opaqueWSConn,
	},
	"security.key": {
		"KeyHandle": opaqueKey,
	},
	"security.auth": {
		"User":     opaqueUser,
		"Identity": opaqueIdentity,
	},
	"security.policy": {
		"Decision": opaqueDecision,
	},
	"proxy": {
		"HookContext":   TypHookContext,
		"HookDecision":  TypHookDecision,
		"ValidatedBody": TypValidatedBody,
	},
}

// StdlibFuncSchemes maps stdlib module name -> function name -> GenericFuncScheme.
var StdlibFuncSchemes = map[string]map[string]*GenericFuncScheme{
	"core": {
		"length": {Params: []Type{TypString}, Return: TypInt},
	},
	"core.collections": {
		"set_new": {
			TypeParams: []*TypeParam{schemeTPHashEq},
			Return:     NewGenericType(KindSet, "Set", schemeTPHashEq),
		},
		"ordered_set_new": {
			TypeParams: []*TypeParam{schemeTPHashEq},
			Return:     NewGenericType(KindOrderedSet, "OrderedSet", schemeTPHashEq),
		},
		"set_from": {
			TypeParams: []*TypeParam{schemeTPHashEq},
			Params:     []Type{NewGenericType(KindArray, "Array", schemeTPHashEq)},
			Return:     NewGenericType(KindSet, "Set", schemeTPHashEq),
		},
		"ordered_set_from": {
			TypeParams: []*TypeParam{schemeTPHashEq},
			Params:     []Type{NewGenericType(KindArray, "Array", schemeTPHashEq)},
			Return:     NewGenericType(KindOrderedSet, "OrderedSet", schemeTPHashEq),
		},
		"map_new": {
			TypeParams: []*TypeParam{schemeTPMapK, schemeTPMapV},
			Return:     NewGenericType(KindMap, "Map", schemeTPMapK, schemeTPMapV),
		},
		"ordered_map_new": {
			TypeParams: []*TypeParam{schemeTPMapK, schemeTPMapV},
			Return:     NewGenericType(KindOrderedMap, "OrderedMap", schemeTPMapK, schemeTPMapV),
		},
	},
	"core.string": {
		"len":           {Params: []Type{TypString}, Return: TypInt},
		"length":        {Params: []Type{TypString}, Return: TypInt},
		"rune_count":    {Params: []Type{TypString}, Return: TypInt},
		"validate_utf8": {Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypString, TypErrorValue)},
		"format":        {Params: []Type{TypString}, Return: TypString, VariadicDisplay: true},
		"trim":          {Params: []Type{TypString}, Return: TypString},
		"contains":      {Params: []Type{TypString, TypString}, Return: TypBool},
		"starts_with":   {Params: []Type{TypString, TypString}, Return: TypBool},
		"ends_with":     {Params: []Type{TypString, TypString}, Return: TypBool},
		"split":         {Params: []Type{TypString, TypString}, Return: NewGenericType(KindList, "List", TypString)},
		"to_upper":      {Params: []Type{TypString}, Return: TypString},
		"to_lower":      {Params: []Type{TypString}, Return: TypString},
		"substring":     {Params: []Type{TypString, TypInt, TypInt}, Return: NewGenericType(KindResult, "Result", TypString, TypErrorValue)},
		"chars":         {Params: []Type{TypString}, Return: NewGenericType(KindList, "List", TypString)},
	},
	"core.bytes": {
		"len":       {Params: []Type{TypBytes}, Return: TypInt},
		"length":    {Params: []Type{TypBytes}, Return: TypInt},
		"to_string": {Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypString, TypErrorValue)},
		"slice":     {Params: []Type{TypBytes, TypInt, TypInt}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
		"concat":    {Params: []Type{TypBytes, TypBytes}, Return: TypBytes},
	},
	"core.math": {
		"min":   {Params: []Type{TypInt, TypInt}, Return: TypInt},
		"max":   {Params: []Type{TypInt, TypInt}, Return: TypInt},
		"abs":   {Params: []Type{TypInt}, Return: TypInt},
		"clamp": {Params: []Type{TypInt, TypInt, TypInt}, Return: TypInt},
	},
	"core.time": {
		"now":             {Params: nil, Return: TypTimestamp},
		"from_millis":     {Params: []Type{TypInt}, Return: TypTimestamp},
		"from_seconds":    {Params: []Type{TypInt}, Return: TypTimestamp},
		"duration_millis": {Params: []Type{TypInt}, Return: TypDuration},
		"parse_rfc3339":   {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypTimestamp, TypErrorValue)},
	},
	"core.uuid": {
		"parse":  {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypUUID, TypErrorValue)},
		"new_v4": {Params: nil, Return: TypUUID},
	},
	"core.encoding": {
		"json_encode":   {TypeParams: []*TypeParam{schemeTPSer}, Params: []Type{schemeTPSer}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
		"json_decode":   {Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", TypValidatedBody, TypErrorValue)},
		"base64_encode": {Params: []Type{TypBytes}, Return: TypString},
		"base64_decode": {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
		"hex_encode":    {Params: []Type{TypBytes}, Return: TypString},
		"hex_decode":    {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
	},
	"core.testing": {
		"assert":    {Params: []Type{TypBool}, Return: TypUnit, VariadicDisplay: true},
		"assert_eq": {TypeParams: []*TypeParam{schemeTPEq}, Params: []Type{schemeTPEq, schemeTPEq}, Return: TypUnit},
		"fail":      {Params: []Type{TypString}, Return: TypUnit},
	},
	"core.logging": {
		"info":  {Params: []Type{TypString}, Return: TypUnit},
		"warn":  {Params: []Type{TypString}, Return: TypUnit},
		"error": {Params: []Type{TypString}, Return: TypUnit},
		"debug": {Params: []Type{TypString}, Return: TypUnit},
	},
	"core.concurrency": {
		"channel": {
			TypeParams: []*TypeParam{schemeTPVal},
			Return:     NewGenericType(KindChannel, "Channel", schemeTPVal),
		},
		"channel_buffered": {
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{TypInt},
			Return:     NewGenericType(KindChannel, "Channel", schemeTPVal),
		},
		"mutex": {
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{schemeTPVal},
			Return:     NewGenericType(KindMutex, "Mutex", schemeTPVal),
		},
		"rwlock": {
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{schemeTPVal},
			Return:     NewGenericType(KindRwLock, "RwLock", schemeTPVal),
		},
		"task_group": {
			Return: TypTaskGroup,
		},
		"shared": {
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{schemeTPVal},
			Return:     NewGenericType(KindShared, "Shared", schemeTPVal),
		},
		"sleep": {
			Async:  true,
			Params: []Type{TypDuration},
			Return: TypUnit,
		},
		"after": {
			Params: []Type{TypDuration},
			Return: NewGenericType(KindChannel, "Channel", TypUnit),
		},
		"is_cancelled": {
			Return: TypBool,
		},
		"select_recv": {
			Async:      true,
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{NewGenericType(KindChannel, "Channel", schemeTPVal), NewGenericType(KindChannel, "Channel", schemeTPVal), TypDuration},
			Return:     NewGenericType(KindOption, "Option", schemeTPVal),
		},
		"select_timeout": {
			Async:      true,
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{NewGenericType(KindChannel, "Channel", schemeTPVal), TypDuration},
			Return:     NewGenericType(KindOption, "Option", schemeTPVal),
		},
		"with_timeout": {
			Async:      true,
			TypeParams: []*TypeParam{schemeTPVal},
			Params:     []Type{NewGenericType(KindTask, "Task", schemeTPVal), TypDuration},
			Return:     NewGenericType(KindResult, "Result", schemeTPVal, TypErrorValue),
		},
	},
	"system.env": {
		"get": {Params: []Type{TypString}, Return: NewGenericType(KindOption, "Option", TypString)},
	},
	"system.fs": {
		"open":      {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueFile, TypErrorValue)},
		"read_file": {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
	},
	"system.process": {
		"exit": {Params: []Type{TypInt}, Return: TypNever},
	},
	"network.http": {
		"client":          {Return: opaqueClient},
		"client_with_tls": {Params: []Type{opaqueTLSConf}, Return: opaqueClient},
		"get":             {Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueResponse, TypErrorValue)},
		"post":            {Async: true, Params: []Type{TypString, TypBytes}, Return: NewGenericType(KindResult, "Result", opaqueResponse, TypErrorValue)},
	},
	"network.tcp": {
		"listen":  {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueListener, TypErrorValue)},
		"connect": {Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueTCPConn, TypErrorValue)},
	},
	"network.tls": {
		"config": {Return: opaqueTLSConf},
	},
	"network.dns": {
		"lookup":     {Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", NewGenericType(KindList, "List", TypString), TypErrorValue)},
		"is_private": {Params: []Type{TypString}, Return: TypBool},
	},
	"network.url": {
		"parse": {Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", TypURL, TypErrorValue)},
	},
	"network.websocket": {
		"connect":     {Async: true, Params: []Type{TypString}, Return: NewGenericType(KindResult, "Result", opaqueWSConn, TypErrorValue)},
		"connect_tls": {Async: true, Params: []Type{TypString, opaqueTLSConf}, Return: NewGenericType(KindResult, "Result", opaqueWSConn, TypErrorValue)},
	},
	"security.hash": {
		"sha512":      {Params: []Type{TypBytes}, Return: TypBytes},
		"sha3_256":    {Params: []Type{TypBytes}, Return: TypBytes},
		"sha3_512":    {Params: []Type{TypBytes}, Return: TypBytes},
		"hmac_sha512": {Params: []Type{TypBytes, TypBytes}, Return: TypBytes},
	},
	"security.signature": {
		"verify":         {Params: []Type{TypBytes, TypBytes, TypBytes}, Return: TypBool},
		"mldsa65_verify": {Params: []Type{TypBytes, TypBytes, TypBytes}, Return: TypBool},
		"mldsa87_verify": {Params: []Type{TypBytes, TypBytes, TypBytes}, Return: TypBool},
	},
	"security.kem": {
		"mlkem768_encapsulate": {Params: []Type{TypBytes}, Return: NewGenericType(KindResult, "Result", NewGenericType(KindList, "List", TypBytes), TypErrorValue)},
	},
	"security.random": {
		"bytes": {Params: []Type{TypInt}, Return: NewGenericType(KindResult, "Result", TypBytes, TypErrorValue)},
	},
	"security.message": {
		"constant_time_equal": {Params: []Type{TypBytes, TypBytes}, Return: TypBool},
	},
	"proxy": {
		"allow": {Params: nil, Return: TypHookDecision},
		"deny":  {Params: []Type{TypInt, TypString}, Return: TypHookDecision},
	},
}

// universeBuiltinTypeLookup resolves primitive/built-in type constructors by name and type arguments.
func universeBuiltinType(name string, args []Type) (Type, string) {
	switch name {
	case "Bool":
		return expectZeroArgs(name, TypBool, args)
	case "I8":
		return expectZeroArgs(name, TypI8, args)
	case "I16":
		return expectZeroArgs(name, TypI16, args)
	case "I32":
		return expectZeroArgs(name, TypI32, args)
	case "I64":
		return expectZeroArgs(name, TypI64, args)
	case "Int":
		return expectZeroArgs(name, TypInt, args)
	case "U8":
		return expectZeroArgs(name, TypU8, args)
	case "U16":
		return expectZeroArgs(name, TypU16, args)
	case "U32":
		return expectZeroArgs(name, TypU32, args)
	case "U64":
		return expectZeroArgs(name, TypU64, args)
	case "UInt":
		return expectZeroArgs(name, TypUInt, args)
	case "F32":
		return expectZeroArgs(name, TypF32, args)
	case "F64":
		return expectZeroArgs(name, TypF64, args)
	case "String":
		return expectZeroArgs(name, TypString, args)
	case "Char":
		return expectZeroArgs(name, TypChar, args)
	case "Bytes":
		return expectZeroArgs(name, TypBytes, args)
	case "Duration":
		return expectZeroArgs(name, TypDuration, args)
	case "Timestamp":
		return expectZeroArgs(name, TypTimestamp, args)
	case "UUID":
		return expectZeroArgs(name, TypUUID, args)
	case "IPAddress":
		return expectZeroArgs(name, TypIPAddress, args)
	case "URL":
		return expectZeroArgs(name, TypURL, args)
	case "Error":
		return expectZeroArgs(name, TypErrorValue, args)
	case "Arena":
		return expectZeroArgs(name, TypArena, args)
	case "TaskGroup":
		return expectZeroArgs(name, TypTaskGroup, args)
	case "HookContext":
		return expectZeroArgs(name, TypHookContext, args)
	case "HookDecision":
		return expectZeroArgs(name, TypHookDecision, args)
	case "ValidatedBody":
		return expectZeroArgs(name, TypValidatedBody, args)
	case "Array":
		return expectOneArg(KindArray, name, args)
	case "List":
		return expectOneArg(KindList, name, args)
	case "Set":
		return expectOneArg(KindSet, name, args)
	case "OrderedSet":
		return expectOneArg(KindOrderedSet, name, args)
	case "Option":
		return expectOneArg(KindOption, name, args)
	case "Task":
		return expectOneArg(KindTask, name, args)
	case "Channel":
		return expectOneArg(KindChannel, name, args)
	case "Mutex":
		return expectOneArg(KindMutex, name, args)
	case "RwLock":
		return expectOneArg(KindRwLock, name, args)
	case "Shared":
		return expectOneArg(KindShared, name, args)
	case "Weak":
		return expectOneArg(KindWeak, name, args)
	case "Map":
		return expectTwoArgs(KindMap, name, args)
	case "OrderedMap":
		return expectTwoArgs(KindOrderedMap, name, args)
	case "Result":
		return expectTwoArgs(KindResult, name, args)
	default:
		return nil, ""
	}
}

func expectZeroArgs(name string, t Type, args []Type) (Type, string) {
	if len(args) != 0 {
		return TypError, name + " takes no type arguments"
	}
	return t, ""
}

func expectOneArg(kind Kind, name string, args []Type) (Type, string) {
	if len(args) != 1 {
		return TypError, name + " expects exactly 1 type argument"
	}
	return NewGenericType(kind, name, args[0]), ""
}

func expectTwoArgs(kind Kind, name string, args []Type) (Type, string) {
	if len(args) != 2 {
		return TypError, name + " expects exactly 2 type arguments"
	}
	return NewGenericType(kind, name, args[0], args[1]), ""
}

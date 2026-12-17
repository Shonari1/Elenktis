// Package resolver implements Elenktis 1.0 module loading, import graph
// resolution, cycle detection, symbol tables, visibility enforcement, and name binding.
package resolver

// BuiltinKind distinguishes universe types, values, functions, and interfaces.
type BuiltinKind uint8

const (
	BuiltinType BuiltinKind = iota
	BuiltinInterface
	BuiltinFunc
	BuiltinValue
)

// BuiltinSymbol describes a language-defined or standard-library symbol.
type BuiltinSymbol struct {
	Name string
	Kind BuiltinKind
}

// UniverseBuiltins returns all built-in types, interfaces, constructors, and
// functions always available in every Elenktis module without import.
func UniverseBuiltins() []BuiltinSymbol {
	return []BuiltinSymbol{
		// Section 2.1 primitive & built-in types
		{Name: "Bool", Kind: BuiltinType},
		{Name: "I8", Kind: BuiltinType},
		{Name: "I16", Kind: BuiltinType},
		{Name: "I32", Kind: BuiltinType},
		{Name: "I64", Kind: BuiltinType},
		{Name: "Int", Kind: BuiltinType},
		{Name: "U8", Kind: BuiltinType},
		{Name: "U16", Kind: BuiltinType},
		{Name: "U32", Kind: BuiltinType},
		{Name: "U64", Kind: BuiltinType},
		{Name: "UInt", Kind: BuiltinType},
		{Name: "F32", Kind: BuiltinType},
		{Name: "F64", Kind: BuiltinType},
		{Name: "String", Kind: BuiltinType},
		{Name: "Char", Kind: BuiltinType},
		{Name: "Bytes", Kind: BuiltinType},
		{Name: "Array", Kind: BuiltinType},
		{Name: "List", Kind: BuiltinType},
		{Name: "Map", Kind: BuiltinType},
		{Name: "Set", Kind: BuiltinType},
		{Name: "OrderedMap", Kind: BuiltinType},
		{Name: "OrderedSet", Kind: BuiltinType},
		{Name: "Option", Kind: BuiltinType},
		{Name: "Result", Kind: BuiltinType},
		{Name: "Duration", Kind: BuiltinType},
		{Name: "Timestamp", Kind: BuiltinType},
		{Name: "UUID", Kind: BuiltinType},
		{Name: "IPAddress", Kind: BuiltinType},
		{Name: "URL", Kind: BuiltinType},
		{Name: "Task", Kind: BuiltinType},
		{Name: "Channel", Kind: BuiltinType},
		{Name: "Mutex", Kind: BuiltinType},
		{Name: "RwLock", Kind: BuiltinType},
		{Name: "Shared", Kind: BuiltinType},
		{Name: "Weak", Kind: BuiltinType},
		{Name: "Error", Kind: BuiltinType},
		{Name: "Arena", Kind: BuiltinType},
		{Name: "TaskGroup", Kind: BuiltinType},

		// Proxy built-in types
		{Name: "HookContext", Kind: BuiltinType},
		{Name: "HookDecision", Kind: BuiltinType},
		{Name: "ValidatedBody", Kind: BuiltinType},

		// Standard interfaces / bounds
		{Name: "Copy", Kind: BuiltinInterface},
		{Name: "Eq", Kind: BuiltinInterface},
		{Name: "Ord", Kind: BuiltinInterface},
		{Name: "Hash", Kind: BuiltinInterface},
		{Name: "Close", Kind: BuiltinInterface},
		{Name: "Display", Kind: BuiltinInterface},
		{Name: "Serializable", Kind: BuiltinInterface},

		// Built-in constructors and core functions
		{Name: "Ok", Kind: BuiltinFunc},
		{Name: "Err", Kind: BuiltinFunc},
		{Name: "Some", Kind: BuiltinFunc},
		{Name: "None", Kind: BuiltinValue},
		{Name: "length", Kind: BuiltinFunc},
		{Name: "spawn", Kind: BuiltinFunc},
		{Name: "yield", Kind: BuiltinFunc},
	}
}

// StdlibModules defines the normative Section 6 standard library modules
// and their public exported symbols.
var StdlibModules = map[string][]BuiltinSymbol{
	"core": {
		{Name: "Option", Kind: BuiltinType},
		{Name: "Result", Kind: BuiltinType},
		{Name: "Error", Kind: BuiltinType},
		{Name: "length", Kind: BuiltinFunc},
	},
	"core.collections": {
		{Name: "Array", Kind: BuiltinType},
		{Name: "List", Kind: BuiltinType},
		{Name: "Map", Kind: BuiltinType},
		{Name: "Set", Kind: BuiltinType},
		{Name: "OrderedMap", Kind: BuiltinType},
		{Name: "OrderedSet", Kind: BuiltinType},
		{Name: "set_new", Kind: BuiltinFunc},
		{Name: "ordered_set_new", Kind: BuiltinFunc},
		{Name: "set_from", Kind: BuiltinFunc},
		{Name: "ordered_set_from", Kind: BuiltinFunc},
		{Name: "map_new", Kind: BuiltinFunc},
		{Name: "ordered_map_new", Kind: BuiltinFunc},
	},
	"core.result": {
		{Name: "Option", Kind: BuiltinType},
		{Name: "Result", Kind: BuiltinType},
		{Name: "Error", Kind: BuiltinType},
		{Name: "Ok", Kind: BuiltinFunc},
		{Name: "Err", Kind: BuiltinFunc},
		{Name: "Some", Kind: BuiltinFunc},
		{Name: "None", Kind: BuiltinValue},
	},
	"core.string": {
		{Name: "len", Kind: BuiltinFunc},
		{Name: "length", Kind: BuiltinFunc},
		{Name: "rune_count", Kind: BuiltinFunc},
		{Name: "validate_utf8", Kind: BuiltinFunc},
		{Name: "format", Kind: BuiltinFunc},
		{Name: "trim", Kind: BuiltinFunc},
		{Name: "contains", Kind: BuiltinFunc},
		{Name: "starts_with", Kind: BuiltinFunc},
		{Name: "ends_with", Kind: BuiltinFunc},
		{Name: "split", Kind: BuiltinFunc},
		{Name: "to_upper", Kind: BuiltinFunc},
		{Name: "to_lower", Kind: BuiltinFunc},
		{Name: "substring", Kind: BuiltinFunc},
		{Name: "chars", Kind: BuiltinFunc},
	},
	"core.bytes": {
		{Name: "Bytes", Kind: BuiltinType},
		{Name: "Buffer", Kind: BuiltinType},
		{Name: "len", Kind: BuiltinFunc},
		{Name: "length", Kind: BuiltinFunc},
		{Name: "to_string", Kind: BuiltinFunc},
		{Name: "slice", Kind: BuiltinFunc},
		{Name: "concat", Kind: BuiltinFunc},
	},
	"core.math": {
		{Name: "min", Kind: BuiltinFunc},
		{Name: "max", Kind: BuiltinFunc},
		{Name: "abs", Kind: BuiltinFunc},
		{Name: "clamp", Kind: BuiltinFunc},
	},
	"core.time": {
		{Name: "Duration", Kind: BuiltinType},
		{Name: "Timestamp", Kind: BuiltinType},
		{Name: "now", Kind: BuiltinFunc},
		{Name: "from_millis", Kind: BuiltinFunc},
		{Name: "from_seconds", Kind: BuiltinFunc},
		{Name: "duration_millis", Kind: BuiltinFunc},
		{Name: "parse_rfc3339", Kind: BuiltinFunc},
	},
	"core.uuid": {
		{Name: "UUID", Kind: BuiltinType},
		{Name: "parse", Kind: BuiltinFunc},
		{Name: "new_v4", Kind: BuiltinFunc},
	},
	"core.encoding": {
		{Name: "json_encode", Kind: BuiltinFunc},
		{Name: "json_decode", Kind: BuiltinFunc},
		{Name: "base64_encode", Kind: BuiltinFunc},
		{Name: "base64_decode", Kind: BuiltinFunc},
		{Name: "hex_encode", Kind: BuiltinFunc},
		{Name: "hex_decode", Kind: BuiltinFunc},
	},
	"core.testing": {
		{Name: "assert", Kind: BuiltinFunc},
		{Name: "assert_eq", Kind: BuiltinFunc},
		{Name: "fail", Kind: BuiltinFunc},
	},
	"core.logging": {
		{Name: "info", Kind: BuiltinFunc},
		{Name: "warn", Kind: BuiltinFunc},
		{Name: "error", Kind: BuiltinFunc},
		{Name: "debug", Kind: BuiltinFunc},
	},
	"core.concurrency": {
		{Name: "Task", Kind: BuiltinType},
		{Name: "TaskGroup", Kind: BuiltinType},
		{Name: "Channel", Kind: BuiltinType},
		{Name: "Mutex", Kind: BuiltinType},
		{Name: "RwLock", Kind: BuiltinType},
		{Name: "Shared", Kind: BuiltinType},
		{Name: "Weak", Kind: BuiltinType},
		{Name: "channel", Kind: BuiltinFunc},
		{Name: "channel_buffered", Kind: BuiltinFunc},
		{Name: "mutex", Kind: BuiltinFunc},
		{Name: "rwlock", Kind: BuiltinFunc},
		{Name: "task_group", Kind: BuiltinFunc},
		{Name: "shared", Kind: BuiltinFunc},
		{Name: "sleep", Kind: BuiltinFunc},
		{Name: "after", Kind: BuiltinFunc},
		{Name: "is_cancelled", Kind: BuiltinFunc},
		{Name: "select_recv", Kind: BuiltinFunc},
		{Name: "select_timeout", Kind: BuiltinFunc},
		{Name: "with_timeout", Kind: BuiltinFunc},
	},
	"system.env": {
		{Name: "get", Kind: BuiltinFunc},
	},
	"system.fs": {
		{Name: "open", Kind: BuiltinFunc},
		{Name: "read_file", Kind: BuiltinFunc},
	},
	"system.process": {
		{Name: "exit", Kind: BuiltinFunc},
	},
	"system.signal": {
		{Name: "notify", Kind: BuiltinFunc},
	},
	"system.metrics": {
		{Name: "counter", Kind: BuiltinFunc},
		{Name: "histogram", Kind: BuiltinFunc},
	},
	"network.http": {
		{Name: "Request", Kind: BuiltinType},
		{Name: "Response", Kind: BuiltinType},
		{Name: "Client", Kind: BuiltinType},
		{Name: "client", Kind: BuiltinFunc},
		{Name: "client_with_tls", Kind: BuiltinFunc},
		{Name: "get", Kind: BuiltinFunc},
		{Name: "post", Kind: BuiltinFunc},
	},
	"network.tcp": {
		{Name: "Listener", Kind: BuiltinType},
		{Name: "Conn", Kind: BuiltinType},
		{Name: "listen", Kind: BuiltinFunc},
		{Name: "connect", Kind: BuiltinFunc},
	},
	"network.tls": {
		{Name: "Config", Kind: BuiltinType},
		{Name: "config", Kind: BuiltinFunc},
	},
	"network.dns": {
		{Name: "lookup", Kind: BuiltinFunc},
		{Name: "is_private", Kind: BuiltinFunc},
	},
	"network.url": {
		{Name: "URL", Kind: BuiltinType},
		{Name: "parse", Kind: BuiltinFunc},
	},
	"network.websocket": {
		{Name: "Conn", Kind: BuiltinType},
		{Name: "connect", Kind: BuiltinFunc},
		{Name: "connect_tls", Kind: BuiltinFunc},
	},
	"security.hash": {
		{Name: "sha512", Kind: BuiltinFunc},
		{Name: "sha3_256", Kind: BuiltinFunc},
		{Name: "sha3_512", Kind: BuiltinFunc},
		{Name: "hmac_sha512", Kind: BuiltinFunc},
	},
	"security.signature": {
		{Name: "verify", Kind: BuiltinFunc},
		{Name: "mldsa65_verify", Kind: BuiltinFunc},
		{Name: "mldsa87_verify", Kind: BuiltinFunc},
	},
	"security.kem": {
		{Name: "mlkem768_encapsulate", Kind: BuiltinFunc},
	},
	"security.random": {
		{Name: "bytes", Kind: BuiltinFunc},
	},
	"security.key": {
		{Name: "KeyHandle", Kind: BuiltinType},
	},
	"security.auth": {
		{Name: "Identity", Kind: BuiltinType},
		{Name: "User", Kind: BuiltinType},
	},
	"security.policy": {
		{Name: "Decision", Kind: BuiltinType},
	},
	"security.message": {
		{Name: "constant_time_equal", Kind: BuiltinFunc},
	},
	"proxy": {
		{Name: "HookContext", Kind: BuiltinType},
		{Name: "HookDecision", Kind: BuiltinType},
		{Name: "ValidatedBody", Kind: BuiltinType},
		{Name: "allow", Kind: BuiltinFunc},
		{Name: "deny", Kind: BuiltinFunc},
	},
}

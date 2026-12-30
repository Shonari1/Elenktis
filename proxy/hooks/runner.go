package hooks

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/validation"
	"elenktis/runtime/errors"
	"elenktis/stdlib/core"
	"elenktis/vm/capabilities"
	"elenktis/vm/engine"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

const maxHookFuelCeiling uint64 = 200_000

// Runner executes compiled proxy lifecycle hooks in isolated, capability-restricted,
// quota-bounded VM sandboxes with default-deny fail-closed semantics.
type Runner struct {
	prog   *engine.LoadedProgram
	cfg    engine.Config
	quotas limits.Quotas
	opts   Options
}

// NewRunner verifies the .elrp artifact against HookSandboxPolicy and prepares a sandboxed hook runner.
func NewRunner(bundle *artifacts.VerifiedBundle, spec blueprint.ProxySpec, opts ...Options) (*Runner, error) {
	if bundle == nil || len(bundle.RawBytes) == 0 {
		return nil, fmt.Errorf("verified .elrp raw bytes required to run proxy hooks")
	}
	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}
	for stage, failOpen := range opt.NonSecurityStages {
		if failOpen && IsSecurityCriticalStage(stage) {
			return nil, fmt.Errorf("security-critical hook stage %q cannot be configured as fail-open", stage)
		}
	}

	cfg := engine.HookSandboxConfig()
	if opt.LogWriter != nil {
		cfg.LogWriter = opt.LogWriter
		if cfg.LogSink != nil {
			cfg.LogSink.Writer = opt.LogWriter
		}
	}
	// Strictly enforce default-deny HookSandboxPolicy regardless of caller overrides.
	cfg.Policy = capabilities.HookSandboxPolicy()
	quotas := clampHookQuotas(spec.Limits, opt)
	cfg.Quotas = quotas

	prog, err := engine.LoadArtifact(bundle.RawBytes, cfg)
	if err != nil {
		return nil, fmt.Errorf("hook sandbox verification failed: %w", err)
	}
	if err := verifyCompiledHookBindings(prog, spec.Hooks); err != nil {
		return nil, err
	}
	return &Runner{
		prog:   prog,
		cfg:    cfg,
		quotas: quotas,
		opts:   opt,
	}, nil
}

func verifyCompiledHookBindings(prog *engine.LoadedProgram, hooks []blueprint.HookBinding) error {
	for _, h := range hooks {
		if err := prog.VerifyHookSignature(h.FuncID, h.Stage, h.ExpectsBody); err != nil {
			return err
		}
	}
	return nil
}

func clampHookQuotas(lim blueprint.LimitsSpec, opt Options) limits.Quotas {
	q := limits.HookSandboxQuotas()
	if lim.MaxHookFuel > 0 {
		fuel := uint64(lim.MaxHookFuel)
		if fuel > maxHookFuelCeiling {
			fuel = maxHookFuelCeiling
		}
		q.MaxFuel = fuel
	}
	if lim.MaxHookMemoryBytes > 0 && lim.MaxHookMemoryBytes < q.MaxHeapBytes {
		q.MaxHeapBytes = lim.MaxHookMemoryBytes
	}
	if lim.MaxTasksPerRequest > 0 && int(lim.MaxTasksPerRequest) < q.MaxTasks {
		q.MaxTasks = int(lim.MaxTasksPerRequest)
	}
	if lim.RequestTimeoutNs > 0 {
		reqDur := time.Duration(lim.RequestTimeoutNs)
		if reqDur < q.Deadline {
			q.Deadline = reqDur
		}
	}
	if opt.Deadline > 0 && opt.Deadline < q.Deadline {
		q.Deadline = opt.Deadline
	}
	return q
}

// RunHook executes one bound hook function inside a fresh ephemeral VM instance with panic isolation.
func (r *Runner) RunHook(ctx context.Context, stage string, hook blueprint.HookBinding, in Input) (err error) {
	if r == nil || r.prog == nil {
		return r.handleFailure(stage, errors.New(errors.CodeForbidden, http.StatusForbidden, "hook runner unavailable"))
	}
	started := time.Now()
	defer func() {
		if rec := recover(); rec != nil {
			err = r.handleFailure(stage, errors.New(errors.CodeVMTrap, http.StatusForbidden,
				fmt.Sprintf("hook %q trapped safely: %s", stage, core.RedactString(fmt.Sprintf("%v", rec)))))
		}
	}()

	runCfg := r.cfg
	runCfg.Quotas = r.quotas
	runCfg.Policy = capabilities.HookSandboxPolicy()
	if runCfg.Quotas.Deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, runCfg.Quotas.Deadline)
		defer cancel()
	}

	vm, err := engine.New(r.prog, runCfg)
	if err != nil {
		return r.handleFailure(stage, err)
	}
	defer func() {
		if r.opts.OnStats != nil {
			_, heapBytes := vm.Heap().Snapshot()
			activeTasks, queueDepth := vm.Scheduler().PoolStats()
			r.opts.OnStats(ExecutionStats{
				Stage:       stage,
				FuelUsed:    vm.Meter().FuelUsed(),
				HeapBytes:   heapBytes,
				ActiveTasks: activeTasks,
				QueueDepth:  queueDepth,
				Duration:    time.Since(started),
				Failed:      err != nil,
			})
		}
		_ = vm.Close()
	}()

	args := []memory.Value{buildHookContextValue(stage, in)}
	if hook.ExpectsBody {
		args = append(args, buildValidatedBodyValue(in.Validated))
	}

	res, err := vm.CallFuncID(ctx, hook.FuncID, args...)
	if err != nil {
		return r.handleFailure(stage, err)
	}
	return r.interpretDecision(stage, res)
}

func (r *Runner) interpretDecision(stage string, val memory.Value) error {
	if val.Kind == memory.ValResult {
		if !val.IsOk {
			msg := "request rejected by hook"
			if val.Inner != nil {
				msg = core.RedactString(memory.Format(*val.Inner))
			}
			return r.handleFailure(stage, errors.New(errors.CodeForbidden, http.StatusForbidden, msg))
		}
		if val.Inner == nil {
			return r.handleFailure(stage, errors.New(errors.CodeForbidden, http.StatusForbidden, "hook returned empty decision"))
		}
		val = *val.Inner
	}

	if val.Kind != memory.ValProxyObj || val.Struct == nil || val.Struct.TypeName != "HookDecision" {
		return r.handleFailure(stage, errors.New(errors.CodeForbidden, http.StatusForbidden, "hook returned invalid decision value"))
	}
	allowedVal, ok := val.Struct.Fields["allowed"]
	if !ok || allowedVal.Kind != memory.ValBool {
		return r.handleFailure(stage, errors.New(errors.CodeForbidden, http.StatusForbidden, "hook decision missing boolean 'allowed' field"))
	}
	if allowedVal.Bool {
		return nil
	}

	status := http.StatusForbidden
	if codeVal, exists := val.Struct.Fields["code"]; exists {
		rawCode := memory.Format(codeVal)
		if n, err := strconv.Atoi(rawCode); err == nil && n >= 400 && n <= 599 {
			status = n
		}
	}
	msg := "request rejected by policy hook"
	if msgVal, exists := val.Struct.Fields["message"]; exists {
		if formatted := core.RedactString(memory.Format(msgVal)); formatted != "" {
			msg = formatted
		}
	}
	return errors.New(errors.CodeHookRejected, status, msg)
}

func (r *Runner) handleFailure(stage string, err error) error {
	if err == nil {
		return nil
	}
	if r != nil && !IsSecurityCriticalStage(stage) && r.opts.NonSecurityStages[stage] {
		return nil
	}
	var rtErr *errors.RuntimeError
	if stderrors.As(err, &rtErr) && rtErr != nil {
		status := rtErr.HTTPStatus
		if status < 400 {
			status = http.StatusForbidden
		}
		return errors.New(rtErr.Code, status, core.RedactString(rtErr.SafeMessage))
	}
	return errors.New(errors.CodeHookRejected, http.StatusForbidden, core.RedactString(err.Error()))
}

func buildHookContextValue(stage string, in Input) memory.Value {
	routeID := ""
	method := in.Method
	path := in.Path
	if in.Route != nil {
		routeID = in.Route.Request.ID
		if method == "" {
			method = in.Route.Request.Method
		}
		if path == "" {
			path = in.Route.Request.CanonicalPath
		}
	}

	subjID, tenant, role := "", "", ""
	authenticated := false
	var roles []memory.Value
	var scopes []memory.Value
	if in.Identity != nil {
		subjID = in.Identity.Subject
		if subjID == "" {
			subjID = in.Identity.ID
		}
		tenant = in.Identity.Tenant
		role = in.Identity.Role
		authenticated = in.Identity.Authenticated
		if role != "" {
			roles = append(roles, memory.StringVal(role))
		}
		if rawRoles, ok := in.Identity.Claims["roles"].([]any); ok {
			for _, rv := range rawRoles {
				if s, ok := rv.(string); ok && s != "" && s != role {
					roles = append(roles, memory.StringVal(s))
				}
			}
		}
		for _, sc := range in.Identity.Scopes {
			scopes = append(scopes, memory.StringVal(sc))
		}
	}

	hdrs := SanitizeHeaders(in.Headers)
	if hdrs == nil {
		hdrs = make(map[string]string)
	}
	if stage == StageAfterResponse && in.Response != nil {
		for k, v := range SanitizeHeaders(in.Response.Headers) {
			hdrs[k] = v
		}
	}
	hdrEntries := make([]memory.MapEntry, 0, len(hdrs))
	hdrKeys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		hdrKeys = append(hdrKeys, k)
	}
	sort.Strings(hdrKeys)
	for _, k := range hdrKeys {
		hdrEntries = append(hdrEntries, memory.MapEntry{
			Key:   memory.StringVal(k),
			Value: memory.StringVal(hdrs[k]),
		})
	}

	qryKeys := make([]string, 0, len(in.Query))
	for k := range in.Query {
		qryKeys = append(qryKeys, k)
	}
	sort.Strings(qryKeys)
	qryEntries := make([]memory.MapEntry, 0, len(qryKeys))
	for _, k := range qryKeys {
		if vals := in.Query[k]; len(vals) > 0 {
			qryEntries = append(qryEntries, memory.MapEntry{
				Key:   memory.StringVal(k),
				Value: memory.StringVal(vals[0]),
			})
		}
	}

	var status int64
	if in.Response != nil {
		status = int64(in.Response.StatusCode)
	}

	return memory.ProxyObjVal("HookContext", map[string]memory.Value{
		"request_id":    memory.StringVal(in.RequestID),
		"stage":         memory.StringVal(stage),
		"route_id":      memory.StringVal(routeID),
		"method":        memory.StringVal(method),
		"path":          memory.StringVal(path),
		"subject_id":    memory.StringVal(subjID),
		"tenant":        memory.StringVal(tenant),
		"role":          memory.StringVal(role),
		"authenticated": memory.BoolVal(authenticated),
		"status":        memory.IntVal(status),
		"$roles":        memory.ListVal(roles),
		"$scopes":       memory.ListVal(scopes),
		"$headers":      memory.MapVal(hdrEntries),
		"$query":        memory.MapVal(qryEntries),
	})
}

func buildValidatedBodyValue(v *validation.ValidatedPayload) memory.Value {
	if v == nil || len(v.Body) == 0 {
		return memory.ProxyObjVal("ValidatedBody", map[string]memory.Value{})
	}
	fields := make(map[string]memory.Value, len(v.Body))
	for k, val := range v.Body {
		fields[k] = goToProxyValue(val)
	}
	return memory.ProxyObjVal("ValidatedBody", fields)
}

const maxProxyValueDepth = 64

func goToProxyValue(v any) memory.Value {
	return goToProxyValueDepth(v, 0)
}

func goToProxyValueDepth(v any, depth int) memory.Value {
	if depth > maxProxyValueDepth {
		return memory.NullVal()
	}
	switch x := v.(type) {
	case nil:
		return memory.NullVal()
	case bool:
		return memory.BoolVal(x)
	case int:
		return memory.IntVal(int64(x))
	case int64:
		return memory.IntVal(x)
	case float64:
		return memory.FloatVal(x)
	case string:
		return memory.StringVal(x)
	case []any:
		items := make([]memory.Value, len(x))
		for i, el := range x {
			items[i] = goToProxyValueDepth(el, depth+1)
		}
		return memory.ListVal(items)
	case map[string]any:
		fields := make(map[string]memory.Value, len(x))
		for k, mv := range x {
			fields[k] = goToProxyValueDepth(mv, depth+1)
		}
		return memory.ProxyObjVal("ValidatedBody", fields)
	default:
		return memory.StringVal(fmt.Sprintf("%v", x))
	}
}

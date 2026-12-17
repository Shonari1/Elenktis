import { evalPredicate } from "./predicate.ts";
import {
  FrontmanError,
  PUBLIC_MANIFEST_SCHEMA_VERSION,
  type FieldSpec,
  type PublicManifest,
  type PublicRoute,
  type RouteCallInput,
  type ValidationIssue,
} from "./types.ts";

export { evalPredicate };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FORBIDDEN_MANIFEST_KEYS = new Set(["backends", "listen", "use_backend", "hooks", "forward_to", "authorize"]);

export function assertPublicManifest(raw: unknown): PublicManifest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new FrontmanError("ELEN_FRONTMAN_MANIFEST_INVALID", "public manifest must be an object", 400);
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_MANIFEST_KEYS.has(key)) {
      throw new FrontmanError(
        "ELEN_FRONTMAN_MANIFEST_UNSAFE",
        `refusing internal manifest containing private key ${JSON.stringify(key)}`,
        400,
      );
    }
  }
  if (obj.schema_version !== PUBLIC_MANIFEST_SCHEMA_VERSION) {
    throw new FrontmanError(
      "ELEN_FRONTMAN_MANIFEST_INVALID",
      `unsupported public manifest schema_version ${String(obj.schema_version)}`,
      400,
    );
  }
  if (!Array.isArray(obj.routes)) {
    throw new FrontmanError("ELEN_FRONTMAN_MANIFEST_INVALID", "public manifest routes must be an array", 400);
  }
  return raw as PublicManifest;
}

export function buildCanonicalTarget(
  route: PublicRoute,
  input: RouteCallInput,
  issues: ValidationIssue[],
): { pathname: string; search: string; targetUri: string } {
  const params = input.params ?? {};
  let pathname = "";
  if (route.segments && route.segments.length > 0) {
    const parts: string[] = [];
    for (const seg of route.segments) {
      if (seg.kind === "literal") {
        parts.push(seg.value);
      } else {
        const val = params[seg.value];
        if (val === undefined || val === null || String(val) === "") {
          issues.push({ location: "params", field: seg.value, message: `missing required path parameter ${seg.value}` });
          parts.push("missing");
        } else {
          parts.push(encodeURIComponent(String(val)));
        }
      }
    }
    pathname = "/" + parts.join("/");
  } else {
    pathname = route.canonical_path || route.path;
    pathname = pathname.replace(/\{([A-Za-z0-9_]+)\}/g, (_, key: string) => {
      const val = params[key];
      if (val === undefined || val === null || String(val) === "") {
        issues.push({ location: "params", field: key, message: `missing required path parameter ${key}` });
        return "missing";
      }
      return encodeURIComponent(String(val));
    });
  }

  const sp = new URLSearchParams();
  if (input.query) {
    const keys = Object.keys(input.query).sort();
    for (const k of keys) {
      const v = input.query[k];
      if (v !== undefined) {
        sp.append(k, String(v));
      }
    }
  }
  const search = sp.toString();
  const targetUri = search ? `${pathname}?${search}` : pathname;
  return { pathname, search, targetUri };
}

export function validateRouteInput(route: PublicRoute, input: RouteCallInput): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const headerSpecs = route.headers ?? [];
  const headersIn = normalizeHeaderLookup(input.headers ?? {});
  for (const spec of headerSpecs) {
    const raw = headersIn[spec.name.toLowerCase()];
    if (raw === undefined) {
      if (spec.required) {
        issues.push({ location: "headers", field: spec.name, message: `missing required header ${spec.name}` });
      }
      continue;
    }
    checkFieldType("headers", spec, raw, issues);
  }

  const querySpecs = route.query ?? [];
  const queryIn = input.query ?? {};
  validateObjectFields("query", queryIn, querySpecs, route.unknown_fields, issues);

  const bodySpecs = route.body ?? [];
  if (bodySpecs.length === 0) {
    if (input.body !== undefined && route.unknown_fields !== "ignore") {
      issues.push({
        location: "body",
        field: "$",
        message: "unexpected request body: route does not declare a body schema",
      });
    }
  } else {
    if (!input.body || typeof input.body !== "object" || Array.isArray(input.body)) {
      issues.push({ location: "body", field: "$", message: "request body must be a JSON object" });
    } else {
      validateObjectFields("body", input.body, bodySpecs, route.unknown_fields, issues);
    }
  }
  return issues;
}

function normalizeHeaderLookup(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

function validateObjectFields(
  location: "query" | "body",
  obj: Record<string, unknown>,
  specs: FieldSpec[],
  unknownPolicy: string,
  issues: ValidationIssue[],
): void {
  const allowed = new Set(specs.map((s) => s.name));
  if (unknownPolicy === "reject") {
    for (const k of Object.keys(obj)) {
      if (!allowed.has(k) && obj[k] !== undefined) {
        issues.push({ location, field: k, message: `unknown field ${JSON.stringify(k)} rejected by policy` });
      }
    }
  }
  for (const f of specs) {
    const val = obj[f.name];
    if (val === undefined) {
      if (f.required) {
        issues.push({ location, field: f.name, message: `missing required field ${f.name}` });
      }
      continue;
    }
    if (val === null) {
      if (f.required || !isOptionalType(f.type)) {
        issues.push({ location, field: f.name, message: `unexpected null for non-optional field ${f.name}` });
      }
      continue;
    }
    if (checkFieldType(location, f, val, issues) && f.constraint?.ast) {
      try {
        const res = evalPredicate(f.constraint.ast, obj);
        if (res !== true) {
          issues.push({
            location,
            field: f.name,
            message: `field ${f.name} failed constraint (${f.constraint.expr})`,
          });
        }
      } catch (err) {
        issues.push({
          location,
          field: f.name,
          message: `field ${f.name} constraint error: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  }
}

function isOptionalType(typ: string): boolean {
  return typ.endsWith("?") || (typ.startsWith("Option<") && typ.endsWith(">"));
}

function unwrapOptionalType(typ: string): string {
  if (typ.endsWith("?")) {
    return typ.slice(0, -1);
  }
  if (typ.startsWith("Option<") && typ.endsWith(">")) {
    return typ.slice("Option<".length, -1);
  }
  return typ;
}

const INT_RANGES: Record<string, readonly [number, number]> = {
  I8: [-128, 127],
  I16: [-32768, 32767],
  I32: [-2147483648, 2147483647],
  I64: [Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER],
  Int: [Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER],
  U8: [0, 255],
  U16: [0, 65535],
  U32: [0, 4294967295],
  U64: [0, Number.MAX_SAFE_INTEGER],
  UInt: [0, Number.MAX_SAFE_INTEGER],
};

function checkFieldType(
  location: "headers" | "query" | "body",
  spec: FieldSpec,
  val: unknown,
  issues: ValidationIssue[],
): boolean {
  if (val === null) {
    if (isOptionalType(spec.type)) return true;
    issues.push({ location, field: spec.name, message: `unexpected null for non-optional ${spec.type}` });
    return false;
  }
  const typ = unwrapOptionalType(spec.type);
  const addErr = (msg: string) => {
    issues.push({ location, field: spec.name, message: msg });
    return false;
  };

  if (typ.startsWith("[") && typ.endsWith("]")) {
    if (!Array.isArray(val)) return addErr(`expected array ${typ}`);
    const elemType = typ.slice(1, -1);
    for (let i = 0; i < val.length; i++) {
      if (!checkFieldType(location, { name: `${spec.name}[${i}]`, type: elemType, required: true }, val[i], issues)) {
        return false;
      }
    }
    return true;
  }
  if ((typ.startsWith("Array<") || typ.startsWith("List<")) && typ.endsWith(">")) {
    const inner = typ.slice(typ.indexOf("<") + 1, -1);
    return checkFieldType(location, { ...spec, type: `[${inner}]` }, val, issues);
  }
  if ((typ.startsWith("Map<") || typ.startsWith("OrderedMap<")) && typ.endsWith(">")) {
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      return addErr(`expected object for ${typ}`);
    }
    const inner = typ.slice(typ.indexOf("<") + 1, -1);
    const commaIdx = splitTopLevelComma(inner);
    if (commaIdx < 0) return addErr(`invalid map schema type ${typ}`);
    const valType = inner.slice(commaIdx + 1).trim();
    for (const [k, mv] of Object.entries(val as Record<string, unknown>)) {
      if (!checkFieldType(location, { name: `${spec.name}[${k}]`, type: valType, required: true }, mv, issues)) {
        return false;
      }
    }
    return true;
  }

  switch (typ) {
    case "Bool":
      return typeof val === "boolean" || addErr("expected Bool");
    case "Int":
    case "I8":
    case "I16":
    case "I32":
    case "I64":
    case "UInt":
    case "U8":
    case "U16":
    case "U32":
    case "U64": {
      if (typeof val !== "number" || !Number.isInteger(val)) {
        return addErr(`expected integer ${typ}`);
      }
      const [min, max] = INT_RANGES[typ];
      if (val < min || val > max) {
        return addErr(`value ${val} out of range for ${typ}`);
      }
      return true;
    }
    case "F32":
    case "F64":
      if (typeof val !== "number" || !Number.isFinite(val)) {
        return addErr(`expected finite number ${typ}`);
      }
      if (typ === "F32" && !Number.isFinite(Math.fround(val))) {
        return addErr("value out of range for F32");
      }
      return true;
    case "String":
      return typeof val === "string" || addErr("expected String");
    case "Bytes":
      return (typeof val === "string" && /^[A-Za-z0-9+/_-]*={0,2}$/.test(val)) || addErr("expected base64 Bytes string");
    case "Duration":
      return (
        (typeof val === "string" && /^\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h)$/.test(val)) ||
        (typeof val === "number" && Number.isInteger(val) && val >= 0) ||
        addErr("expected Duration")
      );
    case "UUID":
      return (typeof val === "string" && UUID_RE.test(val)) || addErr("expected canonical UUID");
    case "URL":
      if (typeof val !== "string") return addErr("expected URL string");
      try {
        const u = new URL(val);
        return (u.protocol === "http:" || u.protocol === "https:") || addErr("expected http/https URL");
      } catch {
        return addErr("invalid URL");
      }
    case "IPAddress":
      return (typeof val === "string" && /^([0-9a-fA-F:.]+)$/.test(val)) || addErr("expected IPAddress");
    case "Timestamp":
      return (typeof val === "string" && !Number.isNaN(Date.parse(val))) || addErr("expected RFC3339 Timestamp");
    default:
      return addErr(`unsupported schema type ${typ}`);
  }
}

function splitTopLevelComma(s: string): number {
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "<" || ch === "[") depth++;
    else if ((ch === ">" || ch === "]") && depth > 0) depth--;
    else if (ch === "," && depth === 0) return i;
  }
  return -1;
}

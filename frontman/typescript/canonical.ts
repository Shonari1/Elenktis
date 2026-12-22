import { FrontmanError, type ValidationIssue } from "./types.ts";

const HEADER_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const UNSAFE_HEADER_VAL_RE = /[\r\n\0]/;

export function compareCodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Serializes a value into deterministic canonical JSON:
 * - Object keys are recursively sorted by UTF-16 code unit order.
 * - Object entries with value `undefined` are omitted.
 * - `-0` is normalized to `0`.
 * - Non-finite numbers (`NaN`, `Infinity`, `-Infinity`), `bigint`, functions,
 *   symbols, and circular references are rejected loudly.
 */
export function canonicalJSONStringify(value: unknown): string {
  const seen = new WeakSet<object>();
  return encodeValue(value, seen, "$");
}

function encodeValue(value: unknown, seen: WeakSet<object>, path: string): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new FrontmanError(
          "ELEN_FRONTMAN_VALIDATION_FAILED",
          `non-finite number at ${path} cannot be canonically serialized`,
          422,
          "",
          [{ location: "body", field: path, message: "expected finite JSON number" }],
        );
      }
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (value instanceof Date) {
        if (Number.isNaN(value.getTime())) {
          throw new FrontmanError(
            "ELEN_FRONTMAN_VALIDATION_FAILED",
            `invalid Date at ${path}`,
            422,
            "",
            [{ location: "body", field: path, message: "invalid Date value" }],
          );
        }
        return JSON.stringify(value.toISOString());
      }
      const obj = value as object;
      if (seen.has(obj)) {
        throw new FrontmanError(
          "ELEN_FRONTMAN_VALIDATION_FAILED",
          `circular reference at ${path} cannot be canonically serialized`,
          422,
          "",
          [{ location: "body", field: path, message: "circular reference rejected" }],
        );
      }
      if (typeof (obj as { toJSON?: unknown }).toJSON === "function") {
        const jsonVal = (obj as { toJSON: () => unknown }).toJSON();
        if (jsonVal !== obj) {
          return encodeValue(jsonVal, seen, path);
        }
      }
      seen.add(obj);
      try {
        if (Array.isArray(obj)) {
          const items: string[] = new Array(obj.length);
          for (let i = 0; i < obj.length; i++) {
            const elem = obj[i];
            if (elem === undefined || typeof elem === "function" || typeof elem === "symbol") {
              items[i] = "null";
            } else {
              items[i] = encodeValue(elem, seen, `${path}[${i}]`);
            }
          }
          return `[${items.join(",")}]`;
        }
        const proto = Object.getPrototypeOf(obj);
        if (proto !== Object.prototype && proto !== null) {
          throw new FrontmanError(
            "ELEN_FRONTMAN_VALIDATION_FAILED",
            `unsupported non-plain object at ${path}`,
            422,
            "",
            [{ location: "body", field: path, message: "expected plain JSON object" }],
          );
        }
        const rec = obj as Record<string, unknown>;
        const keys = Object.keys(rec).sort(compareCodeUnits);
        const parts: string[] = [];
        for (const k of keys) {
          const v = rec[k];
          if (v === undefined) continue;
          if (typeof v === "function" || typeof v === "symbol") {
            throw new FrontmanError(
              "ELEN_FRONTMAN_VALIDATION_FAILED",
              `unsupported ${typeof v} value at ${path}.${k}`,
              422,
              "",
              [{ location: "body", field: `${path}.${k}`, message: `unsupported ${typeof v} in JSON body` }],
            );
          }
          parts.push(`${JSON.stringify(k)}:${encodeValue(v, seen, `${path}.${k}`)}`);
        }
        return `{${parts.join(",")}}`;
      } finally {
        seen.delete(obj);
      }
    }
    default:
      throw new FrontmanError(
        "ELEN_FRONTMAN_VALIDATION_FAILED",
        `unsupported ${typeof value} value at ${path} cannot be canonically serialized`,
        422,
        "",
        [{ location: "body", field: path, message: `unsupported ${typeof value} in JSON body` }],
      );
  }
}

export function collectHeaderIssues(headers: Record<string, string>, issues: ValidationIssue[]): Record<string, string> {
  const lowerMap: Record<string, string> = {};
  const seenName = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    if (!HEADER_TOKEN_RE.test(k)) {
      issues.push({ location: "headers", field: k, message: `invalid header name ${JSON.stringify(k)}` });
      continue;
    }
    if (typeof v !== "string" || UNSAFE_HEADER_VAL_RE.test(v)) {
      issues.push({ location: "headers", field: k, message: `header ${JSON.stringify(k)} contains invalid control characters` });
      continue;
    }
    const lower = k.toLowerCase();
    const prev = seenName.get(lower);
    if (prev !== undefined) {
      issues.push({
        location: "headers",
        field: k,
        message: `duplicate header ${JSON.stringify(k)} conflicts with ${JSON.stringify(prev)}`,
      });
      continue;
    }
    seenName.set(lower, k);
    lowerMap[lower] = v;
  }
  return lowerMap;
}

/**
 * Normalizes a header name to RFC-style Title-Case (e.g. "x-custom-id" -> "X-Custom-Id")
 * while keeping known canonical protocol headers exact.
 */
export function canonicalHeaderName(name: string): string {
  return name
    .toLowerCase()
    .split("-")
    .map((part) => (part.length > 0 ? part.charAt(0).toUpperCase() + part.slice(1) : part))
    .join("-");
}

/**
 * Validates header names/values, rejects case-insensitive duplicates,
 * canonicalizes header casing, and returns a new object with keys in sorted order.
 */
export function canonicalizeAndSortHeaders(
  headers: Record<string, string>,
  skipEmpty = false,
): Record<string, string> {
  const issues: ValidationIssue[] = [];
  const lowerMap = collectHeaderIssues(headers, issues);
  if (issues.length > 0) {
    throw new FrontmanError(
      "ELEN_FRONTMAN_VALIDATION_FAILED",
      issues[0].message,
      422,
      "",
      issues,
    );
  }
  const canonicalEntries: Array<[string, string]> = [];
  for (const [lower, v] of Object.entries(lowerMap)) {
    if (skipEmpty && v === "") continue;
    canonicalEntries.push([canonicalHeaderName(lower), v]);
  }
  canonicalEntries.sort((a, b) => compareCodeUnits(a[0], b[0]));
  const out: Record<string, string> = {};
  for (const [k, v] of canonicalEntries) {
    out[k] = v;
  }
  return out;
}

export function sortHeaders(headers: Record<string, string>): Record<string, string> {
  const keys = Object.keys(headers).sort(compareCodeUnits);
  const out: Record<string, string> = {};
  for (const k of keys) {
    out[k] = headers[k];
  }
  return out;
}

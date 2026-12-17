import { signRfc9421Request } from "./rfc9421.ts";
import {
  FrontmanError,
  type FrontmanClientConfig,
  type FrontmanResponse,
  type PublicManifest,
  type PublicRoute,
  type RequestOptions,
  type RouteCallInput,
  type ValidationIssue,
} from "./types.ts";
import {
  assertPublicManifest,
  buildCanonicalTarget,
  validateRouteInput,
} from "./validator.ts";

export type RouteInvoker<TRes = unknown> = (
  input?: RouteCallInput,
  options?: RequestOptions,
) => Promise<FrontmanResponse<TRes>>;

export class FrontmanClient {
  readonly manifest: PublicManifest;
  readonly baseUrl: string;
  readonly routes: Record<string, RouteInvoker<unknown>>;
  private readonly routesById = new Map<string, PublicRoute>();
  private readonly routesByName = new Map<string, PublicRoute>();
  private readonly config: FrontmanClientConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultTimeoutMs: number;

  constructor(config: FrontmanClientConfig) {
    this.manifest = assertPublicManifest(config.manifest);
    this.baseUrl = config.baseUrl.replace(/\/+$/g, "");
    this.config = config;
    this.fetchImpl = config.fetch ?? globalThis.fetch;
    if (!this.fetchImpl) {
      throw new FrontmanError("ELEN_FRONTMAN_FETCH_UNAVAILABLE", "fetch implementation is required", 500);
    }
    this.defaultTimeoutMs = config.defaultTimeoutMs ?? 10_000;

    const routeMap: Record<string, RouteInvoker<unknown>> = {};
    for (const r of this.manifest.routes) {
      this.routesById.set(r.id, r);
      this.routesByName.set(r.name, r);
      routeMap[r.name] = (input, options) => this.callRoute(r.id, input, options);
    }
    this.routes = Object.freeze(routeMap);
  }

  getRoute(idOrName: string): PublicRoute {
    const r = this.routesById.get(idOrName) ?? this.routesByName.get(idOrName);
    if (!r) {
      throw new FrontmanError(
        "ELEN_FRONTMAN_ROUTE_NOT_FOUND",
        `unknown route ${JSON.stringify(idOrName)} in public manifest`,
        404,
      );
    }
    return r;
  }

  async callRoute<TRes = unknown>(
    routeIdOrName: string,
    input: RouteCallInput = {},
    options: RequestOptions = {},
  ): Promise<FrontmanResponse<TRes>> {
    const route = this.getRoute(routeIdOrName);
    const issues: ValidationIssue[] = validateRouteInput(route, input);
    const target = buildCanonicalTarget(route, input, issues);
    if (issues.length > 0) {
      throw new FrontmanError(
        "ELEN_FRONTMAN_VALIDATION_FAILED",
        `client pre-flight validation failed for ${route.id}: ${issues[0].message}`,
        422,
        "",
        issues,
      );
    }

    const headers: Record<string, string> = {};
    if (input.headers) {
      for (const [k, v] of Object.entries(input.headers)) {
        if (v !== undefined) headers[k] = v;
      }
    }

    if (route.authentication !== "none") {
      const token = await this.config.getAuthToken?.();
      if (!token) {
        throw new FrontmanError(
          "ELEN_FRONTMAN_AUTH_MISSING",
          `route ${route.id} requires ${route.authentication} authentication token`,
          401,
        );
      }
      if (!hasHeaderCaseInsensitive(headers, "authorization")) {
        headers["Authorization"] = `Bearer ${token}`;
      }
    }

    let bodyBytes: Uint8Array | undefined;
    const hasBodyFields = (route.body?.length ?? 0) > 0;
    if (input.body !== undefined || hasBodyFields) {
      const jsonStr = JSON.stringify(input.body ?? {});
      bodyBytes = new TextEncoder().encode(jsonStr);
      if (!hasHeaderCaseInsensitive(headers, "content-type")) {
        headers["Content-Type"] = route.content_type || "application/json";
      }
    }

    const url = `${this.baseUrl}${target.targetUri}`;
    let finalHeaders: Readonly<Record<string, string>> = headers;
    let finalBody: Uint8Array | undefined = bodyBytes;

    const needsSig = route.signature === "required";
    if (needsSig && !this.config.signer) {
      throw new FrontmanError(
        "ELEN_FRONTMAN_SIGNER_MISSING",
        `route ${route.id} requires RFC 9421 request signature`,
        401,
      );
    }

    if (this.config.signer && (needsSig || route.signature !== "disabled")) {
      const signed = await signRfc9421Request({
        method: route.method,
        url,
        routeId: route.id,
        contentType: route.content_type || "application/json",
        headers,
        bodyBytes,
        ttlSeconds: options.ttlSeconds ?? 30,
        signer: this.config.signer,
      });
      finalHeaders = signed.headers;
      finalBody = signed.bodyBytes;
    } else {
      headers["X-Elenktis-Request-Id"] = route.id;
      finalHeaders = Object.freeze({ ...headers });
    }

    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    if (options.signal?.aborted) {
      throw new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted by caller", 499);
    }
    const { signal, cleanup } = buildRequestAbortSignal(options.signal, timeoutMs);
    try {
      if (signal.aborted) {
        throw new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted", 499);
      }
      const bodyInit = finalBody ? new Uint8Array(finalBody) : undefined;
      const resp = await this.fetchImpl(url, {
        method: route.method,
        headers: { ...finalHeaders },
        body: bodyInit,
        signal,
      });
      return await parseResponse<TRes>(resp);
    } catch (err) {
      if (err instanceof FrontmanError) throw err;
      throw new FrontmanError(
        "ELEN_FRONTMAN_NETWORK_ERROR",
        err instanceof Error ? err.message : "request failed",
        0,
      );
    } finally {
      cleanup();
    }
  }
}

export function createFrontman(config: FrontmanClientConfig): FrontmanClient {
  return new FrontmanClient(config);
}

async function parseResponse<TRes>(resp: Response): Promise<FrontmanResponse<TRes>> {
  const reqId = resp.headers.get("X-Elenktis-Request-Id") ?? "";
  const ct = resp.headers.get("Content-Type") ?? "";
  let parsed: unknown = null;
  if (ct.includes("application/json")) {
    const rawText = await resp.text();
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = rawText;
      }
    }
  } else {
    parsed = await resp.text();
  }

  if (!resp.ok) {
    const env = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
    const code = typeof env.code === "string" ? env.code : `HTTP_${resp.status}`;
    const msg = typeof env.message === "string" ? env.message : `request failed with status ${resp.status}`;
    const errReqId = typeof env.request_id === "string" ? env.request_id : reqId;
    throw new FrontmanError(code, msg, resp.status, errReqId);
  }

  return {
    status: resp.status,
    headers: resp.headers,
    requestId: reqId,
    data: parsed as TRes,
  };
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, name: string): boolean {
  const lower = name.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function buildRequestAbortSignal(
  userSignal: AbortSignal | undefined,
  timeoutMs: number,
): { signal: AbortSignal; cleanup: () => void } {
  const ctrl = new AbortController();
  const cleanups: Array<() => void> = [];

  if (userSignal) {
    if (userSignal.aborted) {
      ctrl.abort(userSignal.reason);
    } else {
      const onAbort = () => ctrl.abort(userSignal.reason);
      userSignal.addEventListener("abort", onAbort, { once: true });
      cleanups.push(() => userSignal.removeEventListener("abort", onAbort));
    }
  }

  if (timeoutMs > 0) {
    const timer = setTimeout(() => {
      ctrl.abort(new FrontmanError("ELEN_FRONTMAN_TIMEOUT", `request timed out after ${timeoutMs}ms`, 408));
    }, timeoutMs);
    cleanups.push(() => clearTimeout(timer));
  }

  return {
    signal: ctrl.signal,
    cleanup: () => {
      for (const fn of cleanups) fn();
    },
  };
}

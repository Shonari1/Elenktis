import { canonicalJSONStringify, canonicalizeAndSortHeaders, sortHeaders } from "./canonical.ts";
import { signRfc9421Request } from "./rfc9421.ts";
import {
  buildRequestAbortSignal,
  computeRetryDelay,
  isTransientStatus,
  parseErrorResponse,
  parseSuccessResponse,
  readSSEStream,
  sleepWithAbort,
} from "./transport.ts";
import {
  FrontmanError,
  type FrontmanClientConfig,
  type FrontmanResponse,
  type PublicManifest,
  type PublicRoute,
  type RequestOptions,
  type RetryPolicy,
  type RouteCallInput,
  type ServerSentEvent,
  type SessionSigner,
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

const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export class FrontmanClient {
  readonly manifest: PublicManifest;
  readonly baseUrl: string;
  readonly routes: Record<string, RouteInvoker<unknown>>;
  private readonly routesById = new Map<string, PublicRoute>();
  private readonly routesByName = new Map<string, PublicRoute>();
  private readonly config: FrontmanClientConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultTimeoutMs: number;
  private activeSigner: SessionSigner | undefined;

  constructor(config: FrontmanClientConfig) {
    this.manifest = assertPublicManifest(config.manifest);
    this.baseUrl = config.baseUrl.replace(/\/+$/g, "");
    this.config = config;
    this.activeSigner = config.signer;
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
    const prepared = this.prepareRouteRequest(routeIdOrName, input);
    const retryCfg = this.resolveRetryPolicy(prepared.route, options.retry);
    let rotationAttempted = false;

    for (let attempt = 0; ; attempt++) {
      const { url, headers, bodyBytes } = await this.materializeSignedRequest(prepared, options, false);
      const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
      if (options.signal?.aborted) {
        throw new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted by caller", 499);
      }
      const { signal, cleanup } = buildRequestAbortSignal(options.signal, timeoutMs);
      try {
        if (signal.aborted) {
          throw new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted", 499);
        }
        const resp = await this.fetchImpl(url, {
          method: prepared.route.method,
          headers: { ...headers },
          body: bodyBytes ? new Uint8Array(bodyBytes) : undefined,
          signal,
        });
        if (!resp.ok) {
          const err = await parseErrorResponse(resp);
          if (
            !rotationAttempted &&
            this.config.onKeyRotationRequired &&
            (err.status === 401 || err.code === "ELEN_PROXY_SIGNATURE_INVALID")
          ) {
            const rotated = await this.config.onKeyRotationRequired({
              status: err.status,
              code: err.code,
              routeId: prepared.route.id,
            });
            if (rotated) {
              this.activeSigner = rotated;
              rotationAttempted = true;
              continue;
            }
          }
          if (attempt < retryCfg.maxRetries && isTransientStatus(err.status)) {
            await sleepWithAbort(computeRetryDelay(resp, retryCfg, attempt), options.signal);
            continue;
          }
          throw err;
        }
        return await parseSuccessResponse<TRes>(resp);
      } catch (err) {
        if (err instanceof FrontmanError) throw err;
        if (attempt < retryCfg.maxRetries) {
          await sleepWithAbort(computeRetryDelay(undefined, retryCfg, attempt), options.signal);
          continue;
        }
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

  async *streamRoute(
    routeIdOrName: string,
    input: RouteCallInput = {},
    options: RequestOptions = {},
  ): AsyncGenerator<ServerSentEvent> {
    const prepared = this.prepareRouteRequest(routeIdOrName, input);
    const { url, headers, bodyBytes } = await this.materializeSignedRequest(prepared, options, true);
    const timeoutMs = options.timeoutMs ?? 0;
    const { signal, cleanup } = buildRequestAbortSignal(options.signal, timeoutMs);
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    try {
      const resp = await this.fetchImpl(url, {
        method: prepared.route.method,
        headers: { ...headers },
        body: bodyBytes ? new Uint8Array(bodyBytes) : undefined,
        signal,
      });
      if (!resp.ok) {
        throw await parseErrorResponse(resp);
      }
      if (!resp.body) {
        return;
      }
      reader = resp.body.getReader();
      yield* readSSEStream(reader);
    } finally {
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // Ignore close errors during abort/shutdown.
        }
      }
      cleanup();
    }
  }

  private prepareRouteRequest(routeIdOrName: string, input: RouteCallInput) {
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
    return { route, input, url: `${this.baseUrl}${target.targetUri}` };
  }

  private async resolveSigner(): Promise<SessionSigner | undefined> {
    if (this.config.signerProvider) {
      const provided = await this.config.signerProvider();
      if (provided) {
        this.activeSigner = provided;
        return provided;
      }
    }
    return this.activeSigner ?? this.config.signer;
  }

  private async materializeSignedRequest(
    prepared: { route: PublicRoute; input: RouteCallInput; url: string },
    options: RequestOptions,
    isStream: boolean,
  ): Promise<{ url: string; headers: Readonly<Record<string, string>>; bodyBytes?: Uint8Array }> {
    const { route, input, url } = prepared;
    const headers: Record<string, string> = input.headers
      ? canonicalizeAndSortHeaders(input.headers)
      : {};
    if (isStream && !hasHeaderCaseInsensitive(headers, "accept")) {
      headers["Accept"] = "text/event-stream";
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
      bodyBytes = new TextEncoder().encode(canonicalJSONStringify(input.body ?? {}));
      if (!hasHeaderCaseInsensitive(headers, "content-type")) {
        headers["Content-Type"] = route.content_type || "application/json";
      }
    }

    const signer = await this.resolveSigner();
    const needsSig = route.signature === "required";
    if (needsSig && !signer) {
      throw new FrontmanError(
        "ELEN_FRONTMAN_SIGNER_MISSING",
        `route ${route.id} requires RFC 9421 request signature`,
        401,
      );
    }

    if (signer && (needsSig || route.signature !== "disabled")) {
      const signed = await signRfc9421Request({
        method: route.method,
        url,
        routeId: route.id,
        contentType: route.content_type || "application/json",
        headers,
        bodyBytes,
        ttlSeconds: options.ttlSeconds ?? 30,
        signer,
      });
      return { url, headers: signed.headers, bodyBytes: signed.bodyBytes };
    }
    headers["X-Elenktis-Request-Id"] = route.id;
    return { url, headers: Object.freeze(sortHeaders(headers)), bodyBytes };
  }

  private resolveRetryPolicy(route: PublicRoute, opt: RetryPolicy | false | undefined): Required<RetryPolicy> {
    if (opt === false) {
      return { maxRetries: 0, baseDelayMs: 0, maxDelayMs: 0, allowNonIdempotent: false };
    }
    const merged = opt ?? this.config.retryPolicy;
    const maxRetries = Math.max(0, merged?.maxRetries ?? 0);
    const allowNonIdempotent = Boolean(merged?.allowNonIdempotent);
    const isIdempotent = IDEMPOTENT_METHODS.has(route.method.toUpperCase());
    return {
      maxRetries: isIdempotent || allowNonIdempotent ? maxRetries : 0,
      baseDelayMs: merged?.baseDelayMs ?? 150,
      maxDelayMs: merged?.maxDelayMs ?? 2000,
      allowNonIdempotent,
    };
  }
}

export function createFrontman(config: FrontmanClientConfig): FrontmanClient {
  return new FrontmanClient(config);
}

function hasHeaderCaseInsensitive(headers: Record<string, string>, name: string): boolean {
  const lower = name.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

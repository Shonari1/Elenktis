import { FrontmanError, type FrontmanResponse, type RetryPolicy, type ServerSentEvent } from "./types.ts";

export async function parseErrorResponse(resp: Response): Promise<FrontmanError> {
  const reqId = resp.headers.get("X-Elenktis-Request-Id") ?? "";
  const rawText = await resp.text();
  let parsed: unknown = rawText;
  if (rawText.trim().length > 0 && (resp.headers.get("Content-Type") ?? "").includes("application/json")) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = rawText;
    }
  }
  const env = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
  const code = typeof env.code === "string" ? env.code : `HTTP_${resp.status}`;
  const msg = typeof env.message === "string" ? env.message : `request failed with status ${resp.status}`;
  const errReqId = typeof env.request_id === "string" ? env.request_id : reqId;
  return new FrontmanError(code, msg, resp.status, errReqId);
}

export async function parseSuccessResponse<TRes>(resp: Response): Promise<FrontmanResponse<TRes>> {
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
  return { status: resp.status, headers: resp.headers, requestId: reqId, data: parsed as TRes };
}

const MAX_SSE_EVENT_BYTES = 1 << 20;

export async function* readSSEStream(
  reader: ReadableStreamDefaultReader<Uint8Array>,
): AsyncGenerator<ServerSentEvent> {
  const decoder = new TextDecoder();
  let buf = "";
  let curEvent: string | undefined;
  let curId: string | undefined;
  let curRetry: number | undefined;
  let dataLines: string[] = [];
  let eventBytes = 0;

  const flushEvent = (): ServerSentEvent | null => {
    if (dataLines.length === 0 && curEvent === undefined && curId === undefined) return null;
    const ev: ServerSentEvent = { data: dataLines.join("\n") };
    if (curEvent !== undefined) ev.event = curEvent;
    if (curId !== undefined) ev.id = curId;
    if (curRetry !== undefined) ev.retry = curRetry;
    curEvent = undefined;
    curId = undefined;
    curRetry = undefined;
    dataLines = [];
    eventBytes = 0;
    return ev;
  };

  while (true) {
    const { done, value } = await reader.read();
    buf += decoder.decode(value ?? new Uint8Array(), { stream: !done });
    if (buf.length > MAX_SSE_EVENT_BYTES) {
      throw new FrontmanError("ELEN_FRONTMAN_SSE_TOO_LARGE", "SSE stream event exceeded 1 MiB limit", 413);
    }
    let nlIdx: number;
    while ((nlIdx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nlIdx).replace(/\r$/, "");
      buf = buf.slice(nlIdx + 1);
      if (line === "") {
        const ev = flushEvent();
        if (ev) yield ev;
        continue;
      }
      if (line.startsWith(":")) continue;
      const colon = line.indexOf(":");
      const field = colon >= 0 ? line.slice(0, colon) : line;
      let val = colon >= 0 ? line.slice(colon + 1) : "";
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") curEvent = val;
      else if (field === "id") curId = val;
      else if (field === "data") {
        eventBytes += val.length + 1;
        if (eventBytes > MAX_SSE_EVENT_BYTES) {
          throw new FrontmanError("ELEN_FRONTMAN_SSE_TOO_LARGE", "SSE stream event exceeded 1 MiB limit", 413);
        }
        dataLines.push(val);
      } else if (field === "retry") {
        const n = Number.parseInt(val, 10);
        if (Number.isFinite(n)) curRetry = n;
      }
    }
    if (done) {
      const ev = flushEvent();
      if (ev) yield ev;
      break;
    }
  }
}

export function isTransientStatus(status: number): boolean {
  return status === 429 || status === 503;
}

export function computeRetryDelay(
  resp: Response | undefined,
  cfg: Required<RetryPolicy>,
  attempt: number,
): number {
  const retryAfter = resp?.headers.get("Retry-After");
  if (retryAfter) {
    const secs = Number(retryAfter);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(secs * 1000, cfg.maxDelayMs);
    }
  }
  const exp = Math.min(cfg.baseDelayMs * Math.pow(2, attempt), cfg.maxDelayMs);
  return Math.round(exp * (0.75 + Math.random() * 0.25));
}

export function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted", 499));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new FrontmanError("ELEN_FRONTMAN_ABORTED", "request aborted", 499));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function buildRequestAbortSignal(
  userSignal: AbortSignal | undefined,
  timeoutMs: number,
): { signal: AbortSignal; cleanup: () => void } {
  const ctrl = new AbortController();
  const cleanups: Array<() => void> = [];
  if (userSignal) {
    if (userSignal.aborted) ctrl.abort(userSignal.reason);
    else {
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
  return { signal: ctrl.signal, cleanup: () => cleanups.forEach((fn) => fn()) };
}

export const PUBLIC_MANIFEST_SCHEMA_VERSION = "elenktis.public.manifest/v1" as const;
export const SIGNATURE_PROFILE_TAG = "elenktis-rfc9421-pq-v1" as const;

export type SigningAlgorithm = "ml-dsa-65" | "ml-dsa-87";

export interface RouteSegment {
  kind: "literal" | "param";
  value: string;
}

export interface PredicateNode {
  op: string;
  kind?: string;
  str?: string;
  int?: number;
  uint?: number;
  float?: number;
  bool?: boolean;
  left?: PredicateNode;
  right?: PredicateNode;
  arg?: PredicateNode;
  args?: PredicateNode[];
}

export interface ConstraintSpec {
  expr: string;
  ast?: PredicateNode;
}

export interface FieldSpec {
  name: string;
  type: string;
  required: boolean;
  constraint?: ConstraintSpec;
}

export interface PublicReplaySpec {
  enabled: boolean;
  nonce_required: boolean;
  max_age_ns: number;
}

export interface PublicRoute {
  proxy: string;
  name: string;
  id: string;
  method: string;
  path: string;
  canonical_path: string;
  segments?: RouteSegment[];
  content_type?: string;
  authentication: string;
  signature: string;
  unknown_fields: string;
  duplicate_fields: string;
  headers?: FieldSpec[];
  query?: FieldSpec[];
  body?: FieldSpec[];
  replay_protection?: PublicReplaySpec;
}

export interface PublicManifest {
  schema_version: string;
  module: string;
  artifact_digest?: string;
  routes: PublicRoute[];
}

export interface SessionSigner {
  readonly keyId: string;
  readonly algorithm: SigningAlgorithm;
  signMessage(signatureBase: Uint8Array): Promise<Uint8Array>;
}

export interface SessionKeyRegistration {
  keyId: string;
  algorithm: SigningAlgorithm;
  publicKeySpkiBase64: string;
  challengeSignatureBase64: string;
}

export interface RouteCallInput {
  params?: Record<string, string | number>;
  query?: Record<string, string | number | boolean | undefined>;
  headers?: Record<string, string>;
  body?: Record<string, unknown>;
}

export interface RequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  ttlSeconds?: number;
}

export interface FrontmanResponse<T = unknown> {
  status: number;
  headers: Headers;
  requestId: string;
  data: T;
}

export interface ValidationIssue {
  location: "params" | "headers" | "query" | "body" | "manifest";
  field: string;
  message: string;
}

export interface FrontmanClientConfig {
  baseUrl: string;
  manifest: PublicManifest;
  signer?: SessionSigner;
  getAuthToken?: () => string | null | undefined | Promise<string | null | undefined>;
  fetch?: typeof fetch;
  defaultTimeoutMs?: number;
}

export function redactErrorMessage(msg: string): string {
  return msg
    .replace(/Bearer\s+[A-Za-z0-9._\-+/=]+/gi, "Bearer [REDACTED]")
    .replace(/-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----/g, "[REDACTED_KEY]")
    .replace(/\b(sk_live_|ghp_|xoxb-)[A-Za-z0-9_-]+/g, "[REDACTED_SECRET]");
}

export class FrontmanError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId: string;
  readonly issues: readonly ValidationIssue[];

  constructor(
    code: string,
    message: string,
    status = 400,
    requestId = "",
    issues: ValidationIssue[] = [],
  ) {
    super(redactErrorMessage(message));
    this.name = "FrontmanError";
    this.code = code;
    this.status = status;
    this.requestId = requestId;
    this.issues = Object.freeze([...issues]);
  }
}

import { canonicalizeAndSortHeaders, sortHeaders } from "./canonical.ts";
import {
  SIGNATURE_PROFILE_TAG,
  type SessionSigner,
} from "./types.ts";
import {
  randomNonceBase64Url,
  sha512DigestHeader,
  toBase64Std,
} from "./webcrypto.ts";

export interface SignRequestParams {
  method: string;
  url: string;
  routeId: string;
  contentType?: string;
  headers?: Record<string, string>;
  bodyBytes?: Uint8Array;
  nonce?: string;
  nowSeconds?: number;
  ttlSeconds?: number;
  signer: SessionSigner;
}

export interface SignedRequestArtifact {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly bodyBytes?: Uint8Array;
  readonly signatureBase: string;
  readonly nonce: string;
}

export async function signRfc9421Request(params: SignRequestParams): Promise<SignedRequestArtifact> {
  const method = params.method.toUpperCase();
  const parsedUrl = new URL(params.url);
  const authority = parsedUrl.host.toLowerCase();
  const targetUri = parsedUrl.pathname + parsedUrl.search;

  // Defensive immutable copy of finalized serialized body bytes before hashing/signing.
  const bodyCopy = params.bodyBytes && params.bodyBytes.length > 0 ? new Uint8Array(params.bodyBytes) : undefined;
  const nonce = params.nonce ?? randomNonceBase64Url(16);

  const outHeaders: Record<string, string> = params.headers
    ? canonicalizeAndSortHeaders(params.headers, true)
    : {};
  setHeaderCaseInsensitive(outHeaders, "X-Elenktis-Request-Id", params.routeId);
  if (nonce) {
    setHeaderCaseInsensitive(outHeaders, "X-Elenktis-Nonce", nonce);
  }

  const components: string[] = [
    "@method",
    "@authority",
    "@target-uri",
    "x-elenktis-request-id",
  ];
  if (nonce) {
    components.push("x-elenktis-nonce");
  }

  let contentType = findHeaderCaseInsensitive(outHeaders, "content-type") ?? params.contentType ?? "application/json";
  let contentDigest = "";
  if (bodyCopy && bodyCopy.length > 0) {
    contentDigest = await sha512DigestHeader(bodyCopy);
    setHeaderCaseInsensitive(outHeaders, "Content-Type", contentType);
    setHeaderCaseInsensitive(outHeaders, "Content-Digest", contentDigest);
    components.push("content-type", "content-digest");
  }

  const created = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? 30;
  const expires = created + ttl;

  const quotedComps = components.map((c) => `"${c}"`).join(" ");
  const escKeyId = params.signer.keyId.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  const rawParams = `(${quotedComps});created=${created};expires=${expires};keyid="${escKeyId}";alg="${params.signer.algorithm}";tag="${SIGNATURE_PROFILE_TAG}"`;

  const lines: string[] = [];
  for (const comp of components) {
    let val = "";
    switch (comp) {
      case "@method":
        val = method;
        break;
      case "@authority":
        val = authority;
        break;
      case "@target-uri":
        val = targetUri;
        break;
      case "x-elenktis-request-id":
        val = params.routeId;
        break;
      case "x-elenktis-nonce":
        val = nonce;
        break;
      case "content-type":
        val = contentType;
        break;
      case "content-digest":
        val = contentDigest;
        break;
      default:
        val = findHeaderCaseInsensitive(outHeaders, comp) ?? "";
    }
    lines.push(`"${comp}": ${val}`);
  }
  lines.push(`"@signature-params": ${rawParams}`);

  const signatureBase = lines.join("\n");
  const sigBytes = await params.signer.signMessage(new TextEncoder().encode(signatureBase));

  setHeaderCaseInsensitive(outHeaders, "Signature-Input", `sig1=${rawParams}`);
  setHeaderCaseInsensitive(outHeaders, "Signature", `sig1=:${toBase64Std(sigBytes)}:`);

  return Object.freeze({
    method,
    url: parsedUrl.toString(),
    headers: Object.freeze(sortHeaders(outHeaders)),
    bodyBytes: bodyCopy,
    signatureBase,
    nonce,
  });
}

function findHeaderCaseInsensitive(headers: Record<string, string>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return undefined;
}

function setHeaderCaseInsensitive(headers: Record<string, string>, canonicalName: string, value: string): void {
  const lower = canonicalName.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower && k !== canonicalName) {
      delete headers[k];
    }
  }
  headers[canonicalName] = value;
}

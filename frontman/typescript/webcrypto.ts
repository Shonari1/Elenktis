import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  FrontmanError,
  type SessionKeyRegistration,
  type SessionSigner,
  type SigningAlgorithm,
} from "./types.ts";

// NIST FIPS 204 X.509 SubjectPublicKeyInfo (SPKI) DER prefixes:
// id-ml-dsa-65 OID 2.16.840.1.101.3.4.3.18 -> 1952-byte public key
const MLDSA65_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
]);

// id-ml-dsa-87 OID 2.16.840.1.101.3.4.3.19 -> 2592-byte public key
const MLDSA87_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
]);

export function getCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new FrontmanError("ELEN_FRONTMAN_WEBCRYPTO_UNAVAILABLE", "WebCrypto SubtleCrypto API is required", 500);
  }
  return c;
}

export function toBase64Std(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64Std(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomNonceBase64Url(byteLen = 16): string {
  const buf = new Uint8Array(byteLen);
  getCrypto().getRandomValues(buf);
  return toBase64Url(buf);
}

export async function sha512DigestHeader(bodyBytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bodyBytes);
  const digest = await getCrypto().subtle.digest("SHA-512", copy);
  return `sha-512=:${toBase64Std(new Uint8Array(digest))}:`;
}

export function encodeMlDsaPublicKeySpki(algorithm: SigningAlgorithm, rawPublicKey: Uint8Array): Uint8Array {
  const prefix = algorithm === "ml-dsa-87" ? MLDSA87_SPKI_PREFIX : MLDSA65_SPKI_PREFIX;
  const expectedLen = algorithm === "ml-dsa-87" ? 2592 : 1952;
  if (rawPublicKey.length !== expectedLen) {
    throw new FrontmanError(
      "ELEN_FRONTMAN_KEY_INVALID",
      `invalid ${algorithm} public key length ${rawPublicKey.length} (expected ${expectedLen})`,
      500,
    );
  }
  const out = new Uint8Array(prefix.length + rawPublicKey.length);
  out.set(prefix, 0);
  out.set(rawPublicKey, prefix.length);
  return out;
}

export function verifyMlDsaSignature(
  algorithm: SigningAlgorithm,
  signature: Uint8Array,
  message: Uint8Array,
  rawPublicKey: Uint8Array,
): boolean {
  if (algorithm === "ml-dsa-65") {
    return ml_dsa65.verify(signature, message, rawPublicKey);
  }
  if (algorithm === "ml-dsa-87") {
    return ml_dsa87.verify(signature, message, rawPublicKey);
  }
  return false;
}

export function mlKem768Keygen(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const seed = new Uint8Array(64);
  getCrypto().getRandomValues(seed);
  return ml_kem768.keygen(seed);
}

export function mlKem768Encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  return ml_kem768.encapsulate(publicKey);
}

export function mlKem768Decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_kem768.decapsulate(cipherText, secretKey);
}

export class WebCryptoSessionSigner implements SessionSigner {
  readonly keyId: string;
  readonly algorithm: SigningAlgorithm;
  private readonly rawPublicKey: Uint8Array;
  private readonly secretKey: Uint8Array;

  private constructor(
    keyId: string,
    algorithm: SigningAlgorithm,
    rawPublicKey: Uint8Array,
    secretKey: Uint8Array,
  ) {
    this.keyId = keyId;
    this.algorithm = algorithm;
    this.rawPublicKey = new Uint8Array(rawPublicKey);
    this.secretKey = new Uint8Array(secretKey);
  }

  static async generate(
    keyId: string,
    algorithm: SigningAlgorithm = "ml-dsa-65",
  ): Promise<WebCryptoSessionSigner> {
    if (algorithm !== "ml-dsa-65" && algorithm !== "ml-dsa-87") {
      throw new FrontmanError(
        "ELEN_FRONTMAN_QUANTUM_UNSAFE_ALG",
        `algorithm ${JSON.stringify(algorithm)} is not quantum-safe (use "ml-dsa-65" or "ml-dsa-87")`,
        400,
      );
    }
    const seed = new Uint8Array(32);
    getCrypto().getRandomValues(seed);
    const pair = algorithm === "ml-dsa-87" ? ml_dsa87.keygen(seed) : ml_dsa65.keygen(seed);
    seed.fill(0);
    return new WebCryptoSessionSigner(keyId, algorithm, pair.publicKey, pair.secretKey);
  }

  get publicKey(): Uint8Array {
    return new Uint8Array(this.rawPublicKey);
  }

  async exportPublicKeySpki(): Promise<Uint8Array> {
    return encodeMlDsaPublicKeySpki(this.algorithm, this.rawPublicKey);
  }

  async signChallenge(challenge: Uint8Array | string): Promise<Uint8Array> {
    const bytes = typeof challenge === "string" ? new TextEncoder().encode(challenge) : challenge;
    return this.signMessage(bytes);
  }

  async signMessage(signatureBase: Uint8Array): Promise<Uint8Array> {
    const payload = new Uint8Array(signatureBase);
    if (this.algorithm === "ml-dsa-87") {
      return ml_dsa87.sign(payload, this.secretKey);
    }
    return ml_dsa65.sign(payload, this.secretKey);
  }

  static fromKeyPair(
    keyId: string,
    algorithm: SigningAlgorithm,
    publicKey: Uint8Array,
    secretKey: Uint8Array,
  ): WebCryptoSessionSigner {
    if (algorithm !== "ml-dsa-65" && algorithm !== "ml-dsa-87") {
      throw new FrontmanError("ELEN_FRONTMAN_QUANTUM_UNSAFE_ALG", "unsupported signing algorithm", 400);
    }
    return new WebCryptoSessionSigner(keyId, algorithm, publicKey, secretKey);
  }

  exportRawKeyPair(): {
    keyId: string;
    algorithm: SigningAlgorithm;
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  } {
    return {
      keyId: this.keyId,
      algorithm: this.algorithm,
      publicKey: new Uint8Array(this.rawPublicKey),
      secretKey: new Uint8Array(this.secretKey),
    };
  }

  async createRegistrationPayload(challenge: string): Promise<SessionKeyRegistration> {
    const spki = await this.exportPublicKeySpki();
    const challengeSig = await this.signChallenge(challenge);
    return {
      keyId: this.keyId,
      algorithm: this.algorithm,
      publicKeySpkiBase64: toBase64Std(spki),
      challengeSignatureBase64: toBase64Std(challengeSig),
    };
  }
}

export async function registerSessionKey(
  registerUrl: string,
  authToken: string,
  challenge: string,
  signer: WebCryptoSessionSigner,
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<SessionKeyRegistration> {
  const payload = await signer.createRegistrationPayload(challenge);
  const resp = await fetchImpl(registerUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${authToken}`,
    },
    body: JSON.stringify({
      key_id: payload.keyId,
      alg: payload.algorithm,
      public_key_spki: payload.publicKeySpkiBase64,
      challenge,
      challenge_signature: payload.challengeSignatureBase64,
    }),
  });
  if (!resp.ok) {
    throw new FrontmanError(
      "ELEN_FRONTMAN_KEY_REGISTER_FAILED",
      `session key registration failed with HTTP ${resp.status}`,
      resp.status,
    );
  }
  return payload;
}

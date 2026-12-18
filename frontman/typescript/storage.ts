import { FrontmanError, type SigningAlgorithm } from "./types.ts";
import { WebCryptoSessionSigner, getCrypto, toBase64Std } from "./webcrypto.ts";

export interface EncryptedSignerRecord {
  keyId: string;
  algorithm: SigningAlgorithm;
  publicKeyB64: string;
  ivB64: string;
  ciphertextB64: string;
  wrapKey: CryptoKey;
}

export interface KeyValueKeyStore {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<void>;
}

export class MemoryKeyStore implements KeyValueKeyStore {
  private readonly map = new Map<string, unknown>();

  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }

  async set<T>(key: string, value: T): Promise<void> {
    this.map.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }
}

export function createIndexedDBStore(
  dbName = "elenktis-frontman-keys",
  storeName = "signers",
): KeyValueKeyStore {
  const idb = (globalThis as { indexedDB?: IDBFactory }).indexedDB;
  if (!idb) {
    throw new FrontmanError(
      "ELEN_FRONTMAN_STORAGE_UNAVAILABLE",
      "IndexedDB is unavailable; avoid plaintext localStorage for signing keys",
      500,
    );
  }

  const openDB = (): Promise<IDBDatabase> =>
    new Promise((resolve, reject) => {
      const req = idb.open(dbName, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(storeName)) {
          req.result.createObjectStore(storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
    });

  return {
    async get<T>(key: string): Promise<T | undefined> {
      const db = await openDB();
      try {
        return await new Promise<T | undefined>((resolve, reject) => {
          const tx = db.transaction(storeName, "readonly");
          const req = tx.objectStore(storeName).get(key);
          req.onsuccess = () => resolve(req.result as T | undefined);
          req.onerror = () => reject(req.error);
        });
      } finally {
        db.close();
      }
    },
    async set<T>(key: string, value: T): Promise<void> {
      const db = await openDB();
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).put(value, key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
    async delete(key: string): Promise<void> {
      const db = await openDB();
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(storeName, "readwrite");
          tx.objectStore(storeName).delete(key);
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    },
  };
}

export class EncryptedSignerVault {
  private readonly store: KeyValueKeyStore;

  constructor(store?: KeyValueKeyStore) {
    this.store = store ?? createIndexedDBStore();
  }

  async saveSigner(alias: string, signer: WebCryptoSessionSigner): Promise<void> {
    const subtle = getCrypto().subtle;
    // Generate a non-extractable AES-GCM-256 CryptoKey so raw ML-DSA secret bytes stay sealed at rest.
    const wrapKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const raw = signer.exportRawKeyPair();
    const iv = new Uint8Array(12);
    getCrypto().getRandomValues(iv);
    const aad = new TextEncoder().encode(`${raw.keyId}:${raw.algorithm}`);
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      wrapKey,
      new Uint8Array(raw.secretKey),
    );
    raw.secretKey.fill(0);

    const record: EncryptedSignerRecord = {
      keyId: raw.keyId,
      algorithm: raw.algorithm,
      publicKeyB64: toBase64Std(raw.publicKey),
      ivB64: toBase64Std(iv),
      ciphertextB64: toBase64Std(new Uint8Array(ct)),
      wrapKey,
    };
    await this.store.set(alias, record);
  }

  async loadSigner(alias: string): Promise<WebCryptoSessionSigner | null> {
    const rec = await this.store.get<EncryptedSignerRecord>(alias);
    if (!rec) return null;
    const subtle = getCrypto().subtle;
    const iv = fromBase64Std(rec.ivB64);
    const ct = fromBase64Std(rec.ciphertextB64);
    const aad = new TextEncoder().encode(`${rec.keyId}:${rec.algorithm}`);
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv), additionalData: aad },
      rec.wrapKey,
      new Uint8Array(ct),
    );
    const secret = new Uint8Array(plain);
    const signer = WebCryptoSessionSigner.fromKeyPair(
      rec.keyId,
      rec.algorithm,
      fromBase64Std(rec.publicKeyB64),
      secret,
    );
    secret.fill(0);
    return signer;
  }

  async clearSigner(alias: string): Promise<void> {
    await this.store.delete(alias);
  }
}

function fromBase64Std(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

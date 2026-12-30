package integration

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/listener"
	"elenktis/proxy/replay"
	elcrypto "elenktis/stdlib/crypto"
)

func TestStage14FrontmanSDKLiveGoProxyIntegration(t *testing.T) {
	root := repoRoot(t)
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available in PATH")
	}
	tsxPath := filepath.Join(root, "node_modules", ".bin", "tsx")
	if _, err := os.Stat(tsxPath); err != nil {
		t.Skipf("node_modules/.bin/tsx not installed (%v)", err)
	}

	var backendHits atomic.Int64
	var lastForwardedBody atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastForwardedBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"updated":true,"path":%q}`, r.URL.Path)
	}))
	defer backend.Close()

	src := fmt.Sprintf(`module frontman_e2e
import proxy

pub backend ProfileBackend {
    origin = %q
    tls = disabled
    connect_timeout = 2s
    request_timeout = 5s
    max_connections = 32
    allow_redirects = false
}

pub proxy FrontmanEdge {
    listen = "127.0.0.1:9091"
    use_backend = ProfileBackend

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 32KB
        max_response_bytes = 32KB
        max_query_bytes = 4KB
        max_concurrent_requests = 32
        max_tasks_per_request = 4
        max_hook_fuel = 50000
        max_hook_memory = 1MB
        request_timeout = 5s
        queue_capacity = 16
        max_json_depth = 16
        max_array_items = 64
    }

    request UpdateProfile {
        id = "account.update_profile.v1"
        method = POST
        path = "/v1/users/{id}/profile"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        body {
            name: String where length(name) >= 2 && length(name) <= 40
            age: Int?
        }

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = memory
        }
    }
}
`, backend.URL)

	raw := compileProxySourceToELRP(t, "frontman_e2e", src)
	bundle, err := artifacts.LoadBytes(raw, artifacts.DevLoadConfig())
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	pubManifestJSON, err := bundle.Manifest.MarshalPublicCanonical(bundle.Header.DigestHex)
	if err != nil {
		t.Fatalf("MarshalPublicCanonical failed: %v", err)
	}
	tmp := t.TempDir()
	manifestPath := filepath.Join(tmp, "public.manifest.json")
	if err := os.WriteFile(manifestPath, pubManifestJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	sessions := authentication.NewSessionStore()
	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator:          authentication.New(authentication.Config{Sessions: sessions}),
		ReplayStore:            replay.NewMemoryStore(1024, nil),
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Host session PoP key registration alongside the Elenktis proxy handler cleanly for test.
	const challengeNonce = "challenge-nonce-stage14"
	const sessionToken = "sess-frontman-live"
	mux := http.NewServeMux()
	mux.HandleFunc("/session/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sessionToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			KeyID              string `json:"key_id"`
			Alg                string `json:"alg"`
			PublicKeySPKI      string `json:"public_key_spki"`
			Challenge          string `json:"challenge"`
			ChallengeSignature string `json:"challenge_signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Challenge != challengeNonce {
			http.Error(w, "bad challenge", http.StatusBadRequest)
			return
		}
		spkiBytes, err := base64.StdEncoding.DecodeString(req.PublicKeySPKI)
		if err != nil {
			http.Error(w, "bad spki", http.StatusBadRequest)
			return
		}
		spkiAlg, pubRaw, err := elcrypto.ParseMLDSAPublicKeySPKI(spkiBytes)
		if err != nil {
			http.Error(w, "invalid ML-DSA SPKI public key", http.StatusBadRequest)
			return
		}
		sigBytes, err := base64.StdEncoding.DecodeString(req.ChallengeSignature)
		if err != nil {
			http.Error(w, "bad challenge signature", http.StatusBadRequest)
			return
		}
		var km authentication.KeyMaterial
		km.KeyID = req.KeyID
		km.Alg = spkiAlg
		switch spkiAlg {
		case "ml-dsa-65":
			if !elcrypto.MLDSA65Verify(pubRaw, []byte(req.Challenge), sigBytes) {
				http.Error(w, "challenge signature verification failed", http.StatusUnauthorized)
				return
			}
			km.MLDSA65Pub = pubRaw
		case "ml-dsa-87":
			if !elcrypto.MLDSA87Verify(pubRaw, []byte(req.Challenge), sigBytes) {
				http.Error(w, "challenge signature verification failed", http.StatusUnauthorized)
				return
			}
			km.MLDSA87Pub = pubRaw
		default:
			http.Error(w, "unsupported PQ algorithm", http.StatusBadRequest)
			return
		}
		sessions.Put(sessionToken, authentication.SessionRecord{
			ExpiresAt: time.Now().Add(time.Hour),
			Identity: authentication.Identity{
				ID:            "usr_frontman",
				Subject:       "usr_frontman",
				Tenant:        "acme",
				Role:          "member",
				Authenticated: true,
				KeyID:         req.KeyID,
				SigningKey:    km,
			},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"registered":true}`))
	})
	mux.Handle("/", srv.Handler())

	edge := httptest.NewServer(mux)
	defer edge.Close()

	// Run Node + tsx Frontman driver directly from root using generated client & SDK.
	driverPath := filepath.Join(root, "tests", "frontman", "_live_driver_tmp.ts")
	driverSrc := fmt.Sprintf(`/// <reference types="node" />
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  FrontmanError,
  WebCryptoSessionSigner,
  createFrontman,
  registerSessionKey,
  signRfc9421Request,
} from %q;
import { generateFrontmanSource } from %q;

async function main() {
  const manifest = JSON.parse(readFileSync(%q, "utf8"));
  const generated = generateFrontmanSource(manifest);
  assert.match(generated, /export function createFrontmanE2eClient/);

  const signer = await WebCryptoSessionSigner.generate("mldsa-session-1", "ml-dsa-65");
  await registerSessionKey("%s/session/register", %q, %q, signer);

  const client = createFrontman({
    baseUrl: %q,
    manifest,
    signer,
    getAuthToken: () => %q,
  });

  // 1. Valid request signed by ML-DSA-65 -> passes proxy -> 200 OK
  const res = await client.callRoute<{ updated: boolean; path: string }>("account.update_profile.v1", {
    params: { id: "u-42" },
    body: { name: "Ada Lovelace", age: 36 },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.updated, true);
  assert.equal(res.data.path, "/v1/users/u-42/profile");

  // 2. Client pre-flight validation failure -> rejected before hitting proxy/backend
  await assert.rejects(
    () => client.callRoute("account.update_profile.v1", { params: { id: "u-42" }, body: { name: "X" } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // 3. Adversarial: modify serialized body after signing -> proxy rejects 401
  const body1 = new TextEncoder().encode(JSON.stringify({ name: "Bob Builder" }));
  const signed1 = await signRfc9421Request({
    method: "POST",
    url: "%s/v1/users/u-42/profile",
    routeId: "account.update_profile.v1",
    headers: { Authorization: "Bearer %s" },
    bodyBytes: body1,
    signer,
  });
  const tamperedResp = await fetch(signed1.url, {
    method: signed1.method,
    headers: { ...signed1.headers },
    body: new TextEncoder().encode(JSON.stringify({ name: "Mallory" })),
  });
  assert.equal(tamperedResp.status, 401);

  // 4. Adversarial: send signed headers to a modified path -> proxy rejects 401
  const uriTamperedResp = await fetch("%s/v1/users/u-99/profile", {
    method: signed1.method,
    headers: { ...signed1.headers },
    body: new Uint8Array(body1),
  });
  assert.equal(uriTamperedResp.status, 401);

  // 5. Adversarial: valid request then exact replay of same nonce/signature -> first 200, replay 409 Conflict
  const body2 = new TextEncoder().encode(JSON.stringify({ name: "Grace Hopper" }));
  const signed2 = await signRfc9421Request({
    method: "POST",
    url: "%s/v1/users/u-42/profile",
    routeId: "account.update_profile.v1",
    headers: { Authorization: "Bearer %s" },
    bodyBytes: body2,
    signer,
  });
  const firstOk = await fetch(signed2.url, { method: signed2.method, headers: { ...signed2.headers }, body: new Uint8Array(body2) });
  assert.equal(firstOk.status, 200);
  const replayResp = await fetch(signed2.url, { method: signed2.method, headers: { ...signed2.headers }, body: new Uint8Array(body2) });
  assert.equal(replayResp.status, 409);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
`,
		filepath.Join(root, "frontman", "typescript", "index.ts"),
		filepath.Join(root, "frontman", "generator", "codegen.ts"),
		manifestPath,
		edge.URL, sessionToken, challengeNonce,
		edge.URL, sessionToken,
		edge.URL, sessionToken,
		edge.URL,
		edge.URL, sessionToken,
	)

	// Place temporary runner inside tmp dir using absolute imports so workspace stays completely clean.
	driverPath = filepath.Join(tmp, "live_driver.ts")
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(tsxPath, driverPath)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Frontman live Node driver failed: %v\n%s", err, string(out))
	}

	// Only the 2 legitimate requests (#1 via createFrontman and #5 first send) should have reached the backend!
	if got := backendHits.Load(); got != 2 {
		t.Fatalf("expected exactly 2 backend hits for 2 valid signed requests (and 0 for invalid/tampered/replayed), got %d", got)
	}
	if !strings.Contains(fmt.Sprintf("%v", lastForwardedBody.Load()), "Grace Hopper") {
		t.Fatalf("unexpected last forwarded body: %v", lastForwardedBody.Load())
	}
}

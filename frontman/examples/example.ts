import { WebCryptoSessionSigner, registerSessionKey } from "../typescript/index.ts";
import { createAccountProxyClient } from "./account-proxy-client.ts";

export async function runAccountProfileExample(baseUrl: string, authToken: string, challenge: string): Promise<void> {
  const signer = await WebCryptoSessionSigner.generate("session-key-1", "ml-dsa-65");
  await registerSessionKey(`${baseUrl}/session/register`, authToken, challenge, signer);

  const client = createAccountProxyClient({
    baseUrl,
    signer,
    getAuthToken: () => authToken,
    defaultTimeoutMs: 5000,
  });

  const controller = new AbortController();
  const res = await client.updateProfile<{ ok: boolean }>(
    { body: { name: "Ada Lovelace", phone: "+1-555-0100" } },
    { signal: controller.signal },
  );
  console.log("Profile updated:", res.status, res.data);
}

// Generated client aligned with examples/account-proxy/proxy.elen public manifest.
import { FrontmanClient, createFrontman } from "../typescript/index.ts";
import type {
  FrontmanClientConfig,
  FrontmanResponse,
  PublicManifest,
  RequestOptions,
} from "../typescript/index.ts";

export const ACCOUNT_PROXY_MANIFEST: PublicManifest = {
  schema_version: "elenktis.public.manifest/v1",
  module: "account_proxy",
  routes: [
    {
      proxy: "AccountProxy",
      name: "UpdateProfile",
      id: "account.update_profile.v1",
      method: "POST",
      path: "/v1/profile",
      canonical_path: "/v1/profile",
      segments: [
        { kind: "literal", value: "v1" },
        { kind: "literal", value: "profile" },
      ],
      content_type: "application/json",
      authentication: "session",
      signature: "required",
      unknown_fields: "reject",
      duplicate_fields: "reject",
      body: [
        {
          name: "name",
          type: "String",
          required: true,
          constraint: {
            expr: "length(name) >= 1 && length(name) <= 80",
            ast: {
              op: "binary",
              str: "&&",
              left: {
                op: "binary",
                str: ">=",
                left: { op: "call", arg: { op: "ident", str: "length" }, args: [{ op: "ident", str: "name" }] },
                right: { op: "lit", kind: "int", int: 1 },
              },
              right: {
                op: "binary",
                str: "<=",
                left: { op: "call", arg: { op: "ident", str: "length" }, args: [{ op: "ident", str: "name" }] },
                right: { op: "lit", kind: "int", int: 80 },
              },
            },
          },
        },
        {
          name: "phone",
          type: "String?",
          required: false,
        },
      ],
      replay_protection: {
        enabled: true,
        nonce_required: true,
        max_age_ns: 60_000_000_000,
      },
    },
  ],
};

export interface UpdateProfileBody {
  name: string;
  phone?: string;
}

export interface UpdateProfileInput {
  body: UpdateProfileBody;
}

export function createAccountProxyClient(config: Omit<FrontmanClientConfig, "manifest">) {
  const client: FrontmanClient = createFrontman({ ...config, manifest: ACCOUNT_PROXY_MANIFEST });
  return {
    raw: client,
    updateProfile: <T = unknown>(input: UpdateProfileInput, options?: RequestOptions): Promise<FrontmanResponse<T>> =>
      client.callRoute<T>("account.update_profile.v1", input as never, options),
  };
}

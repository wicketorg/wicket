import {
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import type { AuthClient } from "./api";
import { base64UrlDecode, base64UrlEncode, toBufferSource } from "./e2ee/bytes";

export interface WebAuthnRunner {
  startRegistration: (
    optionsJSON: PublicKeyCredentialCreationOptionsJSON,
  ) => Promise<RegistrationResponseJSON>;
  startAuthentication: (
    optionsJSON: PublicKeyCredentialRequestOptionsJSON,
  ) => Promise<AuthenticationResponseJSON>;
}

export const defaultWebAuthnRunner: WebAuthnRunner = {
  startRegistration: (optionsJSON) => startRegistration({ optionsJSON }),
  startAuthentication: (optionsJSON) => startAuthentication({ optionsJSON }),
};

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

export function decodeWebAuthnOptions<T>(bytes: Uint8Array): T {
  const raw = textDecoder.decode(bytes);
  const parsed: unknown = JSON.parse(raw);
  if (
    parsed !== null &&
    typeof parsed === "object" &&
    "publicKey" in parsed &&
    parsed.publicKey !== undefined
  ) {
    return parsed.publicKey as T;
  }
  return parsed as T;
}

export function encodeWebAuthnCredential(credential: unknown): Uint8Array {
  return textEncoder.encode(JSON.stringify(credential));
}

export async function signInWithPasskey(
  auth: AuthClient,
  webauthn: WebAuthnRunner,
) {
  const beginResp = await auth.beginLogin({});
  const optionsJSON =
    decodeWebAuthnOptions<PublicKeyCredentialRequestOptionsJSON>(
      beginResp.requestOptionsJson,
    );
  const credential = await webauthn.startAuthentication(optionsJSON);
  return auth.finishLogin({
    challengeId: beginResp.challengeId,
    credentialJson: encodeWebAuthnCredential(credential),
  });
}

interface PrfExtensionOutput {
  prf?: {
    enabled?: boolean;
    results?: {
      first?: ArrayBuffer | Uint8Array | string;
    };
  };
}

function toPrfBytes(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) {
    return value.byteLength > 0 ? value.slice() : null;
  }
  if (value instanceof ArrayBuffer) {
    const out = new Uint8Array(value);
    return out.byteLength > 0 ? out : null;
  }
  if (typeof value === "string" && value.length > 0) {
    try {
      const out = base64UrlDecode(value);
      return out.byteLength > 0 ? out : null;
    } catch {
      return null;
    }
  }
  return null;
}

export function extractPrfOutput(credential: {
  clientExtensionResults?: unknown;
}): Uint8Array | null {
  const ext = credential.clientExtensionResults as
    | PrfExtensionOutput
    | undefined;
  return toPrfBytes(ext?.prf?.results?.first);
}

export function extractCredentialIdBytes(credential: {
  id?: string;
}): Uint8Array {
  if (!credential.id) {
    return new Uint8Array(0);
  }
  try {
    return base64UrlDecode(credential.id);
  } catch {
    return textEncoder.encode(credential.id);
  }
}

export interface PrfEvalResult {
  prfOutput: Uint8Array;
  credentialId: Uint8Array;
}

/**
 * Runs a WebAuthn assertion with the Level 3 PRF extension to evaluate
 * `prf.eval.first` for wrapping or unwrapping the owner Master Key.
 * Returns null if the browser or authenticator does not return PRF output.
 */
export async function evaluateWebAuthnPrf(
  auth: AuthClient,
  webauthn: WebAuthnRunner,
  prfSalt: Uint8Array,
  credentialId?: Uint8Array,
): Promise<PrfEvalResult | null> {
  const beginResp = await auth.beginLogin({});
  const baseOptions =
    decodeWebAuthnOptions<PublicKeyCredentialRequestOptionsJSON>(
      beginResp.requestOptionsJson,
    );
  const optionsJSON: PublicKeyCredentialRequestOptionsJSON = {
    ...baseOptions,
    ...(credentialId && credentialId.byteLength > 0
      ? {
          allowCredentials: [
            {
              id: base64UrlEncode(credentialId),
              type: "public-key",
            },
          ],
        }
      : {}),
    extensions: {
      ...(baseOptions.extensions ?? {}),
      prf: {
        eval: {
          first: toBufferSource(prfSalt),
        },
      },
    },
  };

  const credential = await webauthn.startAuthentication(optionsJSON);
  const prfOutput = extractPrfOutput(credential);
  if (!prfOutput) {
    return null;
  }
  const resolvedCredentialId =
    credentialId && credentialId.byteLength > 0
      ? credentialId.slice()
      : extractCredentialIdBytes(credential);
  return { prfOutput, credentialId: resolvedCredentialId };
}

export function formatWebAuthnError(err: unknown): string | null {
  if (!(err instanceof Error)) {
    return null;
  }
  switch (err.name) {
    case "NotAllowedError":
      return "Passkey prompt was cancelled or timed out. Try again when ready.";
    case "InvalidStateError":
      return "This passkey is already registered on this device.";
    case "NotSupportedError":
      return "Passkeys are not supported in this browser or context.";
    case "SecurityError":
      return "Passkeys require HTTPS or localhost.";
    case "AbortError":
      return "Passkey request was cancelled.";
    default:
      return null;
  }
}

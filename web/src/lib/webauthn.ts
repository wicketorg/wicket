import {
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import type { AuthClient } from "./api";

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

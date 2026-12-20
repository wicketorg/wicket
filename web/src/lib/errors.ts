import { Code, ConnectError } from "@connectrpc/connect";
import { formatWebAuthnError } from "./webauthn";

export function isUnauthenticatedError(err: unknown): boolean {
  return err instanceof ConnectError && err.code === Code.Unauthenticated;
}

export function isStepUpRequiredError(err: unknown): boolean {
  return (
    err instanceof ConnectError &&
    err.code === Code.PermissionDenied &&
    err.rawMessage === "step-up required"
  );
}

export function formatConnectError(
  err: unknown,
  fallback = "Something went wrong. Please try again.",
): string {
  if (err instanceof ConnectError) {
    const raw = err.rawMessage.trim();
    if (raw.length > 0) {
      return capitalizeSentence(raw);
    }
    switch (err.code) {
      case Code.Unauthenticated:
        return "Your session expired. Sign in again.";
      case Code.PermissionDenied:
        return "That action was rejected by the server.";
      case Code.InvalidArgument:
        return "Check the information you entered and try again.";
      case Code.NotFound:
        return "That item could not be found.";
      case Code.FailedPrecondition:
        return "That action cannot be completed right now.";
      case Code.AlreadyExists:
        return "That item already exists.";
      case Code.Unavailable:
      case Code.DeadlineExceeded:
        return "Could not reach the server. Check your connection and try again.";
      default:
        return fallback;
    }
  }

  const webauthnMsg = formatWebAuthnError(err);
  if (webauthnMsg) {
    return webauthnMsg;
  }

  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  return fallback;
}

function capitalizeSentence(text: string): string {
  const first = text.charAt(0);
  if (!first) {
    return text;
  }
  return first.toUpperCase() + text.slice(1);
}

/**
 * Extracts the remote host (including optional port) from either a full
 * invite HTTPS URL (`https://host[:port]/invite#<token>:<fp>`) or a raw
 * invite code (`host[:port]#<token>:<fp>`). Returns null if no host can be
 * parsed cleanly.
 */
export function extractInviteHost(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  try {
    const url = new URL(candidate);
    if (url.protocol !== "https:" || !url.host) {
      return null;
    }
    return url.host;
  } catch {
    return null;
  }
}

const timestampFormatter = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

export function formatServerHost(baseUrl?: string): string {
  const trimmed = baseUrl?.trim() ?? "";
  if (!trimmed) {
    return "";
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.host || trimmed;
  } catch {
    return trimmed;
  }
}

export function formatTimestamp(unixMs: bigint): string {
  const ms = Number(unixMs);
  if (!Number.isFinite(ms) || ms <= 0) {
    return "Never";
  }
  return timestampFormatter.format(new Date(ms));
}

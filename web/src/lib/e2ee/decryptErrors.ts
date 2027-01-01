import { ConnectError } from "@connectrpc/connect";
import { KeyCachePersistenceError } from "./storage";

export const PERMANENT_DECRYPT_ERROR_MESSAGES = [
  "Unexpected sender key distribution content type",
  "Conflicting group metadata key",
  "TOFU pin",
  "Peer identity key changed",
  "Peer server key mismatch",
  "Peer INIT binding signing key does not match",
  "Peer INIT identity binding verification failed",
  "Invalid identity binding",
  "Missing identity binding",
  "Missing PQXDH initialization header",
  "Missing one-time prekey",
  "Missing DM sender identity metadata",
  "Missing group sender_key_id",
  "Unsupported cipher suite",
  "Cipher suite mismatch",
  "Unsupported ratchet header flags",
  "Invalid ratchet header",
  "Unexpected trailing bytes",
  "Invalid header dh_pub",
  "initExt must be omitted",
  "initExt is required",
  "Unsupported sender key",
  "Unsupported ratchet state",
  "Invalid sender key cipher suite",
  "Trailing bytes in inner plaintext",
  "Padded plaintext must be a non-empty multiple of 256",
  "Inner plaintext length exceeds padded buffer",
  "Padded plaintext does not use minimal 256-byte bucket",
  "Non-zero padding byte in inner plaintext",
] as const;

/**
 * Classifies decryption errors into permanent crypto/protocol failures vs.
 * transient network/RPC/storage errors.
 *
 * Used by both `decryptMessageInner` (to decide whether to mark a message as
 * permanently undecryptable) and `processOneSenderKeyDistribution` (to decide
 * whether to ack & discard a distribution vs. leave it queued for retry).
 */
export function isPermanentDecryptError(err: unknown): boolean {
  if (
    err instanceof ConnectError ||
    err instanceof TypeError ||
    err instanceof KeyCachePersistenceError
  ) {
    return false;
  }
  if (
    (typeof DOMException !== "undefined" &&
      err instanceof DOMException &&
      err.name === "OperationError") ||
    (err instanceof Error && err.name === "OperationError")
  ) {
    return true;
  }
  const msg =
    err instanceof Error ? err.message : typeof err === "string" ? err : "";
  if (!msg) {
    return false;
  }
  if (msg.includes("ProtoError:")) {
    return true;
  }
  for (const pattern of PERMANENT_DECRYPT_ERROR_MESSAGES) {
    if (msg.includes(pattern)) {
      return true;
    }
  }
  return false;
}

import type { SystemEvent } from "../gen/wicket/v1/client_pb";
import { formatServerHost } from "./errors";

const KNOWN_DELIVERY_ERRORS = new Set([
  "Delivery failed.",
  "Could not reach the peer server.",
  "Peer URL must use HTTPS.",
  "Peer URL is invalid.",
  "Peer address is blocked by network policy.",
  "Peer returned an unexpected redirect.",
  "Peer response exceeded the maximum size limit.",
  "Peer signing key did not match the expected key.",
  "Peer signing key verification failed.",
  "Peer signing key could not be verified recently.",
  "Peer response failed verification.",
  "Delivery was canceled.",
  "Delivery timed out waiting for the peer server.",
  "Peer rejected the request as invalid.",
  "Peer could not find the requested resource.",
  "Peer reported a conflicting record.",
  "Peer denied permission for this request.",
  "Peer rate-limited the request.",
  "Peer rejected the request due to group or account state.",
  "Peer aborted the request.",
  "Peer rejected a value as out of range.",
  "Peer server does not support this feature.",
  "Peer server encountered an internal error.",
  "Peer server is currently unavailable.",
  "Peer server reported a data error.",
  "Peer could not authenticate this server.",
  "Peer server returned an unknown error.",
]);

export interface PeerIdentityEntry {
  peerId: string;
  keyId?: string;
  displayName: string;
  isSelf?: boolean;
}

/**
 * Normalizes a display or group name for collision detection using NFKC
 * compatibility decomposition, lowercasing, and combining-mark stripping.
 * Avoids a UTS #39 confusables table to limit dependency and bundle size;
 * inline verified hosts prevent spoofing when lookalikes differ.
 */
export function normalizeNameForCollision(name: string): string {
  return name
    .normalize("NFKC")
    .toLowerCase()
    .normalize("NFD")
    .replace(/\p{M}+/gu, "")
    .trim();
}

/**
 * Extracts the host (including optional port) from a verified peer base URL,
 * falling back cleanly if the URL cannot be parsed.
 */
export function extractVerifiedHost(baseUrl: string): string {
  return formatServerHost(baseUrl);
}

/**
 * Returns peer IDs whose normalized display name collides with at least one
 * other distinct peer identity in the supplied list.
 */
export function findCollidingPeerIds(
  peers: readonly PeerIdentityEntry[],
): Set<string> {
  const ownersByName = new Map<string, Set<string>>();
  for (const peer of peers) {
    const norm = normalizeNameForCollision(peer.displayName);
    if (!norm) {
      continue;
    }
    const identity = peer.isSelf
      ? "self"
      : peer.keyId
        ? `key:${peer.keyId}`
        : peer.peerId
          ? `peer:${peer.peerId}`
          : "";
    if (!identity) {
      continue;
    }
    let owners = ownersByName.get(norm);
    if (!owners) {
      owners = new Set<string>();
      ownersByName.set(norm, owners);
    }
    owners.add(identity);
  }

  const colliding = new Set<string>();
  for (const peer of peers) {
    if (!peer.peerId) {
      continue;
    }
    const norm = normalizeNameForCollision(peer.displayName);
    if (!norm) {
      continue;
    }
    if ((ownersByName.get(norm)?.size ?? 0) > 1) {
      colliding.add(peer.peerId);
    }
  }
  return colliding;
}

/**
 * Reports whether candidate collides (under normalizeNameForCollision) with
 * any non-empty name in existingNames.
 */
export function hasNameCollision(
  candidate: string,
  existingNames: readonly string[],
): boolean {
  const norm = normalizeNameForCollision(candidate);
  if (!norm) {
    return false;
  }
  return existingNames.some((name) => normalizeNameForCollision(name) === norm);
}

/**
 * Returns a non-blocking warning when a group name collides with existing
 * contact or group names, or null when there is no collision.
 */
export function getGroupNameCollisionWarning(
  candidate: string,
  contactNames: readonly string[],
  otherGroupNames: readonly string[],
): string | null {
  const collidesWithContact = hasNameCollision(candidate, contactNames);
  const collidesWithGroup = hasNameCollision(candidate, otherGroupNames);
  if (collidesWithContact && collidesWithGroup) {
    return "Matches an existing contact and group name.";
  }
  if (collidesWithContact) {
    return "Matches an existing contact name.";
  }
  if (collidesWithGroup) {
    return "Matches an existing group name.";
  }
  return null;
}

/**
 * Formats a structured group SystemEvent locally without trusting remote prose.
 */
export function formatSystemEvent(
  event: SystemEvent,
  resolvePeerName: (peerId: string) => string,
  decryptedNewName?: string,
): string {
  const resolveLabel = (isSelf: boolean, peerId: string): string => {
    if (isSelf) {
      return "You";
    }
    const resolved = peerId ? resolvePeerName(peerId).trim() : "";
    return resolved || "A member";
  };

  const actor = resolveLabel(event.actorIsSelf, event.actorPeerId);
  const target = resolveLabel(
    event.targetIsSelf,
    event.targetPeerId || event.actorPeerId,
  );

  switch (event.type) {
    case "MEMBER_JOINED":
      return `${target} joined`;
    case "MEMBER_LEFT":
      return `${actor} left`;
    case "MEMBER_REMOVED":
      return event.targetIsSelf ? "You were removed" : `${target} was removed`;
    case "MEMBER_PROMOTED":
      return event.targetIsSelf
        ? "You are now an admin"
        : `${target} is now an admin`;
    case "ADMIN_DEMOTED":
      return event.targetIsSelf
        ? "You are no longer an admin"
        : `${target} is no longer an admin`;
    case "ADMIN_STEPPED_DOWN":
      return `${actor} stepped down as admin`;
    case "GROUP_RENAMED": {
      const nextName = (decryptedNewName ?? "").trim();
      if (!nextName) {
        return `${actor} renamed the group`;
      }
      return `${actor} renamed the group to ${nextName}`;
    }
    case "INVITE_REVOKED":
      return `${actor} revoked a group invite`;
    case "peer_key_rotated": {
      const peerId = event.actorPeerId || event.targetPeerId;
      const resolved = peerId ? resolvePeerName(peerId).trim() : "";
      const contactLabel = resolved || "Contact";
      return `${contactLabel}'s server key changed (verified)`;
    }
    default:
      return "Group updated";
  }
}

/**
 * Maps a stored delivery error message to a known fixed local string,
 * hiding any unexpected or remote-supplied error text.
 */
export function formatDeliveryError(errMsg: string): string {
  const trimmed = errMsg.trim();
  if (!trimmed) {
    return "";
  }
  if (KNOWN_DELIVERY_ERRORS.has(trimmed)) {
    return trimmed;
  }
  return "Delivery failed.";
}

import { create } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";
import { SystemEventSchema } from "../gen/wicket/v1/client_pb";
import {
  extractVerifiedHost,
  findCollidingPeerIds,
  formatDeliveryError,
  formatSystemEvent,
  getGroupNameCollisionWarning,
  hasNameCollision,
  normalizeNameForCollision,
} from "./identity";

describe("identity helpers", () => {
  it("normalizes names with NFKC, case-folding, combining-mark stripping, and trimming", () => {
    expect(normalizeNameForCollision("  Ａｌｉｃｅ  ")).toBe("alice");
    expect(normalizeNameForCollision("Café")).toBe("cafe");
    expect(normalizeNameForCollision("Cafe\u0301")).toBe("cafe");
    expect(normalizeNameForCollision("ﬁle")).toBe("file");
  });

  it("extracts verified host cleanly from base URLs", () => {
    expect(extractVerifiedHost("https://alice.example.com")).toBe(
      "alice.example.com",
    );
    expect(extractVerifiedHost("https://alice.example.com:8443/path")).toBe(
      "alice.example.com:8443",
    );
    expect(extractVerifiedHost("not-a-url")).toBe("not-a-url");
    expect(extractVerifiedHost("")).toBe("");
  });

  it("detects colliding peer IDs without flagging the same peer twice", () => {
    const noCollision = findCollidingPeerIds([
      { peerId: "peer-1", keyId: "key-1", displayName: "Alice" },
      // Same peer repeated from contacts list must not collide with itself
      { peerId: "peer-1", keyId: "key-1", displayName: "Alice" },
      { peerId: "peer-2", keyId: "key-2", displayName: "Bob" },
      { peerId: "peer-4", keyId: "key-4", displayName: "   " },
    ]);
    expect(noCollision.size).toBe(0);

    const colliding = findCollidingPeerIds([
      { peerId: "peer-1", keyId: "key-1", displayName: "Alice" },
      { peerId: "peer-3", keyId: "key-3", displayName: "Ａｌｉ\u0301ce" },
      { peerId: "peer-a", keyId: "key-a", displayName: "José" },
      { peerId: "peer-b", keyId: "key-b", displayName: "Ｊｏｓｅ" },
      { peerId: "peer-c", keyId: "key-c", displayName: "Unique" },
    ]);
    expect(colliding).toEqual(
      new Set(["peer-1", "peer-3", "peer-a", "peer-b"]),
    );
  });

  it("detects normalized name collisions against existing names", () => {
    expect(hasNameCollision("Ａｌｉｃｅ", ["alice", "bob"])).toBe(true);
    expect(hasNameCollision("Cafe\u0301", ["Café"])).toBe(true);
    expect(hasNameCollision("Charlie", ["alice", "bob"])).toBe(false);
    expect(hasNameCollision("   ", [""])).toBe(false);
  });

  it("builds group name collision warnings for contacts and groups", () => {
    expect(
      getGroupNameCollisionWarning("Ａｌｉｃｅ", ["Alice"], ["alice"]),
    ).toBe("Matches an existing contact and group name.");
    expect(getGroupNameCollisionWarning("Alice", ["alice"], ["Crew"])).toBe(
      "Matches an existing contact name.",
    );
    expect(getGroupNameCollisionWarning("Crew", ["Alice"], ["ｃｒｅｗ"])).toBe(
      "Matches an existing group name.",
    );
    expect(
      getGroupNameCollisionWarning("Weekend", ["Alice"], ["Crew"]),
    ).toBeNull();
  });

  it("formats all structured SystemEvent types locally", () => {
    const names = new Map([
      ["p-actor", "Alice"],
      ["p-target", "Bob"],
    ]);
    const resolve = (peerId: string) => names.get(peerId) ?? "";

    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_JOINED",
          targetPeerId: "p-target",
        }),
        resolve,
      ),
    ).toBe("Bob joined");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_JOINED",
          targetIsSelf: true,
        }),
        resolve,
      ),
    ).toBe("You joined");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_LEFT",
          actorPeerId: "p-actor",
        }),
        resolve,
      ),
    ).toBe("Alice left");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          targetPeerId: "p-target",
        }),
        resolve,
      ),
    ).toBe("Bob was removed");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          targetIsSelf: true,
        }),
        resolve,
      ),
    ).toBe("You were removed");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "MEMBER_PROMOTED",
          targetPeerId: "p-target",
        }),
        resolve,
      ),
    ).toBe("Bob is now an admin");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "ADMIN_DEMOTED",
          targetIsSelf: true,
        }),
        resolve,
      ),
    ).toBe("You are no longer an admin");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "ADMIN_DEMOTED",
          targetPeerId: "p-target",
        }),
        resolve,
      ),
    ).toBe("Bob is no longer an admin");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "ADMIN_STEPPED_DOWN",
          actorPeerId: "p-actor",
        }),
        resolve,
      ),
    ).toBe("Alice stepped down as admin");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "GROUP_RENAMED",
          actorIsSelf: true,
        }),
        resolve,
        "Weekend Crew",
      ),
    ).toBe("You renamed the group to Weekend Crew");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "INVITE_REVOKED",
          actorPeerId: "p-actor",
        }),
        resolve,
      ),
    ).toBe("Alice revoked a group invite");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "peer_key_rotated",
          actorPeerId: "p-actor",
        }),
        resolve,
      ),
    ).toBe("Alice's server key changed (verified)");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "peer_key_rotated",
          targetPeerId: "p-target",
        }),
        resolve,
      ),
    ).toBe("Bob's server key changed (verified)");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "peer_key_rotated",
          actorPeerId: "p-missing",
        }),
        resolve,
      ),
    ).toBe("Contact's server key changed (verified)");
    expect(
      formatSystemEvent(
        create(SystemEventSchema, {
          type: "UNKNOWN_TYPE",
        }),
        resolve,
      ),
    ).toBe("Group updated");
  });

  it("maps only known fixed local delivery error strings", () => {
    expect(formatDeliveryError("")).toBe("");
    expect(
      formatDeliveryError("Peer denied permission for this request."),
    ).toBe("Peer denied permission for this request.");
    expect(formatDeliveryError("Peer server is currently unavailable.")).toBe(
      "Peer server is currently unavailable.",
    );
    expect(formatDeliveryError("Fake phishing text: visit evil.example")).toBe(
      "Delivery failed.",
    );
    expect(formatDeliveryError("Peer unreachable")).toBe("Delivery failed.");
  });
});

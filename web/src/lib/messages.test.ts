import { create } from "@bufbuild/protobuf";
import { type InfiniteData, QueryClient } from "@tanstack/react-query";
import { describe, expect, it } from "vitest";
import {
  type ListMessagesResponse,
  ListMessagesResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { queryKeys } from "./api";
import {
  flattenChronologicalMessages,
  mergeMessageStatus,
  updateMessageDeliveryInCache,
  updateMessageStatusInCache,
  upsertMessageInCache,
} from "./messages";

function seedMessages(
  queryClient: QueryClient,
  conversationId: string,
  messages: ReturnType<typeof create<typeof MessageSchema>>[],
) {
  queryClient.setQueryData<InfiniteData<ListMessagesResponse>>(
    queryKeys.messages(conversationId),
    {
      pages: [
        create(ListMessagesResponseSchema, {
          messages,
          hasMore: false,
        }),
      ],
      pageParams: [""],
    },
  );
}

describe("upsertMessageInCache status transition guards", () => {
  it("does not downgrade an already SENT message back to PENDING", () => {
    const queryClient = new QueryClient();
    const sentMsg = create(MessageSchema, {
      id: "msg-1",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.SENT,
      statusVersion: 2n,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "conv-1", [sentMsg]);

    // Simulate a late SendMessage response (v1) arriving after MessageStatusChanged(SENT, v2)
    const stalePending = create(MessageSchema, {
      id: "msg-1",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      statusVersion: 1n,
      createdAtUnixMs: 1700000100000n,
    });

    upsertMessageInCache(queryClient, stalePending);

    const cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached).toHaveLength(1);
    expect(cached[0]?.status).toBe(MessageStatus.SENT);
    expect(cached[0]?.statusVersion).toBe(2n);
  });

  it("rejects stale PENDING (v1) after FAILED (v2) and accepts retry PENDING (v3)", () => {
    const queryClient = new QueryClient();
    const pendingMsg = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      statusVersion: 1n,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "conv-1", [pendingMsg]);

    // Live stream marks it FAILED (v2) before SendMessage resolves
    updateMessageStatusInCache(queryClient, {
      conversationId: "conv-1",
      messageId: "msg-2",
      status: MessageStatus.FAILED,
      errorMessage: "Peer rejected",
      statusVersion: 2n,
    });

    // Late SendMessage response (v1) must NOT overwrite FAILED (v2)
    const stalePending = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      errorMessage: "",
      statusVersion: 1n,
      createdAtUnixMs: 1700000100000n,
    });
    upsertMessageInCache(queryClient, stalePending);
    let cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.FAILED);
    expect(cached[0]?.errorMessage).toBe("Peer rejected");
    expect(cached[0]?.statusVersion).toBe(2n);

    // RetryMessage response (v3) transitions FAILED (v2) -> PENDING (v3)
    const retryPending = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      errorMessage: "",
      statusVersion: 3n,
      createdAtUnixMs: 1700000100000n,
    });
    upsertMessageInCache(queryClient, retryPending);
    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.PENDING);
    expect(cached[0]?.errorMessage).toBe("");
    expect(cached[0]?.statusVersion).toBe(3n);
  });

  it("preserves delivery counts when blocking a stale PENDING downgrade", () => {
    const queryClient = new QueryClient();
    const msg = create(MessageSchema, {
      id: "msg-group-1",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.SENT,
      deliveredCount: 2,
      pendingCount: 0,
      failedCount: 0,
      statusVersion: 3n,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "grp-1", [msg]);

    const stalePending = create(MessageSchema, {
      id: "msg-group-1",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      deliveredCount: 0,
      pendingCount: 2,
      failedCount: 0,
      statusVersion: 1n,
      createdAtUnixMs: 1700000100000n,
    });

    upsertMessageInCache(queryClient, stalePending);

    const cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.SENT);
    expect(cached[0]?.deliveredCount).toBe(2);
    expect(cached[0]?.pendingCount).toBe(0);
    expect(cached[0]?.failedCount).toBe(0);
    expect(cached[0]?.statusVersion).toBe(3n);
  });

  it("preserves newer partial delivery counts and accepts higher-version retry resets", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-group-2",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        deliveredCount: 1,
        pendingCount: 1,
        failedCount: 1,
        statusVersion: 3n,
        createdAtUnixMs: 1700000100000n,
      }),
    ]);

    const stalePending = create(MessageSchema, {
      id: "msg-group-2",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      deliveredCount: 0,
      pendingCount: 3,
      failedCount: 0,
      statusVersion: 1n,
      createdAtUnixMs: 1700000100000n,
    });

    upsertMessageInCache(queryClient, stalePending);
    let cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.deliveredCount).toBe(1);
    expect(cached[0]?.pendingCount).toBe(1);
    expect(cached[0]?.failedCount).toBe(1);
    expect(cached[0]?.statusVersion).toBe(3n);

    // Higher-version retry response (v4) resets failedCount cleanly.
    const retryPending = create(MessageSchema, {
      id: "msg-group-2",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 2,
      failedCount: 0,
      statusVersion: 4n,
      createdAtUnixMs: 1700000100000n,
    });
    upsertMessageInCache(queryClient, retryPending);
    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.deliveredCount).toBe(1);
    expect(cached[0]?.pendingCount).toBe(2);
    expect(cached[0]?.failedCount).toBe(0);
    expect(cached[0]?.statusVersion).toBe(4n);
  });
});

describe("updateMessageDeliveryInCache", () => {
  it("patches status, delivery counts, and statusVersion for a cached message", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-1",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        deliveredCount: 0,
        pendingCount: 3,
        failedCount: 0,
        statusVersion: 1n,
      }),
    ]);

    const updated = updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-1",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 1,
      failedCount: 1,
      statusVersion: 3n,
    });
    expect(updated).toBe(true);

    const cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.deliveredCount).toBe(1);
    expect(cached[0]?.pendingCount).toBe(1);
    expect(cached[0]?.failedCount).toBe(1);
    expect(cached[0]?.statusVersion).toBe(3n);

    // Stale delivery counts (v2) are rejected after newer counts (v3).
    updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-1",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 2,
      failedCount: 0,
      statusVersion: 2n,
    });
    const afterStale = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(afterStale[0]?.deliveredCount).toBe(1);
    expect(afterStale[0]?.pendingCount).toBe(1);
    expect(afterStale[0]?.failedCount).toBe(1);
    expect(afterStale[0]?.statusVersion).toBe(3n);

    const missing = updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "unknown",
      status: MessageStatus.SENT,
      deliveredCount: 1,
      pendingCount: 0,
      failedCount: 0,
      statusVersion: 2n,
    });
    expect(missing).toBe(false);
  });

  it("enriches same-version MessageDeliveryChanged and MessageStatusChanged pairs", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-pair",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        deliveredCount: 0,
        pendingCount: 1,
        failedCount: 0,
        statusVersion: 1n,
      }),
    ]);

    // Delivery event arrives first at v2, then status event at v2 carries errorMessage.
    updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-pair",
      status: MessageStatus.FAILED,
      deliveredCount: 0,
      pendingCount: 0,
      failedCount: 1,
      statusVersion: 2n,
    });
    updateMessageStatusInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-pair",
      status: MessageStatus.FAILED,
      errorMessage: "Peer offline",
      statusVersion: 2n,
    });

    let cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.FAILED);
    expect(cached[0]?.errorMessage).toBe("Peer offline");
    expect(cached[0]?.failedCount).toBe(1);
    expect(cached[0]?.statusVersion).toBe(2n);

    // Retry emits v3 delivery + v3 status clearing errorMessage.
    updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-pair",
      status: MessageStatus.PENDING,
      deliveredCount: 0,
      pendingCount: 1,
      failedCount: 0,
      statusVersion: 3n,
    });
    updateMessageStatusInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-pair",
      status: MessageStatus.PENDING,
      errorMessage: "",
      statusVersion: 3n,
    });

    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.PENDING);
    expect(cached[0]?.errorMessage).toBe("");
    expect(cached[0]?.pendingCount).toBe(1);
    expect(cached[0]?.failedCount).toBe(0);
    expect(cached[0]?.statusVersion).toBe(3n);
  });

  it("blocks out-of-order status and delivery regressions for unversioned snapshots", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-sent",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.SENT,
        deliveredCount: 3,
        pendingCount: 0,
        failedCount: 0,
      }),
      create(MessageSchema, {
        id: "msg-pending",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        deliveredCount: 2,
        pendingCount: 1,
        failedCount: 0,
      }),
    ]);

    updateMessageStatusInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-sent",
      status: MessageStatus.PENDING,
      errorMessage: "",
    });
    updateMessageStatusInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-sent",
      status: MessageStatus.FAILED,
      errorMessage: "stale error",
    });

    updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-sent",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 2,
      failedCount: 0,
    });
    updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-pending",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 2,
      failedCount: 0,
    });

    const cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    const sent = cached.find((m) => m.id === "msg-sent");
    const pending = cached.find((m) => m.id === "msg-pending");
    expect(sent?.status).toBe(MessageStatus.SENT);
    expect(sent?.errorMessage).toBe("");
    expect(sent?.deliveredCount).toBe(3);
    expect(pending?.deliveredCount).toBe(2);
    expect(pending?.pendingCount).toBe(1);
  });
});

describe("mergeMessageStatus", () => {
  it("orders versioned snapshots strictly by statusVersion", () => {
    const pendingV1 = {
      status: MessageStatus.PENDING,
      errorMessage: "",
      deliveredCount: 0,
      pendingCount: 2,
      failedCount: 0,
      statusVersion: 1n,
    };
    const failedV2 = {
      status: MessageStatus.FAILED,
      errorMessage: "unreachable",
      deliveredCount: 1,
      pendingCount: 0,
      failedCount: 1,
      statusVersion: 2n,
    };
    const retryPendingV3 = {
      status: MessageStatus.PENDING,
      errorMessage: "",
      deliveredCount: 1,
      pendingCount: 1,
      failedCount: 0,
      statusVersion: 3n,
    };

    // Lower version is rejected even for FAILED -> PENDING
    expect(mergeMessageStatus(failedV2, pendingV1)).toEqual(failedV2);
    // Equal version keeps current
    expect(
      mergeMessageStatus(failedV2, { ...retryPendingV3, statusVersion: 2n }),
    ).toEqual(failedV2);
    // Higher version is accepted (FAILED v2 -> PENDING v3 retry)
    expect(mergeMessageStatus(failedV2, retryPendingV3)).toEqual(
      retryPendingV3,
    );
    // Stale delivery counts (v2) rejected after newer counts (v3)
    expect(mergeMessageStatus(retryPendingV3, failedV2)).toEqual(
      retryPendingV3,
    );
  });

  it("enforces monotonic fallback invariants when either version is 0n", () => {
    const sent = {
      status: MessageStatus.SENT,
      errorMessage: "",
      deliveredCount: 2,
      pendingCount: 0,
      failedCount: 0,
    };
    const pending = {
      status: MessageStatus.PENDING,
      errorMessage: "",
      deliveredCount: 0,
      pendingCount: 2,
      failedCount: 0,
    };
    const failed = {
      status: MessageStatus.FAILED,
      errorMessage: "unreachable",
      deliveredCount: 1,
      pendingCount: 0,
      failedCount: 1,
    };
    const received = {
      status: MessageStatus.RECEIVED,
      errorMessage: "",
      deliveredCount: 0,
      pendingCount: 0,
      failedCount: 0,
    };

    expect(mergeMessageStatus(sent, pending)).toEqual(sent);
    expect(mergeMessageStatus(sent, failed)).toEqual(sent);
    expect(mergeMessageStatus(received, pending)).toEqual(received);
    expect(mergeMessageStatus(failed, pending)).toEqual(failed);
  });
});

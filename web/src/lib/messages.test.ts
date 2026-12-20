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
      body: "Hello",
      status: MessageStatus.SENT,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "conv-1", [sentMsg]);

    // Simulate a late SendMessage or RetryMessage response arriving after MessageStatusChanged(SENT)
    const stalePending = create(MessageSchema, {
      id: "msg-1",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      body: "Hello",
      status: MessageStatus.PENDING,
      createdAtUnixMs: 1700000100000n,
    });

    upsertMessageInCache(queryClient, stalePending);
    upsertMessageInCache(queryClient, stalePending, {
      allowRetryTransition: true,
    });

    const cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached).toHaveLength(1);
    expect(cached[0]?.status).toBe(MessageStatus.SENT);
  });

  it("blocks FAILED -> PENDING unless allowRetryTransition is true", () => {
    const queryClient = new QueryClient();
    const pendingMsg = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      body: "Hi",
      status: MessageStatus.PENDING,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "conv-1", [pendingMsg]);

    // Live stream marks it FAILED before SendMessage resolves
    updateMessageStatusInCache(queryClient, {
      conversationId: "conv-1",
      messageId: "msg-2",
      status: MessageStatus.FAILED,
      errorMessage: "Peer rejected",
    });

    const stalePending = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      body: "Hi",
      status: MessageStatus.PENDING,
      errorMessage: "",
      createdAtUnixMs: 1700000100000n,
    });

    // Without allowRetryTransition (e.g. SendMessage.onSuccess), FAILED + errorMessage must stay
    upsertMessageInCache(queryClient, stalePending);
    let cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.FAILED);
    expect(cached[0]?.errorMessage).toBe("Peer rejected");

    // With allowRetryTransition (RetryMessage.onSuccess), FAILED -> PENDING is allowed
    upsertMessageInCache(queryClient, stalePending, {
      allowRetryTransition: true,
    });
    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("conv-1"),
      ),
    );
    expect(cached[0]?.status).toBe(MessageStatus.PENDING);
    expect(cached[0]?.errorMessage).toBe("");
  });

  it("preserves delivery counts when blocking a stale PENDING downgrade", () => {
    const queryClient = new QueryClient();
    const msg = create(MessageSchema, {
      id: "msg-group-1",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      body: "Hello group",
      status: MessageStatus.SENT,
      deliveredCount: 2,
      pendingCount: 0,
      failedCount: 0,
      createdAtUnixMs: 1700000100000n,
    });
    seedMessages(queryClient, "grp-1", [msg]);

    const stalePending = create(MessageSchema, {
      id: "msg-group-1",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      body: "Hello group",
      status: MessageStatus.PENDING,
      deliveredCount: 0,
      pendingCount: 2,
      failedCount: 0,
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
  });

  it("preserves newer partial delivery counts during PENDING -> PENDING races", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-group-2",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        body: "Partial",
        status: MessageStatus.PENDING,
        deliveredCount: 1,
        pendingCount: 1,
        failedCount: 1,
        createdAtUnixMs: 1700000100000n,
      }),
    ]);

    const stalePending = create(MessageSchema, {
      id: "msg-group-2",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      body: "Partial",
      status: MessageStatus.PENDING,
      deliveredCount: 0,
      pendingCount: 3,
      failedCount: 0,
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

    // A retry response can lower failedCount when deliveredCount has not regressed.
    const retryPending = create(MessageSchema, {
      id: "msg-group-2",
      conversationId: "grp-1",
      direction: MessageDirection.OUTGOING,
      body: "Partial",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 2,
      failedCount: 0,
      createdAtUnixMs: 1700000100000n,
    });
    upsertMessageInCache(queryClient, retryPending, {
      allowRetryTransition: true,
    });
    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.deliveredCount).toBe(1);
    expect(cached[0]?.pendingCount).toBe(2);
    expect(cached[0]?.failedCount).toBe(0);

    // Even with allowRetryTransition, a lower deliveredCount must not overwrite progress.
    upsertMessageInCache(queryClient, stalePending, {
      allowRetryTransition: true,
    });
    cached = flattenChronologicalMessages(
      queryClient.getQueryData<InfiniteData<ListMessagesResponse>>(
        queryKeys.messages("grp-1"),
      ),
    );
    expect(cached[0]?.deliveredCount).toBe(1);
    expect(cached[0]?.pendingCount).toBe(2);
    expect(cached[0]?.failedCount).toBe(0);
  });
});

describe("updateMessageDeliveryInCache", () => {
  it("patches status and delivery counts for a cached message", () => {
    const queryClient = new QueryClient();
    seedMessages(queryClient, "grp-1", [
      create(MessageSchema, {
        id: "msg-1",
        conversationId: "grp-1",
        direction: MessageDirection.OUTGOING,
        body: "Ping",
        status: MessageStatus.PENDING,
        deliveredCount: 0,
        pendingCount: 3,
        failedCount: 0,
      }),
    ]);

    const updated = updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "msg-1",
      status: MessageStatus.PENDING,
      deliveredCount: 1,
      pendingCount: 1,
      failedCount: 1,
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

    const missing = updateMessageDeliveryInCache(queryClient, {
      conversationId: "grp-1",
      messageId: "unknown",
      status: MessageStatus.SENT,
      deliveredCount: 1,
      pendingCount: 0,
      failedCount: 0,
    });
    expect(missing).toBe(false);
  });
});

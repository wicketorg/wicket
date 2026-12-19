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
});

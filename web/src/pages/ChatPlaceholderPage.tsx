import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { queryKeys, useWicketClients } from "../lib/api";

export function ChatPlaceholderPage() {
  const { conversationId = "" } = useParams();
  const { client } = useWicketClients();

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const peer = contactsQuery.data?.contacts.find(
    (c) => c.conversationId === conversationId,
  );

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {peer ? peer.displayName : "Conversation"}
          </h1>
          <p className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
            {peer ? peer.baseUrl : conversationId}
          </p>
        </div>
        <Link
          to="/contacts"
          className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          Back to Contacts
        </Link>
      </div>
      <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        Chat thread for conversation{" "}
        <code className="font-mono text-xs text-slate-800 dark:text-slate-200">
          {conversationId}
        </code>
        .
      </div>
    </div>
  );
}

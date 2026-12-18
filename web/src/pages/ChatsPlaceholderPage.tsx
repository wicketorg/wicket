import { Link } from "react-router";

export function ChatsPlaceholderPage() {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Chats
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Your 1-on-1 conversations will appear here.
        </p>
      </div>
      <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        <p>Start by adding a contact or creating an invite link.</p>
        <Link
          to="/contacts"
          className="mt-3 inline-flex rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-800"
        >
          Go to Contacts
        </Link>
      </div>
    </div>
  );
}

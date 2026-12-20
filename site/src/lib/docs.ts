import type { CollectionEntry } from "astro:content";

export type DocSectionId = "tutorials" | "how-to" | "reference" | "explanation";

export type DocEntry = CollectionEntry<"docs">;

export interface DocSectionMeta {
  id: DocSectionId;
  title: string;
  badge: string;
  orientation: string;
  description: string;
  iconPaths: readonly string[];
}

export const DOC_SECTIONS: Record<DocSectionId, DocSectionMeta> = {
  tutorials: {
    id: "tutorials",
    title: "Tutorials",
    badge: "tutorial",
    orientation: "Learning-oriented",
    description:
      "Lessons that take you through a complete task, step by step. Start here if you're new.",
    iconPaths: ["M4 20h5v-5h5v-5h6"],
  },
  "how-to": {
    id: "how-to",
    title: "How-to guides",
    badge: "how-to",
    orientation: "Task-oriented",
    description:
      "Directions for a specific job, for when you already know your way around.",
    iconPaths: ["M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"],
  },
  reference: {
    id: "reference",
    title: "Reference",
    badge: "reference",
    orientation: "Information-oriented",
    description:
      "Precise descriptions of settings, commands, and limits. Look things up when you need them.",
    iconPaths: [
      "M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2z",
      "M4 21a2 2 0 0 1 2-2h13",
    ],
  },
  explanation: {
    id: "explanation",
    title: "Explanation",
    badge: "explanation",
    orientation: "Understanding-oriented",
    description:
      "Background and reasoning: why Wicket works the way it does, and what that means for you.",
    iconPaths: [
      "M9 18h6M10 21h4",
      "M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2.1h5c0-.9.4-1.6 1-2.1A6 6 0 0 0 12 3z",
    ],
  },
};

export const SIDEBAR_SECTION_ORDER: readonly DocSectionId[] = [
  "tutorials",
  "how-to",
  "reference",
  "explanation",
];

// Matches the Diataxis 2x2 grid in docs.html: top row for study, bottom row for work.
export const INDEX_SECTION_ORDER: readonly DocSectionId[] = [
  "tutorials",
  "explanation",
  "how-to",
  "reference",
];

export function getDocSection(entry: DocEntry): DocSectionId {
  const section = entry.id.split("/")[0];
  if (
    section === "tutorials" ||
    section === "how-to" ||
    section === "reference" ||
    section === "explanation"
  ) {
    return section;
  }
  throw new Error(`Unexpected documentation section for entry "${entry.id}"`);
}

export function getDocUrl(entry: DocEntry): string {
  return `/docs/${entry.id}/`;
}

export function sortDocs(entries: readonly DocEntry[]): DocEntry[] {
  return [...entries].sort((a, b) => {
    const orderA = a.data.order ?? Number.MAX_SAFE_INTEGER;
    const orderB = b.data.order ?? Number.MAX_SAFE_INTEGER;
    if (orderA !== orderB) return orderA - orderB;
    return a.data.title.localeCompare(b.data.title);
  });
}

export interface GroupedDocs {
  section: DocSectionMeta;
  entries: DocEntry[];
}

export function groupDocs(
  entries: readonly DocEntry[],
  sectionOrder: readonly DocSectionId[] = SIDEBAR_SECTION_ORDER,
): GroupedDocs[] {
  const buckets = new Map<DocSectionId, DocEntry[]>();
  for (const id of sectionOrder) {
    buckets.set(id, []);
  }
  for (const entry of entries) {
    const sectionId = getDocSection(entry);
    const bucket = buckets.get(sectionId);
    if (bucket) {
      bucket.push(entry);
    }
  }
  return sectionOrder.map((id) => ({
    section: DOC_SECTIONS[id],
    entries: sortDocs(buckets.get(id) ?? []),
  }));
}

export function flattenGroupedDocs(groups: readonly GroupedDocs[]): DocEntry[] {
  return groups.flatMap((group) => group.entries);
}

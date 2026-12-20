import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { z } from "astro/zod";

const docs = defineCollection({
  loader: glob({
    base: "../docs",
    pattern: "{tutorials,how-to,reference,explanation}/*.md",
  }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    order: z.number().int().optional(),
  }),
});

export const collections = { docs };

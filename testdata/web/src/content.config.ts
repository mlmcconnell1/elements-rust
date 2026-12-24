import { defineCollection } from 'astro:content';
import { createFindingsLoader } from './lib/content.mjs';
export const collections = {
  findings: defineCollection({ loader: createFindingsLoader() }),
};

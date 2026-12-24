import { getCollection } from 'astro:content';
export async function GET() {
  const entries = await getCollection('findings');
  return new Response(String(entries.length));
}

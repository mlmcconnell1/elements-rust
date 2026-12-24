import { loadContent } from "../lib/content.mjs";
import BaseLayout from "../layouts/base.html";
export async function HomePage() {
  return { layout: BaseLayout, content: await loadContent() };
}

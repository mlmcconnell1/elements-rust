import posts from "../content/posts.json";
export function loadContent() {
  return posts;
}
export function createFindingsLoader() {
  return () => loadContent();
}

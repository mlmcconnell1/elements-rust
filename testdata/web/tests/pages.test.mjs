import { loadHome } from '../src/lib/home.ts';
export function testPages() {
  return typeof loadHome === 'function';
}

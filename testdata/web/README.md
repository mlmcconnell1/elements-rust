# Synthetic Astro extraction corpus

All files here are synthetic, dependency-free fixtures shaped around the
Astro conventions used by HF-Site. Paths and lines are relative to this
directory; line numbers are 1-based inclusive.

## Expected sources and references

| Path | Expected facts / span | Expected edge or purpose |
| --- | --- | --- |
| `src/pages/findings/[slug].astro` | Astro page; frontmatter imports lines 2–3; component use line 9; `getStaticPaths` lines 4–6 | imports layout and `lib/home.ts`; imported `<FindingLayout>` use binds to layout; route `findings/[slug]` |
| `src/layouts/FindingLayout.astro` | layout; CSS `@import` line 6; script src line 8 | layout imports `../styles/site.css`; client script target `../scripts/client.ts` |
| `src/styles/site.css` | stylesheet file line 1 | target of layout style import |
| `src/lib/home.ts` | exported `loadHome` lines 2–4 | imports MJS content loader |
| `src/lib/content.mjs` | exported `loadContent` lines 2–4 and `createFindingsLoader` lines 5–7 | loader imported by the collection config |
| `src/content.config.ts` | `findings` collection declaration lines 3–5 | collection source and loader imports; target of static collection read |
| `src/pages/feed.xml.ts` | exported `GET` lines 2–5 | endpoint route template `feed.xml` calls `getCollection('findings')` |
| `src/scripts/client.ts` | exported `boot` lines 1–3 | browser script loaded by layout, distinct from server import |
| `tests/pages.test.mjs` | test function lines 2–4 | `is_test=true` and imports `../src/lib/home.ts` |
| `package.json` | package `astro-contract-fixture`; direct `check` command line 4 | `node scripts/check.mjs` resolves to local script entry point |

Expected chains: Astro page → layout → CSS and client script; Astro page → TS
→ MJS and `src/pages/feed.xml.ts` → content collection → MJS loader.
The `src/pages/*.html` files are retained HTML decoys and are out of scope for
Astro route extraction. Static server imports and client script references are
distinct dependency evidence.

## Decoys and controls

| Path | Expected behavior |
| --- | --- |
| `src/pages/malformed.ts` | recover safe exported declaration if available, warning at malformed line; never panic |
| `src/pages/duplicates.ts` | preserve both same-name declarations with distinct deterministic identities |
| `src/generated-config.ts` | include by default; source-like path is not generated solely by its name |
| `dist/bundle.js` | exclude generated output before parsing |
| `node_modules/pkg/index.js` | exclude vendor tree |
| `src/controls/sample.py` | Python control; must not be claimed by JS/TS extractor |
| `tests/fixtures/topic-map.synthetic.json` | fixture JSON control matching HF-Site path convention; follow existing fixture selector policy |
| `src/pages/index.html`, `src/layouts/base.html` | HTML extras; out of scope for Astro parsing and route expectations |

Unsupported dynamic references have no fabricated target. The malformed file
and duplicate declarations are deliberate positive edge cases, not expected
whole-corpus failures.

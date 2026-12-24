# Web source extraction contract

## Inspect a site

Use the default selection to include cross-language dependencies such as
package commands that invoke Python. In an initialized site checkout, run

```sh
elr scaffold --repo .
elr scaffold --repo . --check
elr graph 'src/pages/findings/[slug].astro'
elr graph src/styles/site.css
elr current --repo .
```

Repeat `--language` to select a subset of `astro`, `javascript`, `typescript`,
`css`, and `web-config`. Pass the same filters to `--check`. A filtered scaffold
can only link selected files. Include `web-config` for package commands and
TypeScript paths. Exact type-use queries remain limited to Rust, Go and Python.

The resolver accepts explicit local paths and unambiguous extensionless or
directory-index imports. The nearest selected strict JSON `tsconfig.json`
can supply a single target per matching `compilerOptions.paths` alias with
an optional wildcard and relative `baseUrl`. Inherited configs, JSONC,
package export maps, computed imports, and runtime slugs are outside this
analysis. CommonJS support covers literal `require()` calls. No site code,
loaders, package commands, or production content need to run.

## Existing boundary

`elements_core::extraction::FileFacts` is the per-file syntax boundary: path,
language, package/module, imports, symbols, test/generated flags, line count,
and parse confidence. `ExtractionWarning` carries recoverable diagnostics.
`elements-app/src/scaffold.rs` consumes those facts to create observed
elements and relationships. Keep extraction deterministic and syntax-derived;
do not infer architecture intent from names or prose.

Current core parsers use `syn` for Rust and tree-sitter for Go and Python. Use
`tree-sitter-javascript = 0.25` (MIT) and
`tree-sitter-typescript = 0.23` (MIT); both expose tree-sitter 0.25 compatible
language definitions. Parse `.js/.mjs/.cjs/.ts` with those grammars. Parse Astro
as a container with `tree-sitter-astro-next` 0.1.1 (MIT or Apache-2.0).
Recognize the `---` frontmatter fence, parse its body as TS,
then separately scan markup expressions, component tags, `<script>` and
`<style>` blocks while preserving original byte offsets. Do not feed the whole
Astro file to a JS parser. For CSS, use `tree-sitter-css` 0.25 (MIT) for
`@import` statements. Resolve only literal local URLs.

## Paths, identity, and spans

Paths are normalized repository-relative slash paths. A file has one stable
identity keyed by its normalized path and language. Declarations use
`path::qualified_name::kind`; duplicate short names in different files remain
distinct. For duplicate declarations in one file, preserve every declaration
with source order and a deterministic disambiguator (ordinal among equal
qualified name/kind); never silently overwrite a fact.

Declaration spans are 1-based inclusive line ranges, matching `SymbolFact`.
Web-specific precise spans should additionally use 0-based UTF-8 byte offsets
with an exclusive end if/when the schema supports them. Do not overload line
fields with byte offsets. Edges point from the using/containing source to the
referenced target. Unresolved targets do not create edges.

## Fact and edge semantics

| Syntax | Fact | Expected relation |
| --- | --- | --- |
| Astro page or route file | file; route derived from `src/pages` path; endpoint handler from exported `GET/POST/...` | route/file containment and static dependencies |
| JS/TS function, class, interface, type, variable | symbol with lexical qualified name, kind, exported flag, span | module `contains` symbol |
| static `import` / `export ... from` | module specifier and binding | resolved file dependency, with type-only imports kept separate |
| Astro `<script src>` / static component import | script or module dependency | Astro file dependency on local target |
| Astro component tag | component use only if imported alias binds statically | Astro file dependency on component file |
| Astro style `@import` / CSS `@import` | literal local stylesheet dependency | style-bearing file dependency on CSS file |
| `readFileSync(new URL('./review.css', import.meta.url), 'utf8')` | named `node:fs` binding and literal relative stylesheet | `style:read` binding with a `resource_read` reference to the selected CSS file |
| `src/pages` Astro/TS route convention | route template from relative path; compound suffixes preserved (`feed.xml.ts`) | route represented as a `File` tagged `route:<template>`; no new ElementKind |
| exported Astro endpoint handler | existing `Function` declaration | route file contains handler; route tag comes from path |
| Astro content collection | constant named `collections.<name>` in `src/content.config.ts` | literal `getCollection('name')` reads link to the config file with collection binding evidence |
| test source | ordinary file/symbol facts and `is_test=true` | no special production dependency edge |
| package script command | named `script:<name>` constant on the manifest | direct Node, Node test, Python, and Playwright config paths resolve to selected files |

The compact fixture models Astro page → layout → stylesheet, Astro page → TS →
MJS, content loader/collection, endpoint, browser script, test, and direct Node
package command paths. Plain HTML files retained in the corpus are explicitly
out-of-scope controls, not expected Astro inputs.
Containment and dependency direction must stay consistent with existing graph
projection conventions. Route/component/resource are semantic labels in the
fixture contract, not an assertion that current `ElementKind` already has
those variants.

## Diagnostics and safe recovery

Malformed or unsupported syntax must not panic or produce guessed symbols.
Return the file fact with reduced parse confidence and a warning when the
parser can safely recover; otherwise return a bounded extractor error and let
scaffold report the file-level failure. Include normalized path, stable code,
message, and line where known. Unsupported dynamic imports, computed resource
paths, template-generated names, and ambiguous aliases stay unresolved.
Continue extracting independent declarations after local errors when the
parser exposes safe nodes.

Web discovery skips `node_modules/`, `dist/`, `.astro/`, `.wrangler/`,
and `test-results/`. It also applies repository and nested `.gitignore`
rules to web inputs. Existing Go, Python, Rust and fixture selection keeps
its source receipt behavior for ignored files. A source filename
containing `generated` is not sufficient for exclusion. Production selectors
include Astro/JS/TS/MJS/CJS/CSS, `astro.config.mjs`, `package.json`, and
`tsconfig.json`, plus Python under existing Python rules. Fixture JSON remains
subject to existing fixture policy; the corpus puts its JSON control under
`tests/fixtures/`, matching HF-Site's `tests/fixtures/topic-map.synthetic.json`.
Generation and witness verification must call the same selector and exclusions.

Projection uses existing Spec 6 vocabulary: `File`/`Module`/`Function`
elements, `Containment` for physical nesting, and `Dependency` with
`Import` for module, resource, script and style links. Type-only bindings use
`TypeReference`. The `web_import_kind` extension groups binding evidence
by source, target and dependency kind.
Static stylesheet reads use exact paths. The extractor never executes the
script or opens a resource named by a URL. No module suffixes, directory
indexes, or aliases are tried for missing stylesheets.
Named `node:fs` imports may rename `readFileSync`. The analyzer skips the
script region when another declaration could shadow that binding or `URL`,
even if the declaration is nested. Escaped paths, query strings, fragments
and computed URLs are outside this rule.
`SourceTrace` keeps repository path, language, extractor, and line range;
`SnapshotWitness` covers the exact selected source paths and contents. Do not
put dynamic content roots or production content records in the witness.

## Versioning and corpus

Changes to grammar versions, path-selection rules, symbol identity, edge
meaning, or serialized fact shape invalidate extraction cache entries. Bump
the extractor contract/version used by cache keys when any such behavior
changes. Schema kind/relationship additions need a new schema version and
fixtures for old-reader behavior; do not silently reinterpret existing kinds.

See [`../testdata/web/README.md`](../testdata/web/README.md) for the synthetic
corpus and expected path/edge matrix.

## Verification

Run the portable tests from the Elements workspace.

```sh
cargo test -p elements-core --lib web::
cargo test -p elements-app --lib web
cargo test -p elements-app --test scaffold_corpus web_corpus
cargo test -p elements-cli --test web_scaffold
```

For HF-Site revision `007209a`, the fresh and upgraded scaffolds each covered
162 inputs. They retained the 7 Python and 55 fixture files and added 29 Astro,
22 TypeScript, 45 JavaScript, 2 CSS and 2 configuration files. Both graphs
had 21 route templates, 170 import edges and 7 type-reference edges before
static stylesheet read support. The additional edge from `concepts/review.mjs`
to `concepts/review.css` brings the import count to 171. Twelve
files referenced the findings collection. These counts describe that revision
only. Compare paths and edge endpoints when checking another revision.

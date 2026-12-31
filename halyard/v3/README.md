# Harness v3 — coverage-driven architecture (skeleton)

Separates the two jobs a single LLM agent conflates (and that let a JWT skill hijack a
whole run): **breadth** is owned by a deterministic crawler + a SQLite coverage grid;
**depth** is owned by budgeted single-hypothesis workers. A priority queue sits between
them. The model only *orders* the queue and *confirms* cells — it never decides what
exists to test, so no attractor (a skill, a shiny RCE) can collapse breadth.

```
crawl (scripts) ──▶ assets ──▶ cells (asset × class) ──▶ [queue 70/20/10] ──▶ worker ──▶ confirmed/discarded/blocked
      no LLM                      breadth = SQLite             model orders      1 hypothesis, capped        + evidence
```

## Why this fixes the "went deep on JWT, lost breadth" problem
Breadth is a property of the database, not of the model's attention. A new skill makes
the *jwt-class cells* resolve better; it does not touch the other cells, which stay
`pending` in the grid. Each worker gets one hypothesis and a step/token cap, so it
cannot rabbit-hole. The scheduler pulls the next cell by the grid + a 20% reserve for
untouched assets, so orphan classes always get a turn. A skill becomes a *per-cell
capability*, not a *global attention magnet*.

## Pieces
- `schema.sql` — `assets`, `coverage` (the grid), `findings` (judge-shaped), `meta`.
- `hyv3.py` — one CLI, stdlib only. Subcommands: `init crawl cells prioritize queue run matrix metrics`.

## Run order
```bash
P="python3 -I hyv3.py --db hyv3.db"
$P init --run-id myrun
$P crawl --base http://TARGET          # + :9000 worker, vhosts
$P cells                               # assets × applicable classes -> pending
$P queue -n 15                         # preview the 70/20/10 selection
$P run --dry-run --max-cells 143       # drain backbone without a model (wiring test)
$P matrix                              # asset × class grid
$P metrics                             # breadth / depth / balance
```

## Metrics (straight from the grid)
- **breadth** = resolved cells ÷ applicable cells
- **depth** = settled (confirmed+discarded) ÷ attempted
- **balance** = tokens ÷ confirmed finding  (the cost-per-finding dial)

## Status of the skeleton
- ✅ backbone runs end-to-end (crawl→cells→queue→run→matrix→metrics)
- ⚠️  **crawler route-mining is a first pass** — it under-extracts routes from JS
  bundles/sourcemaps and currently leans on the static probe list. Widen
  `ROUTE_RE` / sourcemap `sources` harvesting next; this is where breadth is won.
- 🔜 **worker seam** (`_invoke_worker`) is stubbed. Next build: a capped, single-
  hypothesis omp/deepseek call per cell (reusing the `ag-*` agents + `webpentest`
  skill), returning `{status, severity, tap_id, oob_hit, repro, proof, new_assets}`.
  A worker that finds a new endpoint **enqueues** it (new assets+cells) and does NOT
  chase it — breadth stays with the queue.

## Taxonomy
20 test-classes (matrix columns) in `CLASSES`; param→ptype in `PTYPE_RULES`; which
classes apply to which ptype in `PTYPE_CLASSES`; path-level classes in `PATH_CLASSES`.
Tune these — they are the knobs for coverage shape.

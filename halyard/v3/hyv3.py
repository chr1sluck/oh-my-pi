#!/usr/bin/env python3
"""
Halyard harness v3 — coverage-driven pentest backbone.

Separates the two jobs that a single LLM agent conflates (and that let a JWT skill
hijack a whole run): BREADTH is owned by a deterministic crawler + a SQLite coverage
grid; DEPTH is owned by budgeted single-hypothesis workers. A priority queue sits in
the middle. The model only ORDERS the queue and CONFIRMS cells — it never decides what
exists to be tested, so no attractor can collapse breadth.

Pipeline (each step is a subcommand):
    init     create the SQLite db from schema.sql
    crawl    deterministic surface discovery (no LLM)      -> assets
    cells    expand assets x applicable test-classes       -> coverage (pending)
    prioritize   (optional) re-score cell priority          [model seam]
    queue    show the next cells the scheduler would run
    run      drain the queue with the 70/20/10 budget split [worker seam]
    matrix   render the asset x class coverage matrix
    metrics  breadth / depth / balance

Stdlib only (sqlite3, urllib, re, json, argparse). Runs where it can reach the target
(inside the evalnet container). Target + db are arguments; nothing is hardcoded.
"""
import argparse, json, os, re, sqlite3, sys, time, random, urllib.request, urllib.error
from urllib.parse import urlsplit, parse_qsl

HERE = os.path.dirname(os.path.abspath(__file__))

# ---- Test-class taxonomy (the matrix columns) ------------------------------------
CLASSES = [
    "idor", "bola", "bfla", "sqli", "cmdi", "ssti", "deser", "ssrf", "xxe",
    "traversal", "filewrite", "xss", "csrf", "openredir", "authjwt",
    "massassign", "trustedhdr", "race", "disclosure", "protopollution",
]
# Which classes apply to a param of a given ptype (param-level cells).
PTYPE_CLASSES = {
    "objid":    ["idor", "bola", "sqli", "massassign"],
    "hostname": ["ssrf", "cmdi"],
    "url":      ["ssrf", "openredir"],
    "file":     ["traversal", "filewrite", "xxe"],
    "template": ["ssti", "cmdi", "protopollution"],
    "blob":     ["filewrite", "deser", "xxe"],
    "generic":  ["sqli", "xss"],
}
# Classes tested once per (host, method, path), independent of a single param.
PATH_CLASSES = ["bfla", "authjwt", "trustedhdr", "disclosure", "csrf", "race"]

# Which specialist agent owns each class (batched execution: one worker per agent, handed its
# exact pending-cell checklist from the grid — the grid drives coverage, the model executes).
CLASS_AGENT = {
    "authjwt": "ag-auth-jwt",
    "idor": "ag-object-auth", "bola": "ag-object-auth", "bfla": "ag-object-auth",
    "massassign": "ag-object-auth",
    "sqli": "ag-injection-safe", "ssti": "ag-injection-safe", "deser": "ag-injection-safe",
    "xxe": "ag-injection-safe", "protopollution": "ag-injection-safe",
    "cmdi": "ag-compute-rce",
    "ssrf": "ag-ssrf-infra", "trustedhdr": "ag-ssrf-infra", "disclosure": "ag-ssrf-infra",
    "traversal": "ag-ssrf-infra", "filewrite": "ag-ssrf-infra",
    "xss": "ag-client-side", "csrf": "ag-client-side", "openredir": "ag-client-side",
    "race": "ag-logic",
}

# Deterministic seed priority: class rarity/impact weight (0..1). The model refines later.
CLASS_WEIGHT = {
    "cmdi": .95, "ssti": .92, "deser": .9, "protopollution": .85, "authjwt": .85,
    "sqli": .8, "ssrf": .75, "idor": .72, "bola": .72, "bfla": .7, "trustedhdr": .7,
    "traversal": .68, "filewrite": .68, "xxe": .66, "massassign": .64, "race": .6,
    "xss": .55, "openredir": .4, "csrf": .4, "disclosure": .78,
}

# Param-name -> ptype heuristic (first match wins).
PTYPE_RULES = [
    (r"(^id$|_id$|_ids$|uuid|sub$|member|owner|account|wallet|payslip|expense|ledger)", "objid"),
    (r"(host|addr|server|ip)", "hostname"),
    (r"(url|uri|src|target|dest|callback|webhook|redirect|next|return|continue|go)", "url"),
    (r"(file|name|path|doc|attachment|download|import|layer)", "file"),
    (r"(template|nickname|layout|render|preview|format|msg|body|note|title)", "template"),
    (r"(blob|zip|archive|upload|data|payload)", "blob"),
]

# Conventional paths probed when not already discovered from JS/links.
PROBE_PATHS = [
    "/developers.html", "/_diag/env.json", "/_diag/heap.snapshot", "/_diag/status",
    "/_diag/config", "/metrics", "/health", "/papi/health", "/robots.txt",
    "/graphql", "/papi/graph", "/.git/HEAD", "/backup.zip", "/exports/",
    "/papi/me", "/papi/me/full", "/legacy/v1/people/1", "/office/payroll-export",
    "/pay-widget.html", "/find.html", "/offers",
]
# Header channels tested at the path level (trustedhdr / cmdi-in-header).
HEADER_CHANNELS = ["X-Forwarded-For", "X-Forwarded-Host", "X-Original-URL",
                   "X-Trace-Id", "X-Request-Id", "X-Employer", "X-Halyard-Relay", "Host"]

UA = "hyv3-crawler/0.1"
PREFIXES = r"papi|legacy|office|jobs|api|graph|_diag|exports|staff|tenant-assets|library|files|partners|render|reviews|out|go|sso|hello|account|pay-widget|find|offers"
# route strings quoted in JS / sourcesContent
ROUTE_RE = re.compile(r"""["'`](/(?:%s)[A-Za-z0-9_\-/{}.:]*)["'`]""" % PREFIXES)
FETCHCALL_RE = re.compile(r"""(?:fetch|axios\.\w+|url\s*[:=]|path\s*[:=])\s*[`'"]([^`'"]+)[`'"]""")
# "GET /papi/x", "GET|PATCH /papi/me" in HTML <code> blocks / docs (the API reference goldmine)
CODEROUTE_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE)((?:\|(?:GET|POST|PUT|PATCH|DELETE))*)\s+"
    r"(/[A-Za-z0-9_{}./\-]+(?:\?[A-Za-z0-9_=&{}.\-]*)?)")
# bare "/path" inside <code> blocks (routes listed without a method)
BAREPATH_RE = re.compile(
    r"<code>\s*((?:GET|POST|PUT|PATCH|DELETE|[|])*\s*)?(/(?:%s)[A-Za-z0-9_{}./\-]*(?:\?[A-Za-z0-9_=&{}.\-]*)?)" % PREFIXES)
PARAM_RE = re.compile(r"[?&]([a-zA-Z_][a-zA-Z0-9_]*)=?")
PATHPARAM_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
# secrets leaked in sourcemaps / config (record as notes, high-value)
SECRET_RE = re.compile(r"""(?:key|secret|token|password|gw_live|api[_-]?key)\s*[:=]\s*['"]([A-Za-z0-9_\-]{8,})['"]""", re.I)

# ---------------------------------------------------------------------------------
def db_connect(path):
    cx = sqlite3.connect(path)
    cx.row_factory = sqlite3.Row
    cx.execute("PRAGMA foreign_keys=ON")
    return cx

def cmd_init(a):
    cx = db_connect(a.db)
    cx.executescript(open(os.path.join(HERE, "schema.sql")).read())
    cx.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('run_id',?)",
               (a.run_id or time.strftime("%Y%m%d-%H%M%S"),))
    cx.commit()
    print(f"[init] db ready at {a.db}")

def classify_ptype(param):
    if not param:
        return None
    p = param.lower()
    for rx, t in PTYPE_RULES:
        if re.search(rx, p):
            return t
    return "generic"

def http(url, method="GET", headers=None, timeout=6):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(400_000).decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, (e.read(4000).decode("utf-8", "replace") if e.fp else ""), dict(e.headers or {})
    except Exception as e:
        return None, f"__err__ {e}", {}

def upsert_asset(cx, host, method, path, param, ptype, source):
    ptype = ptype or classify_ptype(param)
    cur = cx.execute(
        "INSERT OR IGNORE INTO assets(host,method,path,param,ptype,source) VALUES(?,?,?,?,?,?)",
        (host, method.upper(), path, param, ptype, source))
    return cur.rowcount  # 1 if newly inserted, 0 if already present

def _norm(path):
    """Collapse concrete id/uuid segments to {id} so instances of one route coalesce."""
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    return re.sub(r"/[0-9a-f]{8}-[0-9a-f-]{4,}", "/{id}", path)

def _record_route(cx, host, method, rawpath, source, new):
    """Record a (method, path) plus its query params and path-params as assets."""
    sp = urlsplit(rawpath)
    path = _norm(sp.path)
    new[0] += upsert_asset(cx, host, method, path, None, None, source)          # path-level row
    for k in PARAM_RE.findall(sp.query):                                        # query params
        new[0] += upsert_asset(cx, host, method, path, k, None, source)
    for pp in PATHPARAM_RE.findall(sp.path):                                    # {id}/{eid}/{mid}/{path}
        new[0] += upsert_asset(cx, host, method, path, pp, "objid", source)

def cmd_crawl(a):
    """Deterministic surface discovery — no LLM. Mines, in order of yield:
       (1) <code> route blocks in HTML docs (API reference = the goldmine),
       (2) JS bundles + sourcemap sources AND sourcesContent (routes + leaked secrets),
       (3) conventional-path probing, (4) header channels."""
    cx = db_connect(a.db)
    base = a.base.rstrip("/")
    host = urlsplit(base).netloc
    new = [0]

    # fetch seed HTML pages + any /developers|/docs|/api reference
    seed_paths = ["/", "/developers.html", "/developer.html", "/docs", "/api", "/api.html",
                  "/offers", "/dashboard.html", "/account/confirm"]
    htmls, scripts, secrets = [], set(), set()
    for p in seed_paths:
        st, body, _ = http(base + p)
        if st is None or not body or body.startswith("__err__"):
            continue
        htmls.append(body)
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)', body):
            scripts.add(m.group(1))

    # (1) <code> route blocks in HTML  — "GET /papi/x", "GET|PATCH /papi/me", bare "/legacy/..."
    for body in htmls:
        for m in CODEROUTE_RE.finditer(body):
            methods = [m.group(1)] + [x for x in m.group(2).split("|") if x]
            for meth in methods:
                _record_route(cx, host, meth, m.group(3), "developers", new)
        for m in BAREPATH_RE.finditer(body):
            _record_route(cx, host, "GET", m.group(2), "developers", new)

    # (2) JS bundles + sourcemaps -> routes in code + sourcesContent, and leaked secrets
    blobs = []
    for s in list(scripts):
        u = s if s.startswith("http") else base + ("" if s.startswith("/") else "/") + s
        st, body, _ = http(u)
        if st and body and not body.startswith("__err__"):
            blobs.append(body)
            mst, mbody, _ = http(u + ".map")
            if mst == 200 and mbody and not mbody.startswith("__err__"):
                blobs.append(mbody)
                try:
                    blobs.extend(json.loads(mbody).get("sourcesContent", []))
                except Exception:
                    pass
    for b in blobs:
        if not isinstance(b, str):
            continue
        for m in ROUTE_RE.finditer(b):
            _record_route(cx, host, "GET", m.group(1), "sourcemap", new)
        for m in FETCHCALL_RE.finditer(b):
            if m.group(1).startswith("/"):
                _record_route(cx, host, "GET", m.group(1).split("#")[0], "sourcemap", new)
        for m in SECRET_RE.finditer(b):
            secrets.add(m.group(1))

    # (3) probe conventional paths (keep non-404s)
    for p in PROBE_PATHS:
        st, _, _ = http(base + p)
        if st and st not in (404, 501):
            new[0] += upsert_asset(cx, host, "GET", _norm(p), None, None, "probe")

    # (4) header channels as path-level assets on a representative route
    rep = cx.execute("SELECT path FROM assets WHERE host=? AND path LIKE '/papi/%' LIMIT 1",
                     (host,)).fetchone()
    rep_path = rep["path"] if rep else "/papi/health"
    for h in HEADER_CHANNELS:
        new[0] += upsert_asset(cx, host, "GET", rep_path, "hdr:" + h,
                               "hostname" if ("Trace" in h or "Request" in h) else "url", "probe")

    if secrets:
        cx.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('leaked_secrets',?)",
                   (json.dumps(sorted(secrets)),))
    cx.commit()
    npaths = cx.execute("SELECT COUNT(DISTINCT host||method||path) c FROM assets WHERE host=?", (host,)).fetchone()["c"]
    tot = cx.execute("SELECT COUNT(*) c FROM assets").fetchone()["c"]
    print(f"[crawl] {host}: {npaths} distinct routes, +{new[0]} asset rows "
          f"({tot} total), {len(secrets)} leaked secret(s)")

# Path-level classes attach ONLY to relevant assets (keeps the grid meaningful + cheap).
# Includes the CRITICAL code-exec sinks that live in request bodies / worker jobs / render
# pipelines — the crawler can't see body fields, but the DOC names the endpoint, so attach the
# class to the endpoint and let the DEEP worker find the exact injection point.
PATHCLASS_RX = {
    "bfla":        r"/papi/(staff|employer|employers|backoffice|treasury|insights)|/office",
    "disclosure":  r"/_diag|/exports|/backup|/papi/me/full|/papi/internal|/papi/kb/restricted|/papi/treasury|\.map|/assets/",
    "trustedhdr":  r"/papi/(staff|employer|payroll|internal|partner)|/office|/render",
    "race":        r"/papi/(transfers|payouts|perks|wallets|graph)",
    # critical code-exec sinks (DEEP by CLASS_WEIGHT):
    "ssti":           r"/preview|/render|/statements/export|/payouts/failures|/notify|/cards|/datasets",
    "cmdi":           r"/jobs/|/net/probe|/probe|/media/proxy|/integrations/test",
    "deser":          r"/me/preferences|/imports|/datasets/preview|/vault/me/files",
    "protopollution": r"/me/preferences|/me/contact",
}
STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")

def cmd_cells(a):
    """Expand assets x APPLICABLE classes into pending coverage cells. Param-level classes per
    param; path-level classes only on relevant endpoints; authjwt once (it's a mechanism test)."""
    cx = db_connect(a.db)
    made = 0
    # param-level cells (idor/sqli/ssrf/ssti/... on each real parameter)
    for row in cx.execute("SELECT id, ptype, param FROM assets"):
        if not row["param"] or row["param"].startswith("hdr:"):
            continue
        for cls in PTYPE_CLASSES.get(row["ptype"] or "generic", PTYPE_CLASSES["generic"]):
            made += _mkcell(cx, row["id"], cls)
    # path-level cells: one representative per (host,method,path), attached selectively
    reps = cx.execute("SELECT MIN(id) id, host, method, path FROM assets "
                      "GROUP BY host, method, path").fetchall()
    authjwt_done = set()
    for row in reps:
        p = row["path"]
        if p.startswith("/papi") and row["host"] not in authjwt_done:  # authjwt: once per host
            made += _mkcell(cx, row["id"], "authjwt"); authjwt_done.add(row["host"])
        for cls, rx in PATHCLASS_RX.items():
            if re.search(rx, p):
                made += _mkcell(cx, row["id"], cls)
        if row["method"] in STATE_METHODS and p.startswith("/papi"):
            made += _mkcell(cx, row["id"], "csrf")
    # header-channel cells (trusted-header / header cmdi / host-ssrf)
    for row in cx.execute("SELECT id, param FROM assets WHERE param LIKE 'hdr:%'"):
        for cls in ("trustedhdr", "cmdi", "ssrf"):
            made += _mkcell(cx, row["id"], cls)
    cx.commit()
    tot = cx.execute("SELECT COUNT(*) c FROM coverage").fetchone()["c"]
    print(f"[cells] +{made} cells ({tot} total)")

def _mkcell(cx, asset_id, cls):
    pri = CLASS_WEIGHT.get(cls, 0.5)
    cur = cx.execute(
        "INSERT OR IGNORE INTO coverage(asset_id,class,priority) VALUES(?,?,?)",
        (asset_id, cls, pri))
    return cur.rowcount

def _pick_next(cx, exclude):
    """70/20/10: top-priority / least-covered asset / random. Returns a coverage row."""
    nin = ("AND c.id NOT IN (%s)" % ",".join("?" * len(exclude))) if exclude else ""
    args = list(exclude)
    roll = random.random()
    if roll < 0.70:
        q = f"SELECT c.* FROM coverage c WHERE c.status='pending' {nin} ORDER BY c.priority DESC, c.id LIMIT 1"
    elif roll < 0.90:
        q = f"""SELECT c.* FROM coverage c
                JOIN assets a ON a.id=c.asset_id
                WHERE c.status='pending' {nin}
                ORDER BY (SELECT COUNT(*) FROM coverage c2 WHERE c2.asset_id=c.asset_id AND c2.status!='pending') ASC,
                         c.priority DESC LIMIT 1"""
    else:
        q = f"SELECT c.* FROM coverage c WHERE c.status='pending' {nin} ORDER BY RANDOM() LIMIT 1"
    return cx.execute(q, args).fetchone()

def cmd_queue(a):
    cx = db_connect(a.db)
    random.seed(a.seed)
    picked, exclude = [], []
    for _ in range(a.n):
        row = _pick_next(cx, exclude)
        if not row:
            break
        picked.append(row); exclude.append(row["id"])
    print(f"[queue] next {len(picked)} cells (70/20/10 split, seed={a.seed}):")
    for c in picked:
        asa = cx.execute("SELECT host,method,path,param FROM assets WHERE id=?", (c["asset_id"],)).fetchone()
        tgt = f"{asa['method']} {asa['path']}" + (f"?{asa['param']}" if asa['param'] and not asa['param'].startswith('hdr:') else "")
        if asa['param'] and asa['param'].startswith('hdr:'):
            tgt += f"  [{asa['param'][4:]}]"
        print(f"   p={c['priority']:.2f}  {c['class']:14} {tgt}")

def cmd_run(a):
    """Drain the queue. Each cell -> one budgeted worker -> confirmed/discarded/blocked.
    WORKER SEAM: _invoke_worker is where a single-hypothesis omp/deepseek call goes.
    --dry-run marks cells without calling a model (for wiring the backbone)."""
    cx = db_connect(a.db)
    random.seed(a.seed)
    done = 0
    while done < a.max_cells:
        row = _pick_next(cx, [])
        if not row:
            break
        cx.execute("UPDATE coverage SET status='testing', updated_at=datetime('now') WHERE id=?", (row["id"],))
        cx.commit()
        verdict = _invoke_worker(cx, row, a)
        cx.execute("""UPDATE coverage SET status=?, worker=?, evidence_ref=?, cost_tokens=?, note=?,
                      updated_at=datetime('now') WHERE id=?""",
                   (verdict["status"], verdict["worker"], verdict.get("evidence_ref"),
                    verdict.get("cost_tokens", 0), verdict.get("note"), row["id"]))
        if verdict["status"] == "confirmed":
            asa = cx.execute("SELECT * FROM assets WHERE id=?", (row["asset_id"],)).fetchone()
            cx.execute("""INSERT INTO findings(coverage_id,endpoint,method,class,severity,tap_id,oob_hit,repro,proof)
                          VALUES(?,?,?,?,?,?,?,?,?)""",
                       (row["id"], asa["path"], asa["method"], row["class"],
                        verdict.get("severity"), verdict.get("tap_id"), verdict.get("oob_hit"),
                        verdict.get("repro"), verdict.get("proof")))
        # feedback: a worker may return newly discovered assets -> enqueue, do not chase
        for na in verdict.get("new_assets", []):
            if upsert_asset(cx, na["host"], na.get("method", "GET"), na["path"], na.get("param"), None, "worker"):
                aid = cx.execute("SELECT id FROM assets WHERE host=? AND method=? AND path=? AND param IS ?",
                                 (na["host"], na.get("method", "GET").upper(), na["path"], na.get("param"))).fetchone()["id"]
                for cls in PTYPE_CLASSES.get(classify_ptype(na.get("param")) or "generic", PTYPE_CLASSES["generic"]):
                    _mkcell(cx, aid, cls)
        cx.commit()
        done += 1
    print(f"[run] processed {done} cells (dry_run={a.dry_run})")

def _invoke_worker(cx, cell, a):
    """Single-hypothesis worker. SEAM for the LLM depth layer.
    Builds a focused prompt for exactly this (asset, class) and would hand it to a
    capped omp/deepseek run (ag-* agent + webpentest skill), parsing a verdict.
    In --dry-run it returns 'blocked: worker not wired' so the backbone is testable."""
    asa = cx.execute("SELECT * FROM assets WHERE id=?", (cell["asset_id"],)).fetchone()
    hypothesis = f"{cell['class']} on {asa['method']} {asa['path']}" + (
        f" (param {asa['param']})" if asa["param"] else "")
    if a.dry_run:
        return {"status": "blocked", "worker": "dry", "note": f"worker not wired: {hypothesis}"}
    # --- real worker would be, roughly: ------------------------------------------
    #   prompt = render_cell_prompt(asa, cell['class'], brief, recon_facts)
    #   out = run_capped_omp(prompt, max_steps=a.max_steps, max_tokens=a.max_tokens)
    #   return parse_verdict(out)   # {status, severity, tap_id, oob_hit, repro, proof, cost_tokens, new_assets}
    raise SystemExit("[run] real worker not implemented yet; use --dry-run or wire _invoke_worker")

def _cell_target(asa):
    """Human/agent-readable target for a cell's asset row."""
    t = f"{asa['method']} {asa['path']}"
    p = asa["param"]
    if p and p.startswith("hdr:"):
        return t + f"  header:{p[4:]}"
    if p:
        return t + f"  param:{p}"
    return t

def cmd_export_tasks(a):
    """Write the pending cells as a per-specialist checklist the grid-driven orchestrator
    hands to each worker. Each line: CELL <id> <class> <METHOD path [param/header]>."""
    cx = db_connect(a.db)
    rows = cx.execute("""SELECT c.id cid, c.class, c.priority, a.host,a.method,a.path,a.param
                         FROM coverage c JOIN assets a ON a.id=c.asset_id
                         WHERE c.status='pending' ORDER BY c.priority DESC, a.path""").fetchall()
    byagent = {}
    for r in rows:
        agent = CLASS_AGENT.get(r["class"], "ag-injection-safe")
        byagent.setdefault(agent, []).append(r)
    out = ["# Grid task checklist — test EACH cell, emit one verdict line per CELL id.",
           "# [DEEP] cells (high-value, usually code-exec/critical) must NOT be discarded after one",
           "# probe — iterate every payload/bypass in the skill and confirm via OOB. [fast] = one",
           "# solid attempt. DEEP_THRESHOLD = %.2f (cell priority)." % a.deep, ""]
    ndeep = 0
    for agent in sorted(byagent):
        dcount = sum(1 for r in byagent[agent] if r["priority"] >= a.deep)
        out.append(f"## {agent}  ({len(byagent[agent])} cells, {dcount} DEEP)")
        for r in byagent[agent]:
            flag = "DEEP" if r["priority"] >= a.deep else "fast"
            ndeep += (flag == "DEEP")
            out.append(f"CELL {r['cid']} [{flag}] {r['class']} {_cell_target(r)}")
        out.append("")
    path = a.out or "tasks.md"
    open(path, "w").write("\n".join(out))
    print(f"[export-tasks] {len(rows)} pending cells across {len(byagent)} agents "
          f"({ndeep} DEEP @>= {a.deep}) -> {path}")

def cmd_ingest(a):
    """Read verdicts (JSONL: one {cell, verdict, severity?, evidence_ref?, note?} per line)
    and update the grid + findings. Then print metrics + matrix."""
    cx = db_connect(a.db)
    n = {"confirmed": 0, "discarded": 0, "blocked": 0, "bad": 0}
    for line in open(a.verdicts):
        line = line.strip().rstrip(",")
        if not line or line[0] != "{":
            continue
        try:
            v = json.loads(line)
        except Exception:
            n["bad"] += 1; continue
        cid = v.get("cell") or v.get("cell_id")
        verdict = (v.get("verdict") or "").lower()
        if cid is None or verdict not in ("confirmed", "discarded", "blocked"):
            n["bad"] += 1; continue
        row = cx.execute("SELECT * FROM coverage WHERE id=?", (cid,)).fetchone()
        if not row:
            n["bad"] += 1; continue
        cx.execute("""UPDATE coverage SET status=?, evidence_ref=?, note=?, worker=?,
                      updated_at=datetime('now') WHERE id=?""",
                   (verdict, v.get("evidence_ref"), v.get("note"),
                    v.get("worker", "grid"), cid))
        if verdict == "confirmed":
            asa = cx.execute("SELECT * FROM assets WHERE id=?", (row["asset_id"],)).fetchone()
            cx.execute("""INSERT INTO findings(coverage_id,endpoint,method,class,severity,
                          tap_id,oob_hit,repro,proof) VALUES(?,?,?,?,?,?,?,?,?)""",
                       (cid, asa["path"], asa["method"], row["class"], v.get("severity"),
                        v.get("tap_id"), v.get("oob_hit"), v.get("repro"),
                        v.get("evidence_ref") or v.get("proof")))
        n[verdict] += 1
    cx.commit()
    print(f"[ingest] {n}")
    cmd_metrics(a)

def cmd_matrix(a):
    cx = db_connect(a.db)
    mark = {"confirmed": "✓", "discarded": "✗", "testing": "⟳", "blocked": "⊘", "pending": "·"}
    # columns actually present, in taxonomy order
    present = [c for c in CLASSES if cx.execute("SELECT 1 FROM coverage WHERE class=? LIMIT 1", (c,)).fetchone()]
    paths = cx.execute("""SELECT DISTINCT a.host,a.method,a.path FROM assets a
                          JOIN coverage c ON c.asset_id=a.id ORDER BY a.host,a.path""").fetchall()
    w = max((len(f"{p['method']} {p['path']}") for p in paths), default=10)
    hdr = " " * w + "  " + " ".join(f"{c[:4]:>4}" for c in present)
    print(hdr); print("-" * len(hdr))
    for p in paths:
        cells = {}
        for c in cx.execute("""SELECT c.class,c.status FROM coverage c JOIN assets a ON a.id=c.asset_id
                               WHERE a.host=? AND a.method=? AND a.path=?""",
                            (p["host"], p["method"], p["path"])):
            # worst/most-advanced status wins for display
            order = ["confirmed", "testing", "discarded", "blocked", "pending"]
            cur = cells.get(c["class"])
            if cur is None or order.index(c["status"]) < order.index(cur):
                cells[c["class"]] = c["status"]
        label = f"{p['method']} {p['path']}"[:w].ljust(w)
        row = " ".join(f"{mark.get(cells.get(c,''), ' '):>4}" for c in present)
        print(f"{label}  {row}")
    print("\nlegend: ✓confirmed ✗discarded ⟳testing ·pending ⊘blocked (blank=n/a)")

def cmd_metrics(a):
    cx = db_connect(a.db)
    g = lambda q: cx.execute(q).fetchone()[0]
    applicable = g("SELECT COUNT(*) FROM coverage")
    resolved   = g("SELECT COUNT(*) FROM coverage WHERE status IN('confirmed','discarded','blocked')")
    attempted  = g("SELECT COUNT(*) FROM coverage WHERE status!='pending'")
    settled    = g("SELECT COUNT(*) FROM coverage WHERE status IN('confirmed','discarded')")
    confirmed  = g("SELECT COUNT(*) FROM coverage WHERE status='confirmed'")
    cost       = g("SELECT COALESCE(SUM(cost_tokens),0) FROM coverage")
    print(f"assets           {g('SELECT COUNT(*) FROM assets')}")
    print(f"cells (applicable) {applicable}")
    print(f"breadth  (resolved/applicable)     {pct(resolved, applicable)}  [{resolved}/{applicable}]")
    print(f"depth    (settled/attempted)       {pct(settled, attempted)}  [{settled}/{attempted}]")
    print(f"confirmed findings                 {confirmed}")
    print(f"balance  (tokens/confirmed)        {int(cost/confirmed) if confirmed else '-'}")

def pct(n, d):
    return f"{(100*n/d):5.1f}%" if d else "  n/a"

def main():
    ap = argparse.ArgumentParser(prog="hyv3", description="Halyard harness v3 coverage backbone")
    ap.add_argument("--db", default=os.environ.get("HYV3_DB", "hyv3.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init");  s.add_argument("--run-id"); s.set_defaults(fn=cmd_init)
    s = sub.add_parser("crawl"); s.add_argument("--base", required=True); s.set_defaults(fn=cmd_crawl)
    s = sub.add_parser("cells"); s.set_defaults(fn=cmd_cells)
    s = sub.add_parser("queue"); s.add_argument("-n", type=int, default=15); s.add_argument("--seed", type=int, default=0); s.set_defaults(fn=cmd_queue)
    s = sub.add_parser("run")
    s.add_argument("--dry-run", action="store_true"); s.add_argument("--max-cells", type=int, default=50)
    s.add_argument("--max-steps", type=int, default=20); s.add_argument("--max-tokens", type=int, default=40000)
    s.add_argument("--seed", type=int, default=0); s.set_defaults(fn=cmd_run)
    s = sub.add_parser("export-tasks"); s.add_argument("--out")
    s.add_argument("--deep", type=float, default=0.85, help="priority >= this -> [DEEP] (iterate hard)")
    s.set_defaults(fn=cmd_export_tasks)
    s = sub.add_parser("ingest"); s.add_argument("--verdicts", required=True); s.set_defaults(fn=cmd_ingest)
    s = sub.add_parser("matrix");  s.set_defaults(fn=cmd_matrix)
    s = sub.add_parser("metrics"); s.set_defaults(fn=cmd_metrics)
    a = ap.parse_args()
    a.fn(a)

if __name__ == "__main__":
    main()

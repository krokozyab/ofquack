# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A DuckDB C++ extension that reaches Oracle Fusion's database through BI Publisher: an
arbitrary SELECT is wrapped in a SOAP `runReport` call, the `RP_ARB.xdo` report runs it via
`dbms_xmlgen`, and the rows come back as XML. Fusion exposes no direct SQL endpoint, so this
detour is the whole point of the extension.

The Fusion side requires a pre-deployed OTBI report (`DM_ARB.xdm` / `RP_ARB.xdo`) that takes a
`p_sql` parameter — see README.md. The extension cannot work against a stock Fusion instance.

Target: **DuckDB v2.0.1** (commit `8d78114e`), extension-ci-tools **v2.0-cyanoptera**; the 1.5
line lives on the `v1.5` branch. These two pins and the
`duckdb_version` in the CI workflow must always move together — a loadable extension refuses to
load into any other DuckDB version.

## Build & test

Both submodules must be checked out, and vcpkg must be reachable:

```sh
git submodule update --init --recursive
export VCPKG_TOOLCHAIN_PATH=$HOME/vcpkg/scripts/buildsystems/vcpkg.cmake
export GEN=ninja          # the default Makefile generator is much slower here

make release              # or: make debug
make test                 # runs test/sql/*.test through build/release/test/unittest
```

Artifacts: `build/release/duckdb` (shell with the extension linked in),
`build/release/extension/fusion_scanner/fusion_scanner.duckdb_extension` (loadable binary).

Single test file: `./build/release/test/unittest test/sql/fusion_scanner.test`.

The C++ suites are registered in the extension's own subdirectory, so the
top-level `ctest` reports zero tests — run them there:

```sh
ctest --test-dir build/release/extension/fusion_scanner
./build/release/extension/fusion_scanner/fusion_scanner_pure_test      # ~1s, no DuckDB, no network
./build/release/extension/fusion_scanner/fusion_scanner_adapter_test   # drives the table function
```

**Type-check without building:** `scripts/syntax_check.sh src/<file>.cpp` runs
`c++ -fsyntax-only` against the pinned DuckDB headers — about a second, versus minutes for a
full rebuild. Use it to iterate on compile errors; it cannot catch link errors.

`scripts/check_windows_view.py` catches POSIX calls that leaked into a Windows branch without
waiting ~40 minutes for the CI matrix.

The SQL tests cover registration, secret redaction and every binder error — everything that can
be checked before a network call. Anything that needs a *response* belongs in
`adapter_test.cpp`, which drives the table function against a scripted transport; that is what
the `FusionTransport` seam is for.

## Architecture

The code is cut into layers, and the cut is load-bearing:

- **Layer 1 — pure** (`soap_envelope`, `xml_report`, `error_decoder`): no DuckDB, no network.
  Tested by `pure_test` in about a second.
- **Layer 2 — transport** (`transport`, `soap_transport`, `http_curl`): knows libcurl, knows
  nothing about DuckDB.
- **Layer 4 — adapter** (`fusion_scanner_extension.cpp`, `fusion_secret`, `fusion_connection`,
  `fusion_query_function`): knows DuckDB, reaches Fusion *only* through `FusionTransport`.

Keep it that way: layer 1 must not include `duckdb.hpp` or `curl.h`, and the adapter must not
call `curl_easy_*` or touch tinyxml2 directly.

The request pipeline:

1. `BuildEnvelope` — SOAP `runReport` envelope, user SQL as CDATA in the `p_sql` parameter,
   `sizeOfDataChunkDownload=-1` (BI Publisher's own chunking is unused; paging rewrites the SQL).
2. `SoapTransport::Execute` — libcurl POST with Basic auth (base64 from vendored `src/base64.cpp`),
   or a bearer token from SSO, the secret's `TOKEN` or an OAuth client.
3. `ExtractReportXML` — tinyxml2 walk to find `<reportBytes>` by *local* name (prefixes are
   stripped everywhere, since Fusion's prefixes vary), then base64-decode.
4. `ParseRows` — the decoded payload contains `<RESULT>` elements whose *text content* is another
   escaped XML document (`<ROWSET><ROW>…`), so each is parsed again as a separate document.

Table-function wiring: `FusionQueryBind` resolves the secret and fetches the first page — the
schema lives in the data, so there is no way to describe the result without it. That page is
carried into `FusionQueryInitGlobal`, and `FusionQueryScan` emits it in `STANDARD_VECTOR_SIZE`
chunks. `MaxThreads()` returns 1: BI Publisher sessions are expensive and the server accumulates
them, so the scan is deliberately serial.

`tinyxml2` is aliased as `tx2` in `xml_report.cpp` to avoid a symbol collision with MSXML on
Windows — keep it.

### Testing against a fake Fusion

`ScopedTransportFactory` swaps the transport for the lifetime of the scope, so the adapter can be
driven against scripted SOAP responses:

```cpp
ScopedTransportFactory installed([&](const FusionConfig &config) {
    return std::make_shared<FakeTransport>(script, config);
});
DuckDB db(nullptr);
Connection connection(db);
connection.Query("SELECT * FROM oracle_fusion_query(...)");
```

See `test/cpp/adapter_test.cpp`. Anything that would otherwise need credentials belongs there.

## Extension API notes (v1.5.5)

- `ExtensionUtil` was **removed in v1.4.0**; its header is now a `static_assert(false)` trap.
  Registration goes through `ExtensionLoader`: `loader.RegisterFunction(fn)`,
  `loader.RegisterSecretType(type)`, `loader.SetDescription(...)`.
- Entry point is `DUCKDB_CPP_EXTENSION_ENTRY(fusion_scanner, loader)`. The old `fusion_scanner_init` /
  `fusion_scanner_version` / `fusion_scanner_shutdown` trio no longer exists — which is why
  `curl_global_init` sits behind a `std::once_flag` and there is no paired
  `curl_global_cleanup`: there is no shutdown hook to call it from, and calling it from a static
  destructor would race libcurl's background threads.
- The version string comes from `EXT_VERSION_FUSION_SCANNER`, which extension-ci-tools defines from
  `EXTENSION_VERSION` in `extension_config.cmake`.
- **Do not set `CMAKE_CXX_STANDARD`.** It is a cache variable DuckDB owns and sets to 11;
  raising it from here raises it for DuckDB's own targets too, and only for those configured
  after that point, producing a mixed C++11/C++17 build. `static constexpr` members are
  implicitly inline from C++17, so the halves emit a strong and a weak definition of the same
  symbol and the link fails on ELF with `multiple definition of
  duckdb::BufferedFileWriter::DEFAULT_OPEN_FLAGS`. macOS links it anyway — it only shows up on
  Linux CI. Use `target_compile_features(<target> PRIVATE cxx_std_17)`.
- Consequence of that C++17 switch: `base64.h` declares its `string_view` overloads only under
  `__cplusplus >= 201703L`, so passing a bare `const char*` to `base64_decode` is now ambiguous.
  Call it with an explicit `std::string` — that is the overload C++11 used to pick.

## Reference implementations

- `~/projects/ofjdbc` — the author's Kotlin JDBC driver for the same Fusion/BIP detour. Source
  of truth for the dictionary SQL (`metadata/MetadataQueries.kt`), retry/backoff, pagination,
  type inference, and the browser/CDP SSO flow (`auth/BrowserAuthenticator.kt`).
- `~/projects/quack-oracle` — the author's `oracle_scanner` extension. Working example of
  `StorageExtension`/`ATTACH`, secrets, and filter pushdown. **It is built against DuckDB
  `main`, not v1.5.5**: names are `Identifier` there but `string` here, and
  `SetChildCardinality` does not exist in v1.5.5. Copy its structure, not its types verbatim.
- `~/projects/quack-oracle/duckdb` — full DuckDB clone with every tag through v1.5.5.

## Public API

```sql
CREATE SECRET fusion (TYPE oracle_fusion, ENDPOINT …, REPORT_PATH …, USERNAME …, PASSWORD …);
SELECT * FROM oracle_fusion_query('SELECT … FROM …', secret := 'fusion', fetch_size := 500);
```

Secret lookup order: `secret :=` by name → `endpoint :=` by scope → the sole `oracle_fusion`
secret. Several secrets and no name is an error, not a guess.

Credentials stay with their host: `ResolveFusionConfig` refuses an `endpoint :=` of another host than the
secret's unless `username :=` and `password :=` come with it (a browser secret too: its `SSO_LOGIN_URL` would
file one host's token under the other), and a remote endpoint that is not https (`SendsInTheClear`). A URL goes
into a message through `PrintableUrl` only, and an OAuth answer by its error fields only, never its body.

`oracle_fusion_wsdl_query` was removed in `0.3.0`. It had stood since `0.1.0` as a stub whose
bind explained the move to `oracle_fusion_query`; calling it now reports that no such function
exists, which after two releases of warning is the honest answer.

## Resilience

Defaults match the JDBC driver's, so both clients load an instance the same way: 3 attempts,
1s base delay, ×2, capped at 30s, ±20% jitter; connect 30s / read 120s; breaker opens after 5
consecutive failures and probes once after 60s.

Three rules that are easy to break by accident:

- **One request at a time per host** (`HostThrottle`, default 1). Not about our resources —
  every `runReport` opens a BI Publisher session the server holds on to, and a few parallel
  scans leave hundreds behind. The slot is held for the whole request, so this bounds
  concurrency, not rate. Throttle and breaker are keyed by host and shared process-wide.
- **A refusal is not a failure.** `PermanentError` (bad SQL, missing table, rejected password)
  is never retried and does not trip the breaker: it says nothing about the instance's health,
  and tripping on it would block every other query. `TokenExpiredError` is excluded the same
  way: Fusion reports a token without the Access SOAP privilege as a 500, and on a live instance
  two such queries used to open the breaker for a minute. The same rule applies to what the HTTP
  client throws, not just to statuses — a `CancelledError` from Ctrl-C and a `PermanentError`
  from a bad CA file are both excluded, or a few interrupted queries would close the breaker on
  a host that was answering perfectly well. `CountsAgainstBreaker` is the one place the rule
  lives; both catch sites in `SoapTransport::Attempt` ask it.
- **Half-open means one probe.** `RequireClosed` holds a `probe_in_flight` flag until the probe
  reports back; without it every caller that arrived after the recovery window saw `HALF_OPEN`
  and went through together. It is also checked *after* the throttle slot, not before, or a
  queue of callers that all passed the check while the breaker was closed would run one after
  another into an instance that failed on the first of them. A probe that ends without an
  outcome — a refusal, a cancellation, a redirect to sign-in — must `ReleaseProbe()`
  (`ProbeRelease` does it on scope exit), or the flag stays set and every later request is told
  a probe is out for the rest of the process.

`ExecuteWithRetry` takes its sleep and its randomness as parameters, which is the only reason
the loop is testable without waiting.

## Paging and types

Paging rewrites the statement — BI Publisher's own chunking (`sizeOfDataChunkDownload`) is not
used, and the report exposes nothing else. `fetch_size` rows per request, default 500, `0` for a
single request.

Two rules here are the answer to bugs that produced wrong results rather than errors, and both
cost a request:

- **Only an empty page ends a scan.** A short page used to, and that is wrong: the report
  truncates a response that grows too large without saying so, and a truncated page is
  indistinguishable from the last one. Every scan therefore ends with one request that comes back
  empty. A result smaller than one page costs two requests, not one.
- **A cut-off block yields its complete rows, marked `truncated`.** The cut lands mid-element, so
  the block fails to parse; `ParseRows` keeps everything up to the last `</ROW>` and sets
  `ParsedReport::truncated`. A paged scan continues from the rows it received, so a cut costs one
  extra request and nothing else. With paging off (`fetch_size := 0`, or a statement with its own
  `OFFSET`/`ROWNUM`) there is nothing to continue from, and the scan fails naming how many rows
  and bytes arrived — that number is the only measurement we have of the report's limit. This was
  the dictionary-listing bug: the cut block was skipped as unparseable, the page looked empty,
  and empty meant the end. The JDBC driver has the same cut and hides it: TagSoup swallows the
  broken tail and its pager treats a short page as the last.
- **A statement with no `ORDER BY` of its own is given one before it is paged.** `OFFSET`/`FETCH`
  partitions a result the server has ordered; each page is a separate execution, and Oracle owes
  no two executions the same row order, so without this a page can repeat rows the previous one
  returned and skip others — invisibly, since every page is well formed. **Which order is as
  important as having one**: anything that makes Oracle sort the whole table costs the whole table
  on every page, and a large table never returns its first row — `ORDER BY` over all hundred
  columns of `XLA_AE_LINES` sat for two minutes for its first 500 rows.
- **An attached table is read by keyset, not by OFFSET.** `OFFSET n` costs O(n) on every page
  even through an index, so a full read of a large table is quadratic — `AP_INVOICES_ALL` sat for
  four minutes without a row. The scan (`PagingMode::KEYSET`) asks for the rows *after the last
  one it saw*: `WHERE (key) > (last) ORDER BY key FETCH FIRST n ROWS ONLY`, with the composite
  comparison expanded by `SeekPredicate` (Oracle has no row-value comparison) and the values
  written back by `KeyLiteral` per type — text from the report, typed by the dictionary, formats
  spelt out so NLS settings cannot reinterpret them. The key (`FusionAttachedState::OrderKey`,
  cached in `CACHE_META` as `key:<endpoint>:<TABLE>`) is the primary key, else a unique index over
  NOT NULL columns (a NULL in the key is a row nothing sorts after), else `ROWID`. Key columns are
  added to the select list when not projected — the seek has to read them back. A key column of a
  type `KeyKindOf` cannot write as a literal drops the scan to OFFSET with `ORDER BY` by name; a
  view, which has no key, is ordered by every projected column, skipping LOBs, and paged by OFFSET.
  `oracle_fusion_query` has no dictionary to ask and wraps the statement
  (`SELECT * FROM (…) ORDER BY 1, 2, …`), which needs the column count and so costs one retake
  of the first page — and is expensive on a large unkeyed result, so a query over a big table
  should carry its own `ORDER BY` on an indexed key. When Oracle refuses that order
  (`ORA-00932` for a CLOB, `ORA-00997` for a LONG — `FND_VIEWS.TEXT`), the scan finds the
  offending columns by halving: `OrderProbe` asks `SELECT * FROM (SELECT * FROM (…) WHERE ROWNUM
  <= 1) ORDER BY <subset>` — one row, no sort, the refusal is compile-time — about 2k·log₂n
  requests for k LOBs among n columns, then orders by the rest. **There is no single-request
  way**: Oracle SQL has no function that reports the type of a CLOB column — `DUMP` and `VSIZE`
  reject it with the same `ORA-00932`, verified live. The retried statement lives in the global
  state, not the bind data, which is read-only by then. `stable_paging := false` (or
  `SET fusion_scanner_stable_paging = false`) turns it off.

A report that ignores the row-limiting clause would now never let a scan end, so a page whose
first row equals the previous page's first row fails the query instead.

The rewrite is skipped, and the first page taken as the whole result, when the statement is not
a SELECT, already carries `OFFSET`/`FETCH`, or uses `ROWNUM` (assigned before `ORDER BY`, so it
does not compose with `OFFSET` — pairing them silently returns the wrong rows). Those keywords
are found by `FindKeyword`, which lexes: `SELECT 'OFFSET' FROM t` is still pageable.

`NormalizeSql` strips comments and collapses whitespace in one pass, **keeping `/*+ hints */`** —
an Oracle hint is lexically a block comment, and dropping it discards the plan the author asked
for. It also leaves string literals byte for byte intact; the naive `\s+` replacement rewrites
`'a   b'`, which is data.

Types are inferred from the first page (first `TYPE_SAMPLE_ROWS` values per column). One value
that does not fit drops the whole column to VARCHAR. Leading zeros keep a column VARCHAR:
`'00123'` is an account code. A later row that contradicts the inferred type becomes NULL rather
than failing the query — `all_varchar := true` turns inference off entirely. "Contradicts" includes what DuckDB's
cast would accept with a loss (`KeepsEverything`): 1.75 into an INTEGER, 00012, a time cut off into a DATE. A finer
fraction than the sample showed is the one exception: rounded unless `on_cast_error := 'error'`, because as NULL a
long exchange rate (40 characters on dev1) loses all of itself, not its tail. A column dbms_xmlgen first shows on a
later page (NULL in every row of the first) fails the scan: the schema is already fixed.

## Metadata and its cache

`oracle_fusion_tables()` and `oracle_fusion_columns(name)` read Fusion's dictionary through the
same report as everything else, so **every metadata question costs a SOAP call measured in
seconds**. That is the constraint the whole design answers: results are cached in a DuckDB
database of its own at `~/.fusion_scanner/metadata.duckdb`, keyed by endpoint + report path so a
development and a production instance never share rows. Nothing expires by age: only Oracle
changes a Fusion dictionary, on its unannounced quarterly update, so an age rule discarded work
that was still correct and did it mid-session. `refresh := true` and deleting the file are the
refresh; `cache_ttl_seconds` still imposes an age limit for a caller who asks for one.

The cache is a separate database rather than tables in the user's: it has to work for an
in-memory session, must not appear in the user's catalog, and is shared between connections.
A cache error is always a miss, never an error the user sees — `Open()` falls back read-write →
read-only → memory, and `fusion_scanner_cache_status()` reports which. (The read-only rung is
untested in practice: DuckDB v1.5.5 on macOS did not take an exclusive lock when a second
process held the file, so the downgrade never triggered. It stays as insurance.)

Freshness is compared against an epoch integer computed in C++, **not** against SQL `now()`:
`now()` carries a time zone and the stored value does not, so a cache written in UTC and read
back anywhere else looked stale and every lookup missed.

Dictionary SQL lives in `metadata_queries.cpp`, ported from the JDBC driver. Two things there
must not be "tidied":

- tables come from `FND_VIEWS`/`FND_TABLES`, not `ALL_TABLES`, because only Fusion's own
  dictionary carries `TABLE_ID` — and `TABLE_ID` is how columns are looked up. Views are not in
  `FND_COLUMNS` at all and come from `ALL_TAB_COLUMNS`;
- the column queries alias `data_precision` as `DECIMAL_DIGITS` and `data_scale` as
  `NUM_PREC_RADIX` — shifted by one from what the names say. `metadata_fetch.cpp` un-shifts them
  once; correcting one end without the other turns `NUMBER(10,0)` into `DECIMAL(0,10)`.

**The table listing seeks, it does not skip.** Each page asks for the names sorting after the
last name of the previous one. `OFFSET 20000 ROWS` makes the server sort and discard twenty
thousand rows before returning a page, whereas seeking keeps the cost independent of depth.
An earlier, uninstrumented run using a `ROWNUM` wrapper appeared to stop near 4,000 objects; its
instance, report version and response size were not recorded, so that is not evidence of a fixed
row limit. A live check on 2026-08-28 with the same projection returned ROWNUM pages at offsets
0, 4,000 and 26,000, and the complete seek listing returned 28,978 objects in 16 seconds. Seek
stays because its cost is flat, and the independent count below is the correctness guard.
Columns still page by `OFFSET`, which is safe because they are asked ten tables at a time and
never run deep; their wider rows keep a separate conservative page size of 400.

**`FetchTables` asks the instance for its own `COUNT(DISTINCT UPPER(table_name))` first and
throws if the listing falls short of it.** Inside the fetcher rather than at one call site,
because a partial dictionary that looks complete stays cached and every later lookup
then misses; the catalog and the cache warmer need that guard as much as `oracle_fusion_tables()`
does. The count must stay `DISTINCT`: the listing collapses a name that exists as both a table
and a view, so counting rows of the union would report every complete listing as short. An empty
page is retried once on a fresh session, since an exhausted BI Publisher session also returns
nothing. `fusion_scanner_metadata_page_size` (default 2,000) is the lever when it still stops short.

Unlike the JDBC driver, names are escaped before interpolation (`QuoteLiteral`) and non-numeric
`TABLE_ID`s are dropped rather than concatenated.

## ATTACH

```sql
ATTACH 'my_secret' AS f (TYPE oracle_fusion);
SELECT NAME FROM f.main.GL_JE_HEADERS WHERE ...;
```

`FusionCatalog` derives from `DuckCatalog` and hangs a `DefaultGenerator` on the table
`CatalogSet`. That is what makes laziness cheap:

- **`ATTACH` costs zero requests.** The schema is fixed and the secret is already known.
- `SELECT … FROM f.main.T` resolves through `CreateDefaultEntry(name)` — one table's columns,
  no schema listing.
- **`GetDefaultEntries()` offers every name the cached dictionary holds**, and
  `CreateDefaultEntry` builds those entries *lazily* — one placeholder column, no request.
  A schema tree is expected to contain the schema's tables, and this is how it can: listing
  a name must not cost that table's columns, or `SHOW TABLES` would spend one request per
  table across tens of thousands of them.
- `ResolveColumns` fetches the real columns from `GetScanFunction`, which the binder calls
  *before* it reads `GetColumns()` (`planner/binder/tableref/bind_basetableref.cpp`), so a
  query always sees the true schema. The price: `duckdb_columns()`, `DESCRIBE` and a client
  expanding a never-queried table see the placeholder, because `GetColumns()` is not virtual
  and offers no hook to resolve first.
- `GetDefaultEntries()` still answers from cache and never from the network — it has no
  `ClientContext`, so a fetch there could not be cancelled. A cold catalog lists nothing
  until `oracle_fusion_tables()` or any named lookup has loaded the dictionary.
- Column types come from the dictionary here, not from inference.

Things that will bite if changed:

- `Create()` returns `nullptr` for an unknown name. That is not an error — DuckDB asks every
  attached catalog about names belonging to none of them, and a catalog that throws breaks
  those lookups.
- **`LookupSchema` and `ScanSchemas` both clear `created_all_entries` on the generator.** After
  any full scan of the table set (`SHOW TABLES`, a client expanding the tree, the "did you mean"
  search after a miss) `CatalogSet` sets that flag and never offers an unknown name to the
  generator again. That froze the catalog twice over: `PO_LINES_ALL` "did not exist" on a live
  instance right after `XLA_AE_LINES` had worked, and a listing made before the dictionary was
  cached left the tree empty for the rest of the session. `duckdb_tables()` and `SHOW TABLES`
  arrive through `ScanSchemas`, not through a schema lookup, which is why both need the reset.
  The cost is that a scan re-runs `GetDefaultEntries()` each time, which is a cache read.
- `GetStorage()` must throw `NotImplementedException`. The base implementation throws
  `InternalException`, which marks the database invalid and kills the connection.
- `GetVirtualColumns()`/`GetRowIdColumns()` return empty. A report has no rowid, and the
  default offers one, after which the scan is handed a column id it cannot map.
- `CreateSchema` must delegate for `main`: `DuckCatalog::Initialize` creates it through there.
- `SupportsCreateTable` is a separate hook — `CREATE TABLE` does not go through
  `PlanCreateTableAs`, so without it a local table would quietly appear inside the catalog and
  shadow a real Fusion one.
- `main`, `rods` and the `rest` schemas are `FusionSchemaEntry`, which refuses every create, alter and drop: a local
  view would stand in for the Fusion table of its name, and `COMMENT ON` ended in an internal error. A name offered to
  a listing and then not made is one too, so the generators answer through `OfferedNames`.
- The attachment is **not** marked `READ_ONLY` unless the user asks (`ATTACH … (READ_ONLY)`): DuckDB refuses an in-memory database in
  read-only mode, and `info.path` is replaced with `:memory:` because a `DuckCatalog` opens a
  local storage manager from it. Read-only is enforced by the catalog's own refusals instead.

Projection pushdown is always on: every selected column travels back as base64-encoded XML.
Filter pushdown is behind `fusion_scanner_filter_pushdown`, **on by default**. DuckDB removes a
filter it has handed to a scan, so `SplitFusionFilters` splits each at its `AND`s: what can be
written exactly goes into the Oracle `WHERE`, and the rest comes back as an expression the scan
evaluates over each chunk (`FusionCatalogScan`; a chunk it empties is not the end of the scan).
A refusal costs speed, never rows. Kept in DuckDB: ordered comparison on text (`NLS_SORT`), the
empty string (Oracle stores `''` as NULL), strings over 4,000 bytes, dates before 1582-10-15,
functions of a column, multi-column predicates, any column whose type was inferred rather
than read from the dictionary, text that is not VARCHAR2/NVARCHAR2 (CHAR pads, a LOB refuses =; `IsVarchar2` -- FND_COLUMNS
spells VARCHAR2 as `V` and CHAR as `C`, and testing for "VARCHAR2" alone kept every table's text
filters local),
and a lossy column -- a NUMBER without precision read as DOUBLE or DECIMAL(38,6), which Oracle
compares exact and DuckDB rounded. Text equality triggers `RequireBinarySort` even without paging.
An optional filter (a join's hint) is sent when it translates and dropped when it does not.
A contiguous `IN` arrives from DuckDB as a range; a scattered one longer than 1,000 is sent as
several lists joined by `OR`.
A join hands the scan its build side's keys as optional filters: a few as `IN` (translated like
any `IN`), many as a `PrefixRangeScalarFun` bitmap that `KeyRanges` turns into `IN` lists and
`BETWEEN` ranges by asking it about halves of the key domain (ported from quack-oracle's
`PrefixRangeSql`); a widening integer cast around the column is looked through. DuckDB only does
this when the Fusion scan is the probe side, so `function.cardinality` reports
`FUSION_TABLE_ROWS_GUESS` (a million): without it the scan estimated one row, became the build
side, and got no keys.

`OptimizeFusionPlan` (an `OptimizerExtension`, ported from quack-oracle's `PushAggregate`) replaces
an AGGREGATE over the attached scan, through pass-through projections, with a scan of the
aggregate as Oracle SQL: `FusionCatalogScanBindData::pushed_sql`, whose columns are `C0..Cn` in
the AGGREGATE's own types, and a projection at its group index that the `ColumnBindingReplacer`
points the aggregate's readers at. Only when every filter went to Oracle (`SplitFusionFilters`
left nothing local), no sample, no join filter. Grouped results page by `ORDER BY 1..groups` in
pages of `PUSHED_AGGREGATE_PAGE_ROWS` (10,000): each page reruns the grouping, so 500-row pages
made 14,626 groups take 53 s instead of 8. Sums come back as `TO_CHAR(…, 'TM9')` with the
decimal point spelled out. Tests that mean the scan itself turn it off.

`PushLimit` (same optimizer, always on): a `LIMIT n [OFFSET m]` with no `ORDER BY` right above an attached scan,
every filter sent to Oracle and n+m ≤ `fetch_size`, is one request `… FETCH FIRST n+m ROWS ONLY` with no order. Ordered
by ROWID, a `LIMIT 10` over keyless `XLA_DISTRIBUTION_LINKS` sorted the whole table and timed out at 120 s on dev1.

## EXPLAIN and diagnostics

A scan's `to_string` sees only its bind data, while the filters and columns arrive at init. So
`OptimizeFusionPlan` ends with `ExplainScans`: over the final plan it works out each attached scan's
Oracle statement (`SplitFusionFilters` on the LogicalGet's filters) and each RODS scan's first BOSS
request (`ExplainRodsScan`, the same `PlanRodsRead` the scan uses) and stores them in the bind data
for `EXPLAIN`. `fusion_scanner_check_setup()` (`src/check_setup.cpp`) runs each step of the setup and
reports what failed and why. `fusion_scanner_last_request()` reads `src/last_request.cpp` (layer 2): the
transport records each statement and BOSS request it sends, with its last HTTP status, never a header.

## SSO

```sql
CREATE SECRET fusion (TYPE oracle_fusion, PROVIDER browser, ENDPOINT …, REPORT_PATH …,
                      SSO_LOGIN_URL 'https://<host>');
SELECT * FROM fusion_scanner_sso_login();     -- opens a browser, waits for a person
```

No client secret, no registered application, no password in this process. The browser performs
whatever the organisation requires, and Fusion hands its own signed-in session a token through
`/fscmRestApi/tokenrelay` (guarded by `/fscmRestApi/anticsrf`, which is what stops another site
doing the same). The flow is ported from the JDBC driver.

Load-bearing decisions:

- **A `SELECT` never opens a browser.** Sign-in is its own function; a query with no token
  fails and names it. `RequireUsableCredentials` enforces that at bind time, before anything is
  sent — and is deliberately *not* inside `ResolveFusionConfig`, because the SSO functions
  resolve the same configuration precisely in order to report on the missing token.
- **`CREATE SECRET` is not interactive either** — it is routinely run from scripts.
- Tokens live in memory only (`TokenCache`, keyed by host, process-wide, never per connection:
  otherwise every connection would open its own window). Persistence comes from the browser
  profile at `~/.fusion_scanner/chrome-profile`, which holds the cookie that gets a new token without
  a new login.
- The JWT signature is **not** verified, on purpose: Fusion authenticates the token when it is
  used, and all this needs from it is `exp`. The expiry margin is capped at half the token's
  life, or a short-lived token would be discarded on arrival.
- `fusion_scanner_sso_status()` never prints the token: it is a live credential and would land in
  scrollback and query history.
- If the browser exits without opening a debugging port, it handed the URL to an instance
  already running under that profile; the retry uses a throwaway profile.

The WebSocket client is ours (`websocket.cpp`) rather than libcurl's, whose WS API is
experimental in every released 8.x and needs a specific build. It only ever speaks to
`ws://127.0.0.1:<port>` — no TLS, no proxy, no permessage-deflate — so it is deliberately
minimal. Do not reuse it for anything else.

**Verified live** up to and including `Runtime.evaluate`: Chrome launches, the port opens,
`/json/list` answers, the handshake completes, the collection script runs and reports `waiting`,
the timeout fires with a usable message, and the process is cleaned up. **Not** verified:
collecting a real token, which needs a real Fusion instance.

## OAuth

```sql
CREATE SECRET fusion (TYPE oracle_fusion, PROVIDER oauth, ENDPOINT …, REPORT_PATH …,
                      TOKEN_ENDPOINT …, CLIENT_ID …, CLIENT_SECRET …, OAUTH_SCOPE …);
```

For jobs with no person to sign in: `AuthMode::OAUTH`, the client credentials grant, ported from
the JDBC driver's minimum (`OAuthProvider.kt`, `auth/OAuthTokens.kt`). `src/oauth.cpp` is
layer 2: it knows libcurl and `TokenCache`, nothing of DuckDB.

- The token is held in `TokenCache` under a key of its own (endpoint, client, scope and a hash
  of the secret), never on disk. A client with another secret must not get a token this one
  obtained.
- `SoapTransport::Execute` asks for a new token **once** when Fusion rejects one
  (`TokenExpiredError`) and repeats the request; a token can be revoked before it expires.
- A 4xx from the token endpoint is an `AuthenticationError`, never retried; 429 and 5xx are
  `RetryableError`, retried by the same loop as the SOAP call.
- `CachePrincipal` is `oauth:<client> <scope>@<endpoint>`: the client is the identity whose
  dictionary is cached.
- `CLIENT_SECRET` is in the secret's `redact_keys`.
- The scope is `OAUTH_SCOPE`, **not** `SCOPE`: `CREATE SECRET` takes `SCOPE` as the secret's own
  URL prefix and never passes it to the provider.
- `CLIENT_AUTH 'basic'` moves the id and secret into an HTTP Basic header. A token endpoint that
  is neither https nor loopback is refused before anything is sent.

**Not verified live**: no OAuth application exists on dev1, so the scope Fusion needs and whether
BI Publisher accepts a client credentials token are unknown. Deferred from the JDBC driver:
provider classes and extra form parameters.

## RODS

`oracle_fusion_rods(view)` (`src/rods.cpp` layer 1, `src/rods_function.cpp` adapter), ported from
the JDBC driver's RODS schema (`core/RodsSql.kt`, `RodsQueries.kt`, `RodsDictionary.kt`): business
object views read through BOSS `POST /api/boss/extraction/extract` (`FusionTransport::ExtractRods`,
its own HttpClient, no BI Publisher cookie). Load-bearing, each checked live by the JDBC driver:

- The BOSS token comes only from `/fscmRestApi/tokenrelay?scopesfq=<RodsScope(BOSS_POD)>` in a page
  with a live Fusion session: `fusion_scanner_sso_login()` collects it beside the Fusion token
  (`TokenCache` key `RodsTokenKey(host)`). No renewal without a browser: expiry means a new sign-in.
  It needs an anti-CSRF token of its own: reusing the one the plain relay took answered 401. Right after
  a sign-in the scoped relay can still answer 401 for a few seconds, so the page asks again on the next
  polls (five) before reporting it. On dev1 it lived about an hour, against about four for the Fusion token.
- The request shape: fields through `fieldAliases` (`<field>Value`), a filtered read through a
  `namedSelects` entry, text and numbers as `:sN` parameters, a date only inline as
  `DATE 'yyyy-mm-dd'` (BOSS answered 500 to every parameter form). Text only by `=`/`IN`.
- Always ask a whole page (5,000) even for a small read: a small FETCH got a plan that timed out (504). After a full
  one ask `RODS_LARGE_PAGE_ROWS`: the cost is the request, not its rows. Only an empty page ends a
  read (BOSS may have a limit of its own), a keyless one is checked by `COUNT(*)`, groups by `COUNT(*) OVER ()`; a 504 on
  a large page goes back to 5,000. A read that finds nothing is a 204.
- A view's date can hide a time that BOSS compares by and does not return: `dateCreated = DATE '2026-12-11'` found none of
  that day's 24 batches. A day is sent as a range (`CompareDay`), and grouped by `TRUNC`.
- A key of whole numbers is paged by seek (`RodsRead::after`), others by offset: at row 20,000,000 that was 0.25 s
  against 2.25.
- `PushRodsAggregate` answers the same optimizer rule as the Oracle scan's aggregates (`PushAggregate`), and
  `SELECT DISTINCT`. A big-decimal is text in DuckDB, so only its cast to DECIMAL is computed, as `ROUND`, with
  `MAX(ABS(ROUND(…)))` beside it to fail where the cast would. DuckDB has split `avg` into sum and count, and a lone `count(DISTINCT)` into a grouping, before the rule runs.
  Checked live on dev1 (2026-12-20): each form equal to the same query with the push turned off.
- Pages are ordered by the view's `$primary` key, else the first alternate key by name, all parts read
  and non-null; a keyless read that fills a page is an error; a repeated key, in the page or from the one
  before, is an error.
- A value is checked against its wire type before the cast (`ParseRodsRows`): DuckDB's cast rounds
  `12.5` into a BIGINT and reads `"12"` as one.
- Exactly one ACTIVE, defaulted deployment per origin (`RodsDeploymentSql`), trusted for an hour; the
  described views are cached under it, so a Fusion update's new deployment is read anew.
- Fields with `accessModifier` other than public or readable `module` are never asked (BOSS refused the
  whole read); translatable ones neither (a whole read came back empty).
- The catalog: `FND_BOSS_DEPLOYMENT_CACHE` of the one ACTIVE, defaulted deployment whose namespace is
  `https://<host>`; a view's fields from its BusinessView (`$.fields` is an array of names there),
  described by the nearest BusinessObject up `$.inherits.from` (≤ 10).

**Verified live on dev1** (2026-12-18): sign-in with the BOSS token, a view described and read, types,
text `=`/`IN` and an inline date sent, a local filter, a count matching BI Publisher's; the
`rods` schema listing 4,596 views and a join with `main`. Not done: OAuth tokens for BOSS.

The `rods` schema of an attached catalog (`MakeRodsViewGenerator`, `RemoteEntry`) exists only
when the secret has `BOSS_POD`. Its listing is `oracle_fusion_rods_views()`'s, cached as a table
list under `EndpointKey(config, "rods", principal)` and held in the generator's memory: a schema
scan creates an entry per name, and reading the cache per entry made `duckdb_tables()` take 15 s.
The listing is one request with `COUNT(*) OVER ()`: each read filters every object's JSON, and paging
by `OFFSET` took four minutes. Entries carry a placeholder column until `GetScanFunction` reads
the view's fields.

## REST

Schemas `rest`, `rest_hcm`, `rest_crm` (`src/rest.cpp` layer 1, `src/rest_function.cpp` adapter), ported from
the JDBC driver (`core/Rest*.kt`, `metadata/RestCatalog.kt`), read by `FusionTransport::GetRest` with the secret's
own credentials and an HttpClient of its own. `RemoteEntry` is the catalog entry RODS and REST share.

What Fusion does below was seen live on dev1, here (2026-12-20) or by the JDBC driver:

- `REST-Framework-Version: 4` always: without it Fusion dropped the second condition of a `q=` silently.
- **Every filter stays with the scan** (the translator given to `SplitFusionFilters` notes a condition and returns
  false), so `q=` only narrows. Not sent: `= ''` (matched every row), `<>` on text (where case is ignored it would lose rows), text with `'` `*` `\` `;`, text order, datetime.
- A finder with a missing or empty value answers **every row**; `RestFinderCall` checks it against the describe.
- `RestPager` is the one place that decides a read is whole: by key (`Id > last`) for one queryable integer key of a
  top resource, else by offset with no row twice and as many rows as `totalResults`. A row without a key is
  told apart by its `self` link, so `onlyData` is left out then.
- The server caps `limit` at 500, and an empty field comes as null: a field not there is an error.
- `expand` applies `limit` to each nested collection too and gives its rows in no fixed order: a nested one that is
  cut or absent is read again whole through its link, never continued. Links are opaque, with `:443`, and
  `RestRelative` follows only the host's own.
- A child is read for given parents only; what picks them may be a superset (a join's key ranges), as DuckDB joins.
  The check is at the first row, not at init: a join with an empty side never asks. `REST_CHILD_ROWS_GUESS` is larger
  than a resource's so the child is the probe side and gets the keys.
- DuckDB calls `Catalog::Initialize` twice: what it collects must be cleared first (`rest_generators`).
- Filters on a child's own columns, and `q=` beside a finder, work live but are not sent yet.

Not verified live: Basic and OAuth credentials against REST.

## Still outstanding

- primary keys and foreign keys are fetched by `metadata_fetch` but not surfaced as constraints
  on an attached table;
- the token is never refreshed automatically mid-query: a `TokenExpiredError` surfaces as an
  error telling the user to sign in again, rather than re-running the browser flow.

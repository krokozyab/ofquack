# What this extension can and cannot do

Written so that the limits are known before they are discovered mid-analysis.
Most of them follow from one fact: Oracle Fusion has no SQL endpoint, and
everything here goes through a BI Publisher report.

## Requires a report deployed in Fusion

`DM_ARB.xdm` and `RP_ARB.xdo`, taking a `p_sql` parameter, must exist in your
instance. Without them nothing works — this is not something the extension can
supply. See the README.

## Read-only

BI Publisher runs a query and returns rows. There is no write path, so
`INSERT`, `UPDATE`, `DELETE` and `CREATE TABLE` against an attached catalog are
refused rather than quietly doing something local.

## Everything is a report run

Each query is a SOAP call that opens a BI Publisher session on the server.
Consequences worth planning around:

- **Latency is seconds, not milliseconds**, even for a trivial query.
- **One request at a time per host.** Sessions are expensive and the server
  accumulates them, so requests are serialised deliberately. A join across two
  Fusion tables runs them one after the other.
- **Reading the dictionary is a query too**, which is why metadata is cached on
  disk and does not expire. `SELECT * FROM oracle_fusion_tables()` loads the
  table list once; after that an attached catalog lists every table and view,
  and a table's columns are fetched the first time it is queried. A listed table
  nobody has queried yet shows a placeholder column in `duckdb_columns()` and
  `DESCRIBE` until it is. See
  [the README](../README.md#first-run-load-the-table-list).

## Result shape

- A query returning **no rows** is an error, not an empty table: the result
  carries no columns, so its schema is genuinely unknown.
- Column types on `oracle_fusion_query` are **inferred from the first page**. A
  later row that contradicts the guess is returned as NULL. `all_varchar :=
  true` turns inference off. An attached catalog does not have this problem: it
  types columns from the dictionary.
- Values with leading zeros stay VARCHAR — `'00123'` is an account code.
- A NULL arrives as SQL NULL, whether the report omitted the element or wrote
  it empty, and in a VARCHAR column too: Oracle stores the empty string as
  NULL, so an empty element has no other value it could be. An `EMPTY_CLOB()`
  reads as NULL for the same reason.

## Filter pushdown is conservative

On by default, for attached tables. DuckDB removes a filter it hands to a scan,
so every part of it is applied exactly by one side: what can be written as
Oracle SQL with certainty goes to Oracle, and the scan applies the rest to the
rows that come back. Kept in DuckDB on purpose:

| Predicate | Why |
|---|---|
| `text_col > 'M'`, `LIKE` | Ordering depends on `NLS_SORT`/`NLS_COMP` |
| `col = ''` | Oracle stores `''` as NULL, so this means something different there |
| Dates before 1582-10-15 | Oracle keeps them on the Julian calendar, DuckDB on the Gregorian |
| Strings over 4,000 bytes | Oracle's literal limit |
| Functions of a column, two columns | Not translated |
| Any inferred-type column | The comparison Oracle makes and the one DuckDB makes need not agree |

Equality on text *is* sent, once the session is checked to compare text byte by
byte. A column with a `COLLATE` of its own is not detected; there were none on
dev1. `SET fusion_scanner_filter_pushdown = false` keeps every filter in DuckDB.

A join's keys reach Oracle the same way, as an `IN` list or as integer ranges.
They are a hint DuckDB does not rely on: one that cannot be sent is dropped and
the join still filters. Every attached table reports a million rows, a guess
that makes it the side whose keys are looked up; the dictionary's `NUM_ROWS` is
not read, so the order of a join between two Fusion tables is not informed.

Aggregates over an attached table run in Oracle when it computes them exactly
as DuckDB would: `count`, `sum` of exact numbers, `min`/`max` of numbers and
timestamps, grouped by numbers, timestamps or `VARCHAR2`. The extreme of text
(it depends on `NLS_SORT`) and a sum of floating-point values stay in DuckDB.
`SET fusion_scanner_aggregate_pushdown = false` keeps them all there.

## Not supported

- **WebAssembly.** No process spawning, no sockets, no libcurl.
- **Writing**, in any form.
- **Automatic token refresh mid-query.** An expired token surfaces as an error
  asking you to sign in again.
- **Primary and foreign keys as constraints** on attached tables. They can be
  read through the metadata functions but are not exposed to the planner.
- **`ROWNUM` with paging.** A statement using `ROWNUM` is sent unchanged and
  fetched in one request, because `ROWNUM` is assigned before `ORDER BY` and
  does not compose with `OFFSET`.

## Security notes

### Row-level security is not inherited

Every request runs as the signed-in user, and Fusion checks that this user may
run the report. Neither check restricts *which rows* the report returns.

- **Authentication is not data security.** Oracle is explicit that physical SQL
  against base tables does not necessarily honour Fusion's data-security
  profiles; for HCM the supported path is the `*_SECURED_LIST_V` views. See
  [BI Publisher Secured List Views][secured-list-views]. Signing in as a user
  with a narrow Fusion role does not narrow what this extension can read.
- **`RP_ARB.xdo` is a privileged channel, not a reporting one.** It accepts an
  arbitrary `SELECT` and returns what it produces. Whoever can run it can read
  whatever its execution context can reach, and nothing on this side changes
  that.
- **Grant the report through a purpose-made custom role**, held only by the
  people meant to have that reach, rather than adding it to a broad seeded role.
  That grant is the real control, because it is enforced on Fusion's side where
  a client cannot weaken it. Treat access to this report the way you would treat
  a database account, not a report subscription.
- **`secured_views := true` is a convenience, not a boundary.** It is a textual
  rewrite done on this machine before the statement is sent, so anyone who can
  run a query can simply leave it off. It covers eleven HR tables
  (`src/secured_views.cpp`), it is **off by default**, and it applies to
  statements sent through `oracle_fusion_query()` and to tables read through a
  catalog attached with it. SQL inside a string is not seen.

[secured-list-views]: https://docs.oracle.com/en/cloud/saas/human-resources/ochus/business-intelligence-publisher-secured-list-views.html

### Credentials on this machine

- `CREATE PERSISTENT SECRET` writes `~/.duckdb/stored_secrets` **unencrypted**.
  Redaction hides a password from `duckdb_secrets()`, not from the disk. A
  temporary secret (the default) is not written at all.
- SSO tokens are kept in memory only. The browser profile at
  `~/.fusion_scanner/chrome-profile` does persist, and holds the session cookie.
- OAuth tokens (`PROVIDER oauth`) are kept in memory only too, and requested
  again when they expire. `CLIENT_SECRET` is hidden from `duckdb_secrets()`
  the way a password is, and a `PERSISTENT` secret writes it to disk in the
  clear the way it does a password. Whether BI Publisher accepts a client
  credentials token, and which `OAUTH_SCOPE` it needs, has not been checked on a live
  instance.
- JWT signatures are not verified. Fusion authenticates a token when it is
  used; the extension only reads the expiry to know when to ask for another.

---

See also: [the function reference](REFERENCE.md) for every function and
setting, and the [README](../README.md) to start from the beginning.

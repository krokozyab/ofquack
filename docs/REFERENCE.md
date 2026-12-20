# Reference: every function, setting and option

The complete list of what this extension adds to DuckDB, what each item does,
and when you would reach for it.

## How to read this page

Almost everything here is a **table function**: you call it by selecting from
it.

```sql
SELECT * FROM fusion_scanner_sso_login();
```

Oracle spells the same idea `SELECT * FROM TABLE(my_pipelined_function())`.
DuckDB does not need the `TABLE()` wrapper — the function goes straight into
the `FROM` clause.

**A table function does not always just return data.** This is the part that
catches people out, so plainly: some of these functions *do something*.
`SELECT * FROM fusion_scanner_sso_login()` opens a browser window and waits for you to
sign in. `SELECT * FROM fusion_scanner_cache_invalidate()` deletes cached metadata.
The row that comes back afterwards is the report of what happened, not the
reason for the call. It is the same idea as a PL/SQL function with a side
effect invoked through `SELECT … FROM DUAL`.

Arguments come in two shapes, and both appear below:

- **positional** — `oracle_fusion_columns('GL_JE_HEADERS')`
- **named**, written with `:=` — `oracle_fusion_query('…', fetch_size := 2000)`

---

## Connecting

### `CREATE SECRET … (TYPE oracle_fusion, …)`

Stores where your Fusion instance is and how to authenticate to it, so that
none of it has to be repeated — or typed into a query — again.

A secret is DuckDB's credential store. Without one you would pass the endpoint
and the password as function arguments, where they would end up in the SQL
text, in `duckdb_queries()` and in your shell history.

There are three **providers**, which is DuckDB's word for "kind of secret".

#### `PROVIDER config` — username and password (the default)

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    ENDPOINT 'https://fa-xxxx-dev1.fa.ocs.oraclecloud.com',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    USERNAME 'sergey.rudenko',
    PASSWORD '…'
);
```

#### `PROVIDER browser` — corporate single sign-on

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://fa-xxxx-dev1.fa.ocs.oraclecloud.com',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo'
);
```

Holds no credential at all — only where to sign in. Creating it does **not**
open a browser; that is [`fusion_scanner_sso_login()`](#fusion_scanner_sso_login)'s job,
because `CREATE SECRET` is routinely run from scripts and must not block
waiting for a person.

#### `PROVIDER oauth` — an application, for jobs with no person

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER oauth,
    ENDPOINT 'https://fa-xxxx-dev1.fa.ocs.oraclecloud.com',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    TOKEN_ENDPOINT 'https://idcs-<id>.identity.oraclecloud.com/oauth2/v1/token',
    CLIENT_ID '…',
    CLIENT_SECRET '…',
    OAUTH_SCOPE '…'
);
```

For schedulers and ETL jobs where nobody can sign in. The extension asks the
token endpoint for a token with the OAuth 2.0 client credentials grant, sends it
as `Authorization: Bearer …`, keeps it in memory for the queries that follow,
and asks for a new one shortly before it expires. When Fusion rejects a token,
it asks for a new one once and repeats the request.

The client is a confidential application in your identity domain with the
client credentials grant. Its identity needs the same BI Publisher access as a
user's: Access SOAP and the right to run the report. `CLIENT_SECRET` is hidden
from `duckdb_secrets()`; a `PERSISTENT` secret is still written to disk in the
clear. If the endpoint refuses the client, the query fails with its
`error: error_description` and nothing is retried. `TOKEN_ENDPOINT` must be
`https` (or this machine): the request carries the client secret.

Not checked on a live instance yet: which `OAUTH_SCOPE` Fusion wants, and whether BI
Publisher accepts a client credentials token.

#### Parameters

| Parameter | Provider | Meaning |
|---|---|---|
| `ENDPOINT` | both | Your instance, e.g. `https://fa-xxxx-dev1.fa.ocs.oraclecloud.com`. The BI Publisher service path is appended for you; give the full `…/xmlpserver/services/ExternalReportWSSService?WSDL` URL only if yours is non-standard. |
| `REPORT_PATH` | both | Absolute path of the deployed report, e.g. `/Custom/Financials/RP_ARB.xdo`. |
| `JSON_REPORT` | both | Report of the JSON data model (`DM_ARB2_V3`). Left out, `RP_ARB2_V3.xdo` in the folder of `REPORT_PATH` is used when it is there, which is asked once per process; `false` always uses `REPORT_PATH`. See [the two data models](#the-two-data-models). |
| `ON_CAST_ERROR` | both | `null` (default) or `error`: what a value that does not fit its column does. See `on_cast_error` below. |
| `NUMBER_MODE` | both | `double` (default), `decimal` or `text`: what an unconstrained `NUMBER` becomes. See `number_mode` below. |
| `SCHEMA` | both | Owner the dictionary queries filter on, and the schema reported for dictionary objects. Defaults to `FUSION`, which is what every instance seen so far uses. Upper-cased before it is compared. Part of the metadata cache key, so two secrets differing only here keep separate caches. |
| `FETCH_SIZE` | both | Rows per request, 1–10000, or `0` for a single request. Default 500. |
| `SECURED_VIEWS` | both | `true` rewrites HR tables to their `*_SECURED_LIST_V` equivalents. |
| `CONNECT_TIMEOUT` | both | Seconds to wait for the connection. Default 30. |
| `READ_TIMEOUT` | both | Seconds to wait for the response. Default 120. Raise it for slow reports. |
| `USERNAME`, `PASSWORD` | config | Fusion credentials, sent as HTTP Basic. |
| `AUTH` | config | `basic` (default) or `bearer`. |
| `TOKEN` | config | A JWT you obtained yourself, for `AUTH bearer`. |
| `TOKEN_ENDPOINT` | oauth | Token endpoint of the identity domain, e.g. `https://idcs-<id>.identity.oraclecloud.com/oauth2/v1/token`. Required. |
| `CLIENT_ID`, `CLIENT_SECRET` | oauth | The application's credentials. `CLIENT_ID` is required. |
| `OAUTH_SCOPE` | oauth | Space-delimited scope of the Fusion resource. Part of the metadata cache key. Not `SCOPE`: `CREATE SECRET` keeps that for the URL prefix the secret applies to. |
| `CLIENT_AUTH` | oauth | `post` (default) sends the client id and secret in the form, `basic` in an HTTP Basic header, as identity domains also accept. |
| `SSO_LOGIN_URL` | browser | Where to send the browser: an `https://` address. Defaults to the endpoint's host, which is normally right. The token is collected only on a page of that host or the endpoint's. |
| `CHROME_PATH` | browser | Path to a Chrome/Edge/Chromium binary, when it is not where we look. |
| `CHROME_PROFILE_DIR` | browser | Where the browser profile lives. Default `~/.fusion_scanner/chrome-profile`; it is what remembers you between sessions. |
| `USE_TEMP_PROFILE` | browser | `true` forces a throwaway profile, so every sign-in starts clean. |
| `SSO_TIMEOUT_SECONDS` | browser | How long to wait for the person at the keyboard. Default 300. |

##### The two data models

| | `DM_ARB` / `RP_ARB.xdo` | `DM_ARB2_V3` / `RP_ARB2_V3.xdo` |
|---|---|---|
| SQL length | 32,767 bytes | 383,952 bytes |
| Oracle `DATE` | as the session prints it, usually without the time, read as `DATE` | with its time of day, read as `TIMESTAMP` |
| Column names | XML names | as Oracle has them |
| Empty result | no columns | columns, all VARCHAR |
| `&quot;` in a value | arrives as `"` | kept |

Deploying `RP_ARB2_V3.xdo` next to `RP_ARB.xdo` is enough to switch to it, after a restart of a process that already
looked. Columns it cannot take (`ROWID`, `LONG`, `XMLTYPE`) go through `REPORT_PATH` instead, so keeping both deployed
is best. `REPORT_PATH` may also be `RP_ARB2_V3.xdo` itself; such columns are then refused, and need `ROWIDTOCHAR` or
`XMLSERIALIZE` (a `LONG` needs `RP_ARB.xdo`). Either way two result columns of one name are refused: give them aliases.

`duckdb_secrets()` lists your secrets with `PASSWORD` and `TOKEN` redacted.

> **Redaction hides the password from the view, not from the disk.**
> `CREATE PERSISTENT SECRET` writes `~/.duckdb/stored_secrets` in the clear. A
> plain `CREATE SECRET` (the default) lives only for the session.

#### Which secret gets used

Every function below resolves its connection the same way:

1. `secret := 'name'` — by name;
2. `endpoint := 'https://…'` — the secret whose scope matches;
3. neither — the one `oracle_fusion` secret, if exactly one exists.

Several secrets and no name is an error listing them, not a guess.

A secret's credentials go to its own host only: `endpoint :=` naming another one is an
error unless `username :=` and `password :=` for it come along. `ENDPOINT` must be https,
except on this machine (`127.0.0.1`, `localhost`, `[::1]`).

---

## Signing in with SSO

### `fusion_scanner_sso_login()`

**This is the function that actually signs you in.** Calling it launches a
browser window pointed at your Fusion instance, waits while you complete
whatever your organisation requires — password, MFA, Okta, Entra — and then
collects the token Fusion hands its own signed-in session. Nothing in the name
says "and now a window will open", so: it does.

```sql
SELECT * FROM fusion_scanner_sso_login();
```

**Returns** one row: `host`, `subject` (who you signed in as), `expires_at`,
`signed_in`.

**Named parameters:** the connection parameters, plus `force := true` to sign
in again even though a valid token is already held.

Worth knowing:

- **A `SELECT` never opens a browser.** Query without signing in and the query
  fails, naming this function. That is deliberate — a window appearing in the
  middle of somebody's report would be worse than an error.
- The token lives **in memory only**, shared by every connection in the
  process, and is gone when DuckDB exits.
- You will usually not have to sign in again tomorrow: the browser profile at
  `~/.fusion_scanner/chrome-profile` keeps the cookie that gets a fresh token without
  a fresh login.
- If Chrome is already running under that profile it may hand the URL to the
  running instance and exit; the retry uses a throwaway profile automatically.

### `fusion_scanner_sso_status()`

Whether you are signed in, and for how much longer. Touches no network and
opens nothing.

```sql
SELECT * FROM fusion_scanner_sso_status();
```

**Returns** `host`, `have_token`, `subject`, `expires_at`, `should_refresh`,
`expires_in_seconds`.

It never prints the token itself: a live credential in your scrollback and
query history is one more thing to worry about, for no benefit.

### `fusion_scanner_sso_logout()`

Discards the token held for this host. The browser profile is untouched, so the
next `fusion_scanner_sso_login()` will probably not ask for a password.

```sql
SELECT * FROM fusion_scanner_sso_logout();
```

**Returns** `host`, `token_discarded`.

---

## Running SQL against Fusion

### `oracle_fusion_query(sql)`

Runs one Oracle SQL statement inside the BI Publisher report and returns its
rows as an ordinary DuckDB table.

```sql
SELECT * FROM oracle_fusion_query(
    'SELECT je_header_id, name, currency_code
       FROM GL_JE_HEADERS
      WHERE creation_date > DATE ''2025-01-01'''
);
```

The string is **Oracle SQL**, executed by Oracle. Everything outside it is
DuckDB SQL — see [Two SQL dialects](../README.md#two-sql-dialects-in-one-statement).

**Returns** whatever the statement returns, with column order following your
select list and types inferred from the first page.

**Named parameters:**

| Parameter | Meaning |
|---|---|
| `secret` | Which secret to use, when you have more than one. |
| `endpoint`, `report_path`, `json_report` | Override the secret's. |
| `username`, `password` | Override the secret's. Puts the password into the SQL text — prefer a secret. |
| `fetch_size` | Rows per request, 1–10000. `0` means one request for everything. |
| `all_varchar` | `true` returns every column as text, skipping type inference: each value as Oracle wrote it, a NULL as NULL. |
| `on_cast_error` | What a value that does not fit its column does: `null` (default) reads it as NULL, `error` fails the query and names the value. Applies to attached tables too. |
| `number_mode` | What an Oracle `NUMBER` with no declared precision becomes: `double` (default), `decimal` for `DECIMAL(38,6)`, or `text`. Only reaches types that come from the dictionary — attached tables and `oracle_fusion_columns` — because `oracle_fusion_query` infers from the data instead. |
| `columns` | `oracle_fusion_query` only. A declared schema, `{'ID': 'BIGINT', 'NAME': 'VARCHAR'}`, in the shape `read_csv` uses. Overrides inference **always**, and is the only way to read a result that came back empty through `DM_ARB`, which carries no column names to infer from. (`DM_ARB2_V3` names them; without this they are all VARCHAR.) A name the report did not return is refused rather than served as a column of NULLs. |
| `secured_views` | `true` rewrites HR tables to their secured views. |
| `stable_paging` | `false` stops the extension adding an `ORDER BY` for paging. Faster, and pages may then repeat and skip rows. |

#### Scenarios

**A quick look at something small.** Nothing to configure:

```sql
SELECT * FROM oracle_fusion_query('SELECT * FROM FND_CURRENCIES_TL WHERE ROWNUM < 20');
```

**Pulling a large table.** Give it your own `ORDER BY` on an indexed key and a
bigger page. Without an `ORDER BY` the extension has to add one over every
column, which makes Oracle sort the whole result before it can return the first
page:

```sql
CREATE TABLE local_lines AS
SELECT * FROM oracle_fusion_query(
    'SELECT * FROM XLA_AE_LINES ORDER BY ae_header_id, ae_line_num',
    fetch_size := 5000
);
```

**Joining Fusion data with a local file.** This is what DuckDB is for — the
join happens on your machine:

```sql
SELECT f.invoice_num, f.invoice_amount, x.comment
FROM oracle_fusion_query('SELECT invoice_id, invoice_num, invoice_amount FROM AP_INVOICES_ALL') f
JOIN read_csv('~/notes.csv') x USING (invoice_id);
```

**Anything that is not a `SELECT`.** There is none. BI Publisher runs the
statement read-only; this extension has no write path to Fusion, by
construction.

#### A query that returns no rows is an error

The result carries no columns, so its schema is unknown and there is nothing to
describe the table with. Add a predicate that matches something, or wrap the
query so that it always returns a row.


## Business object views (RODS, experimental)

### `oracle_fusion_rods(view)`

Reads a Fusion business object view, the kind Data Extraction lists
(`journalLinesExtract`, `unitsOfMeasureExtract`, …), through BOSS
(`/api/boss/extraction/extract`) instead of BI Publisher. The view's fields and
key come from Oracle's own BOSS metadata, read once per process through the report.

```sql
CREATE SECRET fusion (TYPE oracle_fusion, PROVIDER browser, ENDPOINT …, REPORT_PATH …,
                      BOSS_POD '<pod>');
SELECT * FROM fusion_scanner_sso_login();   -- collects the BOSS token too
SELECT journalHeaderId, periodName
FROM oracle_fusion_rods('journalLinesExtract')
WHERE periodName = 'Dec-26' AND accountingDate >= DATE '2026-12-01';
```

- **`BOSS_POD`** is the Primary audience of *Oracle BOSS Cloud (Spectra)* in the
  environment's identity domain (`urn:opc:resource:fusion:<pod>:boss`), not the
  first label of the host. Finding it needs an identity domain administrator.
- **Browser sign-in only.** The token relay gives a BOSS token only to a page with a
  live Fusion session, so the token cannot be renewed without one: when it
  expires (about an hour), run `fusion_scanner_sso_login(force := true)` again.
  `fusion_scanner_sso_status()` shows when (`boss_expires_at`).
- A view's name alone, or `module.businessObject.view` when several modules have it.

### `oracle_fusion_rods_views()` and the `rods` schema of `ATTACH`

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);            -- a secret with BOSS_POD
SELECT * FROM oracle_fusion_rods_views();              -- reads and caches the list
SELECT * FROM f.rods.journalLinesExtract WHERE periodName = 'Dec-26';
```

A catalog attached from a secret with `BOSS_POD` has a schema `rods` beside `main`, holding
the deployment's RODS views. `oracle_fusion_rods_views(refresh := false)` reads their list from
Oracle's BOSS metadata in one request (about 4,600 views on a dev instance) and caches it on disk;
the schema lists what is cached. A name repeated across modules is `view__module`, and
`view__module__businessObject` when that still repeats. A view is read as with
`oracle_fusion_rods`: its fields are read when it is first queried, so `DESCRIBE` of a view
never queried shows a placeholder column.
- **Sent to BOSS:** the columns read, and `=`/`IN` on text, `=`, `<`, `<=`, `>`,
  `>=`, `IN` (and so `BETWEEN`) on whole numbers and dates. Everything else is
  applied by DuckDB.
- **Pages** ordered by the view's key (its primary key, else the first alternate key
  whose fields are all read and never NULL): 5,000 rows first, then up to 50,000, fewer
  for a read of many columns. A key of whole numbers is followed by its values, any other
  by offset. Only an empty page ends a read. A view with no usable key is read in one
  page, checked against BOSS's own count; a full one is an error rather than a partial result.
- **Aggregates are computed by BOSS**, so a count of 23 million rows takes about two
  seconds: `count`, `sum`, `avg`, `min`, `max`, `count(DISTINCT …)`, `GROUP BY` text,
  whole numbers and dates, and `SELECT DISTINCT` of those. Amounts (big-decimal) arrive
  as text, so cast them: `sum(accountedDr::DECIMAL(18,2))`. A value too large for the
  cast is the same error as without the sending.
- **A date** is compared by its day. BOSS keeps a time in some of them that it does not
  return, so a day is sent as a range.
- **Aggregates that still read every row:** `min`/`max` of text, `TRY_CAST`, a sum of
  doubles, `FILTER (WHERE …)`, `count(DISTINCT …)` beside other aggregates or groups, and
  any query with a filter BOSS is not sent. `EXPLAIN` shows which it is.
  `SET fusion_scanner_aggregate_pushdown = false` turns the sending off.
- A value of another form than its field's type (a fraction for a whole number,
  text for a boolean) is an error, not a rounded or guessed value.
- **Types:** int64/int32 → BIGINT, double → DOUBLE, date → DATE, date-time →
  TIMESTAMPTZ, boolean → BOOLEAN; string and big-decimal → VARCHAR (no DECIMAL
  holds every scale). Fields of other types, translatable fields and fields
  readable only within their module are left out.

## REST resources

An attached catalog has three more schemas, read through Fusion's REST APIs with the
secret's own credentials: `rest` (`fscmRestApi`: Financials, Supply Chain, Procurement,
Projects), `rest_hcm` (`hcmRestApi`) and `rest_crm` (`crmRestApi`). No report is needed
for them, and no other sign-in.

```sql
SELECT * FROM oracle_fusion_rest_resources();          -- once: reads and caches the lists
SELECT InvoiceNumber, InvoiceAmount FROM f.rest.invoices
WHERE InvoiceCurrency = 'EUR' AND InvoiceDate >= DATE '2024-12-01';
SELECT count(*) FROM f.rest_hcm.workers;
```

- `oracle_fusion_rest_resources(refresh := false)` lists all three families (about 4,000
  resources, half a minute) and caches the lists; the schemas show what is cached, so
  **until it has run once their `Tables` are empty** in `SHOW TABLES` and a client's tree.
  Refresh the tree afterwards (F5 in DBeaver). A resource queried by name needs no list
  loaded first. A family that cannot be read is one row with its `error`.
- A resource never queried shows one placeholder column, `rest_fields_not_read_yet`;
  after its first query, refresh the tree to see its attributes.
- `oracle_fusion_rest_describe('invoices')` lists a resource's attributes, children, and
  finders with their parameters. Outside an attached catalog a resource is named
  `'invoices'`, `'rest_hcm.workers'` or `'rest_crm.accounts'`, also in
  `oracle_fusion_rest('rest_hcm.workers')`, which reads one without `ATTACH`.
- **Types:** integer → BIGINT, number → DECIMAL(38,10), date → DATE, datetime →
  TIMESTAMPTZ, boolean → BOOLEAN, string → VARCHAR. Others (attachments) are not read;
  `EXPLAIN` names them. A value its type cannot hold exactly is an error, never rounded:
  leave the column out, or read numbers as text with `number_mode := 'text'`.
- **Sent to Fusion:** the columns read, and on queryable attributes `=` and `IN` on text and
  numbers, `=` on dates, `<>` on numbers and dates, `<`, `<=`, `>`, `>=` and `BETWEEN` on numbers and dates,
  `IS [NOT] NULL`. DuckDB applies every filter again, so what is sent only saves time.
- **A join** hands the read its other side's keys, 100 to a request.
- **Pages** of 500 rows, the most Fusion gives. By the key, each page the rows after the
  last, where the key is one whole number; otherwise by offset, and then the read fails
  rather than return a result in which a row came twice or fewer came than Fusion counts.

### Child resources

An invoice's lines are `invoices__invoiceLines`, their distributions
`invoices__invoiceLines__invoiceDistributions`. The keys of the levels above come first:
`__parent_InvoiceId`, `__parent_invoiceLines_LineNumber`. The children appear in the
schema once their resource was read or described.

```sql
SELECT * FROM f.rest.invoices__invoiceLines WHERE __parent_InvoiceId IN (1001, 1002);
SELECT p.id, l.LineAmount
FROM my_invoices p JOIN f.rest.invoices__invoiceLines l ON l.__parent_InvoiceId = p.id;
```

- **Read for given parents only**, from the `WHERE` or a join; without them it is an error.
  `SET fusion_scanner_rest_max_parents = 5000` (default 1000, 0 for no limit) allows more.
- Children of the first level come 100 parents to a request; deeper ones cost a request
  per row above them. Filters on a child's own columns are applied by DuckDB.
- A resource whose key is not one queryable attribute does not offer its children.

### Finders

Some resources (`ledgerBalances`) are read through a finder only; the error names them.

```sql
SELECT * FROM oracle_fusion_rest('ledgersLOV', finder := 'KeywordFinder',
                                 params := {'SearchTerm': 'Vision'});
```

Parameters are checked before anything is sent, since Fusion answers **every row** to a
finder whose value is empty. A required one left out, an unknown one, an empty value, or
one with `,` `;` `=` or `"` is an error. One the describe calls optional can be left out,
and then narrows nothing.

## Attaching Fusion as a schema

### `ATTACH 'secret' AS name (TYPE oracle_fusion, …)`

Makes Fusion's tables appear as ordinary tables you can name directly, instead
of passing SQL strings.

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT invoice_num, invoice_amount
FROM f.AP_INVOICES_ALL
WHERE vendor_id = 12345;
```

The quoted `'fusion'` is the name of your secret, not a file path.

**Options** — the same names as `oracle_fusion_query`'s named parameters:

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion, FETCH_SIZE 5000);
ATTACH '' AS prod (TYPE oracle_fusion, SECRET prod_secret, REPORT_PATH '/Custom/CloudSQL/RP_ARB.xdo');
```

**What it costs:** `ATTACH` itself makes **no** requests. Naming a table costs
one dictionary read for its columns, cached afterwards. Reading it costs one
request per page.

**Types come from Fusion's dictionary** here rather than from guessing at the
data, so a `NUMBER(10,2)` is a `DECIMAL` whether or not the first page happens
to contain a decimal point.

A `NUMBER` that declares neither precision nor scale — which is how Fusion
declares its amount columns, `GL_JE_LINES.ENTERED_DR` among them — becomes a
`DOUBLE`. There is no scale to give `DECIMAL` and the only one available is
zero, which would round every amount; Oracle writes 0.84 as `.84`, and
`DECIMAL(38,0)` read that as `1`. The cost of `DOUBLE` is that it cannot hold
all 38 digits Oracle allows, so an unconstrained `NUMBER` used as a wide
integer identifier loses its low digits past 2^53. A column with a declared
precision or scale is unaffected and stays exact.

Oracle's `DATE` is a date *and* a time to the second, so it becomes a
`TIMESTAMP`. DuckDB's `DATE` would silently drop the time.

A value that does not fit the type its column was given reads as NULL, because
one odd row should not cost the rest. `on_cast_error := 'error'` fails the query
and names the value instead.

**Writes are refused.** `INSERT`, `CREATE TABLE`, `DROP` and the rest fail with
an explanation, rather than quietly making a local table inside the catalog
that would shadow the real one.

#### Load the table list once

**On a machine that has never connected to this instance, an attached schema
looks empty.** The catalog is answered from the cache and never from the
network — the listing callback has no `ClientContext`, so a fetch there could
not be cancelled. One statement fills it:

```sql
SELECT * FROM oracle_fusion_tables();
```

This fills `main`. The REST schemas are filled by
[`oracle_fusion_rest_resources()`](#rest-resources), `rods` by
`oracle_fusion_rods_views()`. A client's tree has to be refreshed afterwards.

After that the catalog lists **every table and view in the dictionary**, and
every query that names one works. Columns are not part of the list: a table's
columns are fetched the first time it is queried, and cached with it.

| | Before the list is loaded | After |
|---|---|---|
| `ATTACH` | instant | instant |
| `SHOW TABLES`, tree, autocomplete | empty | every table and view |
| `SELECT … FROM f.T` by name | loads the list, then this table's columns | this table's columns |
| the same query again | — | no requests |

Metadata is cached on disk and does not expire, so a new session — or a new
process using the same Fusion principal — reuses whatever was fetched.

**What a listed-but-unqueried table shows.** Listing a name must not cost that
table's columns, or `SHOW TABLES` would spend one request per table across tens
of thousands of them. So an entry is created with a single placeholder column
and resolves its real ones when the table is first queried — from
`GetScanFunction`, which the binder calls before it reads the column list, so a
query always sees the true schema.

Anything that reads the column list *without* a scan — `duckdb_columns()`,
`DESCRIBE`, a client expanding a table nobody has queried — sees the
placeholder until that table is used once. `TableCatalogEntry::GetColumns` is
not virtual, so there is no hook that would let those paths resolve first.

#### When to use `ATTACH` and when to use `oracle_fusion_query`

| | `ATTACH` | `oracle_fusion_query` |
|---|---|---|
| You write | Table names | Oracle SQL as a string |
| Types | From the dictionary | Inferred from the first page |
| Joins, functions, hints | DuckDB does them, after fetching | Oracle does them, before sending |
| Reading a big table end to end | Pages by key — flat cost per page | Pages by `OFFSET` — give it an `ORDER BY` |
| Anything Oracle-specific | No | Yes — it is Oracle SQL |

An Oracle-side join, an analytic function or a hint has to go through
`oracle_fusion_query`. Joining two attached tables works, but DuckDB fetches
both and joins locally, which is usually the wrong way round for large tables.

---

## The dictionary

Every question about Fusion's dictionary is answered by a report call measured
in seconds, so answers are cached on disk at `~/.fusion_scanner/metadata.duckdb`,
keyed by endpoint, report path, and authenticated principal. Nothing expires on
its own; `refresh := true` or deleting the file is what refetches.

### `oracle_fusion_tables()`

Lists tables and views, from `FND_TABLES` and `FND_VIEWS`.

```sql
SELECT * FROM oracle_fusion_tables() WHERE table_name LIKE 'AP\_INVOICE%';
```

**Returns** `table_name`, `table_type`, `remarks`, `table_id`.

**Named parameters:** connection parameters, plus `refresh := true` to ignore
the cache, `cache_ttl_seconds`, and `page_size`.

The first call fetches tens of thousands of names in 2,000-row pages. A measured
28,978-object instance completed in 16 seconds; instance and report limits can
vary. Every call after it is instant, including from a new process. The extension
asks the instance how many objects it holds and refuses a listing that comes
back short, so a partial dictionary never reaches the cache.

### `oracle_fusion_columns(table_name)`

```sql
SELECT * FROM oracle_fusion_columns('AP_INVOICES_ALL');
```

**Returns** `column_name`, `oracle_type`, `duckdb_type`, `precision`, `scale`,
`ordinal`, `nullable`, `remarks`, `lossy`.

`lossy` is `true` when Oracle declared neither precision nor scale, so the
DuckDB type is this extension's choice rather than something the dictionary
stated — and, under every `number_mode` but `text`, a choice that cannot hold
every value the column is allowed to. It is the closest thing to a warning
available: DuckDB v1.5.5 has no channel an extension can put a notice on.

```sql
SELECT column_name, oracle_type, duckdb_type
FROM oracle_fusion_columns('GL_JE_LINES')
WHERE lossy;
```

**Named parameters:** connection parameters, `refresh`, `cache_ttl_seconds`.

Tables are read from `FND_COLUMNS` by their `TABLE_ID`; views are not in
`FND_COLUMNS` at all and come from `ALL_TAB_COLUMNS`.

### `fusion_scanner_cache_warm()`

Fetches the columns of a family of tables up front. Nothing needs it: an
attached catalog lists every table once the table list is loaded, and a table's
columns arrive when it is first queried. Its remaining use is to make
`duckdb_columns()` and `DESCRIBE` show real columns for tables nobody has
queried yet, and to get the waiting over with for a module you are about to work
through.

```sql
SELECT * FROM fusion_scanner_cache_warm(pattern := 'GL\_%', max_tables := 500);
```

**Returns** `tables_warmed`, `columns_cached`, `tables_without_columns`,
`already_cached`, and the nullable `first_error` for an object-specific failure.

**Named parameters:** required `pattern` (SQL `LIKE`, with `\` as the escape character),
`max_tables` (default 200, zero for no limit), `cache_ttl_seconds`, and
`page_size` — which sizes the *table listing* this warm may have to fetch first,
not the column pages. Column metadata keeps its own 400-row pages and does not
follow this parameter. A missing or empty pattern and a negative limit are
rejected. A deliberate full prefetch must say `pattern := '%'` and
`max_tables := 0`.

Bounded by default on purpose: warming every table in the dictionary is hours of calls.
Columns are fetched and committed ten tables per batch. An empty column result
is cached as a completed lookup, so later warm-ups do not ask for it again. A
read-only cache refuses an explicit warm instead of reporting writes it could
not make.

### `fusion_scanner_cache_status()`

```sql
SELECT * FROM fusion_scanner_cache_status();
```

**Returns** `mode`, `path`, `endpoint`, `cached_tables`, `dictionary_tables`,
`complete`, `cached_columns`, `fresh_tables`, `fresh_columns`, and
`described_tables`, followed by `principal`. The original seven columns retain
their order.

`mode` is `read_write`, `read_only` or `memory`. A second DuckDB process
holding the cache file pushes you down that ladder; it is a slowdown, never an
error. `complete` compares fresh table rows against what the instance says it
has and is `NULL` when that expected count is unknown. `described_tables` is the
number of tables for which a fresh column lookup — including an empty answer —
has been cached. `principal` identifies the account whose cache key is being
reported. Before browser SSO supplies a token subject it is `NULL`, as are all
cache counters: the function cannot know which user's rows to count, and does
not report a misleading zero under the unused `bearer:unknown` key.

### `fusion_scanner_cache_invalidate()`

Throws cached metadata away, for when Fusion has been patched and the
dictionary has moved under you.

```sql
SELECT * FROM fusion_scanner_cache_invalidate();                            -- everything
SELECT * FROM fusion_scanner_cache_invalidate(table_name := 'AP_INVOICES_ALL');  -- one table
```

**Returns** `tables_removed`, `columns_removed`.

Invalidation also removes ordering keys used by stable paging. If the affected
table has already been materialised in an attached DuckDB catalog, detach and
attach that catalog again before querying it; the extension refuses to scan
with the stale schema. A read-only cache refuses invalidation explicitly rather
than reporting a successful no-op.

---

## Diagnostics

### `fusion_scanner_check_setup()`

Each step of reaching Fusion with the secret, its outcome and what to do about a failure:
`secret`, `credentials`, `report` (the old report runs a statement), `json report`
(`RP_ARB2_V3.xdo` runs one), `text order` (NLS_SORT and NLS_COMP are BINARY) and `boss` (a BOSS
token is held and the deployment is found, when the secret has `BOSS_POD`). A step that cannot run
says which one stopped it. Takes the same `secret :=` and other parameters as the query functions.

```sql
SELECT * FROM fusion_scanner_check_setup();
```

### What `EXPLAIN` shows

`EXPLAIN` of a query over an attached table, `oracle_fusion_query` or a RODS view shows what is
sent: the Oracle statement before paging, with the WHERE that went to Oracle, or the first BOSS
request as JSON (the form OIC and Postman take). For a RODS view it also shows the BQL statement on
its own line, its parameters, and the view's fields that are not read, each with why
(`Not read: lineLabel (translatable)`). When some filters stay with DuckDB, the plan says so.
Nothing is sent to Fusion to produce it, beyond what binding the query already costs.

### `fusion_scanner_last_request()`

The last request this process sent of each kind — `report` (a statement through BI Publisher) and
`boss` (a RODS read) — as it went, also one Fusion refused: `target` (the report or the view),
`sent_at`, `elapsed_ms`, `http_status`, `bql` and `parameters` (BOSS), `request` (the
statement with its paging, or the request JSON) and `error`. Where `EXPLAIN` predicts the first
page, this is what was actually sent, retries and later pages included. Never a header or a token.
It is the process's last, whichever connection sent it.

```sql
SELECT kind, http_status, error, bql FROM fusion_scanner_last_request();
```

## Housekeeping

### Finding the functions from SQL

Every function carries a description, one runnable example and its parameter
names, so the functions on this page can be looked up where you are already typing:

```sql
SELECT function_name, description, examples[1] AS example
FROM duckdb_functions()
WHERE list_contains(categories, 'oracle_fusion');
```

The second category narrows it: `query`, `metadata`, `cache`, `sso` or
`system`.

### `fusion_scanner_version()`

A scalar function, so no `FROM`:

```sql
SELECT fusion_scanner_version();
-- 0.3.1 (built Sep 27 2026 20:46:43)
```

The build stamp is there for a reason: a loaded extension stays in the process,
so after replacing the binary you may still be running the old one. If the
timestamp is not the one you just built, restart your client.

### `fusion_scanner_attached_scan`

Internal. It is the scan behind an attached table and appears in `EXPLAIN`
output; you never call it yourself.

---

## Errors a program can act on

The messages are written for a person and change when they can be said better.
A program that needs to tell one failure from another reads the code instead:
the exception carries it in its extra info under `ofquack_error`, and DuckDB
does not print it, so the message stays as it was.

| Code | Exception | When |
|---|---|---|
| `CREDENTIALS_REJECTED` | Invalid Input | Fusion refused the username and password, or sent the request to its sign-in page. Sending them again is refused again and counts towards a lockout. |
| `CREDENTIALS_MISSING` | Invalid Input | The secret has no `USERNAME`, so nothing was sent. |
| `NOT_SIGNED_IN` | Invalid Input, or I/O for a token Fusion refused and a browser sign-in that did not finish | No token, or one Fusion no longer takes. Sign in again. |
| `QUERY_REJECTED` | I/O | Oracle understood the statement and refused it: an `ORA-` error, a SOAP fault. |
| `NO_ROWS` | I/O | The statement returned no rows, so the result has no columns ([above](#a-query-that-returns-no-rows-is-an-error)). |
| `UNAVAILABLE` | I/O | Fusion could not be reached or did not answer usably: the network, an HTTP error, a response that is not a report, the circuit breaker. |

A cancelled query — Ctrl-C, or an interrupt from the program — is an Interrupt
error and has no code. Any other error has none either; its type still says
whether it came from the statement or from Fusion.

In C++, through the `ErrorData` of a failed result:

```cpp
#include "ofquack/error_codes.hpp"

const auto &info = result->GetErrorObject().ExtraInfo();
const auto found = info.find(ofquack::error_code::KEY);
if (found != info.end() && found->second == ofquack::error_code::CREDENTIALS_REJECTED) {
	// forget the saved password
}
```

---

## Settings

Set with `SET`, read with `current_setting()`. They apply to the session.

| Setting | Default | What it does |
|---|---|---|
| `fusion_scanner_stable_paging` | `true` | Gives a paged statement an order, so its pages partition the result instead of sampling it. Turning it off is faster and lets pages repeat and skip rows. |
| `fusion_scanner_filter_pushdown` | `true` | Sends `WHERE` predicates on attached tables to Fusion when they can be written exactly; the scan applies the rest to the rows that come back. `false` filters everything in DuckDB. |
| `fusion_scanner_aggregate_pushdown` | `true` | Lets Fusion compute `count`, `sum`, `min`, `max` and `GROUP BY` over an attached table when it computes them exactly as DuckDB would, so the groups travel and not the rows. |
| `fusion_scanner_metadata_page_size` | `2000` | Rows per page when building the table-name index. Column metadata keeps its separate 400-row page size. |

```sql
SELECT invoice_num FROM f.AP_INVOICES_ALL WHERE vendor_id = 12345 AND invoice_num > 'M';
```

`vendor_id = 12345` reaches Oracle and only matching rows travel back;
`invoice_num > 'M'` does not, since ordering text depends on `NLS_SORT`, and the
scan applies it to those rows instead. A filter is split at its `AND`s and each
part goes where it can be applied exactly, so a part that cannot be sent costs
speed, never rows. On dev1, two equalities on `FND_LOOKUP_VALUES` (380,421
rows) returned in under five seconds; without pushdown the same read had not
finished after thirteen minutes.

A join with a local table hands the scan its keys too: a few as an `IN` list,
many (integers) as the ranges and lists they fall in. Joined to 300 ids in a
local table, `GL_JE_HEADERS` (1,174,972 rows on dev1) returned its 300 rows in
about seven seconds. For DuckDB to do that, an attached table has to look like
the larger side, so its row count is reported as a million whatever it is.

Aggregates go the same way. `SELECT LOOKUP_TYPE, count(*) FROM
f.main.FND_LOOKUP_VALUES WHERE LANGUAGE = 'US' GROUP BY LOOKUP_TYPE` runs as one
`GROUP BY` in Oracle, and its 14,626 groups come back rather than 380,421 rows;
`count(*)` of `GL_JE_HEADERS` (1,174,972 rows) takes five seconds. Sent:
`count(*)`, `count(column)`, `sum` of integers and fixed-scale decimals, `min`
and `max` of numbers and timestamps, and groups of integers, decimals,
timestamps and `VARCHAR2` (compared byte by byte, checked once). `avg` and
`count(DISTINCT …)` go too, because DuckDB turns them into those. Everything
else, and any aggregate over a filter that had to stay in DuckDB, is computed
in DuckDB as before.

Sent to Oracle: `=`, `<>`, `<`, `<=`, `>`, `>=`, `IS [NOT] NULL`, `IN` and
`AND`/`OR` of them on numbers, dates and timestamps; on text only `=`, `<>` and
`IN`, and only while the session compares text byte by byte (`NLS_SORT` and
`NLS_COMP` are `BINARY`, asked once per process). A list longer than Oracle's
1,000 goes as several joined by `OR`. Kept in DuckDB: ordered comparison of
text, `LIKE`, a comparison with `''` (Oracle stores it as `NULL`), strings
longer than 4,000 bytes, dates before 1582-10-15 (Oracle keeps those on the
Julian calendar), functions of a column, predicates over two columns, and any
column whose type was guessed from data rather than read from the dictionary.

---

## Secured HR views

With `secured_views := true`, eleven HR tables are rewritten to the
`*_SECURED_LIST_V` views, which are the ones that apply the data security your
user is subject to — `PER_ALL_PEOPLE_F` becomes `PER_PERSON_SECURED_LIST_V`, and
so on. Off by default, because the unsecured tables are what most reporting uses.

The substitution happens on this machine, before the statement is sent. A catalog
attached with `SECURED_VIEWS true` shows the view's columns under the table's
name, and fails rather than reading the table when the view cannot be read. Most
views lack some columns of their table. So it makes the secured views convenient to reach; it does not stop
anyone reaching the base tables. What limits that is who holds the role granting
the report — see
[the security notes](CAPABILITIES.md#row-level-security-is-not-inherited).

---

## Further reading

- [SSO](SSO.md) — how the browser flow works, and what it does not do
- [Metadata and caching](METADATA.md) — where the dictionary comes from, why paging looks the way it does
- [Capabilities and limits](CAPABILITIES.md) — what this can and cannot do
- [Updating](UPDATING.md) — moving to a new DuckDB version

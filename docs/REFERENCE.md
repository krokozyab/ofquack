# Function reference

Every function, parameter and setting. New here? Start with the
[quick start](../README.md#quick-start).

## Find it

| I want to… | Use |
|---|---|
| Save how to connect | [`CREATE SECRET`](#connecting) |
| Sign in through a browser | [`fusion_scanner_sso_login()`](#fusion_scanner_sso_login) |
| Query tables by name | [`ATTACH`](#attaching-fusion-as-a-schema) |
| Run Oracle SQL | [`oracle_fusion_query()`](#oracle_fusion_querysql) |
| Find tables and columns | [`oracle_fusion_tables()`, `oracle_fusion_columns()`](#the-dictionary) |
| Read REST resources | [`oracle_fusion_rest()` and its lists](#rest-resources) |
| Read business object views | [`oracle_fusion_rods()` and its list](#business-object-views-rods-experimental) |
| Check the setup, see what was sent | [Diagnostics](#diagnostics) |
| Refresh what is remembered about Fusion | [Cache functions](#fusion_scanner_cache_status) |
| Change how queries behave | [Settings](#settings) |

The same list is available where you type:

```sql
SELECT function_name, description, examples[1] AS example
FROM duckdb_functions()
WHERE list_contains(categories, 'oracle_fusion');
```

## How to read this page

Almost everything here is a **table function**: you call it by selecting from it.

```sql
SELECT * FROM fusion_scanner_sso_login();
```

In Oracle you would write `SELECT * FROM TABLE(my_function())`. Some of these
functions *do* something: this one opens a browser and waits for you to sign in.
The row you get back tells you how it went.

Arguments are given by position, `oracle_fusion_columns('GL_JE_HEADERS')`, or by
name with `:=`, `oracle_fusion_query('…', fetch_size := 2000)`.

---

## Connecting

### `CREATE SECRET … (TYPE oracle_fusion, …)`

Saves where your Fusion is and how to sign in, so that no query has to repeat it
and no password ends up in your query history. There are three ways to sign in,
which DuckDB calls providers.

#### `PROVIDER config` — username and password (the default)

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    USERNAME 'your.name',
    PASSWORD '…'
);
```

#### `PROVIDER browser` — corporate single sign-on

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo'
);
```

This only says where to sign in. The window opens when you call
[`fusion_scanner_sso_login()`](#fusion_scanner_sso_login).

#### `PROVIDER oauth` — an application, for jobs with no person

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER oauth,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    TOKEN_ENDPOINT 'https://idcs-<id>.identity.oraclecloud.com/oauth2/v1/token',
    CLIENT_ID '…',
    CLIENT_SECRET '…',
    OAUTH_SCOPE '…'
);
```

For scheduled jobs. The application is a confidential one in your identity domain
with the *client credentials* grant, and it needs the same access as a person:
*Access SOAP* and the right to run the report. Tokens are kept in memory and
renewed by themselves. If the application is refused, the query fails with the
reason and is not repeated.

**Not tried on a live Fusion environment yet:** which `OAUTH_SCOPE` it wants, and
whether BI Publisher accepts such a token.

#### Parameters

| Parameter | Provider | Meaning |
|---|---|---|
| `ENDPOINT` | all | Your instance, e.g. `https://fa-xxxx-dev1.fa.ocs.oraclecloud.com`. The BI Publisher service path is appended for you; give the full `…/xmlpserver/services/ExternalReportWSSService?WSDL` URL only if yours is non-standard. |
| `REPORT_PATH` | all | Absolute path of the deployed report, e.g. `/Custom/Financials/RP_ARB.xdo`. |
| `JSON_REPORT` | all | Report of the JSON data model (`DM_ARB2_V3`). Left out, `RP_ARB2_V3.xdo` in the folder of `REPORT_PATH` is used when it is there, which is asked once per process; `false` always uses `REPORT_PATH`. See [the two data models](#the-two-data-models). |
| `ON_CAST_ERROR` | all | `null` (default) or `error`: what a value that does not fit its column does. See `on_cast_error` below. |
| `NUMBER_MODE` | all | `double` (default), `decimal` or `text`: what an unconstrained `NUMBER` becomes. See `number_mode` below. |
| `SCHEMA` | all | Owner the dictionary queries filter on, and the schema reported for dictionary objects. Defaults to `FUSION`, which is what every instance seen so far uses. Upper-cased before it is compared. Two secrets that differ only here keep separate caches. |
| `FETCH_SIZE` | all | Rows per request, 1–10000, or `0` for a single request. Default 500. |
| `SECURED_VIEWS` | all | `true` rewrites HR tables to their `*_SECURED_LIST_V` equivalents. |
| `CONNECT_TIMEOUT` | all | Seconds to wait for the connection. Default 30. |
| `READ_TIMEOUT` | all | Seconds to wait for the response. Default 120. Raise it for slow reports. |
| `USERNAME`, `PASSWORD` | config | Fusion credentials, sent as HTTP Basic. |
| `AUTH` | config | `basic` (default) or `bearer`. |
| `TOKEN` | config | A JWT you obtained yourself, for `AUTH bearer`. |
| `TOKEN_ENDPOINT` | oauth | Token endpoint of the identity domain, e.g. `https://idcs-<id>.identity.oraclecloud.com/oauth2/v1/token`. Required. |
| `CLIENT_ID`, `CLIENT_SECRET` | oauth | The application's credentials. `CLIENT_ID` is required. |
| `OAUTH_SCOPE` | oauth | Space-delimited scope of the Fusion resource. Not `SCOPE`: `CREATE SECRET` keeps that for the URL prefix the secret applies to. |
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

`duckdb_secrets()` lists your secrets with passwords and tokens hidden.

> **Hidden from the list, not from the disk.** `CREATE PERSISTENT SECRET` writes
> `~/.duckdb/stored_secrets` unencrypted. A plain `CREATE SECRET` lives only for
> the session.

#### Which secret gets used

1. The one you name with `secret := 'name'`.
2. The one that matches `endpoint := 'https://…'`.
3. The only one there is.

With several secrets and no name you get an error that lists them, not a guess.

A secret's credentials go to its own host only. To query another host with
`endpoint :=`, give `username :=` and `password :=` for it too. `ENDPOINT` must be
`https`, except on this computer.

---

## Signing in with SSO

The [single sign-on guide](SSO.md) explains the whole flow.

### `fusion_scanner_sso_login()`

**Opens a browser window** at your Fusion, waits while you sign in, and keeps the
token for this session. If you are signed in already, it leaves things as they
are; `force := true` signs in again.

```sql
SELECT * FROM fusion_scanner_sso_login();
```

**Returns** `host`, `subject` (who you signed in as), `expires_at`, `signed_in`.

The token is shared by all connections of the program and gone when it exits. A
query without a sign-in fails and names this function; it never opens a window.

### `fusion_scanner_sso_status()`

Tells whether you are signed in and for how long. It asks Fusion nothing and never
shows the token.

```sql
SELECT * FROM fusion_scanner_sso_status();
```

**Returns** `host`, `have_token`, `subject`, `expires_at`, `should_refresh`,
`expires_in_seconds`, and `boss_expires_at` for [business object views](RODS.md).

### `fusion_scanner_sso_logout()`

Forgets the token for this host. The browser still remembers you, so the next
sign-in will probably not ask for a password.

```sql
SELECT * FROM fusion_scanner_sso_logout();
```

**Returns** `host`, `token_discarded`.

---

## Running SQL against Fusion

### `oracle_fusion_query(sql)`

Runs one Oracle SQL statement in Fusion and returns its rows as a table.

```sql
SELECT * FROM oracle_fusion_query($$
    SELECT je_header_id, name, currency_code
      FROM GL_JE_HEADERS
     WHERE creation_date > DATE '2025-01-01'
$$);
```

The text is **Oracle SQL**: `NVL`, `ROWNUM`, `CONNECT BY` and hints work as they do
in Oracle. Everything outside it is DuckDB SQL. With `$$ … $$` you need not double
the quotes inside.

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

**A quick look.** Nothing to configure:

```sql
SELECT * FROM oracle_fusion_query('SELECT * FROM FND_CURRENCIES_TL WHERE ROWNUM < 20');
```

**A large result.** Order it by an indexed key and take larger pages. Without an
order of your own, one over every column is added, and Oracle sorts the whole
result before the first page:

```sql
CREATE TABLE local_lines AS
SELECT * FROM oracle_fusion_query(
    'SELECT * FROM XLA_AE_LINES ORDER BY ae_header_id, ae_line_num',
    fetch_size := 5000
);
```

**A join with a file.** The join happens on your computer:

```sql
SELECT f.invoice_num, f.invoice_amount, x.comment
FROM oracle_fusion_query('SELECT invoice_id, invoice_num, invoice_amount FROM AP_INVOICES_ALL') f
JOIN read_csv('notes.csv') x USING (invoice_id);
```

#### A query that returns no rows is an error

An empty answer through the older report does not say which columns it has. Widen
the filter, or name the columns yourself:

```sql
SELECT * FROM oracle_fusion_query(
    'SELECT invoice_id, invoice_num FROM AP_INVOICES_ALL WHERE 1 = 0',
    columns := {'INVOICE_ID': 'BIGINT', 'INVOICE_NUM': 'VARCHAR'}
);
```

With `RP_ARB2_V3` in place you get an empty table instead, with every column as text.

---

## Attaching Fusion as a schema

### `ATTACH 'secret' AS name (TYPE oracle_fusion, …)`

Lets you query Fusion's tables by name.

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT invoice_num, invoice_amount
FROM f.AP_INVOICES_ALL
WHERE vendor_id = 12345;
```

`'fusion'` is the name of your secret, not a file. The options are the parameters
of `oracle_fusion_query`:

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion, FETCH_SIZE 5000);
ATTACH '' AS prod (TYPE oracle_fusion, SECRET prod_secret, REPORT_PATH '/Custom/CloudSQL/RP_ARB.xdo');
```

- **Attaching is instant.** The first query on a table reads its columns, and
  later ones only the data.
- **Types come from Fusion's dictionary.** A `NUMBER(10,2)` is a `DECIMAL`, a `DATE`
  is a `TIMESTAMP` because Oracle's has a time, and a `NUMBER` without a declared
  precision is a `DOUBLE` unless you choose another `number_mode`.
  [Why it matters](CAPABILITIES.md#numbers-and-dates).
- **A value that does not fit** reads as NULL. `ON_CAST_ERROR 'error'` fails the
  query and names it.
- **Nothing can be written.** `INSERT`, `CREATE TABLE`, `DROP` and the rest are
  refused.

#### Load the table list once

A tree in DBeaver, `SHOW TABLES` and autocomplete stay empty until the list of
tables has been read once on this computer:

```sql
SELECT * FROM oracle_fusion_tables();
```

Then refresh the tree (F5). A query that names a table loads the list by itself.
The other schemas have [lists of their own](SETUP.md#5-fill-the-table-tree). A
table nobody has queried yet shows one placeholder column.

#### When to use `ATTACH` and when to use `oracle_fusion_query`

| | `ATTACH` | `oracle_fusion_query` |
|---|---|---|
| You write | Table names | Oracle SQL as text |
| Types | From Fusion's dictionary | Worked out from the first page |
| Joins of Fusion tables | On your computer, after reading both | In Oracle |
| Oracle functions and hints | No | Yes |
| Reading a large table to the end | Every page costs the same | Give it an `ORDER BY` on an indexed key |

Attach to explore, export and join with local data. Use a query when Oracle should
join large tables, or when you already have the SQL.

---

## Business object views (RODS, experimental)

Read the [guide](RODS.md) for the setup, examples and rules. In an attached Fusion
they are the schema `rods`.

| Function | What it does |
|---|---|
| `oracle_fusion_rods('journalLinesExtract')` | Reads one view without `ATTACH` |
| `oracle_fusion_rods_views()` | Lists the views and fills the schema `rods`. `refresh := true` reads the list again |

---

<a name="child-resources"></a>
<a name="finders"></a>

## REST resources

Read the [guide](REST.md) for examples, child resources and finders. In an attached
Fusion they are the schemas `rest`, `rest_hcm` and `rest_crm`.

| Function | What it does |
|---|---|
| `oracle_fusion_rest('invoices')` | Reads one resource without `ATTACH`. `finder :=` and `params :=` read it through a finder |
| `oracle_fusion_rest_resources()` | Lists the resources and fills the three schemas. `refresh := true` reads the lists again |
| `oracle_fusion_rest_describe('invoices')` | Shows a resource's fields, children and finders |

---

## The dictionary

Answers about Fusion's tables are kept on your computer until you ask for new ones
with `refresh := true`. [How the cache works](METADATA.md).

### `oracle_fusion_tables()`

Lists tables and views with their descriptions.

```sql
SELECT table_name, remarks
FROM oracle_fusion_tables()
WHERE remarks ILIKE '%invoice%';
```

**Returns** `table_name`, `table_type`, `remarks`, `table_id`.

**Named parameters:** the connection parameters, `refresh`, `cache_ttl_seconds`
(read again if older than this) and `page_size`.

The first call took between 16 and 30 seconds on a test environment with about
29,000 tables and views. A list that comes back incomplete is an error and is not
kept.

### `oracle_fusion_columns(table_name)`

```sql
SELECT * FROM oracle_fusion_columns('AP_INVOICES_ALL');
```

**Returns** `column_name`, `oracle_type`, `duckdb_type`, `precision`, `scale`,
`ordinal`, `nullable`, `remarks`, `lossy`.

`lossy` marks the columns for which Oracle declares no precision, so the DuckDB type
may not hold every digit:

```sql
SELECT column_name, oracle_type, duckdb_type
FROM oracle_fusion_columns('GL_JE_LINES')
WHERE lossy;
```

**Named parameters:** the connection parameters, `refresh`, `cache_ttl_seconds`.

### `fusion_scanner_cache_warm()`

Reads the columns of many tables ahead, so that the tree and `DESCRIBE` show them
before you query anything. You never need it for a query to work.

```sql
SELECT * FROM fusion_scanner_cache_warm(pattern := 'GL\_%', max_tables := 500);
```

**Named parameters:** `pattern` (required, a `LIKE` pattern with `\` as the escape),
`max_tables` (default 200, `0` for no limit), `cache_ttl_seconds`, `page_size` (of the
table list). Everything at once is `pattern := '%'` with `max_tables := 0`, and takes
hours.

**Returns** `tables_warmed`, `columns_cached`, `tables_without_columns`,
`already_cached`, `first_error`.

### `fusion_scanner_cache_status()`

Shows what is kept, for whom and where.

```sql
SELECT * FROM fusion_scanner_cache_status();
```

**Returns** `mode`, `path`, `endpoint`, `cached_tables`, `dictionary_tables`, `complete`,
`cached_columns`, `fresh_tables`, `fresh_columns`, `described_tables`, `principal`.

- `mode` is `read_write`, `read_only` or `memory`. The last two mean another program
  holds the file: slower to start, otherwise the same.
- `complete` compares the list with the number of tables Fusion reports.
- `described_tables` is the number of tables whose columns are known.
- Before a browser sign-in `principal` and the counts are NULL, since the cache
  belongs to a user.

### `fusion_scanner_cache_invalidate()`

Forgets what is kept, for example after a Fusion update.

```sql
SELECT * FROM fusion_scanner_cache_invalidate();                                 -- everything
SELECT * FROM fusion_scanner_cache_invalidate(table_name := 'AP_INVOICES_ALL');  -- one table
```

**Returns** `tables_removed`, `columns_removed`.

If the table was already queried through an attached Fusion, `DETACH` and `ATTACH` it
before you query it again.

---

## Diagnostics

### `fusion_scanner_check_setup()`

Goes through every step of reaching Fusion and says what to do about one that fails.

```sql
SELECT * FROM fusion_scanner_check_setup();
```

**Returns** `step`, `status`, `detail`. The steps are `secret`, `credentials`, `report`,
`json report` (the faster `RP_ARB2_V3`), `text order` (whether text filters can be sent)
and, with `BOSS_POD`, `boss`.

### What `EXPLAIN` shows

Put `EXPLAIN` before a query to see the statement Oracle would get, with the filters
that go along. When some stay on your computer, the plan says so. For a business
object view it shows the request and the fields that are left out, each with the
reason. The data is not read.

### `fusion_scanner_last_request()`

Shows what was really sent last, also when Fusion refused it. Never a token.

```sql
SELECT kind, http_status, elapsed_ms, error, request FROM fusion_scanner_last_request();
```

There is one row for the last request of each kind: `report` (a statement on tables),
`boss` (a business object view) and `rest`, from any connection of the program. **Returns** `kind`,
`target`, `sent_at`, `elapsed_ms`, `http_status`, `bql`, `parameters`, `request`, `error`.

### `fusion_scanner_version()`

```sql
SELECT fusion_scanner_version();
-- 0.7.0 (built Dec 21 2026 12:32:30)
```

A loaded extension stays loaded. If this shows an old version after an update,
restart the program.

---

## Settings

Change them for the session with `SET`, for example
`SET fusion_scanner_filter_pushdown = false;`. The defaults suit almost everyone.

| Setting | Default | What it does |
|---|---|---|
| `fusion_scanner_filter_pushdown` | `true` | Sends filters on attached tables to Oracle when it applies them exactly as DuckDB would. |
| `fusion_scanner_aggregate_pushdown` | `true` | Lets Fusion compute totals and groups under the same condition. |
| `fusion_scanner_stable_paging` | `true` | Gives every paged query an order, so that no row comes twice or is missed. Off is faster, and both can happen. |
| `fusion_scanner_metadata_page_size` | `2000` | Rows in a page of the table list. Lower it if the list does not load. |
| `fusion_scanner_rest_max_parents` | `1000` | How many parents one query on a [child resource](REST.md#read-the-lines-of-an-invoice) may read. `0` for no limit. |

### What is sent to Oracle

For attached tables. What is not sent is applied by DuckDB, so the result is the same.

- **Filters on numbers, dates and timestamps:** `=`, `<>`, `<`, `<=`, `>`, `>=`, `IN`,
  `IS [NOT] NULL`, and `AND` and `OR` of them.
- **Filters on text:** `=`, `<>` and `IN`, when Fusion compares text byte by byte
  (`check_setup` shows this as `text order`).
- **Totals:** `count`, `count(DISTINCT …)`, `sum` and `avg` of integers and decimals, `min` and
  `max` of numbers and timestamps, grouped by numbers, timestamps and `VARCHAR2`.
- **Join keys** of a local table: a few as a list, many whole numbers as ranges.
- **A `LIMIT` without `ORDER BY`**, up to `fetch_size` rows (from version 0.7.1).

Not sent: `LIKE`, `<` and `>` on text, a comparison with `''` (Oracle stores it as NULL),
text over 4,000 bytes, dates before 15 October 1582, functions of a column, a
condition over two columns, columns without a declared precision, and totals over a
filter that was not sent.

What it is worth, on a test environment:

| Query | Rows in the table | Time |
|---|---|---|
| Two `=` filters on `FND_LOOKUP_VALUES` | 380,421 | Under 5 seconds; without sending the filters it had not finished after 13 minutes |
| `GL_JE_HEADERS` joined to 300 local ids | 1,174,972 | About 7 seconds |
| `count(*)` of `GL_JE_HEADERS` | 1,174,972 | 5 seconds |

---

## Secured HR views

`secured_views := true` reads eleven HR tables through the `*_SECURED_LIST_V` views,
which apply your Fusion data security: `PER_ALL_PEOPLE_F` becomes
`PER_PERSON_SECURED_LIST_V`, and so on. It works for `oracle_fusion_query` and for a
Fusion attached with `SECURED_VIEWS true`, and is off by default.

An attached table then has the view's columns, which can be fewer. If the view cannot
be read, the query fails rather than reading the table.

It is a convenience, not a protection: anyone can leave it off.
[What does protect the data](CAPABILITIES.md#row-level-security-is-not-inherited).

---

## Errors a program can act on

Messages are written for people and may change. A program should read the code in the
exception's extra info, under `ofquack_error`:

| Code | Exception | When |
|---|---|---|
| `CREDENTIALS_REJECTED` | Invalid Input | Fusion refused the username and password, or sent the request to its sign-in page. Sending them again is refused again and counts towards a lockout. |
| `CREDENTIALS_MISSING` | Invalid Input | The secret has no `USERNAME`, so nothing was sent. |
| `NOT_SIGNED_IN` | Invalid Input, or I/O for a token Fusion refused and a browser sign-in that did not finish | No token, or one Fusion no longer takes. Sign in again. |
| `QUERY_REJECTED` | I/O | Oracle understood the statement and refused it: an `ORA-` error, a SOAP fault. |
| `NO_ROWS` | I/O | The statement returned no rows, so the result has no columns ([above](#a-query-that-returns-no-rows-is-an-error)). |
| `UNAVAILABLE` | I/O | Fusion could not be reached or did not answer usably: the network, an HTTP error, a response that is not a report, the circuit breaker. |

A cancelled query is an Interrupt error and has no code. Other errors have none either.

In C++:

```cpp
#include "ofquack/error_codes.hpp"

const auto &info = result->GetErrorObject().ExtraInfo();
const auto found = info.find(ofquack::error_code::KEY);
if (found != info.end() && found->second == ofquack::error_code::CREDENTIALS_REJECTED) {
	// forget the saved password
}
```

---

See also: [setup guide](SETUP.md) · [REST](REST.md) · [business object views](RODS.md) ·
[single sign-on](SSO.md) · [limits and security](CAPABILITIES.md) ·
[metadata cache](METADATA.md) · [README](../README.md)

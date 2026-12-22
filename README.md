<h1 align="center">Query Oracle Fusion Cloud with SQL, right from DuckDB</h1>

<p align="center">
  <strong>Read Fusion tables by name, join them with your own files, total millions of rows and export the result to Parquet.</strong>
</p>

<p align="center">
  Free. Open source. Read-only. No server in between.
</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/Install-from%20DuckDB-success.svg?style=for-the-badge" alt="Install from DuckDB"></a>
  <a href="docs/SETUP.md#1-check-your-duckdb"><img src="https://img.shields.io/badge/DuckDB-2.0.1-yellow.svg?style=for-the-badge" alt="DuckDB 2.0.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge" alt="MIT license"></a>
  <a href="https://github.com/krokozyab/ofquack"><img src="https://img.shields.io/github/stars/krokozyab/ofquack?style=for-the-badge" alt="Stars"></a>
</p>

<p align="center">
  <a href="#pick-a-task">Pick a task</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#good-to-know-before-you-rely-on-it">Limits and safety</a> ·
  <a href="#documentation">Documentation</a>
</p>

Oracle Fusion Cloud gives you no database connection. To see what is in
`AP_INVOICES_ALL` you build a report, or look for a REST resource that happens
to cover it.

Ofquack is a DuckDB extension that lets you write the query instead:

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT invoice_currency_code, count(*) AS invoices
FROM f.AP_INVOICES_ALL
GROUP BY ALL
ORDER BY invoices DESC;
```

Oracle does the counting, and only the totals travel to your computer. From
there it is ordinary DuckDB: join it, chart it, save it to a file.

The project is called Ofquack. The extension you install is called
`fusion_scanner`.

## Pick a task

In these examples `f` is your Fusion, attached as above.

| I want to… | Run | More |
|---|---|---|
| Look at a Fusion table | `SELECT * FROM f.GL_LEDGERS LIMIT 10;` | [Quick start](#quick-start) |
| Find the right table by a word | `SELECT table_name, remarks FROM oracle_fusion_tables() WHERE remarks ILIKE '%invoice%';` | [Dictionary](docs/REFERENCE.md#the-dictionary) |
| See a table's columns and types | `SELECT * FROM oracle_fusion_columns('AP_INVOICES_ALL');` | [Dictionary](docs/REFERENCE.md#the-dictionary) |
| Run an Oracle query I already have | `SELECT * FROM oracle_fusion_query('SELECT …');` | [Oracle SQL](docs/REFERENCE.md#running-sql-against-fusion) |
| Join Fusion with a CSV file | `SELECT * FROM read_csv('list.csv') JOIN f.FND_CURRENCIES_B USING (currency_code);` | [Attached tables](docs/REFERENCE.md#attaching-fusion-as-a-schema) |
| Export to Parquet | `COPY (SELECT * FROM f.GL_LEDGERS) TO 'ledgers.parquet';` | [Export](#export-and-keep-a-local-copy) |
| Keep a local copy and add what changed | `INSERT INTO my_periods SELECT …` | [Local copy](#export-and-keep-a-local-copy) |
| Extract journal lines in bulk | `SELECT * FROM f.rods.journalLinesExtract WHERE periodName = 'APR-25';` | [Business object views](docs/RODS.md) |
| Read a REST resource as a table | `SELECT InvoiceNumber, InvoiceAmount FROM f.rest.invoices LIMIT 10;` | [REST](docs/REST.md) |
| See what a query sends to Fusion | `EXPLAIN SELECT …` | [Diagnostics](docs/REFERENCE.md#diagnostics) |
| Find out why it does not connect | `SELECT * FROM fusion_scanner_check_setup();` | [Setup guide](docs/SETUP.md#something-not-working) |

<a name="before-you-start-the-report"></a>
<a name="install"></a>
<a name="your-first-query"></a>

## Quick start

You need DuckDB **2.0.1** and a Fusion user who may run BI Publisher reports.
The [setup guide](docs/SETUP.md) covers each step in detail, DBeaver included.

### 1. Add the report to Fusion (once per environment)

Fusion runs your SQL through a small BI Publisher report. Someone with write
access to the BI Publisher catalog uploads four files to
`/Shared Folders/Custom/Financials` (Catalog → **Upload**), in this order:

1. [DM_ARB.xdmz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/DM_ARB.xdmz)
2. [DM_ARB2_V3.xdmz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/DM_ARB2_V3.xdmz)
3. [RP_ARB.xdoz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/RP_ARB.xdoz)
4. [RP_ARB2_V3.xdoz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/RP_ARB2_V3.xdoz)

**Already using [ofjdbc](https://github.com/krokozyab/ofjdbc)?** Skip this step:
it is the same report.

> **For Fusion administrators:** this report runs any `SELECT` it is given.
> Decide who may run it before you upload it. See [safety](#safety).

### 2. Install the extension

```sql
INSTALL fusion_scanner FROM community;
LOAD fusion_scanner;
```

`INSTALL` is needed once, `LOAD` in every new session.

### 3. Connect

With single sign-on (Okta, Entra, MFA):

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo'
);

SELECT * FROM fusion_scanner_sso_login();   -- opens a browser window
```

With a Fusion user name and password, leave out `PROVIDER browser` and the
sign-in, and add `USERNAME '…'` and `PASSWORD '…'` to the secret. For a
scheduled job, see [OAuth](docs/SETUP.md#a-scheduled-job-oauth).

### 4. Query

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT * FROM f.GL_LEDGERS LIMIT 10;
```

The first query on a computer also reads the list of Fusion's tables, which can
take half a minute. After that the list is kept on disk.

<a name="first-run-load-the-table-list"></a>

**Browsing in DBeaver?** The tree stays empty until that list is loaded. Run
`SELECT * FROM oracle_fusion_tables();` once, select the catalog and press **F5**.
`rest` and `rods` have [lists of their own](docs/SETUP.md#5-fill-the-table-tree).

<a name="troubleshooting"></a>

### 5. Something not working?

```sql
SELECT * FROM fusion_scanner_check_setup();
```

One row per step (the secret, the sign-in, the report), each with what to do if
it failed. More in the [setup guide](docs/SETUP.md#something-not-working).

<a name="attaching-fusion-as-a-schema"></a>

## What you get

An attached Fusion has up to five schemas:

| Schema | What is in it | Example |
|---|---|---|
| `main` | Fusion's tables and views. The default, so `f.GL_LEDGERS` is enough | `f.AP_INVOICES_ALL` |
| `rest`, `rest_hcm`, `rest_crm` | Fusion's REST resources: finance and supply chain, HCM, CRM. [Guide](docs/REST.md) | `f.rest.invoices` |
| `rods` | Oracle's business object views, made for extracting data. Experimental, and needs one more setting. [Guide](docs/RODS.md) | `f.rods.journalLinesExtract` |

Filters, totals and join keys are sent to Fusion whenever the answer is certain
to be the same. The rest is worked out on your computer, so a condition Fusion
cannot take costs time, never rows.

### Export and keep a local copy

```sql
COPY (SELECT * FROM f.GL_LEDGERS) TO 'ledgers.parquet';
```

To work on the same data all day, copy it once and later add what is newer:

```sql
CREATE TABLE my_periods AS
SELECT * FROM f.GL_PERIODS;

INSERT INTO my_periods
SELECT * FROM f.GL_PERIODS
WHERE last_update_date > (SELECT max(last_update_date) FROM my_periods);
```

Only the newer rows are read from Fusion. A row changed in Fusion is added
again beside its old version, and a deleted one stays in your copy.

For large extracts look at the [`rods` schema](docs/RODS.md) first: on a test
environment, 6.2 million journal lines went to Parquet in about seven minutes.

<a name="two-sql-dialects-in-one-statement"></a>

### Two ways to write a query

Name an attached table and you write **DuckDB SQL**. Pass text to
`oracle_fusion_query` and the text is **Oracle SQL**, run by Oracle as you wrote it:

```sql
SELECT count(*)                                            -- DuckDB SQL
FROM oracle_fusion_query($$
    SELECT * FROM GL_JE_HEADERS WHERE status = 'P' AND ROWNUM <= 100
$$);                                                       -- Oracle SQL inside
```

Use the first for exploring, exporting and joining with local data. Use the
second for a query you already have, or when Oracle should join large tables
itself. The `$$` saves you from doubling every quote.
[How to choose](docs/REFERENCE.md#when-to-use-attach-and-when-to-use-oracle_fusion_query).

## How it works

```mermaid
flowchart LR
    subgraph Local["Your computer"]
        A["DuckDB shell, DBeaver or your script"]
        B["DuckDB + fusion_scanner"]
        C[("Your files and local tables")]
        A --> B
        B <--> C
    end
    subgraph Oracle["Your Oracle Fusion"]
        D["BI Publisher report"]
        E["REST APIs"]
        F["Business object views"]
    end
    B -->|HTTPS| D
    B -->|HTTPS| E
    B -->|HTTPS| F
```

DuckDB is a free SQL engine that runs inside a program on your computer. There
is no server to install. Ofquack adds Fusion to it, and connects directly from
your computer to your Fusion environment as the user you signed in with.

<a name="what-to-expect-from-it"></a>

## Good to know before you rely on it

- **Read-only.** You can read Fusion, never change it.
- **Seconds, not milliseconds.** Each query on a Fusion table runs a report. A
  small one takes a few seconds, a full read of a million rows takes minutes.
- **One request at a time.** Queries to the same environment wait for each
  other, so that Fusion is not flooded with report sessions.
- **Large amounts are read as floating point** when Fusion declares no
  precision for the column. [Read them as decimals or text](docs/CAPABILITIES.md#numbers-and-dates)
  when every digit matters.
- **Platforms:** macOS on Apple silicon, Linux and Windows. On a Mac with an
  Intel processor, and on DuckDB 1.5, you get an older version without `rest` and `rods`.

### Safety

- **A narrow Fusion role does not narrow what you can read.** Fusion checks that
  you may run the report. It does not apply the row-level security you see on a
  Fusion page. Give the report to the people meant to have that access, through
  a role of its own.
- **No service of ours is involved.** Your computer talks directly to your Fusion
  and to your organisation's own sign-in page.
- **Sign-in tokens stay in memory.** A password in `CREATE PERSISTENT SECRET` is
  written to disk unencrypted; the plain `CREATE SECRET` keeps it for the session.

Read the [security notes](docs/CAPABILITIES.md#security-notes) before using it
with production.

<a name="building-from-source"></a>

## Documentation

| Guide | Read it when |
|---|---|
| [Setup guide](docs/SETUP.md) | You are installing, connecting DBeaver, or something does not work |
| [Function reference](docs/REFERENCE.md) | You need every function, parameter and setting |
| [REST resources](docs/REST.md) | You query invoices, workers or accounts through REST |
| [Business object views](docs/RODS.md) | You extract large volumes |
| [Single sign-on](docs/SSO.md) | You sign in with Okta, Entra or MFA |
| [What it can and cannot do](docs/CAPABILITIES.md) | You plan to rely on it: types, limits, security |
| [The metadata cache](docs/METADATA.md) | A table is missing, or Fusion was just updated |
| [Building and updating](docs/UPDATING.md) | You build it from source |

## Ofquack or ofjdbc?

Both read the same Fusion, through the same report, and come from the same author.

| Choose | If you want to |
|---|---|
| **Ofquack** (this one) | Work in DuckDB: join Fusion with files, build local tables, export, run scripts |
| [**ofjdbc**](https://github.com/krokozyab/ofjdbc) | Work in DBeaver or another JDBC tool: autocomplete, diagrams, ready-made checks for imports and scheduled processes |

## Questions and contributions

Something is unclear, broken or missing? [Open an issue](https://github.com/krokozyab/ofquack/issues).
Include the output of `SELECT fusion_scanner_version();` and the error, but leave
out host names, passwords and data.

Built on the [DuckDB extension template](https://github.com/duckdb/extension-template)
and released under the [MIT license](LICENSE).

---

<p align="center">
  <strong>You already know SQL. Now Fusion answers it.</strong>
  <br><br>
  <a href="#quick-start">Run your first query</a>, and if Ofquack saves you time, leave a ⭐ so others can find it.
</p>

# Business object views (RODS)

For large extracts, Oracle has a faster way out of Fusion than a report: the
business object views behind Data Extraction, such as `journalLinesExtract`.
In an attached Fusion they are the schema `rods`.

```sql
SELECT periodName, count(*) AS lines
FROM f.rods.journalLinesExtract
GROUP BY periodName;

COPY (
    SELECT * FROM f.rods.journalLinesExtract
    WHERE periodName IN ('JAN-25', 'FEB-25', 'MAR-25')
) TO 'journal_lines' (FORMAT parquet, PARTITION_BY (periodName));
```

Fusion does the counting, and the rows are read without running a report for each
page. On a test environment a `count(*)` over 23.5 million rows took about two
seconds, and 6.2 million rows went to Parquet in about seven minutes.

**This part is experimental.** It works with a browser sign-in only.

## Turn it on

Add one setting, `BOSS_POD`, to a browser secret, and sign in again:

```sql
CREATE OR REPLACE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    BOSS_POD '<pod>'
);

SELECT * FROM fusion_scanner_sso_login(force := true);
ATTACH 'fusion' AS f (TYPE oracle_fusion);
```

**Where to find `<pod>`.** Ask an administrator of your identity domain for the
*Primary audience* of the application **Oracle BOSS Cloud (Spectra)**. It looks
like `urn:opc:resource:fusion:<pod>:boss`, and `<pod>` is the part you need. It
is not simply the first part of the host name.

**The sign-in for these views lasts about an hour.** After that, run
`fusion_scanner_sso_login(force := true)` again.
`fusion_scanner_sso_status()` shows when, in `boss_expires_at`.

If something fails, `SELECT * FROM fusion_scanner_check_setup();` checks this too,
in the row `boss`.

## Find a view

```sql
SELECT * FROM oracle_fusion_rods_views();
```

This lists the views of your environment (about 4,600 on a test one) and keeps
the list, which also fills the tree in DBeaver after F5. Pass `refresh := true` to
read it again. When several modules have a view of the same name, it is listed as
`view__module`, or `view__module__businessObject` if that still repeats.

A view you have not queried yet shows a placeholder column.

Without `ATTACH`, name the view in a function. If the name is not unique, write
`module.businessObject.view`:

```sql
SELECT * FROM oracle_fusion_rods('journalLinesExtract') WHERE periodName = 'APR-25';
```

## Write queries that stay fast

| Fusion does it | Your computer does it, after reading the rows |
|---|---|
| `=` and `IN` on text | `LIKE` and ordering on text |
| `=`, `<`, `<=`, `>`, `>=`, `IN`, `BETWEEN` on whole numbers and dates | Filters on other types |
| `count`, `sum`, `avg`, `min`, `max`, `count(DISTINCT …)` | `min` and `max` of text, sums of doubles, `FILTER (WHERE …)`, `TRY_CAST`, `count(DISTINCT …)` beside other totals or groups |
| `GROUP BY` and `SELECT DISTINCT` on text, whole numbers and dates | Totals in a query with any filter from this column |

So write `periodName IN ('JAN-25', 'FEB-25')` rather than
`periodName LIKE '%-25'`: the second reads the whole view first. `EXPLAIN` shows
which of the two you get.

**Amounts arrive as text**, because no decimal type holds all of them. Cast them,
and Fusion still does the sum:

```sql
SELECT periodName, sum(accountedDr::DECIMAL(18,2)) AS debit
FROM f.rods.journalLinesExtract
GROUP BY periodName;
```

An amount too large for the type you chose is an error, not a wrong total.

**Dates** are compared by the day. Some of them carry a time that Fusion does not
return; `= DATE '2026-12-11'` finds them all the same.

## What a complete result means here

- Rows are read in the order of the view's key, 5,000 at first and then up to
  50,000 at a time. A read ends only when Fusion has nothing more to give.
- A view with no usable key is read in one page and compared with Fusion's own
  count. If it does not fit in a page, you get an error, not a part of the result.
- A value that does not match its field's type is an error, not a guess.

## Types and fields

| Fusion | DuckDB |
|---|---|
| int32, int64 | `BIGINT` |
| double | `DOUBLE` |
| date | `DATE` |
| date-time | `TIMESTAMPTZ` |
| boolean | `BOOLEAN` |
| string, big-decimal | `VARCHAR` |

Translatable fields, fields Fusion keeps within a module and fields of other
types are left out. `EXPLAIN` lists them, each with the reason.

---

See also: [REST resources](REST.md), [the reference](REFERENCE.md), and
[the README](../README.md).

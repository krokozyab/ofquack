# What it can and cannot do

Read this before you build something on it. Most limits follow from one fact:
Fusion has no database connection, so every query on a table is a BI Publisher
report run in the background.

[In short](#in-short) · [Speed](#speed) · [Numbers and dates](#numbers-and-dates) ·
[What Fusion computes](#what-fusion-computes-and-what-you-do) ·
[Security notes](#security-notes)

## In short

| You can | You cannot |
|---|---|
| Read any table or view the report's user can | Change anything in Fusion |
| Join Fusion with local files and tables | Work without [the report](SETUP.md#2-add-the-report-to-fusion), apart from REST |
| Export any result | Get an answer in milliseconds |
| Read [REST resources](REST.md) and [business object views](RODS.md) | See primary and foreign keys on attached tables |
| Sign in with SSO, a password or a token | Have an expired browser sign-in renewed in the middle of a query |
| Run on macOS, Linux and Windows | Run in a web browser (WebAssembly) |

## Speed

- **A small query takes a few seconds**, however simple it is.
- **A large read takes minutes.** It arrives in pages of 500 rows, and each page
  is a request. Raise `FETCH_SIZE` (up to 10,000) on the secret or the `ATTACH`
  for fewer, larger pages, and name only the columns you need.
- **Queries to one environment run one after another.** Fusion keeps a session
  for every report, and many at once would burden it.
- **A query not answered in 120 seconds fails** and is not sent again, because it
  may still be running in Fusion. Narrow it, or raise `READ_TIMEOUT`.
- **For millions of rows** try [business object views](RODS.md) first.

A few habits help:

- Filter and total in the query. Fusion then sends less.
- Preview with a small `LIMIT`. Fusion is asked for only that many rows, from
  version 0.7.1 also quickly on large tables without a primary key.
- With `oracle_fusion_query` on a large table, write your own `ORDER BY` on an
  indexed key. Without one, the extension orders by every column to keep the
  pages consistent, and Oracle has to sort everything first.

## Numbers and dates

**Attached tables** take their types from Fusion's dictionary. Two are worth
knowing before you add up a column:

- **An Oracle `DATE` includes a time**, so it arrives as `TIMESTAMP`.
- **Many amount columns declare no precision**, `GL_JE_LINES.ENTERED_DR` among
  them. They arrive as `DOUBLE`, which is fine for looking and can lose the last
  digits of very large numbers. Choose another form for the whole attachment:

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion, NUMBER_MODE 'decimal');  -- DECIMAL(38,6)
ATTACH 'fusion' AS f (TYPE oracle_fusion, NUMBER_MODE 'text');     -- every digit, as text

SELECT * FROM oracle_fusion_columns('GL_JE_LINES') WHERE lossy;    -- where it matters
```

**`oracle_fusion_query`** has no dictionary to ask and works the types out from the
first page:

- Codes with leading zeros, such as `'00123'`, stay text.
- `all_varchar := true` keeps every column as text.
- A query that finds no rows can be an error, since there is nothing to take the
  columns from. [What to do](REFERENCE.md#a-query-that-returns-no-rows-is-an-error).

**A value that does not fit its column becomes NULL**, so that one odd row does not
cost you the rest. If you would rather know, use `on_cast_error := 'error'`: the
query then fails and names the value.

An empty string is NULL, as always in Oracle.

<a name="filter-pushdown-is-conservative"></a>

## What Fusion computes, and what you do

On attached tables, a filter or total goes to Oracle when the result is certain to
be the same. Otherwise your computer applies it to the rows that come back.
**Either way the result is right; only the time differs.**

| Oracle does it | Your computer does it |
|---|---|
| `=`, `<>`, `<`, `<=`, `>`, `>=`, `IN`, `IS NULL` on numbers and dates | Filters on `DOUBLE` columns without a declared precision |
| `=`, `<>`, `IN` on text | `LIKE`, `<` and `>` on text, `= ''` |
| `count`, `count(DISTINCT …)`, `sum` and `avg` of exact numbers, `min` and `max` of numbers and dates | `min` and `max` of text, `sum` and `avg` of `DOUBLE` |
| `GROUP BY` numbers, dates and text | Totals in a query with any filter from this column |
| The keys of a local table you join to | Joins between two Fusion tables |

`EXPLAIN` shows the statement Oracle gets. For a join of two large Fusion tables,
write it in Oracle SQL with `oracle_fusion_query` and let Oracle do it.
[The exact rules](REFERENCE.md#settings).

A query with `ROWNUM`, `OFFSET` or `FETCH` of its own in `oracle_fusion_query` is
sent once, as written, and has to fit into one answer.

## Security notes

### Row-level security is not inherited

**Who can run the report can read whatever the report can read.** Fusion checks who
you are and that you may run it. It does not limit *which rows* come back.

- **A narrow Fusion role does not narrow this.** Oracle says so itself: SQL on base
  tables does not necessarily follow Fusion's data security. For HR the supported
  way is the `*_SECURED_LIST_V` views
  ([Oracle's documentation][secured-list-views]).
- **Treat access to the report like a database account**, not like a report
  subscription. Grant it through a role made for it, held only by the people meant
  to have that reach. This is the control that counts, because Fusion enforces it.
- **`secured_views := true` is a convenience, not a protection.** It reads eleven HR
  tables through their secured views, but it works on your computer and anyone can
  leave it off. [Details](REFERENCE.md#secured-hr-views).

[secured-list-views]: https://docs.oracle.com/en/cloud/saas/human-resources/ochus/business-intelligence-publisher-secured-list-views.html

### Credentials on this machine

- **Passwords.** `CREATE SECRET` keeps them for the session.
  `CREATE PERSISTENT SECRET` writes them to `~/.duckdb/stored_secrets`
  **unencrypted**; `duckdb_secrets()` hides them from view, not from the disk. The
  same goes for an OAuth client secret and a token you pass yourself.
- **Tokens** from a browser sign-in or OAuth stay in memory.
- **The browser profile** in `~/.fusion_scanner/chrome-profile` stays on disk with
  its cookies.
- **The table list** in `~/.fusion_scanner` holds names and descriptions, no data.
- **Credentials go to their own host only**, and only over `https`.

OAuth has not been tried on a live Fusion environment yet: which scope it needs, and
whether BI Publisher accepts such a token, is open.

---

See also: [the setup guide](SETUP.md), [the reference](REFERENCE.md), and
[the README](../README.md).

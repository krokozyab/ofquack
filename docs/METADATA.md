# The metadata cache

Asking Fusion which tables it has takes seconds, so the answers are kept on your
computer. You rarely need to think about this. The two times you do:

**The tree is empty.** Nothing has been loaded yet. Run this once and refresh:

```sql
SELECT * FROM oracle_fusion_tables();
```

**Fusion was updated**, and a new table or column is missing:

```sql
SELECT * FROM oracle_fusion_tables(refresh := true);                              -- the table list
SELECT * FROM fusion_scanner_cache_invalidate(table_name := 'GL_JE_HEADERS');     -- one table's columns
SELECT * FROM fusion_scanner_cache_invalidate();                                  -- everything
```

If you had already queried the table through an attached Fusion, `DETACH` and
`ATTACH` it again.

## What is kept

The names, descriptions and columns of tables, and the lists of REST resources and
business object views. **No data from your tables.** It is one file,
`~/.fusion_scanner/metadata.duckdb`, and deleting it is safe: it fills again as you
work.

Nothing expires by itself, because Fusion's tables change only with Oracle's
quarterly updates. After one, refresh.

Each environment and each user has a set of their own, so DEV and PROD never mix. Look at
what is there with:

```sql
SELECT * FROM fusion_scanner_cache_status();
```

## What costs a request

| You do | Requests to Fusion |
|---|---|
| `ATTACH` | None |
| Open the tree or `SHOW TABLES` | None; empty until the list is loaded |
| Query a table for the first time | The table list if it is missing, then this table's columns |
| Query it again | Only the data |

A table you have not queried yet therefore shows a placeholder column in the tree
and in `DESCRIBE`. Query it once, use
`SELECT * FROM oracle_fusion_columns('…')`, or load a whole module ahead:

```sql
SELECT * FROM fusion_scanner_cache_warm(pattern := 'GL\_%', max_tables := 500);
```

## If the list will not load

The extension asks Fusion how many tables there are and refuses a list that came
back shorter, so you never work with half of one unnoticed. If that happens, ask for
smaller pages:

```sql
SET fusion_scanner_metadata_page_size = 1000;
SELECT * FROM oracle_fusion_tables(refresh := true);
```

If another program holds the file, this session keeps its own copy in memory. It is
slower to start and otherwise the same; `mode` in the status says which you have.

## Where the answers come from

| Question | Source in Fusion |
|---|---|
| Tables and views | `FND_TABLES`, `FND_VIEWS` |
| Columns of a table | `FND_COLUMNS` |
| Columns of a view | `ALL_TAB_COLUMNS` |
| Keys and indexes | `ALL_CONSTRAINTS`, `ALL_INDEXES` and their columns |

---

See also: [the setup guide](SETUP.md), [the reference](REFERENCE.md#the-dictionary),
and [the README](../README.md).

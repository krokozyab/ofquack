# REST resources as tables

Fusion's REST resources (`invoices`, `suppliers`, `workers`…) appear in an
attached Fusion as tables you can filter, join and export.

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT InvoiceNumber, InvoiceAmount
FROM f.rest.invoices
WHERE InvoiceCurrency = 'EUR'
LIMIT 10;
```

They use the same secret and sign-in as everything else, and need no report.
Checked with a browser sign-in; a password or OAuth secret has not been tried
with REST on a live environment yet.

## Find a resource

| Schema | Covers |
|---|---|
| `rest` | Financials, Supply Chain, Procurement, Projects |
| `rest_hcm` | Human resources |
| `rest_crm` | Sales and service |

```sql
SELECT * FROM oracle_fusion_rest_resources();          -- all of them, about 4,000
SELECT * FROM oracle_fusion_rest_describe('invoices'); -- fields, children, finders
```

The first statement takes about half a minute and is kept on disk. **Until it has
run once, the REST schemas look empty** in DBeaver's tree: run it, then press F5.
A resource you name in a query works without it. An API family you cannot read
is one row with its `error`.

A resource you have not queried yet shows one placeholder column,
`rest_fields_not_read_yet`. Query it once and refresh the tree.

## Read the lines of an invoice

What REST calls a child resource is a table of its own, named by its path:
`invoices__invoiceLines`, then `invoices__invoiceLines__invoiceDistributions`.
The first columns are the keys of the levels above. You say which parents you want:

```sql
SELECT * FROM f.rest.invoices__invoiceLines
WHERE __parent_InvoiceId IN (1001, 1002);

SELECT p.id, l.LineAmount
FROM my_invoices p
JOIN f.rest.invoices__invoiceLines l ON l.__parent_InvoiceId = p.id;
```

- **Without parents it is an error**, because reading the lines of every invoice
  would take thousands of requests.
- One query reads up to 1,000 parents.
  `SET fusion_scanner_rest_max_parents = 5000;` allows more, `0` removes the limit.
- Lines come 100 invoices to a request. Deeper levels cost one request for each
  row above them.
- Filters on a child's own columns are applied on your computer.
- The children show up in the tree after the resource itself was queried or
  described. A resource whose key is not one searchable field does not offer them.

## Use a finder

Some resources, such as `ledgerBalances`, can only be read through a *finder*, a
search Oracle has prepared. The error names the ones there are.

```sql
SELECT * FROM oracle_fusion_rest('ledgersLOV',
    finder := 'KeywordFinder',
    params := {'SearchTerm': 'Vision'});
```

Parameters are checked before anything is sent, because Fusion answers an empty
one with **every row**. An unknown parameter, a missing required one, an empty
value, or a value with `,` `;` `=` or `"` is an error. An optional one you leave
out narrows nothing.

`oracle_fusion_rest` also reads any resource without `ATTACH`:
`'invoices'`, `'rest_hcm.workers'`, `'rest_crm.accounts'`.

## What makes it fast, and what does not

Fusion returns at most 500 rows to a request, so **filter what you can and name
the columns you need**.

| Sent to Fusion | Applied on your computer |
|---|---|
| The columns you name | |
| `=` and `IN` on text and numbers, `=` on dates | `<>` and ordering on text, `LIKE`, `= ''` |
| `<>`, `<`, `<=`, `>`, `>=`, `BETWEEN` on numbers and dates | Any condition on a date with time |
| `IS NULL`, `IS NOT NULL` | Fields Fusion does not let you search by |
| The other table's keys in a join, 100 to a request | Text with `'` `*` `\` or `;` in it |

Every filter is applied again to what comes back, so the result is right either way.

If rows change while a long read is running and one would come twice or be
missed, the read fails instead of giving you a wrong result. Run it again.

## Types

| REST | DuckDB |
|---|---|
| integer | `BIGINT` |
| number | `DECIMAL(38,10)` |
| date | `DATE` |
| datetime | `TIMESTAMPTZ` |
| boolean | `BOOLEAN` |
| string | `VARCHAR` |

Other types, such as attachments, are not read; `EXPLAIN` names them. A value its
type cannot hold exactly is an error, never rounded. Leave that column out, or
read numbers as text with `number_mode := 'text'`.

---

See also: [business object views](RODS.md) for large extracts,
[the reference](REFERENCE.md), and [the README](../README.md).

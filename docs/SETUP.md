# Setup guide

From nothing to your first Fusion query. The upload in step 2 is done once for
each Fusion environment. Everything else happens on your computer.

[1. DuckDB](#1-check-your-duckdb) · [2. The report](#2-add-the-report-to-fusion) ·
[3. The extension](#3-install-the-extension) · [4. Connect](#4-connect) ·
[5. The table tree](#5-fill-the-table-tree) · [Something not working?](#something-not-working)

## 1. Check your DuckDB

DuckDB is a free SQL engine that runs inside a program on your computer. If you
have never used it, [install it](https://duckdb.org/install/) and start
`duckdb` in a terminal, or use it from DBeaver. There is no server, no
instance and nobody to ask for access.

```sql
SELECT version();
```

| You have | You get |
|---|---|
| DuckDB 2.0.1 on macOS (Apple silicon), Linux or Windows | The version these pages describe |
| DuckDB 1.5.6 | The older 0.3.1, without REST and business object views |
| DuckDB 2.0.1 on a Mac with an Intel processor | Nothing yet: use DuckDB 1.5.6, or [build it](UPDATING.md#building-from-source) |

An extension works only with the DuckDB version it was built for, so an update
of DuckDB may need to wait for an update of the extension.

**In DBeaver**, create a DuckDB connection. The version is that of DBeaver's
DuckDB driver: if `SELECT version();` shows an older one, change the driver's
library in the driver settings and reconnect.

## 2. Add the report to Fusion

Fusion runs your SQL through a small BI Publisher report, so the report has to
be there first.

**Already using [ofjdbc](https://github.com/krokozyab/ofjdbc)?** It is the same
report, so skip this step. Your `REPORT_PATH` is the folder in your JDBC URL
plus `/RP_ARB.xdo`: `jdbc:wsdl://<host>/Custom/Financials` gives
`/Custom/Financials/RP_ARB.xdo`.

Otherwise you need write access to the BI Publisher catalog, or an
administrator who has it. Upload these four files to
`/Shared Folders/Custom/Financials` (Catalog → **Upload**), data models first:

1. [DM_ARB.xdmz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/DM_ARB.xdmz)
2. [DM_ARB2_V3.xdmz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/DM_ARB2_V3.xdmz)
3. [RP_ARB.xdoz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/RP_ARB.xdoz)
4. [RP_ARB2_V3.xdoz](https://github.com/krokozyab/ofjdbc/raw/master/otbireport/RP_ARB2_V3.xdoz)

The second pair is faster on wide and large results and takes longer SQL. It is
used by itself when it is there; the first pair answers the few queries it
cannot take. [What differs](REFERENCE.md#the-two-data-models).

**Keep the folder if you can.** `RP_ARB2_V3` looks for its data model in
`/Custom/Financials`. In another folder, open the report, choose **Edit** and
point it to the data model next to it.

**Replacing an older data model?** BI Publisher keeps the old one in its cache
by path, so uploading over it has no effect.

**Who may run it.** A user needs the *Access SOAP* privilege and permission to
run the report. The report runs any `SELECT` it is given, so grant it through a
role of its own: [security notes](CAPABILITIES.md#security-notes).

## 3. Install the extension

```sql
INSTALL fusion_scanner FROM community;
LOAD fusion_scanner;
```

`INSTALL` downloads it once. `LOAD` is needed in every new session. To get a
newer version later, run `FORCE INSTALL fusion_scanner FROM community;`, then
reconnect and `LOAD` it.

## 4. Connect

A *secret* is where DuckDB keeps connection details, so that they do not appear
in your queries. Create one for each Fusion environment.

### Single sign-on

For Okta, Entra, MFA and anything else you sign in to in a browser:

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo'
);

SELECT * FROM fusion_scanner_sso_login();
```

The second statement opens a browser window. Sign in as you always do, and the
window reports back to DuckDB. [More about SSO](SSO.md).

### User name and password

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    USERNAME 'your.name',
    PASSWORD '…'
);
```

A secret lasts for the session. `CREATE PERSISTENT SECRET` keeps it for the next
one, but writes the password to `~/.duckdb/stored_secrets` **unencrypted**. An
SSO secret holds no password, so it is safe to keep.

### A scheduled job: OAuth

When nobody is there to sign in, `PROVIDER oauth` gets its own tokens for an
application registered in your identity domain.
[Parameters](REFERENCE.md#provider-oauth--an-application-for-jobs-with-no-person).
This has not been tried on a live Fusion environment yet, so test it before you
plan around it.

### Try it

```sql
ATTACH 'fusion' AS f (TYPE oracle_fusion);

SELECT * FROM f.GL_LEDGERS LIMIT 10;
```

`'fusion'` is the name of the secret and `f` is the name you will use in
queries. The first query also loads the list of tables, about half a minute on a
test environment.

## 5. Fill the table tree

You can query any table by name at once. To **browse** tables in DBeaver, load
the lists first. Each is read once and kept on disk:

| Schema | Run once |
|---|---|
| `main`: Fusion's tables and views | `SELECT * FROM oracle_fusion_tables();` |
| `rest`, `rest_hcm`, `rest_crm` | `SELECT * FROM oracle_fusion_rest_resources();` |
| `rods`, if your secret has `BOSS_POD` | `SELECT * FROM oracle_fusion_rods_views();` |

Then select the attached catalog and press **F5**. There is no need to attach
it again.

A table you have not queried yet shows one placeholder column in the tree.
Query it once and refresh, or look its columns up with
`SELECT * FROM oracle_fusion_columns('GL_LEDGERS');`.

## Something not working?

Start here. It checks each step and says what to do about the one that failed:

```sql
SELECT * FROM fusion_scanner_check_setup();
```

| What you see | What to do |
|---|---|
| `fusion_scanner_…` or `oracle_fusion_…` **does not exist** | The extension is installed but not loaded in this session. Run `LOAD fusion_scanner;` |
| **The old version** after an update | A loaded extension stays loaded. Reconnect or restart the program, `LOAD` again, and check `SELECT fusion_scanner_version();` |
| **No tables in the tree** | [Load the lists](#5-fill-the-table-tree), then press F5 |
| **A table does not exist**, and you know it does | Fusion may have been updated. Run `SELECT * FROM oracle_fusion_tables(refresh := true);` |
| **Redirected … to a sign-in page** | The password was not accepted, or your Fusion uses SSO: use `PROVIDER browser` and sign in |
| **Redirected … to a page of the application** | The user lacks *Access SOAP* or cannot open BI Publisher |
| **Not signed in** | The sign-in expired. Run `SELECT * FROM fusion_scanner_sso_login();` |
| **No complete answer came within 120s** | Ask for less: fewer columns, a filter, a `LIMIT`. Or raise `READ_TIMEOUT` on the secret |
| **Returned no rows, so the result has no columns** | `oracle_fusion_query` found nothing and cannot tell the columns. Widen the filter, or [name the columns](REFERENCE.md#a-query-that-returns-no-rows-is-an-error) |

To see what was really sent to Fusion and what came back:

```sql
SELECT * FROM fusion_scanner_last_request();
```

Still stuck? [Open an issue](https://github.com/krokozyab/ofquack/issues) with
the error and the version. Leave out host names, passwords and data.

---

Next: [pick a task](../README.md#pick-a-task) or look through the
[function reference](REFERENCE.md).

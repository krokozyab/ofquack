# Signing in with single sign-on

If you sign in to Fusion through Okta, Entra or a second factor, you have no
password to put into a query. Sign in through your browser instead:

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    PROVIDER browser,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo'
);

SELECT * FROM fusion_scanner_sso_login();
```

A browser window opens at your Fusion. Sign in the way you always do. When Fusion
lets you in, the window hands its access token to DuckDB, and you can query.

You need Chrome, Edge or Chromium. There is nothing to register, no client secret
and no password for the extension to see: the sign-in happens between you and
your organisation.

## Day to day

```sql
SELECT * FROM fusion_scanner_sso_status();               -- signed in? as whom? until when?
SELECT * FROM fusion_scanner_sso_login();                -- sign in, if it is time to
SELECT * FROM fusion_scanner_sso_login(force := true);   -- sign in again now
SELECT * FROM fusion_scanner_sso_logout();               -- forget the token
```

- **A query never opens a browser.** Without a sign-in it fails and tells you to
  run `fusion_scanner_sso_login()`. That way a script cannot get stuck at a window
  nobody sees.
- **The token is not renewed by itself.** When `should_refresh` is true, sign in
  again before you start something long.
- **Signing in tomorrow is usually quick.** The browser remembers you, as it does
  on any site.

## What is kept, and where

| What | Where | After you close DuckDB |
|---|---|---|
| Access token | In memory | Gone |
| Browser cookies | `~/.fusion_scanner/chrome-profile` | Kept, so you need not sign in from scratch |
| Host and report path | In the secret | Kept only with `CREATE PERSISTENT SECRET` |

The status function never shows the token itself. It works like a password for as
long as it is valid, and should not end up in your query history.

To forget you completely, sign out and delete the `chrome-profile` folder.

## When it does not work

| What happens | What to do |
|---|---|
| **No browser found** | Set `CHROME_PATH` on the secret, or the environment variable `OFQUACK_CHROME_PATH` |
| **You signed in, and nothing happens** | Go on until you see Fusion itself, not only the sign-in page. If you need longer, raise `SSO_TIMEOUT_SECONDS` |
| **A second window asks you to sign in again** | A Chrome window from an earlier sign-in is still open. Close it and try again |
| **`Not signed in to <host>`** on a query | Run `fusion_scanner_sso_login()` |
| **Your sign-in starts at another address** | Set `SSO_LOGIN_URL` on the secret. Normally the host of `ENDPOINT` is enough |

## Without a browser

**A scheduled job** can use an OAuth application: see
[`PROVIDER oauth`](REFERENCE.md#provider-oauth--an-application-for-jobs-with-no-person).

**A server where you already have a token** can take it directly:

```sql
CREATE SECRET fusion (
    TYPE oracle_fusion,
    ENDPOINT 'https://<your-fusion-host>',
    REPORT_PATH '/Custom/Financials/RP_ARB.xdo',
    AUTH 'bearer',
    TOKEN '<token>'
);
```

## For your security team

- The browser is started on this computer with a debugging port open to this
  computer only. Once you are signed in, the page asks Fusion for a token through
  `/fscmRestApi/anticsrf` and `/fscmRestApi/tokenrelay`.
- The token is collected only on a page of the Fusion host or of the
  `SSO_LOGIN_URL` host, which must be `https`, and is sent only to the Fusion host.
- The token's signature is not checked here. Fusion checks it on every use; the
  extension reads only when it expires.

---

See also: [the setup guide](SETUP.md), [the reference](REFERENCE.md#signing-in-with-sso),
and [the README](../README.md).

#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ofquack {

struct BrowserAuthSettings {
	//! Fusion host to sign in to, e.g. https://host.fa.em2.oraclecloud.com
	std::string login_url;
	//! The host the token is for. Only its pages, or the login URL's, are asked for one.
	std::string host;
	//! Explicit browser binary. Empty means search the usual places.
	std::string chrome_path;
	//! Profile directory. Empty means ~/.fusion_scanner/chrome-profile.
	std::string profile_dir;
	//! Use a throwaway profile, so nothing is remembered between runs.
	bool use_temp_profile = false;
	//! The BOSS scope (RodsScope) to ask the token relay for as well; empty for none.
	std::string boss_scope;
	int64_t timeout_seconds = 300;
	//! Polled while waiting for the person: Ctrl-C ends the wait.
	std::function<bool()> is_cancelled;
};

struct BrowserAuthResult {
	std::string access_token;
	std::string refresh_token;
	int64_t expires_in_seconds = 0;
	std::string subject;
	//! The BOSS token, when a scope was asked for and the relay gave one.
	std::string boss_token;
	int64_t boss_expires_in_seconds = 0;
	//! The relay's HTTP status for the BOSS token, to say why there is none.
	std::string boss_status;
};

//! Signs in through a real browser and comes back with a bearer token.
//!
//! The browser does the authentication -- Okta, Entra, a smartcard, whatever
//! the organisation uses -- and this only collects the result. Fusion hands a
//! signed-in session its own token through /fscmRestApi/tokenrelay, so no
//! client secret, no registered application, and no password ever reaches this
//! process.
//!
//! Blocking and interactive: it opens a window and waits for a person. Only
//! call it from somewhere a person is expecting that.
BrowserAuthResult AuthenticateThroughBrowser(const BrowserAuthSettings &settings);

//! Path of the browser to drive, or empty if none was found.
//! Order: OFQUACK_CHROME_PATH, then the usual install locations.
std::string FindBrowser(const std::string &configured_path);

//! Where to send the browser when the secret does not say.
//!
//! The report endpoint and the application live on the same host, and reaching
//! the application unauthenticated is what triggers the sign-on redirect -- so
//! the scheme and host of the endpoint are all that is needed. sso_login_url
//! exists for the instances where they are not: a separate vanity host, or a
//! sign-in that has to start at a particular page.
std::string DefaultLoginUrl(const std::string &endpoint);

//! The JavaScript run in the signed-in page to collect the token. Exposed so a
//! test can assert the endpoints it uses without launching anything.
//! `boss_scope`: also collect a BOSS token for that scope (empty: none).
//! `hosts`: the only hosts whose pages it asks (empty: any).
std::string TokenCollectionScript(const std::string &boss_scope = "", const std::vector<std::string> &hosts = {});

} // namespace ofquack

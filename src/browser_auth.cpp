#include "ofquack/browser_auth.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/http_curl.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/proc.hpp"
#include "ofquack/websocket.hpp"

#include <algorithm>
#include <chrono>
#include <system_error>
#include <filesystem>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <set>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ofquack {

namespace {

//! How often to ask the page whether a token is available yet. The person is
//! typing a password and possibly answering a second factor, so this is a slow
//! poll on purpose.
constexpr int64_t POLL_INTERVAL_MS = 2000;
//! Chrome writes its debugging port and starts listening within a second or so.
constexpr int64_t PORT_WAIT_MS = 10000;

std::string HomeDirectory() {
#ifdef _WIN32
	// Wide: the ANSI environment mangles a user name outside the code page.
	const wchar_t *profile = _wgetenv(L"USERPROFILE");
	return profile ? Narrowed(profile) : "";
#else
	const char *home = std::getenv("HOME");
	return home ? home : "";
#endif
}

bool PathExists(const std::string &path) {
	if (path.empty()) {
		return false;
	}
#ifdef _WIN32
	return GetFileAttributesW(Widened(path).c_str()) != INVALID_FILE_ATTRIBUTES;
#else
	struct stat info {};
	return stat(path.c_str(), &info) == 0;
#endif
}

void EnsureDirectory(const std::string &path) {
	if (path.empty() || PathExists(path)) {
		return;
	}
#ifdef _WIN32
	CreateDirectoryW(Widened(path).c_str(), nullptr);
#else
	mkdir(path.c_str(), 0700);
#endif
}

//! Unique to this sign-in: a port number alone is reused, and a profile left by
//! another sign-in under it would hand over that sign-in's cookies.
std::string TemporarySuffix() {
	static std::atomic<uint64_t> counter {0};
	const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
	return std::to_string(now) + "-" + std::to_string(counter++);
}

//! Removes a directory tree when it goes out of scope, quietly.
struct RemovedOnExit {
	explicit RemovedOnExit(std::string path_p) : path(std::move(path_p)) {
	}
	~RemovedOnExit() {
		// Chrome's last processes can still hold files open for a moment (on
		// Windows the job's close is asynchronous): a few tries, then give up.
		for (int attempt = 0; attempt < 10; attempt++) {
			std::error_code failed;
			std::filesystem::remove_all(std::filesystem::u8path(path), failed);
			if (!failed) {
				return;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
		}
	}
	RemovedOnExit(const RemovedOnExit &) = delete;
	RemovedOnExit &operator=(const RemovedOnExit &) = delete;
	std::string path;
};

std::string EnvironmentValue(const char *name) {
#ifdef _WIN32
	const wchar_t *value = _wgetenv(Widened(name).c_str());
	return value ? Narrowed(value) : "";
#else
	const char *value = std::getenv(name);
	return value ? value : "";
#endif
}

} // namespace

std::string TokenCollectionScript(const std::string &boss_scope, const std::vector<std::string> &hosts) {
	// Runs inside the signed-in Fusion page, so it inherits the session cookie.
	// The anti-CSRF token has to be fetched first: tokenrelay rejects a request
	// without it, which is what stops another site from doing this.
	std::string script = R"JS((async () => {
  try {
    const hosts = TOKEN_HOSTS;
    if (hosts.length && !hosts.includes(location.host)) { return {status: 'waiting', detail: 'at ' + location.host}; }
    const csrfResponse = await fetch('/fscmRestApi/anticsrf', {method: 'GET', credentials: 'same-origin'});
    if (!csrfResponse.ok) { return {status: 'waiting'}; }
    const csrf = await csrfResponse.json();
    const relayResponse = await fetch('/fscmRestApi/tokenrelay', {
      method: 'GET',
      credentials: 'same-origin',
      headers: {'X-XSRF-TOKEN': csrf.xsrftoken}
    });
    if (!relayResponse.ok) { return {status: 'waiting'}; }
    const data = await relayResponse.json();
    if (!data.access_token || data.access_token.length < 50) { return {status: 'waiting'}; }
    const result = {
      status: 'success',
      token: data.access_token,
      refreshToken: data.refresh_token || '',
      expiresIn: data.expires_in || 0
    };
    const bossScope = BOSS_SCOPE;
    // A failure here must not cost the Fusion token already in hand.
    if (bossScope) try {
      // A fresh anti-CSRF token, as the JDBC driver asks one right before this relay.
      const bossCsrf = await (await fetch('/fscmRestApi/anticsrf', {
        method: 'GET', credentials: 'same-origin', cache: 'no-store', headers: {'Accept': 'application/json'}
      })).json();
      const bossResponse = await fetch('/fscmRestApi/tokenrelay?scopesfq=' + encodeURIComponent(bossScope), {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {'Accept': 'application/json', 'X-XSRF-TOKEN': bossCsrf.xsrftoken}
      });
      const boss = bossResponse.ok ? await bossResponse.json() : {};
      result.bossToken = boss.access_token || '';
      result.bossExpiresIn = boss.expires_in || 0;
      result.bossStatus = String(bossResponse.status);
      // Right after a sign-in the scoped relay can refuse for a few seconds
      // while the plain one already answers: asked again on the next polls,
      // then reported (a wrong pod is refused every time).
      if (!result.bossToken) {
        window.__ofquackBossTries = (window.__ofquackBossTries || 0) + 1;
        if (window.__ofquackBossTries < 6) { return {status: 'waiting', detail: 'boss ' + result.bossStatus}; }
      }
    } catch (error) {
      result.bossStatus = 'error: ' + String(error);
      window.__ofquackBossTries = (window.__ofquackBossTries || 0) + 1;
      if (window.__ofquackBossTries < 6) { return {status: 'waiting', detail: 'boss ' + result.bossStatus}; }
    }
    return result;
  } catch (error) {
    return {status: 'waiting', detail: String(error)};
  }
})())JS";
	std::string list;
	for (const auto &host : hosts) {
		list += (list.empty() ? "" : ",") + json::QuoteString(host);
	}
	script.replace(script.find("TOKEN_HOSTS"), 11, "[" + list + "]");
	// The BOSS token is asked for only when a pod is set: its scope names the pod.
	script.replace(script.find("BOSS_SCOPE"), 10, json::QuoteString(boss_scope));
	return script;
}

std::string DefaultLoginUrl(const std::string &endpoint) {
	if (endpoint.empty()) {
		return {};
	}
	const auto scheme_end = endpoint.find("://");
	const auto scheme = scheme_end == std::string::npos ? std::string("https://") : endpoint.substr(0, scheme_end + 3);
	auto rest = scheme_end == std::string::npos ? endpoint : endpoint.substr(scheme_end + 3);

	const auto path = rest.find_first_of("/?#");
	if (path != std::string::npos) {
		rest = rest.substr(0, path);
	}
	// Credentials in the authority would otherwise be handed to the browser.
	const auto at = rest.rfind('@');
	if (at != std::string::npos) {
		rest = rest.substr(at + 1);
	}
	return rest.empty() ? std::string() : scheme + rest;
}

std::string FindBrowser(const std::string &configured_path) {
	// Not const: a const local cannot be moved out of on return.
	auto from_environment = EnvironmentValue("OFQUACK_CHROME_PATH");
	if (!from_environment.empty()) {
		return from_environment;
	}
	if (!configured_path.empty()) {
		return configured_path;
	}

	// Edge is included because a managed Windows desktop often has it and not
	// Chrome, and it speaks the same debugging protocol.
	static const char *const CANDIDATES[] = {
#ifdef _WIN32
	    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
	    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
	    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
	    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
#elif defined(__APPLE__)
	    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
	    "/Applications/Chromium.app/Contents/MacOS/Chromium",
	    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
#else
	    "/usr/bin/google-chrome",
	    "/usr/bin/google-chrome-stable",
	    "/usr/bin/chromium",
	    "/usr/bin/chromium-browser",
	    "/snap/bin/chromium",
	    "/usr/bin/microsoft-edge",
#endif
	};

#ifdef _WIN32
	const auto local_app_data = EnvironmentValue("LOCALAPPDATA");
	if (!local_app_data.empty()) {
		const auto user_install = local_app_data + "\\Google\\Chrome\\Application\\chrome.exe";
		if (PathExists(user_install)) {
			return user_install;
		}
	}
#endif

	for (const auto *candidate : CANDIDATES) {
		if (PathExists(candidate)) {
			return candidate;
		}
	}
	return {};
}

namespace {

//! The page target Chrome opened, found through its HTTP debugging endpoint.
std::string FindPageWebSocketUrl(uint16_t port, const std::function<bool()> &is_cancelled) {
	HttpClient client;
	HttpRequest request;
	request.is_cancelled = is_cancelled;
	request.url = "http://127.0.0.1:" + std::to_string(port) + "/json/list";
	request.connect_timeout_seconds = 5;
	request.read_timeout_seconds = 5;
	request.may_resend = true;
	// The debugging endpoint answers a GET; an empty POST body is not accepted,
	// so this is issued as a GET by libcurl's default for an empty body.
	auto response = client.Get(request);
	if (response.status_code != 200) {
		throw RetryableError("The browser debugging endpoint returned HTTP " +
		                     std::to_string(response.status_code));
	}

	const auto targets = json::ParseArray(response.body);
	for (const auto &target : targets) {
		if (json::StringField(target, "type") == "page") {
			const auto url = json::StringField(target, "webSocketDebuggerUrl");
			if (!url.empty()) {
				return url;
			}
		}
	}
	throw RetryableError("The browser has no page open to sign in with");
}

//! One Chrome, one debugging connection, one login.
class BrowserSession {
public:
	BrowserSession(const std::string &executable, const BrowserAuthSettings &settings, const std::string &profile_dir,
	               uint16_t port)
	    : process(executable, {
	                              "--remote-debugging-port=" + std::to_string(port),
	                              "--user-data-dir=" + profile_dir,
	                              "--no-first-run",
	                              "--no-default-browser-check",
	                              "--disable-background-networking",
	                              "--disable-sync",
	                              settings.login_url,
	                          }),
	      settings_cancelled(settings.is_cancelled) {
	}

	//! True once the debugging port answers. False when the process died first,
	//! which is what happens when Chrome hands the URL to an instance that is
	//! already running and exits -- the caller retries with a fresh profile.
	bool WaitForPort(uint16_t port) {
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(PORT_WAIT_MS);
		while (std::chrono::steady_clock::now() < deadline) {
			if (settings_cancelled && settings_cancelled()) {
				throw CancelledError("The sign-in was cancelled");
			}
			if (IsLoopbackPortOpen(port)) {
				return true;
			}
			if (!process.IsRunning()) {
				return false;
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(250));
		}
		return false;
	}

private:
	ChildProcess process;
	std::function<bool()> settings_cancelled;
};

BrowserAuthResult PollForToken(WebSocket &socket, const BrowserAuthSettings &settings) {
	int next_message_id = 1;
	const auto send = [&](const std::string &method, const std::string &params) {
		const auto message = "{\"id\":" + std::to_string(next_message_id++) + ",\"method\":\"" + method +
		                     "\",\"params\":" + params + "}";
		socket.SendText(message);
	};

	send("Runtime.enable", "{}");
	send("Page.enable", "{}");

	// Only the replies to these: an event that happens to carry "status" and
	// "token" is not the script's answer.
	std::set<int64_t> evaluations;
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(settings.timeout_seconds);
	while (std::chrono::steady_clock::now() < deadline) {
		if (settings.is_cancelled && settings.is_cancelled()) {
			throw CancelledError("The sign-in was cancelled");
		}
		const auto expression = json::QuoteString(TokenCollectionScript(
		    settings.boss_scope, settings.host.empty()
		                             ? std::vector<std::string> {}
		                             : std::vector<std::string> {settings.host, HostOf(settings.login_url)}));
		evaluations.insert(next_message_id);
		send("Runtime.evaluate",
		     "{\"expression\":" + expression + ",\"awaitPromise\":true,\"returnByValue\":true}");

		// Chrome interleaves events with replies, so keep reading until the
		// evaluation result turns up or the poll interval runs out.
		const auto poll_until = std::chrono::steady_clock::now() + std::chrono::milliseconds(POLL_INTERVAL_MS);
		while (std::chrono::steady_clock::now() < poll_until) {
			if (settings.is_cancelled && settings.is_cancelled()) {
				throw CancelledError("The sign-in was cancelled");
			}
			std::string message;
			if (!socket.ReceiveText(message, 500)) {
				if (socket.Closed()) {
					// Returns at once from now on: waiting out the poll would spin.
					throw RetryableError("The browser closed the debugging connection before the sign-in completed");
				}
				continue;
			}
			if (!json::StringField(message, "method").empty() ||
			    evaluations.count(json::IntegerField(message, "id")) == 0 ||
			    json::StringField(message, "status") != "success") {
				continue;
			}
			BrowserAuthResult result;
			result.access_token = json::StringField(message, "token");
			if (result.access_token.empty()) {
				continue;
			}
			result.refresh_token = json::StringField(message, "refreshToken");
			result.expires_in_seconds = json::IntegerField(message, "expiresIn");
			result.boss_token = json::StringField(message, "bossToken");
			result.boss_expires_in_seconds = json::IntegerField(message, "bossExpiresIn");
			result.boss_status = json::StringField(message, "bossStatus");
			return result;
		}
	}
	throw PermanentError("Timed out waiting for the Oracle Fusion sign-in to complete after " +
	                     std::to_string(settings.timeout_seconds) +
	                     "s. Sign in in the browser window, or raise sso_timeout_seconds");
}

BrowserAuthResult RunOnce(const std::string &executable, const BrowserAuthSettings &settings,
                          const std::string &profile_dir, bool &port_failed) {
	const auto port = FindFreeLoopbackPort();
	BrowserSession session(executable, settings, profile_dir, port);
	if (!session.WaitForPort(port)) {
		port_failed = true;
		throw RetryableError("The browser did not open a debugging port");
	}
	port_failed = false;

	// The port can answer a moment before the page's target is listed or its
	// socket accepts: a few short tries rather than a failed sign-in.
	std::unique_ptr<WebSocket> connected;
	for (int attempt = 0;; attempt++) {
		try {
			connected = std::make_unique<WebSocket>(FindPageWebSocketUrl(port, settings.is_cancelled));
			break;
		} catch (const RetryableError &) {
			if (attempt >= 9) {
				throw;
			}
			if (settings.is_cancelled && settings.is_cancelled()) {
				throw CancelledError("The sign-in was cancelled");
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(200));
		}
	}
	auto &socket = *connected;
	auto result = PollForToken(socket, settings);
	socket.Close();
	return result;
}

} // namespace

BrowserAuthResult AuthenticateThroughBrowser(const BrowserAuthSettings &settings) {
	const auto executable = FindBrowser(settings.chrome_path);
	if (executable.empty()) {
		throw PermanentError(
		    "No Chrome, Chromium or Edge was found to sign in with. Set OFQUACK_CHROME_PATH, or pass "
		    "chrome_path on the secret, or obtain a token another way and use AUTH 'bearer'");
	}
	if (settings.login_url.empty()) {
		throw PermanentError("Browser sign-in needs the Fusion URL to open: set sso_login_url on the secret");
	}
	// It becomes an argument of the browser, where one that starts with -- is a switch.
	if (SendsInTheClear(settings.login_url) ||
	    std::any_of(settings.login_url.begin(), settings.login_url.end(),
	                [](char c) { return static_cast<unsigned char>(c) <= ' ' || c == 0x7F; })) {
		throw PermanentError("SSO_LOGIN_URL has to be an https:// address, not " + PrintableUrl(settings.login_url));
	}

	auto profile_dir = settings.profile_dir;
	// A throwaway profile goes when its Chrome has: it holds a session's cookies.
	std::unique_ptr<RemovedOnExit> throwaway;
	if (settings.use_temp_profile) {
		// Nothing remembered between sign-ins: a profile of its own each time.
		const auto home = HomeDirectory();
		if (home.empty()) {
			throw PermanentError("Could not locate a home directory for the browser profile");
		}
		EnsureDirectory(home + "/.fusion_scanner");
		profile_dir = home + "/.fusion_scanner/chrome-profile-temp-" + TemporarySuffix();
		throwaway = std::make_unique<RemovedOnExit>(profile_dir);
	} else if (profile_dir.empty()) {
		const auto home = HomeDirectory();
		if (home.empty()) {
			throw PermanentError("Could not locate a home directory for the browser profile");
		}
		profile_dir = home + "/.fusion_scanner";
		EnsureDirectory(profile_dir);
		profile_dir += "/chrome-profile";
	}
	EnsureDirectory(profile_dir);

	bool port_failed = false;
	try {
		return RunOnce(executable, settings, profile_dir, port_failed);
	} catch (const FusionError &) {
		if (!port_failed) {
			throw;
		}
	}

	// The browser exited without opening a port, which is what Chrome does when
	// it hands the URL to an instance that is already running under this
	// profile. A throwaway profile gets an independent process -- at the cost
	// of signing in again, since it carries no cookies.
	const auto temporary_profile = profile_dir + "-temp-" + TemporarySuffix();
	EnsureDirectory(temporary_profile);
	RemovedOnExit fallback(temporary_profile);
	bool ignored = false;
	return RunOnce(executable, settings, temporary_profile, ignored);
}

} // namespace ofquack

#include "ofquack/oauth.hpp"

#include "base64.h"
#include "ofquack/errors.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/json_util.hpp"

#include <algorithm>
#include <cctype>
#include "ofquack/token_cache.hpp"

#include <cctype>
#include <cstdio>
#include <functional>
#include <mutex>
#include <memory>
#include <map>
#include <chrono>

namespace ofquack {

namespace {

std::string FormEncoded(const std::string &text) {
	std::string out;
	for (const unsigned char c : text) {
		if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
			out.push_back(static_cast<char>(c));
		} else {
			char escaped[4];
			std::snprintf(escaped, sizeof(escaped), "%%%02X", c);
			out += escaped;
		}
	}
	return out;
}

//! Where the token is held in the token cache, which is otherwise keyed by host.
std::string CacheKey(const OAuthClient &client) {
	return "oauth\n" + client.token_endpoint + "\n" + client.client_id + "\n" + client.scope + "\n" +
	       std::to_string(std::hash<std::string>()(client.client_secret));
}

//! `error: error_description` of an OAuth error response, else its start.
std::string Described(const std::string &body) {
	const auto error = json::StringField(body, "error");
	const auto description = json::StringField(body, "error_description");
	if (error.empty() && description.empty()) {
		return json::Utf8Prefix(body, 300);
	}
	return error + (error.empty() || description.empty() ? "" : ": ") + description;
}

} // namespace

static bool ByHeader(const OAuthClient &client) {
	return client.client_auth == "basic";
}

std::string OAuthTokenForm(const OAuthClient &client) {
	std::string form = "grant_type=client_credentials";
	if (!ByHeader(client)) {
		form += "&client_id=" + FormEncoded(client.client_id);
		if (!client.client_secret.empty()) {
			form += "&client_secret=" + FormEncoded(client.client_secret);
		}
	}
	if (!client.scope.empty()) {
		form += "&scope=" + FormEncoded(client.scope);
	}
	return form;
}

std::string OAuthBasicHeader(const OAuthClient &client) {
	// RFC 6749 2.3.1: each part form-encoded before they are joined.
	const auto pair = FormEncoded(client.client_id) + ":" + FormEncoded(client.client_secret);
	return "Authorization: Basic " + base64_encode(reinterpret_cast<const unsigned char *>(pair.c_str()), pair.size());
}

std::string OAuthAccessToken(const OAuthClient &client, HttpClient &http, uint64_t connect_timeout_seconds,
                             uint64_t read_timeout_seconds, const std::function<bool()> &is_cancelled) {
	auto &cache = TokenCache::Get();
	const auto key = CacheKey(client);
	if (const auto held = cache.Lookup(key); held.Valid()) {
		return held.access_token;
	}
	// One request at a time per client: a burst of callers with no token would
	// otherwise each ask the identity provider, and the first answer serves
	// them all. Per client, so a stalled provider holds up only its own, and
	// the wait stays cancellable.
	static std::mutex registry_lock;
	static std::map<std::string, std::shared_ptr<std::timed_mutex>> fetching;
	std::shared_ptr<std::timed_mutex> mine;
	{
		std::lock_guard<std::mutex> guard(registry_lock);
		auto &slot = fetching[key];
		if (!slot) {
			slot = std::make_shared<std::timed_mutex>();
		}
		mine = slot;
	}
	while (!mine->try_lock_for(std::chrono::milliseconds(100))) {
		if (is_cancelled && is_cancelled()) {
			throw CancelledError("The OAuth token request was cancelled");
		}
	}
	std::lock_guard<std::timed_mutex> guard(*mine, std::adopt_lock);
	if (const auto held = cache.Lookup(key); held.Valid()) {
		return held.access_token;
	}
	const auto host = HostOf(client.token_endpoint);
	// [::1]:8080 is one host with its port, and HTTPS:// is https.
	const auto bare = host.rfind('[', 0) == 0 ? host.substr(0, host.find(']') + 1) : host.substr(0, host.find(':'));
	std::string scheme = client.token_endpoint.substr(0, 8);
	std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	if (scheme != "https://" && bare != "127.0.0.1" && bare != "localhost" && bare != "[::1]") {
		throw AuthenticationError("TOKEN_ENDPOINT " + client.token_endpoint +
		                          " is not https, and the request would carry the client secret in the clear");
	}
	HttpRequest request;
	request.url = client.token_endpoint;
	request.is_cancelled = is_cancelled;
	request.body = OAuthTokenForm(client);
	request.headers = {"Content-Type: application/x-www-form-urlencoded", "Accept: application/json"};
	if (ByHeader(client)) {
		request.headers.push_back(OAuthBasicHeader(client));
	}
	request.connect_timeout_seconds = connect_timeout_seconds;
	request.read_timeout_seconds = read_timeout_seconds;
	request.may_resend = true;
	const auto response = http.Post(request);
	const auto failed = "The OAuth token request to " + client.token_endpoint + " failed (HTTP " +
	                    std::to_string(response.status_code) + "): " + Described(response.body);
	if (response.status_code == 408 || response.status_code == 429 || response.status_code >= 500) {
		throw RetryableError(failed);
	}
	if (response.status_code < 200 || response.status_code >= 300) {
		// A rejected client or grant does not get better by asking again.
		throw AuthenticationError(failed);
	}
	const auto token = json::StringField(response.body, "access_token");
	if (token.empty()) {
		throw AuthenticationError("The OAuth token response from " + client.token_endpoint +
		                          " has no access_token: " + Described(response.body));
	}
	cache.Store(key, token, "", json::IntegerField(response.body, "expires_in"));
	return token;
}

void ForgetOAuthToken(const OAuthClient &client) {
	TokenCache::Get().Forget(CacheKey(client));
}

std::string OAuthCachedToken(const OAuthClient &client) {
	const auto held = TokenCache::Get().Lookup(CacheKey(client));
	return held.Valid() ? held.access_token : std::string();
}

void ForgetOAuthTokenIf(const OAuthClient &client, const std::string &access_token) {
	TokenCache::Get().ForgetIf(CacheKey(client), access_token);
}

} // namespace ofquack

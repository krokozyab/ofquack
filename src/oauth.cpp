#include "ofquack/oauth.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/token_cache.hpp"

#include <cctype>
#include <cstdio>
#include <functional>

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
		return body.substr(0, 300);
	}
	return error + (error.empty() || description.empty() ? "" : ": ") + description;
}

} // namespace

std::string OAuthTokenForm(const OAuthClient &client) {
	auto form = "grant_type=client_credentials&client_id=" + FormEncoded(client.client_id);
	if (!client.client_secret.empty()) {
		form += "&client_secret=" + FormEncoded(client.client_secret);
	}
	if (!client.scope.empty()) {
		form += "&scope=" + FormEncoded(client.scope);
	}
	return form;
}

std::string OAuthAccessToken(const OAuthClient &client, HttpClient &http, uint64_t connect_timeout_seconds,
                             uint64_t read_timeout_seconds) {
	auto &cache = TokenCache::Get();
	const auto key = CacheKey(client);
	const auto held = cache.Lookup(key);
	if (held.Valid()) {
		return held.access_token;
	}
	HttpRequest request;
	request.url = client.token_endpoint;
	request.body = OAuthTokenForm(client);
	request.headers = {"Content-Type: application/x-www-form-urlencoded", "Accept: application/json"};
	request.connect_timeout_seconds = connect_timeout_seconds;
	request.read_timeout_seconds = read_timeout_seconds;
	const auto response = http.Post(request);
	const auto failed = "The OAuth token request to " + client.token_endpoint + " failed (HTTP " +
	                    std::to_string(response.status_code) + "): " + Described(response.body);
	if (response.status_code == 429 || response.status_code >= 500) {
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

} // namespace ofquack

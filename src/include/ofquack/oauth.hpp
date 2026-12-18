#pragma once

#include "ofquack/http_curl.hpp"
#include "ofquack/transport.hpp"

#include <functional>
#include <string>

namespace ofquack {

//! The client credentials request, form-encoded. With client_auth "basic" the
//! client's id and secret go in a header instead; see OAuthBasicHeader.
std::string OAuthTokenForm(const OAuthClient &client);
std::string OAuthBasicHeader(const OAuthClient &client);

//! An access token for `client`: the one this process holds while it is still
//! good, or a new one from the token endpoint. Tokens are kept in memory only,
//! keyed by everything that makes a client, the secret's hash included, so a
//! client with another secret never gets one this one obtained. A refusal of the
//! endpoint is an AuthenticationError; 429 and 5xx are worth another try. The
//! endpoint must be https, or loopback: the request carries the client secret.
std::string OAuthAccessToken(const OAuthClient &client, HttpClient &http, uint64_t connect_timeout_seconds,
                             uint64_t read_timeout_seconds, const std::function<bool()> &is_cancelled);

//! Drops the held token, after Fusion rejected it: one can be revoked before it
//! expires.
void ForgetOAuthToken(const OAuthClient &client);

//! The client's cached, still valid token, or empty: never a request.
std::string OAuthCachedToken(const OAuthClient &client);

//! The same, only while the cached token is still access_token: another
//! thread's newer one stays.
void ForgetOAuthTokenIf(const OAuthClient &client, const std::string &access_token);

} // namespace ofquack

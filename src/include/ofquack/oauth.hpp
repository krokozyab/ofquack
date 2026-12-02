#pragma once

#include "ofquack/http_curl.hpp"
#include "ofquack/transport.hpp"

#include <string>

namespace ofquack {

//! The client credentials request, form-encoded.
std::string OAuthTokenForm(const OAuthClient &client);

//! An access token for `client`: the one this process holds while it is still
//! good, or a new one from the token endpoint. Tokens are kept in memory only,
//! keyed by everything that makes a client, the secret's hash included, so a
//! client with another secret never gets one this one obtained. A refusal of the
//! endpoint is an AuthenticationError; 429 and 5xx are worth another try.
std::string OAuthAccessToken(const OAuthClient &client, HttpClient &http, uint64_t connect_timeout_seconds,
                             uint64_t read_timeout_seconds);

//! Drops the held token, after Fusion rejected it: one can be revoked before it
//! expires.
void ForgetOAuthToken(const OAuthClient &client);

} // namespace ofquack

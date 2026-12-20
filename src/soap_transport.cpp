#include "ofquack/soap_transport.hpp"

#include "base64.h"
#include "ofquack/circuit_breaker.hpp"
#include "ofquack/error_decoder.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/http_curl.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/last_request.hpp"
#include "ofquack/jwt.hpp"
#include "ofquack/oauth.hpp"
#include "ofquack/report_call.hpp"
#include "ofquack/rest.hpp"
#include "ofquack/retry.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/token_cache.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <thread>

namespace ofquack {

namespace {

bool StartsWithIgnoringCase(const std::string &text, const std::string &prefix) {
	if (text.size() < prefix.size()) {
		return false;
	}
	for (size_t i = 0; i < prefix.size(); i++) {
		if (std::tolower(static_cast<unsigned char>(text[i])) != std::tolower(static_cast<unsigned char>(prefix[i]))) {
			return false;
		}
	}
	return true;
}

int64_t NowEpochMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

void ThrowIfCancelled(const RequestContext &context) {
	if (context.is_cancelled && context.is_cancelled()) {
		throw CancelledError("The Oracle Fusion request was cancelled");
	}
	if (context.deadline_epoch_ms != 0 && NowEpochMs() >= context.deadline_epoch_ms) {
		throw CancelledError("The Oracle Fusion request exceeded its deadline");
	}
}

//! Sleeps in short steps so a cancellation is noticed during the backoff rather
//! than only after it. A 30 second wait that ignores Ctrl-C is its own bug.
void SleepRespectingCancellation(uint64_t delay_ms, const RequestContext &context) {
	constexpr uint64_t STEP_MS = 100;
	for (uint64_t slept = 0; slept < delay_ms; slept += STEP_MS) {
		ThrowIfCancelled(context);
		std::this_thread::sleep_for(std::chrono::milliseconds(std::min(STEP_MS, delay_ms - slept)));
	}
}

//! Turns an HTTP error status into the right kind of exception.
//!
//! The 401 split matters: a rejected password must never be retried, because
//! repeating it can lock the account, while an expired bearer token is worth
//! one more attempt after a refresh. Fusion also reports a JWT that lacks the
//! SOAP privilege as a 500 with a specific message rather than as a 401.
[[noreturn]] void ThrowForStatus(const HttpResponse &response, const std::string &url, AuthMode auth) {
	const auto described = DescribeFailure(response.body);
	const auto suffix = described.empty() ? std::string() : ": " + described;

	if (response.status_code == 401 || response.status_code == 403) {
		// A token was sent, so a 401 is about the token whatever the header
		// says; an OAuth client gets a new one only on this error.
		auto offered = response.www_authenticate;
		std::transform(offered.begin(), offered.end(), offered.begin(),
		               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		// What was sent decides, not what the server offers: a password refused
		// is the password, even where Bearer is offered too.
		if (auth == AuthMode::BASIC && response.status_code == 401) {
			throw CredentialsRejectedError("Oracle Fusion rejected the credentials (HTTP " +
			                               std::to_string(response.status_code) + ")" + suffix +
			                               ". Check the username and password on the secret");
		}
		// A 403 is a token that works but may not do this -- unless the server
		// says the token itself is bad. Only a bad token is worth a new one.
		if (response.status_code == 401 || (auth != AuthMode::BASIC && offered.find("invalid_token") != std::string::npos)) {
			throw TokenExpiredError("Oracle Fusion rejected the bearer token" + suffix);
		}
		throw PermanentError("Oracle Fusion refused the request (HTTP 403): the signed-in user may not do this" +
		                     suffix);
	}
	if (response.status_code == 500 && auth != AuthMode::BASIC &&
	    response.body.find("Access denied. Check \"Access SOAP\" privilege") != std::string::npos) {
		throw TokenExpiredError("The Oracle Fusion token lacks the Access SOAP privilege" + suffix);
	}
	const auto oracle_errors = ExtractOracleErrors(response.body);
	for (const auto *transient : {"ORA-03113", "ORA-03114", "ORA-12170", "ORA-12514", "ORA-12541", "ORA-01555"}) {
		// The connection or the snapshot gave way, not the statement: a read
		// sent again can succeed.
		if (response.body.find(transient) != std::string::npos) {
			throw RetryableError("Oracle Fusion failed the request" + suffix);
		}
	}
	if (!oracle_errors.empty()) {
		throw QueryRejectedError("Oracle Fusion rejected the request" + suffix);
	}
	for (const auto *phrase : {"Report definition not found", "is not pointing to a report"}) {
		if (response.body.find(phrase) != std::string::npos) {
			throw ReportUnusableError("Oracle Fusion rejected the request" + suffix);
		}
	}
	// A resend would run the statement again.
	if (DescribesPermanentFailure(response.body) || (response.status_code == 500 && IsSoapFault(response.body))) {
		throw PermanentError("Oracle Fusion rejected the request" + suffix);
	}
	const auto message = "Oracle Fusion returned HTTP " + std::to_string(response.status_code) + " for " + PrintableUrl(url) + suffix;
	if (IsRetryableStatus(response.status_code)) {
		throw RetryableError(message);
	}
	throw PermanentError(message);
}

//! True when a redirect target looks like an authentication step rather than a
//! page of the application.
bool LooksLikeSignIn(const std::string &location) {
	static const char *const MARKERS[] = {"/oam/",     "/oamsso", "login",  "signin",
	                                      "sign-in",   "/sso",    "/adfs/", "/saml"};
	auto lowered = location;
	std::transform(lowered.begin(), lowered.end(), lowered.begin(),
	               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	for (const auto *marker : MARKERS) {
		if (lowered.find(marker) != std::string::npos) {
			return true;
		}
	}
	return false;
}

//! Explains a redirect, which is never a route to the answer.
//!
//! The two shapes mean different things and must not be reported alike. A
//! redirect to a sign-in page is an authentication failure. A redirect to a
//! page of the application -- Fusion's home page, typically -- means the
//! request was accepted as browser navigation rather than as a SOAP call, and
//! points at the endpoint or at the account's access to BI Publisher, not at
//! the credentials.
[[noreturn]] void RedirectedAway(const HttpResponse &response, const std::string &endpoint, AuthMode auth) {
	const auto target = response.location.empty() ? std::string("an unnamed page") : PrintableUrl(response.location);

	if (!response.location.empty() && !LooksLikeSignIn(response.location)) {
		throw PermanentError(
		    "Oracle Fusion redirected the SOAP request to " + target +
		    ", which is a page of the application rather than a sign-in page.\n"
		    "The request reached the server but was not treated as a web service call. Check that ENDPOINT "
		    "points at the BI Publisher service -- it should end in "
		    "/xmlpserver/services/ExternalReportWSSService?WSDL -- and that the account has the Access SOAP "
		    "privilege and can open BI Publisher.\nEndpoint used: " +
		    PrintableUrl(endpoint));
	}

	if (auth != AuthMode::BASIC) {
		throw TokenExpiredError("Oracle Fusion redirected the request to a sign-in page (" + target +
		                        "), so the token was not accepted." +
		                        (auth == AuthMode::BEARER ? " Sign in again with SELECT * FROM "
		                                                    "fusion_scanner_sso_login(force := true)"
		                                                  : " Check that the OAuth client may use BI Publisher"));
	}
	throw CredentialsRejectedError(
	    "Oracle Fusion redirected the request to a sign-in page (" + target +
	    ").\nThe credentials were not accepted, or this instance uses single sign-on -- in which case the "
	    "secret needs PROVIDER browser and SELECT * FROM fusion_scanner_sso_login().");
}

//! Releases a half-open probe that ends without recording an outcome: a
//! refusal, a redirect to sign-in, an HTML page, a missing token. Recording
//! releases it already, so the release is disarmed then.
class ProbeRelease {
public:
	ProbeRelease(CircuitBreaker &breaker_p, bool is_probe_p) : breaker(breaker_p), is_probe(is_probe_p) {
	}
	~ProbeRelease() {
		if (is_probe) {
			breaker.ReleaseProbe();
		}
	}
	ProbeRelease(const ProbeRelease &) = delete;
	ProbeRelease &operator=(const ProbeRelease &) = delete;

	void Recorded() {
		is_probe = false;
	}

private:
	CircuitBreaker &breaker;
	bool is_probe;
};

class SoapTransport : public FusionTransport {
public:
	explicit SoapTransport(FusionConfig config_p)
	    : config(std::move(config_p)), host(HostOf(config.endpoint)),
	      throttle(ThrottleForHost(host, config.max_concurrent_requests)),
	      breaker(BreakerForHost(host, CircuitBreakerSettings {config.breaker_threshold, config.breaker_recovery_ms})),
	      random_engine(std::random_device {}()) {
	}

	void ResetSession() override {
		// client_lock alone: it is what keeps a transfer off the handle being
		// replaced. Taking the host slot here too, in the other order from
		// Attempt (slot, then client_lock), deadlocked the two.
		std::lock_guard<std::mutex> guard(client_lock);
		client = std::make_unique<HttpClient>();
	}

	std::string Execute(const std::string &sql, const RequestContext &context) override {
		// A revoked bearer token is forgotten by Attempt, which knows which one it sent.
		if (config.auth != AuthMode::OAUTH) {
			return ExecuteOnce(sql, context);
		}
		try {
			return ExecuteOnce(sql, context);
		} catch (const TokenExpiredError &) {
			// A token can be revoked before it expires: Attempt forgot the one it
			// sent, so this asks for a new one, and tries once more.
			return ExecuteOnce(sql, context);
		}
	}

	std::string ExtractRods(const std::string &body, const RequestContext &context) override {
		RequestRecord record("boss",
		                     json::StringField(body, "module") + "." + json::StringField(body, "businessObject") + "." +
		                         json::StringField(body, "view"),
		                     body);
		try {
			auto answer = ExtractRodsOnce(body, context);
			record.Finish(LastHttpStatus(), "");
			return answer;
		} catch (const std::exception &error) {
			record.Finish(LastHttpStatus(), error.what());
			throw;
		}
	}

	std::string GetRest(const std::string &path, const RequestContext &context) override {
		RequestRecord record("rest", path.substr(0, path.find('?')), path);
		try {
			std::string answer;
			try {
				answer = GetRestOnce(path, context);
			} catch (const TokenExpiredError &) {
				// As Execute: an OAuth client gets one new token.
				if (config.auth != AuthMode::OAUTH) {
					throw;
				}
				answer = GetRestOnce(path, context);
			}
			record.Finish(LastHttpStatus(), "");
			return answer;
		} catch (const std::exception &error) {
			record.Finish(LastHttpStatus(), error.what());
			throw;
		}
	}

	std::string GetRestOnce(const std::string &path, const RequestContext &context) {
		const RetryPolicy policy {config.max_attempts, config.retry_base_ms, config.retry_max_ms, 2.0, 0.2};
		return ExecuteWithRetry(
		    policy,
		    [&]() {
			    ThrowIfCancelled(context);
			    const auto authorization = AuthorizationHeader(context);
			    RequirePrincipal(authorization, context);
			    HttpRequest request;
			    request.url = "https://" + host + path;
			    request.connect_timeout_seconds = config.connect_timeout_seconds;
			    request.read_timeout_seconds = config.read_timeout_seconds;
			    request.is_cancelled = context.is_cancelled;
			    // Without the framework version the second condition of a q= was
			    // dropped without a word.
			    request.headers = {"Accept: application/json", "REST-Framework-Version: 4", "Accept-Language: en",
			                       "User-Agent: ofquack", authorization};
			    HttpResponse response;
			    {
				    std::lock_guard<std::mutex> guard(rest_client_lock);
				    NoteAttempt();
				    response = rest_client->Get(request);
			    }
			    NoteHttpStatus(static_cast<int>(response.status_code));
			    return RestAnswer(response, path.substr(0, path.find('?')), authorization);
		    },
		    [&](uint64_t delay_ms) { SleepRespectingCancellation(delay_ms, context); },
		    [this]() {
			    std::uniform_real_distribution<double> distribution(0.0, 1.0);
			    std::lock_guard<std::mutex> guard(random_lock);
			    return distribution(random_engine);
		    });
	}

	//! The body of a 200, or the error the answer means. The path only: the
	//! query holds the values filtered by.
	std::string RestAnswer(const HttpResponse &response, const std::string &path, const std::string &authorization) {
		const auto status = response.status_code;
		const auto start = response.body.find_first_not_of(" \t\r\n");
		const bool html = start != std::string::npos && response.body[start] == '<';
		if (status == 200 && !html) {
			return response.body;
		}
		if (status == 401 || (status >= 300 && status < 400) || status == 200) {
			// A redirect or a page where JSON was due is the sign-in page.
			if (config.auth == AuthMode::BASIC) {
				throw CredentialsRejectedError("Fusion REST did not accept the username and password (HTTP " +
				                               std::to_string(status) + " for " + path + ")");
			}
			ForgetRejected(authorization);
			throw TokenExpiredError("Fusion REST did not accept the token (HTTP " + std::to_string(status) + " for " + path +
			                        ")" +
			                        (config.auth == AuthMode::BEARER
			                             ? ": sign in again with SELECT * FROM fusion_scanner_sso_login(force := true)"
			                             : ""));
		}
		const auto reason = RestReason(response.body);
		const auto said = "Fusion REST answered HTTP " + std::to_string(status) + " for " + path +
		                  (reason.empty() ? "" : ": " + reason);
		if (status == 403) {
			throw PermanentError(said + ". The signed-in user has no role that may read these rows; the resource's "
			                            "description can be readable all the same");
		}
		if (IsRetryableStatus(status)) {
			throw RetryableError(said);
		}
		throw PermanentError(said);
	}

	std::string ExtractRodsOnce(const std::string &body, const RequestContext &context) {
		ThrowIfCancelled(context);
		const auto token = TokenCache::Get().Lookup(RodsTokenKey(host));
		if (!token.Valid()) {
			throw TokenExpiredError("No BOSS token is held for " + host +
			                        ", or it has expired: set BOSS_POD on the secret and run SELECT * FROM "
			                        "fusion_scanner_sso_login(force := true)");
		}
		// Every page as the person the read began as: a sign-in between pages
		// would otherwise mix two people's rows in one result.
		if (!context.principal.empty() && TokenPrincipal(token.access_token) != context.principal) {
			throw AuthenticationError("Another user has signed in to Oracle Fusion since this RODS read began; run it "
			                          "again");
		}
		HttpRequest request;
		request.url = "https://" + host + "/api/boss/extraction/extract";
		request.body = body;
		request.connect_timeout_seconds = config.connect_timeout_seconds;
		request.read_timeout_seconds = config.read_timeout_seconds;
		request.is_cancelled = context.is_cancelled;
		request.headers = {"Content-Type: application/json", "Accept: application/json", "User-Agent: ofquack",
		                   "Authorization: Bearer " + token.access_token};
		const RetryPolicy policy {config.max_attempts, config.retry_base_ms, config.retry_max_ms, 2.0, 0.2};
		return ExecuteWithRetry(
		    policy,
		    [&]() {
			    ThrowIfCancelled(context);
			    HttpResponse response;
			    {
				    // Its own handle, kept between pages: BI Publisher's session
				    // cookie is no business of BOSS's.
				    std::lock_guard<std::mutex> guard(rods_client_lock);
				    NoteAttempt();
				    response = rods_client->Post(request);
			    }
			    NoteHttpStatus(static_cast<int>(response.status_code));
			    return RodsAnswer(response, token.access_token);
		    },
		    [&](uint64_t delay_ms) { SleepRespectingCancellation(delay_ms, context); },
		    [this]() {
			    std::uniform_real_distribution<double> distribution(0.0, 1.0);
			    std::lock_guard<std::mutex> guard(random_lock);
			    return distribution(random_engine);
		    });
	}

	//! The body of a 200, no rows for a 204, or the error the status means; 429,
	//! 502 and 503 are retried like any transient failure.
	std::string RodsAnswer(const HttpResponse &response, const std::string &sent_token) {
		const auto status = response.status_code;
		if (status == 200) {
			return response.body;
		}
		if (status == 204) {
			// What BOSS says of a read that finds nothing, a page past the end too.
			return "[]";
		}
		const auto title = json::StringField(response.body, "title");
		const auto detail = json::StringField(response.body, "detail");
		const auto said = json::Utf8Prefix(title + (title.empty() || detail.empty() ? "" : ": ") + detail, 300);
		if (status == 429 || status == 502 || status == 503) {
			throw RetryableError("BOSS is not available (HTTP " + std::to_string(status) + ")");
		}
		if (status == 401) {
			TokenCache::Get().ForgetIf(RodsTokenKey(host), sent_token);
			throw TokenExpiredError("BOSS rejected the token (HTTP 401): sign in again with SELECT * FROM "
			                        "fusion_scanner_sso_login(force := true)");
		}
		if (status == 403) {
			throw PermanentError("BOSS refused the read (HTTP 403): this user has no right to read that business "
			                     "object" + (said.empty() ? std::string() : " (" + said + ")"));
		}
		if (status == 504) {
			throw SlowQueryError("BOSS gave up on the read (HTTP 504): narrow it with a filter");
		}
		throw PermanentError("BOSS refused the read (HTTP " + std::to_string(status) + ")" +
		                     (said.empty() ? std::string() : ": " + said));
	}

private:
	std::string ExecuteOnce(const std::string &sql, const RequestContext &context) {
		const auto json_report = JsonReport(context);
		if (!json_report.empty()) {
			return ExecuteJsonReport(json_report, config.report_path, [&](ReportCall call, const std::string &path) {
				return Send(call, sql, path, context);
			});
		}
		try {
			return Send(ReportCall::XMLGEN, sql, config.report_path, context);
		} catch (const ReportUnusableError &error) {
			const std::string message = error.what();
			if (!config.json_report.empty() || sql.size() > XMLGEN_MAX_SQL_BYTES) {
				throw;
			}
			throw PermanentError(message + ".\nNeither " + config.report_path + " nor " +
			                     JsonReportNextTo(config.report_path) +
			                     " is there for this user. Deploy DM_ARB2_V3 and RP_ARB2_V3 into that folder");
		}
	}

	std::string Send(ReportCall call, const std::string &sql, const std::string &path, const RequestContext &context) {
		RequestRecord record("report", path, sql);
		try {
			auto answer = Retried(BuildReportCall(call, sql, path), context);
			record.Finish(LastHttpStatus(), "");
			return answer;
		} catch (const std::exception &error) {
			record.Finish(LastHttpStatus(), error.what());
			throw;
		}
	}

	//! One SOAP body, sent again on a transient failure.
	std::string Retried(const std::string &body, const RequestContext &context) {
		const RetryPolicy policy {config.max_attempts, config.retry_base_ms, config.retry_max_ms, 2.0, 0.2};
		auto response = ExecuteWithRetry(
		    policy,
		    [&]() {
			    ThrowIfCancelled(context);
			    return Attempt(body, context);
		    },
		    [&](uint64_t delay_ms) { SleepRespectingCancellation(delay_ms, context); },
		    [this]() {
			    std::uniform_real_distribution<double> distribution(0.0, 1.0);
			    std::lock_guard<std::mutex> guard(random_lock);
			    return distribution(random_engine);
		    });
		return response;
	}

	//! The report of the JSON model to read through, or empty for report_path's
	//! own dbms_xmlgen model.
	std::string JsonReport(const RequestContext &context) {
		if (SameReport(config.json_report, "false")) {
			return {};
		}
		if (!config.json_report.empty()) {
			return config.json_report;
		}
		auto path = JsonReportNextTo(config.report_path);
		if (SameReport(path, config.report_path)) {
			return path;
		}
		const auto &session = context.session;
		if (session && session->json) {
			return *session->json ? path : std::string();
		}
		const bool exists = ReportExists(path, Principal(), context);
		if (session) {
			session->json = exists;
		}
		return exists ? path : std::string();
	}

	//! Whose reports these are. A browser sign-in has no username, and the next
	//! person may see other reports; a renewed token is still the same person.
	std::string Principal() {
		if (config.auth == AuthMode::OAUTH) {
			// The scope too: one client with another scope may see other reports.
			return "oauth:" + config.oauth.client_id + " " + config.oauth.scope + "@" + config.oauth.token_endpoint;
		}
		const auto header = AuthorizationHeader();
		if (config.auth == AuthMode::BEARER) {
			const auto subject = ParseJwtClaims(header.substr(std::string("Authorization: Bearer ").size())).subject;
			if (!subject.empty()) {
				return subject;
			}
		}
		return std::to_string(std::hash<std::string>()(header));
	}

	//! Asked of BI Publisher once for each report and person (KnownReports), since a
	//! transport lives for one query and the question costs a request. Only an
	//! answer is remembered: without one the old report serves this scan.
	bool ReportExists(const std::string &path, const std::string &who, const RequestContext &context) {
		static KnownReports known;
		const auto key = config.endpoint + "\n" + path + "\n" + who;
		if (const auto held = known.Find(key, NowEpochMs() / 1000)) {
			return *held;
		}
		std::optional<bool> answer;
		try {
			ThrowIfCancelled(context);
			// Retried like any request: one transient failure is no "absent".
			answer = ReportExistsAnswer(Retried(BuildReportExists(path), context));
		} catch (const AuthenticationError &) {
			throw;
		} catch (const PermanentError &) {
		} catch (const RetryableError &) {
		} catch (const SlowQueryError &) {
			// The question timed out; the statement has not been sent yet.
		}
		if (!answer) {
			return false;
		}
		known.Put(key, *answer, NowEpochMs() / 1000);
		return *answer;
	}

	//! Builds the Authorization header for this attempt.
	//!
	//! For bearer auth the live token is read fresh each time rather than being
	//! captured once: a long scan can outlive the token it started with, and
	//! the cache may have been refreshed by another query in the meantime.
	std::string AuthorizationHeader(const RequestContext &context = RequestContext::None()) {
		if (config.auth == AuthMode::OAUTH) {
			// Not the SOAP handle, which another thread may be using.
			HttpClient token_client;
			return "Authorization: Bearer " + OAuthAccessToken(config.oauth, token_client,
			                                                   config.connect_timeout_seconds,
			                                                   config.read_timeout_seconds, context.is_cancelled);
		}
		if (config.auth == AuthMode::BEARER) {
			const auto token = TokenFor(host, config.token);
			if (token.empty()) {
				throw AuthenticationError(
				    "No Oracle Fusion token is available for " + host +
				    ". Run SELECT * FROM fusion_scanner_sso_login() to sign in, or set TOKEN on the secret");
			}
			return "Authorization: Bearer " + token;
		}
		const std::string credentials = config.username + ":" + config.password;
		return "Authorization: Basic " +
		       base64_encode(reinterpret_cast<const unsigned char *>(credentials.c_str()), credentials.size());
	}

	//! Holds a request to the person the read began as.
	void RequirePrincipal(const std::string &authorization, const RequestContext &context) {
		if (!context.principal.empty() && config.auth == AuthMode::BEARER &&
		    TokenPrincipal(authorization.substr(std::string("Authorization: Bearer ").size())) != context.principal) {
			throw AuthenticationError("Another user has signed in to Oracle Fusion since this catalog was attached. "
			                          "DETACH it and ATTACH it again");
		}
	}

	//! Drops the token a refused request carried, not whatever is cached by now.
	void ForgetRejected(const std::string &authorization) {
		const auto sent = authorization.substr(std::string("Authorization: Bearer ").size());
		if (config.auth == AuthMode::BEARER && config.token.empty()) {
			TokenCache::Get().ForgetIf(host, sent);
		} else if (config.auth == AuthMode::OAUTH) {
			ForgetOAuthTokenIf(config.oauth, sent);
		}
	}

	std::string Attempt(const std::string &body, const RequestContext &context) {
		// Held for the whole request: the point is to bound how many BI
		// Publisher sessions exist at once, not how many we start per second.
		// An OAuth token is asked for outside the slot: a slow identity provider
		// must not hold the host's one request. Inside, only the cache is read;
		// a token gone while waiting is asked for again, the slot let go.
		std::unique_ptr<HostThrottle::Slot> slot;
		std::string authorization;
		while (authorization.empty()) {
			slot.reset();
			if (config.auth == AuthMode::OAUTH && breaker->CurrentState() != CircuitBreaker::State::OPEN) {
				AuthorizationHeader(context);
			}
			slot = std::make_unique<HostThrottle::Slot>(*throttle, [&context]() { ThrowIfCancelled(context); });
			// Read after the wait for the slot, during which someone else may have signed in.
			if (config.auth != AuthMode::OAUTH) {
				authorization = AuthorizationHeader(context);
			} else if (const auto cached = OAuthCachedToken(config.oauth); !cached.empty()) {
				authorization = "Authorization: Bearer " + cached;
			} else if (breaker->CurrentState() == CircuitBreaker::State::OPEN) {
				// Says why, without asking the identity provider. When the recovery
				// window ended just now it lets this through, and a token is asked for.
				ProbeRelease probe(*breaker, breaker->RequireClosed(host));
			}
		}
		RequirePrincipal(authorization, context);
		// Checked after the slot, not before. A queue of callers that all passed
		// the check while the breaker was closed would otherwise run one after
		// another into an instance that failed on the first of them.
		uint64_t admitted = 0;
		const bool is_probe = breaker->RequireClosed(host, &admitted);
		ProbeRelease probe(*breaker, is_probe);

		HttpRequest request;
		request.url = config.endpoint;
		request.body = body;
		request.connect_timeout_seconds = config.connect_timeout_seconds;
		request.read_timeout_seconds = config.read_timeout_seconds;
		request.is_cancelled = context.is_cancelled;
		request.headers = {
		    "Content-Type: application/soap+xml;charset=UTF-8",
		    "SOAPAction: #POST",
		    "User-Agent: ofquack",
		    authorization,
		};

		HttpResponse response;
		try {
			// One handle, one transfer at a time: the catalog shares this transport
			// across threads, and ResetSession replaces the handle.
			std::lock_guard<std::mutex> guard(client_lock);
			NoteAttempt();
			response = client->Post(request);
			NoteHttpStatus(static_cast<int>(response.status_code));
		} catch (const FusionError &error) {
			// A cancellation, a bad CA file or an unusable proxy says nothing
			// about the instance; see CountsAgainstBreaker.
			if (CountsAgainstBreaker(error)) {
				breaker->RecordFailure(is_probe);
				probe.Recorded();
			}
			throw;
		}

		// A redirect is not a route to the answer. Fusion answers an
		// unauthenticated request with one, pointing at the sign-in page, and
		// following it would fetch that page and hand it to the XML parser --
		// which is how this used to surface as "Missing SOAP Envelope",
		// several layers away from the actual problem.
		const auto forget_rejected = [&]() {
			ForgetRejected(authorization);
		};
		if (response.status_code >= 300 && response.status_code < 400) {
			try {
				RedirectedAway(response, config.endpoint, config.auth);
			} catch (const TokenExpiredError &) {
				forget_rejected();
				throw;
			}
		}

		// A fault says the same with whatever status it arrives: a 200 one is
		// neither a success for the breaker nor an answer to ReportExists.
		if (response.status_code >= 400 || IsSoapFault(response.body)) {
			if (response.status_code < 400) {
				response.status_code = 500;
			}
			// Not counted as a breaker failure when it is the caller's fault:
			// a bad password, a missing table or a token without the Access SOAP
			// privilege says nothing about the health of the instance, and
			// tripping on it would block every other query.
			try {
				ThrowForStatus(response, config.endpoint, config.auth);
			} catch (const TokenExpiredError &) {
				forget_rejected();
				throw;
			} catch (const FusionError &error) {
				if (CountsAgainstBreaker(error)) {
					breaker->RecordFailure(is_probe);
					probe.Recorded();
				}
				throw;
			}
		}

		// A login redirect or a gateway page arrives as HTML where XML was
		// expected; saying so beats a parser error two hundred lines later.
		const auto first = response.body.find_first_not_of(" \t\r\n");
		const auto body_start = first == std::string::npos ? std::string() : response.body.substr(first, 16);
		if (StartsWithIgnoringCase(body_start, "<html") || StartsWithIgnoringCase(body_start, "<!doctype html")) {
			const auto described = DescribeFailure(response.body);
			throw PermanentError("Oracle Fusion returned an HTML page instead of a SOAP response" +
			                     (described.empty() ? std::string() : ": " + described));
		}

		// Of this generation only: a request let in before the breaker opened says
		// nothing about the instance the probe is asking after.
		breaker->RecordSuccess(admitted);
		probe.Recorded();
		return response.body;
	}

	FusionConfig config;
	std::string host;
	std::shared_ptr<HostThrottle> throttle;
	std::shared_ptr<CircuitBreaker> breaker;
	std::mutex client_lock;
	std::unique_ptr<HttpClient> client = std::make_unique<HttpClient>();
	std::mutex random_lock;
	std::mt19937 random_engine;
	std::mutex rest_client_lock;
	std::unique_ptr<HttpClient> rest_client = std::make_unique<HttpClient>();
	std::mutex rods_client_lock;
	std::unique_ptr<HttpClient> rods_client = std::make_unique<HttpClient>();
};

} // namespace

std::shared_ptr<FusionTransport> CreateSoapTransport(const FusionConfig &config) {
	return std::make_shared<SoapTransport>(config);
}

} // namespace ofquack

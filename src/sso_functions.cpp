#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "ofquack/browser_auth.hpp"
#include "ofquack/error_codes.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/function_docs.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/jwt.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/sso_functions.hpp"
#include "ofquack/token_cache.hpp"

#include <chrono>
#include <functional>
#include <cstdint>
#include <mutex>

namespace duckdb {

namespace {

struct SsoBindData : public TableFunctionData {
	vector<vector<Value>> rows;
	//! A sign-in or sign-out, done at execution: EXPLAIN and PREPARE only bind.
	std::function<vector<vector<Value>>(ClientContext &)> run;

	//! A status is read when binding: prepared, it must be read again on every
	//! execution.
	bool SupportStatementCache() const override {
		return false;
	}
};

struct SsoState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;

	idx_t MaxThreads() const override {
		return 1;
	}
};

unique_ptr<GlobalTableFunctionState> InitSso(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind_data = input.bind_data->Cast<SsoBindData>();
	auto state = make_uniq<SsoState>();
	state->rows = bind_data.run ? bind_data.run(context) : bind_data.rows;
	return std::move(state);
}

void ScanSso(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<SsoState>();

	if (state.offset >= state.rows.size()) {
		output.SetChildCardinality(0);
		return;
	}
	const idx_t to_emit = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.rows.size() - state.offset);
	output.SetChildCardinality(to_emit);
	for (idx_t row = 0; row < to_emit; row++) {
		const auto &values = state.rows[state.offset + row];
		for (idx_t column = 0; column < values.size(); column++) {
			output.data[column].SetValue(row, values[column]);
		}
	}
	state.offset += to_emit;
}

//! One sign-in at a time, per host.
//!
//! Without this, several scans noticing an expired token at once would each
//! open their own browser window -- and the person would be asked to sign in
//! repeatedly for a single query.
std::timed_mutex &SignInLock() {
	static std::timed_mutex lock;
	return lock;
}

int64_t NowEpochSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

Value TimestampFromEpoch(int64_t epoch_seconds) {
	if (epoch_seconds <= 0) {
		return Value(LogicalType::TIMESTAMP);
	}
	return Value::TIMESTAMP(Timestamp::FromEpochSeconds(epoch_seconds));
}

vector<vector<Value>> SignIn(ClientContext &context, const string &host, ofquack::BrowserAuthSettings settings,
                             bool force);

unique_ptr<FunctionData> SsoLoginBind(ClientContext &context, TableFunctionBindInput &input,
                                      vector<LogicalType> &return_types, vector<Identifier> &names) {
	FusionScanOptions options;
	auto config = ResolveFusionConfig(context, input.named_parameters, options);
	const auto host = ofquack::HostOf(config.endpoint);

	auto settings = options.sso;
	settings.host = host;
	if (settings.login_url.empty()) {
		settings.login_url = ofquack::DefaultLoginUrl(config.endpoint);
	}
	const bool force = [&]() {
		const auto entry = input.named_parameters.find("force");
		return entry != input.named_parameters.end() && !entry->second.IsNull() && entry->second.GetValue<bool>();
	}();
	names = {"host", "subject", "expires_at", "signed_in"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::TIMESTAMP, LogicalType::BOOLEAN};
	auto bind_data = make_uniq<SsoBindData>();
	bind_data->run = [host, settings, force](ClientContext &context) mutable {
		return SignIn(context, host, settings, force);
	};
	return std::move(bind_data);
}

vector<vector<Value>> SignIn(ClientContext &context, const string &host, ofquack::BrowserAuthSettings settings, bool force) {
	// Waiting behind another sign-in, which can take minutes, stays interruptible.
	while (!SignInLock().try_lock_for(std::chrono::milliseconds(250))) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
	}
	std::lock_guard<std::timed_mutex> guard(SignInLock(), std::adopt_lock);
	settings.is_cancelled = [&context]() {
		return context.IsInterrupted();
	};

	// Another query may have signed in while this one waited for the lock.
	const auto existing = ofquack::TokenCache::Get().Lookup(host);
	const bool boss_missing = !settings.boss_scope.empty() &&
	                          !ofquack::TokenCache::Get().Lookup(ofquack::RodsTokenKey(host)).Valid();
	if (!force && !boss_missing && existing.Valid() && !ofquack::TokenCache::Get().ShouldRefresh(host)) {
		return vector<vector<Value>> {{Value(host),
		                               existing.subject.empty() ? Value(LogicalType::VARCHAR) : Value(existing.subject),
		                               TimestampFromEpoch(existing.expires_at_epoch), Value::BOOLEAN(false)}};
	}

	ofquack::BrowserAuthResult result;
	try {
		result = ofquack::AuthenticateThroughBrowser(settings);
	} catch (const ofquack::CancelledError &) {
		throw InterruptException();
	} catch (const ofquack::FusionError &error) {
		// Whatever stopped it -- a closed window, the timeout, no browser --
		// there is no sign-in, and trying again is the remedy.
		throw IOException(WithErrorCode(ofquack::error_code::NOT_SIGNED_IN), error.what());
	}

	ofquack::TokenCache::Get().Store(host, result.access_token, result.refresh_token, result.expires_in_seconds);
	// The BOSS token of whoever signed in before is not this person's: gone,
	// whether or not this sign-in gets one.
	ofquack::TokenCache::Get().Forget(ofquack::RodsTokenKey(host));
	if (!settings.boss_scope.empty()) {
		if (result.boss_token.size() < 50) {
			throw IOException(WithErrorCode(ofquack::error_code::NOT_SIGNED_IN),
			                  "Signed in, but the token relay gave no BOSS token for " + settings.boss_scope +
			                      " (HTTP " + result.boss_status +
			                      "). Check BOSS_POD: it is the Primary audience of Oracle BOSS Cloud in the identity "
			                      "domain, not the first label of the host");
		}
		ofquack::TokenCache::Get().Store(ofquack::RodsTokenKey(host), result.boss_token, "",
		                                 result.boss_expires_in_seconds);
	}
	const auto stored = ofquack::TokenCache::Get().Lookup(host);

	return vector<vector<Value>> {{Value(host),
	                               stored.subject.empty() ? Value(LogicalType::VARCHAR) : Value(stored.subject),
	                               TimestampFromEpoch(stored.expires_at_epoch), Value::BOOLEAN(true)}};
}

unique_ptr<FunctionData> SsoStatusBind(ClientContext &context, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto bind_data = make_uniq<SsoBindData>();

	// Works without a secret: with one, it reports that host specifically.
	std::string host;
	try {
		FusionScanOptions options;
		const auto config = ResolveFusionConfig(context, input.named_parameters, options);
		host = ofquack::HostOf(config.endpoint);
	} catch (const std::exception &) {
		host.clear();
	}

	if (!host.empty()) {
		const auto token = ofquack::TokenCache::Get().Lookup(host);
		// Never the token itself: this is a view for a person, and printing a
		// live bearer token puts it into scrollback and query history.
		bind_data->rows.push_back({Value(host), Value::BOOLEAN(token.Valid()),
		                           token.subject.empty() ? Value(LogicalType::VARCHAR) : Value(token.subject),
		                           TimestampFromEpoch(token.expires_at_epoch),
		                           Value::BOOLEAN(ofquack::TokenCache::Get().ShouldRefresh(host)),
		                           Value::BIGINT(token.Valid() ? token.expires_at_epoch - NowEpochSeconds() : 0),
		                           TimestampFromEpoch(
		                               ofquack::TokenCache::Get().Lookup(ofquack::RodsTokenKey(host)).expires_at_epoch)});
	}

	names = {"host", "have_token", "subject", "expires_at", "should_refresh", "expires_in_seconds", "boss_expires_at"};
	return_types = {LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::VARCHAR, LogicalType::TIMESTAMP,
	                LogicalType::BOOLEAN,  LogicalType::BIGINT,  LogicalType::TIMESTAMP};
	return std::move(bind_data);
}

unique_ptr<FunctionData> SsoLogoutBind(ClientContext &context, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	FusionScanOptions options;
	const auto config = ResolveFusionConfig(context, input.named_parameters, options);
	const auto host = ofquack::HostOf(config.endpoint);

	auto bind_data = make_uniq<SsoBindData>();
	bind_data->run = [host](ClientContext &) {
		const auto had_token = ofquack::TokenCache::Get().Lookup(host).Valid() ||
		                       ofquack::TokenCache::Get().Lookup(ofquack::RodsTokenKey(host)).Valid();
		ofquack::TokenCache::Get().Forget(host);
		ofquack::TokenCache::Get().Forget(ofquack::RodsTokenKey(host));
		return vector<vector<Value>> {{Value(host), Value::BOOLEAN(had_token)}};
	};
	names = {"host", "token_discarded"};
	return_types = {LogicalType::VARCHAR, LogicalType::BOOLEAN};
	return std::move(bind_data);
}

} // namespace

void RegisterFusionSsoFunctions(ExtensionLoader &loader) {
	// Sign-in is its own function rather than something a query does on demand:
	// it opens a browser window and waits for a person, which must never happen
	// unexpectedly in the middle of somebody's SELECT.
	TableFunction login("fusion_scanner_sso_login", {}, ScanSso, SsoLoginBind, InitSso);
	AddFusionNamedParameters(login);
	AddNamedParameter(login, "force", LogicalType::BOOLEAN);
	RegisterDocumented(loader, std::move(login), {},
	                   {"Signs in to Oracle Fusion through a browser window and caches the token for the host, "
	                    "reusing a still-valid token unless force := true.",
	                    "SELECT * FROM fusion_scanner_sso_login()",
	                    {"oracle_fusion", "sso"}});

	TableFunction status("fusion_scanner_sso_status", {}, ScanSso, SsoStatusBind, InitSso);
	AddFusionNamedParameters(status);
	RegisterDocumented(loader, std::move(status), {},
	                   {"Reports whether a sign-in token is cached for the Fusion host and when it expires, "
	                    "without ever returning the token itself.",
	                    "SELECT * FROM fusion_scanner_sso_status()",
	                    {"oracle_fusion", "sso"}});

	TableFunction logout("fusion_scanner_sso_logout", {}, ScanSso, SsoLogoutBind, InitSso);
	AddFusionNamedParameters(logout);
	RegisterDocumented(loader, std::move(logout), {},
	                   {"Forgets the sign-in token this process holds for the Fusion host; the browser profile, and "
	                    "the session it keeps, is left alone.",
	                    "SELECT * FROM fusion_scanner_sso_logout()",
	                    {"oracle_fusion", "sso"}});
}

} // namespace duckdb

#include "ofquack/fusion_connection.hpp"

#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/exception/conversion_exception.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "ofquack/error_codes.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/token_cache.hpp"

#include <set>
#include <algorithm>
#include <cstdint>

namespace duckdb {

namespace {

constexpr const char *SECRET_TYPE = "oracle_fusion";
constexpr idx_t MIN_FETCH_SIZE = 1;
constexpr idx_t MAX_FETCH_SIZE = 10000;

std::string SecretString(const KeyValueSecret &secret, const char *key) {
	const auto value = secret.TryGetValue(key);
	return value.IsNull() ? std::string() : value.ToString();
}

ofquack::NumberMode ParseNumberMode(const std::string &value) {
	const auto lowered = StringUtil::Lower(value);
	if (lowered == "double") {
		return ofquack::NumberMode::DOUBLE;
	}
	if (lowered == "decimal") {
		return ofquack::NumberMode::DECIMAL;
	}
	if (lowered == "text") {
		return ofquack::NumberMode::TEXT;
	}
	throw BinderException(
	    "number_mode must be 'double', 'decimal' or 'text', not '%s'.\n"
	    "It decides what an Oracle NUMBER with no declared precision becomes -- how Fusion declares its "
	    "amount columns. 'double' is exact below 2^53, 'decimal' is DECIMAL(38,6), 'text' loses nothing "
	    "and cannot be summed",
	    value);
}

CastErrorMode ParseCastErrorMode(const std::string &value) {
	const auto lowered = StringUtil::Lower(value);
	if (lowered == "null") {
		return CastErrorMode::NULLIFY;
	}
	if (lowered == "error") {
		return CastErrorMode::FAIL;
	}
	throw BinderException("on_cast_error must be 'null' or 'error', not '%s'.\n"
	                      "'null' reads a value that does not fit its column as NULL, which is the default; "
	                      "'error' fails the query and names the value",
	                      value);
}

const KeyValueSecret &AsFusionSecret(const SecretEntry &entry, const std::string &name) {
	const auto *secret = dynamic_cast<const KeyValueSecret *>(entry.secret.get());
	if (!secret || secret->GetType() != SECRET_TYPE) {
		throw BinderException("Secret '%s' is not an %s secret", name, SECRET_TYPE);
	}
	return *secret;
}

unique_ptr<SecretEntry> LookupByName(ClientContext &context, const std::string &name) {
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto entry = SecretManager::Get(context).GetSecretByName(transaction, name);
	if (!entry || !entry->secret) {
		throw BinderException("%s secret '%s' was not found", SECRET_TYPE, name);
	}
	return entry;
}

unique_ptr<SecretEntry> LookupByEndpoint(ClientContext &context, const std::string &endpoint) {
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto match = SecretManager::Get(context).LookupSecret(transaction, endpoint, SECRET_TYPE);
	if (!match.HasMatch()) {
		return nullptr;
	}
	return std::move(match.secret_entry);
}

//! The only secret of this type, if the database holds exactly one. Anything
//! else is reported rather than guessed: silently picking one of several would
//! send credentials to whichever instance happened to sort first.
unique_ptr<SecretEntry> LookupSoleSecret(ClientContext &context) {
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	auto all = SecretManager::Get(context).AllSecrets(transaction);

	vector<string> candidates;
	for (auto &entry : all) {
		if (entry.secret && entry.secret->GetType() == SECRET_TYPE) {
			candidates.push_back(entry.secret->GetName().GetIdentifierName());
		}
	}
	if (candidates.empty()) {
		throw BinderException("No %s secret is defined. Create one with:\n"
		                      "  CREATE SECRET fusion (TYPE %s, ENDPOINT '…', REPORT_PATH '…', "
		                      "USERNAME '…', PASSWORD '…')\n"
		                      "or pass secret := '<name>'",
		                      SECRET_TYPE, SECRET_TYPE);
	}
	if (candidates.size() > 1) {
		std::sort(candidates.begin(), candidates.end());
		throw BinderException("Several %s secrets are defined (%s); pass secret := '<name>' to choose one",
		                      SECRET_TYPE, StringUtil::Join(candidates, ", "));
	}
	return LookupByName(context, candidates[0]);
}

Value NamedParameter(const named_argument_map_t &named_parameters, const char *key) {
	const auto entry = named_parameters.find(key);
	return entry == named_parameters.end() ? Value() : entry->second;
}

std::string NamedString(const named_argument_map_t &named_parameters, const char *key) {
	const auto value = NamedParameter(named_parameters, key);
	return value.IsNull() ? std::string() : value.ToString();
}

} // namespace

//! The options every function of this extension takes (AddFusionNamedParameters),
//! and so ATTACH too: a constant, not what registration happened to add --
//! that held other functions' own parameters, and grew while it was read.
bool IsFusionOption(const std::string &name) {
	static const std::set<std::string> COMMON = {"secret",        "endpoint",       "report_path", "json_report",
	                                             "username",      "password",       "fetch_size",  "number_mode",
	                                             "on_cast_error", "schema",         "secured_views", "all_varchar",
	                                             "stable_paging"};
	return COMMON.count(StringUtil::Lower(name)) != 0;
}

void AddNamedParameter(TableFunction &function, const std::string &name, LogicalType type) {
	const auto declare = [&](TypedKwargs &options) {
		options.Add(Identifier(name), std::move(type));
	};
	auto &signature = function.GetSignature();
	if (signature.GetTypedKwargs()) {
		signature.ExtendTypedKwargs(declare);
	} else {
		signature.WithTypedKwargs(Identifier("options"), declare);
	}
}

void AddFusionNamedParameters(TableFunction &function) {
	AddNamedParameter(function, "secret", LogicalType::VARCHAR);
	AddNamedParameter(function, "endpoint", LogicalType::VARCHAR);
	AddNamedParameter(function, "report_path", LogicalType::VARCHAR);
	AddNamedParameter(function, "json_report", LogicalType::VARCHAR);
	AddNamedParameter(function, "username", LogicalType::VARCHAR);
	AddNamedParameter(function, "password", LogicalType::VARCHAR);
	AddNamedParameter(function, "fetch_size", LogicalType::UBIGINT);
	AddNamedParameter(function, "number_mode", LogicalType::VARCHAR);
	AddNamedParameter(function, "on_cast_error", LogicalType::VARCHAR);
	AddNamedParameter(function, "schema", LogicalType::VARCHAR);
	AddNamedParameter(function, "secured_views", LogicalType::BOOLEAN);
	AddNamedParameter(function, "all_varchar", LogicalType::BOOLEAN);
	AddNamedParameter(function, "stable_paging", LogicalType::BOOLEAN);
}

void ThrowConversionError(const string &source, const string &column_name, const LogicalType &type, const string &value,
                          const string &reason) {
	// The value itself is in the message on purpose. A type that a column mostly
	// fits is usually wrong because of a handful of rows, and finding them costs
	// another full scan if the error will not say which they were.
	throw ConversionException(
	    "Oracle Fusion returned a value that does not fit column \"%s\" of %s.\nValue: '%s'\nTarget type: %s\n%s\n"
	    "The type came from a sample of the first page or from the dictionary, so later rows can disagree with it. "
	    "Use on_cast_error := 'null' to read such values as NULL, or all_varchar := true to take every column as "
	    "text.",
	    column_name, source, value, type.ToString(), reason);
}

unordered_map<string, string> WithErrorCode(const char *code) {
	return {{ofquack::error_code::KEY, code}};
}

void ThrowFusionError(const ofquack::FusionError &error, const string &sql) {
	namespace code = ofquack::error_code;
	if (dynamic_cast<const ofquack::CancelledError *>(&error)) {
		throw InterruptException();
	}
	if (dynamic_cast<const ofquack::CredentialsRejectedError *>(&error)) {
		throw InvalidInputException(WithErrorCode(code::CREDENTIALS_REJECTED), error.what());
	}
	if (dynamic_cast<const ofquack::AuthenticationError *>(&error)) {
		throw InvalidInputException(WithErrorCode(code::NOT_SIGNED_IN), error.what());
	}
	// Left an I/O error, as it always was: refreshing the token did not help,
	// so it is signing in again that will.
	if (dynamic_cast<const ofquack::TokenExpiredError *>(&error)) {
		throw IOException(WithErrorCode(code::NOT_SIGNED_IN), error.what());
	}
	if (dynamic_cast<const ofquack::CircuitOpenError *>(&error)) {
		throw IOException(WithErrorCode(code::UNAVAILABLE), error.what());
	}
	const auto message = sql.empty() ? string(error.what()) : string(error.what()) + "\nSQL: " + sql;
	if (dynamic_cast<const ofquack::QueryRejectedError *>(&error)) {
		throw IOException(WithErrorCode(code::QUERY_REJECTED), message);
	}
	throw IOException(WithErrorCode(code::UNAVAILABLE), message);
}

void RequireUsableCredentials(const ofquack::FusionConfig &config) {
	// Checked before anything is sent, so a query that cannot possibly
	// authenticate fails immediately and says what to do about it.
	//
	// Not folded into ResolveFusionConfig, because the SSO functions resolve
	// the same configuration precisely in order to report on, or fix, the
	// missing token -- for them this is not an error.
	const auto host = ofquack::HostOf(config.endpoint);

	if (config.auth == ofquack::AuthMode::BASIC) {
		// Basic with no username would go out as an empty credential and come
		// back as a 401, whose message is about checking the password. The real
		// mistake is almost always the mode: an instance behind single sign-on
		// has no password to give, and the secret needed PROVIDER browser.
		if (config.username.empty()) {
			throw InvalidInputException(
			    WithErrorCode(ofquack::error_code::CREDENTIALS_MISSING),
			    StringUtil::Format(
			        "The secret for %s has no USERNAME, so it cannot authenticate.\n"
			        "If this instance uses a username and password, add USERNAME and PASSWORD to the secret.\n"
			        "If it is behind single sign-on, recreate the secret with PROVIDER browser and run "
			        "SELECT * FROM fusion_scanner_sso_login().",
			        host));
		}
		return;
	}

	if (config.auth == ofquack::AuthMode::OAUTH) {
		if (config.oauth.token_endpoint.empty() || config.oauth.client_id.empty()) {
			throw InvalidInputException(
			    WithErrorCode(ofquack::error_code::CREDENTIALS_MISSING),
			    StringUtil::Format("The OAuth secret for %s needs TOKEN_ENDPOINT and CLIENT_ID, and usually "
			                       "CLIENT_SECRET and OAUTH_SCOPE: those of a confidential application in the "
			                       "identity domain with the client credentials grant.",
			                       host));
		}
		return;
	}
	if (!config.token.empty()) {
		return;
	}
	if (ofquack::TokenCache::Get().Lookup(host).Valid()) {
		return;
	}
	// Deliberately does not sign in here: a SELECT must never open a browser
	// window on its own.
	throw InvalidInputException(WithErrorCode(ofquack::error_code::NOT_SIGNED_IN),
	                            StringUtil::Format("Not signed in to %s. Run:\n  SELECT * FROM "
	                                               "fusion_scanner_sso_login();\n"
	                                               "or set TOKEN on the secret if you obtained one another way.",
	                                               host));
}

ofquack::FusionConfig ResolveFusionConfig(ClientContext &context, const named_argument_map_t &named_parameters,
                                          FusionScanOptions &options) {
	const auto secret_name = NamedString(named_parameters, "secret");
	const auto endpoint_override = NamedString(named_parameters, "endpoint");

	unique_ptr<SecretEntry> entry;
	if (!secret_name.empty()) {
		entry = LookupByName(context, secret_name);
	} else if (!endpoint_override.empty()) {
		// A scoped secret is optional here: endpoint plus username and password
		// as named parameters is a complete configuration on its own.
		// Matched the way the endpoint will be used: a bare host finds the
		// secret scoped to https://host.
		entry = LookupByEndpoint(context, ofquack::NormalizeFusionEndpoint(endpoint_override));
	} else {
		entry = LookupSoleSecret(context);
	}

	ofquack::FusionConfig config;
	if (entry) {
		const auto &secret = AsFusionSecret(*entry, entry->secret->GetName().GetIdentifierName());
		config.endpoint = SecretString(secret, "endpoint");
		config.report_path = SecretString(secret, "report_path");
		config.json_report = SecretString(secret, "json_report");
		config.username = SecretString(secret, "username");
		config.password = SecretString(secret, "password");

		config.token = SecretString(secret, "token");
		config.oauth.token_endpoint = SecretString(secret, "token_endpoint");
		config.oauth.client_id = SecretString(secret, "client_id");
		config.oauth.client_secret = SecretString(secret, "client_secret");
		config.oauth.scope = SecretString(secret, "oauth_scope");
		const auto client_auth = StringUtil::Lower(SecretString(secret, "client_auth"));
		if (!client_auth.empty()) {
			if (client_auth != "post" && client_auth != "basic") {
				throw BinderException("Unknown CLIENT_AUTH '%s' in secret '%s'; expected 'post' or 'basic'",
				                      client_auth, entry->secret->GetName());
			}
			config.oauth.client_auth = client_auth;
		}
		// A secret created by the browser provider carries no password, so the
		// mode follows from what it holds when AUTH is not spelled out.
		auto auth = StringUtil::Lower(SecretString(secret, "auth"));
		if (auth.empty()) {
			const auto provider = entry->secret->GetProvider();
			auth = provider == "oauth" ? "oauth"
			       : provider == "browser" || !config.token.empty() ? "bearer"
			                                                        : "basic";
		}
		if (auth == "oauth") {
			config.auth = ofquack::AuthMode::OAUTH;
		} else if (auth == "bearer" || auth == "browser") {
			config.auth = ofquack::AuthMode::BEARER;
		} else if (auth == "basic") {
			config.auth = ofquack::AuthMode::BASIC;
		} else {
			throw BinderException("Unknown AUTH '%s' in secret '%s'; expected 'basic', 'bearer', 'browser' or 'oauth'", auth,
			                      entry->secret->GetName());
		}

		options.sso.login_url = SecretString(secret, "sso_login_url");
		options.sso.chrome_path = SecretString(secret, "chrome_path");
		options.sso.profile_dir = SecretString(secret, "chrome_profile_dir");
		const auto boss_pod = SecretString(secret, "boss_pod");
		if (!boss_pod.empty()) {
			// It goes into the scope the token relay is asked for.
			if (!ofquack::ValidRodsPod(boss_pod)) {
				throw InvalidInputException("BOSS_POD '%s' is not a pod name: letters, digits, - and _ only", boss_pod);
			}
			options.sso.boss_scope = ofquack::RodsScope(boss_pod);
		}
		const auto use_temp_profile = secret.TryGetValue("use_temp_profile");
		if (!use_temp_profile.IsNull()) {
			options.sso.use_temp_profile = use_temp_profile.GetValue<bool>();
		}
		const auto sso_timeout = secret.TryGetValue("sso_timeout_seconds");
		if (!sso_timeout.IsNull()) {
			options.sso.timeout_seconds = sso_timeout.GetValue<int64_t>();
		}

		const auto connect_timeout = secret.TryGetValue("connect_timeout");
		if (!connect_timeout.IsNull()) {
			config.connect_timeout_seconds = connect_timeout.GetValue<uint64_t>();
		}
		const auto read_timeout = secret.TryGetValue("read_timeout");
		if (!read_timeout.IsNull()) {
			config.read_timeout_seconds = read_timeout.GetValue<uint64_t>();
		}

		const auto secret_fetch_size = secret.TryGetValue("fetch_size");
		if (!secret_fetch_size.IsNull()) {
			options.fetch_size = secret_fetch_size.GetValue<idx_t>();
		}
		const auto secret_number_mode = secret.TryGetValue("number_mode");
		if (!secret_number_mode.IsNull() && !secret_number_mode.ToString().empty()) {
			options.number_mode = ParseNumberMode(secret_number_mode.ToString());
		}
		const auto secret_cast_error = secret.TryGetValue("on_cast_error");
		if (!secret_cast_error.IsNull() && !secret_cast_error.ToString().empty()) {
			options.on_cast_error = ParseCastErrorMode(secret_cast_error.ToString());
		}
		const auto secret_schema = secret.TryGetValue("schema");
		if (!secret_schema.IsNull() && !secret_schema.ToString().empty()) {
			options.schema = secret_schema.ToString();
		}
		const auto secret_secured_views = secret.TryGetValue("secured_views");
		if (!secret_secured_views.IsNull()) {
			options.secured_views = secret_secured_views.GetValue<bool>();
		}
	}

	// Named parameters win over the secret: they are the more specific request.
	if (!endpoint_override.empty()) {
		const auto host = ofquack::HostOf(ofquack::NormalizeFusionEndpoint(endpoint_override));
		const auto own = ofquack::HostOf(ofquack::NormalizeFusionEndpoint(config.endpoint));
		if (!own.empty() && host != own) {
			// The secret's password, token or sign-in page belong to its own host.
			if (NamedString(named_parameters, "username").empty() || NamedString(named_parameters, "password").empty()) {
				throw BinderException("Secret '%s' is for %s, and its credentials are not sent to %s. Create a secret for "
				                      "that host, or pass username := and password := for it",
				                      entry->secret->GetName().GetIdentifierName(), own, host);
			}
			config.token.clear();
			config.oauth = {};
			options.sso = {};
		}
		config.endpoint = endpoint_override;
	}
	const auto report_path_override = NamedString(named_parameters, "report_path");
	if (!report_path_override.empty()) {
		config.report_path = report_path_override;
	}
	const auto json_report_override = NamedString(named_parameters, "json_report");
	if (!json_report_override.empty()) {
		config.json_report = json_report_override;
	}
	const auto username_override = NamedString(named_parameters, "username");
	if (!username_override.empty()) {
		config.username = username_override;
	}
	const auto password_override = NamedString(named_parameters, "password");
	if (!password_override.empty()) {
		config.password = password_override;
	}
	if (!username_override.empty() && !password_override.empty()) {
		// Credentials given here are what the caller means to use, also over a
		// browser or OAuth secret.
		config.auth = ofquack::AuthMode::BASIC;
	}
	const auto fetch_size_override = NamedParameter(named_parameters, "fetch_size");
	if (!fetch_size_override.IsNull()) {
		options.fetch_size = fetch_size_override.GetValue<idx_t>();
	}
	const auto number_mode_override = NamedString(named_parameters, "number_mode");
	if (!number_mode_override.empty()) {
		options.number_mode = ParseNumberMode(number_mode_override);
	}
	const auto cast_error_override = NamedString(named_parameters, "on_cast_error");
	if (!cast_error_override.empty()) {
		options.on_cast_error = ParseCastErrorMode(cast_error_override);
	}
	const auto schema_override = NamedString(named_parameters, "schema");
	if (!schema_override.empty()) {
		options.schema = schema_override;
	}
	const auto secured_views_override = NamedParameter(named_parameters, "secured_views");
	if (!secured_views_override.IsNull()) {
		options.secured_views = secured_views_override.GetValue<bool>();
	}
	const auto all_varchar_override = NamedParameter(named_parameters, "all_varchar");
	if (!all_varchar_override.IsNull()) {
		options.all_varchar = all_varchar_override.GetValue<bool>();
	}
	Value stable_paging_setting;
	if (context.TryGetCurrentSetting("fusion_scanner_stable_paging", stable_paging_setting) &&
	    !stable_paging_setting.IsNull()) {
		options.stable_paging = stable_paging_setting.GetValue<bool>();
	}
	const auto stable_paging_override = NamedParameter(named_parameters, "stable_paging");
	if (!stable_paging_override.IsNull()) {
		options.stable_paging = stable_paging_override.GetValue<bool>();
	}

	if (config.endpoint.empty()) {
		throw BinderException("No ENDPOINT: set it on the secret or pass endpoint := 'https://<your-fusion-host>'");
	}
	// Done before the endpoint is used as a cache key or a throttle key, so
	// that naming the host and naming the full service URL are one connection
	// rather than two.
	config.endpoint = ofquack::NormalizeFusionEndpoint(config.endpoint);
	const auto has_control = [](const string &text) {
		return std::any_of(text.begin(), text.end(),
		                   [](char c) { return static_cast<unsigned char>(c) < ' ' || c == 0x7F; });
	};
	if (has_control(config.endpoint) || has_control(options.schema)) {
		// It would spell the key another token or listing is cached under.
		throw BinderException("ENDPOINT and SCHEMA cannot hold line breaks or other control characters");
	}
	if (ofquack::SendsInTheClear(config.endpoint)) {
		throw BinderException("ENDPOINT %s is not https: the credentials and the data would travel unencrypted",
		                      ofquack::PrintableUrl(config.endpoint));
	}
	if (config.report_path.empty()) {
		throw BinderException("No REPORT_PATH: set it on the secret or pass "
		                      "report_path := '/Custom/Financials/RP_ARB.xdo'");
	}

	// fetch_size 0 means "one request, no paging", so only the upper bound and
	// the non-zero lower bound are checked.
	if (options.fetch_size != 0 && (options.fetch_size < MIN_FETCH_SIZE || options.fetch_size > MAX_FETCH_SIZE)) {
		throw BinderException("fetch_size must be 0 (no paging) or between %llu and %llu, not %llu",
		                      static_cast<uint64_t>(MIN_FETCH_SIZE), static_cast<uint64_t>(MAX_FETCH_SIZE),
		                      static_cast<uint64_t>(options.fetch_size));
	}
	return config;
}

} // namespace duckdb

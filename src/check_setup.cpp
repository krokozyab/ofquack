#include "ofquack/check_setup.hpp"

#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/function_docs.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/last_request.hpp"
#include "ofquack/metadata_cache.hpp"
#include "ofquack/metadata_fetch.hpp"
#include "ofquack/report_call.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/rods_function.hpp"
#include "ofquack/token_cache.hpp"

#include <set>

namespace duckdb {

namespace {

struct CheckRow {
	string step;
	string status; //!< ok, failed, skipped
	string detail;
};

struct CheckBindData : public TableFunctionData {
	named_argument_map_t parameters;

	//! Run again on every execution: a prepared check is still a check.
	bool SupportStatementCache() const override {
		return false;
	}
};

struct CheckState : public GlobalTableFunctionState {
	vector<CheckRow> rows;
	idx_t offset = 0;
};

ofquack::RequestContext CheckContext(ClientContext &context, const string &principal) {
	ofquack::RequestContext request_context;
	request_context.is_cancelled = [&context]() {
		return context.IsInterrupted();
	};
	PinTo(request_context, principal);
	return request_context;
}

//! Whether REPORT_PATH is the JSON model's report itself: RP_ARB2_V3.xdo by
//! name, or the report JSON_REPORT names.
bool IsJsonReportPath(const ofquack::FusionConfig &config) {
	return ofquack::SameReport(ofquack::JsonReportNextTo(config.report_path), config.report_path) ||
	       ofquack::SameReport(config.json_report, config.report_path);
}

//! One row whose A is 'ok': the statement asked, answered, not just any rows.
bool SaidOk(const ofquack::ParsedReport &answer) {
	if (answer.rows.size() != 1) {
		return false;
	}
	const auto a = answer.rows[0].find("A");
	return a != answer.rows[0].end() && a->second == "ok";
}

//! Each step runs only when the ones it needs passed; a step that cannot run
//! says which one stopped it.
vector<CheckRow> CheckSetup(ClientContext &context, const named_argument_map_t &named_parameters) {
	vector<CheckRow> rows;
	const auto run = [&](const string &step, const std::function<string()> &check) {
		if (context.IsInterrupted()) {
			throw InterruptException();
		}
		try {
			rows.push_back({step, "ok", check()});
			return true;
		} catch (const ofquack::CancelledError &) {
			// Ctrl-C is no outcome of the step, and the steps after it are not wanted.
			throw InterruptException();
		} catch (const InterruptException &) {
			throw;
		} catch (const std::exception &error) {
			ErrorData data(error);
			rows.push_back({step, "failed", data.RawMessage()});
			return false;
		}
	};
	const auto skip = [&](const string &step, const string &because) {
		rows.push_back({step, "skipped", "needs " + because});
	};

	ofquack::FusionConfig config;
	FusionScanOptions options;
	if (!run("secret", [&]() {
		    config = ResolveFusionConfig(context, named_parameters, options);
		    const char *mode = config.auth == ofquack::AuthMode::BASIC    ? "username and password"
		                       : config.auth == ofquack::AuthMode::OAUTH ? "OAuth client"
		                                                                 : "browser sign-in or token";
		    return ofquack::PrintableUrl(config.endpoint) + ", report " + config.report_path + ", " + mode;
	    })) {
		for (const auto *step : {"credentials", "report", "json report", "text order", "boss"}) {
			skip(step, "a secret");
		}
		return rows;
	}
	string principal;
	const bool signed_in = run("credentials", [&]() {
		RequireUsableCredentials(config);
		principal = CachePrincipal(config);
		return config.auth == ofquack::AuthMode::BEARER ? "a token is held" : "given on the secret";
	});
	const auto query = [&](const ofquack::FusionConfig &with, const string &sql) {
		auto transport = ofquack::CreateTransport(with);
		return ofquack::RunMetadataQuery(*transport, CheckContext(context, principal), sql);
	};
	// The report on its own, whatever JSON_REPORT says: the steps after it must
	// not fail for a JSON report the next step finds broken.
	auto plain = config;
	plain.json_report = IsJsonReportPath(config) ? config.report_path : "false";
	bool reachable = false;
	if (!signed_in) {
		skip("report", "credentials");
	} else {
		reachable = run("report", [&]() {
			const auto answer = query(plain, "SELECT 'ok' A FROM DUAL");
			if (!SaidOk(answer)) {
				throw ofquack::PermanentError("the report answered, but not with the one row asked for: is it the "
				                              "ofjdbc report?");
			}
			return config.report_path + " runs a statement";
		});
	}
	if (!reachable) {
		skip("json report", "the report");
		skip("text order", "the report");
	} else {
		const auto json_path =
		    config.json_report.empty() ? ofquack::JsonReportNextTo(config.report_path) : config.json_report;
		if (ofquack::SameReport(config.json_report, "false")) {
			rows.push_back({"json report", "skipped", "turned off by JSON_REPORT 'false'"});
		} else {
			run("json report", [&]() {
				auto json = config;
				json.json_report = json_path;
				try {
					const auto answer = query(json, "SELECT 'ok' A FROM DUAL");
					// Answered as the old report answers: JSON_REPORT names a report
					// of the other model.
					if (!SaidOk(answer) || !answer.empty_is_text) {
						throw ofquack::PermanentError("it answered, but not as the JSON model does");
					}
				} catch (const ofquack::CancelledError &) {
					throw;
				} catch (const std::exception &error) {
					throw ofquack::PermanentError(json_path + " is not usable (" + ErrorData(error).RawMessage() +
					                              "). Without it the old report serves every query: deploy "
					                              "DM_ARB2_V3.xdmz and RP_ARB2_V3.xdoz next to RP_ARB for wide and "
					                              "large results");
				}
				return json_path + " runs a statement";
			});
		}
		run("text order", [&]() {
			const auto answer = query(plain, "SELECT parameter, value FROM nls_session_parameters WHERE parameter IN "
			                                  "('NLS_SORT', 'NLS_COMP')");
			string said;
			std::set<string> named;
			bool binary = answer.rows.size() == 2;
			for (const auto &row : answer.rows) {
				const auto parameter = row.find("PARAMETER");
				const auto value = row.find("VALUE");
				const auto text = value == row.end() ? string("?") : value->second;
				said += (said.empty() ? "" : ", ") + (parameter == row.end() ? string("?") : parameter->second) + "=" + text;
				binary = binary && text == "BINARY";
				named.insert(parameter == row.end() ? string() : parameter->second);
			}
			// Both of them, as RequireBinarySort asks: NLS_SORT twice is not NLS_COMP.
			binary = binary && named.count("NLS_SORT") == 1 && named.count("NLS_COMP") == 1;
			if (!binary) {
				throw ofquack::PermanentError((said.empty() ? string("no answer") : said) +
				                              ": text is not compared byte by byte, so paging by an order the scan "
				                              "chooses is refused; give queries an ORDER BY of their own");
			}
			return said;
		});
	}
	if (options.sso.boss_scope.empty()) {
		rows.push_back({"boss", "skipped", "no BOSS_POD on the secret: RODS views are not read"});
	} else if (!reachable) {
		skip("boss", "the report");
	} else {
		run("boss", [&]() {
			const auto host = ofquack::HostOf(config.endpoint);
			const auto token = ofquack::TokenCache::Get().Lookup(ofquack::RodsTokenKey(host));
			if (!token.Valid()) {
				throw ofquack::PermanentError("no BOSS token is held: SELECT * FROM fusion_scanner_sso_login(force := "
				                              "true). If sign-in reports a 401 for the BOSS token, BOSS_POD is wrong: "
				                              "it is the Primary audience of Oracle BOSS Cloud in the identity domain");
			}
			const auto deployment = RodsDeploymentOf(context, plain, principal);
			// Not tried against BOSS itself: that needs a view, and a read of one.
			return "token held until " + Timestamp::ToString(Timestamp::FromEpochSeconds(token.expires_at_epoch)) +
			       " (UTC), deployment " + deployment + "; BOSS itself not asked";
		});
	}
	return rows;
}

unique_ptr<FunctionData> CheckBind(ClientContext &context, TableFunctionBindInput &input,
                                   vector<LogicalType> &return_types, vector<Identifier> &names) {
	// Nothing is asked here: EXPLAIN and DESCRIBE bind without running.
	auto bind_data = make_uniq<CheckBindData>();
	bind_data->parameters = input.named_parameters;
	names = {"step", "status", "detail"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	return std::move(bind_data);
}

unique_ptr<GlobalTableFunctionState> CheckInit(ClientContext &context, TableFunctionInitInput &input) {
	auto state = make_uniq<CheckState>();
	state->rows = CheckSetup(context, input.bind_data->Cast<CheckBindData>().parameters);
	return std::move(state);
}

void CheckScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<CheckState>();
	const auto &rows = state.rows;
	const auto count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, rows.size() - state.offset);
	for (idx_t i = 0; i < count; i++) {
		const auto &row = rows[state.offset + i];
		output.data[0].SetValue(i, Value(row.step));
		output.data[1].SetValue(i, Value(row.status));
		output.data[2].SetValue(i, Value(ofquack::json::ValidUtf8(row.detail)));
	}
	output.SetChildCardinality(count);
	state.offset += count;
}

struct LastRequestBindData : public TableFunctionData {
	//! Read when run, not when bound: a prepared one shows the latest.
	bool SupportStatementCache() const override {
		return false;
	}
};

struct LastRequestState : public GlobalTableFunctionState {
	std::vector<ofquack::LastRequest> rows;
	idx_t offset = 0;
};

unique_ptr<FunctionData> LastRequestBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &return_types,
                                         vector<Identifier> &names) {
	names = {"kind", "target", "sent_at", "elapsed_ms", "http_status", "bql", "parameters", "request", "error"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::TIMESTAMP, LogicalType::BIGINT,
	                LogicalType::INTEGER, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR};
	return make_uniq<LastRequestBindData>();
}

unique_ptr<GlobalTableFunctionState> LastRequestInit(ClientContext &, TableFunctionInitInput &) {
	auto state = make_uniq<LastRequestState>();
	state->rows = ofquack::LastRequests();
	return std::move(state);
}

void LastRequestScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<LastRequestState>();
	const auto count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.rows.size() - state.offset);
	// What a server said can cut a character in two, or not be UTF-8 at all.
	const auto text = [](const string &value) {
		return value.empty() ? Value(LogicalType::VARCHAR) : Value(ofquack::json::ValidUtf8(value));
	};
	for (idx_t i = 0; i < count; i++) {
		const auto &row = state.rows[state.offset + i];
		const bool boss = row.kind == "boss";
		output.data[0].SetValue(i, Value(row.kind));
		output.data[1].SetValue(i, text(row.target));
		output.data[2].SetValue(i, Value::TIMESTAMP(Timestamp::FromEpochMs(row.sent_at_epoch_ms)));
		output.data[3].SetValue(i, Value::BIGINT(row.elapsed_ms));
		output.data[4].SetValue(i, row.http_status == 0 ? Value(LogicalType::INTEGER) : Value::INTEGER(row.http_status));
		output.data[5].SetValue(i, boss ? text(ofquack::RodsRequestSelect(row.request)) : Value(LogicalType::VARCHAR));
		output.data[6].SetValue(i, boss ? text(ofquack::RodsRequestParameters(row.request)) : Value(LogicalType::VARCHAR));
		output.data[7].SetValue(i, text(row.request));
		output.data[8].SetValue(i, text(row.error));
	}
	output.SetChildCardinality(count);
	state.offset += count;
}

} // namespace

void RegisterCheckSetupFunction(ExtensionLoader &loader) {
	TableFunction last("fusion_scanner_last_request", {}, LastRequestScan, LastRequestBind, LastRequestInit);
	RegisterDocumented(loader, std::move(last), {},
	                   {"The last request this process sent to Fusion of each kind -- a BI Publisher statement, a BOSS "
	                    "read -- with its BQL, how it ended and how long it took; never a token.",
	                    "SELECT kind, http_status, error, bql FROM fusion_scanner_last_request()",
	                    {"oracle_fusion", "diagnostics"}});

	TableFunction check("fusion_scanner_check_setup", {}, CheckScan, CheckBind, CheckInit);
	AddFusionNamedParameters(check);
	RegisterDocumented(loader, std::move(check), {},
	                   {"Checks each step of reaching Oracle Fusion -- the secret, the credentials, the report, the "
	                    "JSON report, the text order and BOSS -- and says what to do about a failure.",
	                    "SELECT * FROM fusion_scanner_check_setup()",
	                    {"oracle_fusion", "diagnostics"}});
}

} // namespace duckdb

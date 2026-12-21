// Drives the table function end to end against a scripted transport: no Fusion
// instance, no network, no credentials.
//
// This is the test the repository did not have. The only SQL test that existed
// was `SELECT 1`, because everything interesting sat behind a live SOAP call.

// Before any include. Windows defines min and max as function-like macros, and
// the headers pulled in below reach <windows.h>, which rewrites `(std::min)(...)`.
#if defined(_WIN32) && !defined(NOMINMAX)
#define NOMINMAX
#endif

#include "ofquack/metadata_cache.hpp"
#include "ofquack/fusion_filter.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "duckdb/planner/filter/expression_filter.hpp"
#include "duckdb/planner/table_filter_set.hpp"
#include "ofquack/oauth.hpp"
#include "ofquack/remote_entry.hpp"
#include "ofquack/report_call.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/metadata_fetch.hpp"
#include "ofquack/metadata_queries.hpp"
#include "ofquack/fusion_catalog.hpp"
#include "ofquack/token_cache.hpp"
#include "ofquack/error_codes.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/soap_transport.hpp"
#include "ofquack/sql_rewrite.hpp"
#include "ofquack/transport.hpp"
#include "fusion_scanner_extension.hpp"

#include "base64.h"
#include "core_functions_extension.hpp"
#include "duckdb.hpp"
#include "duckdb/main/query_result_stream.hpp"

#include <algorithm>
#include <set>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

[[noreturn]] static void CheckFailed(const char *expression, const char *file, int line) {
	std::cerr << file << ":" << line << ": check failed: " << expression << std::endl;
	std::abort();
}

#define CHECK(expression)                                                                                              \
	do {                                                                                                               \
		if (!(expression)) {                                                                                           \
			CheckFailed(#expression, __FILE__, __LINE__);                                                              \
		}                                                                                                              \
	} while (0)

// DuckDB 2.0 returns a QueryResult that is read unit by unit, with no
// (column, row) access, and has no MaterializedQueryResult. These tests read
// results after the fact, so this collects one up front: every row as Values,
// or the error, whether it surfaced when the query was run or while its rows
// were fetched.
class MaterializedQueryResult {
public:
	explicit MaterializedQueryResult(duckdb::unique_ptr<duckdb::QueryResult> result) {
		if (result->HasError()) {
			error = result->GetError();
			error_data = result->GetErrorObject();
			return;
		}
		types = result->GetTypes();
		for (const auto &name : result->GetNames()) {
			names.push_back(name.GetIdentifierName());
		}
		try {
			while (auto chunk = result->Fetch()) {
				if (chunk->size() == 0) {
					break;
				}
				for (duckdb::idx_t row = 0; row < chunk->size(); row++) {
					std::vector<duckdb::Value> values;
					for (duckdb::idx_t column = 0; column < types.size(); column++) {
						values.push_back(chunk->GetValue(column, row));
					}
					rows.push_back(std::move(values));
				}
			}
		} catch (const std::exception &exception) {
			error_data = duckdb::ErrorData(exception);
			error = error_data.Message();
			rows.clear();
		}
		if (result->HasError() && error.empty()) {
			error = result->GetError();
			error_data = result->GetErrorObject();
			rows.clear();
		}
	}

	bool HasError() const {
		return !error.empty();
	}
	const std::string &GetError() const {
		return error;
	}
	const std::string &RawError() const {
		return error_data.RawMessage();
	}
	duckdb::ExceptionType ErrorType() const {
		return error_data.Type();
	}
	//! The stable code (ofquack/error_codes.hpp), or empty without one.
	std::string ErrorCode() const {
		const auto &info = error_data.ExtraInfo();
		const auto found = info.find(ofquack::error_code::KEY);
		return found == info.end() ? std::string() : found->second;
	}
	duckdb::idx_t RowCount() const {
		return rows.size();
	}
	duckdb::idx_t ColumnCount() const {
		return types.size();
	}
	duckdb::Value GetValue(duckdb::idx_t column, duckdb::idx_t row) const {
		return rows.at(row).at(column);
	}

	std::vector<duckdb::LogicalType> types;
	std::vector<std::string> names;

private:
	std::string error;
	duckdb::ErrorData error_data;
	std::vector<std::vector<duckdb::Value>> rows;
};

// DuckDB 2.0 builds an extension and links it as separate decisions, and keeps
// list_value and the other core functions in an extension of their own, so a
// database opened here has neither until it is told to load them.
class DuckDB : public duckdb::DuckDB {
public:
	explicit DuckDB(const char *path) : duckdb::DuckDB(path) {
		LoadStaticExtension<duckdb::CoreFunctionsExtension>();
		LoadStaticExtension<duckdb::FusionScannerExtension>();
	}
};

class Connection {
public:
	explicit Connection(duckdb::DuckDB &db) : connection(db), context(connection.context) {
	}

	std::unique_ptr<MaterializedQueryResult> Query(const std::string &sql) {
		return std::make_unique<MaterializedQueryResult>(connection.Query(sql));
	}

	//! The first chunk of a result read as a stream, which is what the shell
	//! and every pipeline operator consume.
	duckdb::unique_ptr<duckdb::DataChunk> FirstStreamedChunk(const std::string &sql) {
		auto submitted = connection.Submit(sql);
		if (submitted->HasError()) {
			std::cerr << "query failed: " << submitted->GetError() << std::endl;
			std::abort();
		}
		duckdb::QueryResultStream<> streamed(std::move(submitted));
		return streamed.Fetch();
	}

private:
	duckdb::Connection connection;

public:
	duckdb::shared_ptr<duckdb::ClientContext> context;
};

using ofquack::FusionConfig;
using ofquack::FusionTransport;
using ofquack::RequestContext;
using ofquack::ScopedTransportFactory;

namespace {

std::string MakeSoapResponse(const std::string &report_xml) {
	const auto encoded = base64_encode(reinterpret_cast<const unsigned char *>(report_xml.c_str()), report_xml.size());
	return "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"><soap:Body>"
	       "<ns2:runReportResponse><ns2:runReportReturn><ns2:reportBytes>" +
	       encoded +
	       "</ns2:reportBytes></ns2:runReportReturn></ns2:runReportResponse>"
	       "</soap:Body></soap:Envelope>";
}

std::string MakeReportXML(const std::string &escaped_rowset) {
	return "<DATA_DS><G_1><RESULT>" + escaped_rowset + "</RESULT></G_1></DATA_DS>";
}

//! Records what the adapter asked for and replays a canned answer.
struct Script {
	std::string response;
	std::vector<std::string> executed_sql;
	std::vector<FusionConfig> configs;
	std::vector<std::string> subjects;
};

//! True when a paged statement is asking for anything past the first page.
//!
//! Every fake here has to honour this. A scan ends on an empty page, not on a
//! short one, so a fake that served the same rows whatever offset it was given
//! would never let one finish -- which is exactly the server behaviour the scan
//! now refuses.
bool AsksForALaterPage(const std::string &sql) {
	// Two paging schemes are in play: the table listing seeks from the last
	// name, and everything else offsets. A request is for a later page if it
	// carries the seek predicate, or an offset past zero.
	if (sql.find("NLSSORT(t.table_name, 'NLS_SORT=BINARY') > ") != std::string::npos) {
		return true;
	}
	const auto at = sql.find("OFFSET ");
	return at != std::string::npos && sql.compare(at + 7, 1, "0") != 0;
}

class FakeTransport : public FusionTransport {
public:
	FakeTransport(Script &script_p, FusionConfig config) : script(script_p) {
		script.configs.push_back(std::move(config));
	}

	std::string Execute(const std::string &sql, const RequestContext &context) override {
		script.executed_sql.push_back(sql);
		script.subjects.push_back(context.principal);
		if (AsksForALaterPage(sql)) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
		return script.response;
	}

private:
	Script &script;
};

ScopedTransportFactory InstallFake(Script &script) {
	return ScopedTransportFactory(
	    [&script](const FusionConfig &config) { return std::make_shared<FakeTransport>(script, config); });
}

//! A database with one usable secret, which is what most tests want.
void CreateSecret(Connection &connection, const char *name = "fusion") {
	auto result = connection.Query(std::string("CREATE SECRET ") + name +
	                               " (TYPE oracle_fusion, "
	                               "ENDPOINT 'https://fusion.example.com/xmlpserver/services/"
	                               "ExternalReportWSSService?WSDL', "
	                               "REPORT_PATH '/Custom/Financials/RP_ARB.xdo', "
	                               "USERNAME 'analyst', PASSWORD 'hunter2')");
	if (result->HasError()) {
		std::cerr << "CREATE SECRET failed: " << result->GetError() << std::endl;
		std::abort();
	}
}

std::unique_ptr<MaterializedQueryResult> RunQuery(Connection &connection, const std::string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		std::cerr << "query failed: " << result->GetError() << std::endl;
		std::abort();
	}
	return result;
}

const char *const QUERY = "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM FND_CURRENCIES_TL')";

const char *const TWO_ROWS = "&lt;ROWSET&gt;"
                             "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;A&lt;/CODE&gt;&lt;/ROW&gt;"
                             "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;CODE&gt;B&lt;/CODE&gt;&lt;/ROW&gt;"
                             "&lt;/ROWSET&gt;";

void TestScanReturnsRowsInSelectOrder() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, QUERY);

	CHECK(result->RowCount() == 2);
	CHECK(result->ColumnCount() == 2);
	// Document order, i.e. SELECT order. This used to come back alphabetical.
	CHECK(result->names[0] == "NAME");
	CHECK(result->names[1] == "CODE");
	CHECK(result->GetValue(0, 0).ToString() == "Alpha");
	CHECK(result->GetValue(1, 1).ToString() == "B");
}

void TestSecretSuppliesTheConnection() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, QUERY);

	CHECK(script.configs.size() == 1);
	CHECK(script.configs[0].endpoint ==
	      "https://fusion.example.com/xmlpserver/services/ExternalReportWSSService?WSDL");
	CHECK(script.configs[0].username == "analyst");
	CHECK(script.configs[0].password == "hunter2");
	CHECK(script.configs[0].report_path == "/Custom/Financials/RP_ARB.xdo");
	// Two requests: the page, and the one that confirms nothing follows it.
	CHECK(script.executed_sql.size() == 2);
	// Paging is on by default, so the statement reaches Fusion with the row
	// limiting clause appended to it.
	CHECK(script.executed_sql[0] == "SELECT NAME, CODE FROM FND_CURRENCIES_TL "
	                                "OFFSET 0 ROWS FETCH NEXT 500 ROWS ONLY");
}

//! A response of the JSON data model types like any other, and names its
//! columns even when it has no rows.
void TestJsonModelRowsAreTyped() {
	Script script;
	script.response = MakeSoapResponse(
	    "<DATA_DS><DS_COLS><ROW><C>{\"ID\":null,\"AT\":null,\"TZ\":null,\"NOTE\":null}</C></ROW></DS_COLS><DS_ROWS>"
	    "<ROW><J>{\"ID\":7,\"AT\":\"2024-09-16T18:24:53\","
	    "\"TZ\":\"2026-11-21T10:30:00.123000Z\"}</J></ROW></DS_ROWS></DATA_DS>");
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const auto options = std::string(", json_report := '/Custom/RP_ARB2_V3.xdo', fetch_size := 0)");
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT 1 FROM T'" + options);
	CHECK(script.configs[0].json_report == "/Custom/RP_ARB2_V3.xdo");
	CHECK(result->GetValue(0, 0).ToString() == "7");
	CHECK(result->types[1] == duckdb::LogicalType::TIMESTAMP);
	CHECK(result->GetValue(1, 0).ToString() == "2024-09-16 18:24:53");
	CHECK(result->GetValue(2, 0).ToString() == "2026-11-21 10:30:00.123");
	CHECK(result->GetValue(3, 0).IsNull());

	script.response =
	    MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"ID\":null}</C></ROW></DS_COLS><DS_ROWS/></DATA_DS>");
	auto empty = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT 1 FROM T'" + options);
	CHECK(empty->RowCount() == 0);
	CHECK(empty->names[0] == "ID");

	// Duplicate names are the statement's fault, whichever model says so.
	script.response = MakeSoapResponse(MakeReportXML(
	    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;ID&gt;1&lt;/ID&gt;&lt;ID&gt;2&lt;/ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto doubled = connection.Query("SELECT * FROM oracle_fusion_query('SELECT 1 FROM T'" + options);
	CHECK(doubled->HasError() && doubled->ErrorCode() == ofquack::error_code::QUERY_REJECTED);
	CHECK(doubled->GetError().find("aliases") != std::string::npos);
}

//! The password must not be readable through duckdb_secrets(). Note this hides
//! it from the view only: a PERSISTENT secret is still written to disk in the
//! clear, which is a documentation matter rather than something to assert here.
void TestSecretRedactsCredentials() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto result = RunQuery(connection, "SELECT secret_string FROM duckdb_secrets() WHERE name = 'fusion'");
	CHECK(result->RowCount() == 1);
	const auto rendered = result->GetValue(0, 0).ToString();
	CHECK(rendered.find("hunter2") == std::string::npos);
	CHECK(rendered.find("redacted") != std::string::npos);
	// Non-secret fields stay visible, otherwise the view is useless.
	CHECK(rendered.find("analyst") != std::string::npos);
}

void TestNamedParametersOverrideTheSecret() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', "
	                     "report_path := '/Custom/Other.xdo', username := 'override')");

	CHECK(script.configs.size() == 1);
	CHECK(script.configs[0].report_path == "/Custom/Other.xdo");
	CHECK(script.configs[0].username == "override");
	// Untouched fields still come from the secret.
	CHECK(script.configs[0].password == "hunter2");
}

//! A SOAP fault used to yield zero rows, so a permissions problem or a typo in
//! a table name was indistinguishable from a query that matched nothing.
void TestSoapFaultBecomesAnError() {
	Script script;
	script.response = "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"><soap:Body>"
	                  "<soap:Fault><faultstring>oracle.xdo.XDOException: ORA-00942: table or view does not "
	                  "exist</faultstring></soap:Fault></soap:Body></soap:Envelope>";
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->GetError().find("ORA-00942") != std::string::npos);
	// The failing statement is echoed, since the error is about that statement.
	CHECK(result->GetError().find("FND_CURRENCIES_TL") != std::string::npos);
	CHECK(result->ErrorCode() == ofquack::error_code::QUERY_REJECTED);
}

void TestHtmlLoginPageBecomesAnError() {
	Script script;
	script.response = "<html><head><title>Oracle Fusion Sign In</title></head><body/></html>";
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->GetError().find("Sign In") != std::string::npos);
}

//! An empty result carries no schema. Guessing column names from the SQL text,
//! which is what this used to do, silently produced a wrong schema for any
//! query with a function call or a subquery in its select list.
void TestEmptyResultIsAnErrorRatherThanAGuessedSchema() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->GetError().find("no rows") != std::string::npos);
	CHECK(result->ErrorType() == duckdb::ExceptionType::IO);
	CHECK(result->ErrorCode() == ofquack::error_code::NO_ROWS);
}

//! Each kind of transport failure reaches SQL as its own exception type and
//! stable code, so a program can act on it without reading the message -- and
//! the message is still the one a person reads, with no code in it.
void TestTransportFailuresCarryStableCodes() {
	struct Case {
		std::function<void()> fail;
		duckdb::ExceptionType type;
		const char *code;
		bool echoes_sql;
	};
	const std::vector<Case> cases = {
	    {[] { throw ofquack::CredentialsRejectedError("Oracle Fusion rejected the credentials (HTTP 401)"); },
	     duckdb::ExceptionType::INVALID_INPUT, ofquack::error_code::CREDENTIALS_REJECTED, false},
	    {[] { throw ofquack::AuthenticationError("No Oracle Fusion token is available"); },
	     duckdb::ExceptionType::INVALID_INPUT, ofquack::error_code::NOT_SIGNED_IN, false},
	    {[] { throw ofquack::TokenExpiredError("Oracle Fusion rejected the bearer token"); },
	     duckdb::ExceptionType::IO, ofquack::error_code::NOT_SIGNED_IN, false},
	    {[] { throw ofquack::QueryRejectedError("Oracle Fusion rejected the request: ORA-00942"); },
	     duckdb::ExceptionType::IO, ofquack::error_code::QUERY_REJECTED, true},
	    {[] { throw ofquack::RetryableError("Oracle Fusion returned HTTP 503"); }, duckdb::ExceptionType::IO,
	     ofquack::error_code::UNAVAILABLE, true},
	    {[] { throw ofquack::PermanentError("Oracle Fusion returned HTTP 404"); }, duckdb::ExceptionType::IO,
	     ofquack::error_code::UNAVAILABLE, true},
	    {[] { throw ofquack::CircuitOpenError("Oracle Fusion at fusion.example.com has failed 5 times"); },
	     duckdb::ExceptionType::IO, ofquack::error_code::UNAVAILABLE, false},
	};
	for (const auto &failure : cases) {
		struct FailingTransport : FusionTransport {
			explicit FailingTransport(std::function<void()> fail_p) : fail(std::move(fail_p)) {
			}
			std::string Execute(const std::string &, const RequestContext &) override {
				fail();
				return std::string();
			}
			std::function<void()> fail;
		};
		ScopedTransportFactory installed(
		    [&failure](const FusionConfig &) { return std::make_shared<FailingTransport>(failure.fail); });

		DuckDB db(nullptr);
		Connection connection(db);
		CreateSecret(connection);
		auto result = connection.Query(QUERY);

		CHECK(result->HasError());
		CHECK(result->ErrorType() == failure.type);
		CHECK(result->ErrorCode() == failure.code);
		CHECK(result->GetError().find(ofquack::error_code::KEY) == std::string::npos);
		CHECK(result->GetError().find(failure.code) == std::string::npos);
		// The message without the query location DuckDB adds for an error at bind.
		CHECK((result->RawError().find("SQL: ") != std::string::npos) == failure.echoes_sql);
	}
}

//! Cancellation is an interrupt, as Ctrl-C is, and carries no code.
void TestCancellationIsAnInterrupt() {
	struct CancelledTransport : FusionTransport {
		std::string Execute(const std::string &, const RequestContext &) override {
			throw ofquack::CancelledError("cancelled");
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<CancelledTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->ErrorType() == duckdb::ExceptionType::INTERRUPT);
	CHECK(result->ErrorCode().empty());
}

//! dbms_xmlgen omits NULL elements, so an absent column is NULL; an empty one
//! is NULL too, since Oracle stores the empty string as NULL.
void TestMissingColumnBecomesNull() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;A&lt;/CODE&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;CODE&gt;&lt;/CODE&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Gamma&lt;/NAME&gt;&lt;/ROW&gt;"
	                  "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, QUERY);

	CHECK(result->RowCount() == 3);
	CHECK(!result->GetValue(1, 0).IsNull()); // present, "A"
	CHECK(result->GetValue(1, 1).IsNull());  // present but empty -> NULL
	CHECK(result->GetValue(1, 2).IsNull());  // absent -> NULL
}

//! all_varchar returns text exactly as it arrived, but a NULL stays NULL:
//! whether the report omits the element or writes it empty, Oracle has no empty
//! string it could stand for.
void TestAllVarcharKeepsNullsNull() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;0012&lt;/CODE&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;CODE/&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Gamma&lt;/NAME&gt;&lt;/ROW&gt;"
	                  "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT CODE IS NULL FROM oracle_fusion_query("
	                                   "'SELECT NAME, CODE FROM FND_CURRENCIES_TL', all_varchar := true)");

	CHECK(result->RowCount() == 3);
	CHECK(result->GetValue(0, 0) == duckdb::Value::BOOLEAN(false)); // "0012", untouched
	CHECK(result->GetValue(0, 1) == duckdb::Value::BOOLEAN(true));  // <CODE/>
	CHECK(result->GetValue(0, 2) == duckdb::Value::BOOLEAN(true));  // no CODE
}

//! Defined with the metadata tests below; the cache is a process-wide
//! singleton, so a test asserting a fetch must start from an empty one.
void ResetCache();

// A NULL has to survive from the report to whatever DuckDB evaluates on top of
// the scan. In DuckDB 2.0 every vector carries its own size, and a scan that set
// only the chunk's cardinality emitted vectors of size zero; IS NULL sizes its
// loop from the vector, evaluated over nothing, and read false on every row.
//
// The form of the query matters. A lone `CODE IS NULL`, a count(*) over a WHERE
// and a materialized result all pass with the bug in place, because each
// re-sizes what it reads from the chunk's count. What does not get repaired is
// a reference to the scan's own vector inside a wider projection, read as a
// stream -- so that is what these read.
void TestNullsSurviveAboveTheScan() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;A&lt;/CODE&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;NAME&gt;Gamma&lt;/NAME&gt;&lt;CODE&gt;C&lt;/CODE&gt;&lt;/ROW&gt;"
	                  "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const std::string scan = "oracle_fusion_query('SELECT NAME, CODE FROM FND_CURRENCIES_TL')";

	auto chunk = connection.FirstStreamedChunk("SELECT NAME, CODE, CODE IS NULL AS n FROM " + scan);
	CHECK(chunk != nullptr && chunk->size() == 3);
	CHECK(chunk->GetValue(1, 1).IsNull());
	CHECK(chunk->GetValue(2, 0).GetValue<bool>() == false);
	CHECK(chunk->GetValue(2, 1).GetValue<bool>() == true);
	CHECK(chunk->GetValue(2, 2).GetValue<bool>() == false);

	// And the aggregate, which counts non-NULLs by the same validity.
	auto counted = RunQuery(connection, "SELECT count(CODE) FROM " + scan);
	CHECK(counted->GetValue(0, 0).GetValue<int64_t>() == 2);
}

void TestScanEmitsMoreThanOneVector() {
	std::string rowset = "&lt;ROWSET&gt;";
	const int row_count = STANDARD_VECTOR_SIZE + 17;
	for (int i = 0; i < row_count; i++) {
		rowset += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i) + "&lt;/N&gt;&lt;/ROW&gt;";
	}
	rowset += "&lt;/ROWSET&gt;";

	Script script;
	script.response = MakeSoapResponse(MakeReportXML(rowset));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG')");

	CHECK(result->RowCount() == static_cast<duckdb::idx_t>(row_count));
	CHECK(result->GetValue(0, 0).ToString() == "0");
	CHECK(result->GetValue(0, row_count - 1).ToString() == std::to_string(row_count - 1));
}

void TestTransportFailureSurfacesAsQueryError() {
	struct ThrowingTransport : FusionTransport {
		std::string Execute(const std::string &, const RequestContext &) override {
			throw std::runtime_error("SOAP request failed: Could not resolve host");
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<ThrowingTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->GetError().find("Could not resolve host") != std::string::npos);
}

void TestMissingSecretIsExplained() {
	DuckDB db(nullptr);
	Connection connection(db);
	auto result = connection.Query(QUERY);

	CHECK(result->HasError());
	CHECK(result->GetError().find("CREATE SECRET") != std::string::npos);
}

//! Picking one of several secrets by chance would send credentials to whichever
//! instance happened to sort first, so it is reported instead.
void TestAmbiguousSecretIsReported() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection, "dev");
	CreateSecret(connection, "prod");

	auto result = connection.Query(QUERY);
	CHECK(result->HasError());
	CHECK(result->GetError().find("dev") != std::string::npos);
	CHECK(result->GetError().find("prod") != std::string::npos);
	CHECK(result->GetError().find("secret :=") != std::string::npos);
}

void TestNamedSecretIsSelected() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection, "dev");
	CreateSecret(connection, "prod");
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', secret := 'prod')");

	CHECK(script.configs.size() == 1);
}

void TestUnknownSecretIsReported() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT 1 FROM DUAL', secret := 'nope')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("nope") != std::string::npos);
}

void TestFetchSizeIsValidated() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT 1 FROM DUAL', fetch_size := 999999)");
	CHECK(result->HasError());
	CHECK(result->GetError().find("fetch_size") != std::string::npos);
}


//! A secret naming only the instance is completed to the service URL. The
//! path is the same on every Fusion instance, and getting it slightly wrong
//! sends the POST to the application, which answers with its home page --
//! a failure several layers removed from its cause.
void TestBareHostEndpointIsCompleted() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	auto created = connection.Query("CREATE SECRET host_only (TYPE oracle_fusion, "
	                                "ENDPOINT 'https://fa.example.com', REPORT_PATH '/Custom/RP_ARB.xdo', "
	                                "USERNAME 'u', PASSWORD 'p')");
	CHECK(!created->HasError());

	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', secret := 'host_only')");

	CHECK(script.configs.size() == 1);
	CHECK(script.configs[0].endpoint ==
	      "https://fa.example.com/xmlpserver/services/ExternalReportWSSService?WSDL");
}

//! An endpoint that already names the service is left exactly as written.
void TestFullEndpointIsLeftAlone() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T')");

	CHECK(script.configs[0].endpoint ==
	      "https://fusion.example.com/xmlpserver/services/ExternalReportWSSService?WSDL");
}

//! A metadata query that gets something other than a report must say what it
//! got. "Missing SOAP Envelope" describes the shape of a response without
//! saying what the response was, and the answer is usually in its first line.
void TestMetadataFailureShowsWhatArrived() {
	ResetCache();
	struct SignInPageTransport : FusionTransport {
		std::string Execute(const std::string &, const RequestContext &) override {
			// A sign-in page that parses as XML: no Envelope, no <html> prefix,
			// so neither the HTML check nor the fault decoder catches it.
			return "<?xml version=\"1.0\"?><page><title>Oracle Applications Cloud Sign In</title></page>";
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<SignInPageTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_tables()");

	CHECK(result->HasError());
	const auto message = result->GetError();
	// Enough of the response to recognise it.
	CHECK(message.find("Sign In") != std::string::npos);
	CHECK(message.find("response began") != std::string::npos);
}

//! A secret with no username and no browser provider cannot authenticate at
//! all. Sending an empty Basic credential and reporting Fusion's 401 would
//! blame the password, when the mistake is nearly always the mode: an instance
//! behind single sign-on has no password to give.
void TestSecretWithNoCredentialNamesBothPossibilities() {
	Script script;
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	auto created = connection.Query("CREATE SECRET no_creds (TYPE oracle_fusion, "
	                                "ENDPOINT 'https://plain.example.com/x?WSDL', REPORT_PATH '/r.xdo')");
	CHECK(!created->HasError());

	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT 1 FROM DUAL', secret := 'no_creds')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("USERNAME") != std::string::npos);
	CHECK(result->GetError().find("PROVIDER browser") != std::string::npos);
	CHECK(result->ErrorType() == duckdb::ExceptionType::INVALID_INPUT);
	CHECK(result->ErrorCode() == ofquack::error_code::CREDENTIALS_MISSING);
	// Nothing was sent: an empty credential never reaches Fusion.
	CHECK(script.executed_sql.empty());
}

//! An unknown AUTH is a typo worth reporting, and the message names what is
//! actually accepted.
void TestUnknownAuthModeIsReported() {
	Script script;
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	auto created = connection.Query("CREATE SECRET odd_auth (TYPE oracle_fusion, ENDPOINT 'https://h/x?WSDL', "
	                                "REPORT_PATH '/r.xdo', AUTH 'kerberos')");
	CHECK(!created->HasError());

	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT 1 FROM DUAL', secret := 'odd_auth')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("kerberos") != std::string::npos);
	CHECK(result->GetError().find("basic") != std::string::npos);
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

//! Serves a table of rows, honouring the OFFSET/FETCH the adapter wrote into
//! the statement -- so the number of requests is a real observation, not a
//! rehearsal of the code under test.
class PagingTransport : public FusionTransport {
public:
	PagingTransport(Script &script_p, int total_rows_p) : script(script_p), total_rows(total_rows_p) {
	}

	std::string Execute(const std::string &sql, const RequestContext &) override {
		script.executed_sql.push_back(sql);

		int offset = 0;
		int limit = total_rows;
		const auto offset_at = sql.find(" OFFSET ");
		if (offset_at != std::string::npos) {
			offset = std::atoi(sql.c_str() + offset_at + 8);
			const auto fetch_at = sql.find(" FETCH NEXT ");
			CHECK(fetch_at != std::string::npos);
			limit = std::atoi(sql.c_str() + fetch_at + 12);
		}

		std::string rowset = "&lt;ROWSET&gt;";
		for (int i = offset; i < std::min(offset + limit, total_rows); i++) {
			rowset += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i) + "&lt;/N&gt;&lt;/ROW&gt;";
		}
		rowset += "&lt;/ROWSET&gt;";
		return MakeSoapResponse(MakeReportXML(rowset));
	}

private:
	Script &script;
	int total_rows;
};

ScopedTransportFactory InstallPaging(Script &script, int total_rows) {
	return ScopedTransportFactory(
	    [&script, total_rows](const FusionConfig &) { return std::make_shared<PagingTransport>(script, total_rows); });
}

//! 1637 rows at 500 per page is three full pages and a short one, and the short
//! page is what tells the scan to stop -- so exactly four requests, not five.
void TestPagingFetchesEveryRowInExactlyTheRightNumberOfRequests() {
	Script script;
	auto installed = InstallPaging(script, 1637);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG', fetch_size := 500)");

	CHECK(result->RowCount() == 1637);
	CHECK(result->GetValue(0, 0).ToString() == "0");
	CHECK(result->GetValue(0, 1636).ToString() == "1636");

	// Six: the schema page, the same page again under the ordering that paging
	// needs, three more pages, and the empty one that ends the scan.
	CHECK(script.executed_sql.size() == 6);
	// Offsets advance by the page size, and the first page starts at zero.
	CHECK(script.executed_sql[0].find("OFFSET 0 ROWS FETCH NEXT 500 ROWS ONLY") != std::string::npos);
	CHECK(script.executed_sql[1].find("OFFSET 0 ROWS FETCH NEXT 500 ROWS ONLY") != std::string::npos);
	CHECK(script.executed_sql[2].find("OFFSET 500 ROWS") != std::string::npos);
	CHECK(script.executed_sql[4].find("OFFSET 1500 ROWS") != std::string::npos);
	CHECK(script.executed_sql[5].find("OFFSET 1637 ROWS") != std::string::npos);
}

//! A result that fits in one page still costs one request to establish that it
//! does. A short page is not proof of the end: BI Publisher truncates a
//! response that grows too large without saying so, and the truncated page
//! looks exactly like the last one.
void TestShortFirstPageIsConfirmed() {
	Script script;
	auto installed = InstallPaging(script, 3);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM SMALL', fetch_size := 500)");

	CHECK(result->RowCount() == 3);
	CHECK(script.executed_sql.size() == 2);
	CHECK(script.executed_sql[1].find("OFFSET 3 ROWS") != std::string::npos);
	// The confirming request found nothing, so the ordering was never needed
	// and the page fetched during bind was kept as it was.
	CHECK(script.executed_sql[0].find("ORDER BY") == std::string::npos);
}

//! An exactly-full last page is indistinguishable from a full one, so one extra
//! request is unavoidable -- but only one, and it must come back empty rather
//! than erroring on the empty schema.
void TestExactlyFullPageCostsOneExtraRequest() {
	Script script;
	auto installed = InstallPaging(script, 20);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 10)");

	CHECK(result->RowCount() == 20);
	// The schema page, the ordered retake of it, the second page, and the empty
	// one after it.
	CHECK(script.executed_sql.size() == 4);
}

//! Each page is a separate execution of the statement, and Oracle owes no two
//! of them the same row order. Paging an unordered statement therefore returns
//! a sample of the result rather than the result, and every page looks right.
void TestPagedStatementIsOrdered() {
	Script script;
	auto installed = InstallPaging(script, 1200);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG', fetch_size := 500)");

	CHECK(result->RowCount() == 1200);
	// The first request is the one bind makes to learn the schema, and the
	// column count is not known before it comes back -- so it is the only one
	// without the ordering, and it is taken again with it.
	CHECK(script.executed_sql[0].find("ORDER BY") == std::string::npos);
	for (size_t i = 1; i < script.executed_sql.size(); i++) {
		CHECK(script.executed_sql[i].find("SELECT * FROM (SELECT N FROM BIG) ORDER BY \"N\" OFFSET") !=
		      std::string::npos);
	}
}

//! An author who wrote an ORDER BY has already said how the rows are to be
//! ordered. Wrapping ours around theirs would sort the result twice and cost a
//! request to re-read a page that was never wrong.
void TestStatementWithItsOwnOrderIsNotWrapped() {
	Script script;
	auto installed = InstallPaging(script, 1200);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result =
	    RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG ORDER BY N', fetch_size := 500)");

	CHECK(result->RowCount() == 1200);
	// Three pages and the empty one after them; no retake of the first.
	CHECK(script.executed_sql.size() == 4);
	for (const auto &sql : script.executed_sql) {
		CHECK(sql.find("SELECT * FROM (") == std::string::npos);
	}
}

//! Serves a four-column result whose third column is a CLOB: any ORDER BY
//! that names position 3 is refused with ORA-00932, exactly as Oracle does.
//! Probes -- one row, an ORDER BY, no OFFSET -- are answered with a row.
class ClobTransport : public FusionTransport {
public:
	explicit ClobTransport(Script &script_p) : script(script_p) {
	}

	std::string Execute(const std::string &sql, const RequestContext &) override {
		script.executed_sql.push_back(sql);
		if (sql.find("WHERE ROWNUM <= 1") != std::string::npos) {
			probes++;
		}
		const auto order_at = sql.find(" ORDER BY ");
		if (order_at != std::string::npos) {
			// The positions between ORDER BY and whatever follows them.
			auto list = sql.substr(order_at + 10);
			list = list.substr(0, list.find(" OFFSET"));
			if (list.find("\"TEXT\"") != std::string::npos) {
				throw ofquack::PermanentError("Oracle Fusion rejected the request: ORA-00932: inconsistent "
				                              "datatypes: expected - got CLOB");
			}
		}
		if (empty) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
		if (sql.find("WHERE ROWNUM <= 1") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;ID&gt;0&lt;/ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		int offset = 0;
		const auto at = sql.find(" OFFSET ");
		if (at != std::string::npos) {
			offset = std::atoi(sql.c_str() + at + 8);
		}
		std::string rowset = "&lt;ROWSET&gt;";
		for (int i = offset; i < std::min(offset + 10, 25); i++) {
			rowset += "&lt;ROW&gt;&lt;ID&gt;" + std::to_string(i) +
			          "&lt;/ID&gt;&lt;NAME&gt;n&lt;/NAME&gt;&lt;TEXT&gt;body&lt;/TEXT&gt;&lt;STATUS&gt;A&lt;/STATUS&gt;&lt;/ROW&gt;";
		}
		return MakeSoapResponse(MakeReportXML(rowset + "&lt;/ROWSET&gt;"));
	}

	int probes = 0;
	bool empty = false;

private:
	Script &script;
};

//! FND_VIEWS has a CLOB, and "ORDER BY 1, 2, ..., 18" over it is ORA-00932.
//! Oracle SQL has no function that will say which column is the CLOB (DUMP
//! refuses it too), so the scan finds out by asking about halves of the
//! column list, on one row each, and then orders by the rest.
void TestOrderSkipsColumnsOracleRefusesToSort() {
	Script script;
	std::shared_ptr<ClobTransport> transport;
	ScopedTransportFactory installed([&](const FusionConfig &) {
		transport = std::make_shared<ClobTransport>(script);
		return transport;
	});

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(
	    connection, "SELECT * FROM oracle_fusion_query('SELECT ID, NAME, TEXT, STATUS FROM V', fetch_size := 10)");

	CHECK(result->RowCount() == 25);
	// Halving over four columns: {1,2} passes, {3,4} fails, {3} fails, {4}
	// passes -- four probes, each of one row.
	CHECK(transport->probes == 4);
	bool ordered_without_clob = false;
	for (const auto &sql : script.executed_sql) {
		if (sql.find("ORDER BY \"ID\", \"NAME\", \"STATUS\" OFFSET") != std::string::npos) {
			ordered_without_clob = true;
		}
		if (sql.find("WHERE ROWNUM <= 1") != std::string::npos) {
			CHECK(sql.find("OFFSET") == std::string::npos);
		}
	}
	CHECK(ordered_without_clob);
}

void TestStablePagingCanBeTurnedOff() {
	Script script;
	auto installed = InstallPaging(script, 1200);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG', "
	                                   "fetch_size := 500, stable_paging := false)");

	CHECK(result->RowCount() == 1200);
	CHECK(script.executed_sql.size() == 4);
	for (const auto &sql : script.executed_sql) {
		CHECK(sql.find("ORDER BY") == std::string::npos);
	}
}

//! A scan ends on an empty page, so a report that hands back the same rows
//! whatever offset it is given would never let one end. Saying so beats
//! streaming the first page until the user gives up.
void TestARepeatedPageIsRefused() {
	struct IgnoresOffsetTransport : FusionTransport {
		std::string Execute(const std::string &, const RequestContext &) override {
			std::string rowset = "&lt;ROWSET&gt;";
			for (int i = 0; i < 10; i++) {
				rowset += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i) + "&lt;/N&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML(rowset + "&lt;/ROWSET&gt;"));
		}
	};
	ScopedTransportFactory installed(
	    [](const FusionConfig &) { return std::make_shared<IgnoresOffsetTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 10)");

	CHECK(result->HasError());
	CHECK(result->GetError().find("not being paged") != std::string::npos);
	CHECK(result->GetError().find("fetch_size := 0") != std::string::npos);
}

//! Serves rows by OFFSET/FETCH like PagingTransport, but cuts every response
//! off mid-row after `rows_per_response` rows, whatever was asked for -- which
//! is what the report does when a response grows past what it will carry.
class TruncatingPagingTransport : public FusionTransport {
public:
	TruncatingPagingTransport(Script &script_p, int total_rows_p, int rows_per_response_p)
	    : script(script_p), total_rows(total_rows_p), rows_per_response(rows_per_response_p) {
	}

	std::string Execute(const std::string &sql, const RequestContext &) override {
		script.executed_sql.push_back(sql);

		int offset = 0;
		int limit = total_rows;
		const auto offset_at = sql.find(" OFFSET ");
		if (offset_at != std::string::npos) {
			offset = std::atoi(sql.c_str() + offset_at + 8);
			const auto fetch_at = sql.find(" FETCH NEXT ");
			CHECK(fetch_at != std::string::npos);
			limit = std::atoi(sql.c_str() + fetch_at + 12);
		}

		const int available = std::max(0, std::min(limit, total_rows - offset));
		std::string rowset = "&lt;ROWSET&gt;\n";
		for (int i = 0; i < std::min(available, rows_per_response); i++) {
			rowset += " &lt;ROW&gt;\n  &lt;N&gt;" + std::to_string(offset + i) + "&lt;/N&gt;\n &lt;/ROW&gt;\n";
		}
		if (available > rows_per_response) {
			// The cut: one more row starts and never finishes.
			rowset += " &lt;ROW&gt;\n  &lt;N&gt;" + std::to_string(offset + rows_per_response).substr(0, 1);
		} else {
			rowset += "&lt;/ROWSET&gt;";
		}
		return MakeSoapResponse(MakeReportXML(rowset));
	}

private:
	Script &script;
	int total_rows;
	int rows_per_response;
};

//! A page the report cut short is not the end and not an error: the scan
//! carries on from the rows it did receive. Otherwise an unparseable tail looks
//! like an empty page and can silently end a listing early.
void TestTruncatedPageIsContinuedFrom() {
	Script script;
	ScopedTransportFactory installed(
	    [&script](const FusionConfig &) { return std::make_shared<TruncatingPagingTransport>(script, 50, 7); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 20)");

	CHECK(result->RowCount() == 50);
	CHECK(result->GetValue(0, 0).ToString() == "0");
	CHECK(result->GetValue(0, 49).ToString() == "49");
	// Every row exactly once: a continuation that skipped or repeated would
	// still produce fifty rows of something.
	std::set<std::string> seen;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		seen.insert(result->GetValue(0, row).ToString());
	}
	CHECK(seen.size() == 50);
	// The next page starts where the cut one ended, not a page-size later.
	bool continued_from_the_cut = false;
	for (const auto &sql : script.executed_sql) {
		if (sql.find("OFFSET 7 ROWS") != std::string::npos) {
			continued_from_the_cut = true;
		}
	}
	CHECK(continued_from_the_cut);
}

//! With paging off there is nothing to continue from, and a short answer that
//! looks complete is the worst outcome, so it fails and says how much arrived.
void TestTruncatedResponseWithoutPagingIsAnError() {
	Script script;
	ScopedTransportFactory installed(
	    [&script](const FusionConfig &) { return std::make_shared<TruncatingPagingTransport>(script, 50, 7); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 0)");

	CHECK(result->HasError());
	CHECK(result->GetError().find("cut the response off after 7 rows") != std::string::npos);
	CHECK(result->GetError().find("fetch_size := 0") != std::string::npos);
}

void TestPagingCanBeDisabled() {
	Script script;
	auto installed = InstallPaging(script, 1637);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM BIG', fetch_size := 0)");

	CHECK(result->RowCount() == 1637);
	CHECK(script.executed_sql.size() == 1);
	CHECK(script.executed_sql[0].find("OFFSET") == std::string::npos);
}

//! The author already limited the result, so wrapping ours around theirs would
//! change which rows come back.
void TestStatementWithItsOwnLimitIsNotRewritten() {
	Script script;
	auto installed = InstallPaging(script, 1637);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query("
	                                   "'SELECT N FROM BIG OFFSET 100 ROWS FETCH NEXT 5 ROWS ONLY', fetch_size := 500)");

	CHECK(script.executed_sql.size() == 1);
	CHECK(result->RowCount() == 5);
	CHECK(result->GetValue(0, 0).ToString() == "100");
}

// ---------------------------------------------------------------------------
// Type inference
// ---------------------------------------------------------------------------

void TestTypesAreInferredFromTheFirstPage() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(
	    "&lt;ROWSET&gt;&lt;ROW&gt;"
	    "&lt;ID&gt;42&lt;/ID&gt;&lt;AMOUNT&gt;1.50&lt;/AMOUNT&gt;&lt;WHEN&gt;2024-01-31&lt;/WHEN&gt;"
	    "&lt;BIG&gt;123456789012&lt;/BIG&gt;&lt;CODE&gt;00123&lt;/CODE&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;"
	    "&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT … FROM T')");

	CHECK(result->types[0] == duckdb::LogicalType::INTEGER);
	CHECK(result->types[1].id() == duckdb::LogicalTypeId::DECIMAL);
	CHECK(result->types[2] == duckdb::LogicalType::DATE);
	CHECK(result->types[3] == duckdb::LogicalType::BIGINT);
	// A leading zero means an identifier, not a number.
	CHECK(result->types[4] == duckdb::LogicalType::VARCHAR);
	CHECK(result->types[5] == duckdb::LogicalType::VARCHAR);

	CHECK(result->GetValue(0, 0).ToString() == "42");
	CHECK(result->GetValue(4, 0).ToString() == "00123");
}

void TestAllVarcharDisablesInference() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;ID&gt;42&lt;/ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result =
	    RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID FROM T', all_varchar := true)");

	CHECK(result->types[0] == duckdb::LogicalType::VARCHAR);
}

//! The type is a guess from a sample, so a later row can disagree. Such a value
//! becomes NULL rather than failing the query: one odd row in a million should
//! not cost the user the other 999,999.
void TestValueThatContradictsTheInferredTypeBecomesNull() {
	Script script;
	std::string rowset = "&lt;ROWSET&gt;";
	// The first 20 rows are what inference sees, and they are all integers.
	for (int i = 0; i < 20; i++) {
		rowset += "&lt;ROW&gt;&lt;ID&gt;" + std::to_string(i) + "&lt;/ID&gt;&lt;/ROW&gt;";
	}
	rowset += "&lt;ROW&gt;&lt;ID&gt;not a number&lt;/ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;";
	script.response = MakeSoapResponse(MakeReportXML(rowset));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID FROM T')");

	CHECK(result->types[0] == duckdb::LogicalType::INTEGER);
	CHECK(result->RowCount() == 21);
	CHECK(!result->GetValue(0, 19).IsNull());
	CHECK(result->GetValue(0, 20).IsNull());
}

//! A typed column can still be NULL, and an empty element in a typed column is
//! NULL too -- there is no integer spelled "".
void TestNullsInTypedColumns() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;"
	                  "&lt;ROW&gt;&lt;ID&gt;1&lt;/ID&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;ID&gt;&lt;/ID&gt;&lt;/ROW&gt;"
	                  "&lt;ROW&gt;&lt;OTHER&gt;x&lt;/OTHER&gt;&lt;/ROW&gt;"
	                  "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID, OTHER FROM T')");

	CHECK(result->types[0] == duckdb::LogicalType::INTEGER);
	CHECK(result->GetValue(0, 0).ToString() == "1");
	CHECK(result->GetValue(0, 1).IsNull()); // present but empty
	CHECK(result->GetValue(0, 2).IsNull()); // absent
}

//! The statement that reaches Fusion is normalised, so a hint written by the
//! author still arrives -- it is lexically a comment, and a careless stripper
//! would drop the plan it asks for.
void TestHintSurvivesToTheWire() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query("
	                     "'SELECT /*+ FIRST_ROWS(1000) */ N FROM T /* dropped */', fetch_size := 0)");

	CHECK(script.executed_sql.size() == 1);
	CHECK(script.executed_sql[0].find("/*+ FIRST_ROWS(1000) */") != std::string::npos);
	CHECK(script.executed_sql[0].find("dropped") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Metadata and its cache
// ---------------------------------------------------------------------------

//! Answers dictionary queries by recognising which one it was asked.
class DictionaryTransport : public FusionTransport {
public:
	explicit DictionaryTransport(Script &script_p) : script(script_p) {
	}

	std::string Execute(const std::string &sql, const RequestContext &) override {
		script.executed_sql.push_back(sql);
		if (AsksForALaterPage(sql)) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}

		if (sql.find("COUNT(DISTINCT") != std::string::npos) {
			// The listing asks how many rows to expect, so that a truncated
			// response is recognisable as truncated.
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;2&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		if (sql.find("FND_VIEWS") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;101&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_BALANCES_V&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;VIEW&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;102&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
			    "&lt;/ROWSET&gt;"));
		}
		if (sql.find("FND_COLUMNS") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;JE_HEADER_ID"
			    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;NUMBER&lt;/TYPE_NAME&gt;&lt;DECIMAL_DIGITS&gt;18"
			    "&lt;/DECIMAL_DIGITS&gt;&lt;NUM_PREC_RADIX&gt;0&lt;/NUM_PREC_RADIX&gt;&lt;ORDINAL_POSITION&gt;1"
			    "&lt;/ORDINAL_POSITION&gt;&lt;NULLABLE&gt;0&lt;/NULLABLE&gt;&lt;/ROW&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;NAME"
			    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;&lt;ORDINAL_POSITION&gt;2"
			    "&lt;/ORDINAL_POSITION&gt;&lt;NULLABLE&gt;1&lt;/NULLABLE&gt;&lt;/ROW&gt;"
			    "&lt;/ROWSET&gt;"));
		}
		if (sql.find("all_tab_columns") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_BALANCES_V&lt;/TABLE_NAME&gt;"
			    "&lt;COLUMN_NAME&gt;PERIOD_NAME&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;"
			    "&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
	}

private:
	Script &script;
};

ScopedTransportFactory InstallDictionary(Script &script) {
	return ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<DictionaryTransport>(script); });
}

//! Each metadata test starts from an empty in-memory cache, so one test's
//! writes cannot make another's cache-miss assertions pass.
void ResetCache() {
	duckdb::MetadataCache::ResetForTesting("");
}

void TestListTables() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT table_name, table_type FROM oracle_fusion_tables() ORDER BY table_name");

	CHECK(result->RowCount() == 2);
	CHECK(result->GetValue(0, 0).ToString() == "GL_BALANCES_V");
	CHECK(result->GetValue(1, 0).ToString() == "VIEW");
	CHECK(result->GetValue(0, 1).ToString() == "GL_JE_HEADERS");

	// Four requests: the count, the rows, the empty page, and one retry of it
	// on a fresh session -- an exhausted BI Publisher session also returns
	// nothing, so an empty page is confirmed before it is believed.
	CHECK(script.executed_sql.size() == 4);
	CHECK(script.executed_sql[0].find("COUNT(DISTINCT") != std::string::npos);
	CHECK(script.executed_sql[1].find("FETCH FIRST") != std::string::npos);
	// Keyset paging, so the first page carries no seek predicate.
	CHECK(script.executed_sql[1].find("NLSSORT(t.table_name, 'NLS_SORT=BINARY') > ") == std::string::npos);
}

//! BI Publisher truncates a response without saying so, and a truncated page
//! is indistinguishable from the last one. Treating a short page as the end
//! therefore stopped the table list partway through the alphabet -- silently,
//! so the missing tables looked like tables that do not exist.
void TestTruncatedPageDoesNotEndTheListing() {
	ResetCache();
	struct TruncatingTransport : FusionTransport {
		int pages = 0;
		std::vector<std::string> executed;

		std::string Execute(const std::string &sql, const RequestContext &) override {
			executed.push_back(sql);
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				// Two rows exist; the pages below deliver them one at a time,
				// which is exactly the truncation this test is about.
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;2&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			// Three pages: two short ones the server chose to cut, then empty.
			// A page size of one row is enough to make the point.
			if (pages++ >= 2) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			const std::string name = pages == 1 ? "AAA_FIRST" : "XLA_AE_LINES";
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;" + name +
			    "&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<TruncatingTransport>();
	ScopedTransportFactory installed([&transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT table_name FROM oracle_fusion_tables() ORDER BY table_name");

	// Both pages, not just the first.
	CHECK(result->RowCount() == 2);
	CHECK(result->GetValue(0, 0).ToString() == "AAA_FIRST");
	CHECK(result->GetValue(0, 1).ToString() == "XLA_AE_LINES");
	// Five requests: the count, two with rows, the empty one, and its retry on
	// a fresh session.
	CHECK(transport->executed.size() == 5);
	// The cursor is the last name the page actually delivered, so a page the
	// server chose to cut short resumes from where it stopped rather than from
	// where a fixed page size would have put it.
	CHECK(transport->executed[2].find("NLSSORT('AAA_FIRST'") != std::string::npos);
}

//! An empty page is retried on a fresh session before it is believed.
//!
//! A BI Publisher session can answer with an empty page rather than an explicit
//! failure, which is exactly what running out of data looks like. Retrying once
//! on a fresh session distinguishes that transient state from a real ending.
void TestEmptyPageIsRetriedOnAFreshSession() {
	ResetCache();
	struct ExhaustingTransport : FusionTransport {
		int pages = 0;
		int resets = 0;

		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;2&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			pages++;
			// The session gives one page, then goes quiet until it is reset.
			if (pages == 2 && resets == 0) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			if (pages > 3) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			const std::string name = pages == 1 ? "AAA_FIRST" : "ZZZ_LAST";
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;" + name +
			    "&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}

		void ResetSession() override {
			resets++;
		}
	};
	auto transport = std::make_shared<ExhaustingTransport>();
	ScopedTransportFactory installed([&transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT table_name FROM oracle_fusion_tables() ORDER BY table_name");

	// Both rows: the row after the exhausted session was not lost.
	CHECK(result->RowCount() == 2);
	CHECK(result->GetValue(0, 1).ToString() == "ZZZ_LAST");
	CHECK(transport->resets >= 1);
}

//! A listing that comes back short of what the instance says it has is
//! reported and not cached.
//!
//! This is the failure that started all of it: a truncated response produced a
//! partial dictionary, which then looked authoritative for a week, and the
//! tables it omitted appeared not to exist. Asking the instance for a count
//! first is what makes "short" detectable at all.
void TestShortListingIsReportedRatherThanCached() {
	ResetCache();
	struct ShortListingTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;9000&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			// One row, where nine thousand were promised.
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;AAA_ONLY&lt;/TABLE_NAME&gt;"
			    "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<ShortListingTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto result = connection.Query("SELECT * FROM oracle_fusion_tables()");
	CHECK(result->HasError());
	CHECK(result->GetError().find("9000") != std::string::npos);
	CHECK(result->GetError().find("incomplete") != std::string::npos);

	// And nothing was written, so the next attempt is not served a gap.
	auto status = RunQuery(connection, "SELECT cached_tables FROM fusion_scanner_cache_status()");
	CHECK(status->GetValue(0, 0).GetValue<int64_t>() == 0);
}

//! Without the independent count there is no proof that the last empty page is
//! the end rather than BI Publisher truncation, so the current call may use the
//! rows but they must not become a week-long cache snapshot.
void TestUnverifiedListingIsNotCached() {
	ResetCache();
	struct NoCountTransport : FusionTransport {
		int requests = 0;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			requests++;
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				throw ofquack::PermanentError("count is not available");
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<NoCountTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto first = RunQuery(connection, "SELECT table_name FROM oracle_fusion_tables()");
	CHECK(first->RowCount() == 1);
	auto status = RunQuery(connection, "SELECT cached_tables FROM fusion_scanner_cache_status()");
	CHECK(status->GetValue(0, 0).GetValue<int64_t>() == 0);
	const auto after_first = transport->requests;
	RunQuery(connection, "SELECT table_name FROM oracle_fusion_tables()");
	CHECK(transport->requests > after_first);
}

//! The whole reason the cache exists: every metadata question costs a BI
//! Publisher call measured in seconds.
void TestSecondListingCostsNothing() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	const auto after_first = script.executed_sql.size();

	// A separate connection, to prove the cache is not per-connection state.
	Connection second(db);
	CreateSecret(second, "fusion2");
	auto result = RunQuery(second, "SELECT * FROM oracle_fusion_tables(secret := 'fusion')");

	CHECK(result->RowCount() == 2);
	CHECK(script.executed_sql.size() == after_first);
}

//! "This object has no columns we can read" is an answer, and it cost a request
//! to obtain. Left unrecorded it is indistinguishable from never having asked,
//! so every connection asks again -- for exactly the objects Fusion refuses to
//! describe, which are the ones people look at twice.
void TestAnEmptyColumnListIsCached() {
	ResetCache();
	Script script;
	struct NoColumnsTransport : FusionTransport {
		Script &script;
		explicit NoColumnsTransport(Script &script_p) : script(script_p) {
		}
		std::string Execute(const std::string &sql, const RequestContext &) override {
			script.executed_sql.push_back(sql);
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1"
				                                      "&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (sql.find("FND_VIEWS") != std::string::npos) {
				return MakeSoapResponse(
				    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;SECRET_T&lt;/TABLE_NAME&gt;"
				                  "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;7&lt;/TABLE_ID&gt;"
				                  "&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			// The column query answers with nothing at all.
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
	};
	ScopedTransportFactory installed(
	    [&script](const FusionConfig &) { return std::make_shared<NoColumnsTransport>(script); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto first = RunQuery(connection, "SELECT * FROM oracle_fusion_columns('SECRET_T')");
	CHECK(first->RowCount() == 0);
	const auto after_first = script.executed_sql.size();

	auto second = RunQuery(connection, "SELECT * FROM oracle_fusion_columns('SECRET_T')");
	CHECK(second->RowCount() == 0);
	CHECK(script.executed_sql.size() == after_first);
}

void TestRefreshBypassesTheCache() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	const auto after_first = script.executed_sql.size();

	RunQuery(connection, "SELECT * FROM oracle_fusion_tables(refresh := true)");
	CHECK(script.executed_sql.size() > after_first);
}

void TestInvalidateForcesARefetch() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	const auto after_first = script.executed_sql.size();

	// EXPLAIN and PREPARE only bind: nothing is removed until it runs.
	RunQuery(connection, "EXPLAIN SELECT * FROM fusion_scanner_cache_invalidate()");
	RunQuery(connection, "PREPARE wipe AS SELECT tables_removed FROM fusion_scanner_cache_invalidate()");
	auto removed = RunQuery(connection, "EXECUTE wipe");
	CHECK(removed->GetValue(0, 0).GetValue<int64_t>() == 2);

	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	CHECK(script.executed_sql.size() > after_first);
}

//! A table-list snapshot and the count that validates it are one cache unit.
//! Invalidating the list must not leave an old count attached to the next one.
void TestInvalidateRemovesExpectedCountAndOrderKeys() {
	ResetCache();
	auto &cache = duckdb::MetadataCache::Get();
	const std::string scope = "scope";
	cache.PutTables(scope, {ofquack::TableInfo {"T", "TABLE", "", "1"}}, 1);
	CHECK(cache.ExpectedTables(scope) == 1);

	cache.PutOrderKey(scope, "T", {"ID"});
	std::vector<std::string> key;
	CHECK(cache.TryGetOrderKey(scope, "T", 3600, key));
	CHECK(key.size() == 1 && key[0] == "ID");

	cache.InvalidateColumns(scope, "T");
	key.clear();
	CHECK(!cache.TryGetOrderKey(scope, "T", 3600, key));

	cache.InvalidateTables(scope);
	CHECK(cache.ExpectedTables(scope) == -1);
	cache.PutTables(scope, {ofquack::TableInfo {"T", "TABLE", "", "1"}}, -1);
	CHECK(cache.ExpectedTables(scope) == -1);
}

//! Metadata visibility can differ by account, so users of one Fusion instance
//! must not share a dictionary cache merely because the endpoint is the same.
void TestCacheIsKeyedByPrincipal() {
	FusionConfig first;
	first.endpoint = "https://fusion.example.com/service";
	first.report_path = "/Custom/RP_ARB.xdo";
	first.username = "alice";
	FusionConfig second = first;
	second.username = "bob";
	CHECK(duckdb::EndpointKey(first, ofquack::metadata::DICTIONARY_SCHEMA, duckdb::CachePrincipal(first)) !=
	      duckdb::EndpointKey(second, ofquack::metadata::DICTIONARY_SCHEMA, duckdb::CachePrincipal(second)));
	// The schema decides which objects the dictionary queries can see, so the
	// same instance under two owners is two catalogues, not one.
	CHECK(duckdb::EndpointKey(first, "FUSION", duckdb::CachePrincipal(first)) != duckdb::EndpointKey(first, "CUSTOM", duckdb::CachePrincipal(first)));
	// Two JSON reports can stand over different data sources.
	auto other_report = first;
	other_report.json_report = "/Custom/Other/RP_ARB2_V3.xdo";
	CHECK(duckdb::EndpointKey(first, "FUSION", duckdb::CachePrincipal(first)) != duckdb::EndpointKey(other_report, "FUSION", duckdb::CachePrincipal(other_report)));
}

//! An empty report carries no column names at all, so a result that matched
//! nothing had no schema and could only be an error. A declared schema is the
//! way out, and the way to pin a type a twenty-row sample gets wrong.
void TestDeclaredColumns() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	// Without it, no rows means no schema.
	auto no_schema = connection.Query("SELECT * FROM oracle_fusion_query('SELECT ID FROM T WHERE 1=0')");
	CHECK(no_schema->HasError());
	CHECK(no_schema->GetError().find("columns :=") != std::string::npos);

	auto declared = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID FROM T WHERE 1=0', "
	                                     "columns := {'ID': 'BIGINT', 'NAME': 'VARCHAR'})");
	CHECK(declared->RowCount() == 0);
	CHECK(declared->ColumnCount() == 2);
	CHECK(declared->names[0] == "ID");
	CHECK(declared->types[0] == duckdb::LogicalType::BIGINT);
	CHECK(declared->names[1] == "NAME");
	CHECK(declared->types[1] == duckdb::LogicalType::VARCHAR);

	// It wins over what the data would have said, always: a column of digits
	// that is really an identifier stays text because the caller said so.
	Script with_rows;
	with_rows.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;ID&gt;42&lt;/ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto reinstalled = InstallFake(with_rows);
	auto overridden = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID FROM T', fetch_size := 0, "
	                                       "columns := {'ID': 'VARCHAR'})");
	CHECK(overridden->types[0] == duckdb::LogicalType::VARCHAR);
	CHECK(overridden->GetValue(0, 0).ToString() == "42");

	// The old report leaves out a column that is NULL in every row it sent, so
	// a name it did not return may be just that: a column of NULLs.
	Script sparse;
	sparse.response = with_rows.response;
	auto sparse_installed = InstallFake(sparse);
	auto all_null = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT ID, NOTE FROM T', fetch_size := 0, "
	                                     "columns := {'ID': 'BIGINT', 'NOTE': 'VARCHAR'})");
	CHECK(all_null->RowCount() == 1 && all_null->GetValue(1, 0).IsNull());

	// The JSON model lists every column, so there a name it lacks is misspelt.
	Script json;
	json.response = MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"ID\":null}</C></ROW></DS_COLS><DS_ROWS><ROW><J>"
	                                 "{\"ID\":42}</J></ROW></DS_ROWS></DATA_DS>");
	auto json_installed = InstallFake(json);
	auto misspelt = connection.Query("SELECT * FROM oracle_fusion_query('SELECT ID FROM T', fetch_size := 0, "
	                                 "columns := {'IDD': 'BIGINT'})");
	CHECK(misspelt->HasError());
	CHECK(misspelt->GetError().find("IDD") != std::string::npos);
	CHECK(misspelt->GetError().find("It returned: ID") != std::string::npos);
}

//! A type is a guess about the rest of the data, from a sample of the first
//! page or from a dictionary the data can contradict. Reading the odd value
//! that does not fit as NULL keeps the other million rows, and loses the fact
//! that anything was wrong; which of the two costs more is the caller's to say.
void TestCastErrorModeInQueryFunction() {
	Script script;
	// Twenty integers is the whole type sample, so the column infers as a
	// number; the value after it does not fit and is never seen by inference.
	std::string rows;
	for (int i = 0; i < 20; i++) {
		rows += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i + 1) + "&lt;/N&gt;&lt;/ROW&gt;";
	}
	rows += "&lt;ROW&gt;&lt;N&gt;not a number&lt;/N&gt;&lt;/ROW&gt;";
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + rows + "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto nullified = RunQuery(connection, "SELECT count(*) AS rows, count(N) AS present FROM "
	                                      "oracle_fusion_query('SELECT N FROM T', fetch_size := 0)");
	CHECK(nullified->GetValue(0, 0).GetValue<int64_t>() == 21);
	CHECK(nullified->GetValue(1, 0).GetValue<int64_t>() == 20);

	auto failed = connection.Query("SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 0, "
	                               "on_cast_error := 'error')");
	CHECK(failed->HasError());
	// The value is named: finding it otherwise costs another full scan.
	CHECK(failed->GetError().find("not a number") != std::string::npos);
	CHECK(failed->GetError().find("\"N\"") != std::string::npos);
	CHECK(failed->GetError().find("on_cast_error := 'null'") != std::string::npos);
}

//! A value after the type sample that the cast would round, strip of its
//! leading zeros or cut short is no value of that type: NULL, or the error.
void TestInferredTypesLoseNothing() {
	Script script;
	std::string rows;
	for (int i = 0; i < 20; i++) {
		rows += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i + 1) + "&lt;/N&gt;&lt;M&gt;1.5&lt;/M&gt;&lt;/ROW&gt;";
	}
	rows += "&lt;ROW&gt;&lt;N&gt;1.75&lt;/N&gt;&lt;M&gt;1.239&lt;/M&gt;&lt;/ROW&gt;";
	rows += "&lt;ROW&gt;&lt;N&gt;00012&lt;/N&gt;&lt;M&gt;2&lt;/M&gt;&lt;/ROW&gt;";
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + rows + "&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto counted = RunQuery(connection, "SELECT count(*), count(N), count(M) FROM "
	                                    "oracle_fusion_query('SELECT N, M FROM T', fetch_size := 0)");
	CHECK(counted->GetValue(0, 0).GetValue<int64_t>() == 22);
	CHECK(counted->GetValue(1, 0).GetValue<int64_t>() == 20);
	// A finer fraction is rounded rather than lost whole, unless errors are asked for.
	CHECK(counted->GetValue(2, 0).GetValue<int64_t>() == 22);
	auto failed = connection.Query("SELECT * FROM oracle_fusion_query('SELECT N, M FROM T', fetch_size := 0, "
	                               "on_cast_error := 'error')");
	CHECK(failed->HasError() && failed->GetError().find("1.75") != std::string::npos);
	std::string only_m;
	for (int i = 0; i < 20; i++) {
		only_m += "&lt;ROW&gt;&lt;M&gt;1.5&lt;/M&gt;&lt;/ROW&gt;";
	}
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + only_m + "&lt;ROW&gt;&lt;M&gt;1.239&lt;/M&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto finer = connection.Query("SELECT * FROM oracle_fusion_query('SELECT M FROM T', fetch_size := 0, "
	                              "on_cast_error := 'error')");
	CHECK(finer->HasError() && finer->GetError().find("1.239") != std::string::npos);

	// The form decides, the cast the range: a ten-digit INTEGER and a
	// nineteen-digit BIGINT are theirs; 1.500 is 1.5; 00012 is no number.
	std::string wide;
	for (int i = 0; i < 20; i++) {
		wide += "&lt;ROW&gt;&lt;I&gt;" + std::to_string(i + 1) + "&lt;/I&gt;&lt;L&gt;1234567890" +
		        std::to_string(i + 10) + "&lt;/L&gt;&lt;D&gt;1.5&lt;/D&gt;&lt;/ROW&gt;";
	}
	wide += "&lt;ROW&gt;&lt;I&gt;1500000000&lt;/I&gt;&lt;L&gt;9000000000000000000&lt;/L&gt;&lt;D&gt;1.500&lt;/D&gt;&lt;/ROW&gt;";
	wide += "&lt;ROW&gt;&lt;I&gt;1&lt;/I&gt;&lt;L&gt;1&lt;/L&gt;&lt;D&gt;00012&lt;/D&gt;&lt;/ROW&gt;";
	// A rate of 39 digits: past what inference reads as a number, rounded all the same.
	wide += "&lt;ROW&gt;&lt;I&gt;1&lt;/I&gt;&lt;L&gt;1&lt;/L&gt;&lt;D&gt;1.38309999990976655600588682988617594322&lt;/D&gt;&lt;/ROW&gt;";
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + wide + "&lt;/ROWSET&gt;"));
	auto kept = RunQuery(connection, "SELECT count(I), count(L), count(D), max(I), max(L) FROM "
	                                 "oracle_fusion_query('SELECT I, L, D FROM T', fetch_size := 0)");
	CHECK(kept->GetValue(0, 0).GetValue<int64_t>() == 23);
	CHECK(kept->GetValue(1, 0).GetValue<int64_t>() == 23);
	CHECK(kept->GetValue(2, 0).GetValue<int64_t>() == 22);
	CHECK(kept->GetValue(3, 0).ToString() == "1500000000");
	CHECK(kept->GetValue(4, 0).ToString() == "9000000000000000000");
	auto exact = connection.Query("SELECT count(*) FROM oracle_fusion_query('SELECT I, L, D FROM T', fetch_size := 0, "
	                              "on_cast_error := 'error') WHERE D = 1.5");
	CHECK(exact->HasError() && exact->GetError().find("00012") != std::string::npos);

	// Zeros that end a fraction are no precision: past 38 digits all the same.
	std::string zeros;
	for (int i = 0; i < 20; i++) {
		zeros += "&lt;ROW&gt;&lt;D&gt;1.5&lt;/D&gt;&lt;/ROW&gt;";
	}
	zeros += "&lt;ROW&gt;&lt;D&gt;0.5" + std::string(38, '0') + "&lt;/D&gt;&lt;/ROW&gt;";
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + zeros + "&lt;/ROWSET&gt;"));
	auto padded = RunQuery(connection, "SELECT count(D) FROM oracle_fusion_query('SELECT D FROM T', fetch_size := 0, "
	                                   "on_cast_error := 'error')");
	CHECK(padded->GetValue(0, 0).GetValue<int64_t>() == 21);
}

//! dbms_xmlgen leaves out a column NULL in every row of a page: one that turns
//! up on a later page has no place in the schema, and is an error, not lost.
void TestColumnFirstSeenOnALaterPageIsAnError() {
	struct Pages : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("OFFSET 1 ") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;A&gt;99&lt;/A&gt;&lt;B&gt;2&lt;/B&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;B&gt;1&lt;/B&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<Pages>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT A, B FROM DEMO ORDER BY B', fetch_size := 1)");
	CHECK(result->HasError() && result->GetError().find("first appeared after the first page") != std::string::npos);
}

//! A prepared statement runs its first page again; a column that page shows
//! and the bind's did not is the same error, paged or not.
void TestPreparedRunWithANewColumnIsAnError() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;A&gt;1&lt;/A&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "PREPARE p AS SELECT * FROM oracle_fusion_query('SELECT A, B FROM T', fetch_size := 0)");
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;A&gt;1&lt;/A&gt;&lt;B&gt;2&lt;/B&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto result = connection.Query("EXECUTE p");
	CHECK(result->HasError() && result->GetError().find("first appeared after the first page") != std::string::npos);
}

//! The table listing pages by name: a page cut short is continued from its
//! last whole row, as before, not refused like an unpaged answer.
void TestCutListingPageIsContinued() {
	ResetCache();
	struct Listing : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;2&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			const auto row = [](const char *name) {
				return std::string(" &lt;ROW&gt;\n  &lt;TABLE_NAME&gt;") + name +
				       "&lt;/TABLE_NAME&gt;\n  &lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;\n &lt;/ROW&gt;\n";
			};
			if (sql.find("NLSSORT('B_TABLE'") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			if (sql.find("NLSSORT('A_TABLE'") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;\n" + row("B_TABLE") + "&lt;/ROWSET&gt;\n"));
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;\n" + row("A_TABLE") + " &lt;ROW&gt;\n  &lt;TABLE_NAME&gt;B_TA"));
		}
	};
	auto transport = std::make_shared<Listing>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto tables = RunQuery(connection, "SELECT count(*) FROM oracle_fusion_tables()");
	CHECK(tables->GetValue(0, 0).GetValue<int64_t>() == 2);
}

//! The JSON model names every column: a prepared run whose statement now
//! returns other columns is an error, not the old ones read as NULL.
void TestPreparedJsonRunWithOtherColumnsIsAnError() {
	const auto json = [](const std::string &name) {
		return MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"" + name + "\":null}</C></ROW></DS_COLS><DS_ROWS><ROW><J>{\"" +
		                        name + "\":5}</J></ROW></DS_ROWS></DATA_DS>");
	};
	Script script;
	script.response = json("A");
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "PREPARE p AS SELECT * FROM oracle_fusion_query('SELECT * FROM V', fetch_size := 0)");
	CHECK(RunQuery(connection, "EXECUTE p")->GetValue(0, 0).ToString() == "5");
	script.response = json("B");
	auto result = connection.Query("EXECUTE p");
	CHECK(result->HasError() && result->GetError().find("prepare it again") != std::string::npos);
}

//! An unpaged metadata answer cut short is not the answer: half a composite key
//! seeks past rows that share its first part.
void TestCutMetadataAnswerIsAnError() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(
	    "&lt;ROWSET&gt;\n &lt;ROW&gt;\n  &lt;COLUMN_NAME&gt;JE_HEADER_ID&lt;/COLUMN_NAME&gt;\n &lt;/ROW&gt;\n"
	    " &lt;ROW&gt;\n  &lt;COLUMN_NAME&gt;JE_LI"));
	FakeTransport transport(script, FusionConfig());
	bool refused = false;
	try {
		ofquack::FetchPrimaryKey(transport, RequestContext(), ofquack::metadata::DICTIONARY_SCHEMA, "GL_JE_LINES");
	} catch (const ofquack::FusionError &) {
		refused = true;
	}
	CHECK(refused);
}

//! The same choice has to reach the attached catalog, where the type comes from
//! the dictionary rather than a sample. A setting that silently does not apply
//! to half the extension is worse than no setting.
void TestCastErrorModeInAttachedCatalog() {
	ResetCache();
	struct MismatchTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (sql.find("FND_COLUMNS") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;N"
				    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;NUMBER&lt;/TYPE_NAME&gt;&lt;DECIMAL_DIGITS&gt;18"
				    "&lt;/DECIMAL_DIGITS&gt;&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (sql.find("FND_VIEWS") != std::string::npos) {
				// The listing seeks, so a page asking for names after the last
				// one has to come back empty or the fetcher refuses a listing
				// that never advances.
				if (sql.find("NLSSORT(t.table_name, 'NLS_SORT=BINARY') >") != std::string::npos) {
					return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
				}
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE"
				    "&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			// The dictionary says NUMBER(18,0); the data disagrees.
			return MakeSoapResponse(
			    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;not a number&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<MismatchTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS f (TYPE oracle_fusion, FETCH_SIZE 0)");
	auto nullified = RunQuery(connection, "SELECT N FROM f.main.T");
	CHECK(nullified->RowCount() == 1);
	CHECK(nullified->GetValue(0, 0).IsNull());

	RunQuery(connection, "DETACH f");
	RunQuery(connection, "ATTACH 'fusion' AS g (TYPE oracle_fusion, FETCH_SIZE 0, ON_CAST_ERROR 'error')");
	auto failed = connection.Query("SELECT N FROM g.main.T");
	CHECK(failed->HasError());
	CHECK(failed->GetError().find("not a number") != std::string::npos);
	CHECK(failed->GetError().find("\"N\"") != std::string::npos);
}

//! SCHEMA was accepted by CREATE SECRET and read by nothing: the owner the
//! dictionary queries filter on was a compile-time constant, so a deployment
//! that did not use FUSION had no way to say so and got an empty catalogue.
void TestSecretSchemaReachesTheDictionaryQueries() {
	ResetCache();
	Script script;
	struct RecordingTransport : FusionTransport {
		Script &script;
		explicit RecordingTransport(Script &script_p) : script(script_p) {
		}
		std::string Execute(const std::string &sql, const RequestContext &) override {
			script.executed_sql.push_back(sql);
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;SOME_V&lt;/TABLE_NAME&gt;"
			    "&lt;TABLE_TYPE&gt;VIEW&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	ScopedTransportFactory installed(
	    [&script](const FusionConfig &) { return std::make_shared<RecordingTransport>(script); });

	DuckDB db(nullptr);
	Connection connection(db);
	RunQuery(connection, "CREATE OR REPLACE SECRET fusion (TYPE oracle_fusion, ENDPOINT 'https://fusion.example.com', "
	                     "REPORT_PATH '/Custom/RP_ARB.xdo', USERNAME 'u', PASSWORD 'p', SCHEMA 'custom_owner')");
	RunQuery(connection, "SELECT * FROM oracle_fusion_columns('SOME_V')");

	bool asked_custom_owner = false;
	bool asked_fusion = false;
	for (const auto &sql : script.executed_sql) {
		asked_custom_owner = asked_custom_owner || sql.find("owner = 'CUSTOM_OWNER'") != std::string::npos;
		asked_fusion = asked_fusion || sql.find("owner = 'FUSION'") != std::string::npos;
	}
	CHECK(asked_custom_owner);
	CHECK(!asked_fusion);
}

//! Unknown completeness is not complete. The status must also distinguish
//! rows on disk from fresh rows and report how many tables have descriptions.
void TestCacheStatusDoesNotCallUnknownComplete() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto status = RunQuery(
	    connection, "SELECT complete, fresh_tables, fresh_columns, described_tables FROM fusion_scanner_cache_status()");
	CHECK(status->GetValue(0, 0).IsNull());
	CHECK(status->GetValue(1, 0).GetValue<int64_t>() == 0);
	CHECK(status->GetValue(2, 0).GetValue<int64_t>() == 0);
	CHECK(status->GetValue(3, 0).GetValue<int64_t>() == 0);
}

//! Columns of a table come from FND_COLUMNS by TABLE_ID; columns of a view are
//! not there at all and come from ALL_TAB_COLUMNS.
void TestColumnsOfTableAndView() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto table_columns =
	    RunQuery(connection, "SELECT column_name, oracle_type, duckdb_type FROM oracle_fusion_columns('GL_JE_HEADERS')");
	CHECK(table_columns->RowCount() == 2);
	CHECK(table_columns->GetValue(0, 0).ToString() == "JE_HEADER_ID");
	// NUMBER(18,0) from the dictionary maps to BIGINT. Note the source aliases
	// are shifted: DECIMAL_DIGITS carried the precision.
	CHECK(table_columns->GetValue(2, 0).ToString() == "BIGINT");
	CHECK(table_columns->GetValue(2, 1).ToString() == "VARCHAR");

	bool asked_fnd_columns = false;
	for (const auto &sql : script.executed_sql) {
		asked_fnd_columns = asked_fnd_columns || sql.find("FND_COLUMNS") != std::string::npos;
	}
	CHECK(asked_fnd_columns);

	auto view_columns = RunQuery(connection, "SELECT column_name FROM oracle_fusion_columns('GL_BALANCES_V')");
	CHECK(view_columns->RowCount() == 1);
	CHECK(view_columns->GetValue(0, 0).ToString() == "PERIOD_NAME");

	bool asked_all_tab_columns = false;
	for (const auto &sql : script.executed_sql) {
		asked_all_tab_columns = asked_all_tab_columns || sql.find("all_tab_columns") != std::string::npos;
	}
	CHECK(asked_all_tab_columns);
}

//! A complete short metadata page proves that there is no next page. It must
//! not pay for an empty probe (and then repeat that probe after ResetSession).
void TestMetadataShortPageEndsImmediately() {
	struct ShortPageTransport : FusionTransport {
		int requests = 0;
		int resets = 0;

		std::string Execute(const std::string &, const RequestContext &) override {
			requests++;
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;"
			    "&lt;COLUMN_NAME&gt;C1&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;"
			    "&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}

		void ResetSession() override {
			resets++;
		}
	};
	ShortPageTransport transport;
	ofquack::TableInfo table;
	table.name = "T";
	table.type = "TABLE";
	table.table_id = "1";

	const auto columns = ofquack::FetchColumnsOfTables(transport, RequestContext::None(), ofquack::metadata::DICTIONARY_SCHEMA, {table});
	CHECK(columns.size() == 1);
	CHECK(transport.requests == 1);
	CHECK(transport.resets == 0);
}

//! The SQL limit and the full-page threshold must be the same constant. If one
//! followed the table-list default while the other stayed at the column limit,
//! this would either stop after the first full page or ask for 2,000 wide rows.
void TestMetadataColumnPageSizeControlsQueryAndCompletion() {
	struct FullPageTransport : FusionTransport {
		int requests = 0;
		int resets = 0;
		bool used_column_page_size = false;

		std::string Execute(const std::string &sql, const RequestContext &) override {
			requests++;
			used_column_page_size =
			    used_column_page_size ||
			    sql.find("FETCH NEXT " + std::to_string(ofquack::metadata::COLUMN_PAGE_SIZE) + " ROWS ONLY") !=
			        std::string::npos;
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			std::string rows = "&lt;ROWSET&gt;";
			for (size_t i = 0; i < ofquack::metadata::COLUMN_PAGE_SIZE; i++) {
				rows += "&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;C" +
				        std::to_string(i) +
				        "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;&lt;ORDINAL_POSITION&gt;" +
				        std::to_string(i + 1) + "&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML(rows + "&lt;/ROWSET&gt;"));
		}

		void ResetSession() override {
			resets++;
		}
	};
	FullPageTransport transport;
	ofquack::TableInfo table;
	table.name = "T";
	table.type = "TABLE";
	table.table_id = "1";

	const auto columns = ofquack::FetchColumnsOfTables(transport, RequestContext::None(), ofquack::metadata::DICTIONARY_SCHEMA, {table});
	CHECK(columns.size() == ofquack::metadata::COLUMN_PAGE_SIZE);
	CHECK(transport.requests == 2);
	CHECK(transport.resets == 0);
	CHECK(transport.used_column_page_size);
}

//! A short page is not the end when ParseRows saw that BI Publisher cut the
//! XML. Continue from the one complete row that did arrive.
void TestMetadataTruncatedShortPageContinues() {
	struct TruncatedPageTransport : FusionTransport {
		int requests = 0;

		std::string Execute(const std::string &sql, const RequestContext &) override {
			requests++;
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;"
				    "&lt;COLUMN_NAME&gt;C2&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;"
				    "&lt;ORDINAL_POSITION&gt;2&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;"
			    "&lt;COLUMN_NAME&gt;C1&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;"
			    "&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;cut"));
		}
	};
	TruncatedPageTransport transport;
	ofquack::TableInfo table;
	table.name = "T";
	table.type = "TABLE";
	table.table_id = "1";

	const auto columns = ofquack::FetchColumnsOfTables(transport, RequestContext::None(), ofquack::metadata::DICTIONARY_SCHEMA, {table});
	CHECK(columns.size() == 2);
	CHECK(columns[0].name == "C1");
	CHECK(columns[1].name == "C2");
	CHECK(transport.requests == 2);
}

//! Fusion declares its amount columns as a bare NUMBER, with neither precision
//! nor scale. DECIMAL needs a scale and the only one on offer was zero, so
//! GL_JE_LINES.ENTERED_DR -- and every amount beside it -- was read as a whole
//! number: Oracle writes 0.84 as ".84", and DECIMAL(38,0) rounded it to 1.
void TestUnconstrainedNumberIsDouble() {
	ResetCache();
	struct AmountsTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			if (sql.find("FND_COLUMNS") != std::string::npos) {
				// No DECIMAL_DIGITS and no NUM_PREC_RADIX: nothing was declared.
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;"
				    "&lt;ROW&gt;&lt;TABLE_NAME&gt;AMOUNTS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;ENTERED_DR"
				    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;NUMBER&lt;/TYPE_NAME&gt;"
				    "&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;"
				    "&lt;ROW&gt;&lt;TABLE_NAME&gt;AMOUNTS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;LINE_ID"
				    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;NUMBER&lt;/TYPE_NAME&gt;&lt;DECIMAL_DIGITS&gt;18"
				    "&lt;/DECIMAL_DIGITS&gt;&lt;ORDINAL_POSITION&gt;2&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;"
				    "&lt;/ROWSET&gt;"));
			}
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;AMOUNTS&lt;/TABLE_NAME&gt;"
			    "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<AmountsTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto columns =
	    RunQuery(connection, "SELECT column_name, duckdb_type FROM oracle_fusion_columns('AMOUNTS') ORDER BY 1");
	CHECK(columns->RowCount() == 2);
	CHECK(columns->GetValue(0, 0).ToString() == "ENTERED_DR");
	CHECK(columns->GetValue(1, 0).ToString() == "DOUBLE");
	// A declared precision still means an exact type, and an identifier that
	// fits BIGINT must not become a float.
	CHECK(columns->GetValue(0, 1).ToString() == "LINE_ID");
	CHECK(columns->GetValue(1, 1).ToString() == "BIGINT");

	// The choice is the caller's, and it reaches both the metadata function and
	// the catalog that builds a table's schema from the same mapping.
	auto as_decimal = RunQuery(connection, "SELECT duckdb_type, lossy FROM oracle_fusion_columns('AMOUNTS', "
	                                       "number_mode := 'decimal') ORDER BY column_name");
	CHECK(as_decimal->GetValue(0, 0).ToString() == "DECIMAL(38,6)");
	CHECK(as_decimal->GetValue(1, 0).GetValue<bool>());
	// A declared precision is a fact rather than a choice, so nothing is lost.
	CHECK(as_decimal->GetValue(0, 1).ToString() == "BIGINT");
	CHECK(!as_decimal->GetValue(1, 1).GetValue<bool>());

	auto as_text = RunQuery(connection, "SELECT duckdb_type, lossy FROM oracle_fusion_columns('AMOUNTS', "
	                                    "number_mode := 'text') ORDER BY column_name");
	CHECK(as_text->GetValue(0, 0).ToString() == "VARCHAR");
	CHECK(!as_text->GetValue(1, 0).GetValue<bool>());

	RunQuery(connection, "ATTACH 'fusion' AS f (TYPE oracle_fusion, NUMBER_MODE 'decimal')");
	auto attached = RunQuery(connection, "SELECT data_type FROM duckdb_columns() WHERE table_name = 'AMOUNTS' "
	                                     "AND column_name = 'ENTERED_DR'");
	CHECK(attached->RowCount() == 1);
	CHECK(attached->GetValue(0, 0).ToString() == "DECIMAL(38,6)");

	// A NUMBER past DECIMAL(38,6) reads as NULL here, so Oracle's COUNT of it would differ.
	const auto explained = [&](const std::string &query) {
		auto plan = RunQuery(connection, "EXPLAIN " + query);
		std::string text;
		for (idx_t row = 0; row < plan->RowCount(); row++) {
			text += plan->GetValue(1, row).ToString();
		}
		return text;
	};
	CHECK(explained("SELECT count(ENTERED_DR) FROM f.main.AMOUNTS").find("COUNT(") == std::string::npos);
	CHECK(explained("SELECT count(LINE_ID) FROM f.main.AMOUNTS").find("COUNT(\"LINE_ID\")") != std::string::npos);

	auto rejected = connection.Query("SELECT * FROM oracle_fusion_columns('AMOUNTS', number_mode := 'float')");
	CHECK(rejected->HasError());
	CHECK(rejected->GetError().find("number_mode must be") != std::string::npos);
}

void TestUnknownTableIsReported() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_columns('NO_SUCH_TABLE')");

	CHECK(result->HasError());
	CHECK(result->GetError().find("NO_SUCH_TABLE") != std::string::npos);
}

void TestCacheStatusReportsMode() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");

	auto status = RunQuery(connection, "SELECT mode, cached_tables FROM fusion_scanner_cache_status()");
	CHECK(status->RowCount() == 1);
	// ResetForTesting("") opens the cache in memory.
	CHECK(status->GetValue(0, 0).ToString() == "memory");
	CHECK(status->GetValue(1, 0).GetValue<int64_t>() == 2);
}

//! Population locks live only while callers may still acquire or hold them.
//! Keeping one strong owner in the map retained a mutex and its 29k possible
//! resource keys until process exit after a full dictionary warm.
void TestPopulationMutexIsReleasedAfterItsUsers() {
	auto &cache = duckdb::MetadataCache::Get();
	std::weak_ptr<std::mutex> observer;
	{
		auto first = cache.PopulationMutex("test:population-lifetime");
		observer = first;
		auto second = cache.PopulationMutex("test:population-lifetime");
		CHECK(first == second);
		first.reset();
		auto while_still_owned = cache.PopulationMutex("test:population-lifetime");
		CHECK(second == while_still_owned);
	}
	CHECK(observer.expired());

	auto next_generation = cache.PopulationMutex("test:population-lifetime");
	CHECK(next_generation != nullptr);
}

//! Two instances must not share cached metadata: a table that exists on
//! development need not exist on production.
void TestCacheIsKeyedByEndpoint() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	const auto after_first = script.executed_sql.size();

	// Same report, different host.
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables(endpoint := 'https://other.example.com/x?WSDL', "
	                     "username := 'bob', password := 'bobs')");
	CHECK(script.executed_sql.size() > after_first);
}

//! What a secret holds goes to its own host only, and never unencrypted.
void TestCredentialsStayWithTheirHost() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "CREATE SECRET tok (TYPE oracle_fusion, ENDPOINT 'https://fusion.example.com', REPORT_PATH "
	                     "'/r.xdo', TOKEN 'stored-token')");
	RunQuery(connection, "CREATE SECRET sso (TYPE oracle_fusion, PROVIDER browser, ENDPOINT 'https://fusion.example.com', "
	                     "REPORT_PATH '/r.xdo', SSO_LOGIN_URL 'https://fusion.example.com')");
	RunQuery(connection, "CREATE SECRET oa (TYPE oracle_fusion, PROVIDER oauth, ENDPOINT 'https://fusion.example.com', "
	                     "REPORT_PATH '/r.xdo', TOKEN_ENDPOINT 'https://idcs.example.com/t', CLIENT_ID 'a')");
	const auto ask = [&](const std::string &options) {
		script.configs.clear();
		auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', " + options + ")");
		return result->HasError() ? result->GetError() : std::string();
	};
	for (const auto *secret : {"fusion", "tok", "sso", "oa"}) {
		const auto named = std::string("secret := '") + secret + "', ";
		CHECK(ask(named + "endpoint := 'https://evil.example.com'").find("not sent to evil.example.com") != std::string::npos);
		CHECK(script.configs.empty());
		// Half of what it takes is the secret's other half sent along.
		CHECK(!ask(named + "endpoint := 'https://evil.example.com', username := 'x'").empty() && script.configs.empty());
	}
	CHECK(ask("secret := 'tok', endpoint := 'https://other.example.com', username := 'bob', password := 'bobs'").empty());
	CHECK(script.configs.back().username == "bob" && script.configs.back().password == "bobs" &&
	      script.configs.back().auth == ofquack::AuthMode::BASIC && script.configs.back().token.empty());
	// The same host spelt another way is the same host.
	CHECK(ask("secret := 'fusion', endpoint := 'FUSION.example.com:443'").empty());
	const std::string own = "username := 'bob', password := 'bobs', report_path := '/r.xdo'";
	RunQuery(connection, "CREATE SECRET bare (TYPE oracle_fusion, REPORT_PATH '/r.xdo')");
	const auto clear = ask("secret := 'bare', endpoint := 'http://u:hidden@fusion.example.com', " + own);
	CHECK(clear.find("is not https") != std::string::npos && clear.find("hidden") == std::string::npos);
	CHECK(script.configs.empty());
	CHECK(ask("secret := 'bare', endpoint := 'http://127.0.0.1:9', " + own).empty());
}

//! Querying the base HR table returns rows the caller may not be entitled to
//! see; the secured view applies Fusion's row-level security.
void TestSecuredViewsRewriteIsApplied() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM PER_ALL_PEOPLE_F', "
	                     "secured_views := true, fetch_size := 0)");

	CHECK(script.executed_sql.size() == 1);
	CHECK(script.executed_sql[0].find("PER_PERSON_SECURED_LIST_V") != std::string::npos);
	CHECK(script.executed_sql[0].find("FROM PER_PERSON_SECURED_LIST_V PER_ALL_PEOPLE_F") != std::string::npos);
}

void TestSecuredViewsIsOffByDefault() {
	Script script;
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT N FROM PER_ALL_PEOPLE_F', fetch_size := 0)");

	CHECK(script.executed_sql[0].find("PER_ALL_PEOPLE_F") != std::string::npos);
}

// ---------------------------------------------------------------------------
// ATTACH
// ---------------------------------------------------------------------------

//! Serves the dictionary and then rows for GL_JE_HEADERS, recording the
//! statements so a test can assert what was actually sent.
class CatalogTransport : public FusionTransport {
public:
	explicit CatalogTransport(Script &script_p) : script(script_p) {
	}

	std::string Execute(const std::string &sql, const RequestContext &context) override {
		script.executed_sql.push_back(sql);
		script.subjects.push_back(context.principal);
		if (AsksForALaterPage(sql)) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}

		if (sql.find("COUNT(DISTINCT") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		if (sql.find("FND_VIEWS") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;"
			    "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;101&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
			    "&lt;/ROWSET&gt;"));
		}
		if (sql.find("FND_COLUMNS") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;JE_HEADER_ID"
			    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;NUMBER&lt;/TYPE_NAME&gt;&lt;DECIMAL_DIGITS&gt;9"
			    "&lt;/DECIMAL_DIGITS&gt;&lt;NUM_PREC_RADIX&gt;0&lt;/NUM_PREC_RADIX&gt;&lt;ORDINAL_POSITION&gt;1"
			    "&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;"
			    "&lt;ROW&gt;&lt;TABLE_NAME&gt;GL_JE_HEADERS&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;NAME"
			    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;&lt;ORDINAL_POSITION&gt;2"
			    "&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;"
			    "&lt;/ROWSET&gt;"));
		}
		if (sql.find("all_indexes") != std::string::npos) {
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
		if (sql.find("\"JE_HEADER_ID\" > 2") != std::string::npos) {
			// A seek past the last row there is: the page after the data.
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
		if (sql.find("all_constraints") != std::string::npos) {
			// The primary key, which is what a paged scan seeks by.
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;COLUMN_NAME&gt;JE_HEADER_ID&lt;/COLUMN_NAME&gt;"
			    "&lt;KEY_SEQ&gt;1&lt;/KEY_SEQ&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		// A scan of the table itself.
		if (!script.response.empty()) {
			return script.response;
		}
		return MakeSoapResponse(MakeReportXML(
		    "&lt;ROWSET&gt;"
		    "&lt;ROW&gt;&lt;JE_HEADER_ID&gt;1&lt;/JE_HEADER_ID&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;/ROW&gt;"
		    "&lt;ROW&gt;&lt;JE_HEADER_ID&gt;2&lt;/JE_HEADER_ID&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;/ROW&gt;"
		    "&lt;/ROWSET&gt;"));
	}

private:
	Script &script;
};

ScopedTransportFactory InstallCatalog(Script &script) {
	return ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<CatalogTransport>(script); });
}

void Attach(Connection &connection) {
	auto result = connection.Query("ATTACH 'fusion' AS fus (TYPE oracle_fusion)");
	if (result->HasError()) {
		std::cerr << "ATTACH failed: " << result->GetError() << std::endl;
		std::abort();
	}
}

//! ATTACH must be free. The schema is fixed and the secret is already known, so
//! there is nothing to ask Fusion -- and a multi-second ATTACH would be felt on
//! every session start.
//! ATTACH takes the query function's options. They have to be taken away
//! again before DuckDB's own storage layer sees them: it opens a local
//! StorageManager for the catalog and refuses any option it does not know,
//! which is how FETCH_SIZE was "Unrecognized option for attach".
void TestAttachOptionsReachTheScan() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS fus (TYPE oracle_fusion, FETCH_SIZE 2000)");
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	bool paged_as_asked = false;
	for (const auto &sql : script.executed_sql) {
		if (sql.find("FROM \"GL_JE_HEADERS\"") != std::string::npos &&
		    sql.find("FETCH FIRST 2000 ROWS ONLY") != std::string::npos) {
			paged_as_asked = true;
		}
	}
	CHECK(paged_as_asked);
}

//! Equal pages are what a column of few values looks like. Only a report that
//! has rows past any end ignores the OFFSET.
void TestEqualPagesAreNotARepeatedPage() {
	struct EqualTransport : FusionTransport {
		std::vector<std::string> rows;
		bool ignores_offset = false;
		int far_requests = 0;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			const auto at = sql.find(" OFFSET ");
			const bool far = sql.find(" OFFSET 1e15 ") != std::string::npos;
			const auto offset = at == std::string::npos ? 0ULL : far ? 1000000ULL : std::stoull(sql.substr(at + 8));
			far_requests += far ? 1 : 0;
			std::string body;
			for (auto i = ignores_offset ? 0ULL : offset; i < rows.size() && i < (ignores_offset ? 0ULL : offset) + 2; i++) {
				body += "&lt;ROW&gt;&lt;N&gt;" + rows[i] + "&lt;/N&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<EqualTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const std::string query = "SELECT * FROM oracle_fusion_query('SELECT n FROM t ORDER BY n', fetch_size := 2)";

	transport->rows = {"1", "1", "1", "2", "2"};
	CHECK(RunQuery(connection, query)->RowCount() == 5);
	CHECK(transport->far_requests == 0);
	// Whole pages equal, several times over: asked once.
	transport->rows.assign(9, "1");
	CHECK(RunQuery(connection, query)->RowCount() == 9);
	CHECK(transport->far_requests == 1);

	transport->ignores_offset = true;
	auto endless = connection.Query(query);
	CHECK(endless->HasError() && endless->GetError().find("same rows again") != std::string::npos);
}

//! The same in a view of an attached catalog, which has no key to seek by.
void TestAttachedViewMayRepeatRows() {
	ResetCache();
	struct ViewTransport : FusionTransport {
		bool ignores_offset = false;
		bool with_clob = false;
		bool tied = false;
		bool german = false;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			const auto rows = [](const std::string &body) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
			};
			const std::string row = "&lt;ROW&gt;&lt;N&gt;x&lt;/N&gt;&lt;/ROW&gt;";
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return rows("&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;");
			}
			if (sql.find("FND_VIEWS") != std::string::npos) {
				return rows(AsksForALaterPage(sql) ? ""
				                                   : "&lt;ROW&gt;&lt;TABLE_NAME&gt;V&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;"
				                                     "VIEW&lt;/TABLE_TYPE&gt;&lt;/ROW&gt;");
			}
			if (sql.find("all_tab_columns") != std::string::npos) {
				// The CLOB first, where COUNT(*) would otherwise pick it.
				return rows(std::string(with_clob ? "&lt;ROW&gt;&lt;TABLE_NAME&gt;V&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;D"
				                                    "&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;CLOB&lt;/TYPE_NAME&gt;&lt;/ROW&gt;"
				                                  : "") +
				            "&lt;ROW&gt;&lt;TABLE_NAME&gt;V&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;N&lt;/COLUMN_NAME&gt;"
				            "&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;&lt;/ROW&gt;");
			}
			if (sql.find("nls_session_parameters") != std::string::npos) {
				return rows("&lt;ROW&gt;&lt;PARAMETER&gt;NLS_SORT&lt;/PARAMETER&gt;&lt;VALUE&gt;" +
				            std::string(german ? "GERMAN" : "BINARY") + "&lt;/VALUE&gt;&lt;/ROW&gt;");
			}
			const auto at = sql.find(" OFFSET ");
			const bool far = sql.find(" OFFSET 1e15 ") != std::string::npos;
			const auto offset = at == std::string::npos ? 0ULL : far ? 1000000ULL : std::stoull(sql.substr(at + 8));
			if (with_clob) {
				std::string body;
				for (auto i = offset; i < 6 && i < offset + 2; i++) {
					body += "&lt;ROW&gt;&lt;N&gt;" + (tied ? std::string("x") : std::to_string(i)) + "&lt;/N&gt;" +
					        (sql.find("\"D\"") == std::string::npos ? std::string()
					                                                 : "&lt;D&gt;" + std::to_string(i) + "&lt;/D&gt;") +
					        "&lt;/ROW&gt;";
				}
				return rows(body);
			}
			return rows(ignores_offset || offset < 6 ? row + row : "");
		}
	};
	auto transport = std::make_shared<ViewTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS v (TYPE oracle_fusion, FETCH_SIZE 2)");
	CHECK(RunQuery(connection, "SELECT N FROM v.main.V")->RowCount() == 6);
	transport->ignores_offset = true;
	CHECK(connection.Query("SELECT N FROM v.main.V")->GetError().find("same rows again") != std::string::npos);

	// A CLOB is left out of the order: rows tied on the rest are refused, and
	// a read of nothing but the CLOB has no order at all.
	ResetCache();
	transport->ignores_offset = false;
	transport->with_clob = true;
	DuckDB clob_db(nullptr);
	Connection clob(clob_db);
	CreateSecret(clob);
	RunQuery(clob, "ATTACH 'fusion' AS v (TYPE oracle_fusion, FETCH_SIZE 2)");
	RunQuery(clob, "SET fusion_scanner_aggregate_pushdown = false");
	CHECK(RunQuery(clob, "SELECT count(*) FROM v.main.V")->GetValue(0, 0).GetValue<int64_t>() == 6);
	CHECK(RunQuery(clob, "SELECT D FROM v.main.V")->RowCount() == 6);
	// A page the scan's own filter empties is not the end.
	CHECK(RunQuery(clob, "SELECT count(*) FROM v.main.V WHERE N > '3'")->GetValue(0, 0).GetValue<int64_t>() ==
	      2);
	transport->tied = true;
	CHECK(clob.Query("SELECT N, D FROM v.main.V")->GetError().find("and D is not") != std::string::npos);
	CHECK(clob.Query("SELECT D FROM v.main.V")->GetError().find("and D is not") != std::string::npos);
	// Nor is a view paged by its columns where Oracle sorts text linguistically.
	duckdb::SkipSortCheckForTesting(false);
	transport->german = true;
	CHECK(clob.Query("SELECT N FROM v.main.V")->GetError().find("NLS_SORT=GERMAN") != std::string::npos);
	// Nor is text equality sent, even in one request.
	RunQuery(clob, "ATTACH 'fusion' AS one (TYPE oracle_fusion, FETCH_SIZE 0)");
	CHECK(clob.Query("SELECT N FROM one.main.V WHERE N = 'x'")->GetError().find("NLS_SORT=GERMAN") != std::string::npos);
	duckdb::SkipSortCheckForTesting(true);
}

void CreateBrowserSecret(Connection &connection, const char *name);

//! A declared schema may name some of the columns, in any order. The order pages
//! are cut by has to be over all the statement has, or ties among the rest move
//! rows from one page to another.
void TestDeclaredColumnsDoNotNarrowTheOrder() {
	struct OrderTransport : FusionTransport {
		std::vector<std::string> executed;
		bool status_is_clob = false;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			executed.push_back(sql);
			if (status_is_clob && sql.find("ORDER BY \"STATUS\"") != std::string::npos) {
				throw ofquack::QueryRejectedError("ORA-00932: inconsistent datatypes");
			}
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0ULL : std::stoull(sql.substr(at + 8));
			std::string body;
			for (auto i = offset + 1; i <= 4 && i <= offset + 2; i++) {
				body += "&lt;ROW&gt;&lt;STATUS&gt;x&lt;/STATUS&gt;&lt;ID&gt;" + std::to_string(i) + "&lt;/ID&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<OrderTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT STATUS, ID FROM T', fetch_size := 2, "
	                                   "columns := {'ID': 'INTEGER'})");
	CHECK(result->RowCount() == 4);
	for (size_t i = 1; i < transport->executed.size(); i++) {
		CHECK(transport->executed[i].find(" ORDER BY \"STATUS\", \"ID\" OFFSET ") != std::string::npos);
	}
	// Nor when a column Oracle will not order by has to be left out.
	transport->status_is_clob = true;
	transport->executed.clear();
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT STATUS, ID FROM T', fetch_size := 2, "
	                     "columns := {'ID': 'INTEGER'})");
	CHECK(transport->executed.back().find(" ORDER BY \"ID\" OFFSET ") != std::string::npos);
}

//! The old model leaves out a column that is NULL in every row, so the first
//! page can be narrower than the statement: ORDER BY 1 would be OPTIONAL_NOTE.
void TestAbsentColumnDoesNotShiftTheOrder() {
	struct NullFirstTransport : FusionTransport {
		size_t calls = 0;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0ULL : std::stoull(sql.substr(at + 8));
			// Unordered, each execution hands the rows back in another order.
			const bool ordered = sql.find("ORDER BY \"ID\"") != std::string::npos;
			const std::vector<int> ids = ordered || calls++ % 2 ? std::vector<int> {1, 2, 3, 4} : std::vector<int> {2, 1, 4, 3};
			std::string body;
			for (auto i = offset; i < ids.size() && i < offset + 2; i++) {
				body += "&lt;ROW&gt;&lt;ID&gt;" + std::to_string(ids[i]) + "&lt;/ID&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<NullFirstTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT count(DISTINCT ID), count(*) FROM oracle_fusion_query("
	                                   "'SELECT OPTIONAL_NOTE, ID FROM T', fetch_size := 2)");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 4);
	CHECK(result->GetValue(1, 0).GetValue<int64_t>() == 4);
}

//! A CLOB cannot be ordered by, and rows equal in everything else come back in
//! any order: a page boundary among them could lose one. That is refused.
void TestTieOnTheSortableColumnsIsRefused() {
	struct TieTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("ORDER BY") != std::string::npos && sql.find("\"TEXT\"", sql.find("ORDER BY")) != std::string::npos) {
				throw ofquack::QueryRejectedError("ORA-00932: inconsistent datatypes");
			}
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0.0 : std::stod(sql.substr(at + 8));
			std::string body;
			for (int i = static_cast<int>(std::min(offset, 4.0)); i < 4 && i < offset + 2; i++) {
				const auto text = sql.find("SAME") == std::string::npos ? static_cast<char>('a' + i) : 'a';
				body += "&lt;ROW&gt;&lt;STATUS&gt;x&lt;/STATUS&gt;" +
				        (sql.find("TEXT") == std::string::npos
				             ? std::string()
				             : "&lt;TEXT&gt;" + std::string(1, text) + "&lt;/TEXT&gt;") +
				        "&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<TieTransport>(); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT STATUS, TEXT FROM T', fetch_size := 2)");
	CHECK(result->HasError() && result->GetError().find("and TEXT is not") != std::string::npos);
	// Equal rows do not prove it: the one lost is not among those seen.
	auto same = connection.Query("SELECT * FROM oracle_fusion_query('SELECT STATUS, TEXT FROM SAME', fetch_size := 2)");
	CHECK(same->HasError() && same->GetError().find("and TEXT is not") != std::string::npos);
	// A collation of its own can tie what differs byte by byte.
	auto collated = connection.Query(
	    "SELECT * FROM oracle_fusion_query('SELECT STATUS COLLATE BINARY_CI S FROM T', fetch_size := 2)");
	CHECK(collated->HasError() && collated->GetError().find("COLLATE") != std::string::npos);
	// Rows equal in every column are interchangeable, and read as they are.
	CHECK(RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT STATUS FROM T', fetch_size := 2)")->RowCount() == 4);
}

//! The JSON model lists every column and names them as Oracle does, so its
//! order is by position: short, and nothing to decode.
void TestJsonModelOrdersByPosition() {
	struct JsonPages : FusionTransport {
		std::vector<std::string> executed;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			executed.push_back(sql);
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0ULL : std::stoull(sql.substr(at + 8));
			std::string rows;
			for (auto i = offset; i < 4 && i < offset + 2; i++) {
				rows += "<ROW><J>{\"RATE_x0020_NET\":" + std::to_string(i) + "}</J></ROW>";
			}
			return MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"RATE_x0020_NET\":null}</C></ROW></DS_COLS><DS_ROWS>" +
			                        rows + "</DS_ROWS></DATA_DS>");
		}
	};
	auto transport = std::make_shared<JsonPages>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT AMOUNT AS \"RATE_x0020_NET\" FROM T', "
	                                   "fetch_size := 2)");
	CHECK(result->RowCount() == 4);
	CHECK(transport->executed.back().find(") ORDER BY 1 OFFSET ") != std::string::npos);
}

//! Names can make the statement longer than the old report accepts. Positions
//! do as well once Oracle confirms no column was left out of the first page.
void TestWideStatementIsOrderedByPosition() {
	struct WideTransport : FusionTransport {
		std::vector<std::string> executed;
		bool column_left_out = false;
		bool clob = false;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			executed.push_back(sql);
			if (sql.size() > ofquack::XMLGEN_MAX_SQL_BYTES) {
				throw ofquack::QueryRejectedError("too long");
			}
			if (clob && sql.find(" ORDER BY 1, 2") != std::string::npos) {
				throw ofquack::QueryRejectedError("ORA-00932: inconsistent datatypes");
			}
			if (!column_left_out && sql.find("ORDER BY 301") != std::string::npos) {
				throw ofquack::QueryRejectedError("ORA-01785: ORDER BY item must be the number of a SELECT-list expression");
			}
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0ULL : std::stoull(sql.substr(at + 8));
			std::string body;
			for (auto i = offset; i < 3 && i < offset + 2; i++) {
				body += "&lt;ROW&gt;";
				for (int c = 0; c < 300; c++) {
					const auto name = "C" + std::to_string(c) + std::string(110, 'X');
					body += "&lt;" + name + "&gt;" + std::to_string(i) + "&lt;/" + name + "&gt;";
				}
				body += "&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<WideTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT count(*) FROM oracle_fusion_query('SELECT * FROM W', fetch_size := 2)");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 3);
	CHECK(transport->executed.back().find(" ORDER BY 1, 2, 3,") != std::string::npos);
	// A column NULL on the whole first page makes positions wrong; names stay.
	transport->column_left_out = true;
	auto refused = connection.Query("SELECT count(*) FROM oracle_fusion_query('SELECT * FROM W', fetch_size := 2)");
	CHECK(refused->HasError());
	// Nor can a column Oracle will not order by be left out by name.
	transport->column_left_out = false;
	transport->clob = true;
	auto clob = connection.Query("SELECT count(*) FROM oracle_fusion_query('SELECT * FROM W', fetch_size := 2)");
	CHECK(clob->HasError() && clob->GetError().find("too many columns") != std::string::npos);
}

//! A prepared statement runs long after it was bound: its rows, and whose they
//! are, are those of when it runs.
void TestPreparedStatementReadsAgain() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;V&gt;x&lt;/V&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "PREPARE s AS SELECT * FROM oracle_fusion_query('SELECT V FROM T', fetch_size := 0)");
	script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;V&gt;y&lt;/V&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	CHECK(RunQuery(connection, "EXECUTE s")->GetValue(0, 0).ToString() == "y");
	// Not asked twice when bound and run together.
	const auto sent = script.executed_sql.size();
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT V FROM T', fetch_size := 0)");
	CHECK(script.executed_sql.size() == sent + 1);
}

//! An order the scan chose is only a total one when Oracle sorts text byte by
//! byte. It is asked once, and anything else refused.
void TestLinguisticSortIsRefused() {
	struct NlsTransport : FusionTransport {
		std::string sort = "GERMAN";
		int asked = 0;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("nls_session_parameters") != std::string::npos) {
				asked++;
				if (sort.empty()) {
					return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
				}
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;PARAMETER&gt;NLS_SORT&lt;/PARAMETER&gt;&lt;VALUE&gt;" + sort +
				    "&lt;/VALUE&gt;&lt;/ROW&gt;&lt;ROW&gt;&lt;PARAMETER&gt;NLS_COMP&lt;/PARAMETER&gt;&lt;VALUE&gt;BINARY&lt;/VALUE&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			const auto at = sql.find(" OFFSET ");
			const auto offset = at == std::string::npos ? 0.0 : std::stod(sql.substr(at + 8));
			std::string body;
			for (int i = static_cast<int>(std::min(offset, 3.0)); i < 3 && i < offset + 2; i++) {
				body += "&lt;ROW&gt;&lt;N&gt;" + std::to_string(i) + "&lt;/N&gt;&lt;/ROW&gt;";
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
		}
	};
	duckdb::SkipSortCheckForTesting(false);
	auto transport = std::make_shared<NlsTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const auto query = "SELECT * FROM oracle_fusion_query('SELECT N FROM T', fetch_size := 2)";
	auto refused = connection.Query(query);
	CHECK(refused->HasError() && refused->GetError().find("NLS_SORT=GERMAN") != std::string::npos);
	// No answer at all (no rows to read) is not taken for BINARY.
	transport->sort.clear();
	auto unconfirmed = connection.Query(query);
	CHECK(unconfirmed->HasError() && unconfirmed->GetError().find("Could not confirm") != std::string::npos);
	transport->sort = "BINARY";
	CHECK(RunQuery(connection, query)->RowCount() == 3);
	CHECK(RunQuery(connection, query)->RowCount() == 3);
	CHECK(transport->asked == 3);
	duckdb::SkipSortCheckForTesting(true);
}

//! Every page of one result, and every dictionary read, is asked as the person
//! signed in when it began.
void TestOneResultIsOnePersons() {
	const auto payload = std::string("{\"sub\":\"ann\"}");
	auto &tokens = ofquack::TokenCache::Get();
	tokens.Clear();
	tokens.Store("sso.example.com",
	             "x." + base64_encode(reinterpret_cast<const unsigned char *>(payload.c_str()), payload.size()) + ".y", "",
	             3600);
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection, "sso");
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', secret := 'sso')");
	CHECK(!script.subjects.empty());
	for (const auto &subject : script.subjects) {
		CHECK(subject == "bearer:ann");
	}	ResetCache();
	Script dictionary;
	auto catalog = InstallCatalog(dictionary);
	RunQuery(connection, "SELECT count(*) FROM oracle_fusion_tables(secret := 'sso')");
	CHECK(!dictionary.subjects.empty() && dictionary.subjects.back() == "bearer:ann");
	// A token that does not say whose it is pins the result to itself.
	tokens.Store("sso.example.com", "opaque-c", "", 3600);
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', secret := 'sso')");
	CHECK(dictionary.subjects.back() == ofquack::TokenPrincipal("opaque-c"));
	tokens.Clear();
}

//! The wait for the host comes between the catalog's check and the request, and
//! someone else can sign in during it; the request itself is checked too.
void TestRequestIsSentAsWhoAttached() {
	const auto payload = std::string("{\"sub\":\"bob\"}");
	FusionConfig config;
	config.endpoint = "http://127.0.0.1:9/x?WSDL";
	config.report_path = "/r.xdo";
	config.json_report = "false";
	config.auth = ofquack::AuthMode::BEARER;
	auto &tokens = ofquack::TokenCache::Get();
	tokens.Store(ofquack::HostOf(config.endpoint),
	             "x." + base64_encode(reinterpret_cast<const unsigned char *>(payload.c_str()), payload.size()) + ".y", "",
	             3600);
	RequestContext context;
	context.principal = "bearer:ann";
	std::string error;
	try {
		ofquack::CreateSoapTransport(config)->Execute("SELECT 1 FROM DUAL", context);
	} catch (const ofquack::AuthenticationError &refused) {
		error = refused.what();
	}
	CHECK(error.find("Another user") != std::string::npos);
	// Nor with tokens that do not say whose they are.
	tokens.Store(ofquack::HostOf(config.endpoint), "opaque-b", "", 3600);
	context.principal = ofquack::TokenPrincipal("opaque-a");
	error.clear();
	try {
		ofquack::CreateSoapTransport(config)->Execute("SELECT 1 FROM DUAL", context);
	} catch (const ofquack::AuthenticationError &refused) {
		error = refused.what();
	}
	tokens.Clear();
	CHECK(error.find("Another user") != std::string::npos);
}

//! Who a request is sent as, on the wire: the secret's own token, whoever has
//! signed in to the host since.
void TestConfiguredTokenIsWhatIsSent() {
#ifndef _WIN32
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in address {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t length = sizeof(address);
	CHECK(bind(listener, reinterpret_cast<sockaddr *>(&address), length) == 0 && listen(listener, 1) == 0);
	CHECK(getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length) == 0);
	std::string received;
	std::thread server([&]() {
		const int client = accept(listener, nullptr, nullptr);
		char buffer[4096];
		while (received.find("\r\n\r\n") == std::string::npos) {
			const auto count = read(client, buffer, sizeof(buffer));
			if (count <= 0) {
				break;
			}
			received.append(buffer, static_cast<size_t>(count));
		}
		const std::string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
		CHECK(write(client, reply.c_str(), reply.size()) == static_cast<ssize_t>(reply.size()));
		close(client);
	});
	FusionConfig config;
	config.endpoint = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port)) + "/x?WSDL";
	config.report_path = "/r.xdo";
	config.json_report = "false";
	config.auth = ofquack::AuthMode::BEARER;
	config.token = "token-of-ann";
	auto &tokens = ofquack::TokenCache::Get();
	tokens.Store(ofquack::HostOf(config.endpoint), "token-of-bob", "", 3600);
	ofquack::CreateSoapTransport(config)->Execute("SELECT 1 FROM DUAL", RequestContext::None());
	server.join();
	close(listener);
	tokens.Clear();
	CHECK(received.find("Authorization: Bearer token-of-ann\r\n") != std::string::npos);
#endif
}

//! CREATE SECRET keeps SCOPE for itself, as the URL prefix the secret applies
//! to; the OAuth scope needs a name of its own to reach the client.
void TestOAuthSecretReachesTheClient() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	RunQuery(connection, "CREATE SECRET oa (TYPE oracle_fusion, PROVIDER oauth, ENDPOINT 'https://oa.example.com', "
	                     "REPORT_PATH '/r.xdo', TOKEN_ENDPOINT 'https://idcs.example.com/oauth2/v1/token', "
	                     "CLIENT_ID 'app', CLIENT_SECRET 's', OAUTH_SCOPE 'urn:x', CLIENT_AUTH 'basic')");
	RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', fetch_size := 0)");
	const auto &config = script.configs.back();
	CHECK(config.auth == ofquack::AuthMode::OAUTH && config.oauth.scope == "urn:x" &&
	      config.oauth.client_auth == "basic" && config.oauth.client_id == "app");
}

//! An OAuth client gets its token from the endpoint, keeps it for the next
//! request, and asks once for a new one when Fusion rejects it.
void TestOAuthTokenIsRequestedKeptAndRenewed() {
#ifndef _WIN32
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in address {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t length = sizeof(address);
	CHECK(bind(listener, reinterpret_cast<sockaddr *>(&address), length) == 0 && listen(listener, 8) == 0);
	CHECK(getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length) == 0);
	std::mutex lock;
	std::vector<std::string> paths;
	std::string token_form;
	std::string token_request;
	int issued = 0;
	std::string accepted;
	bool client_refused = false;
	bool odd_token_answer = false;
	bool bare_401 = false;
	bool lost_connection_once = false;
	bool fault_once = false;
	bool stop = false;
	std::thread server([&]() {
		while (true) {
			const int client = accept(listener, nullptr, nullptr);
			std::lock_guard<std::mutex> guard(lock);
			if (client < 0 || stop) {
				if (client >= 0) {
					close(client);
				}
				return;
			}
			std::string request;
			char buffer[4096];
			while (true) {
				const auto end = request.find("\r\n\r\n");
				if (end != std::string::npos) {
					const auto at = request.find("Content-Length: ");
					const auto size = at == std::string::npos ? 0 : std::stoul(request.substr(at + 16));
					if (request.size() >= end + 4 + size) {
						break;
					}
				}
				const auto count = read(client, buffer, sizeof(buffer));
				if (count <= 0) {
					break;
				}
				request.append(buffer, static_cast<size_t>(count));
			}
			const auto path = request.substr(request.find(' ') + 1, request.find(' ', request.find(' ') + 1) - request.find(' ') - 1);
			paths.push_back(path);
			std::string status = "200 OK";
			std::string extra;
			std::string body;
			if (path == "/token") {
				token_form = request.substr(request.find("\r\n\r\n") + 4);
				token_request = request;
				if (odd_token_answer) {
					body = "{\"accessToken\":\"leaked-value\"}";
				} else if (client_refused) {
					status = "401 Unauthorized";
					body = "{\"error\":\"invalid_client\",\"error_description\":\"Client authentication failed\"}";
				} else {
					body = "{\"access_token\":\"tok" + std::to_string(++issued) + "\",\"expires_in\":3600}";
				}
			} else if (request.find("Authorization: Bearer " + (accepted.empty() ? "tok" + std::to_string(issued) : accepted) +
			                        "\r\n") == std::string::npos) {
				status = "401 Unauthorized";
				extra = bare_401 ? "" : "WWW-Authenticate: Bearer\r\n";
				body = "no";
			} else if (request.find("LOST_CONNECTION") != std::string::npos && !lost_connection_once) {
				lost_connection_once = true;
				status = "500 Internal Server Error";
				body = "<env:Envelope><env:Body><env:Fault><env:Reason><env:Text>ORA-03113: end-of-file on "
				       "communication channel</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>";
			} else if (request.find("FAULT_AS_200") != std::string::npos && !fault_once) {
				fault_once = true;
				body = "<env:Envelope><env:Body><env:Fault><env:Reason><env:Text>ORA-03113: end-of-file on "
				       "communication channel</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>";
			} else {
				body = MakeSoapResponse(MakeReportXML(TWO_ROWS));
			}
			const auto reply = "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: " +
			                   std::to_string(body.size()) + "\r\n" + extra + "\r\n" + body;
			CHECK(write(client, reply.c_str(), reply.size()) == static_cast<ssize_t>(reply.size()));
			close(client);
		}
	});
	const auto base = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port));
	FusionConfig config;
	config.endpoint = base + "/soap";
	config.report_path = "/r.xdo";
	config.json_report = "false";
	config.auth = ofquack::AuthMode::OAUTH;
	config.oauth.token_endpoint = base + "/token";
	config.oauth.client_id = "app";
	config.oauth.client_secret = "s&x";
	config.oauth.scope = "urn:a b";
	ofquack::TokenCache::Get().Clear();
	const auto requests = [&](const std::string &path) {
		std::lock_guard<std::mutex> guard(lock);
		return std::count(paths.begin(), paths.end(), path);
	};
	const auto run = [&]() {
		return ofquack::CreateSoapTransport(config)->Execute("SELECT 1 FROM DUAL", RequestContext::None());
	};

	CHECK(run().find("reportBytes") != std::string::npos);
	CHECK(token_form == "grant_type=client_credentials&client_id=app&client_secret=s%26x&scope=urn%3Aa%20b");
	// What was sent is kept, the statement and its status, never the token.
	{
		DuckDB db(nullptr);
		Connection connection(db);
		auto last = RunQuery(connection, "SELECT request, http_status, error FROM fusion_scanner_last_request() "
		                                 "WHERE kind = 'report'");
		CHECK(last->RowCount() == 1 && last->GetValue(0, 0).ToString() == "SELECT 1 FROM DUAL");
		CHECK(last->GetValue(1, 0).GetValue<int32_t>() == 200 && last->GetValue(2, 0).IsNull());
	}
	// Kept for the next query, whatever transport it uses.
	run();
	CHECK(requests("/token") == 1 && requests("/soap") == 2);
	// Another secret is another client, and does not get that token.
	auto other = config;
	other.oauth.client_secret = "other";
	ofquack::CreateSoapTransport(other)->Execute("SELECT 1 FROM DUAL", RequestContext::None());
	CHECK(requests("/token") == 2 && requests("/soap") == 3);
	// Rejected by Fusion: a new token, and the request again -- also when the
	// 401 does not say Bearer, since a token is all that was sent.
	{
		std::lock_guard<std::mutex> guard(lock);
		accepted = "tok3";
		bare_401 = true;
	}
	CHECK(run().find("reportBytes") != std::string::npos);
	CHECK(requests("/token") == 3 && requests("/soap") == 5);
	// Only once: a token Fusion never takes is an error, not a loop.
	{
		std::lock_guard<std::mutex> guard(lock);
		accepted = "never";
	}
	std::string error;
	try {
		run();
	} catch (const ofquack::TokenExpiredError &rejected) {
		error = rejected.what();
	}
	CHECK(!error.empty() && requests("/token") == 4);
	// A connection Oracle lost is sent again, not reported as a bad statement.
	{
		std::lock_guard<std::mutex> guard(lock);
		accepted.clear();
		bare_401 = false;
	}
	auto quick = config;
	quick.retry_base_ms = 1;
	const auto soap_before = requests("/soap");
	CHECK(ofquack::CreateSoapTransport(quick)
	          ->Execute("SELECT 'LOST_CONNECTION' FROM DUAL", RequestContext::None())
	          .find("reportBytes") != std::string::npos);
	CHECK(requests("/soap") >= soap_before + 2);
	// The same fault with a 200 status is retried too.
	CHECK(ofquack::CreateSoapTransport(quick)
	          ->Execute("SELECT 'FAULT_AS_200' FROM DUAL", RequestContext::None())
	          .find("reportBytes") != std::string::npos);
	// The id and secret in a Basic header instead of the form.
	{
		std::lock_guard<std::mutex> guard(lock);
		accepted.clear();
	}
	auto basic = config;
	basic.oauth.client_auth = "basic";
	basic.oauth.client_secret = "b&s";
	ofquack::CreateSoapTransport(basic)->Execute("SELECT 1 FROM DUAL", RequestContext::None());
	const std::string pair = "app:b%26s";
	CHECK(token_request.find("Authorization: Basic " +
	                         base64_encode(reinterpret_cast<const unsigned char *>(pair.c_str()), pair.size()) +
	                         "\r\n") != std::string::npos);
	// Six: the token Fusion never took was forgotten, so the run after it asked anew.
	CHECK(token_form == "grant_type=client_credentials&scope=urn%3Aa%20b" && requests("/token") == 6);
	// A client the endpoint refuses is not asked again.
	{
		std::lock_guard<std::mutex> guard(lock);
		client_refused = true;
	}
	ofquack::ForgetOAuthToken(config.oauth);
	error.clear();
	try {
		run();
	} catch (const ofquack::AuthenticationError &refused) {
		error = refused.what();
	}
	CHECK(error.find("invalid_client: Client authentication failed") != std::string::npos && requests("/token") == 7);
	// An answer of another shape is not repeated in the error: it may hold the token.
	{
		std::lock_guard<std::mutex> guard(lock);
		odd_token_answer = true;
	}
	error.clear();
	try {
		run();
	} catch (const ofquack::AuthenticationError &refused) {
		error = refused.what();
	}
	CHECK(error.find("no access_token") != std::string::npos && error.find("leaked-value") == std::string::npos);
	// The secret never goes out unencrypted, other than to this machine.
	auto plain = config;
	plain.oauth.token_endpoint = "http://idcs.example.com/token";
	error.clear();
	try {
		ofquack::CreateSoapTransport(plain)->Execute("SELECT 1 FROM DUAL", RequestContext::None());
	} catch (const ofquack::AuthenticationError &refused) {
		error = refused.what();
	}
	CHECK(error.find("is not https") != std::string::npos && requests("/token") == 8);
	// Its metadata is the client's own.
	CHECK(duckdb::CachePrincipal(config).rfind("oauth:app urn:a b@", 0) == 0);
	{
		std::lock_guard<std::mutex> guard(lock);
		stop = true;
	}
	const int wake = socket(AF_INET, SOCK_STREAM, 0);
	connect(wake, reinterpret_cast<sockaddr *>(&address), length);
	server.join();
	close(wake);
	close(listener);
	ofquack::TokenCache::Get().Clear();
#endif
}

//! What an attached catalog knows is one person's. Another signing in to the host
//! must not have theirs kept under the first one's name.
void TestAttachBelongsToWhoAttachedIt() {
	ResetCache();
	const auto token = [](const std::string &who) {
		const auto payload = "{\"sub\":\"" + who + "\"}";
		return "x." + base64_encode(reinterpret_cast<const unsigned char *>(payload.c_str()), payload.size()) + ".y";
	};
	auto &tokens = ofquack::TokenCache::Get();
	tokens.Clear();
	tokens.Store("sso.example.com", token("ann"), "", 3600);
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection, "sso");
	RunQuery(connection, "ATTACH 'sso' AS fus (TYPE oracle_fusion)");
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");
	CHECK(!script.subjects.empty() && script.subjects.back() == "bearer:ann");
	const auto listed = "SELECT count(*) FROM duckdb_tables() WHERE database_name = 'fus'";
	CHECK(RunQuery(connection, listed)->GetValue(0, 0).GetValue<int64_t>() > 0);
	// A renewed token is still the same person.
	tokens.Store("sso.example.com", token("ann") + "z", "", 3600);
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	tokens.Store("sso.example.com", token("bob"), "", 3600);
	const auto sent = script.executed_sql.size();
	auto other = connection.Query("SELECT NAME FROM fus.main.GL_JE_HEADERS");
	CHECK(other->HasError() && other->GetError().find("Another user") != std::string::npos);
	CHECK(script.executed_sql.size() == sent);
	// Nor are the names it knows listed to the next person.
	CHECK(RunQuery(connection, listed)->GetValue(0, 0).GetValue<int64_t>() == 0);

	// The key and the request agree on who that is.
	FusionConfig config;
	config.endpoint = "https://sso.example.com/x?WSDL";
	config.auth = ofquack::AuthMode::BEARER;
	config.token = token("ann");
	CHECK(duckdb::CachePrincipal(config) == "bearer:ann");
	config.token.clear();
	CHECK(duckdb::CachePrincipal(config) == "bearer:bob");
	// A token without a name is someone's too, and not everyone else's.
	config.token = "opaque-one";
	const auto one = duckdb::CachePrincipal(config);
	config.token = "opaque-two";
	CHECK(!one.empty() && one != duckdb::CachePrincipal(config));
	// Nor to nobody, once signed out.
	tokens.Clear();
	CHECK(RunQuery(connection, listed)->GetValue(0, 0).GetValue<int64_t>() == 0);
}

//! An empty CLOB is a value; only the JSON model can tell it from a NULL.
void TestEmptyClobIsNotNull() {
	Script script;
	const auto respond = [&](const std::string &rows) {
		script.response = MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"C\":null,\"N\":null}</C></ROW></DS_COLS><DS_ROWS>" + rows +
		                                   "</DS_ROWS></DATA_DS>");
	};
	auto installed = InstallFake(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	for (const std::string options : {", fetch_size := 0", ", fetch_size := 0, all_varchar := true"}) {
		const auto query = "SELECT count(C), count(*) FILTER (C = ''), count(N) FROM oracle_fusion_query('SELECT 1 FROM T'" + options + ")";
		respond("<ROW><J>{\"C\":\"\"}</J></ROW><ROW><J>{\"N\":null}</J></ROW><ROW><J>{\"C\":\"5\",\"N\":1}</J></ROW>");
		auto result = RunQuery(connection, query);
		CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 2);
		CHECK(result->GetValue(1, 0).GetValue<int64_t>() == 1);
		CHECK(result->GetValue(2, 0).GetValue<int64_t>() == 1);
	}
	// The old model writes a NULL as an empty element, so there it stays one.
	script.response = MakeSoapResponse(
	    MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;C/&gt;&lt;D&gt;1&lt;/D&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	auto old = RunQuery(connection, "SELECT count(C) FROM oracle_fusion_query('SELECT 1 FROM T', fetch_size := 0)");
	CHECK(old->GetValue(0, 0).GetValue<int64_t>() == 0);

	// An attached catalog too: the column's rows come from the same reader.
	ResetCache();
	Script attached;
	attached.response = MakeSoapResponse("<DATA_DS><DS_COLS><ROW><C>{\"NAME\":null,\"JE_HEADER_ID\":null}</C></ROW></DS_COLS><DS_ROWS>"
	                                     "<ROW><J>{\"NAME\":\"\",\"JE_HEADER_ID\":2}</J></ROW></DS_ROWS></DATA_DS>");
	auto catalog = InstallCatalog(attached);
	Attach(connection);
	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	auto named = RunQuery(connection, "SELECT count(NAME) FROM fus.main.GL_JE_HEADERS");
	CHECK(named->GetValue(0, 0).GetValue<int64_t>() == 1);
}

//! Every page of a scan shares what was decided about the report, and the next
//! scan decides anew: one failed question must not last as long as an ATTACH.
void TestScansKeepTheirOwnSession() {
	ResetCache();
	struct SessionTransport : CatalogTransport {
		std::vector<std::shared_ptr<ofquack::ScanSession>> sessions;
		explicit SessionTransport(Script &script) : CatalogTransport(script) {
		}
		std::string Execute(const std::string &sql, const RequestContext &context) override {
			if (sql.find("GL_JE_HEADERS\"") != std::string::npos || sql.find("FROM T") != std::string::npos) {
				sessions.push_back(context.session);
			}
			return CatalogTransport::Execute(sql, context);
		}
	};
	Script script;
	auto transport = std::make_shared<SessionTransport>(script);
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	for (const std::string sql :
	     {"SELECT NAME FROM fus.main.GL_JE_HEADERS", "SELECT * FROM oracle_fusion_query('SELECT NAME FROM T')"}) {
		transport->sessions.clear();
		RunQuery(connection, sql);
		const auto first = transport->sessions;
		CHECK(first.size() >= 2 && first[0]);
		for (const auto &session : first) {
			CHECK(session == first[0]);
		}
		RunQuery(connection, sql);
		CHECK(transport->sessions.size() > first.size() && transport->sessions.back() != first[0]);
	}
}

//! With secured views on, an attached table is its view: columns and rows. The
//! base table is not read even for metadata.
void TestAttachReadsTheSecuredView() {
	ResetCache();
	struct SecuredTransport : FusionTransport {
		std::vector<std::string> executed;
		bool view_has_columns = true;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			executed.push_back(sql);
			const auto rows = [](const std::string &body) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
			};
			if (AsksForALaterPage(sql)) {
				return rows("");
			}
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return rows("&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;");
			}
			if (sql.find("FND_VIEWS") != std::string::npos) {
				return rows("&lt;ROW&gt;&lt;TABLE_NAME&gt;PER_JOBS_F&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE"
				            "&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;7&lt;/TABLE_ID&gt;&lt;/ROW&gt;");
			}
			if (sql.find("all_tab_columns") != std::string::npos) {
				return rows(view_has_columns && sql.find("PER_JOB_SECURED_LIST_V") != std::string::npos
				                ? "&lt;ROW&gt;&lt;TABLE_NAME&gt;PER_JOB_SECURED_LIST_V&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;"
				                  "JOB_ID&lt;/COLUMN_NAME&gt;&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;&lt;/ROW&gt;"
				                : "");
			}
			return rows("&lt;ROW&gt;&lt;JOB_ID&gt;x&lt;/JOB_ID&gt;&lt;/ROW&gt;");
		}
	};
	auto transport = std::make_shared<SecuredTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS s (TYPE oracle_fusion, SECURED_VIEWS true)");
	for (const auto &sql : {"SELECT * FROM s.main.PER_JOBS_F", "SELECT JOB_ID FROM s.main.\"PER_JOBS_F\""}) {
		auto result = RunQuery(connection, sql);
		CHECK(result->RowCount() == 1 && result->names[0] == "JOB_ID");
	}
	RunQuery(connection, "SHOW ALL TABLES");
	bool read_view = false;
	for (const auto &sql : transport->executed) {
		CHECK(sql.find("FROM \"PER_JOBS_F\"") == std::string::npos);
		read_view = read_view || sql.find("FROM \"PER_JOB_SECURED_LIST_V\"") != std::string::npos;
	}
	CHECK(read_view);

	// A view that cannot be described fails; the table is not read instead.
	RunQuery(connection, "DETACH s");
	ResetCache();
	transport->view_has_columns = false;
	transport->executed.clear();
	RunQuery(connection, "ATTACH 'fusion' AS s (TYPE oracle_fusion, SECURED_VIEWS true)");
	CHECK(connection.Query("SELECT * FROM s.main.PER_JOBS_F")->HasError());
	for (const auto &sql : transport->executed) {
		CHECK(sql.find("FROM \"PER_JOBS_F\"") == std::string::npos);
	}
}

void TestAttachCostsNoRequests() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	CHECK(script.executed_sql.empty());
}

//! Catalog lookup and the metadata table functions share one page-size
//! resolver, so the connection setting cannot silently diverge between them.
void TestAttachedCatalogHonoursMetadataPageSize() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto default_size = RunQuery(connection, "SELECT current_setting('fusion_scanner_metadata_page_size')");
	CHECK(default_size->GetValue(0, 0).GetValue<uint64_t>() == ofquack::metadata::TABLE_LIST_PAGE_SIZE);
	RunQuery(connection, "SET fusion_scanner_metadata_page_size = 17");
	Attach(connection);
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	bool used_setting = false;
	for (const auto &sql : script.executed_sql) {
		used_setting = used_setting ||
		               (sql.find("FND_VIEWS") != std::string::npos &&
		                sql.find("FETCH FIRST 17 ROWS ONLY") != std::string::npos);
	}
	CHECK(used_setting);
}

void TestSelectFromAttachedTable() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	auto result = RunQuery(connection, "SELECT * FROM fus.main.GL_JE_HEADERS ORDER BY JE_HEADER_ID");
	CHECK(result->RowCount() == 2);
	CHECK(result->ColumnCount() == 2);
	// The types come from Fusion's dictionary, not from looking at the data.
	CHECK(result->types[0] == duckdb::LogicalType::INTEGER);
	CHECK(result->types[1] == duckdb::LogicalType::VARCHAR);
	CHECK(result->GetValue(1, 0).ToString() == "Alpha");
}

//! Every selected column travels back as base64-encoded XML, so a projection is
//! a bandwidth decision rather than a micro-optimisation.
void TestProjectionReachesTheStatement() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	// The last statement is the scan; earlier ones are dictionary reads.
	const auto &scan_sql = script.executed_sql.back();
	CHECK(scan_sql.find("FROM \"GL_JE_HEADERS\"") != std::string::npos);
	// The select list carries the projected column, plus the key the paged
	// read seeks by -- it has to be read back from each page -- and nothing
	// else. Of the table's columns, only those two travel back.
	const auto select_list = scan_sql.substr(0, scan_sql.find(" FROM "));
	CHECK(select_list == "SELECT \"NAME\", \"JE_HEADER_ID\"");
}

void TestCountStarReadsOneColumnAndEmitsNone() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	auto result = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 2);
	// Oracle needs a select list even when no values are wanted.
	CHECK(script.executed_sql.back().find("SELECT ") == 0);
}

//! DuckDB removes a filter it has handed to a scan, so pushing one that cannot
//! be translated exactly would silently change the answer. Off by default.
//! A Fusion table often has no declared primary key but does have a unique
//! index; its columns, in position order, are the key a paged read seeks by.
//! Narrowest first, since a one-column key is the cheapest seek.
void TestUniqueIndexesArriveGroupedAndNarrowestFirst() {
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(
	    "&lt;ROWSET&gt;"
	    "&lt;ROW&gt;&lt;INDEX_NAME&gt;AP_INVOICES_U2&lt;/INDEX_NAME&gt;&lt;ORDINAL_POSITION&gt;2&lt;/ORDINAL_POSITION&gt;"
	    "&lt;COLUMN_NAME&gt;INVOICE_NUM&lt;/COLUMN_NAME&gt;&lt;/ROW&gt;"
	    "&lt;ROW&gt;&lt;INDEX_NAME&gt;AP_INVOICES_U2&lt;/INDEX_NAME&gt;&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;"
	    "&lt;COLUMN_NAME&gt;VENDOR_ID&lt;/COLUMN_NAME&gt;&lt;/ROW&gt;"
	    "&lt;ROW&gt;&lt;INDEX_NAME&gt;AP_INVOICES_U1&lt;/INDEX_NAME&gt;&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;"
	    "&lt;COLUMN_NAME&gt;INVOICE_ID&lt;/COLUMN_NAME&gt;&lt;/ROW&gt;"
	    "&lt;/ROWSET&gt;"));
	FakeTransport transport(script, FusionConfig());

	const auto indexes = ofquack::FetchUniqueIndexes(transport, RequestContext(), ofquack::metadata::DICTIONARY_SCHEMA, "AP_INVOICES_ALL");

	CHECK(indexes.size() == 2);
	CHECK(indexes[0].name == "AP_INVOICES_U1");
	CHECK(indexes[0].columns.size() == 1);
	CHECK(indexes[0].columns[0] == "INVOICE_ID");
	CHECK(indexes[1].name == "AP_INVOICES_U2");
	CHECK(indexes[1].columns.size() == 2);
	CHECK(indexes[1].columns[0] == "VENDOR_ID");
	CHECK(indexes[1].columns[1] == "INVOICE_NUM");
	CHECK(script.executed_sql.size() == 1);
	CHECK(script.executed_sql[0].find("uniqueness = 'UNIQUE'") != std::string::npos);
}

//! Listing the schema must not freeze it. DuckDB stops consulting a default
//! generator once a scan has asked it for everything; with a listing that is
//! deliberately partial, a table first named after the listing -- after the
//! client expanded the table tree, say -- "did not exist". PO_LINES_ALL did
//! not exist on a live instance, right after XLA_AE_LINES had worked.
void TestTableIsFoundAfterTheSchemaWasListed() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	// A cold cache: the listing has nothing describable to offer, so the scan
	// produces no entries and marks the generator as exhausted.
	auto listed = RunQuery(connection, "SELECT table_name FROM duckdb_tables() WHERE database_name = 'fus'");
	CHECK(listed->RowCount() == 0);

	// The table is still there when asked for by name.
	auto result = RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS ORDER BY NAME");
	CHECK(result->RowCount() == 2);
	CHECK(result->GetValue(0, 0).ToString() == "Alpha");

	// And, once described, it appears in the listing.
	auto relisted = RunQuery(connection, "SELECT table_name FROM duckdb_tables() WHERE database_name = 'fus'");
	CHECK(relisted->RowCount() == 1);
}

//! The paged scan of an attached table orders by its primary key -- walked
//! through an index, so a page costs a page -- and not by every column, which
//! sorted all of XLA_AE_LINES for its first 500 rows and never came back.
void TestAttachedScanOrdersByThePrimaryKey() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS fus (TYPE oracle_fusion)");
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	bool first_page_by_key = false;
	bool next_page_sought = false;
	bool asked_for_key = false;
	for (const auto &sql : script.executed_sql) {
		if (sql.find("all_constraints") != std::string::npos) {
			asked_for_key = true;
		}
		// The first page: key order, no OFFSET. The key travels with the page
		// even though only NAME was asked for, because the seek reads it back.
		if (sql.find("SELECT \"NAME\", \"JE_HEADER_ID\" FROM \"GL_JE_HEADERS\" ORDER BY \"JE_HEADER_ID\" FETCH FIRST "
		             "500 ROWS ONLY") != std::string::npos) {
			first_page_by_key = true;
		}
		// The next: everything after the last row seen, not everything after
		// a count of rows. That is what keeps a page's cost flat.
		if (sql.find("WHERE (\"JE_HEADER_ID\" > 2) ORDER BY \"JE_HEADER_ID\" FETCH FIRST 500 ROWS ONLY") !=
		    std::string::npos) {
			next_page_sought = true;
		}
		if (sql.find("FROM \"GL_JE_HEADERS\"") != std::string::npos) {
			CHECK(sql.find("OFFSET") == std::string::npos);
		}
		// Never by position: the key is not among the selected columns here,
		// and a positional order over NAME alone would not be a total order.
		CHECK(sql.find("ORDER BY 1") == std::string::npos);
	}
	CHECK(asked_for_key);
	CHECK(first_page_by_key);
	CHECK(next_page_sought);

	// The key is cached with the rest of the dictionary: a second scan, from
	// a new connection, does not ask for it again.
	const auto after_first = script.executed_sql.size();
	Connection second(db);
	RunQuery(second, "SELECT NAME FROM fus.main.GL_JE_HEADERS");
	for (size_t i = after_first; i < script.executed_sql.size(); i++) {
		CHECK(script.executed_sql[i].find("all_constraints") == std::string::npos);
	}
}

//! A LIMIT with no ORDER BY wants any n rows: one request for them, unordered. Ordered by
//! ROWID, a LIMIT 10 over XLA_DISTRIBUTION_LINKS sorted the whole table and timed out.
void TestLimitWithoutOrderIsOneUnorderedRequest() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "ATTACH 'fusion' AS fus (TYPE oracle_fusion)");
	struct Sent {
		idx_t rows;
		std::vector<std::string> scans;
	};
	const auto sent = [&](const std::string &query) {
		const auto before = script.executed_sql.size();
		auto result = RunQuery(connection, query);
		std::vector<std::string> scans;
		for (auto i = before; i < script.executed_sql.size(); i++) {
			if (script.executed_sql[i].find("FROM \"GL_JE_HEADERS\"") != std::string::npos) {
				scans.push_back(script.executed_sql[i]);
			}
		}
		return Sent {result->RowCount(), scans};
	};

	auto plain = sent("SELECT NAME FROM fus.main.GL_JE_HEADERS LIMIT 1");
	CHECK(plain.rows == 1);
	CHECK(plain.scans.size() == 1);
	CHECK(plain.scans[0] == "SELECT \"NAME\" FROM \"GL_JE_HEADERS\" FETCH FIRST 1 ROWS ONLY");

	auto filtered = sent("SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID = 1 LIMIT 2 OFFSET 1");
	CHECK(filtered.rows == 1);
	CHECK(filtered.scans.size() == 1);
	CHECK(filtered.scans[0].find("WHERE") != std::string::npos);
	CHECK(filtered.scans[0].find("FETCH FIRST 3 ROWS ONLY") != std::string::npos);

	// An order to keep, or more rows than a page: paged as before.
	for (const auto *query : {"SELECT NAME FROM fus.main.GL_JE_HEADERS ORDER BY NAME LIMIT 1",
	                          "SELECT NAME FROM fus.main.GL_JE_HEADERS LIMIT 501"}) {
		auto paged = sent(query);
		CHECK(!paged.scans.empty());
		CHECK(paged.scans[0].find("ORDER BY \"JE_HEADER_ID\"") != std::string::npos);
	}
}

//! DuckDB materialises an attached table's schema. If that metadata is
//! invalidated later, silently scanning with the old schema is unsafe; the
//! catalog requires a reattach and succeeds again afterwards.
void TestAttachedEntryRejectsInvalidatedMetadata() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");

	RunQuery(connection, "SELECT * FROM fusion_scanner_cache_invalidate(table_name := 'GL_JE_HEADERS')");
	auto stale = connection.Query("SELECT NAME FROM fus.main.GL_JE_HEADERS");
	CHECK(stale->HasError());
	CHECK(stale->GetError().find("DETACH") != std::string::npos);

	RunQuery(connection, "DETACH fus");
	Attach(connection);
	auto fresh = RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS ORDER BY NAME");
	CHECK(fresh->RowCount() == 2);
}

//! SynchronizeColumns erases the old in-memory vector when the cache revision
//! changes. A caller that retained the previous Columns() result must still be
//! able to read that snapshot after a repeated lookup observes the new one.
void TestRetainedCatalogColumnsSurviveInvalidation() {
	ResetCache();
	DuckDB db(nullptr);
	Connection connection(db);
	CHECK(duckdb::CatalogColumnsSurviveInvalidationForTesting(*connection.context));
}

// The attached scan writes its chunks in a function of its own, so the NULL
// has to be shown to survive there as well; see TestNullsSurviveAboveTheScan.
void TestNullsSurviveAboveAnAttachedScan() {
	ResetCache();
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(
	    "&lt;ROWSET&gt;"
	    "&lt;ROW&gt;&lt;JE_HEADER_ID&gt;1&lt;/JE_HEADER_ID&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;/ROW&gt;"
	    "&lt;ROW&gt;&lt;JE_HEADER_ID&gt;2&lt;/JE_HEADER_ID&gt;&lt;/ROW&gt;"
	    "&lt;/ROWSET&gt;"));
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	auto chunk =
	    connection.FirstStreamedChunk("SELECT JE_HEADER_ID, NAME, NAME IS NULL AS n FROM fus.main.GL_JE_HEADERS");
	CHECK(chunk != nullptr && chunk->size() == 2);
	CHECK(chunk->GetValue(1, 1).IsNull());
	CHECK(chunk->GetValue(2, 0).GetValue<bool>() == false);
	CHECK(chunk->GetValue(2, 1).GetValue<bool>() == true);

	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	auto counted = RunQuery(connection, "SELECT count(NAME) FROM fus.main.GL_JE_HEADERS");
	CHECK(counted->GetValue(0, 0).GetValue<int64_t>() == 1);
}

//! On by default: a predicate goes to Oracle when it can be written exactly.
void TestFilterPushdownIsOnByDefault() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID = 1");
	CHECK(script.executed_sql.back().find("\"JE_HEADER_ID\" = 1") != std::string::npos);
	// Text equality too: the session compares byte by byte (checked once).
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE NAME = 'Beta'");
	CHECK(script.executed_sql.back().find("\"NAME\" = 'Beta'") != std::string::npos);
	// A list Oracle would refuse goes as several.
	std::string values;
	for (int i = 1; i <= 1500; i++) {
		values += (values.empty() ? "" : ", ") + std::to_string(i);
	}
	// DuckDB hands over a run of consecutive values as a range; scattered ones
	// arrive as the list, which Oracle takes a thousand at a time.
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID IN (" + values + ")");
	CHECK(script.executed_sql.back().find("\"JE_HEADER_ID\" >= 1 AND \"JE_HEADER_ID\" <= 1500") != std::string::npos);
	values.clear();
	for (int i = 1; i <= 1500; i++) {
		values += (values.empty() ? "" : ", ") + std::to_string(i * 2 - 1);
	}
	RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID IN (" + values + ")");
	CHECK(script.executed_sql.back().find("1999) OR \"JE_HEADER_ID\" IN (2001, ") != std::string::npos);
}

//! A join hands the scan its keys as optional filters: few as an IN list,
//! many as the ranges they fall in. Oracle then reads only those rows.
void TestJoinKeysReachOracle() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	auto few = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS h JOIN (SELECT unnest([2, 7, 40]) k) v "
	                                "ON h.JE_HEADER_ID = v.k");
	CHECK(few->GetValue(0, 0).GetValue<int64_t>() == 1);
	CHECK(script.executed_sql.back().find("\"JE_HEADER_ID\" IN (2, 7, 40)") != std::string::npos);
	auto many = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS h JOIN (SELECT 2 + i * 100 AS k FROM "
	                                 "range(300) t(i)) v ON h.JE_HEADER_ID = v.k");
	CHECK(many->GetValue(0, 0).GetValue<int64_t>() == 1);
	// Every key exactly, three hundred of them.
	const auto &sent = script.executed_sql.back();
	CHECK(sent.find("\"JE_HEADER_ID\" IN (2, 102, 202, ") != std::string::npos &&
	      sent.find(", 29902)") != std::string::npos);
	// A run of keys is a range.
	auto run = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS h JOIN (SELECT CAST(i AS INTEGER) AS k "
	                                "FROM range(2, 400) t(i)) v ON h.JE_HEADER_ID = v.k");
	CHECK(run->GetValue(0, 0).GetValue<int64_t>() == 1);
	CHECK(script.executed_sql.back().find("\"JE_HEADER_ID\" BETWEEN 2 AND 399") != std::string::npos);
}

//! Aggregates Oracle computes as DuckDB would are sent as one statement, and
//! the groups travel rather than the rows. The rest stay in DuckDB.
void TestAggregatesAreComputedByFusion() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	const auto rows = [&](const std::string &body) {
		script.response = MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;" + body + "&lt;/ROWSET&gt;"));
	};

	rows("&lt;ROW&gt;&lt;C0&gt;1174972&lt;/C0&gt;&lt;/ROW&gt;");
	auto counted = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS");
	CHECK(counted->GetValue(0, 0).GetValue<int64_t>() == 1174972);
	CHECK(script.executed_sql.back() == "SELECT COUNT(*) C0 FROM \"GL_JE_HEADERS\"");

	rows("&lt;ROW&gt;&lt;C0&gt;Alpha&lt;/C0&gt;&lt;C1&gt;2&lt;/C1&gt;&lt;C2&gt;7&lt;/C2&gt;&lt;C3&gt;12345678901234567890&lt;/C3&gt;&lt;/ROW&gt;");
	auto grouped = RunQuery(connection, "SELECT NAME, count(*), max(JE_HEADER_ID), sum(JE_HEADER_ID) FROM "
	                                    "fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID > 0 GROUP BY NAME");
	CHECK(grouped->RowCount() == 1 && grouped->GetValue(1, 0).GetValue<int64_t>() == 2);
	CHECK(grouped->GetValue(3, 0).ToString() == "12345678901234567890");
	bool sent = false;
	for (const auto &sql : script.executed_sql) {
		sent = sent || sql.find("SELECT \"NAME\" C0, COUNT(*) C1, MAX(\"JE_HEADER_ID\") C2, TO_CHAR(SUM(\"JE_HEADER_ID\"), "
		                        "'TM9', 'NLS_NUMERIC_CHARACTERS=''.,''') C3 FROM \"GL_JE_HEADERS\" WHERE "
		                        "\"JE_HEADER_ID\" > 0 GROUP BY \"NAME\" ORDER BY 1 OFFSET 0 ROWS FETCH NEXT 10000 ROWS ONLY") == 0;
	}
	CHECK(sent);

	// DuckDB itself splits AVG into SUM and COUNT, and DISTINCT into a grouping.
	rows("&lt;ROW&gt;&lt;C0&gt;10&lt;/C0&gt;&lt;C1&gt;4&lt;/C1&gt;&lt;/ROW&gt;");
	CHECK(RunQuery(connection, "SELECT avg(JE_HEADER_ID) FROM fus.main.GL_JE_HEADERS")->GetValue(0, 0).GetValue<double>() ==
	      2.5);
	CHECK(script.executed_sql.back().find("COUNT(\"JE_HEADER_ID\") C1") != std::string::npos);

	// Left in DuckDB: a filter Oracle was not sent, the extreme of text (which
	// depends on NLS_SORT), and anything at all with the setting off.
	script.response.clear();
	for (const auto *query :
	     {"SELECT count(*) FROM fus.main.GL_JE_HEADERS WHERE NAME > 'B'", "SELECT max(NAME) FROM fus.main.GL_JE_HEADERS"}) {
		RunQuery(connection, query);
		CHECK(script.executed_sql.back().find("COUNT(") == std::string::npos &&
		      script.executed_sql.back().find("MAX(") == std::string::npos);
	}
	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	CHECK(RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS")->GetValue(0, 0).GetValue<int64_t>() == 2);
	CHECK(script.executed_sql.back().find("COUNT(") == std::string::npos);
}

void TestFilterPushdownCanBeTurnedOff() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	RunQuery(connection, "SET fusion_scanner_filter_pushdown = false");
	auto result = RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID = 1");
	CHECK(result->RowCount() == 1);
	// No statement carries the predicate. A WHERE as such is not the test:
	// the seek that pages the table writes one of its own.
	for (const auto &sql : script.executed_sql) {
		CHECK(sql.find("= 1") == std::string::npos);
	}
}

//! Ordering text depends on NLS_SORT, so that comparison is not sent: the scan
//! applies it to the rows that come back. The fake returns every row whatever
//! the statement says, so only the scan can have dropped Alpha.
void TestUntranslatableFilterIsAppliedByTheScan() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	auto result = RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE NAME > 'B'");
	CHECK(result->RowCount() == 1 && result->GetValue(0, 0).ToString() == "Beta");
	CHECK(script.executed_sql.back().find("\"NAME\" >") == std::string::npos);

	// One part sent, the other kept.
	result = RunQuery(connection, "SELECT JE_HEADER_ID FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID IN (2, 5) AND "
	                              "NAME > 'B'");
	CHECK(result->RowCount() == 1 && result->GetValue(0, 0).GetValue<int64_t>() == 2);
	CHECK(script.executed_sql.back().find("\"JE_HEADER_ID\" IN (2, 5)") != std::string::npos);

	// Over two columns, and with a function of the column: kept whole.
	result = RunQuery(connection, "SELECT JE_HEADER_ID FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID * length(NAME) = 8");
	CHECK(result->RowCount() == 1 && result->GetValue(0, 0).GetValue<int64_t>() == 2);
	result = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID < length(NAME) - 3");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 1);
	result = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS WHERE lower(NAME) = 'alpha'");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 1);
	// Longer than Oracle takes as a literal.
	result = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS WHERE NAME = repeat('x', 5000)");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 0);
	CHECK(script.executed_sql.back().find("xxxx") == std::string::npos);
}

void TestAttachedCatalogIsReadOnly() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	for (const auto *statement : {"INSERT INTO fus.main.GL_JE_HEADERS VALUES (3, 'Gamma')",
	                              "CREATE TABLE fus.main.T (a INTEGER)", "DELETE FROM fus.main.GL_JE_HEADERS",
	                              "UPDATE fus.main.GL_JE_HEADERS SET NAME = 'x'", "CREATE SCHEMA fus.other"}) {
		auto result = connection.Query(statement);
		CHECK(result->HasError());
		// A clear refusal, not an internal error -- an InternalException would
		// mark the database invalid and kill the connection.
		CHECK(result->GetError().find("Internal Error") == std::string::npos);
	}

	// The connection still works afterwards.
	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	auto after = RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS");
	CHECK(after->GetValue(0, 0).GetValue<int64_t>() == 2);
}

//! A table Fusion lists but cannot describe must say so. Reporting it as
//! non-existent sends the user looking for a typo in a name that is correct.
void TestListedButUndescribableTableIsExplained() {
	ResetCache();
	struct NoColumnsTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			if (sql.find("FND_VIEWS") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;XLA_AE_LINES&lt;/TABLE_NAME&gt;"
				    "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;77&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
				    "&lt;/ROWSET&gt;"));
			}
			// The dictionary knows the table but has no columns for it.
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
	};
	ScopedTransportFactory installed([](const FusionConfig &) { return std::make_shared<NoColumnsTransport>(); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	auto result = connection.Query("SELECT * FROM fus.main.XLA_AE_LINES");
	CHECK(result->HasError());
	const auto message = result->GetError();
	CHECK(message.find("XLA_AE_LINES") != std::string::npos);
	// Not "does not exist", and it points at a way to get the data anyway.
	CHECK(message.find("no column information") != std::string::npos);
	CHECK(message.find("oracle_fusion_query") != std::string::npos);
}

//! A name that belongs to no attached catalog must come back as "not found",
//! not as an error from ours: DuckDB asks every catalog about every name.
void TestUnknownTableInAttachedCatalog() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	auto result = connection.Query("SELECT * FROM fus.main.NO_SUCH_TABLE");
	CHECK(result->HasError());
	CHECK(result->GetError().find("NO_SUCH_TABLE") != std::string::npos);
}

//! SHOW TABLES lists only tables whose columns are known.
//!
//! DuckDB treats a name offered by the generator and then not created as an
//! internal error that aborts the scan -- and Fusion's dictionary lists plenty
//! of objects with no rows in FND_COLUMNS. Listing a table before its columns
//! are known therefore risks taking down every catalog browser, so the list is
//! restricted to what can actually be described.
//! A schema tree is expected to hold the schema's tables. Listing only the ones
//! whose columns had already been read meant a freshly attached catalog looked
//! empty on an instance with 28,978 objects, and no amount of querying made it
//! look otherwise except one table at a time.
void TestShowTablesListsEveryTableInTheDictionary() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);

	// ATTACH still costs nothing, and a cold catalog lists nothing: the tree is
	// answered from the cache, never from the network.
	CHECK(script.executed_sql.empty());
	auto cold = RunQuery(connection, "SELECT count(*) FROM duckdb_tables() WHERE database_name = 'fus'");
	CHECK(cold->GetValue(0, 0).GetValue<int64_t>() == 0);

	// One call puts the dictionary on disk. That is all the tree needs.
	RunQuery(connection, "SELECT * FROM oracle_fusion_tables()");
	const auto after_listing = script.executed_sql.size();

	auto listed = RunQuery(connection, "SELECT table_name FROM duckdb_tables() WHERE database_name = 'fus'");
	CHECK(listed->RowCount() == 1);
	CHECK(listed->GetValue(0, 0).ToString() == "GL_JE_HEADERS");

	// Listing must not have fetched anybody's columns -- that is one request per
	// table, and there are tens of thousands of them on a real instance.
	CHECK(script.executed_sql.size() == after_listing);

	// And a listed table is queryable: its real columns arrive when it is used.
	auto rows = RunQuery(connection, "SELECT NAME FROM fus.main.GL_JE_HEADERS");
	CHECK(rows->RowCount() == 2);
	CHECK(rows->names[0] == "NAME");
}

//! Warming reports what it did, and does not refetch what it already has.
void TestCacheWarm() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto first = RunQuery(connection, "SELECT tables_warmed, columns_cached, already_cached FROM "
	                                  "fusion_scanner_cache_warm(pattern := '%')");
	CHECK(first->GetValue(0, 0).GetValue<int64_t>() == 2); // one table, one view
	CHECK(first->GetValue(1, 0).GetValue<int64_t>() == 3); // two columns plus one
	CHECK(first->GetValue(2, 0).GetValue<int64_t>() == 0);
	const auto after_first = script.executed_sql.size();

	// A second warm has nothing left to do.
	auto second = RunQuery(connection,
	                       "SELECT tables_warmed, already_cached FROM fusion_scanner_cache_warm(pattern := '%')");
	CHECK(second->GetValue(0, 0).GetValue<int64_t>() == 0);
	CHECK(second->GetValue(1, 0).GetValue<int64_t>() == 2);
	CHECK(script.executed_sql.size() == after_first);
}

//! Thirty thousand tables is hours of SOAP calls, so a warm is bounded and can
//! be aimed at the tables actually of interest.
void TestCacheWarmPatternAndLimit() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto result = RunQuery(connection, "SELECT tables_warmed FROM fusion_scanner_cache_warm(pattern := 'GL_JE%')");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 1);

	ResetCache();
	auto limited = RunQuery(
	    connection, "SELECT tables_warmed FROM fusion_scanner_cache_warm(pattern := '%', max_tables := 1)");
	CHECK(limited->GetValue(0, 0).GetValue<int64_t>() == 1);

	auto missing_pattern = connection.Query("SELECT * FROM fusion_scanner_cache_warm()");
	CHECK(missing_pattern->HasError());
	CHECK(missing_pattern->GetError().find("pattern is required") != std::string::npos);

	auto invalid = connection.Query("SELECT * FROM fusion_scanner_cache_warm(pattern := '%', max_tables := -1)");
	CHECK(invalid->HasError());
	CHECK(invalid->GetError().find("max_tables") != std::string::npos);
}

//! The documented backslash escape makes '_' literal, and a cold warm honours
//! the configured table-list page size instead of silently using 400.
void TestCacheWarmPatternEscapeAndPageSize() {
	ResetCache();
	Script script;
	auto installed = InstallDictionary(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "SET fusion_scanner_metadata_page_size = 17");
	auto result = RunQuery(connection,
	                       "SELECT tables_warmed FROM fusion_scanner_cache_warm(pattern := 'GL\\_JE%')");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 1);

	bool used_setting = false;
	for (const auto &sql : script.executed_sql) {
		used_setting = used_setting ||
		               (sql.find("FND_VIEWS") != std::string::npos && sql.find("FETCH FIRST 17 ROWS ONLY") != std::string::npos);
	}
	CHECK(used_setting);
}

//! A table for which FND_COLUMNS returns nothing is still a completed lookup.
//! The warmer records the empty answer so repeated runs do not hit Fusion.
void TestCacheWarmRecordsEmptyTableColumns() {
	ResetCache();
	Script script;
	struct EmptyColumnsTransport : FusionTransport {
		Script &script;
		explicit EmptyColumnsTransport(Script &script_p) : script(script_p) {
		}
		std::string Execute(const std::string &sql, const RequestContext &) override {
			script.executed_sql.push_back(sql);
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;1&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (sql.find("FND_VIEWS") != std::string::npos && !AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;EMPTY_T&lt;/TABLE_NAME&gt;"
				    "&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;7&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
	};
	ScopedTransportFactory installed(
	    [&script](const FusionConfig &) { return std::make_shared<EmptyColumnsTransport>(script); });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto first = RunQuery(connection,
	                      "SELECT tables_without_columns FROM fusion_scanner_cache_warm(pattern := 'EMPTY\\_T')");
	CHECK(first->GetValue(0, 0).GetValue<int64_t>() == 1);
	const auto requests_after_first = script.executed_sql.size();
	auto second = RunQuery(connection, "SELECT already_cached FROM fusion_scanner_cache_warm(pattern := 'EMPTY\\_T')");
	CHECK(second->GetValue(0, 0).GetValue<int64_t>() == 1);
	CHECK(script.executed_sql.size() == requests_after_first);
}

//! A view is not in FND_COLUMNS and so costs a request of its own. A warm that
//! reaches its last view has already spent one per view, and an error there
//! used to discard every one of them: the columns were held in memory until the
//! whole loop finished. What has arrived is now written on the way out, so the
//! retry pays only for what is still missing.
void TestCacheWarmKeepsViewColumnsWhenItFails() {
	ResetCache();
	struct FailingViewTransport : FusionTransport {
		bool fail_second_view = true;
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_COUNT&gt;2&lt;/TABLE_COUNT&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (sql.find("all_tab_columns") != std::string::npos) {
				if (AsksForALaterPage(sql)) {
					return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
				}
				if (fail_second_view && sql.find("WARM_V2") != std::string::npos) {
					throw ofquack::RetryableError("BI Publisher is busy");
				}
				const auto name = sql.find("WARM_V2") != std::string::npos ? "WARM_V2" : "WARM_V1";
				return MakeSoapResponse(MakeReportXML(
				    std::string("&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;") + name +
				    "&lt;/TABLE_NAME&gt;&lt;COLUMN_NAME&gt;C1&lt;/COLUMN_NAME&gt;"
				    "&lt;TYPE_NAME&gt;VARCHAR2&lt;/TYPE_NAME&gt;"
				    "&lt;ORDINAL_POSITION&gt;1&lt;/ORDINAL_POSITION&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			return MakeSoapResponse(
			    MakeReportXML("&lt;ROWSET&gt;"
			                  "&lt;ROW&gt;&lt;TABLE_NAME&gt;WARM_V1&lt;/TABLE_NAME&gt;"
			                  "&lt;TABLE_TYPE&gt;VIEW&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
			                  "&lt;ROW&gt;&lt;TABLE_NAME&gt;WARM_V2&lt;/TABLE_NAME&gt;"
			                  "&lt;TABLE_TYPE&gt;VIEW&lt;/TABLE_TYPE&gt;&lt;TABLE_ID&gt;&lt;/TABLE_ID&gt;&lt;/ROW&gt;"
			                  "&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<FailingViewTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	// Two views, and the second one refuses. Fewer than a batch, so nothing was
	// written before the failure -- which is exactly the case that used to lose
	// everything.
	auto failed = connection.Query("SELECT * FROM fusion_scanner_cache_warm(pattern := 'WARM\\_V%')");
	CHECK(failed->HasError());

	transport->fail_second_view = false;
	auto retry = RunQuery(connection, "SELECT tables_warmed, already_cached FROM "
	                                  "fusion_scanner_cache_warm(pattern := 'WARM\\_V%')");
	// The first view survived the failure; only the second is fetched again.
	CHECK(retry->GetValue(1, 0).GetValue<int64_t>() == 1);
	CHECK(retry->GetValue(0, 0).GetValue<int64_t>() == 1);
}

//! An instance that will not count its own dictionary leaves the list
//! unverifiable, so it is not cached -- and warming columns against a list
//! nothing can read back is pointless. Refusing is right; blaming the cache
//! file for it sent the user looking at the wrong machine.
void TestCacheWarmNamesTheMissingCount() {
	ResetCache();
	struct NoCountTransport : FusionTransport {
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (sql.find("COUNT(DISTINCT") != std::string::npos) {
				throw ofquack::PermanentError("ORA-00942: table or view does not exist");
			}
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			return MakeSoapResponse(MakeReportXML(
			    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;TABLE_NAME&gt;T&lt;/TABLE_NAME&gt;&lt;TABLE_TYPE&gt;TABLE&lt;/TABLE_TYPE&gt;"
			    "&lt;TABLE_ID&gt;1&lt;/TABLE_ID&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
	};
	auto transport = std::make_shared<NoCountTransport>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });

	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM fusion_scanner_cache_warm(pattern := '%')");
	CHECK(result->HasError());
	// Names the count and where it comes from, not the cache.
	CHECK(result->GetError().find("would not count") != std::string::npos);
	CHECK(result->GetError().find("FND_TABLES") != std::string::npos);
	CHECK(result->GetError().find("metadata cache at") == std::string::npos);
}

// ---------------------------------------------------------------------------
// SSO
// ---------------------------------------------------------------------------

//! Note the absence of SSO_LOGIN_URL: it defaults to the endpoint's host, and
//! requiring it would be asking twice for one fact.
void CreateBrowserSecret(Connection &connection, const char *name = "sso") {
	auto result = connection.Query(std::string("CREATE SECRET ") + name +
	                               " (TYPE oracle_fusion, PROVIDER browser, "
	                               "ENDPOINT 'https://sso.example.com/xmlpserver/services/"
	                               "ExternalReportWSSService?WSDL', "
	                               "REPORT_PATH '/Custom/Financials/RP_ARB.xdo')");
	if (result->HasError()) {
		std::cerr << "CREATE SECRET failed: " << result->GetError() << std::endl;
		std::abort();
	}
}

//! Creating the secret must not open a browser: CREATE SECRET is routinely run
//! from a script, and an interactive step there would hang it.
void TestBrowserSecretIsCreatedWithoutSigningIn() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = RunQuery(connection, "SELECT provider FROM duckdb_secrets() WHERE name = 'sso'");
	CHECK(result->RowCount() == 1);
	CHECK(result->GetValue(0, 0).ToString() == "browser");
}

//! A browser secret holds no credential at all -- that is the point of it.
void TestBrowserSecretHoldsNoCredential() {
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = RunQuery(connection, "SELECT secret_string FROM duckdb_secrets() WHERE name = 'sso'");
	const auto rendered = result->GetValue(0, 0).ToString();
	CHECK(rendered.find("password") == std::string::npos);
	CHECK(rendered.find("sso.example.com") != std::string::npos);
}

void TestSsoStatusWithoutToken() {
	ofquack::TokenCache::Get().Clear();
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = RunQuery(connection, "SELECT host, have_token, subject FROM fusion_scanner_sso_status()");
	CHECK(result->RowCount() == 1);
	CHECK(result->GetValue(0, 0).ToString() == "sso.example.com");
	CHECK(!result->GetValue(1, 0).GetValue<bool>());
	CHECK(result->GetValue(2, 0).IsNull());
}

//! Before browser login there is an endpoint but no authenticated principal.
//! Zero would claim knowledge about a cache key that no signed-in user uses.
void TestCacheStatusWithoutBrowserPrincipalIsUnknown() {
	ofquack::TokenCache::Get().Clear();
	ResetCache();
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto status = RunQuery(connection,
	                       "SELECT endpoint, principal, cached_tables, dictionary_tables, complete, cached_columns, "
	                       "fresh_tables, fresh_columns, described_tables "
	                       "FROM fusion_scanner_cache_status(secret := 'sso')");
	CHECK(!status->GetValue(0, 0).IsNull());
	for (idx_t column = 1; column < status->ColumnCount(); column++) {
		CHECK(status->GetValue(column, 0).IsNull());
	}
}

//! A query on a browser secret with no token says how to sign in rather than
//! opening a window by itself: a SELECT must never become interactive.
void TestBearerQueryWithoutTokenExplainsHowToSignIn() {
	ofquack::TokenCache::Get().Clear();
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = connection.Query("SELECT * FROM oracle_fusion_query('SELECT NAME FROM T', secret := 'sso')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("fusion_scanner_sso_login") != std::string::npos);
	CHECK(result->ErrorCode() == ofquack::error_code::NOT_SIGNED_IN);
	// Nothing was sent: the request never got as far as the transport.
	CHECK(script.executed_sql.empty());
}

//! A token obtained elsewhere works without any browser involvement, which is
//! also the escape hatch when the browser flow cannot run.
void TestBearerTokenFromSecretIsUsed() {
	ofquack::TokenCache::Get().Clear();
	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	auto created = connection.Query("CREATE SECRET bearer_secret (TYPE oracle_fusion, "
	                                "ENDPOINT 'https://bearer.example.com/x?WSDL', REPORT_PATH '/r.xdo', "
	                                "AUTH 'bearer', TOKEN 'header.payload.signature')");
	CHECK(!created->HasError());

	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', "
	                                   "secret := 'bearer_secret')");
	CHECK(result->RowCount() == 2);
	CHECK(script.configs.size() == 1);
	CHECK(script.configs[0].auth == ofquack::AuthMode::BEARER);
	CHECK(script.configs[0].token == "header.payload.signature");
}

//! The token is never printed. It is a live credential, and a status view that
//! echoed it would put it into scrollback and query history.
void TestSsoStatusNeverPrintsTheToken() {
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::Get().Store("sso.example.com", "aaa.bbb.ccc", "refresh-token", 3600);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = RunQuery(connection, "SELECT * FROM fusion_scanner_sso_status()");
	CHECK(result->GetValue(1, 0).GetValue<bool>()); // have_token
	for (duckdb::idx_t column = 0; column < result->ColumnCount(); column++) {
		const auto rendered = result->GetValue(column, 0).ToString();
		CHECK(rendered.find("aaa.bbb.ccc") == std::string::npos);
		CHECK(rendered.find("refresh-token") == std::string::npos);
	}
	ofquack::TokenCache::Get().Clear();
}

//! A dictionary read that fails says why (Ctrl-C an interrupt), and EXPLAIN
//! of a metadata function sends nothing.
void TestDictionaryFailuresAreTranslated() {
	ResetCache();
	struct Cancelling : FusionTransport {
		int calls = 0;
		std::string Execute(const std::string &, const RequestContext &) override {
			calls++;
			throw ofquack::CancelledError("stopped");
		}
	};
	auto transport = std::make_shared<Cancelling>();
	ScopedTransportFactory installed([transport](const FusionConfig &) { return transport; });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "EXPLAIN SELECT * FROM oracle_fusion_tables()");
	RunQuery(connection, "EXPLAIN SELECT * FROM oracle_fusion_columns('GL_JE_HEADERS')");
	CHECK(transport->calls == 0);
	Attach(connection);
	auto result = connection.Query("SELECT * FROM fus.main.GL_JE_HEADERS");
	CHECK(result->HasError() && result->GetError().find("Interrupt") != std::string::npos);
}

void TestSsoLogoutDiscardsTheToken() {
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::Get().Store("sso.example.com", "aaa.bbb.ccc", "", 3600);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	RunQuery(connection, "EXPLAIN SELECT * FROM fusion_scanner_sso_logout()");
	CHECK(ofquack::TokenCache::Get().Lookup("sso.example.com").Valid());
	auto result = RunQuery(connection, "SELECT token_discarded FROM fusion_scanner_sso_logout()");
	CHECK(result->GetValue(0, 0).GetValue<bool>());

	auto status = RunQuery(connection, "SELECT have_token FROM fusion_scanner_sso_status()");
	CHECK(!status->GetValue(0, 0).GetValue<bool>());
}

//! A cached token is used without a browser, which is what makes the flow
//! bearable: signing in once covers every later query.
void TestCachedTokenIsUsedForQueries() {
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::Get().Store("sso.example.com", "aaa.bbb.ccc", "", 3600);

	Script script;
	script.response = MakeSoapResponse(MakeReportXML(TWO_ROWS));
	auto installed = InstallFake(script);

	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);

	auto result = RunQuery(connection, "SELECT * FROM oracle_fusion_query('SELECT NAME, CODE FROM T', "
	                                   "secret := 'sso')");
	CHECK(result->RowCount() == 2);
	CHECK(script.configs[0].auth == ofquack::AuthMode::BEARER);
	ofquack::TokenCache::Get().Clear();
}


// ---------------------------------------------------------------------------
// RODS

//! Answers the BOSS dictionary through the report and reads through BOSS:
//! journalLinesExtract over a JournalLine that inherits accountingDate.
class RodsTransport : public FusionTransport {
public:
	//! `cap`: the most rows it gives at once. `computed`: its answer to an aggregate.
	RodsTransport(Script &script_p, int total_rows_p, bool repeat_p = false, int cap_p = 1000000,
	              std::string computed_p = "")
	    : script(script_p), total_rows(total_rows_p), repeat(repeat_p), cap(cap_p), computed(std::move(computed_p)) {
	}

	std::string Execute(const std::string &sql, const RequestContext &) override {
		script.executed_sql.push_back(sql);
		std::string row;
		if (sql.find("ORDER BY c.path") != std::string::npos) {
			if (AsksForALaterPage(sql)) {
				return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
			}
			row = "&lt;P&gt;build/model/self/modules/oraErp/businessObjects/JournalLine/views/journalLinesExtract&lt;/P&gt;"
			      "&lt;N&gt;1&lt;/N&gt;";
		} else if (sql.find("fnd_boss_deployments") != std::string::npos) {
			row = "&lt;ID&gt;42&lt;/ID&gt;";
		} else if (sql.find("'BusinessView'") != std::string::npos) {
			row = "&lt;P&gt;build/model/self/modules/oraErp/businessObjects/JournalLine/views/journalLinesExtract&lt;/P&gt;"
			      "&lt;F&gt;[\"journalHeaderId\",\"periodName\",\"accountingDate\",\"lineLabel\",\"amount\"]&lt;/F&gt;";
		} else if (sql.find("JournalLine/bo'") != std::string::npos) {
			row = "&lt;F&gt;{\"journalHeaderId\":{\"type\":\"int64\",\"nullable\":false},\"periodName\":{\"type\":"
			      "\"string\"},\"amount\":{\"type\":\"big-decimal\"},\"lineLabel\":{\"type\":\"string\",\"dataStoreMapping\":{\"rdbms\":{\"translatable\":"
			      "true}}}}&lt;/F&gt;&lt;K&gt;{\"$primary\":[\"journalHeaderId\"]}&lt;/K&gt;"
			      "&lt;I&gt;{\"from\":{\"module\":\"oraBase\",\"businessObject\":\"Line\"}}&lt;/I&gt;";
		} else if (sql.find("Line/bo'") != std::string::npos) {
			row = "&lt;F&gt;{\"accountingDate\":{\"type\":\"date\"}}&lt;/F&gt;";
		}
		return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;" + row + "&lt;/ROW&gt;&lt;/ROWSET&gt;"));
	}

	std::string ExtractRods(const std::string &body, const RequestContext &context) override {
		script.executed_sql.push_back(body);
		script.subjects.push_back(context.principal);
		int offset = 0;
		const auto at = body.find(" OFFSET ");
		if (at != std::string::npos) {
			offset = std::atoi(body.c_str() + at + 8);
		}
		if (body.find(" AS C0") != std::string::npos) {
			return computed;
		}
		// The keys are the row numbers, so the rows after one start at the next.
		const auto after = body.find("\"k1\":");
		if (after != std::string::npos) {
			offset = std::atoi(body.c_str() + after + 5) + 1;
		}
		const auto fetch = body.find(offset && after == std::string::npos ? "FETCH NEXT " : "FETCH FIRST ");
		const auto asked = std::atoi(body.c_str() + fetch + (offset && after == std::string::npos ? 11 : 12));
		const auto returns = [&](const char *name) {
			return body.find(std::string("{\"name\":\"") + name + "\"") != std::string::npos;
		};
		std::string rows;
		for (int i = offset; i < std::min(offset + std::min(asked, cap), total_rows); i++) {
			std::string object;
			const auto add = [&](const std::string &member) {
				object += (object.empty() ? "" : ",") + member;
			};
			if (returns("journalHeaderId")) {
				add("\"journalHeaderId\":" + std::to_string(repeat ? 7 : i));
			}
			if (returns("periodName")) {
				add(i % 2 ? "\"periodName\":\"Dec-26\"" : "\"periodName\":null");
			}
			if (returns("amount")) {
				add("\"amount\":" + std::to_string(i) + ".5");
			}
			if (returns("accountingDate")) {
				add("\"accountingDate\":\"2026-12-0" + std::to_string(1 + i % 9) + "\"");
			}
			rows += (rows.empty() ? "" : ",") + std::string("{") + object + "}";
		}
		return "[" + rows + "]";
	}

private:
	Script &script;
	int total_rows;
	bool repeat;
	int cap;
	std::string computed;
};

void StoreBossToken() {
	ofquack::TokenCache::Get().Store(ofquack::RodsTokenKey("fusion.example.com"), std::string(60, 'b'), "", 3600);
}

//! Columns come from the object chain, filters go to BOSS in the checked form,
//! and what BOSS is not sent DuckDB applies.
void TestRodsReadSendsWhatBossCanApply() {
	StoreBossToken();
	Script script;
	auto installed = ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<RodsTransport>(script, 20); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);

	auto described = RunQuery(connection, "DESCRIBE SELECT * FROM oracle_fusion_rods('journalLinesExtract')");
	// The translatable field is left out; the inherited date is not.
	CHECK(described->RowCount() == 4);
	CHECK(described->GetValue(1, 0).ToString() == "BIGINT");
	CHECK(described->GetValue(0, 2).ToString() == "accountingDate");
	CHECK(described->GetValue(1, 2).ToString() == "DATE");

	script.executed_sql.clear();
	auto result = RunQuery(connection, "SELECT journalHeaderId FROM oracle_fusion_rods('journalLinesExtract') "
	                                   "WHERE periodName = 'Dec-26' AND accountingDate >= DATE '2026-12-05' "
	                                   "AND journalHeaderId % 3 = 0 ORDER BY 1");
	// The first page; the one after it asks for what follows the last key.
	CHECK(script.executed_sql.back().find("\"k1\":19") != std::string::npos);
	const auto &body = script.executed_sql[script.executed_sql.size() - 2];
	CHECK(body.find("u.periodNameValue = :s1") != std::string::npos);
	CHECK(body.find("\"parameters\":{\"s1\":\"Dec-26\"}") != std::string::npos);
	CHECK(body.find("u.accountingDateValue >= DATE '2026-12-05'") != std::string::npos);
	CHECK(body.find("%") == std::string::npos);
	CHECK(body.find("ORDER BY u.journalHeaderIdValue") != std::string::npos);
	// The fake ignores the WHERE it was sent, so only what stayed with DuckDB
	// filters here: multiples of 3.
	std::vector<int64_t> ids;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		ids.push_back(result->GetValue(0, row).GetValue<int64_t>());
	}
	CHECK(ids == std::vector<int64_t>({0, 3, 6, 9, 12, 15, 18}));
	ofquack::TokenCache::Get().Clear();
}

//! A date BOSS compares by can hide a time, so a day is sent as a range.
void TestRodsDaysAreRanges() {
	StoreBossToken();
	Script script;
	auto installed = ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<RodsTransport>(script, 0); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const std::string day = "u.accountingDateValue >= DATE '2026-12-31'";
	const std::string next = "u.accountingDateValue < DATE '2027-01-01'";
	for (const auto &form : std::vector<std::pair<std::string, std::string>> {
	         {"= DATE '2026-12-31'", "WHERE (" + day + " AND " + next + ") ORDER"},
	         {"<= DATE '2026-12-31'", "WHERE " + next + " ORDER"},
	         {"< DATE '2026-12-31'", "WHERE u.accountingDateValue < DATE '2026-12-31' ORDER"},
	         {"> DATE '2026-12-31'", "WHERE u.accountingDateValue >= DATE '2027-01-01' ORDER"},
	         {">= DATE '2026-12-31'", "WHERE " + day + " ORDER"},
	         {"IN (DATE '2026-12-31', DATE '2020-02-28')",
	          "(u.accountingDateValue >= DATE '2020-02-28' AND u.accountingDateValue < DATE '2020-02-29')"}}) {
		RunQuery(connection, "SELECT journalHeaderId FROM oracle_fusion_rods('journalLinesExtract') WHERE accountingDate " +
		                         form.first);
		CHECK(script.executed_sql.back().find(form.second) != std::string::npos);
	}
	ofquack::TokenCache::Get().Clear();
}

//! Pages follow the key; a scan reads them all.
void TestRodsPagesByKey() {
	StoreBossToken();
	Script script;
	auto installed = ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<RodsTransport>(script, 10003); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT count(*), count(DISTINCT journalHeaderId) FROM "
	                                   "oracle_fusion_rods('journalLinesExtract')");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 10003);
	CHECK(result->GetValue(1, 0).GetValue<int64_t>() == 10003);
	size_t reads = 0;
	for (const auto &request : script.executed_sql) {
		reads += request.find("\"viewQueries\"") != std::string::npos;
	}
	// 5,000 rows, the 5,003 left of the 50,000 asked then, and nothing after them.
	CHECK(reads == 3);
	const auto &last = script.executed_sql.back();
	CHECK(last.find("WHERE ((u.journalHeaderIdValue > :k1)) ORDER BY u.journalHeaderIdValue FETCH FIRST 5000 ROWS") !=
	      std::string::npos);
	CHECK(last.find("\"parameters\":{\"k1\":10002}") != std::string::npos);
	CHECK(script.executed_sql[script.executed_sql.size() - 2].find("FETCH FIRST 50000 ROWS") != std::string::npos);
	// Every page asked as whose BOSS token the read began with.
	const auto boss = ofquack::TokenPrincipal(std::string(60, 'b'));
	CHECK(!script.subjects.empty() && script.subjects.back() == boss);
	ofquack::TokenCache::Get().Clear();
}

//! Nothing can be made, changed or dropped in the catalog, and trying does not
//! cost the database: an internal error would invalidate it.
void TestCatalogRefusesEveryWrite() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	for (const auto *statement :
	     {"COMMENT ON TABLE fus.main.GL_JE_HEADERS IS 'x'", "ALTER TABLE fus.main.GL_JE_HEADERS RENAME TO y",
	      "ALTER TABLE fus.main.GL_JE_HEADERS ADD COLUMN z INTEGER", "DROP TABLE fus.main.GL_JE_HEADERS",
	      "CREATE VIEW fus.main.GL_JE_HEADERS AS SELECT 1 AS a", "CREATE VIEW fus.rest.v AS SELECT 1 AS a",
	      "CREATE MACRO fus.main.m(a) AS a + 1", "CREATE SEQUENCE fus.main.s", "CREATE TYPE fus.main.t AS ENUM ('a')",
	      "CREATE SCHEMA fus.main.main", "CREATE SCHEMA fus.other", "CREATE TABLE fus.main.t (a INTEGER)",
	      "INSERT INTO fus.main.GL_JE_HEADERS SELECT * FROM fus.main.GL_JE_HEADERS"}) {
		auto refused = connection.Query(statement);
		CHECK(refused->HasError());
		CHECK(refused->GetError().find("INTERNAL") == std::string::npos);
	}
	CHECK(RunQuery(connection, "SELECT 1")->RowCount() == 1);
	RunQuery(connection, "SET fusion_scanner_aggregate_pushdown = false");
	CHECK(RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS")->RowCount() == 1);
	RunQuery(connection, "CREATE SCHEMA IF NOT EXISTS fus.main");
	RunQuery(connection, "ATTACH 'fusion' AS ro (TYPE oracle_fusion, READ_ONLY)");
	CHECK(RunQuery(connection, "SELECT count(*) FROM ro.main.GL_JE_HEADERS")->RowCount() == 1);
	CHECK(connection.Query("CREATE MACRO ro.main.m(a) AS a + 1")->HasError());
}

//! A name offered to a listing and gone by the time it is made is an ordinary
//! error; a name never offered is simply none.
void TestRefreshDuringAListingIsAnOrdinaryError() {
	duckdb::OfferedNames offered;
	offered.Offer({duckdb::Identifier("GONE")});
	CHECK(!offered.None(duckdb::Identifier("OTHER")));
	try {
		offered.None(duckdb::Identifier("gone"));
		CHECK(false);
	} catch (const duckdb::CatalogException &) {
	}
}

//! A large page cut by a limit of BOSS's own is not the end of the view.
void TestRodsLargePageCutShortIsNotTheEnd() {
	StoreBossToken();
	Script script;
	int cap = 6000;
	auto installed = ScopedTransportFactory([&script, &cap](const FusionConfig &) {
		return std::make_shared<RodsTransport>(script, 31007, false, cap);
	});
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	// max of text is DuckDB's to compute, so the rows are read.
	auto result = RunQuery(connection, "SELECT count(*), sum(journalHeaderId), max(periodName) FROM "
	                                   "oracle_fusion_rods('journalLinesExtract')");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 31007);
	CHECK(result->GetValue(1, 0).GetValue<int64_t>() == int64_t(31006) * 31007 / 2);
	// Nor is a page of the smallest size.
	cap = 1000;
	result = RunQuery(connection, "SELECT count(*), max(periodName) FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 31007);
	ofquack::TokenCache::Get().Clear();
}

//! What BOSS computes as DuckDB would goes to it as one request; the rest reads the rows.
void TestRodsAggregatesGoToBoss() {
	StoreBossToken();
	Script script;
	std::string computed;
	auto installed = ScopedTransportFactory([&](const FusionConfig &) {
		return std::make_shared<RodsTransport>(script, 20, false, 1000000, computed);
	});
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	const auto run = [&](const std::string &select, const std::string &rest, const std::string &answer) {
		computed = answer;
		script.executed_sql.clear();
		return RunQuery(connection, "SELECT " + select + " FROM oracle_fusion_rods('journalLinesExtract') " + rest);
	};
	const auto sent = [&](const std::string &part) {
		return script.executed_sql.back().find(part) != std::string::npos;
	};

	auto result = run("count(*)", "WHERE periodName = 'Dec-26'", "[{\"C0\":689602}]");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 689602);
	CHECK(sent("\"select\":\"SELECT COUNT(*) AS C0 FROM rodsRows u WHERE u.periodNameValue = :s1\""));

	result = run("count(*)", "", "[{\"C0\":7}]");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 7 && sent("SELECT COUNT(*) AS C0 FROM rodsRows u\""));

	// A big-decimal is text until it is cast, and DuckDB rounds in the cast. avg is
	// a sum and a count by the time the optimizer is done.
	result = run("sum(amount::DECIMAL(18,2)), avg(amount::DECIMAL(18,2)), max(accountingDate), sum(journalHeaderId)", "",
	             "[{\"C0\":6856133437.83,\"C1\":\"2026-12-09\",\"C2\":932157759758000000000000000,\"C3\":2}]");
	CHECK(sent("SUM(ROUND(u.amountValue, 2)) AS C0, MAX(u.accountingDateValue) AS C1, SUM(u.journalHeaderIdValue) AS C2, "
	           "COUNT(ROUND(u.amountValue, 2)) AS C3, MAX(ABS(ROUND(u.amountValue, 2))) AS C4 FROM"));
	CHECK(result->GetValue(0, 0).ToString() == "6856133437.83");
	CHECK(result->GetValue(1, 0).ToString() == "3428066718.915");
	CHECK(result->GetValue(2, 0).ToString() == "2026-12-09");
	CHECK(result->GetValue(3, 0).ToString() == "932157759758000000000000000");

	result = run("accountingDate, periodName, count(*) AS n", "GROUP BY ALL HAVING n > 2 ORDER BY n DESC",
	             "[{\"C0\":\"2026-12-01\",\"C1\":null,\"C2\":3},{\"C0\":\"2026-12-01\",\"C1\":\"Dec-26\",\"C2\":5},"
	             "{\"C0\":\"2026-12-02\",\"C1\":\"Dec-26\",\"C2\":1}]");
	CHECK(sent("GROUP BY TRUNC(u.accountingDateValue), u.periodNameValue ORDER BY TRUNC(u.accountingDateValue), "
	           "u.periodNameValue FETCH FIRST 5000 ROWS ONLY"));
	CHECK(result->RowCount() == 2 && result->GetValue(2, 0).GetValue<int64_t>() == 5 && result->GetValue(1, 1).IsNull());

	// The cast fails on a value it cannot hold, though the answer itself would fit.
	computed = "[{\"C0\":0.5,\"C1\":19.5}]";
	auto overflow = connection.Query("SELECT min(amount::DECIMAL(2,1)) FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(overflow->HasError() && overflow->GetError().find("19.5") != std::string::npos);
	result = run("min(amount::DECIMAL(3,1))", "", "[{\"C0\":0.5,\"C1\":19.5}]");
	CHECK(result->GetValue(0, 0).ToString() == "0.5");
	// BOSS counts more groups than it gave, and gives no more.
	computed = "[{\"C0\":\"A\",\"C1\":5}]";
	auto fewer = connection.Query("SELECT DISTINCT periodName FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(fewer->HasError());

	result = run("DISTINCT periodName", "ORDER BY 1", "[{\"C0\":\"B\"},{\"C0\":\"A\"}]");
	CHECK(sent("SELECT u.periodNameValue AS C0, COUNT(*) OVER () AS C1 FROM rodsRows u GROUP BY u.periodNameValue"));
	CHECK(result->RowCount() == 2 && result->GetValue(0, 0).ToString() == "A");
	// With no projection between, and the columns in their own order.
	result = run("DISTINCT *", "ORDER BY ALL", "not to be asked");
	CHECK(!sent(" AS C0")); // amount is a big-decimal, which is not grouped by
	computed = "[{\"C0\":1,\"C1\":\"A\",\"C2\":\"2026-12-01\"}]";
	result = RunQuery(connection, "SELECT DISTINCT journalHeaderId, periodName, accountingDate FROM "
	                              "oracle_fusion_rods('journalLinesExtract')");
	CHECK(sent(" AS C2") && result->GetValue(0, 0).ToString() == "1" && result->GetValue(1, 0).ToString() == "A" &&
	      result->GetValue(2, 0).ToString() == "2026-12-01");
	result = run("count(DISTINCT periodName)", "", "[{\"C0\":\"A\"},{\"C0\":null},{\"C0\":\"B\"}]");
	CHECK(result->GetValue(0, 0).GetValue<int64_t>() == 2);
	auto explained = RunQuery(connection, "EXPLAIN SELECT count(*) FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(explained->GetValue(1, 0).ToString().find("COUNT(*) AS C0") != std::string::npos);

	// Left with DuckDB: a filter BOSS is not sent, text order, a cast that may fail
	// quietly, a sum of doubles, a sample.
	for (const auto &query : std::vector<std::pair<std::string, std::string>> {
	         {"count(*)", "WHERE journalHeaderId % 3 = 0"},
	         {"max(periodName)", ""},
	         {"min(TRY_CAST(amount AS DECIMAL(18,2)))", ""},
	         {"sum(amount::DOUBLE)", ""},
	         {"count(*) FILTER (WHERE journalHeaderId > 3)", ""},
	         {"count(*)", "USING SAMPLE 5 ROWS"}}) {
		run(query.first, query.second, "not to be asked");
		CHECK(!sent(" AS C0"));
	}
	// More rows than the one an aggregate has is no result.
	computed = "[{\"C0\":1},{\"C0\":2}]";
	CHECK(connection.Query("SELECT count(*) FROM oracle_fusion_rods('journalLinesExtract')")->HasError());
	ofquack::TokenCache::Get().Clear();
}

//! A key that repeats within a page orders nothing: an error, not a result.
void TestRodsRepeatedKeyIsAnError() {
	StoreBossToken();
	Script script;
	auto installed = ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<RodsTransport>(script, 3, true); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("repeats a row") != std::string::npos);
	ofquack::TokenCache::Get().Clear();
}

void TestRodsWithoutBossTokenSaysHowToSignIn() {
	ofquack::TokenCache::Get().Clear();
	Script script;
	auto installed = ScopedTransportFactory(
	    [&script](const FusionConfig &) { return std::make_shared<RodsTransport>(script, 1); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = connection.Query("SELECT * FROM oracle_fusion_rods('journalLinesExtract')");
	CHECK(result->HasError());
	CHECK(result->GetError().find("BOSS_POD") != std::string::npos);
	CHECK(script.executed_sql.empty());
}


//! Text compares as DuckDB does only for VARCHAR2: CHAR pads, a NUMBER read as
//! text converts the literal, a LOB refuses =. Those stay with the scan.
void TestTextFiltersGoOnlyToVarchar2() {
	const auto split_for = [](const char *oracle_type) {
		duckdb::TableFilterSet filters;
		filters.PushFilter(duckdb::ProjectionIndex(0), duckdb::ExpressionFilter::CreateComparisonFilter(
		                                                   duckdb::ExpressionType::COMPARE_EQUAL, duckdb::Value("A")));
		duckdb::vector<duckdb::FusionColumn> columns = {{"FLAG", duckdb::LogicalType::VARCHAR, oracle_type, true}};
		duckdb::vector<duckdb::column_t> scanned = {0};
		return duckdb::SplitFusionFilters(filters, columns, scanned);
	};
	for (const auto *type : {"CHAR", "NCHAR", "NUMBER", "CLOB"}) {
		const auto split = split_for(type);
		CHECK(split.where.empty() && split.local);
	}
	const auto sent = split_for("VARCHAR2");
	CHECK(sent.where == "\"FLAG\" = 'A'" && !sent.local);
	// FND_COLUMNS spells VARCHAR2 as V (seen on dev1: ENABLED_FLAG stayed local).
	CHECK(split_for("V").where == "\"FLAG\" = 'A'");
	CHECK(split_for("C").where.empty());
}


//! IS NOT DISTINCT FROM matches NULL to NULL; key ranges sent to Oracle would
//! drop those rows, so the keys stay with DuckDB.
void TestNullMatchingJoinSendsNoKeys() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	RunQuery(connection, "SELECT count(*) FROM fus.main.GL_JE_HEADERS h JOIN (SELECT 2 + i * 100 AS k FROM range(300) "
	                     "t(i) UNION ALL SELECT NULL) v ON h.JE_HEADER_ID IS NOT DISTINCT FROM v.k");
	CHECK(script.executed_sql.back().find("IN (2, 102") == std::string::npos);
	CHECK(script.executed_sql.back().find("BETWEEN") == std::string::npos);
}


//! Review 11.
void TestPreparedOnEmptyResultFindsItsLobs() {
	Script script;
	std::shared_ptr<ClobTransport> transport;
	ScopedTransportFactory installed([&](const FusionConfig &) {
		if (!transport) {
			transport = std::make_shared<ClobTransport>(script);
			transport->empty = true;
		}
		return transport;
	});
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	RunQuery(connection, "PREPARE s AS SELECT * FROM oracle_fusion_query('SELECT ID, NAME, TEXT, STATUS FROM V', "
	                     "fetch_size := 10, columns := {'ID': 'BIGINT', 'NAME': 'VARCHAR', 'TEXT': 'VARCHAR', "
	                     "'STATUS': 'VARCHAR'})");
	transport->empty = false;
	CHECK(RunQuery(connection, "EXECUTE s")->RowCount() == 25);
}

void TestPreparedMetadataIsOnlyForWhoReadIt() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateBrowserSecret(connection);
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::Get().Store("sso.example.com", "aaa.bbb.ccc", "", 3600);
	RunQuery(connection, "PREPARE t AS SELECT count(*) FROM oracle_fusion_tables(secret := 'sso')");
	RunQuery(connection, "EXECUTE t");
	ofquack::TokenCache::Get().Clear();
	auto after = connection.Query("EXECUTE t");
	// Bound again on every execution, and refused without a person signed in.
	CHECK(after->HasError());
}

void TestLossyColumnsAreFilteredHere() {
	duckdb::TableFilterSet filters;
	filters.PushFilter(duckdb::ProjectionIndex(0), duckdb::ExpressionFilter::CreateComparisonFilter(
	                                                   duckdb::ExpressionType::COMPARE_EQUAL, duckdb::Value::DOUBLE(1.5)));
	duckdb::vector<duckdb::FusionColumn> columns = {{"AMOUNT", duckdb::LogicalType::DOUBLE, "NUMBER", true, true}};
	duckdb::vector<duckdb::column_t> scanned = {0};
	const auto split = duckdb::SplitFusionFilters(filters, columns, scanned);
	CHECK(split.where.empty() && split.local);
}


//! DuckDB writes a date before year 1 as "2000-01-01 (BC)", which TO_DATE's
//! mask cannot read: such a filter stays in DuckDB.
void TestBcDatesAreFilteredHere() {
	duckdb::TableFilterSet filters;
	filters.PushFilter(duckdb::ProjectionIndex(0),
	                   duckdb::ExpressionFilter::CreateComparisonFilter(
	                       duckdb::ExpressionType::COMPARE_EQUAL, duckdb::Value::DATE(duckdb::Date::FromDate(-1999, 1, 1))));
	duckdb::vector<duckdb::FusionColumn> columns = {{"D", duckdb::LogicalType::DATE, "DATE", true, false}};
	duckdb::vector<duckdb::column_t> scanned = {0};
	const auto split = duckdb::SplitFusionFilters(filters, columns, scanned);
	CHECK(split.where.empty() && split.local);
}

//! A small Fusion REST: invoices 1..total (Id, Status, Amount) with lines, each
//! invoice Id having Id % 4 of them. It answers the Id conditions of a q= and
//! no others, so a missing local filter shows as extra rows; expanded lines of
//! invoice 3 come cut, and those of 7 not at all.
class RestServer : public FusionTransport {
public:
	RestServer(Script &script_p, int total_p) : script(script_p), total(total_p) {
	}
	std::string Execute(const std::string &, const RequestContext &) override {
		return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
	}

	std::string GetRest(const std::string &url, const RequestContext &) override {
		const auto request = Decode(url);
		script.executed_sql.push_back(request);
		const std::string base = "/fscmRestApi/resources/latest/";
		if (request.find("metadataMode=list") != std::string::npos) {
			if (request.find("crmRestApi") != std::string::npos) {
				throw ofquack::PermanentError("HTTP 404");
			}
			return request.find("fscmRestApi") != std::string::npos
			           ? "{\"Resources\":{\"invoices\":{},\"balances\":{},\"pairs\":{}}}"
			           : "{\"Resources\":{\"workers\":{}}}";
		}
		if (request == base + "invoices/describe") {
			return R"({"Resources":{"invoices":{"attributes":[{"name":"Id","type":"integer","queryable":true},
			    {"name":"Status","type":"string","queryable":true},{"name":"Amount","type":"number","queryable":true},
			    {"name":"Blob","type":"attachment"}],
			    "collection":{"finders":[{"name":"PrimaryKey","attributes":[{"name":"Id","type":"integer"}]},
			    {"name":"ByTerm","attributes":[{"name":"Term","type":"string","required":"Required"}]}]},
			    "children":{"lines":{"attributes":[{"name":"LineNumber","type":"integer","queryable":true},
			    {"name":"Item","type":"string","queryable":true}],
			    "collection":{"finders":[{"name":"PrimaryKey","attributes":[{"name":"LineNumber","type":"integer"}]}]},
			    "children":{"taxes":{"attributes":[{"name":"Tax","type":"string"}]}}}}}}})";
		}
		if (request == base + "balances/describe") {
			return R"({"Resources":{"balances":{"attributes":[{"name":"Total","type":"string"}],
			    "collection":{"finders":[{"name":"ByLedger","attributes":[{"name":"Ledger","type":"string",
			    "required":"Required"}]}]}}}})";
		}
		if (request == base + "pairs/describe") {
			return R"({"Resources":{"pairs":{"attributes":[{"name":"A","type":"integer","queryable":true},
			    {"name":"B","type":"integer","queryable":true}],"collection":{"finders":[{"name":"PrimaryKey",
			    "attributes":[{"name":"A","type":"integer"},{"name":"B","type":"integer"}]}]},
			    "children":{"kids":{"attributes":[{"name":"K","type":"string"}]}}}}})";
		}
		if (request.rfind(base + "balances", 0) == 0) {
			throw ofquack::PermanentError("HTTP 400: Please use one of supported finders: ByLedger");
		}
		const auto lines = request.find("/child/lines");
		if (lines != std::string::npos) {
			const auto from = request.find("/opaque") + 7;
			const int id = std::atoi(request.c_str() + from);
			const auto taxes = request.find("/child/taxes");
			if (taxes != std::string::npos) {
				return Page({"{\"Tax\":\"T" + std::to_string(id) + "\"" + Links("opaque" + std::to_string(id) + "/child/lines/z/child/taxes/y", "") + "}"}, request);
			}
			return Page(Lines(id, request.find("onlyData=true") == std::string::npos), request);
		}
		const bool expand = request.find("expand=lines") != std::string::npos;
		const bool data_only = request.find("onlyData=true") != std::string::npos;
		std::vector<std::string> rows;
		for (int id = 1; id <= total; id++) {
			if (!Matches(Param(request, "q"), id)) {
				continue;
			}
			auto row = "{\"Id\":" + std::to_string(id) + ",\"Status\":\"" + (id % 2 ? "Open" : "Paid") +
			           "\",\"Amount\":" + std::to_string(id) + ".5";
			if (expand && id != 7) {
				auto nested = Lines(id, false);
				const bool cut = id == 3;
				if (cut) {
					nested.resize(1);
				}
				if (id == 1006) {
					nested[1] = nested[0]; // the right count, with one line twice and one lost
				}
				row += ",\"lines\":{\"items\":[" + Join(nested) + "],\"count\":" + std::to_string(nested.size()) +
				       ",\"hasMore\":" + (cut ? "true" : "false") + Links("opaque" + std::to_string(id) + "/child/lines", "") + "}";
			}
			rows.push_back(row + (data_only ? "" : Links("opaque" + std::to_string(id), "lines")) + "}");
		}
		return Page(rows, request);
	}

	static std::string Param(const std::string &request, const std::string &name) {
		const auto at = request.find(name + "=");
		return at == std::string::npos ? "" : request.substr(at + name.size() + 1, request.find('&', at) - at - name.size() - 1);
	}

private:
	static std::string Decode(const std::string &url) {
		std::string out;
		for (size_t i = 0; i < url.size(); i++) {
			if (url[i] == '%') {
				out += static_cast<char>(std::stoi(url.substr(i + 1, 2), nullptr, 16));
				i += 2;
			} else {
				out += url[i];
			}
		}
		return out;
	}
	static bool Matches(const std::string &q, int id) {
		size_t at = 0;
		while (at < q.size()) {
			auto end = q.find(" and ", at);
			end = end == std::string::npos ? q.size() : end;
			const auto term = q.substr(at, end - at);
			at = end + 5;
			if (term.rfind("Id in (", 0) == 0) {
				if (("," + term.substr(7, term.size() - 8) + ",").find("," + std::to_string(id) + ",") == std::string::npos) {
					return false;
				}
			} else if (term.rfind("Id ", 0) == 0) {
				const auto space = term.find(' ', 3);
				const auto op = term.substr(3, space - 3);
				const auto value = std::stoll(term.substr(space + 1));
				if ((op == ">" && id <= value) || (op == ">=" && id < value) || (op == "<" && id >= value) ||
				    (op == "<=" && id > value) || (op == "=" && id != value)) {
					return false;
				}
			}
		}
		return true;
	}
	static std::string Links(const std::string &self, const std::string &child) {
		const std::string base = "https://fusion.example.com:443/fscmRestApi/resources/11/invoices/";
		return ",\"links\":[{\"rel\":\"self\",\"href\":\"" + base + self + "\"}" +
		       (child.empty() ? "" : ",{\"rel\":\"child\",\"name\":\"" + child + "\",\"href\":\"" + base + self + "/child/" + child + "\"}") + "]";
	}
	static std::vector<std::string> Lines(int id, bool links) {
		std::vector<std::string> lines;
		for (int line = 1; line <= id % 4; line++) {
			lines.push_back("{\"LineNumber\":" + std::to_string(line) + ",\"Item\":\"" + std::to_string(id) + "-" + std::to_string(line) + "\"" +
			                (links ? Links("opaque" + std::to_string(id * 10 + line) + "/child/lines/z", "taxes") : "") + "}");
		}
		return lines;
	}
	static std::string Join(const std::vector<std::string> &rows) {
		std::string out;
		for (const auto &row : rows) {
			out += (out.empty() ? "" : ",") + row;
		}
		return out;
	}
	static std::string Page(const std::vector<std::string> &rows, const std::string &request) {
		const auto offset = static_cast<size_t>(std::atoi(Param(request, "offset").c_str()));
		const auto limit = static_cast<size_t>(std::atoi(Param(request, "limit").c_str()));
		const auto from = std::min(offset, rows.size());
		const auto to = std::min(from + limit, rows.size());
		const std::vector<std::string> page(rows.begin() + static_cast<long>(from), rows.begin() + static_cast<long>(to));
		return "{\"items\":[" + Join(page) + "],\"count\":" + std::to_string(page.size()) + ",\"hasMore\":" +
		       (to < rows.size() ? "true" : "false") + ",\"offset\":" + std::to_string(offset) + ",\"totalResults\":" +
		       std::to_string(rows.size()) + "}";
	}

	Script &script;
	int total;
};

struct RestFixture {
	Script script;
	ScopedTransportFactory installed;
	DuckDB db {nullptr};
	Connection connection {db};

	explicit RestFixture(int total = 1200)
	    : installed([this, total](const FusionConfig &) { return std::make_shared<RestServer>(script, total); }) {
		ResetCache();
		CreateSecret(connection);
		RunQuery(connection, "SELECT * FROM fusion_scanner_cache_invalidate()");
		Attach(connection);
		script.executed_sql.clear();
	}
	std::string Ask(const std::string &sql) {
		script.executed_sql.clear();
		auto result = connection.Query(sql);
		if (result->HasError()) {
			return "error: " + result->GetError();
		}
		std::string out;
		for (idx_t row = 0; row < result->RowCount(); row++) {
			for (idx_t column = 0; column < result->ColumnCount(); column++) {
				out += (column ? "," : row ? " " : "") + result->GetValue(column, row).ToString();
			}
		}
		return out;
	}
	bool Sent(const std::string &text) const {
		for (const auto &request : script.executed_sql) {
			if (request.find(text) != std::string::npos) {
				return true;
			}
		}
		return false;
	}
};

void TestRestSchemas() {
	RestFixture rest;
	CHECK(rest.Ask("SELECT count(*) FROM duckdb_schemas() WHERE database_name = 'fus' AND schema_name LIKE 'rest%'") == "3");
	CHECK(rest.script.executed_sql.empty());
	CHECK(rest.Ask("SELECT schema_name, resource_name, error FROM oracle_fusion_rest_resources()") ==
	      "rest,balances,NULL rest,invoices,NULL rest,pairs,NULL rest_hcm,workers,NULL rest_crm,NULL,HTTP 404");
	const std::string tables = "SELECT string_agg(table_name, ' ' ORDER BY table_name) FROM duckdb_tables() WHERE "
	                           "database_name = 'fus' AND schema_name = 'rest'";
	CHECK(rest.Ask(tables) == "balances invoices pairs");
	// Pages after the last key; the sum proves none is repeated or missed.
	CHECK(rest.Ask("SELECT count(*), sum(Id), max(Amount) FROM fus.rest.INVOICES") == "1200,720600,1200.5000000000");
	CHECK(rest.Sent("Id > 1000") && !rest.Sent("offset="));
	// Described now, so its children are listed.
	CHECK(rest.Ask(tables) == "balances invoices invoices__lines invoices__lines__taxes pairs");
	CHECK(rest.Ask("SELECT * FROM fus.rest.invoicez").rfind("error", 0) == 0);
	CHECK(rest.Ask("SELECT * FROM fus.rest.invoices__linez").rfind("error", 0) == 0);
	CHECK(rest.Ask("CREATE SCHEMA fus.more").rfind("error", 0) == 0);
	// An attachment is named, not read.
	CHECK(rest.Ask("EXPLAIN SELECT * FROM fus.rest.invoices").find("Blob (attachment)") != std::string::npos);
}

//! What is sent only narrows: the answer is the same with the filters kept here.
void TestRestFiltersAreAppliedTwice() {
	RestFixture rest;
	for (const auto *where : {"Id = 7", "Id IN (5, 900, 901)", "Id BETWEEN 10 AND 20", "Status = 'Open' AND Id < 10",
	                          "Status = ''", "Status = 'O''Neil'", "Status LIKE 'O%' AND Id < 8", "Id = 3 OR Amount = 8.5",
	                          "Amount > 1195.5", "Status IS NULL", "Status <> 'Open' AND Id <= 6", "Id IN (1, NULL)"}) {
		const auto sent = rest.Ask(std::string("SELECT Id FROM fus.rest.invoices WHERE ") + where + " ORDER BY 1");
		const auto control = rest.Ask(std::string("SELECT Id FROM (SELECT * FROM fus.rest.invoices LIMIT 100000) WHERE ") + where + " ORDER BY 1");
		CHECK(sent == control);
	}
	rest.Ask("SELECT Amount FROM fus.rest.invoices WHERE Status = 'Open' AND Id < 10");
	CHECK(rest.Sent("Status = 'Open'") && rest.Sent("Id < 10") && rest.Sent("fields=Status,Id,Amount&"));
	rest.Ask("SELECT Id FROM fus.rest.invoices WHERE Status = ''");
	CHECK(!rest.Sent("Status"  " = "));
	rest.Ask("SELECT Id FROM fus.rest.invoices WHERE Status = 'O''Neil'");
	CHECK(!rest.Sent("Neil"));
}

//! The keys of a join narrow the read of its other side, and change no row.
void TestRestJoinSendsItsKeys() {
	RestFixture rest;
	RunQuery(rest.connection, "CREATE TABLE keys AS SELECT unnest([3, 3, 700, 5000, NULL])::BIGINT k");
	CHECK(rest.Ask("SELECT i.Id FROM fus.rest.invoices i JOIN keys ON i.Id = k ORDER BY 1") == "3 3 700");
	CHECK(rest.Sent("Id in (3,700") || rest.Sent("Id >= 3"));
	CHECK(rest.Ask("SELECT k, i.Id FROM keys LEFT JOIN fus.rest.invoices i ON i.Id = k ORDER BY 1 NULLS LAST") ==
	      "3,3 3,3 700,700 5000,NULL NULL,NULL");
	CHECK(rest.Ask("SELECT count(*) FROM fus.rest.invoices i LEFT JOIN keys ON i.Id = k") == "1201");
	CHECK(rest.Ask("SELECT count(*) FROM fus.rest.invoices i WHERE Id NOT IN (SELECT k FROM keys WHERE k IS NOT NULL)") == "1198");
	RunQuery(rest.connection, "CREATE TABLE many AS SELECT range * 3 + 1 AS k FROM range(300)");
	CHECK(rest.Ask("SELECT count(*), sum(Id) FROM fus.rest.invoices i JOIN many ON i.Id = k") == "300,134850");
	CHECK(rest.Sent("Id in (") && rest.script.executed_sql.size() == 3);
}

void TestRestChildrenOfGivenParents() {
	RestFixture rest;
	const std::string lines = "SELECT __parent_Id, LineNumber, Item FROM fus.rest.invoices__lines WHERE ";
	// Three's lines come cut and seven's not at all: both are read again whole.
	CHECK(rest.Ask(lines + "__parent_Id IN (2, 3, 4, 7) ORDER BY ALL") ==
	      "2,1,2-1 2,2,2-2 3,1,3-1 3,2,3-2 3,3,3-3 7,1,7-1 7,2,7-2 7,3,7-3");
	CHECK(rest.Sent("expand=lines") && rest.Sent("fields=Id;lines:LineNumber,Item"));
	CHECK(!rest.Sent("in (2,3,4,7) and Id in"));
	CHECK(rest.Sent("/invoices/opaque3/child/lines") && rest.Sent("/invoices/opaque7/child/lines"));
	// The same line number under two parents is no repetition; a filter on the child is kept.
	CHECK(rest.Ask(lines + "__parent_Id IN (2, 3) AND LineNumber = 2 ORDER BY ALL") == "2,2,2-2 3,2,3-2");
	RunQuery(rest.connection, "CREATE TABLE parents AS SELECT unnest([2, 2, 4, 5000])::BIGINT id");
	CHECK(rest.Ask("SELECT p.id, l.Item FROM parents p JOIN fus.rest.invoices__lines l ON l.__parent_Id = p.id ORDER BY ALL") ==
	      "2,2-1 2,2-1 2,2-2 2,2-2");
	CHECK(rest.Ask("SELECT p.id, l.Item FROM parents p LEFT JOIN fus.rest.invoices__lines l ON l.__parent_Id = p.id ORDER BY ALL") ==
	      "2,2-1 2,2-1 2,2-2 2,2-2 4,NULL 5000,NULL");
	CHECK(rest.Ask("SELECT count(*) FROM fus.rest.invoices i JOIN fus.rest.invoices__lines l ON l.__parent_Id = i.Id WHERE i.Id IN (2, 3)") == "5");
	CHECK(rest.Ask("SELECT count(*) FROM parents p JOIN fus.rest.invoices__lines l ON l.__parent_Id = p.id WHERE p.id < 0") == "0");
	// Without parents, or with too many, nothing is read piecemeal.
	CHECK(rest.Ask(lines + "__parent_Id = 1006").find("repeats a row") != std::string::npos);
	CHECK(rest.Ask("SELECT * FROM fus.rest.invoices__lines").find("__parent_Id IN") != std::string::npos);
	CHECK(rest.Ask("SELECT * FROM fus.rest.invoices__lines WHERE __parent_Id IS NOT NULL").find("__parent_Id IN") != std::string::npos);
	CHECK(rest.Ask("SELECT count(*) FROM fus.rest.invoices__lines WHERE __parent_Id > 0").find("rest_max_parents") != std::string::npos);
	// The second level follows the links of the first.
	CHECK(rest.Ask("SELECT __parent_Id, __parent_lines_LineNumber, Tax FROM fus.rest.invoices__lines__taxes WHERE __parent_Id = 2 ORDER BY ALL") ==
	      "2,1,T21 2,2,T22");
	CHECK(rest.Ask("SELECT * FROM fus.rest.pairs__kids WHERE __parent_A = 1").find("key is not one attribute") != std::string::npos);
}

void TestRestFinders() {
	RestFixture rest;
	CHECK(rest.Ask("SELECT count(*) FROM oracle_fusion_rest('invoices', finder := 'ByTerm', params := {'Term': 'a'}) WHERE Id <= 3") == "3");
	CHECK(rest.Sent("finder=ByTerm;Term=a") && !rest.Sent("q="));
	CHECK(rest.Ask("SELECT * FROM oracle_fusion_rest('invoices', finder := 'ByTerm')").find("needs Term") != std::string::npos);
	CHECK(rest.Ask("SELECT * FROM oracle_fusion_rest('invoices', finder := 'ByTerm', params := {'Term': NULL})").find("empty") != std::string::npos);
	CHECK(rest.script.executed_sql.empty());
	const auto refused = rest.Ask("SELECT * FROM fus.rest.balances");
	CHECK(refused.find("finder := 'ByLedger', params := {'Ledger': ...}") != std::string::npos);
	CHECK(rest.Ask("SELECT name, required FROM oracle_fusion_rest_describe('invoices') WHERE kind = 'parameter'") == "ByTerm.Term,true");
	CHECK(rest.Ask("SELECT name FROM oracle_fusion_rest_describe('invoices__lines') WHERE is_key") == "LineNumber");
	CHECK(rest.Ask("SELECT * FROM oracle_fusion_rest('rest_x.invoices')").find("rest_hcm") != std::string::npos);
}

//! An attached catalog lists the RODS views in a schema of their own and reads
//! one like any table, through BOSS.
void TestRodsSchemaInAnAttachedCatalog() {
	ResetCache();
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::Get().Store("fusion.example.com", "aaa.bbb.ccc", "", 3600);
	StoreBossToken();
	Script script;
	auto installed = ScopedTransportFactory([&script](const FusionConfig &) {
		return std::make_shared<RodsTransport>(script, 20, false, 1000000,
		                                       "[{\"C0\":20,\"C1\":\"2026-12-09\"}]");
	});
	DuckDB db(nullptr);
	Connection connection(db);
	RunQuery(connection, "CREATE SECRET r (TYPE oracle_fusion, PROVIDER browser, ENDPOINT "
	                     "'https://fusion.example.com/xmlpserver/services/ExternalReportWSSService?WSDL', "
	                     "REPORT_PATH '/r.xdo', BOSS_POD 'p1')");
	RunQuery(connection, "ATTACH 'r' AS f (TYPE oracle_fusion)");
	auto listed = RunQuery(connection, "SELECT view_name, module FROM oracle_fusion_rods_views(secret := 'r')");
	CHECK(listed->RowCount() == 1 && listed->GetValue(0, 0).ToString() == "journalLinesExtract");
	auto tables = RunQuery(connection, "SELECT table_name FROM duckdb_tables() WHERE database_name = 'f' AND "
	                                   "schema_name = 'rods'");
	CHECK(tables->RowCount() == 1 && tables->GetValue(0, 0).ToString() == "journalLinesExtract");
	auto counted = RunQuery(connection, "SELECT count(*), max(accountingDate) FROM f.rods.journalLinesExtract "
	                                    "WHERE periodName = 'Dec-26'");
	CHECK(counted->GetValue(0, 0).GetValue<int64_t>() == 20);
	CHECK(script.executed_sql.back().find("COUNT(*) AS C0") != std::string::npos);
	CHECK(script.executed_sql.back().find("u.periodNameValue = :s1") != std::string::npos);
	// EXPLAIN shows the BOSS request with the filter it carries.
	auto explained = RunQuery(connection, "EXPLAIN SELECT journalHeaderId FROM f.rods.journalLinesExtract WHERE periodName = 'Dec-26'");
	std::string bql;
	for (idx_t row = 0; row < explained->RowCount(); row++) {
		bql += explained->GetValue(1, row).ToString();
	}
	CHECK(bql.find("BOSS request") != std::string::npos);
	CHECK(bql.find("periodNameValue = :s1") != std::string::npos);
	// The BQL and its parameters apart from the request.
	CHECK(bql.find("BQL") != std::string::npos &&
	      bql.find("FROM rodsRows u WHERE u.periodNameValue = :s1 ORDER BY u.journalHeaderIdValue") != std::string::npos);
	CHECK(bql.find("Parameters: {\"s1\":\"Dec-26\"}") != std::string::npos);
	CHECK(bql.find("Not read: lineLabel (translatable)") != std::string::npos);
	// Its fields are the view's now.
	auto described = RunQuery(connection, "DESCRIBE f.rods.journalLinesExtract");
	CHECK(described->RowCount() == 4);
	// A name the listing does not hold is no view, and does not become one.
	CHECK(connection.Query("SELECT * FROM f.rods.journalLinesExtrakt")->HasError());
	auto still = RunQuery(connection, "SELECT count(*) FROM duckdb_tables() WHERE database_name = 'f' AND "
	                                  "schema_name = 'rods'");
	CHECK(still->GetValue(0, 0).GetValue<int64_t>() == 1);

	// Without BOSS_POD there is no rods schema.
	CreateSecret(connection, "plain");
	RunQuery(connection, "ATTACH 'plain' AS g (TYPE oracle_fusion)");
	auto schemas = RunQuery(connection, "SELECT count(*) FROM duckdb_schemas() WHERE database_name = 'g' AND "
	                                    "schema_name = 'rods'");
	CHECK(schemas->GetValue(0, 0).GetValue<int64_t>() == 0);
	ofquack::TokenCache::Get().Clear();
}


//! EXPLAIN shows what goes to Oracle and to BOSS, worked out from the final plan.
void TestExplainShowsWhatIsSent() {
	ResetCache();
	Script script;
	auto installed = InstallCatalog(script);
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	Attach(connection);
	const auto plan = [&](const std::string &sql) {
		auto result = RunQuery(connection, "EXPLAIN " + sql);
		std::string text;
		for (idx_t row = 0; row < result->RowCount(); row++) {
			text += result->GetValue(1, row).ToString();
		}
		return text;
	};
	const auto table = plan("SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID = 1 AND NAME > 'B'");
	CHECK(table.find("Oracle SQL") != std::string::npos);
	CHECK(table.find("\"JE_HEADER_ID\" = 1") != std::string::npos);
	// Ordered text stays with DuckDB (NLS_SORT), and the plan says so.
	CHECK(table.find("applied by DuckDB") != std::string::npos);
	const auto query = plan("SELECT * FROM oracle_fusion_query('SELECT NAME FROM T')");
	CHECK(query.find("SELECT NAME FROM T") != std::string::npos);
	// Nothing is sent to Oracle to EXPLAIN an attached table.
	const auto sent = script.executed_sql.size();
	plan("SELECT NAME FROM fus.main.GL_JE_HEADERS WHERE JE_HEADER_ID = 2");
	CHECK(script.executed_sql.size() == sent);
}


//! Each step of the setup, its outcome and what to do: here the JSON report is
//! missing and everything else answers.
void TestCheckSetupSaysWhatIsMissing() {
	struct SetupTransport : FusionTransport {
		explicit SetupTransport(std::string json_p) : json(std::move(json_p)) {
		}
		std::string Execute(const std::string &sql, const RequestContext &) override {
			if (!json.empty() && json != "false") {
				throw ofquack::ReportUnusableError("Report definition not found");
			}
			if (sql.find("nls_session_parameters") != std::string::npos) {
				return MakeSoapResponse(MakeReportXML(
				    "&lt;ROWSET&gt;&lt;ROW&gt;&lt;PARAMETER&gt;NLS_SORT&lt;/PARAMETER&gt;&lt;VALUE&gt;BINARY&lt;/VALUE&gt;&lt;/ROW&gt;"
				    "&lt;ROW&gt;&lt;PARAMETER&gt;NLS_COMP&lt;/PARAMETER&gt;&lt;VALUE&gt;BINARY&lt;/VALUE&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
			}
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;A&gt;ok&lt;/A&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));
		}
		std::string json;
	};
	ScopedTransportFactory installed(
	    [](const FusionConfig &config) { return std::make_shared<SetupTransport>(config.json_report); });
	DuckDB db(nullptr);
	Connection connection(db);
	CreateSecret(connection);
	auto result = RunQuery(connection, "SELECT step, status, detail FROM fusion_scanner_check_setup()");
	std::map<std::string, std::pair<std::string, std::string>> steps;
	for (idx_t row = 0; row < result->RowCount(); row++) {
		steps[result->GetValue(0, row).ToString()] = {result->GetValue(1, row).ToString(),
		                                              result->GetValue(2, row).ToString()};
	}
	CHECK(steps["secret"].first == "ok" && steps["credentials"].first == "ok" && steps["report"].first == "ok");
	CHECK(steps["json report"].first == "failed");
	CHECK(steps["json report"].second.find("RP_ARB2_V3.xdo") != std::string::npos);
	CHECK(steps["text order"].first == "ok" && steps["text order"].second == "NLS_SORT=BINARY, NLS_COMP=BINARY");
	CHECK(steps["boss"].first == "skipped");

	// EXPLAIN binds without running: nothing is asked.
	struct Counting : FusionTransport {
		std::string Execute(const std::string &, const RequestContext &) override {
			asked++;
			return MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"));
		}
		int asked = 0;
	};
	auto counting = std::make_shared<Counting>();
	{
		ScopedTransportFactory count_installed([counting](const FusionConfig &) { return counting; });
		RunQuery(connection, "EXPLAIN SELECT * FROM fusion_scanner_check_setup()");
	}
	CHECK(counting->asked == 0);

	// ATTACH takes the common options only, not another function's own.
	auto own = connection.Query("ATTACH 'fusion' AS x (TYPE oracle_fusion, refresh true)");
	CHECK(own->HasError() && own->GetError().find("refresh") != std::string::npos);

	// Without a secret every step after it says what it needs.
	DuckDB empty_db(nullptr);
	Connection empty(empty_db);
	auto none = RunQuery(empty, "SELECT status FROM fusion_scanner_check_setup() WHERE step = 'report'");
	CHECK(none->GetValue(0, 0).ToString() == "skipped");
}

struct TestCase {
	const char *name;
	void (*run)();
};

const TestCase TESTS[] = {
    {"scan returns rows in select order", TestScanReturnsRowsInSelectOrder},
    {"secret supplies the connection", TestSecretSuppliesTheConnection},
    {"json model rows are typed", TestJsonModelRowsAreTyped},
    {"secret redacts credentials", TestSecretRedactsCredentials},
    {"named parameters override the secret", TestNamedParametersOverrideTheSecret},
    {"soap fault becomes an error", TestSoapFaultBecomesAnError},
    {"all_varchar keeps nulls null", TestAllVarcharKeepsNullsNull},
    {"transport failures carry stable codes", TestTransportFailuresCarryStableCodes},
    {"cancellation is an interrupt", TestCancellationIsAnInterrupt},
    {"html login page becomes an error", TestHtmlLoginPageBecomesAnError},
    {"empty result is an error", TestEmptyResultIsAnErrorRatherThanAGuessedSchema},
    {"missing column becomes null", TestMissingColumnBecomesNull},
    {"nulls survive above the scan", TestNullsSurviveAboveTheScan},
    {"scan emits more than one vector", TestScanEmitsMoreThanOneVector},
    {"transport failure surfaces as query error", TestTransportFailureSurfacesAsQueryError},
    {"missing secret is explained", TestMissingSecretIsExplained},
    {"ambiguous secret is reported", TestAmbiguousSecretIsReported},
    {"named secret is selected", TestNamedSecretIsSelected},
    {"unknown secret is reported", TestUnknownSecretIsReported},
    {"fetch size is validated", TestFetchSizeIsValidated},
    {"unknown auth mode is reported", TestUnknownAuthModeIsReported},
    {"secret with no credential names both possibilities", TestSecretWithNoCredentialNamesBothPossibilities},
    {"metadata failure shows what arrived", TestMetadataFailureShowsWhatArrived},
    {"bare host endpoint is completed", TestBareHostEndpointIsCompleted},
    {"full endpoint is left alone", TestFullEndpointIsLeftAlone},
    {"paging fetches every row in exactly the right number of requests", TestPagingFetchesEveryRowInExactlyTheRightNumberOfRequests},
    {"a short first page is confirmed, not assumed", TestShortFirstPageIsConfirmed},
    {"a paged statement is ordered", TestPagedStatementIsOrdered},
    {"a statement with its own order is not wrapped", TestStatementWithItsOwnOrderIsNotWrapped},
    {"order skips columns oracle refuses to sort", TestOrderSkipsColumnsOracleRefusesToSort},
    {"stable paging can be turned off", TestStablePagingCanBeTurnedOff},
    {"a repeated page is refused", TestARepeatedPageIsRefused},
    {"a truncated page is continued from", TestTruncatedPageIsContinuedFrom},
    {"a truncated response without paging is an error", TestTruncatedResponseWithoutPagingIsAnError},
    {"exactly full page costs one extra request", TestExactlyFullPageCostsOneExtraRequest},
    {"paging can be disabled", TestPagingCanBeDisabled},
    {"statement with its own limit is not rewritten", TestStatementWithItsOwnLimitIsNotRewritten},
    {"types are inferred from the first page", TestTypesAreInferredFromTheFirstPage},
    {"all_varchar disables inference", TestAllVarcharDisablesInference},
    {"contradicting value becomes null", TestValueThatContradictsTheInferredTypeBecomesNull},
    {"nulls in typed columns", TestNullsInTypedColumns},
    {"hint survives to the wire", TestHintSurvivesToTheWire},
    {"list tables", TestListTables},
    {"truncated page does not end the listing", TestTruncatedPageDoesNotEndTheListing},
    {"empty page is retried on a fresh session", TestEmptyPageIsRetriedOnAFreshSession},
    {"short listing is reported rather than cached", TestShortListingIsReportedRatherThanCached},
    {"unverified listing is not cached", TestUnverifiedListingIsNotCached},
    {"second listing costs nothing", TestSecondListingCostsNothing},
    {"an empty column list is cached", TestAnEmptyColumnListIsCached},
    {"refresh bypasses the cache", TestRefreshBypassesTheCache},
    {"invalidate forces a refetch", TestInvalidateForcesARefetch},
    {"invalidate removes expected count and order keys", TestInvalidateRemovesExpectedCountAndOrderKeys},
    {"columns of table and view", TestColumnsOfTableAndView},
    {"metadata short page ends immediately", TestMetadataShortPageEndsImmediately},
    {"metadata column page size controls query and completion", TestMetadataColumnPageSizeControlsQueryAndCompletion},
    {"metadata truncated short page continues", TestMetadataTruncatedShortPageContinues},
    {"unconstrained number is double", TestUnconstrainedNumberIsDouble},
    {"unknown table is reported", TestUnknownTableIsReported},
    {"cache status reports mode", TestCacheStatusReportsMode},
    {"population mutex is released after its users", TestPopulationMutexIsReleasedAfterItsUsers},
    {"cache status does not call unknown complete", TestCacheStatusDoesNotCallUnknownComplete},
    {"cache is keyed by endpoint", TestCacheIsKeyedByEndpoint},
    {"credentials stay with their host", TestCredentialsStayWithTheirHost},
    {"cache is keyed by principal", TestCacheIsKeyedByPrincipal},
    {"secret schema reaches the dictionary queries", TestSecretSchemaReachesTheDictionaryQueries},
    {"declared columns", TestDeclaredColumns},
    {"cast error mode in query function", TestCastErrorModeInQueryFunction},
    {"cast error mode in attached catalog", TestCastErrorModeInAttachedCatalog},
    {"secured views rewrite is applied", TestSecuredViewsRewriteIsApplied},
    {"secured views is off by default", TestSecuredViewsIsOffByDefault},
    {"attach options reach the scan", TestAttachOptionsReachTheScan},
    {"equal pages are not a repeated page", TestEqualPagesAreNotARepeatedPage},
    {"attached view may repeat rows", TestAttachedViewMayRepeatRows},
    {"empty clob is not null", TestEmptyClobIsNotNull},
    {"declared columns do not narrow the order", TestDeclaredColumnsDoNotNarrowTheOrder},
    {"configured token is what is sent", TestConfiguredTokenIsWhatIsSent},
    {"oauth token is requested, kept and renewed", TestOAuthTokenIsRequestedKeptAndRenewed},
    {"oauth secret reaches the client", TestOAuthSecretReachesTheClient},
    {"absent column does not shift the order", TestAbsentColumnDoesNotShiftTheOrder},
    {"request is sent as who attached", TestRequestIsSentAsWhoAttached},
    {"tie on the sortable columns is refused", TestTieOnTheSortableColumnsIsRefused},
    {"json model orders by position", TestJsonModelOrdersByPosition},
    {"wide statement is ordered by position", TestWideStatementIsOrderedByPosition},
    {"one result is one person's", TestOneResultIsOnePersons},
    {"prepared statement reads again", TestPreparedStatementReadsAgain},
    {"linguistic sort is refused", TestLinguisticSortIsRefused},
    {"attach belongs to who attached it", TestAttachBelongsToWhoAttachedIt},
    {"scans keep their own session", TestScansKeepTheirOwnSession},
    {"attach reads the secured view", TestAttachReadsTheSecuredView},
    {"attach costs no requests", TestAttachCostsNoRequests},
    {"attached catalog honours metadata page size", TestAttachedCatalogHonoursMetadataPageSize},
    {"select from attached table", TestSelectFromAttachedTable},
    {"projection reaches the statement", TestProjectionReachesTheStatement},
    {"count star reads one column and emits none", TestCountStarReadsOneColumnAndEmitsNone},
    {"unique indexes arrive grouped and narrowest first", TestUniqueIndexesArriveGroupedAndNarrowestFirst},
    {"table is found after the schema was listed", TestTableIsFoundAfterTheSchemaWasListed},
    {"attached scan orders by the primary key", TestAttachedScanOrdersByThePrimaryKey},
    {"a LIMIT without ORDER BY is one unordered request", TestLimitWithoutOrderIsOneUnorderedRequest},
    {"attached entry rejects invalidated metadata", TestAttachedEntryRejectsInvalidatedMetadata},
    {"retained catalog columns survive invalidation", TestRetainedCatalogColumnsSurviveInvalidation},
    {"nulls survive above an attached scan", TestNullsSurviveAboveAnAttachedScan},
    {"filter pushdown is on by default", TestFilterPushdownIsOnByDefault},
    {"filter pushdown can be turned off", TestFilterPushdownCanBeTurnedOff},
    {"join keys reach oracle", TestJoinKeysReachOracle},
    {"aggregates are computed by fusion", TestAggregatesAreComputedByFusion},
    {"untranslatable filter is applied by the scan", TestUntranslatableFilterIsAppliedByTheScan},
    {"attached catalog is read-only", TestAttachedCatalogIsReadOnly},
    {"listed but undescribable table is explained", TestListedButUndescribableTableIsExplained},
    {"unknown table in attached catalog", TestUnknownTableInAttachedCatalog},
    {"show tables lists every table in the dictionary", TestShowTablesListsEveryTableInTheDictionary},
    {"cache warm", TestCacheWarm},
    {"cache warm pattern and limit", TestCacheWarmPatternAndLimit},
    {"cache warm pattern escape and page size", TestCacheWarmPatternEscapeAndPageSize},
    {"cache warm records empty table columns", TestCacheWarmRecordsEmptyTableColumns},
    {"cache warm keeps view columns when it fails", TestCacheWarmKeepsViewColumnsWhenItFails},
    {"cache warm names the missing count", TestCacheWarmNamesTheMissingCount},
    {"browser secret is created without signing in", TestBrowserSecretIsCreatedWithoutSigningIn},
    {"browser secret holds no credential", TestBrowserSecretHoldsNoCredential},
    {"sso status without token", TestSsoStatusWithoutToken},
    {"cache status without browser principal is unknown", TestCacheStatusWithoutBrowserPrincipalIsUnknown},
    {"bearer query without token explains how to sign in", TestBearerQueryWithoutTokenExplainsHowToSignIn},
    {"bearer token from secret is used", TestBearerTokenFromSecretIsUsed},
    {"sso status never prints the token", TestSsoStatusNeverPrintsTheToken},
    {"sso logout discards the token", TestSsoLogoutDiscardsTheToken},
    {"cached token is used for queries", TestCachedTokenIsUsedForQueries},
    {"rods read sends what boss can apply", TestRodsReadSendsWhatBossCanApply},
    {"rods days are ranges", TestRodsDaysAreRanges},
    {"rods pages by key", TestRodsPagesByKey},
    {"rods large page cut short is not the end", TestRodsLargePageCutShortIsNotTheEnd},
    {"rods aggregates go to boss", TestRodsAggregatesGoToBoss},
    {"catalog refuses every write", TestCatalogRefusesEveryWrite},
    {"refresh during a listing is an ordinary error", TestRefreshDuringAListingIsAnOrdinaryError},
    {"rods without boss token says how to sign in", TestRodsWithoutBossTokenSaysHowToSignIn},
    {"rods repeated key is an error", TestRodsRepeatedKeyIsAnError},
    {"text filters go only to varchar2", TestTextFiltersGoOnlyToVarchar2},
    {"null matching join sends no keys", TestNullMatchingJoinSendsNoKeys},
    {"prepared on empty result finds its lobs", TestPreparedOnEmptyResultFindsItsLobs},
    {"prepared metadata is only for who read it", TestPreparedMetadataIsOnlyForWhoReadIt},
    {"lossy columns are filtered here", TestLossyColumnsAreFilteredHere},
    {"dictionary failures are translated", TestDictionaryFailuresAreTranslated},
    {"bc dates are filtered here", TestBcDatesAreFilteredHere},
    {"inferred types lose nothing", TestInferredTypesLoseNothing},
    {"column first seen on a later page is an error", TestColumnFirstSeenOnALaterPageIsAnError},
    {"prepared run with a new column is an error", TestPreparedRunWithANewColumnIsAnError},
    {"prepared json run with other columns is an error", TestPreparedJsonRunWithOtherColumnsIsAnError},
    {"cut listing page is continued", TestCutListingPageIsContinued},
    {"cut metadata answer is an error", TestCutMetadataAnswerIsAnError},
    {"rods schema in an attached catalog", TestRodsSchemaInAnAttachedCatalog},
    {"rest schemas", TestRestSchemas},
    {"rest filters are applied twice", TestRestFiltersAreAppliedTwice},
    {"rest join sends its keys", TestRestJoinSendsItsKeys},
    {"rest children of given parents", TestRestChildrenOfGivenParents},
    {"rest finders", TestRestFinders},
    {"explain shows what is sent", TestExplainShowsWhatIsSent},
    {"check setup says what is missing", TestCheckSetupSaysWhatIsMissing},
};

} // namespace

// With an argument, runs only the tests whose name contains it.
int main(int argc, char **argv) {
	const std::string wanted = argc > 1 ? argv[1] : "";
	size_t ran = 0;
	// Asked once per process and person; the tests that need it turn it on.
	duckdb::SkipSortCheckForTesting(true);
	for (const auto &test : TESTS) {
		if (!wanted.empty() && std::string(test.name).find(wanted) == std::string::npos) {
			continue;
		}
		std::cout << "  " << test.name << std::endl;
		test.run();
		ran++;
	}
	std::cout << ran << " adapter tests passed" << std::endl;
	return 0;
}

#include "ofquack/fusion_query_function.hpp"

#include <algorithm>
#include <cstdint>

#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "ofquack/error_codes.hpp"
#include "ofquack/error_decoder.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/function_docs.hpp"
#include "ofquack/metadata_cache.hpp"
#include "ofquack/report_call.hpp"
#include "ofquack/secured_views.hpp"
#include "ofquack/sql_rewrite.hpp"
#include "ofquack/sql_text.hpp"
#include "ofquack/transport.hpp"
#include "ofquack/type_inference.hpp"
#include "ofquack/xml_report.hpp"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace duckdb {

namespace {

struct FusionQueryBindData : public TableFunctionData {
	ofquack::FusionConfig config;
	FusionScanOptions options;
	//! The statement as normalised, which is what actually goes to Fusion.
	string sql;
	//! `sql` with whatever ordering paging needs, which is what pages after the
	//! first are cut from. Equal to `sql` when it already carries an ORDER BY,
	//! when paging is off, or when stable paging was turned off.
	string paged_sql;
	//! True when `paged_sql` differs from `sql`, so the first page -- fetched
	//! unordered during bind, because the schema had to come from somewhere --
	//! has to be taken again under the ordering before any row is emitted.
	bool first_page_needs_reordering = false;
	vector<string> columns;
	vector<LogicalType> column_types;
	//! The first page, fetched during bind because the schema comes from it.
	ofquack::ParsedReport first_page;
	//! False when the statement carries its own OFFSET/FETCH or uses ROWNUM, in
	//! which case the first page is the whole result.
	bool paginate = false;
	//! Created once and shared with the scan, so every page of one result runs
	//! over the same connection and keeps the BI Publisher session cookie.
	//! std:: is explicit: inside namespace duckdb an unqualified shared_ptr is
	//! duckdb's own, which does not accept a std::shared_ptr.
	std::shared_ptr<ofquack::FusionTransport> transport;
	std::shared_ptr<ofquack::ScanSession> session = std::make_shared<ofquack::ScanSession>();
	//! Whom every page is asked as: read once, so one result is one person's.
	string principal;
	//! The query that bound this, whose first page is the one kept.
	idx_t bound_in_query = 0;
	//! Types read off the first page rather than declared with columns :=.
	bool inferred = false;
};

struct FusionQueryGlobalState : public GlobalTableFunctionState {
	ofquack::ParsedReport page;
	//! The columns of the order this scan added; empty when it added none.
	std::vector<string> order_columns;
	//! True when that order is by position because the names would not fit.
	bool by_position = false;
	//! The statement pages are cut from. Starts as the bind's choice and is
	//! replaced here if Oracle refuses that order, since bind data is shared
	//! and read-only by the time a scan runs.
	string paged_sql;
	idx_t offset_in_page = 0;
	//! Rows already handed to DuckDB, which is also the OFFSET of the next page.
	idx_t rows_emitted = 0;
	bool more_pages = false;
	//! Whether OFFSET was seen to be honoured; see RefuseIgnoredOffset.
	bool offset_honoured = false;

	idx_t MaxThreads() const override {
		// One BI Publisher session at a time: they are expensive and the server
		// accumulates them.
		return 1;
	}
};

std::string ExecuteOrThrow(const FusionQueryBindData &bind_data, const std::string &sql, ClientContext &context);
ofquack::ParsedReport ParseResponseOrThrow(const std::string &soap_xml, const std::string &sql);

//! Runs one statement, translating the transport's exceptions into DuckDB's.
//!
//! Without this every failure surfaced as a bare "Invalid Error", which tells
//! the user nothing about whether to fix their query, their credentials or
//! their network. Cancellation is wired to the same flag Ctrl-C sets, so a
//! query stuck on a slow report can be interrupted.
std::string ExecuteOrThrow(const FusionQueryBindData &bind_data, const std::string &sql, ClientContext &context) {
	ofquack::RequestContext request_context;
	request_context.is_cancelled = [&context]() { return context.IsInterrupted(); };
	request_context.session = bind_data.session;
	PinTo(request_context, bind_data.principal);

	try {
		return bind_data.transport->Execute(sql, request_context);
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error, sql);
	}
}

//! Turns a SOAP response into rows, reporting a fault as an error rather than
//! as an empty result. Silently returning no rows is how a permissions problem
//! or a bad table name used to look exactly like a query that matched nothing.
ofquack::ParsedReport ParseResponseOrThrow(const std::string &soap_xml, const std::string &sql) {
	try {
		return ofquack::ParseRows(ofquack::ExtractReportXML(soap_xml));
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error, sql);
	} catch (const std::runtime_error &parse_error) {
		const auto reported = ofquack::DescribeFailure(soap_xml);
		if (!reported.empty()) {
			throw IOException(WithErrorCode(ofquack::error_code::QUERY_REJECTED),
			                  "Oracle Fusion rejected the query: %s\nSQL: %s", reported, sql);
		}
		throw IOException(WithErrorCode(ofquack::error_code::UNAVAILABLE),
		                  "Could not read the Oracle Fusion report response: %s\nSQL: %s", parse_error.what(), sql);
	}
}

//! Fetches one page of `base_sql`. `offset` is ignored when it cannot be paged.
ofquack::ParsedReport FetchPageOf(const FusionQueryBindData &bind_data,
                                  const string &base_sql, ClientContext &context, idx_t offset) {
	const auto statement =
	    bind_data.paginate ? ofquack::ApplyPagination(base_sql, offset, bind_data.options.fetch_size) : base_sql;
	return ParseResponseOrThrow(ExecuteOrThrow(bind_data, statement, context), statement);
}

//! The first page, as bind and a later execution of a prepared statement take it.
ofquack::ParsedReport FetchFirstPage(const FusionQueryBindData &bind_data, ClientContext &context) {
	auto page = FetchPageOf(bind_data, bind_data.sql, context, 0);
	if (page.truncated && !bind_data.paginate) {
		// A paged scan carries on from the rows it received, so a cut costs it
		// nothing but a request. With paging off there is no carrying on: the
		// rows past the cut are simply gone, and returning what arrived would
		// be a wrong answer with nothing to show it was.
		throw IOException(
		    "Oracle Fusion cut the response off after %llu rows (%llu bytes): the report returns at most that "
		    "much in one response, and the rest of the result was not received.\nPaging is off for this "
		    "statement -- because of fetch_size := 0, or because it already carries OFFSET/FETCH or ROWNUM -- "
		    "so let the extension page it, or narrow the statement.\nSQL: %s",
		    static_cast<uint64_t>(page.rows.size()), static_cast<uint64_t>(page.truncated_at_bytes), bind_data.sql);
	}
	return page;
}

//! Guards against a report that ignores the row-limiting clause, which would hand
//! back its first page for ever, since only an empty page ends a scan. Two pages
//! can be equal all the same -- a column of one value is -- so when they are, rows
//! are asked for past any end there could be, once per scan.
void RefuseIgnoredOffset(const FusionQueryBindData &bind_data, FusionQueryGlobalState &state, const string &base_sql,
                         ClientContext &context, const ofquack::ParsedReport &fetched, idx_t offset) {
	if (state.offset_honoured || fetched.rows.empty() || state.page.rows != fetched.rows) {
		return;
	}
	const auto probe = ofquack::ProbePastAnyEnd(base_sql);
	if (ParseResponseOrThrow(ExecuteOrThrow(bind_data, probe, context), probe).rows.empty()) {
		state.offset_honoured = true;
		return;
	}
	throw IOException("Oracle Fusion returned the same rows again for OFFSET %llu, so the statement is not being "
	                  "paged and reading it would never end.\nThis usually means the report rewrote or ignored the "
	                  "row-limiting clause; run with fetch_size := 0 to fetch the result in one request.",
	                  static_cast<uint64_t>(offset));
}

//! True when Oracle refused a statement because of what it was asked to order
//! by: ORA-00932 for a LOB, ORA-00997 for a LONG.
bool RefusedTheOrder(const std::exception &error) {
	const std::string message = error.what();
	return message.find("ORA-00932") != std::string::npos || message.find("ORA-00997") != std::string::npos;
}

//! How ORDER BY names these columns. The JSON model lists every column, so a
//! position is exact and short. dbms_xmlgen leaves out a column that is NULL in
//! every row, so there a position can point at another column, and only the
//! name is sure.
//! `page` is the page the columns came from: a prepared statement's run, not
//! the bind's, when the bind saw an empty result -- positions found in an empty
//! list were all 1.
std::vector<string> OrderTerms(const ofquack::ParsedReport &page, const std::vector<string> &columns) {
	const auto &all = page.columns;
	std::vector<string> terms;
	terms.reserve(columns.size());
	for (const auto &column : columns) {
		const auto found = std::find(all.begin(), all.end(), column);
		if (page.empty_is_text && found == all.end()) {
			throw IOException("Column \"%s\" is no longer in the statement's result; prepare it again", column);
		}
		terms.push_back(page.empty_is_text ? std::to_string(found - all.begin() + 1) : ofquack::QuotedXmlgenColumn(column));
	}
	return terms;
}

//! Whether Oracle will order the statement by these terms, refusing with
//! `code`, or with a LOB's or LONG's refusal when none is given. One row, no
//! sort: the refusal is a compile-time one. Any other failure is the caller's
//! problem and propagates.
bool OracleRefusesToOrderBy(const FusionQueryBindData &bind_data, ClientContext &context,
                            const std::vector<string> &terms, const char *code = nullptr) {
	const auto probe = ofquack::OrderProbe(bind_data.sql, terms);
	try {
		// Parsed as well as executed: a refusal can arrive as an HTTP error or
		// as a fault inside a successful response, and both have to count.
		ParseResponseOrThrow(ExecuteOrThrow(bind_data, probe, context), probe);
		return false;
	} catch (const IOException &error) {
		if (code ? string(error.what()).find(code) != string::npos : RefusedTheOrder(error)) {
			return true;
		}
		throw;
	}
}

//! Finds the columns Oracle will not order by, by halving: a set that is
//! refused is split and each half asked again, down to single columns. For k
//! such columns among n this is about 2k*log2(n) requests, each of one row.
//! There is no cheaper way -- Oracle SQL has no function that reports the
//! type of a CLOB column, DUMP and VSIZE included -- and it is paid once, and
//! only by statements with a LOB among their columns.
void CollectUnsortable(const FusionQueryBindData &bind_data, ClientContext &context, const ofquack::ParsedReport &page,
                       const std::vector<string> &subset, std::vector<string> &unsortable) {
	if (subset.size() == 1) {
		unsortable.push_back(subset.front());
		return;
	}
	const auto middle = subset.begin() + static_cast<std::ptrdiff_t>(subset.size() / 2);
	for (const auto &half :
	     {std::vector<string>(subset.begin(), middle), std::vector<string>(middle, subset.end())}) {
		if (OracleRefusesToOrderBy(bind_data, context, OrderTerms(page, half))) {
			CollectUnsortable(bind_data, context, page, half, unsortable);
		}
	}
}

//! The columns Oracle agrees to order by. Called only after it refused the order
//! over every column, which is what a CLOB or LONG in the select list does.
//! `all`: the columns of the order that was refused -- this run's, which a
//! prepared statement bound to an empty result did not know at bind.
std::vector<string> SortableColumns(const FusionQueryBindData &bind_data, ClientContext &context,
                                    const ofquack::ParsedReport &page, const std::vector<string> &all) {
	// The whole set is already known to be refused; the search starts from
	// its halves.
	std::vector<string> unsortable;
	CollectUnsortable(bind_data, context, page, all, unsortable);

	std::vector<string> sortable;
	for (const auto &column : all) {
		if (std::find(unsortable.begin(), unsortable.end(), column) == unsortable.end()) {
			sortable.push_back(column);
		}
	}
	if (sortable.empty()) {
		throw IOException("Every column of the statement is a LOB or LONG, which Oracle cannot order by, so its "
		                  "pages cannot be kept consistent.\nGive the statement an ORDER BY of its own, or pass "
		                  "stable_paging := false.\nSQL: %s",
		                  bind_data.sql);
	}
	return sortable;
}

//! Rows that tie on every column of the order come back in any order, so a page
//! boundary among them can repeat one row and lose another, unless they are
//! equal in every column. See ColumnSplittingATie.
void RefuseTieAtBoundary(const FusionQueryGlobalState &state, const ofquack::ParsedReport &next) {
	if (const auto column = ofquack::ColumnSplittingATie(state.page, next, state.order_columns)) {
		throw IOException("Rows at a page boundary tie on every column the order can use, and %s is not one of "
		                  "them, so their order is not fixed and the pages could repeat one and lose another.\nGive "
		                  "the statement an ORDER BY over a unique key, or fetch it in one request with "
		                  "fetch_size := 0.",
		                  *column);
	}
}

LogicalType ToLogicalType(const ofquack::InferredColumn &inferred) {
	switch (inferred.type) {
	case ofquack::InferredType::INTEGER:
		return LogicalType::INTEGER;
	case ofquack::InferredType::BIGINT:
		return LogicalType::BIGINT;
	case ofquack::InferredType::DECIMAL:
		// Widest precision Oracle NUMBER can hold; the scale comes from the data.
		return LogicalType::DECIMAL(38, inferred.scale);
	case ofquack::InferredType::DOUBLE:
		// Inference never produces this -- it reads a scale off the data, so it
		// always has one. It is here because the dictionary mapping shares the
		// enum, and a silently defaulted arm would be a VARCHAR column nobody
		// asked for.
		return LogicalType::DOUBLE;
	case ofquack::InferredType::DATE:
		return LogicalType::DATE;
	case ofquack::InferredType::TIMESTAMP:
		return LogicalType::TIMESTAMP;
	case ofquack::InferredType::VARCHAR:
	default:
		return LogicalType::VARCHAR;
	}
}

//! Reads `columns := {'NAME': 'TYPE', …}` into the scan's schema.
//!
//! Shaped after read_csv's parameter of the same name, so the spelling is one a
//! DuckDB user already knows. Declaration order is column order.
//!
//! A name that the report did not return is refused when there is a page to
//! check it against. Accepting it would produce a column of nothing but NULLs --
//! the row lookup is by name -- which looks exactly like a column of NULL data
//! and is the harder mistake to find. Nothing can be checked when the result
//! came back empty, which is the case this parameter exists for.
void ReadDeclaredColumns(ClientContext &context, const Value &declared, const ofquack::ParsedReport &page,
                         vector<string> &names, vector<LogicalType> &types) {
	const auto &type = declared.type();
	if (type.id() != LogicalTypeId::STRUCT) {
		throw BinderException("columns must be a struct of name to type, for example "
		                      "columns := {'INVOICE_ID': 'BIGINT', 'INVOICE_NUM': 'VARCHAR'}");
	}
	const auto &children = StructType::GetChildTypes(type);
	const auto &values = StructValue::GetChildren(declared);
	if (children.empty()) {
		throw BinderException("columns is empty; give at least one column, or leave it out to take the schema from "
		                      "the data");
	}
	for (idx_t i = 0; i < children.size(); i++) {
		// The raw text, not the Identifier: an Identifier compares without
		// regard to case, and these names are matched exactly.
		const auto &column_name = children[i].first.GetIdentifierName();
		if (values[i].IsNull()) {
			throw BinderException("columns entry '%s' has no type", column_name);
		}
		// The JSON model lists every column, so a name it lacks is misspelt. The
		// old report leaves out a column NULL in every row it returned, and
		// naming such a column is what columns := is for.
		if (page.empty_is_text && !page.columns.empty() &&
		    std::find(page.columns.begin(), page.columns.end(), column_name) == page.columns.end()) {
			vector<string> returned(page.columns.begin(), page.columns.end());
			throw BinderException("columns names \"%s\", which the report did not return. It returned: %s.\n"
			                      "Names are matched exactly against the report's own element names.",
			                      column_name, StringUtil::Join(returned, ", "));
		}
		names.push_back(column_name);
		types.push_back(TransformStringToLogicalType(values[i].ToString(), context));
	}
}

//! Infers a type per column from the first page.
void InferColumnTypes(const ofquack::ParsedReport &page, const vector<string> &columns,
                      vector<LogicalType> &column_types) {
	for (const auto &column : columns) {
		std::vector<std::string> samples;
		samples.reserve(ofquack::TYPE_SAMPLE_ROWS);
		bool saw_empty = false;
		for (const auto &row : page.rows) {
			if (samples.size() >= ofquack::TYPE_SAMPLE_ROWS) {
				break;
			}
			const auto entry = row.find(column);
			if (entry == row.end()) {
				continue;
			}
			// An empty value says nothing about the type, and must not use up the
			// samples that would.
			if (entry->second.empty()) {
				saw_empty = true;
				continue;
			}
			samples.push_back(entry->second);
		}
		// An empty CLOB is a value, and only text holds it.
		const bool has_empty_text = page.empty_is_text && saw_empty;
		column_types.push_back(has_empty_text ? LogicalType::VARCHAR : ToLogicalType(ofquack::InferColumnType(samples)));
	}
}

unique_ptr<FunctionData> FusionQueryBind(ClientContext &context, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto bind_data = make_uniq<FusionQueryBindData>();
	// GetValue of a NULL is the text "NULL", which would go to Oracle.
	const auto raw_sql = input.inputs[0].IsNull() ? string() : input.inputs[0].GetValue<string>();
	if (raw_sql.empty()) {
		throw BinderException("oracle_fusion_query requires a SQL statement");
	}
	// Normalised once here, so the paging rewrite and the statement that
	// reaches Fusion are the same text.
	bind_data->sql = ofquack::NormalizeSql(raw_sql);
	if (bind_data->sql.empty()) {
		throw BinderException("oracle_fusion_query requires a SQL statement");
	}
	bind_data->config = ResolveFusionConfig(context, input.named_parameters, bind_data->options);
	RequireUsableCredentials(bind_data->config);
	bind_data->principal = CachePrincipal(bind_data->config);
	if (bind_data->options.secured_views) {
		// Applied before paging, so the rewritten name is what gets limited.
		try {
			bind_data->sql = ofquack::ApplySecuredViews(bind_data->sql);
		} catch (const ofquack::FusionError &error) {
			ThrowFusionError(error, bind_data->sql);
		}
	}
	bind_data->paginate =
	    ofquack::ClassifyForPagination(bind_data->sql, bind_data->options.fetch_size) == ofquack::PaginationVerdict::YES;

	// The schema lives in the data, so the first page is fetched here and kept
	// for the scan rather than being requested twice.
	bind_data->transport = ofquack::CreateTransport(bind_data->config);
	bind_data->paged_sql = bind_data->sql;
	bind_data->first_page = FetchFirstPage(*bind_data, context);
	bind_data->bound_in_query = context.transaction.GetActiveQuery();
	const auto declared = input.named_parameters.find("columns");
	if (declared != input.named_parameters.end() && !declared->second.IsNull()) {
		// A declared schema wins outright, the way read_csv's does. It is the
		// only way to read a result that came back empty -- an empty report
		// carries no column names at all, so there is nothing to infer from --
		// and the only way to pin a type that a twenty-row sample gets wrong.
		ReadDeclaredColumns(context, declared->second, bind_data->first_page, bind_data->columns, bind_data->column_types);
	} else {
		bind_data->columns.assign(bind_data->first_page.columns.begin(), bind_data->first_page.columns.end());
		bind_data->inferred = true;

		if (bind_data->columns.empty()) {
			// An empty report carries no schema at all. Guessing column names by
			// slicing the SQL text -- which is what this used to do -- produced
			// nonsense on any query with a function call or a subquery in its
			// select list, and the guess silently became the table's schema.
			throw IOException(
			    WithErrorCode(ofquack::error_code::NO_ROWS),
			    "Oracle Fusion returned no rows, so the result has no columns and its schema is unknown.\n"
			    "Declare it with columns := {'NAME': 'VARCHAR', …}, add a predicate that matches at least one "
			    "row, or wrap the query so it always returns one (for example SELECT … FROM DUAL).\nSQL: %s",
			    bind_data->sql);
		}

		if (bind_data->options.all_varchar) {
			bind_data->column_types.assign(bind_data->columns.size(), LogicalType::VARCHAR);
		} else {
			InferColumnTypes(bind_data->first_page, bind_data->columns, bind_data->column_types);
		}
	}
	// OFFSET/FETCH only partitions a result the server has ordered, and each
	// page is a separate execution of the statement: Oracle owes no two of them
	// the same row order, so an unordered statement can hand back a page that
	// repeats rows the previous one returned and skips others. Nothing about
	// the result looks wrong when it does.
	//
	// The column count is only known now, which is why the ordering cannot be
	// decided before the first page is fetched. Ordering by every column of the
	// output is a total order on what the caller sees: rows that tie on all of
	// them are interchangeable, so a page boundary between them changes nothing.
	// Every column the statement has, which a declared schema need not name.
	if (bind_data->paginate && bind_data->options.stable_paging && !bind_data->first_page.columns.empty() &&
	    !ofquack::HasOrderBy(bind_data->sql)) {
		bind_data->paged_sql = ofquack::WrapWithOrderBy(bind_data->sql, OrderTerms(bind_data->first_page, bind_data->first_page.columns));
		bind_data->first_page_needs_reordering = true;
	}

	for (idx_t i = 0; i < bind_data->columns.size(); i++) {
		names.push_back(Identifier(bind_data->columns[i]));
		return_types.push_back(bind_data->column_types[i]);
	}
	return std::move(bind_data);
}

//! dbms_xmlgen leaves out a column NULL in every row of a page, so a column the
//! first page did not show can appear on a later one, with no place in the
//! schema already given to DuckDB: an error, not its values silently dropped.
void RefuseNewColumns(const FusionQueryBindData &bind_data, const ofquack::ParsedReport &page) {
	if (page.empty_is_text) {
		// The JSON model names every column, rows or none: a prepared run whose
		// statement now returns others must not read them as NULLs of the old.
		if (page.columns.empty()) {
			return;
		}
		for (const auto &column : bind_data.columns) {
			if (std::find(page.columns.begin(), page.columns.end(), column) == page.columns.end()) {
				throw IOException("Column \"%s\" is no longer in the statement's result: prepare it again", column);
			}
		}
		if (!bind_data.inferred) {
			return;
		}
		for (const auto &column : page.columns) {
			if (std::find(bind_data.columns.begin(), bind_data.columns.end(), column) == bind_data.columns.end()) {
				throw IOException("Column \"%s\" is new in the statement's result: prepare it again", column);
			}
		}
		return;
	}
	if (!bind_data.inferred) {
		return;
	}
	for (const auto &column : page.columns) {
		if (std::find(bind_data.columns.begin(), bind_data.columns.end(), column) == bind_data.columns.end()) {
			throw IOException("Column \"%s\" first appeared after the first page: dbms_xmlgen leaves out a column "
			                  "that is NULL in every row of a page, so the schema taken from the first page lacks it. "
			                  "Read through the JSON model (RP_ARB2_V3), declare columns := {...}, or use fetch_size := 0",
			                  column);
		}
	}
}

unique_ptr<GlobalTableFunctionState> FusionQueryInitGlobal(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind_data = input.bind_data->Cast<FusionQueryBindData>();
	auto state = make_uniq<FusionQueryGlobalState>();
	// A prepared statement binds once and runs many times: the page bind took
	// is only the answer in the query that took it.
	state->page = context.transaction.GetActiveQuery() == bind_data.bound_in_query ? bind_data.first_page
	                                                                              : FetchFirstPage(bind_data, context);
	// A prepared statement's run can return a column its bind did not see.
	RefuseNewColumns(bind_data, state->page);
	state->paged_sql = bind_data.paged_sql;
	if (!bind_data.paginate) {
		return std::move(state);
	}
	// A prepared statement bound to an empty result had no columns to order by
	// then; a later run with rows needs the order as much as any.
	bool reorder = bind_data.first_page_needs_reordering;
	auto order_columns = bind_data.first_page.columns;
	if (!reorder && bind_data.options.stable_paging && bind_data.first_page.columns.empty() &&
	    !state->page.columns.empty() && !ofquack::HasOrderBy(bind_data.sql)) {
		order_columns = state->page.columns;
		state->paged_sql = ofquack::WrapWithOrderBy(bind_data.sql, OrderTerms(state->page, order_columns));
		reorder = true;
	}

	// A short page used to mean the source was exhausted. It does not: BI
	// Publisher truncates a response that grows too large without saying so,
	// and a truncated page is indistinguishable from the last one. Only an
	// empty page ends a scan now, which costs one request per result.
	if (state->page.rows.empty()) {
		return std::move(state);
	}
	if (state->page.rows.size() < bind_data.options.fetch_size) {
		// Short, so this may well be the whole result -- and if it is, the
		// ordering is not needed and the first page can be kept as fetched.
		// Asked unordered on purpose: the answer wanted here is only whether
		// anything at all lies past what has been read.
		const auto probe = FetchPageOf(bind_data, bind_data.sql, context,
		                               state->page.rows.size());
		if (probe.rows.empty()) {
			state->more_pages = false;
			return std::move(state);
		}
		RefuseIgnoredOffset(bind_data, *state, bind_data.sql, context, probe, state->page.rows.size());
	}

	if (reorder) {
		// More than one page exists, so the pages have to partition the result
		// rather than sample it -- including the first, which was fetched
		// before the ordering was known. Nothing has been emitted yet, so
		// replacing it is free apart from the request.
		if (ofquack::FindKeyword(bind_data.sql, "COLLATE") != string::npos) {
			// A collation of its own can tie rows that differ byte by byte.
			throw IOException("The statement sets a collation with COLLATE, under which rows that differ can sort "
			                  "as equal, so pages cut from an order the scan chose could repeat or lose rows.\nGive "
			                  "it an ORDER BY over a unique key, or fetch it in one request with fetch_size := 0.");
		}
		RequireBinarySort(EndpointKey(bind_data.config, string(), bind_data.principal), [&](const string &sql) {
			return ParseResponseOrThrow(ExecuteOrThrow(bind_data, sql, context), sql);
		});
		state->order_columns = order_columns;
		const auto count = state->order_columns.size();
		// Names can outgrow what the old report accepts. Positions are as good
		// when no column was left out, which ORDER BY past the last one tells.
		if (!state->page.empty_is_text && state->paged_sql.size() + 64 > ofquack::XMLGEN_MAX_SQL_BYTES &&
		    OracleRefusesToOrderBy(bind_data, context, {std::to_string(count + 1)}, "ORA-01785")) {
			std::vector<string> positions;
			for (idx_t i = 1; i <= count; i++) {
				positions.push_back(std::to_string(i));
			}
			state->paged_sql = ofquack::WrapWithOrderBy(bind_data.sql, positions);
			state->by_position = true;
		}
		try {
			state->page = FetchPageOf(bind_data, state->paged_sql, context, 0);
		} catch (const IOException &error) {
			if (!RefusedTheOrder(error)) {
				throw;
			}
			// A CLOB or LONG among the columns: Oracle will not order by it.
			// Find out which and order by the rest -- by name, which is what
			// would not fit.
			if (state->by_position) {
				throw IOException("The statement has too many columns to be ordered by name, and one Oracle cannot "
				                  "order by, so its pages cannot be kept consistent.\nGive it an ORDER BY of its "
				                  "own, or fetch it in one request with fetch_size := 0.\nSQL: %s",
				                  bind_data.sql);
			}
			state->order_columns = SortableColumns(bind_data, context, state->page, order_columns);
			state->paged_sql = ofquack::WrapWithOrderBy(bind_data.sql, OrderTerms(state->page, state->order_columns));
			state->page = FetchPageOf(bind_data, state->paged_sql, context, 0);
		}
	}
	RefuseNewColumns(bind_data, state->page);
	state->more_pages = !state->page.rows.empty();
	return std::move(state);
}

//! Whether a value cast to a type inferred from a sample keeps all it says:
//! DuckDB's cast rounds 1.75 into an INTEGER, reads 00012 as 12 and cuts the
//! time off a timestamp read as a DATE, without an error.
//! A decimal number with more fraction than a DECIMAL column's scale, and
//! nothing else wrong with it.
bool IsFinerFraction(const LogicalType &type, const string &text) {
	if (type.id() != LogicalTypeId::DECIMAL) {
		return false;
	}
	// By its form, not by inference, which gives up past 38 digits (a rate of
	// 39 is common): [-]digits.digits, no leading zero, nothing else.
	const auto start = text.rfind('-', 0) == 0 ? 1 : 0;
	const auto point = text.find('.');
	return point != string::npos && point + 1 < text.size() &&
	       text.find_first_not_of("0123456789", start) == point &&
	       text.find_first_not_of("0123456789", point + 1) == string::npos && !(point > start + 1 && text[start] == '0');
}

//! Digits after the point that say something: 1.500 has one.
idx_t FractionDigits(const string &text) {
	const auto point = text.find('.');
	if (point == string::npos) {
		return 0;
	}
	const auto last = text.find_last_not_of('0');
	return last == string::npos || last <= point ? 0 : last - point;
}

//! Whether a value cast to a type inferred from a sample keeps all it says
//! (the range is the cast's to check; this is only about the form).
bool KeepsEverything(const LogicalType &type, const string &text) {
	using ofquack::InferredType;
	// Zeros that end a fraction say nothing, and would push it past 38 digits.
	auto plain = text;
	if (plain.find('.') != string::npos && plain.find_first_of("eE") == string::npos) {
		plain.erase(plain.find_last_not_of('0') + 1);
		if (!plain.empty() && plain.back() == '.') {
			plain.pop_back();
		}
	}
	const auto fit = ofquack::InferColumnType({plain});
	const bool whole = fit.type == InferredType::INTEGER || fit.type == InferredType::BIGINT ||
	                   (fit.type == InferredType::DECIMAL && fit.scale == 0);
	switch (type.id()) {
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
		return whole;
	case LogicalTypeId::DECIMAL:
		return whole || (fit.type == InferredType::DECIMAL && FractionDigits(plain) <= DecimalType::GetScale(type));
	case LogicalTypeId::DATE:
		return fit.type == InferredType::DATE;
	case LogicalTypeId::TIMESTAMP:
		return fit.type == InferredType::DATE || fit.type == InferredType::TIMESTAMP;
	default:
		return true;
	}
}

//! Writes one column of the current page into the output vector.
void EmitColumn(Vector &vector, const ofquack::ParsedReport &page, idx_t from, idx_t count,
                const string &column_name, const LogicalType &type, CastErrorMode on_cast_error,
                const string &source, bool inferred) {
	auto &validity = FlatVector::ValidityMutable(vector);
	const bool as_varchar = type.id() == LogicalTypeId::VARCHAR;
	auto entries = as_varchar ? FlatVector::GetDataMutable<string_t>(vector) : nullptr;

	for (idx_t row_index = 0; row_index < count; row_index++) {
		const auto &row = page.rows[from + row_index];
		const auto entry = row.find(column_name);
		// dbms_xmlgen omits a NULL element, or writes it empty, depending on how
		// the report asks it to handle NULLs. Either is SQL NULL, text included:
		// Oracle stores the empty string as NULL, so an empty element has no
		// other value it could be, and reading it as '' made `IS NULL` false
		// for every NULL of an all_varchar result. The JSON model leaves a NULL out,
		// and an empty value there is an empty CLOB.
		if (entry == row.end() || (entry->second.empty() && !page.empty_is_text)) {
			validity.SetInvalid(row_index);
			continue;
		}
		if (as_varchar) {
			entries[row_index] = StringVector::AddString(vector, entry->second);
			continue;
		}
		// The type was inferred from a sample, so a later row can disagree.
		// What that costs is the caller's choice: NULL by default, because one
		// odd row in a million should not cost the other 999,999, or an error
		// when a silently missing value is the more expensive outcome.
		//
		// The error string is not optional: passing nullptr makes TryCast
		// throw rather than report, which is the opposite of what is wanted.
		string conversion_error;
		auto converted = Value(entry->second).DefaultTryCastAs(type, &conversion_error);
		// A finer fraction than the sample showed is an error only when errors
		// were asked for: as NULL the whole of a long rate would go, not its tail.
		if (converted && inferred && !KeepsEverything(type, entry->second) &&
		    (on_cast_error == CastErrorMode::FAIL || !IsFinerFraction(type, entry->second))) {
			converted.reset();
			conversion_error = "the value does not fit the type inferred from the first rows without losing part of it";
		}
		if (!converted) {
			if (on_cast_error == CastErrorMode::FAIL) {
				ThrowConversionError(source, column_name, type, entry->second, conversion_error);
			}
			validity.SetInvalid(row_index);
			continue;
		}
		vector.SetValue(row_index, *converted);
	}
}

void FusionQueryScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->Cast<FusionQueryBindData>();
	auto &state = data.global_state->Cast<FusionQueryGlobalState>();

	// Pages are fetched lazily: the next request is only made once the current
	// page has been fully handed over.
	while (state.offset_in_page >= state.page.rows.size()) {
		if (!state.more_pages) {
			output.SetChildCardinality(0);
			return;
		}
		auto fetched = FetchPageOf(bind_data, state.paged_sql, context, state.rows_emitted);
		RefuseIgnoredOffset(bind_data, state, state.paged_sql, context, fetched, state.rows_emitted);
		RefuseTieAtBoundary(state, fetched);
		RefuseNewColumns(bind_data, fetched);
		state.page = std::move(fetched);
		state.offset_in_page = 0;
		// Only an empty page ends the scan; see FusionQueryInitGlobal.
		state.more_pages = !state.page.rows.empty();
	}

	const idx_t to_emit =
	    MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.page.rows.size() - state.offset_in_page);
	output.SetChildCardinality(to_emit);
	for (idx_t column_index = 0; column_index < bind_data.columns.size(); column_index++) {
		EmitColumn(output.data[column_index], state.page, state.offset_in_page, to_emit,
		           bind_data.columns[column_index], bind_data.column_types[column_index],
		           bind_data.options.on_cast_error, bind_data.sql, bind_data.inferred);
	}
	state.offset_in_page += to_emit;
	state.rows_emitted += to_emit;
}

//! EXPLAIN shows the statement as it goes to Oracle: normalised, and ordered
//! for paging when a first page could already tell the order.
InsertionOrderPreservingMap<string> FusionQueryToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	const auto &bind_data = input.bind_data->Cast<FusionQueryBindData>();
	result["Function"] = "ORACLE_FUSION_QUERY";
	result["Oracle SQL (before paging)"] = bind_data.paged_sql.empty() ? bind_data.sql : bind_data.paged_sql;
	result["Pages"] = bind_data.paginate ? std::to_string(bind_data.options.fetch_size) + " rows" : string("one request");
	return result;
}

} // namespace

void RegisterFusionQueryFunction(ExtensionLoader &loader) {
	TableFunction query("oracle_fusion_query", {LogicalType::VARCHAR}, FusionQueryScan, FusionQueryBind,
	                    FusionQueryInitGlobal);
	query.to_string = FusionQueryToString;
	AddFusionNamedParameters(query);
	// Only on this function, deliberately. An attached table's schema comes from
	// the dictionary, so a `columns` accepted there would be accepted and
	// ignored -- the shape of hole this codebase has already been caught by once.
	AddNamedParameter(query, "columns", LogicalType::ANY);
	RegisterDocumented(loader, std::move(query), {"sql"},
	                   {"Runs a SQL query in Oracle Fusion through the BI Publisher report and returns its rows, "
	                    "paging the result and inferring column types from the first page.",
	                    "SELECT * FROM oracle_fusion_query('SELECT invoice_num, invoice_amount FROM ap_invoices_all "
	                    "FETCH FIRST 10 ROWS ONLY')",
	                    {"oracle_fusion", "query"}});
}

} // namespace duckdb

#include "ofquack/rods_function.hpp"

#include "duckdb/common/exception/conversion_exception.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/storage/table_storage_info.hpp"
#include "ofquack/sql_rewrite.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/function_docs.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/fusion_filter.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/metadata_cache.hpp"
#include "ofquack/metadata_fetch.hpp"
#include "ofquack/remote_entry.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/token_cache.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <map>
#include <mutex>
#include <set>
#include <unordered_set>

namespace duckdb {

namespace {

//! An IN list longer than this stays with DuckDB.
constexpr idx_t MAX_RODS_IN_LIST = 1000;
//! How far up its parents a business object's fields are looked for.
constexpr idx_t MAX_RODS_INHERITANCE = 10;

LogicalType RodsLogicalType(const string &wire) {
	if (wire == "int64" || wire == "int32") {
		return LogicalType::BIGINT;
	}
	if (wire == "double" || wire == "float") {
		return LogicalType::DOUBLE;
	}
	if (wire == "date") {
		return LogicalType::DATE;
	}
	if (wire == "date-time") {
		return LogicalType::TIMESTAMP_TZ;
	}
	if (wire == "boolean") {
		return LogicalType::BOOLEAN;
	}
	// string, and big-decimal: no DECIMAL holds every scale BOSS may send.
	return LogicalType::VARCHAR;
}

string Origin(const ofquack::FusionConfig &config) {
	return "https://" + StringUtil::Lower(ofquack::HostOf(config.endpoint));
}

ofquack::RequestContext RodsContext(ClientContext &context, const string &principal) {
	ofquack::RequestContext request_context;
	request_context.is_cancelled = [&context]() {
		return context.IsInterrupted();
	};
	PinTo(request_context, principal);
	return request_context;
}

string Cell(const ofquack::ReportRow &row, const char *column) {
	const auto found = row.find(column);
	return found == row.end() ? string() : found->second;
}

//! How long the deployment found is trusted: a Fusion update brings a new one.
constexpr int64_t RODS_DEPLOYMENT_TTL_SECONDS = 3600;

int64_t NowSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! The one active default BOSS deployment of the origin; none or several is an
//! error, never a guess.
//! What RODS keeps in memory per process: the deployment found per key, and
//! the views described per key, deployment and name.
struct RodsMemory {
	std::mutex lock;
	std::map<string, std::pair<string, int64_t>> deployments;
	std::map<string, ofquack::RodsView> described;
};

RodsMemory &Memory() {
	static RodsMemory memory;
	return memory;
}

//! The rows of an answer that must be whole: an unpaged one cut short would
//! be taken for all there is (one deployment of two, half an object).
std::vector<ofquack::ReportRow> Whole(ofquack::ParsedReport report, const string &what) {
	if (report.truncated) {
		throw ofquack::RetryableError("RODS: the answer describing " + what + " was cut off");
	}
	return std::move(report.rows);
}

string RodsDeployment(ofquack::FusionTransport &transport, const ofquack::RequestContext &request_context,
                      const string &cache_key, const string &origin) {
	auto &lock = Memory().lock;
	auto &found = Memory().deployments;
	{
		std::lock_guard<std::mutex> guard(lock);
		const auto at = found.find(cache_key);
		if (at != found.end() && NowSeconds() - at->second.second < RODS_DEPLOYMENT_TTL_SECONDS) {
			return at->second.first;
		}
	}
	std::set<string> ids;
	for (const auto &row : Whole(ofquack::RunMetadataQuery(transport, request_context, ofquack::RodsDeploymentSql(origin)),
	                            "the BOSS deployments")) {
		ids.insert(Cell(row, "ID"));
	}
	if (ids.size() == 1 && !ofquack::IsNumericTableId(*ids.begin())) {
		// Not kept for an hour: it is no id.
		throw ofquack::PermanentError("RODS: the BOSS deployment id of " + origin + " is '" + *ids.begin() +
		                              "', not a number");
	}
	if (ids.size() != 1) {
		throw ofquack::PermanentError("RODS: " + std::to_string(ids.size()) +
		                              " active default BOSS deployments for " + origin + ", where one was expected");
	}
	std::lock_guard<std::mutex> guard(lock);
	found[cache_key] = {*ids.begin(), NowSeconds()};
	return *ids.begin();
}

//! The view's fields from Oracle's BOSS metadata: a few dictionary requests,
//! held for the life of the process under the deployment they came from.
ofquack::RodsView DescribeRodsView(ofquack::FusionTransport &transport, const ofquack::RequestContext &request_context,
                                   const string &cache_key, const string &origin, const string &name) {
	const auto deployment = RodsDeployment(transport, request_context, cache_key, origin);
	auto &lock = Memory().lock;
	auto &described = Memory().described;
	const auto key = cache_key + "\n" + deployment + "\n" + name;
	{
		std::lock_guard<std::mutex> guard(lock);
		const auto found = described.find(key);
		if (found != described.end()) {
			return found->second;
		}
	}
	const auto view_report =
	    ofquack::RunMetadataQuery(transport, request_context, ofquack::RodsViewSql(origin, deployment, name));
	if (view_report.truncated) {
		// The rows cut off could be another module's view of this name.
		throw ofquack::PermanentError("RODS: the answer naming view '" + name + "' was cut off");
	}
	const auto &views = view_report.rows;
	if (views.empty()) {
		throw ofquack::PermanentError("RODS: no view '" + name + "' in the active BOSS deployment of " + origin);
	}
	if (views.size() > 1) {
		string paths;
		for (const auto &row : views) {
			paths += "\n  " + Cell(row, "P");
		}
		throw ofquack::PermanentError("RODS: several modules have a view '" + name +
		                              "'; name it as module.businessObject.view:" + paths);
	}
	string module, business_object, view;
	if (!ofquack::SplitRodsViewPath(Cell(views[0], "P"), module, business_object, view)) {
		throw ofquack::PermanentError("RODS: a view path of an unexpected shape: " + Cell(views[0], "P"));
	}
	const auto names = ofquack::RodsViewFieldNames(Cell(views[0], "F"));
	std::vector<ofquack::RodsObject> chain;
	std::set<std::pair<string, string>> seen;
	std::pair<string, string> at {module, business_object};
	while (chain.size() < MAX_RODS_INHERITANCE && seen.insert(at).second) {
		const auto rows = Whole(
		    ofquack::RunMetadataQuery(transport, request_context, ofquack::RodsObjectSql(origin, deployment, at.first, at.second)),
		    "business object " + at.first + "." + at.second);
		if (rows.empty()) {
			break;
		}
		chain.push_back(ofquack::ParseRodsObject(Cell(rows[0], "F"), Cell(rows[0], "K"), Cell(rows[0], "I")));
		const auto &parent = chain.back().inherits;
		if (!parent.has_value()) {
			break;
		}
		at = parent.value();
	}
	auto resolved = ofquack::ResolveRodsView(module, business_object, view, names, chain);
	if (resolved.fields.empty()) {
		throw ofquack::PermanentError("RODS: view '" + name + "' has no field this extension reads");
	}
	std::lock_guard<std::mutex> guard(lock);
	described[key] = resolved;
	return resolved;
}

struct RodsBindData : public TableFunctionData {
	ofquack::FusionConfig config;
	FusionScanOptions options;
	string principal;
	//! Whose BOSS token the read began with; every page is asked as them.
	string boss_principal;
	//! Set when the read is of an attached catalog's rods schema.
	optional_ptr<TableCatalogEntry> table_entry;
	//! The first request, as the optimizer worked it out for EXPLAIN.
	string explained;
	ofquack::RodsView view;
	vector<FusionColumn> columns;
	//! Set when the optimizer moved an aggregate to BOSS (PushRodsAggregate):
	//! the read's columns are then its groups and results. No items otherwise.
	ofquack::RodsRead pushed;
	//! Of those columns, the largest size a cast DECIMAL column had, and the cast:
	//! DuckDB fails on a value it cannot hold, and BOSS has no such limit.
	vector<std::pair<idx_t, LogicalType>> pushed_casts;

	//! Bound again per execution: a prepared read would keep fields a new
	//! deployment renamed, past the check GetScanFunction makes.
	bool SupportStatementCache() const override {
		return false;
	}
};

//! A BQL operand, or false when the value is not one BOSS is sent.
bool RodsOperand(const Value &value, const ofquack::RodsField &field, vector<std::pair<string, string>> &parameters,
                 idx_t first_parameter, string &out) {
	if (value.IsNull()) {
		return false;
	}
	const auto name = "s" + std::to_string(first_parameter + parameters.size());
	if (field.type == "string") {
		const auto text = StringValue::Get(value.DefaultCastAs(LogicalType::VARCHAR));
		// Oracle keeps '' as NULL; what BOSS does with it is not known.
		if (text.empty()) {
			return false;
		}
		parameters.emplace_back(name, ofquack::json::QuoteString(text));
		out = ":" + name;
		return true;
	}
	if (field.type == "int64" || field.type == "int32") {
		if (!value.type().IsIntegral()) {
			return false;
		}
		// An int32 field compared with a number it cannot hold: DuckDB answers that.
		const auto as_bigint = value.DefaultTryCastAs(LogicalType::BIGINT);
		if (field.type == "int32" &&
		    (!as_bigint || as_bigint->IsNull() || as_bigint->GetValue<int64_t>() < NumericLimits<int32_t>::Minimum() ||
		     as_bigint->GetValue<int64_t>() > NumericLimits<int32_t>::Maximum())) {
			return false;
		}
		parameters.emplace_back(name, value.ToString());
		out = ":" + name;
		return true;
	}
	if (field.type == "date" && value.type().id() == LogicalTypeId::DATE) {
		// BOSS answered 500 to every parameter form of a date; only this one works.
		const auto text = value.ToString();
		// Before the Gregorian calendar Oracle and DuckDB count days apart.
		if (text < "1582-10-15" || text.size() != 10 || text[4] != '-' || text[7] != '-' ||
		    !std::all_of(text.begin(), text.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) || c == '-'; })) {
			return false;
		}
		out = "DATE '" + text + "'";
		return true;
	}
	return false;
}

bool IsWhole(const string &wire) {
	return wire == "int64" || wire == "int32";
}

//! A date of a view can hide a time BOSS does not return but compares by (seen
//! on dev1: = DATE '2026-12-11' found none of that day's 24 batches), so a day
//! is a range.
bool CompareDay(const string &column, ExpressionType comparison, const Value &value, const ofquack::RodsField &field,
                string &out) {
	vector<std::pair<string, string>> none;
	string day;
	string next;
	if (value.IsNull() || value.type().id() != LogicalTypeId::DATE || !Value::IsFinite(value.GetValue<date_t>()) ||
	    !RodsOperand(value, field, none, 1, day) ||
	    !RodsOperand(Value::DATE(date_t(value.GetValue<date_t>().days + 1)), field, none, 1, next)) {
		return false;
	}
	switch (comparison) {
	case ExpressionType::COMPARE_EQUAL:
		out = "(" + column + " >= " + day + " AND " + column + " < " + next + ")";
		return true;
	case ExpressionType::COMPARE_LESSTHAN:
		out = column + " < " + day;
		return true;
	case ExpressionType::COMPARE_LESSTHANOREQUALTO:
		out = column + " < " + next;
		return true;
	case ExpressionType::COMPARE_GREATERTHAN:
		out = column + " >= " + next;
		return true;
	case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
		out = column + " >= " + day;
		return true;
	default:
		return false;
	}
}

bool IsColumn(const Expression &expression) {
	return expression.GetExpressionClass() == ExpressionClass::BOUND_REF &&
	       expression.Cast<BoundReferenceExpression>().Index() == 0;
}

//! One predicate on one field as BQL over u.<field>Value, or false.
bool TranslateRods(const Expression &expression, const ofquack::RodsField &field,
                   vector<std::pair<string, string>> &parameters, idx_t first_parameter, string &out) {
	const auto column = "u." + ofquack::RodsAlias(field.name);
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_FUNCTION &&
	    BoundComparisonExpression::IsComparison(expression)) {
		const auto &comparison = expression.Cast<BoundFunctionExpression>();
		const auto &left = BoundComparisonExpression::Left(comparison);
		const auto &right = BoundComparisonExpression::Right(comparison);
		if (!IsColumn(left) || right.GetExpressionClass() != ExpressionClass::BOUND_CONSTANT) {
			return false;
		}
		if (field.type == "date") {
			return CompareDay(column, comparison.GetExpressionType(), right.Cast<BoundConstantExpression>().GetValue(), field,
			                  out);
		}
		string op;
		switch (comparison.GetExpressionType()) {
		case ExpressionType::COMPARE_EQUAL:
			op = "=";
			break;
		case ExpressionType::COMPARE_LESSTHAN:
			op = "<";
			break;
		case ExpressionType::COMPARE_LESSTHANOREQUALTO:
			op = "<=";
			break;
		case ExpressionType::COMPARE_GREATERTHAN:
			op = ">";
			break;
		case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
			op = ">=";
			break;
		default:
			return false;
		}
		// Text orders by a collation BOSS does not say; only equality is exact.
		if (field.type == "string" && op != "=") {
			return false;
		}
		string operand;
		if (!RodsOperand(right.Cast<BoundConstantExpression>().GetValue(), field, parameters, first_parameter,
		                 operand)) {
			return false;
		}
		out = column + " " + op + " " + operand;
		return true;
	}
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_OPERATOR &&
	    expression.GetExpressionType() == ExpressionType::COMPARE_IN) {
		const auto &children = expression.Cast<BoundOperatorExpression>().GetChildren();
		if (children.size() < 2 || children.size() > MAX_RODS_IN_LIST + 1 || !IsColumn(*children[0])) {
			return false;
		}
		string values;
		for (idx_t index = 1; index < children.size(); index++) {
			string operand;
			if (field.type == "date") {
				if (children[index]->GetExpressionClass() != ExpressionClass::BOUND_CONSTANT ||
				    !CompareDay(column, ExpressionType::COMPARE_EQUAL,
				                children[index]->Cast<BoundConstantExpression>().GetValue(), field, operand)) {
					return false;
				}
				values += (values.empty() ? "" : " OR ") + operand;
				continue;
			}
			if (children[index]->GetExpressionClass() != ExpressionClass::BOUND_CONSTANT ||
			    !RodsOperand(children[index]->Cast<BoundConstantExpression>().GetValue(), field, parameters,
			                 first_parameter, operand)) {
				return false;
			}
			values += (values.empty() ? "" : ", ") + operand;
		}
		out = field.type == "date" ? "(" + values + ")" : column + " IN (" + values + ")";
		return true;
	}
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_CONJUNCTION &&
	    expression.GetExpressionType() == ExpressionType::CONJUNCTION_AND) {
		string combined;
		for (const auto &child : expression.Cast<BoundConjunctionExpression>().GetChildren()) {
			string piece;
			if (!TranslateRods(*child, field, parameters, first_parameter, piece)) {
				return false;
			}
			combined += (combined.empty() ? "" : " AND ") + piece;
		}
		out = combined;
		return !combined.empty();
	}
	return false;
}

struct RodsScanState : public GlobalTableFunctionState {
	ofquack::RodsRead read;
	//! Per output column, its position in read.columns; -1 for a row id.
	vector<int64_t> output;
	unique_ptr<Expression> local_filter;
	std::shared_ptr<ofquack::FusionTransport> transport;
	std::vector<std::vector<std::optional<string>>> page;
	//! The wire type of each of read.columns.
	std::vector<string> types;
	idx_t position = 0;
	idx_t offset = 0;
	//! Rows the next request asks for, and the most one may.
	idx_t page_rows = ofquack::RODS_PAGE_ROWS;
	idx_t large_page_rows = ofquack::RODS_PAGE_ROWS;
	//! Groups of a pushed aggregate, as its last page counted them.
	idx_t groups_total = 0;
	//! Pages go on after the last key, not by offset.
	bool seeks = false;
	bool done = false;
	std::unordered_set<string> previous_keys;
	vector<idx_t> key_positions;
	idx_t row_id = 0;

	idx_t MaxThreads() const override {
		return 1;
	}
};

string RodsListKey(const ofquack::FusionConfig &config, const string &principal);

//! A view's fields and whose tokens read it: shared by the function and the
//! attached schema.
unique_ptr<RodsBindData> BindRodsView(ClientContext &context, const ofquack::FusionConfig &config,
                                      const FusionScanOptions &options, const string &name) {
	auto bind_data = make_uniq<RodsBindData>();
	bind_data->config = config;
	bind_data->options = options;
	RequireUsableCredentials(bind_data->config);
	const auto host = ofquack::HostOf(bind_data->config.endpoint);
	const auto boss_token = ofquack::TokenCache::Get().Lookup(ofquack::RodsTokenKey(host));
	if (!boss_token.Valid()) {
		throw IOException("No BOSS token is held for %s, or it has expired: set BOSS_POD on the secret and run "
		                  "SELECT * FROM fusion_scanner_sso_login(force := true)",
		                  host);
	}
	bind_data->principal = CachePrincipal(bind_data->config);
	bind_data->boss_principal = ofquack::TokenPrincipal(boss_token.access_token);
	try {
		auto transport = ofquack::CreateTransport(bind_data->config);
		bind_data->view = DescribeRodsView(*transport, RodsContext(context, bind_data->principal),
		                                   RodsListKey(bind_data->config, bind_data->principal),
		                                   Origin(bind_data->config), name);
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error);
	} catch (const std::runtime_error &error) {
		throw IOException("RODS: Oracle's BOSS metadata for '%s' could not be read: %s", name, error.what());
	}
	for (const auto &field : bind_data->view.fields) {
		FusionColumn column;
		column.name = field.name;
		column.type = RodsLogicalType(field.type);
		column.type_from_dictionary = true;
		bind_data->columns.push_back(column);
	}
	return bind_data;
}

unique_ptr<FunctionData> RodsBind(ClientContext &context, TableFunctionBindInput &input,
                                  vector<LogicalType> &return_types, vector<Identifier> &names) {
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw BinderException("oracle_fusion_rods needs a view name");
	}
	FusionScanOptions options;
	const auto config = ResolveFusionConfig(context, input.named_parameters, options);
	auto bind_data = BindRodsView(context, config, options, StringValue::Get(input.inputs[0]));
	for (const auto &column : bind_data->columns) {
		names.emplace_back(column.name);
		return_types.push_back(column.type);
	}
	return std::move(bind_data);
}

//! The read a scan of these columns under these filters makes: shared by the
//! scan and by EXPLAIN, which shows its first request.
void PlanRodsRead(const RodsBindData &bind_data, const vector<column_t> &column_ids,
                  optional_ptr<TableFilterSet> filters, RodsScanState &read_state) {
	const auto &view = bind_data.view;
	auto *state = &read_state;
	if (!bind_data.pushed.items.empty()) {
		state->read = bind_data.pushed;
		state->read.view = &view;
		for (const auto id : column_ids) {
			state->output.push_back(id < state->read.columns.size() ? static_cast<int64_t>(id) : -1);
		}
		for (idx_t group = 0; group < state->read.groups; group++) {
			state->key_positions.push_back(group);
		}
		return;
	}
	state->read.view = &view;
	const auto position_of = [&](const string &field) {
		const auto at = std::find(state->read.columns.begin(), state->read.columns.end(), field);
		if (at != state->read.columns.end()) {
			return static_cast<int64_t>(at - state->read.columns.begin());
		}
		state->read.columns.push_back(field);
		return static_cast<int64_t>(state->read.columns.size() - 1);
	};
	for (const auto id : column_ids) {
		state->output.push_back(id < view.fields.size() ? position_of(view.fields[id].name) : -1);
	}
	if (state->read.columns.empty()) {
		// COUNT(*) reads no field, but a read returns at least one.
		position_of(view.fields[0].name);
	}
	state->read.by_key = !view.key.empty();
	for (const auto &key : view.key) {
		state->key_positions.push_back(static_cast<idx_t>(position_of(key)));
	}
	// Text orders by a collation BOSS does not say, and a date may hide its time.
	state->seeks = state->read.by_key && std::all_of(view.key.begin(), view.key.end(), [&](const string &key) {
		               return IsWhole(view.Field(key)->type);
	               });
	if (filters) {
		auto &read = state->read;
		auto split = SplitFusionFilters(
		    *filters, bind_data.columns, column_ids,
		    [&](const Expression &expression, const FusionColumn &column, string &out) {
			    const auto *field = view.Field(column.name);
			    vector<std::pair<string, string>> parameters;
			    if (!field || !TranslateRods(expression, *field, parameters, read.parameters.size() + 1, out)) {
				    return false;
			    }
			    read.parameters.insert(read.parameters.end(), parameters.begin(), parameters.end());
			    read.where_fields.push_back(field->name);
			    return true;
		    });
		read.where = std::move(split.where);
		state->local_filter = std::move(split.local);
	}
}

unique_ptr<GlobalTableFunctionState> RodsInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind_data = input.bind_data->Cast<RodsBindData>();
	auto state = make_uniq<RodsScanState>();
	PlanRodsRead(bind_data, input.column_ids, input.filters, *state);
	const auto &read = state->read;
	for (idx_t index = 0; index < read.columns.size(); index++) {
		state->types.push_back(read.items.empty() ? bind_data.view.Field(read.columns[index])->type
		                                          : read.items[index].type);
	}
	state->large_page_rows =
	    MaxValue<idx_t>(ofquack::RODS_PAGE_ROWS, MinValue<idx_t>(ofquack::RODS_LARGE_PAGE_ROWS,
	                                                             ofquack::RODS_LARGE_PAGE_CELLS / read.columns.size()));
	state->transport = ofquack::CreateTransport(bind_data.config);
	return std::move(state);
}

InsertionOrderPreservingMap<string> RodsToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	const auto &bind_data = input.bind_data->Cast<RodsBindData>();
	result["Function"] = "ORACLE_FUSION_RODS";
	result["View"] = bind_data.view.module + "." + bind_data.view.business_object + "." + bind_data.view.view;
	if (!bind_data.explained.empty()) {
		result["BQL"] = ofquack::RodsRequestSelect(bind_data.explained);
		const auto parameters = ofquack::RodsRequestParameters(bind_data.explained);
		if (!parameters.empty()) {
			result["Parameters"] = parameters;
		}
		result["BOSS request (first page)"] = bind_data.explained;
	}
	if (!bind_data.view.not_read.empty()) {
		// Why a field of the view is not a column here.
		result["Not read"] = StringUtil::Join(vector<string>(bind_data.view.not_read.begin(), bind_data.view.not_read.end()), ", ");
	}
	return result;
}

//! One request of `read`. A page larger than the checked size that BOSS gives up
//! on is asked for again at that size, which the scan then keeps to.
std::vector<std::vector<std::optional<string>>> ExtractRodsPage(ClientContext &context, const RodsBindData &bind_data,
                                                                RodsScanState &state, const ofquack::RodsRead &read,
                                                                const std::vector<string> &types, idx_t &page_rows) {
	const auto request = [&]() {
		return ofquack::BuildRodsRequest(read, read.after.empty() ? state.offset : 0, page_rows);
	};
	string response;
	try {
		auto request_context = RodsContext(context, bind_data.principal);
		request_context.principal = bind_data.boss_principal;
		try {
			response = state.transport->ExtractRods(request(), request_context);
		} catch (const ofquack::SlowQueryError &) {
			if (page_rows == ofquack::RODS_PAGE_ROWS) {
				throw;
			}
			page_rows = state.large_page_rows = ofquack::RODS_PAGE_ROWS;
			response = state.transport->ExtractRods(request(), request_context);
		}
		return ofquack::ParseRodsRows(response, read.columns, types);
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error);
	} catch (const std::runtime_error &error) {
		throw IOException("RODS: BOSS answered something unreadable (%s): %s", error.what(), response.substr(0, 200));
	}
}

//! Fails as DuckDB's own cast would when a value it had to hold is too large.
void RefuseOverflow(const RodsBindData &bind_data, const RodsScanState &state) {
	for (const auto &row : state.page) {
		for (const auto &cast : bind_data.pushed_casts) {
			const auto &largest = row[cast.first];
			string error;
			if (largest && !Value(*largest).DefaultTryCastAs(cast.second, &error)) {
				throw ConversionException("RODS: a value of view %s as large as %s does not fit %s", bind_data.view.view,
				                          *largest, cast.second.ToString());
			}
		}
	}
}

void RodsFetchPage(ClientContext &context, const RodsBindData &bind_data, RodsScanState &state) {
	state.page = ExtractRodsPage(context, bind_data, state, state.read, state.types, state.page_rows);
	state.position = 0;
	state.offset += state.page.size();
	const bool full = state.page.size() >= state.page_rows;
	if (!state.read.items.empty() && state.read.groups == 0) {
		if (state.page.size() != 1) {
			throw IOException("RODS: BOSS answered an aggregate over view '%s' with %s rows instead of one",
			                  bind_data.view.view, std::to_string(state.page.size()));
		}
		state.done = true;
		RefuseOverflow(bind_data, state);
	} else if (!state.read.items.empty()) {
		// Each page runs the grouping again, so it says how many groups there are.
		const auto total = state.page.empty() ? idx_t(0) : std::stoull(state.page.back().back().value_or("0"));
		state.done = state.page.empty() || state.offset >= total;
		if (state.page.empty() && state.offset < state.groups_total) {
			throw IOException("RODS: BOSS counts %s groups of view '%s' but returned only %s",
			                  std::to_string(state.groups_total), bind_data.view.view, std::to_string(state.offset));
		}
		state.groups_total = total;
		RefuseOverflow(bind_data, state);
	} else if (state.page.empty()) {
		// Only that: a short page may have met a limit of BOSS's own.
		state.done = true;
	} else if (!full && state.key_positions.empty()) {
		// Nothing to go on by, so the rows are counted instead.
		ofquack::RodsRead count;
		count.view = state.read.view;
		count.where = state.read.where;
		count.where_fields = state.read.where_fields;
		count.parameters = state.read.parameters;
		count.columns = {"C0"};
		count.items = {{"COUNT(*)", "int64"}};
		idx_t rows = ofquack::RODS_PAGE_ROWS;
		const auto counted = ExtractRodsPage(context, bind_data, state, count, {"int64"}, rows);
		if (counted.size() != 1 || counted[0][0].value_or("") != std::to_string(state.page.size())) {
			throw IOException("RODS: view '%s' has no key to page by, and BOSS returned %s of the %s rows it counts. "
			                  "Narrow it with a filter, or run it again",
			                  bind_data.view.view, std::to_string(state.page.size()),
			                  counted.empty() ? "unknown" : counted[0][0].value_or("unknown"));
		}
		state.done = true;
	} else if (state.key_positions.empty()) {
		// Pages of a read with no order may repeat and skip rows.
		throw IOException("RODS: view '%s' has no key to page by, and its read filled a whole page of %s rows, "
		                  "so it may hold only part of the result. Narrow it with a filter",
		                  bind_data.view.view, std::to_string(ofquack::RODS_PAGE_ROWS));
	}
	state.page_rows = full ? state.large_page_rows : ofquack::RODS_PAGE_ROWS;
	if (state.seeks && !state.page.empty()) {
		state.read.after.clear();
		for (const auto position : state.key_positions) {
			const auto &value = state.page.back()[position];
			if (!value) {
				throw IOException("RODS: view '%s' has a row without its key", bind_data.view.view);
			}
			state.read.after.push_back(*value);
		}
	}
	std::unordered_set<string> keys;
	static const decltype(state.page) unkeyed;
	for (const auto &row : state.key_positions.empty() ? unkeyed : state.page) {
		string key;
		for (const auto position : state.key_positions) {
			key += row[position].value_or("\x01") + '\x00';
		}
		if (state.previous_keys.count(key) != 0 || !keys.insert(key).second) {
			throw IOException("RODS: a read of view '%s' repeats a row: its key does not order it",
			                  bind_data.view.view);
		}
	}
	state.previous_keys = std::move(keys);
}

void RodsScanRows(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind_data = data.bind_data->Cast<RodsBindData>();
	auto &state = data.global_state->Cast<RodsScanState>();
	if (state.position >= state.page.size()) {
		if (state.done) {
			return;
		}
		RodsFetchPage(context, bind_data, state);
		if (state.page.empty()) {
			return;
		}
	}
	const auto count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.page.size() - state.position);
	for (idx_t column = 0; column < output.ColumnCount(); column++) {
		const auto source = state.output[column];
		auto &vector = output.data[column];
		const auto &type = vector.GetType();
		for (idx_t row = 0; row < count; row++) {
			if (source < 0) {
				vector.SetValue(row, Value::BIGINT(static_cast<int64_t>(state.row_id + row)));
				continue;
			}
			const auto &text = state.page[state.position + row][static_cast<size_t>(source)];
			if (!text || (text->empty() && type.id() != LogicalTypeId::VARCHAR)) {
				vector.SetValue(row, Value(type));
				continue;
			}
			string error;
			const auto converted = Value(*text).DefaultTryCastAs(type, &error);
			if (!converted) {
				if (bind_data.options.on_cast_error == CastErrorMode::FAIL || !state.read.items.empty()) {
					throw ConversionException("RODS: %s of view %s is '%s', which is no %s: %s",
					                          state.read.columns[static_cast<size_t>(source)], bind_data.view.view,
					                          *text, type.ToString(), error);
				}
				vector.SetValue(row, Value(type));
				continue;
			}
			vector.SetValue(row, *converted);
		}
	}
	output.SetChildCardinality(count);
	state.position += count;
	state.row_id += count;
}

void RodsScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RodsScanState>();
	while (true) {
		RodsScanRows(context, data, output);
		if (!state.local_filter || output.size() == 0) {
			return;
		}
		if (ApplyLocalFilter(context, *state.local_filter, output)) {
			return;
		}
	}
}


// ---------------------------------------------------------------------------
// The views of the deployment, and the rods schema of an attached catalog
// ---------------------------------------------------------------------------

//! Rows a page of the view listing asks for: paths are short, and there are
//! a few thousand of them.
constexpr uint64_t RODS_LISTING_PAGE_ROWS = 2000;

string RodsListKey(const ofquack::FusionConfig &config, const string &principal) {
	// Not a name a schema := can take, or the two listings would share a key.
	return EndpointKey(config, "\nrods", principal);
}

std::vector<ofquack::RodsListedView> ListedFromCache(const std::vector<ofquack::TableInfo> &tables) {
	std::vector<ofquack::RodsListedView> views;
	for (const auto &table : tables) {
		ofquack::RodsListedView view;
		view.name = table.name;
		const auto first = table.remarks.find('.');
		const auto second = first == string::npos ? first : table.remarks.find('.', first + 1);
		if (second == string::npos) {
			continue;
		}
		view.module = table.remarks.substr(0, first);
		view.business_object = table.remarks.substr(first + 1, second - first - 1);
		view.view = table.remarks.substr(second + 1);
		views.push_back(std::move(view));
	}
	return views;
}

//! The deployment's RODS views: from the metadata cache, else read through the
//! report page by page and checked against Oracle's own count, then cached.
//! Drops what this process holds for a key: its deployment and the views
//! described under it, so the next read asks Oracle again.
void ForgetRods(const string &key) {
	std::lock_guard<std::mutex> guard(Memory().lock);
	Memory().deployments.erase(key);
	auto &described = Memory().described;
	for (auto entry = described.begin(); entry != described.end();) {
		entry = entry->first.rfind(key + "\n", 0) == 0 ? described.erase(entry) : std::next(entry);
	}
}

std::vector<ofquack::RodsListedView> ListRodsViews(ClientContext &context, const ofquack::FusionConfig &config,
                                                   const string &principal, bool refresh) {
	auto &cache = MetadataCache::Get();
	const auto key = RodsListKey(config, principal);
	if (refresh) {
		// A refresh after a Fusion update: its deployment is new too.
		ForgetRods(key);
	}
	std::vector<ofquack::TableInfo> cached;
	if (!refresh && cache.TryGetTables(key, 0, cached)) {
		return ListedFromCache(cached);
	}
	const auto origin = Origin(config);
	auto transport = ofquack::CreateTransport(config);
	const auto request_context = RodsContext(context, principal);
	const auto deployment = RodsDeployment(*transport, request_context, key, origin);
	// One request when the answer fits, since each one filters every object's
	// JSON; a cut answer is continued in pages from where it stopped.
	std::vector<string> paths;
	int64_t expected = -1;
	const auto listing = ofquack::RodsViewsSql(origin, deployment);
	auto page = ofquack::RunMetadataQuery(*transport, request_context, listing);
	string previous_first;
	for (uint64_t offset = 0;;) {
		if (page.rows.empty()) {
			break;
		}
		// A report that ignores OFFSET hands the same page back for ever.
		const auto first = Cell(page.rows[0], "P");
		if (offset > 0 && first == previous_first) {
			throw ofquack::PermanentError("RODS: the view listing returned the same page twice");
		}
		previous_first = first;
		for (const auto &row : page.rows) {
			paths.push_back(Cell(row, "P"));
			expected = std::atoll(Cell(row, "N").c_str());
		}
		offset += page.rows.size();
		if (expected >= 0 && offset >= static_cast<uint64_t>(expected)) {
			break;
		}
		page = ofquack::RunMetadataQuery(*transport, request_context,
		                                 ofquack::ApplyPagination(listing, offset, RODS_LISTING_PAGE_ROWS));
	}
	if (expected >= 0 && static_cast<int64_t>(paths.size()) < expected) {
		throw ofquack::PermanentError("RODS: the view listing returned " + std::to_string(paths.size()) + " of the " +
		                              std::to_string(expected) + " views Oracle counts");
	}
	auto views = ofquack::NameRodsViews(paths);
	std::vector<ofquack::TableInfo> tables;
	tables.reserve(views.size());
	for (const auto &view : views) {
		tables.push_back({view.name, "VIEW", view.Qualified(), ""});
	}
	cache.PutTables(key, tables, static_cast<int64_t>(tables.size()));
	return views;
}

struct RodsViewsBindData : public TableFunctionData {
	//! Read at execution, not when EXPLAIN or PREPARE binds.
	ofquack::FusionConfig config;
	bool refresh = false;

	//! A listing (or a refresh) for whoever runs it: bound again each time.
	bool SupportStatementCache() const override {
		return false;
	}
};

struct RodsViewsState : public GlobalTableFunctionState {
	std::vector<ofquack::RodsListedView> views;
	idx_t offset = 0;
};

unique_ptr<FunctionData> RodsViewsBind(ClientContext &context, TableFunctionBindInput &input,
                                       vector<LogicalType> &return_types, vector<Identifier> &names) {
	FusionScanOptions options;
	const auto config = ResolveFusionConfig(context, input.named_parameters, options);
	RequireUsableCredentials(config);
	const auto refresh = input.named_parameters.find("refresh");
	auto bind_data = make_uniq<RodsViewsBindData>();
	bind_data->config = config;
	bind_data->refresh = refresh != input.named_parameters.end() && !refresh->second.IsNull() &&
	                     refresh->second.GetValue<bool>();
	names = {"view_name", "module", "business_object", "view"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	return std::move(bind_data);
}

unique_ptr<GlobalTableFunctionState> RodsViewsInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind_data = input.bind_data->Cast<RodsViewsBindData>();
	auto state = make_uniq<RodsViewsState>();
	try {
		state->views = ListRodsViews(context, bind_data.config, CachePrincipal(bind_data.config), bind_data.refresh);
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error);
	}
	return std::move(state);
}

void RodsViewsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RodsViewsState>();
	const auto &views = state.views;
	const auto count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, views.size() - state.offset);
	for (idx_t row = 0; row < count; row++) {
		const auto &view = views[state.offset + row];
		output.data[0].SetValue(row, Value(view.name));
		output.data[1].SetValue(row, Value(view.module));
		output.data[2].SetValue(row, Value(view.business_object));
		output.data[3].SetValue(row, Value(view.view));
	}
	output.SetChildCardinality(count);
	state.offset += count;
}

optional_ptr<TableCatalogEntry> RodsTableEntryOf(optional_ptr<const FunctionData> bind_data) {
	return bind_data->Cast<RodsBindData>().table_entry;
}

TableFunction RodsScanFunction() {
	TableFunction function({}, RodsScan, nullptr, RodsInit);
	function.name = "fusion_scanner_rods_scan";
	function.projection_pushdown = true;
	function.filter_pushdown = true;
	function.get_table_entry = RodsTableEntryOf;
	function.to_string = RodsToString;
	return function;
}

class RodsViewGenerator : public DefaultGenerator {
public:
	RodsViewGenerator(Catalog &catalog, SchemaCatalogEntry &schema_p, ofquack::FusionConfig config_p,
	                  FusionScanOptions options_p, const string &principal_p)
	    : DefaultGenerator(catalog), schema(schema_p), config(std::move(config_p)), options(std::move(options_p)),
	      principal(principal_p), key(RodsListKey(config, principal_p)) {
	}

	//! From the cache only: no ClientContext here to cancel a read with.
	//! oracle_fusion_rods_views() reads the listing into it.
	vector<Identifier> GetDefaultEntries() override {
		std::lock_guard<std::mutex> guard(lock);
		Load();
		vector<Identifier> names;
		names.reserve(listed.size());
		for (const auto &view : listed) {
			names.emplace_back(view.second.first);
		}
		return offered.Offer(std::move(names));
	}

	//! Only names the listing holds: an entry, once made, stays in the catalog,
	//! so a typo must not become one, nor a name read before the listing under
	//! a spelling the listing gives otherwise. With no listing cached it is read
	//! here, once -- this call has a context to cancel it with.
	unique_ptr<CatalogEntry> CreateDefaultEntry(ClientContext &context, const Identifier &entry_name) override {
		const auto &wanted = entry_name.GetIdentifierName();
		string entry_label;
		string target;
		{
			std::lock_guard<std::mutex> guard(lock);
			Load();
			if (listed.empty()) {
				// A failure is the failure, not "no such view": Ctrl-C, an expired
				// token or an unreachable host each say so.
				try {
					// Kept from the answer, not read back: a read-only cache never holds it.
					for (const auto &view : ListRodsViews(context, config, principal, false)) {
						listed.emplace(StringUtil::Upper(view.name), std::make_pair(view.name, view.Qualified()));
					}
				} catch (const ofquack::FusionError &error) {
					ThrowFusionError(error);
				}
				loaded_revision = MetadataCache::Get().TablesRevision(key);
			}
			const auto found = listed.find(StringUtil::Upper(wanted));
			if (found == listed.end()) {
				return offered.None(entry_name);
			}
			entry_label = found->second.first;
			target = found->second.second;
		}
		CreateTableInfo info(schema, Identifier(entry_label));
		return make_uniq<RemoteEntry>(
		    catalog, schema, info, "rods_fields_not_read_yet", config, principal,
		    [config = config, options = options, target](ClientContext &scan_context, TableCatalogEntry &entry) {
			    auto bind = BindRodsView(scan_context, config, options, target);
			    bind->table_entry = entry;
			    RemoteRead read;
			    read.columns = bind->columns;
			    read.bind_data = std::move(bind);
			    read.function = RodsScanFunction();
			    return read;
		    });
	}

private:
	//! The listing in memory, read again only when the cache's changes: a
	//! listing creates an entry for each of thousands of names.
	void Load() {
		auto &cache = MetadataCache::Get();
		const auto revision = cache.TablesRevision(key);
		if (loaded && revision == loaded_revision) {
			return;
		}
		listed.clear();
		std::vector<ofquack::TableInfo> cached;
		if (cache.TryGetTables(key, 0, cached)) {
			for (const auto &table : cached) {
				listed.emplace(StringUtil::Upper(table.name), std::make_pair(table.name, table.remarks));
			}
		}
		loaded = true;
		loaded_revision = revision;
	}

	SchemaCatalogEntry &schema;
	ofquack::FusionConfig config;
	FusionScanOptions options;
	string principal;
	string key;
	std::mutex lock;
	//! Upper-cased name to (name, module.businessObject.view).
	std::map<string, std::pair<string, string>> listed;
	OfferedNames offered;
	bool loaded = false;
	uint64_t loaded_revision = 0;
};

} // namespace

void ForgetRodsMetadata(const ofquack::FusionConfig &config, const string &principal) {
	const auto key = RodsListKey(config, principal);
	ForgetRods(key);
	MetadataCache::Get().InvalidateTables(key);
}

string RodsDeploymentOf(ClientContext &context, const ofquack::FusionConfig &config, const string &principal) {
	auto transport = ofquack::CreateTransport(config);
	return RodsDeployment(*transport, RodsContext(context, principal), RodsListKey(config, principal), Origin(config));
}

unique_ptr<FunctionData> PushRodsAggregate(const FunctionData &bind_data, const vector<column_t> &column_ids,
                                           optional_ptr<TableFilterSet> filters, const vector<PushedItem> &items) {
	const auto *rods = dynamic_cast<const RodsBindData *>(&bind_data);
	if (!rods || !rods->pushed.items.empty() || items.empty()) {
		return nullptr;
	}
	RodsScanState planned;
	PlanRodsRead(*rods, column_ids, filters, planned);
	if (planned.local_filter) {
		return nullptr;
	}
	ofquack::RodsRead read;
	vector<std::pair<string, LogicalType>> casts;
	read.where = std::move(planned.read.where);
	read.where_fields = std::move(planned.read.where_fields);
	read.parameters = std::move(planned.read.parameters);
	for (const auto &item : items) {
		ofquack::RodsItem out;
		if (item.function == "count_star") {
			out = {"COUNT(*)", "int64"};
		} else {
			if (item.column >= rods->view.fields.size()) {
				return nullptr;
			}
			const auto &field = rods->view.fields[item.column];
			const bool whole = IsWhole(field.type);
			// A big-decimal is text here: only a cast makes it a number, and DuckDB's
			// rounds half away from zero as Oracle's ROUND does.
			const bool decimal = field.type == "big-decimal" && item.cast.id() == LogicalTypeId::DECIMAL;
			if (item.cast.id() != LogicalTypeId::INVALID && !decimal) {
				return nullptr;
			}
			const auto read_as = decimal ? item.cast : RodsLogicalType(field.type);
			auto operand = "u." + ofquack::RodsAlias(field.name);
			if (decimal) {
				operand = "ROUND(" + operand + ", " + std::to_string(DecimalType::GetScale(item.cast)) + ")";
				const std::pair<string, LogicalType> cast("MAX(ABS(" + operand + "))", item.cast);
				if (std::find(casts.begin(), casts.end(), cast) == casts.end()) {
					casts.push_back(cast);
				}
			}
			if (item.function.empty()) {
				if (decimal || item.type != read_as || (!whole && field.type != "string" && field.type != "date")) {
					return nullptr;
				}
				// The day is all BOSS returns of a date; its time would split the group.
				out = {field.type == "date" ? "TRUNC(" + operand + ")" : operand, field.type};
				read.groups++;
			} else if (item.function == "count" && item.type == LogicalType::BIGINT) {
				out = {"COUNT(" + operand + ")", "int64"};
			} else if ((item.function == "min" || item.function == "max") && item.type == read_as &&
			           (whole || decimal || field.type == "date" || field.type == "date-time" || field.type == "double" ||
			            field.type == "float")) {
				out = {StringUtil::Upper(item.function) + "(" + operand + ")", field.type};
			} else if (item.function == "sum" &&
			           ((whole && item.type == LogicalType::HUGEINT) ||
			            (decimal && item.type == LogicalType::DECIMAL(38, DecimalType::GetScale(item.cast))))) {
				out = {"SUM(" + operand + ")", "big-decimal"};
			} else {
				return nullptr;
			}
			read.where_fields.push_back(field.name);
		}
		read.columns.push_back("C" + std::to_string(read.columns.size()));
		read.items.push_back(std::move(out));
	}
	auto pushed = make_uniq<RodsBindData>(*rods);
	// Past the columns asked for, what the scan checks the answer by.
	const auto check = [&](const string &bql, const char *type) {
		read.columns.push_back("C" + std::to_string(read.columns.size()));
		read.items.push_back({bql, type});
	};
	for (const auto &cast : casts) {
		pushed->pushed_casts.emplace_back(read.columns.size(), cast.second);
		check(cast.first, "big-decimal");
	}
	if (read.groups > 0) {
		check("COUNT(*) OVER ()", "int64");
	}
	pushed->pushed = std::move(read);
	pushed->table_entry = nullptr;
	return std::move(pushed);
}

bool ExplainRodsScan(FunctionData &bind_data, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters) {
	auto *rods = dynamic_cast<RodsBindData *>(&bind_data);
	if (!rods) {
		return false;
	}
	RodsScanState planned;
	PlanRodsRead(*rods, column_ids, filters, planned);
	rods->explained = ofquack::BuildRodsRequest(planned.read, 0, ofquack::RODS_PAGE_ROWS);
	if (planned.local_filter) {
		rods->explained += "\n(and filters BOSS is not sent, applied by DuckDB)";
	}
	return true;
}

unique_ptr<DefaultGenerator> MakeRodsViewGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                                    const ofquack::FusionConfig &config,
                                                    const FusionScanOptions &options, const string &principal) {
	return make_uniq<RodsViewGenerator>(catalog, schema, config, options, principal);
}

void RegisterFusionRodsFunction(ExtensionLoader &loader) {
	TableFunction function("oracle_fusion_rods", {LogicalType::VARCHAR}, RodsScan, RodsBind, RodsInit);
	function.projection_pushdown = true;
	function.filter_pushdown = true;
	function.to_string = RodsToString;
	AddFusionNamedParameters(function);
	RegisterDocumented(loader, std::move(function), {"view"},
	                   {"Reads a Fusion business object view (RODS) through BOSS, with the BOSS token the browser "
	                    "sign-in got for the secret's BOSS_POD. Columns and filters it can are sent to BOSS.",
	                    "SELECT * FROM oracle_fusion_rods('journalLinesExtract') WHERE periodName = 'Dec-26'",
	                    {"oracle_fusion", "rods"}});

	TableFunction views("oracle_fusion_rods_views", {}, RodsViewsScan, RodsViewsBind, RodsViewsInit);
	AddFusionNamedParameters(views);
	AddNamedParameter(views, "refresh", LogicalType::BOOLEAN);
	RegisterDocumented(loader, std::move(views), {},
	                   {"Lists the RODS views of the environment's BOSS deployment, from Oracle's own metadata, and "
	                    "caches the list: an attached catalog's rods schema shows what it holds.",
	                    "SELECT * FROM oracle_fusion_rods_views() WHERE view_name LIKE 'journal%'",
	                    {"oracle_fusion", "rods"}});
}

} // namespace duckdb

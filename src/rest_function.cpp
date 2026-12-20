#include "ofquack/rest_function.hpp"

#include "duckdb/common/types/decimal.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/function_docs.hpp"
#include "ofquack/fusion_filter.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/metadata_cache.hpp"
#include "ofquack/remote_entry.hpp"

#include <algorithm>
#include <map>
#include <mutex>

namespace duckdb {

namespace {

const char *const PARENT_PREFIX = "__parent_";
const char *const CHILD_SEPARATOR = "__";
const char *const MAX_PARENTS_SETTING = "fusion_scanner_rest_max_parents";
//! More requests for the keys of a join than this, and one over their span is sent.
constexpr idx_t MAX_JOIN_KEY_BATCHES = 20;
//! More for an IN list someone wrote, and it stays with DuckDB.
constexpr idx_t MAX_LIST_KEY_BATCHES = 100;
//! Larger than other tables' guess: the child is then the side of a join that
//! is handed the other's keys, and without keys it cannot be read.
constexpr idx_t REST_ROWS_GUESS = 1000000;
constexpr idx_t REST_CHILD_ROWS_GUESS = 100000000;

using NodePtr = std::shared_ptr<const ofquack::RestNode>;

struct RestMemory {
	std::mutex lock;
	//! Per list key (endpoint, family, person), then resource.
	std::map<string, std::map<string, NodePtr>> described;
};

RestMemory &Memory() {
	static RestMemory memory;
	return memory;
}

string RestListKey(const ofquack::FusionConfig &config, const string &family, const string &principal) {
	// Not a name a schema := can take, as for RODS.
	return EndpointKey(config, "\nrest:" + family, principal);
}

ofquack::RequestContext RestContext(ClientContext &context, const string &principal) {
	ofquack::RequestContext request_context;
	request_context.is_cancelled = [&context]() {
		return context.IsInterrupted();
	};
	PinTo(request_context, principal);
	return request_context;
}

//! Runs one piece of work with Fusion, its failures said as DuckDB's.
template <class WORK>
auto Translated(WORK &&work) -> decltype(work()) {
	try {
		return work();
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error);
	} catch (const Exception &) {
		throw;
	} catch (const std::runtime_error &error) {
		throw IOException("REST: Fusion answered something unreadable: %s", error.what());
	}
}

NodePtr DescribeResource(ClientContext &context, const ofquack::FusionConfig &config, const string &family,
                         const string &principal, const string &name) {
	const auto key = RestListKey(config, family, principal);
	{
		std::lock_guard<std::mutex> guard(Memory().lock);
		const auto &described = Memory().described[key];
		const auto found = described.find(name);
		if (found != described.end()) {
			return found->second;
		}
	}
	return Translated([&]() {
		auto transport = ofquack::CreateTransport(config);
		const auto body = transport->GetRest(ofquack::RestResourcePath(family, name) + "/describe",
		                                     RestContext(context, principal));
		NodePtr node = std::make_shared<ofquack::RestNode>(ofquack::ParseRestDescribe(name, body));
		std::lock_guard<std::mutex> guard(Memory().lock);
		Memory().described[key][name] = node;
		return node;
	});
}

//! The family's resource names: from the metadata cache, else read and cached.
std::vector<string> ListResources(ClientContext &context, const ofquack::FusionConfig &config, const string &family,
                                  const string &principal, bool refresh) {
	auto &cache = MetadataCache::Get();
	const auto key = RestListKey(config, family, principal);
	std::vector<ofquack::TableInfo> tables;
	std::vector<string> names;
	if (!refresh && cache.TryGetTables(key, 0, tables)) {
		for (const auto &table : tables) {
			names.push_back(table.name);
		}
		return names;
	}
	auto transport = ofquack::CreateTransport(config);
	names = ofquack::ParseRestList(transport->GetRest(
	    ofquack::RestUrl("/" + family + "/resources/latest/describe", {{"metadataMode", "list"}}),
	    RestContext(context, principal)));
	{
		// What was described before the refresh may have changed with it.
		std::lock_guard<std::mutex> guard(Memory().lock);
		Memory().described.erase(key);
	}
	tables.clear();
	for (const auto &name : names) {
		tables.push_back({name, "REST", "", ""});
	}
	cache.PutTables(key, tables, static_cast<int64_t>(tables.size()));
	return names;
}

const ofquack::RestNode *ChildOf(const ofquack::RestNode &node, const string &name) {
	const ofquack::RestNode *found = nullptr;
	for (const auto &child : node.children) {
		if (child.name == name) {
			return &child;
		}
		if (StringUtil::CIEquals(child.name, name)) {
			found = &child;
		}
	}
	return found;
}

//! The conditions of a scan that go to Fusion. DuckDB applies every one of
//! them again, so they may only narrow the read, never decide it.
struct RestFilters {
	std::vector<string> conditions;
	//! One request each; together they cover the keys. Empty: one request.
	std::vector<string> batches;
	//! Whether anything here picks rows by value, as reading a child needs.
	bool restricts = false;
};

bool RestLiteral(const Value &value, const ofquack::RestAttribute &attribute, string &out) {
	if (value.IsNull()) {
		return false;
	}
	const auto &type = value.type();
	if (attribute.type == "integer" || attribute.type == "number") {
		if (!type.IsIntegral() && !(attribute.type == "number" && type.id() == LogicalTypeId::DECIMAL)) {
			return false;
		}
		out = value.ToString();
		if (out.find('.') != string::npos) {
			// One spelling per number, or a key would be sent twice.
			out.erase(out.find_last_not_of('0') + 1);
			if (out.back() == '.') {
				out.pop_back();
			}
		}
		return true;
	}
	if (attribute.type == "date" && type.id() == LogicalTypeId::DATE) {
		const auto text = value.ToString();
		// Before the Gregorian calendar Oracle and DuckDB count days apart.
		if (text.size() != 10 || text < "1582-10-15" || text.find_first_not_of("0123456789-") != string::npos) {
			return false;
		}
		out = "'" + text + "'";
		return true;
	}
	if (attribute.type == "string" && type.id() == LogicalTypeId::VARCHAR) {
		const auto literal = ofquack::RestTextLiteral(StringValue::Get(value));
		out = literal.value_or("");
		return literal.has_value();
	}
	return false;
}

bool IsTheColumn(const Expression &expression) {
	return expression.GetExpressionClass() == ExpressionClass::BOUND_REF &&
	       expression.Cast<BoundReferenceExpression>().Index() == 0;
}

//! Notes what of a predicate on one attribute Fusion can be sent.
void CollectFilter(const Expression &expression, const ofquack::RestAttribute &attribute, RestFilters &out) {
	if (!attribute.queryable) {
		return;
	}
	const auto take = [&](std::vector<string> batches) {
		if (batches.empty()) {
			return;
		}
		if (batches.size() == 1) {
			// A join hands the same keys over more than once.
			if (std::find(out.conditions.begin(), out.conditions.end(), batches[0]) == out.conditions.end()) {
				out.conditions.push_back(std::move(batches[0]));
			}
		} else if (out.batches.empty()) {
			out.batches = std::move(batches);
		} else {
			// A second list would multiply the requests.
			return;
		}
		out.restricts = true;
	};
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_CONJUNCTION &&
	    expression.GetExpressionType() == ExpressionType::CONJUNCTION_AND) {
		for (const auto &child : expression.Cast<BoundConjunctionExpression>().GetChildren()) {
			CollectFilter(*child, attribute, out);
		}
		return;
	}
	vector<std::pair<int64_t, int64_t>> intervals;
	if (attribute.type == "integer" && KeyIntervals(expression, intervals)) {
		std::vector<string> keys;
		std::vector<std::pair<int64_t, int64_t>> ranges;
		for (const auto &interval : intervals) {
			if (interval.first == interval.second) {
				keys.push_back(std::to_string(interval.first));
			} else {
				ranges.push_back(interval);
			}
		}
		auto batches = ofquack::RestKeyBatches(attribute.name, keys, ranges);
		if (batches.size() > MAX_JOIN_KEY_BATCHES) {
			batches = ofquack::RestKeyBatches(attribute.name, {}, {{intervals.front().first, intervals.back().second}});
		}
		take(std::move(batches));
		return;
	}
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_FUNCTION &&
	    BoundComparisonExpression::IsComparison(expression)) {
		const auto &comparison = expression.Cast<BoundFunctionExpression>();
		const auto &left = BoundComparisonExpression::Left(comparison);
		const auto &right = BoundComparisonExpression::Right(comparison);
		string op;
		switch (comparison.GetExpressionType()) {
		case ExpressionType::COMPARE_EQUAL:
			op = "=";
			break;
		case ExpressionType::COMPARE_NOTEQUAL:
			// Where Fusion ignores case, <> 'foo' would leave out 'FOO', and nothing
			// here could bring it back; = only gives more than was asked for.
			if (attribute.type == "string") {
				return;
			}
			op = "<>";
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
			return;
		}
		// Text orders by a collation Fusion does not say; only equality is the same.
		string literal;
		if (!IsTheColumn(left) || right.GetExpressionClass() != ExpressionClass::BOUND_CONSTANT ||
		    (attribute.type == "string" && op != "=") ||
		    !RestLiteral(right.Cast<BoundConstantExpression>().GetValue(), attribute, literal)) {
			return;
		}
		out.conditions.push_back(attribute.name + " " + op + " " + literal);
		out.restricts = out.restricts || op != "<>";
		return;
	}
	if (expression.GetExpressionClass() != ExpressionClass::BOUND_OPERATOR) {
		return;
	}
	const auto &children = expression.Cast<BoundOperatorExpression>().GetChildren();
	if (children.empty() || !IsTheColumn(*children[0])) {
		return;
	}
	switch (expression.GetExpressionType()) {
	case ExpressionType::OPERATOR_IS_NULL:
		out.conditions.push_back(attribute.name + " is null");
		return;
	case ExpressionType::OPERATOR_IS_NOT_NULL:
		out.conditions.push_back(attribute.name + " is not null");
		return;
	case ExpressionType::COMPARE_IN: {
		std::vector<string> literals;
		for (idx_t index = 1; index < children.size(); index++) {
			string literal;
			// One value that cannot be sent keeps the whole list here: without it rows would be missing.
			if (children[index]->GetExpressionClass() != ExpressionClass::BOUND_CONSTANT ||
			    !RestLiteral(children[index]->Cast<BoundConstantExpression>().GetValue(), attribute, literal)) {
				return;
			}
			literals.push_back(std::move(literal));
		}
		auto batches = ofquack::RestKeyBatches(attribute.name, literals);
		if (batches.size() <= MAX_LIST_KEY_BATCHES) {
			take(std::move(batches));
		}
		return;
	}
	default:
		return;
	}
}

//! Where a column's value comes from: level 0 is the top resource.
struct RestColumn {
	idx_t level;
	const ofquack::RestAttribute *attribute;
};

struct RestBindData : public TableFunctionData {
	ofquack::FusionConfig config;
	FusionScanOptions options;
	string principal;
	string family;
	//! As SQL names it: invoices__invoiceLines.
	string label;
	NodePtr root;
	//! From the top resource to the one read; into `root`.
	std::vector<const ofquack::RestNode *> chain;
	string finder;
	idx_t max_parents = 0;
	optional_ptr<TableCatalogEntry> table_entry;
	string explained;
	vector<FusionColumn> columns;
	//! Where each column comes from, in step with `columns`; the keys of the
	//! levels above the one read come first.
	vector<RestColumn> sources;
	idx_t parent_columns = 0;
	vector<string> not_read;

	const ofquack::RestNode &Leaf() const {
		return *chain.back();
	}
	bool IsChild() const {
		return chain.size() > 1;
	}
	//! Bound again per execution, as a RODS read is.
	bool SupportStatementCache() const override {
		return false;
	}
};

//! One collection being read, and the keys of the rows above it.
struct RestCollection {
	string path;
	idx_t level = 0;
	std::vector<std::optional<string>> above;
	//! The parents with their children in them.
	bool expand = false;
	std::vector<ofquack::RestField> fields;
	ofquack::RestPager pager;
};

struct RestScanState : public GlobalTableFunctionState {
	std::shared_ptr<ofquack::FusionTransport> transport;
	RestFilters filters;
	unique_ptr<Expression> local_filter;
	//! What is read of the last level; then, per output column, its position in
	//! a row (the keys above, then these); -1 for a row id.
	std::vector<ofquack::RestField> leaf_fields;
	vector<int64_t> output;
	//! Innermost last, so a parent's rows are read before the next parents.
	std::vector<RestCollection> open;
	bool started = false;
	idx_t parents = 0;
	std::vector<std::vector<std::optional<string>>> page;
	idx_t position = 0;
	idx_t row_id = 0;

	idx_t MaxThreads() const override {
		return 1;
	}
};

string ColumnWireType(const ofquack::RestAttribute &attribute, const FusionScanOptions &options) {
	// Text holds any number; the check for a fit is then none.
	return attribute.type == "number" && options.number_mode == ofquack::NumberMode::TEXT ? "string" : attribute.type;
}

LogicalType RestLogicalType(const string &type) {
	if (type == "integer") {
		return LogicalType::BIGINT;
	}
	if (type == "number") {
		return LogicalType::DECIMAL(38, 10);
	}
	if (type == "date") {
		return LogicalType::DATE;
	}
	if (type == "datetime") {
		return LogicalType::TIMESTAMP_TZ;
	}
	if (type == "boolean") {
		return LogicalType::BOOLEAN;
	}
	return LogicalType::VARCHAR;
}

//! `name` is a resource, or root__child[__child...].
unique_ptr<RestBindData> BindRest(ClientContext &context, const ofquack::FusionConfig &config,
                                  const FusionScanOptions &options, const string &family, const string &root,
                                  const std::vector<string> &path) {
	auto bind = make_uniq<RestBindData>();
	bind->config = config;
	bind->options = options;
	RequireUsableCredentials(bind->config);
	bind->principal = CachePrincipal(bind->config);
	bind->family = family;
	bind->root = DescribeResource(context, bind->config, family, bind->principal, root);
	bind->label = bind->root->name;
	bind->chain.push_back(bind->root.get());
	for (const auto &name : path) {
		const auto *child = ChildOf(bind->Leaf(), name);
		if (!child) {
			string known;
			for (const auto &candidate : bind->Leaf().children) {
				known += (known.empty() ? "" : ", ") + candidate.name;
			}
			throw BinderException("REST resource %s has no child '%s'; its children: %s", bind->label, name,
			                      known.empty() ? "none" : known);
		}
		bind->chain.push_back(child);
		bind->label += CHILD_SEPARATOR + child->name;
	}
	Value max_parents;
	if (context.TryGetCurrentSetting(MAX_PARENTS_SETTING, max_parents) && !max_parents.IsNull()) {
		bind->max_parents = max_parents.GetValue<uint64_t>();
	}
	const auto add = [&](const string &name, idx_t level, const ofquack::RestAttribute &attribute) {
		FusionColumn column;
		column.name = name;
		column.type = RestLogicalType(ColumnWireType(attribute, options));
		column.type_from_dictionary = true;
		bind->columns.push_back(column);
		bind->sources.push_back({level, &attribute});
	};
	if (bind->IsChild()) {
		const auto &top = *bind->chain[0];
		const auto *key = top.key.size() == 1 ? top.Attribute(top.key[0]) : nullptr;
		if (!key || !key->queryable) {
			throw BinderException("The children of REST resource %s cannot be read: its key is not one attribute to look "
			                      "a parent up by",
			                      top.name);
		}
		for (idx_t level = 0; level + 1 < bind->chain.size(); level++) {
			const auto &node = *bind->chain[level];
			for (const auto &part : node.key) {
				add(PARENT_PREFIX + (level == 0 ? "" : node.name + "_") + part, level, *node.Attribute(part));
			}
		}
		bind->parent_columns = bind->columns.size();
	}
	for (const auto &attribute : bind->Leaf().attributes) {
		if (attribute.Readable()) {
			add(attribute.name, bind->chain.size() - 1, attribute);
		} else {
			bind->not_read.push_back(attribute.name + " (" + attribute.type + ")");
		}
	}
	if (bind->columns.size() == bind->parent_columns) {
		throw BinderException("REST resource %s has no attribute this extension reads", bind->label);
	}
	return bind;
}

void PlanRestRead(const RestBindData &bind, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters,
                  RestScanState &state) {
	const auto field = [&](const ofquack::RestAttribute &attribute) -> idx_t {
		for (idx_t index = 0; index < state.leaf_fields.size(); index++) {
			if (state.leaf_fields[index].name == attribute.name) {
				return index;
			}
		}
		state.leaf_fields.push_back({attribute.name, ColumnWireType(attribute, bind.options)});
		return state.leaf_fields.size() - 1;
	};
	for (const auto id : column_ids) {
		if (id >= bind.columns.size()) {
			state.output.push_back(-1);
		} else if (id < bind.parent_columns) {
			state.output.push_back(static_cast<int64_t>(id));
		} else {
			state.output.push_back(static_cast<int64_t>(bind.parent_columns + field(*bind.sources[id].attribute)));
		}
	}
	// The key tells rows apart across pages; without one their links do.
	for (const auto &part : bind.Leaf().key) {
		field(*bind.Leaf().Attribute(part));
	}
	if (state.leaf_fields.empty()) {
		field(*bind.sources[bind.parent_columns].attribute);
	}
	if (filters) {
		// Noted and never claimed: what Fusion is sent stays with the scan too.
		auto split = SplitFusionFilters(*filters, bind.columns, column_ids,
		                                [&](const Expression &expression, const FusionColumn &column, string &) {
			                                const auto index = static_cast<idx_t>(&column - bind.columns.data());
			                                const auto &source = bind.sources[index];
			                                // shortcut: a filter on a child's own columns, or under a finder, is
			                                // applied here only; send it once reads by it prove too slow.
			                                if (source.level == 0 && bind.finder.empty()) {
				                                CollectFilter(expression, *source.attribute, state.filters);
			                                }
			                                return false;
		                                });
		state.local_filter = std::move(split.local);
	}
}

RestCollection OpenCollection(const RestBindData &bind, const RestScanState &state, idx_t level, string path,
                              std::vector<std::optional<string>> above, const string &q, bool expand) {
	const auto &node = *bind.chain[level];
	RestCollection collection;
	collection.path = std::move(path);
	collection.level = level;
	collection.above = std::move(above);
	collection.expand = expand;
	if (level + 1 == bind.chain.size()) {
		collection.fields = state.leaf_fields;
	} else {
		for (const auto &part : node.key) {
			collection.fields.push_back({part, ColumnWireType(*node.Attribute(part), bind.options)});
		}
	}
	std::vector<size_t> key_positions;
	for (const auto &part : node.key) {
		for (idx_t index = 0; index < collection.fields.size(); index++) {
			if (collection.fields[index].name == part) {
				key_positions.push_back(index);
			}
		}
	}
	collection.pager = ofquack::RestPager(bind.label, node, q, level == 0 ? bind.finder : "", std::move(key_positions),
	                                      level == 0, expand ? ofquack::REST_EXPAND_ROWS : ofquack::REST_PAGE_ROWS);
	return collection;
}

//! The collections a scan starts with, last first: one per batch of keys.
void OpenTop(const RestBindData &bind, RestScanState &state) {
	if (bind.IsChild() && !state.filters.restricts) {
		const auto &key = bind.columns[0].name;
		throw InvalidInputException("REST resource %s is read for given parents only. Name them: WHERE %s IN (...), or "
		                            "join it on %s to what holds them",
		                            bind.label, key, key);
	}
	string q;
	for (const auto &condition : state.filters.conditions) {
		q += (q.empty() ? "" : " and ") + condition;
	}
	auto batches = state.filters.batches;
	if (batches.empty()) {
		batches.emplace_back();
	}
	for (auto batch = batches.rbegin(); batch != batches.rend(); ++batch) {
		state.open.push_back(OpenCollection(bind, state, 0, ofquack::RestResourcePath(bind.family, bind.root->name), {},
		                                    q + (q.empty() || batch->empty() ? "" : " and ") + *batch,
		                                    bind.chain.size() == 2));
	}
}

string CollectionUrl(const RestBindData &bind, const RestScanState &state, const RestCollection &collection) {
	const bool leaf = collection.level + 1 == bind.chain.size();
	string fields;
	for (const auto &field : collection.fields) {
		fields += (fields.empty() ? "" : ",") + field.name;
	}
	auto params = collection.pager.Next();
	if (collection.expand) {
		const auto &child = bind.Leaf().name;
		string nested;
		for (const auto &field : state.leaf_fields) {
			nested += (nested.empty() ? "" : ",") + field.name;
		}
		params.emplace_back("expand", child);
		fields += ";" + child + ":" + nested;
	}
	if (!fields.empty()) {
		params.emplace_back("fields", fields);
	}
	// The links are what leads deeper, and what tells rows without a key apart.
	if (collection.expand || (leaf && collection.pager.Keyed())) {
		params.emplace_back("onlyData", "true");
	}
	return ofquack::RestUrl(collection.path, params);
}

//! Fetches one page of the innermost open collection; its rows go to the page
//! when they are the ones read, and open the collections below otherwise.
void FetchPage(ClientContext &context, const RestBindData &bind, RestScanState &state) {
	auto &collection = state.open.back();
	const auto level = collection.level;
	const bool leaf = level + 1 == bind.chain.size();
	const auto host = ofquack::HostOf(bind.config.endpoint);
	const auto child = leaf ? string() : bind.chain[level + 1]->name;
	const auto body =
	    state.transport->GetRest(CollectionUrl(bind, state, collection), RestContext(context, bind.principal));
	auto read = ofquack::ParseRestPage(body, collection.pager.Offset(), collection.fields, child);
	collection.pager.Accept(read);
	// Not the parent looked up again below: it was counted.
	if (!leaf && level == 0 && (collection.expand || bind.chain.size() > 2)) {
		state.parents += read.items.size();
		if (bind.max_parents > 0 && MaxValue<int64_t>(read.total, static_cast<int64_t>(state.parents)) >
		                                static_cast<int64_t>(bind.max_parents)) {
			throw ofquack::PermanentError("REST: " + bind.label + " would be read for more than " +
			                              std::to_string(bind.max_parents) + " parents (setting " + MAX_PARENTS_SETTING +
			                              "). Name fewer, or raise the setting");
		}
	}
	const auto above = collection.above;
	const bool expand = collection.expand;
	const auto keys = bind.chain[level]->key.size();
	if (collection.pager.Done()) {
		state.open.pop_back();
	}
	// `collection` may be gone from here on.
	const auto emit = [&](const std::vector<std::optional<string>> &prefix, std::vector<std::optional<string>> values) {
		auto row = prefix;
		row.insert(row.end(), std::make_move_iterator(values.begin()), std::make_move_iterator(values.end()));
		state.page.push_back(std::move(row));
	};
	std::vector<RestCollection> below;
	for (auto &item : read.items) {
		if (leaf) {
			emit(above, std::move(item.values));
			continue;
		}
		auto prefix = above;
		prefix.insert(prefix.end(), item.values.begin(), item.values.begin() + static_cast<int64_t>(keys));
		if (expand) {
			if (auto nested = ofquack::WholeNestedPage(item.nested, state.leaf_fields)) {
				// The checks a page read on its own goes through: no row twice, none missing.
				OpenCollection(bind, state, level + 1, "", {}, "", false).pager.Accept(*nested);
				for (auto &row : nested->items) {
					emit(prefix, std::move(row.values));
				}
				continue;
			}
			item.child = ofquack::NestedSelf(item.nested);
			if (item.child.empty()) {
				// Looked up again without expanding: that answer has the links.
				const auto &key = *bind.root->Attribute(bind.root->key[0]);
				const auto text = item.values[0].value_or("");
				const auto literal = key.type == "integer" || key.type == "number" ? std::optional<string>(text)
				                                                                     : ofquack::RestTextLiteral(text);
				if (!literal || literal->empty()) {
					throw ofquack::PermanentError("REST: a parent of " + bind.label + " cannot be looked up again");
				}
				below.push_back(OpenCollection(bind, state, 0, ofquack::RestResourcePath(bind.family, bind.root->name), {},
				                               key.name + " in (" + *literal + ")", false));
				continue;
			}
		}
		if (item.child.empty()) {
			throw ofquack::PermanentError("REST: a row of " + bind.chain[level]->name + " has no link to its " + child);
		}
		below.push_back(OpenCollection(bind, state, level + 1, ofquack::RestRelative(item.child, host, bind.family),
		                               std::move(prefix), "", false));
	}
	std::move(below.rbegin(), below.rend(), std::back_inserter(state.open));
}

//! A refusal to read a resource without a finder, with how to give one.
[[noreturn]] void ThrowRestError(const RestBindData &bind, const ofquack::FusionError &error) {
	const string said = error.what();
	if (said.find("supported finders") == string::npos) {
		ThrowFusionError(error);
	}
	string known;
	for (const auto &finder : bind.root->finders) {
		string needs;
		for (const auto &parameter : finder.parameters) {
			if (parameter.required) {
				needs += (needs.empty() ? "" : ", ") + string("'") + parameter.name + "': ...";
			}
		}
		known += "\n  SELECT * FROM oracle_fusion_rest('" + bind.root->name + "', finder := '" + finder.name + "'" +
		         (needs.empty() ? "" : ", params := {" + needs + "}") + ");";
	}
	throw InvalidInputException("REST resource %s is read through a finder only:%s\noracle_fusion_rest_describe('%s') "
	                            "lists their parameters.",
	                            bind.root->name, known, bind.root->name);
}

bool ScanRows(ClientContext &context, const RestBindData &bind, RestScanState &state, DataChunk &output) {
	while (state.position >= state.page.size()) {
		state.page.clear();
		state.position = 0;
		if (!state.started) {
			// Not at init: a join whose other side is empty never asks for a row.
			state.started = true;
			OpenTop(bind, state);
		}
		if (state.open.empty()) {
			return false;
		}
		try {
			FetchPage(context, bind, state);
		} catch (const ofquack::FusionError &error) {
			ThrowRestError(bind, error);
		} catch (const Exception &) {
			throw;
		} catch (const std::runtime_error &error) {
			throw IOException("REST: Fusion's answer for %s could not be read: %s", bind.label, error.what());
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
			if (!text) {
				vector.SetValue(row, Value(type));
				continue;
			}
			string error;
			const auto converted = Value(*text).DefaultTryCastAs(type, &error);
			if (!converted) {
				// Its form was checked already: a day or an hour that does not exist.
				throw IOException("REST: %s holds '%s', which is no %s", bind.label, *text, type.ToString());
			}
			vector.SetValue(row, *converted);
		}
	}
	output.SetChildCardinality(count);
	state.position += count;
	state.row_id += count;
	return true;
}

void RestScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	const auto &bind = data.bind_data->Cast<RestBindData>();
	auto &state = data.global_state->Cast<RestScanState>();
	while (ScanRows(context, bind, state, output)) {
		if (!state.local_filter || ApplyLocalFilter(context, *state.local_filter, output)) {
			return;
		}
	}
}

unique_ptr<GlobalTableFunctionState> RestInit(ClientContext &, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<RestBindData>();
	auto state = make_uniq<RestScanState>();
	PlanRestRead(bind, input.column_ids, input.filters, *state);
	state->transport = ofquack::CreateTransport(bind.config);
	return std::move(state);
}

InsertionOrderPreservingMap<string> RestToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	const auto &bind = input.bind_data->Cast<RestBindData>();
	result["Function"] = "ORACLE_FUSION_REST";
	result["Resource"] = bind.family + "/" + bind.label;
	if (!bind.explained.empty()) {
		result["Sent to Fusion"] = bind.explained;
	}
	if (!bind.not_read.empty()) {
		result["Not read"] = StringUtil::Join(bind.not_read, ", ");
	}
	return result;
}

unique_ptr<NodeStatistics> RestCardinality(ClientContext &, const FunctionData *bind_data) {
	return make_uniq<NodeStatistics>(bind_data->Cast<RestBindData>().IsChild() ? REST_CHILD_ROWS_GUESS : REST_ROWS_GUESS);
}

optional_ptr<TableCatalogEntry> RestTableEntryOf(optional_ptr<const FunctionData> bind_data) {
	return bind_data->Cast<RestBindData>().table_entry;
}

void Configure(TableFunction &function) {
	function.projection_pushdown = true;
	function.filter_pushdown = true;
	function.cardinality = RestCardinality;
	function.to_string = RestToString;
}

//! A resource as SQL names it outside a catalog: [schema.]resource[__child...].
void SplitRestName(const string &name, string &family, string &root, std::vector<string> &path) {
	const auto dot = name.find('.');
	const auto schema = dot == string::npos ? string("rest") : StringUtil::Lower(name.substr(0, dot));
	for (const auto &known : ofquack::REST_FAMILIES) {
		if (schema == known.schema) {
			family = known.path;
		}
	}
	if (family.empty()) {
		throw BinderException("'%s' is no REST schema: rest, rest_hcm or rest_crm", schema);
	}
	path = StringUtil::Split(dot == string::npos ? name : name.substr(dot + 1), CHILD_SEPARATOR);
	if (path.empty() || path[0].empty()) {
		throw BinderException("a REST resource name is needed, as in 'invoices' or 'rest_hcm.workers'");
	}
	root = path[0];
	path.erase(path.begin());
}

string NameArgument(const TableFunctionBindInput &input) {
	if (input.inputs.empty() || input.inputs[0].IsNull()) {
		throw BinderException("a REST resource name is needed, as in 'invoices' or 'rest_hcm.workers'");
	}
	return StringValue::Get(input.inputs[0]);
}

unique_ptr<FunctionData> RestBind(ClientContext &context, TableFunctionBindInput &input,
                                  vector<LogicalType> &return_types, vector<Identifier> &names) {
	string family;
	string root;
	std::vector<string> path;
	SplitRestName(NameArgument(input), family, root, path);
	FusionScanOptions options;
	const auto config = ResolveFusionConfig(context, input.named_parameters, options);
	auto bind = BindRest(context, config, options, family, root, path);
	const auto finder = input.named_parameters.find("finder");
	const auto params = input.named_parameters.find("params");
	if (finder != input.named_parameters.end() && !finder->second.IsNull()) {
		if (bind->IsChild()) {
			throw BinderException("a finder reads a top resource, not the children of one");
		}
		std::vector<std::pair<string, string>> values;
		if (params != input.named_parameters.end() && !params->second.IsNull()) {
			const auto &type = params->second.type();
			if (type.id() != LogicalTypeId::STRUCT) {
				throw BinderException("params takes the finder's parameters as {'Name': value, ...}");
			}
			const auto &children = StructValue::GetChildren(params->second);
			for (idx_t index = 0; index < children.size(); index++) {
				// NULL is refused with '': Fusion answered every row to a parameter left empty.
				values.emplace_back(StructType::GetChildName(type, index).GetIdentifierName(),
				                    children[index].IsNull() ? string() : children[index].ToString());
			}
		}
		try {
			bind->finder = ofquack::RestFinderCall(*bind->root, StringValue::Get(finder->second), values);
		} catch (const ofquack::PermanentError &error) {
			throw BinderException(error.what());
		}
	} else if (params != input.named_parameters.end()) {
		throw BinderException("params are a finder's: name it with finder := '...'");
	}
	for (const auto &column : bind->columns) {
		names.emplace_back(column.name);
		return_types.push_back(column.type);
	}
	return std::move(bind);
}

// ---------------------------------------------------------------------------
// What there is to read
// ---------------------------------------------------------------------------

struct RestRowsBindData : public TableFunctionData {
	ofquack::FusionConfig config;
	bool refresh = false;
	string family;
	string root;
	std::vector<string> path;

	bool SupportStatementCache() const override {
		return false;
	}
};

struct RestRowsState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;
};

void RestRowsScan(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RestRowsState>();
	const auto count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.rows.size() - state.offset);
	for (idx_t row = 0; row < count; row++) {
		for (idx_t column = 0; column < output.ColumnCount(); column++) {
			output.data[column].SetValue(row, state.rows[state.offset + row][column]);
		}
	}
	output.SetChildCardinality(count);
	state.offset += count;
}

unique_ptr<RestRowsBindData> BindRows(ClientContext &context, TableFunctionBindInput &input) {
	auto bind = make_uniq<RestRowsBindData>();
	FusionScanOptions options;
	bind->config = ResolveFusionConfig(context, input.named_parameters, options);
	RequireUsableCredentials(bind->config);
	return bind;
}

unique_ptr<FunctionData> RestResourcesBind(ClientContext &context, TableFunctionBindInput &input,
                                           vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto bind = BindRows(context, input);
	const auto refresh = input.named_parameters.find("refresh");
	bind->refresh = refresh != input.named_parameters.end() && !refresh->second.IsNull() &&
	                refresh->second.GetValue<bool>();
	names = {"schema_name", "resource_name", "error"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> RestResourcesInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<RestRowsBindData>();
	auto state = make_uniq<RestRowsState>();
	const auto principal = CachePrincipal(bind.config);
	for (const auto &family : ofquack::REST_FAMILIES) {
		Translated([&]() {
			try {
				for (const auto &name : ListResources(context, bind.config, family.path, principal, bind.refresh)) {
					state->rows.push_back({Value(family.schema), Value(name), Value(LogicalType::VARCHAR)});
				}
			} catch (const ofquack::AuthenticationError &) {
				throw;
			} catch (const ofquack::PermanentError &error) {
				// A family this instance or person lacks does not hide the others.
				state->rows.push_back({Value(family.schema), Value(LogicalType::VARCHAR), Value(error.what())});
			}
		});
	}
	return std::move(state);
}

unique_ptr<FunctionData> RestDescribeBind(ClientContext &context, TableFunctionBindInput &input,
                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto bind = BindRows(context, input);
	SplitRestName(NameArgument(input), bind->family, bind->root, bind->path);
	names = {"kind", "name", "type", "is_key", "queryable", "required", "title"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN,
	                LogicalType::BOOLEAN, LogicalType::BOOLEAN, LogicalType::VARCHAR};
	return std::move(bind);
}

unique_ptr<GlobalTableFunctionState> RestDescribeInit(ClientContext &context, TableFunctionInitInput &input) {
	const auto &bind = input.bind_data->Cast<RestRowsBindData>();
	const auto root = DescribeResource(context, bind.config, bind.family, CachePrincipal(bind.config), bind.root);
	const auto *node = root.get();
	for (const auto &name : bind.path) {
		node = ChildOf(*node, name);
		if (!node) {
			throw InvalidInputException("REST resource %s has no child '%s'", bind.root, name);
		}
	}
	auto state = make_uniq<RestRowsState>();
	const auto text = [](const string &value) {
		return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
	};
	const Value none(LogicalType::BOOLEAN);
	for (const auto &attribute : node->attributes) {
		const bool key = std::find(node->key.begin(), node->key.end(), attribute.name) != node->key.end();
		state->rows.push_back({Value("attribute"), Value(attribute.name), text(attribute.type), Value::BOOLEAN(key),
		                       Value::BOOLEAN(attribute.queryable), none, text(attribute.title)});
	}
	for (const auto &child : node->children) {
		state->rows.push_back({Value("child"), Value(child.name), text(""), none, none, none, text(child.title)});
	}
	for (const auto &finder : node->finders) {
		state->rows.push_back({Value("finder"), Value(finder.name), text(""), none, none, none, text(finder.title)});
		for (const auto &parameter : finder.parameters) {
			state->rows.push_back({Value("parameter"), Value(finder.name + "." + parameter.name), text(parameter.type), none,
			                       none, Value::BOOLEAN(parameter.required), text("")});
		}
	}
	return std::move(state);
}

// ---------------------------------------------------------------------------
// The REST schemas of an attached catalog
// ---------------------------------------------------------------------------

class RestGenerator : public DefaultGenerator {
public:
	RestGenerator(Catalog &catalog, SchemaCatalogEntry &schema_p, string family_p, ofquack::FusionConfig config_p,
	              FusionScanOptions options_p, string principal_p)
	    : DefaultGenerator(catalog), schema(schema_p), family(std::move(family_p)), config(std::move(config_p)),
	      options(std::move(options_p)), principal(std::move(principal_p)), key(RestListKey(config, family, principal)) {
	}

	//! From the cache only: no ClientContext here to cancel a read with.
	//! oracle_fusion_rest_resources() reads the lists into it.
	vector<Identifier> GetDefaultEntries() override {
		std::lock_guard<std::mutex> guard(lock);
		Load();
		vector<Identifier> names;
		for (const auto &resource : listed) {
			names.emplace_back(resource.second);
		}
		std::lock_guard<std::mutex> memory_guard(Memory().lock);
		for (const auto &described : Memory().described[key]) {
			AddChildren(*described.second, described.first, names);
		}
		return offered.Offer(std::move(names));
	}

	//! Only names that exist: an entry, once made, stays in the catalog. With no
	//! list cached it is read here, once -- this call has a context to cancel it
	//! with -- and a child's resource is described.
	unique_ptr<CatalogEntry> CreateDefaultEntry(ClientContext &context, const Identifier &entry_name) override {
		const auto &wanted = entry_name.GetIdentifierName();
		string root = Find(context, wanted);
		std::vector<string> path;
		string label = root;
		if (root.empty()) {
			path = StringUtil::Split(wanted, CHILD_SEPARATOR);
			if (path.size() < 2) {
				return offered.None(entry_name);
			}
			root = Find(context, path[0]);
			path.erase(path.begin());
			if (root.empty()) {
				return offered.None(entry_name);
			}
			const auto described = DescribeResource(context, config, family, principal, root);
			const auto *node = described.get();
			label = root;
			for (auto &name : path) {
				node = ChildOf(*node, name);
				if (!node) {
					return offered.None(entry_name);
				}
				name = node->name;
				label += CHILD_SEPARATOR + name;
			}
		}
		CreateTableInfo info(schema, Identifier(label));
		return make_uniq<RemoteEntry>(
		    catalog, schema, info, "rest_fields_not_read_yet", config, principal,
		    [config = config, options = options, family = family, root, path](ClientContext &scan_context,
		                                                                      TableCatalogEntry &entry) {
			    auto bind = BindRest(scan_context, config, options, family, root, path);
			    bind->table_entry = entry;
			    RemoteRead read;
			    read.columns = bind->columns;
			    read.bind_data = std::move(bind);
			    read.function = TableFunction({}, RestScan, nullptr, RestInit);
			    read.function.name = "fusion_scanner_rest_scan";
			    Configure(read.function);
			    read.function.get_table_entry = RestTableEntryOf;
			    return read;
		    });
	}

private:
	static void AddChildren(const ofquack::RestNode &node, const string &label, vector<Identifier> &names) {
		for (const auto &child : node.children) {
			const auto name = label + CHILD_SEPARATOR + child.name;
			names.emplace_back(name);
			AddChildren(child, name, names);
		}
	}

	//! The listed resource of that name, exactly or ignoring case; empty for none.
	string Find(ClientContext &context, const string &wanted) {
		std::lock_guard<std::mutex> guard(lock);
		Load();
		if (listed.empty()) {
			const auto names = Translated([&]() { return ListResources(context, config, family, principal, false); });
			for (const auto &name : names) {
				Add(name);
			}
			loaded_revision = MetadataCache::Get().TablesRevision(key);
		}
		const auto found = listed.find(StringUtil::Upper(wanted));
		return found == listed.end() ? string() : found->second;
	}

	void Add(const string &name) {
		// Two that differ in case alone are one name to DuckDB: neither is listed,
		// and oracle_fusion_rest() reads either by its exact name.
		const auto upper = StringUtil::Upper(name);
		if (ambiguous.count(upper) != 0 || !listed.emplace(upper, name).second) {
			listed.erase(upper);
			ambiguous.insert(upper);
		}
	}

	//! Read again only when the cache's list changes.
	void Load() {
		auto &cache = MetadataCache::Get();
		const auto revision = cache.TablesRevision(key);
		if (loaded && revision == loaded_revision) {
			return;
		}
		listed.clear();
		ambiguous.clear();
		std::vector<ofquack::TableInfo> cached;
		if (cache.TryGetTables(key, 0, cached)) {
			for (const auto &table : cached) {
				Add(table.name);
			}
		}
		loaded = true;
		loaded_revision = revision;
	}

	SchemaCatalogEntry &schema;
	string family;
	ofquack::FusionConfig config;
	FusionScanOptions options;
	string principal;
	string key;
	OfferedNames offered;
	std::mutex lock;
	//! Upper-cased name to name.
	std::map<string, string> listed;
	std::set<string> ambiguous;
	bool loaded = false;
	uint64_t loaded_revision = 0;
};

} // namespace

void ForgetRestMetadata(const ofquack::FusionConfig &config, const string &principal) {
	for (const auto &family : ofquack::REST_FAMILIES) {
		const auto key = RestListKey(config, family.path, principal);
		MetadataCache::Get().InvalidateTables(key);
		std::lock_guard<std::mutex> guard(Memory().lock);
		Memory().described.erase(key);
	}
}

bool ExplainRestScan(FunctionData &bind_data, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters) {
	auto *bind = dynamic_cast<RestBindData *>(&bind_data);
	if (!bind) {
		return false;
	}
	RestScanState planned;
	PlanRestRead(*bind, column_ids, filters, planned);
	string q;
	for (const auto &condition : planned.filters.conditions) {
		q += (q.empty() ? "" : " and ") + condition;
	}
	if (!planned.filters.batches.empty()) {
		q += (q.empty() ? "" : " and ") + planned.filters.batches[0] + " (the first of " +
		     std::to_string(planned.filters.batches.size()) + " requests by key)";
	}
	string fields;
	for (const auto &field : planned.leaf_fields) {
		fields += (fields.empty() ? "" : ",") + field.name;
	}
	bind->explained = "fields=" + fields + (q.empty() ? "" : "\nq=" + q) +
	                  (bind->finder.empty() ? "" : "\nfinder=" + bind->finder);
	if (bind->IsChild() && !planned.filters.restricts) {
		bind->explained += "\n(for the parents a join hands over at run time)";
	}
	if (planned.local_filter) {
		bind->explained += "\n(every filter is applied by DuckDB too)";
	}
	return true;
}

unique_ptr<DefaultGenerator> MakeRestGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                               const ofquack::RestFamily &family, const ofquack::FusionConfig &config,
                                               const FusionScanOptions &options, const string &principal) {
	return make_uniq<RestGenerator>(catalog, schema, family.path, config, options, principal);
}

void RegisterFusionRestFunctions(ExtensionLoader &loader) {
	DBConfig::GetConfig(loader.GetDatabaseInstance())
	    .AddExtensionOption(MAX_PARENTS_SETTING,
	                        "The most parents one scan of a child REST resource (invoices__invoiceLines) is read for; "
	                        "0 for no limit. Past it the query fails rather than send thousands of requests.",
	                        LogicalType::UBIGINT, Value::UBIGINT(1000));

	TableFunction read("oracle_fusion_rest", {LogicalType::VARCHAR}, RestScan, RestBind, RestInit);
	Configure(read);
	AddFusionNamedParameters(read);
	AddNamedParameter(read, "finder", LogicalType::VARCHAR);
	AddNamedParameter(read, "params", LogicalType::ANY);
	RegisterDocumented(loader, std::move(read), {"resource"},
	                   {"Reads a Fusion REST resource: 'invoices', 'rest_hcm.workers', 'rest_crm.accounts', or the "
	                    "children of given parents, 'invoices__invoiceLines'. finder := reads it through one of its "
	                    "finders, with params := its parameters.",
	                    "SELECT * FROM oracle_fusion_rest('ledgersLOV', finder := 'KeywordFinder', params := "
	                    "{'SearchTerm': 'Vision'})",
	                    {"oracle_fusion", "rest"}});

	TableFunction resources("oracle_fusion_rest_resources", {}, RestRowsScan, RestResourcesBind, RestResourcesInit);
	AddFusionNamedParameters(resources);
	AddNamedParameter(resources, "refresh", LogicalType::BOOLEAN);
	RegisterDocumented(loader, std::move(resources), {},
	                   {"Lists the REST resources of Fusion's three API families (rest, rest_hcm, rest_crm) and caches "
	                    "the lists: an attached catalog's REST schemas show what they hold.",
	                    "SELECT * FROM oracle_fusion_rest_resources() WHERE resource_name LIKE '%nvoice%'",
	                    {"oracle_fusion", "rest"}});

	TableFunction describe("oracle_fusion_rest_describe", {LogicalType::VARCHAR}, RestRowsScan, RestDescribeBind,
	                       RestDescribeInit);
	AddFusionNamedParameters(describe);
	RegisterDocumented(loader, std::move(describe), {"resource"},
	                   {"Describes a Fusion REST resource: its attributes, its children, and its finders with their "
	                    "parameters.",
	                    "SELECT * FROM oracle_fusion_rest_describe('invoices') WHERE kind <> 'attribute'",
	                    {"oracle_fusion", "rest"}});
}

} // namespace duckdb

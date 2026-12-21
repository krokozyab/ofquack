#include "ofquack/fusion_catalog.hpp"

#include "duckdb/catalog/catalog_entry/duck_schema_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "duckdb/catalog/duck_catalog.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/optimizer/column_binding_replacer.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/planner/expression/bound_aggregate_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/operator/logical_aggregate.hpp"
#include "duckdb/planner/operator/logical_distinct.hpp"
#include "duckdb/planner/operator/logical_limit.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/attach_info.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/bound_result_modifier.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/parsed_data/bound_create_table_info.hpp"
#include "duckdb/storage/storage_extension.hpp"
#include "duckdb/transaction/duck_transaction_manager.hpp"
#include "ofquack/error_codes.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/fusion_filter.hpp"
#include "ofquack/metadata_cache.hpp"
#include "ofquack/metadata_fetch.hpp"
#include "ofquack/metadata_functions.hpp"
#include "ofquack/oracle_type_map.hpp"
#include "ofquack/remote_entry.hpp"
#include "ofquack/sql_rewrite.hpp"
#include "ofquack/rest_function.hpp"
#include "ofquack/rods_function.hpp"
#include "ofquack/secured_views.hpp"
#include "ofquack/transport.hpp"
#include "ofquack/xml_report.hpp"

#include <algorithm>
#include <atomic>
#include <optional>
#include <cstdint>
#include <iterator>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace duckdb {

namespace {

constexpr const char *STORAGE_TYPE = "oracle_fusion";
//! Zero: cached metadata does not go stale by itself. See DEFAULT_TTL_SECONDS
//! in metadata_functions.cpp for why.
constexpr int64_t CATALOG_CACHE_TTL_SECONDS = 0;

//! Stands in for a listed table's columns until it is first queried. Not a
//! legal Oracle column name, so it cannot collide with a real one.
constexpr const char *UNRESOLVED_COLUMN = "!ofquack:columns-not-read-yet";

//! Everything one ATTACH knows, shared by the catalog, every table entry it
//! produces, and every scan those tables start.
//!
//! Metadata is cached here as well as on disk: a lookup that misses the
//! in-memory map still checks the file, and only then asks Fusion. The mutex is
//! not optional -- DefaultGenerator::LockDuringCreate() is false, so DuckDB may
//! materialise the same table on two threads at once.
struct FusionAttachedState {
	ofquack::FusionConfig config;
	FusionScanOptions options;
	string secret_name;
	string endpoint_key;
	//! Whom endpoint_key and everything cached here belongs to.
	string principal;
	std::shared_ptr<ofquack::FusionTransport> transport;

	std::mutex metadata_lock;
	bool tables_loaded = false;
	uint64_t tables_revision = 0;
	//! FindTable's index into `tables`, and what it was built over.
	std::unordered_map<string, idx_t> table_index;
	const ofquack::TableInfo *indexed_tables = nullptr;
	idx_t indexed_count = 0;
	//! Tables with cached columns, read once by GetDefaultEntries for the
	//! entries the listing creates next; null outside a listing.
	std::unique_ptr<std::unordered_set<string>> listed_with_columns;
	uint64_t listed_generation = 0;
	std::vector<ofquack::TableInfo> tables;
	std::unordered_map<string, std::vector<ofquack::ColumnInfo>> columns_by_table;
	std::unordered_map<string, uint64_t> column_revisions;
	std::unordered_map<string, vector<string>> order_keys;

	//! What is known here is one person's; another may see other objects. Not
	//! being signed in is left for the request to report.
	void RequireSamePrincipal() {
		const auto current = CachePrincipal(config);
		if (!principal.empty() && !current.empty() && current != principal) {
			throw BinderException("Another user has signed in to Oracle Fusion since this catalog was attached. "
			                      "DETACH it and ATTACH it again");
		}
	}

	ofquack::RequestContext RequestContextFor(ClientContext &context) {
		RequireSamePrincipal();
		ofquack::RequestContext request_context;
		request_context.is_cancelled = [&context]() {
			return context.IsInterrupted();
		};
		// Checked again where the token is read, after any wait for the host.
		PinTo(request_context, principal);
		return request_context;
	}

	//! A dictionary read, its failure as DuckDB's: Ctrl-C an interrupt, an
	//! error with its code.
	template <typename Read>
	static auto Translated(Read &&read) -> decltype(read()) {
		try {
			return read();
		} catch (const ofquack::FusionError &error) {
			ThrowFusionError(error);
		}
	}

	//! The table list, from memory, then from the file, then from Fusion.
	const std::vector<ofquack::TableInfo> &Tables(ClientContext &context) {
		auto &cache = MetadataCache::Get();
		const auto current_revision = cache.TablesRevision(endpoint_key);
		if (tables_loaded && tables_revision == current_revision) {
			return tables;
		}
		if (tables_loaded) {
			tables_loaded = false;
			tables.clear();
			// The same buffer can come back with the same count of other tables.
			indexed_tables = nullptr;
			columns_by_table.clear();
			column_revisions.clear();
			order_keys.clear();
		}
		if (!cache.TryGetTables(endpoint_key, CATALOG_CACHE_TTL_SECONDS, tables)) {
			auto population = cache.PopulationMutex("tables:" + endpoint_key);
			std::lock_guard<std::mutex> population_guard(*population);
			tables.clear();
			if (!cache.TryGetTables(endpoint_key, CATALOG_CACHE_TTL_SECONDS, tables)) {
				int64_t expected = -1;
				tables = Translated([&]() { return ofquack::FetchTables(*transport, RequestContextFor(context), options.schema, {"TABLE", "VIEW"},
				                              MetadataPageSize(context, {}), &expected); });
				cache.PutTables(endpoint_key, tables, expected);
			}
		}
		tables_loaded = true;
		tables_revision = cache.TablesRevision(endpoint_key);
		return tables;
	}

	void SynchronizeColumns(const string &table_name) {
		const auto key = StringUtil::Upper(table_name);
		const auto current = MetadataCache::Get().ColumnsRevision(endpoint_key, table_name);
		const auto known = column_revisions.find(key);
		if (known != column_revisions.end() && known->second == current) {
			return;
		}
		columns_by_table.erase(key);
		order_keys.erase(key);
		column_revisions[key] = current;
	}

	//! True when this table's columns can be had without asking Fusion.
	//! Reads memory and the cache file only -- never the network.
	bool ColumnsAreCached(const ofquack::TableInfo &table) {
		const auto key = StringUtil::Upper(table.name);
		SynchronizeColumns(table.name);
		const auto known = columns_by_table.find(key);
		if (known != columns_by_table.end()) {
			// Recorded as having none is not known, as below.
			return !known->second.empty();
		}
		if (listed_with_columns && listed_generation == MetadataCache::Get().Generation()) {
			// Read once for the listing that is creating its entries now, and
			// trusted only while nothing in the cache has changed since; a table
			// missed here is only created lazily, which is always safe.
			return listed_with_columns->count(key) != 0;
		}
		std::vector<ofquack::ColumnInfo> columns;
		// Recorded as having none is not known: a lazy entry says so when queried.
		return MetadataCache::Get().TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns) &&
		       !columns.empty();
	}

	//! What is read for this table: its secured view when those are on. By name,
	//! so a view the dictionary does not list fails rather than opening the table.
	ofquack::TableInfo SourceOf(const ofquack::TableInfo &table) {
		auto source = table;
		if (options.secured_views) {
			for (const auto &mapping : ofquack::SecuredViewMappings()) {
				if (StringUtil::CIEquals(mapping.first, table.name)) {
					source = ofquack::TableInfo();
					source.name = mapping.second;
					source.type = "VIEW";
				}
			}
		}
		return source;
	}

	optional_ptr<const ofquack::TableInfo> FindTable(ClientContext &context, const string &name) {
		const auto &all = Tables(context);
		// Indexed: a listing looks every one of tens of thousands of names up.
		if (indexed_tables != all.data() || table_index.size() > all.size() || indexed_count != all.size()) {
			table_index.clear();
			for (idx_t i = 0; i < all.size(); i++) {
				table_index.emplace(StringUtil::Upper(all[i].name), i); // the first of a name, as before
			}
			indexed_tables = all.data();
			indexed_count = all.size();
		}
		const auto found = table_index.find(StringUtil::Upper(name));
		return found == table_index.end() ? nullptr : &all[found->second];
	}

	//! The key a paged read seeks by: the primary key, or failing that a unique
	//! index over NOT NULL columns. From memory, then the file, then Fusion.
	//!
	//! Paging needs an order, and it needs one Oracle can walk through an index
	//! rather than sort the table for. Ordering by every column made the first
	//! page of XLA_AE_LINES a sort of several million rows by a hundred
	//! columns, which is how a `FETCH FIRST 100 ROWS` sat for two minutes. A
	//! unique index is accepted only over NOT NULL columns: a NULL in the key
	//! is a row nothing sorts after, and the seek would skip it.
	//!
	//! Empty means there is no key at all, which is answered with ROWID.
	// Return snapshots rather than references into the maps. These lists contain
	// only tens of values and are read from memory; that small copy prevents a
	// later revision check from invalidating data already handed to a caller.
	std::vector<string> OrderKey(ClientContext &context, const ofquack::TableInfo &table) {
		const auto key = StringUtil::Upper(table.name);
		SynchronizeColumns(table.name);
		const auto known = order_keys.find(key);
		if (known != order_keys.end()) {
			return known->second;
		}
		std::vector<std::string> columns;
		auto &cache = MetadataCache::Get();
		if (!cache.TryGetOrderKey(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
			auto population = cache.PopulationMutex("order-key:" + endpoint_key + ":" + key);
			std::lock_guard<std::mutex> population_guard(*population);
			columns.clear();
			if (!cache.TryGetOrderKey(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
				const auto request_context = RequestContextFor(context);
				columns = Translated([&]() { return ofquack::FetchPrimaryKey(*transport, request_context, options.schema, table.name); });
				if (columns.empty()) {
					// Columns the table has and that cannot be NULL: a name it
					// does not have (a hidden SYS_NC column) is no key either.
					std::unordered_set<string> not_null;
					for (const auto &column : Columns(context, table)) {
						if (!column.nullable) {
							not_null.insert(StringUtil::Upper(column.name));
						}
					}
					for (const auto &index : Translated([&]() {
						     return ofquack::FetchUniqueIndexes(*transport, request_context, options.schema, table.name);
					     })) {
						bool usable = !index.columns.empty();
						for (const auto &column : index.columns) {
							usable = usable && not_null.count(StringUtil::Upper(column)) != 0;
						}
						if (usable) {
							columns = index.columns;
							break;
						}
					}
				}
				cache.PutOrderKey(endpoint_key, table.name, columns);
			}
		}
		vector<string> as_duckdb;
		as_duckdb.assign(columns.begin(), columns.end());
		// Through SynchronizeColumns, never by setting the revision alone: that
		// would pass columns read before an invalidation off as current.
		SynchronizeColumns(table.name);
		return order_keys.emplace(key, std::move(as_duckdb)).first->second;
	}

	//! Puts the table's columns in the cache file, reading Fusion if they are
	//! not there. Touches nothing the metadata lock guards, so a resolve can
	//! call it without the lock and leave other lookups free during the read.
	//! What it read from Fusion, if it read: a read-only cache keeps nothing,
	//! and Columns must not read the same again.
	std::optional<std::vector<ofquack::ColumnInfo>> WarmColumns(ClientContext &context, const ofquack::TableInfo &table) {
		auto &cache = MetadataCache::Get();
		std::vector<ofquack::ColumnInfo> columns;
		if (cache.TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
			return std::nullopt;
		}
		auto population = cache.PopulationMutex("columns:" + endpoint_key + ":" + StringUtil::Upper(table.name));
		std::lock_guard<std::mutex> population_guard(*population);
		if (cache.TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
			return std::nullopt;
		}
		const auto request_context = RequestContextFor(context);
		// Views are not in FND_COLUMNS; tables are looked up by TABLE_ID.
		columns = StringUtil::CIEquals(table.type, "VIEW") || table.table_id.empty()
		              ? Translated([&]() { return ofquack::FetchColumnsOfView(*transport, request_context, options.schema, table.name); })
		              : Translated([&]() { return ofquack::FetchColumnsOfTables(*transport, request_context, options.schema, {table}); });
		cache.PutColumns(endpoint_key, table.name, columns);
		return columns;
	}

	std::vector<ofquack::ColumnInfo> Columns(ClientContext &context, const ofquack::TableInfo &table,
	                                         const std::vector<ofquack::ColumnInfo> *read = nullptr) {
		const auto key = StringUtil::Upper(table.name);
		SynchronizeColumns(table.name);
		const auto known = columns_by_table.find(key);
		if (known != columns_by_table.end()) {
			return known->second;
		}

		auto &cache = MetadataCache::Get();
		std::vector<ofquack::ColumnInfo> columns;
		if (!cache.TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
			auto population = cache.PopulationMutex("columns:" + endpoint_key + ":" + key);
			std::lock_guard<std::mutex> population_guard(*population);
			columns.clear();
			if (read && !cache.TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
				// Just read by WarmColumns and not kept: a read-only cache.
				columns = *read;
			} else if (!read && !cache.TryGetColumns(endpoint_key, table.name, CATALOG_CACHE_TTL_SECONDS, columns)) {
				const auto request_context = RequestContextFor(context);
				// Views are not in FND_COLUMNS; tables are looked up by TABLE_ID.
				columns = StringUtil::CIEquals(table.type, "VIEW") || table.table_id.empty()
				              ? Translated([&]() { return ofquack::FetchColumnsOfView(*transport, request_context, options.schema, table.name); })
				              : Translated([&]() { return ofquack::FetchColumnsOfTables(*transport, request_context, options.schema, {table}); });
				cache.PutColumns(endpoint_key, table.name, columns);
			}
		}
		column_revisions[key] = cache.ColumnsRevision(endpoint_key, table.name);
		return columns_by_table.emplace(key, std::move(columns)).first->second;
	}
};

LogicalType TypeOf(const ofquack::ColumnInfo &column, ofquack::NumberMode number_mode, bool &from_dictionary,
                   bool &lossy) {
	const auto mapped = ofquack::MapOracleType(column.type_name, column.precision, column.scale, number_mode);
	from_dictionary = mapped.known;
	lossy = mapped.lossy;
	if (!mapped.known) {
		return LogicalType::VARCHAR;
	}
	switch (mapped.type) {
	case ofquack::InferredType::INTEGER:
		return LogicalType::INTEGER;
	case ofquack::InferredType::BIGINT:
		return LogicalType::BIGINT;
	case ofquack::InferredType::DECIMAL:
		return LogicalType::DECIMAL(38, mapped.scale);
	case ofquack::InferredType::DOUBLE:
		return LogicalType::DOUBLE;
	case ofquack::InferredType::TIMESTAMP:
		return LogicalType::TIMESTAMP;
	case ofquack::InferredType::DATE:
		return LogicalType::DATE;
	default:
		return LogicalType::VARCHAR;
	}
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

struct FusionCatalogScanBindData : public TableFunctionData {
	std::shared_ptr<FusionAttachedState> state;
	string object_name;
	vector<FusionColumn> columns;
	optional_ptr<TableCatalogEntry> table_entry;
	//! Set when the optimizer moved an aggregate into Oracle (PushAggregate): the
	//! statement whose rows are its groups and results, which `columns` then
	//! describe in that order. Empty for a scan of the table.
	string pushed_sql;
	idx_t pushed_groups = 0;
	//! Set when the optimizer saw a LIMIT with no ORDER BY right above the scan
	//! (PushLimit): any rows will do, so one request of this many, unordered.
	idx_t row_limit = 0;
	bool pushed_compares_text = false;
	//! The statement Oracle is sent, as the optimizer worked it out for EXPLAIN.
	string explained;

	//! Bound again for each execution: GetScanFunction is where a table's
	//! invalidated columns are noticed, and a prepared plan would skip it.
	bool SupportStatementCache() const override {
		return false;
	}
};

InsertionOrderPreservingMap<string> FusionCatalogScanToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	const auto &bind = input.bind_data->Cast<FusionCatalogScanBindData>();
	result["Function"] = "ORACLE_FUSION_SCAN";
	result["Table"] = bind.object_name;
	if (!bind.explained.empty()) {
		result["Oracle SQL (before paging)"] = bind.explained;
	}
	return result;
}

struct FusionCatalogScanState : public GlobalTableFunctionState {
	//! Positions in `columns` that this scan actually reads, in output order.
	vector<column_t> projection;
	//! Column names as they appear in the statement, aligned with `projection`.
	vector<string> projected_names;
	vector<LogicalType> projected_types;
	string where_clause;
	//! What of the filters Oracle is not sent, applied here to each chunk.
	unique_ptr<Expression> local_filter;
	//! Number of vectors the chunk carries. COUNT(*) reads no columns at all.
	idx_t chunk_columns = 0;

	//! How pages are cut. KEYSET asks for the rows after the last one seen, in
	//! key order, so every page costs what a page should. OFFSET makes Oracle
	//! skip everything before the page, which grows with every page and makes
	//! a full read of a large table quadratic; it is what remains when there
	//! is no key to seek by. NONE is a single request.
	enum class PagingMode { NONE, OFFSET, KEYSET };
	PagingMode mode = PagingMode::NONE;

	//! One column of the seek key.
	struct KeyPart {
		string expression; //!< as written in the statement: "COL", or ROWID
		string xml_name;   //!< the element its value arrives in
		ofquack::KeyKind kind;
	};
	vector<KeyPart> key;
	//! The key of the last row received, as Oracle literals; empty before the
	//! first page.
	vector<string> last_key;
	//! SELECT ... FROM "T", with the key columns added when they were not
	//! projected -- the seek has to read them back.
	string select_from;
	string order_clause;

	//! The statement for OFFSET and NONE, order included.
	string base_sql;
	std::shared_ptr<ofquack::ScanSession> session = std::make_shared<ofquack::ScanSession>();
	ofquack::ParsedReport page;
	idx_t offset_in_page = 0;
	idx_t rows_emitted = 0;
	bool more_pages = false;
	bool paginate = false;
	bool offset_honoured = false;
	//! A view's order, by name; empty when the scan is ordered by a key.
	vector<string> order_columns;

	idx_t MaxThreads() const override {
		return 1;
	}
};

//! How a key column's value is written back into a seek, by its DuckDB type.
//! False for a type whose text cannot be turned into an Oracle literal safely.
bool KeyKindOf(const LogicalType &type, const string &oracle_type_name, ofquack::KeyKind &kind) {
	// An Oracle DATE reads as TIMESTAMP, but a TO_TIMESTAMP literal would make
	// Oracle convert the column and lose the index on it: TO_DATE for a DATE.
	if (type.id() == LogicalTypeId::TIMESTAMP && (oracle_type_name == "DATE" || oracle_type_name == "D")) {
		kind = ofquack::KeyKind::DATE;
		return true;
	}
	switch (type.id()) {
	case LogicalTypeId::INTEGER:
	case LogicalTypeId::BIGINT:
	case LogicalTypeId::DECIMAL:
		kind = ofquack::KeyKind::NUMBER;
		return true;
	case LogicalTypeId::VARCHAR:
		// A NUMBER read as text (number_mode 'text') is still a number to Oracle:
		// '12.5' would be converted by the session's decimal character.
		kind = ofquack::IsNumberOracleType(oracle_type_name) ? ofquack::KeyKind::NUMBER : ofquack::KeyKind::TEXT;
		return true;
	case LogicalTypeId::DATE:
		kind = ofquack::KeyKind::DATE;
		return true;
	case LogicalTypeId::TIMESTAMP:
		kind = ofquack::KeyKind::TIMESTAMP;
		return true;
	default:
		return false;
	}
}

//! The statement for the next page, by the scan's paging mode.
//! Rows per page of an aggregate Oracle computes; see NextPageStatement.
constexpr idx_t PUSHED_AGGREGATE_PAGE_ROWS = 10000;

string NextPageStatement(const FusionCatalogScanBindData &bind_data, const FusionCatalogScanState &state,
                         idx_t offset) {
	// An aggregate's rows are its groups, a few bytes each, and every page runs
	// the whole grouping again: few pages are what is cheap.
	const auto fetch_size =
	    bind_data.pushed_sql.empty() ? bind_data.state->options.fetch_size : PUSHED_AGGREGATE_PAGE_ROWS;
	switch (state.mode) {
	case FusionCatalogScanState::PagingMode::NONE:
		return state.base_sql;
	case FusionCatalogScanState::PagingMode::OFFSET:
		return ofquack::ApplyPagination(state.base_sql, offset, fetch_size);
	case FusionCatalogScanState::PagingMode::KEYSET: {
		auto statement = state.select_from;
		vector<string> conditions;
		if (!state.where_clause.empty()) {
			conditions.push_back("(" + state.where_clause + ")");
		}
		if (!state.last_key.empty()) {
			std::vector<std::string> expressions;
			for (const auto &part : state.key) {
				expressions.push_back(part.expression);
			}
			conditions.push_back(ofquack::SeekPredicate(
			    expressions, std::vector<std::string>(state.last_key.begin(), state.last_key.end())));
		}
		if (!conditions.empty()) {
			statement += " WHERE " + StringUtil::Join(conditions, " AND ");
		}
		return statement + " ORDER BY " + state.order_clause + " FETCH FIRST " + std::to_string(fetch_size) +
		       " ROWS ONLY";
	}
	}
	return state.base_sql;
}

//! Records the key of the last row of a page, which is where the next page
//! starts. A key that cannot be read back -- NULL, or a value that will not
//! make a literal -- leaves nowhere to continue from, and says so.
void NoteLastKey(FusionCatalogScanState &state, const string &object_name) {
	if (state.mode != FusionCatalogScanState::PagingMode::KEYSET || state.page.rows.empty()) {
		return;
	}
	const auto &last = state.page.rows.back();
	vector<string> literals;
	for (const auto &part : state.key) {
		const auto found = last.find(part.xml_name);
		const auto literal = found == last.end() ? std::string() : ofquack::KeyLiteral(part.kind, found->second);
		if (literal.empty()) {
			throw IOException("Cannot continue reading %s: key column %s is NULL or unreadable in the last row of a "
			                  "page, so there is nowhere to seek to. Read the table with stable_paging := false, or "
			                  "through oracle_fusion_query with an ORDER BY of your own",
			                  object_name, part.expression);
		}
		literals.push_back(literal);
	}
	if (literals == state.last_key) {
		throw IOException("Oracle Fusion returned the same last row again for %s, so the seek is not advancing and "
		                  "reading it would never end",
		                  object_name);
	}
	state.last_key = std::move(literals);
}

ofquack::ParsedReport FetchCatalogStatement(FusionCatalogScanBindData &bind_data, FusionCatalogScanState &state,
                                            ClientContext &context, const string &statement) {
	auto request_context = bind_data.state->RequestContextFor(context);
	request_context.session = state.session;
	try {
		auto report = ofquack::ParseRows(
		    ofquack::ExtractReportXML(bind_data.state->transport->Execute(statement, request_context)));
		if (!report.empty_is_text) {
			// dbms_xmlgen names OBJ# as OBJ_x0023_; the scan looks columns up by name.
			for (auto &row : report.rows) {
				for (auto &column : report.columns) {
					const auto decoded = ofquack::DecodeXmlgenName(column);
					const auto found = row.find(column);
					if (decoded != column && found != row.end()) {
						auto value = std::move(found->second);
						row.erase(found);
						row[decoded] = std::move(value);
					}
				}
			}
			for (auto &column : report.columns) {
				column = ofquack::DecodeXmlgenName(column);
			}
		}
		return report;
	} catch (const ofquack::FusionError &error) {
		ThrowFusionError(error, statement);
	} catch (const std::runtime_error &error) {
		// "Missing SOAP Envelope" on its own says what the response was not,
		// which is no help; the first line of what did arrive usually is.
		throw IOException(WithErrorCode(ofquack::error_code::UNAVAILABLE),
		                  "Could not read the Oracle Fusion report response: %s\nSQL: %s", error.what(), statement);
	}
}

ofquack::ParsedReport FetchCatalogPage(FusionCatalogScanBindData &bind_data, FusionCatalogScanState &state,
                                       ClientContext &context, idx_t offset) {
	return FetchCatalogStatement(bind_data, state, context, NextPageStatement(bind_data, state, offset));
}

//! A scan of an aggregate Oracle computes. Its groups are unique, so ordering by
//! all of them pages it; with none it is one row.
unique_ptr<GlobalTableFunctionState> InitPushedAggregate(ClientContext &context, FusionCatalogScanBindData &bind_data) {
	auto state = make_uniq<FusionCatalogScanState>();
	for (idx_t i = 0; i < bind_data.columns.size(); i++) {
		state->projection.push_back(i);
		state->projected_names.push_back(bind_data.columns[i].name);
		state->projected_types.push_back(bind_data.columns[i].type);
	}
	state->chunk_columns = state->projection.size();
	state->paginate = bind_data.pushed_groups > 0 && bind_data.state->options.fetch_size != 0 &&
	                  ofquack::ClassifyForPagination(bind_data.pushed_sql, PUSHED_AGGREGATE_PAGE_ROWS) ==
	                      ofquack::PaginationVerdict::YES;
	state->mode = state->paginate ? FusionCatalogScanState::PagingMode::OFFSET : FusionCatalogScanState::PagingMode::NONE;
	std::vector<uint64_t> positions;
	for (idx_t i = 1; state->paginate && i <= bind_data.pushed_groups; i++) {
		positions.push_back(i);
	}
	state->base_sql = ofquack::AppendOrderByPositions(bind_data.pushed_sql, positions);
	// Text groups are among pushed_compares_text; numbers and dates order alike under any NLS_SORT.
	if (bind_data.pushed_compares_text) {
		RequireBinarySort(EndpointKey(bind_data.state->config, string(), bind_data.state->principal),
		                  [&](const string &sql) { return FetchCatalogStatement(bind_data, *state, context, sql); });
	}
	state->page = FetchCatalogPage(bind_data, *state, context, 0);
	if (state->page.truncated && !state->paginate) {
		throw IOException("Oracle Fusion cut the response off after %llu rows (%llu bytes) of an aggregate over %s. "
		                  "Run SET fusion_scanner_aggregate_pushdown = false to aggregate in DuckDB",
		                  static_cast<uint64_t>(state->page.rows.size()),
		                  static_cast<uint64_t>(state->page.truncated_at_bytes), bind_data.object_name);
	}
	state->more_pages = state->paginate && !state->page.rows.empty();
	return std::move(state);
}

unique_ptr<GlobalTableFunctionState> FusionCatalogScanInit(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind_data = input.bind_data->CastNoConst<FusionCatalogScanBindData>();
	if (!bind_data.pushed_sql.empty()) {
		return InitPushedAggregate(context, bind_data);
	}
	auto state = make_uniq<FusionCatalogScanState>();

	state->projection = input.column_ids;
	state->chunk_columns = state->projection.size();

	// A projection is not an optimisation here: every column that is selected
	// travels back as base64-encoded XML, so reading two columns of a hundred
	// is two orders of magnitude less data.
	auto selected = input.column_ids;
	if (selected.empty()) {
		// COUNT(*) reads nothing, but Oracle still needs a select list.
		selected.push_back(0);
	}
	string select_list;
	for (const auto column_index : selected) {
		if (column_index >= bind_data.columns.size()) {
			throw NotImplementedException("ofquack does not support virtual columns");
		}
		if (!select_list.empty()) {
			select_list += ", ";
		}
		const auto &column = bind_data.columns[column_index];
		select_list += KeywordHelper::WriteQuotedAndEscaped(column.name, '"');
		state->projected_names.push_back(column.name);
		state->projected_types.push_back(column.type);
	}

	bool compares_text = false;
	if (input.filters) {
		auto split = SplitFusionFilters(*input.filters, bind_data.columns, selected);
		state->where_clause = std::move(split.where);
		state->local_filter = std::move(split.local);
		compares_text = split.compares_text;
	}

	const auto from_table = " FROM " + KeywordHelper::WriteQuotedAndEscaped(bind_data.object_name, '"');
	const auto where = state->where_clause.empty() ? string() : " WHERE " + state->where_clause;
	state->paginate =
	    ofquack::ClassifyForPagination("SELECT " + select_list + from_table + where,
	                                   bind_data.state->options.fetch_size) == ofquack::PaginationVerdict::YES;
	if (bind_data.row_limit) {
		// No order to keep: ORDER BY ROWID over XLA_DISTRIBUTION_LINKS sorted the whole table
		// for a LIMIT 10 and timed out after 120 s.
		state->paginate = false;
	}
	state->mode =
	    state->paginate ? FusionCatalogScanState::PagingMode::OFFSET : FusionCatalogScanState::PagingMode::NONE;

	// Paging needs an order: each page is a separate execution of the
	// statement, and Oracle owes no two executions the same row order, so
	// without one a page can repeat rows the previous one returned and skip
	// others -- invisibly, since every page is individually well formed.
	//
	// And the order decides what a page costs. With a key to seek by, a page
	// asks for the rows after the last one it saw and Oracle walks the index
	// to them: every page costs the same. Anything else makes Oracle skip or
	// sort everything before the page, which grows with every page until a
	// large table never finishes -- a full read of AP_INVOICES_ALL sat for
	// four minutes without producing a row.
	string order_by_names;
	vector<string> ordered_names;
	bool is_view = true;
	if (state->paginate && bind_data.state->options.stable_paging) {
		std::lock_guard<std::mutex> metadata_guard(bind_data.state->metadata_lock);
		auto table = bind_data.state->FindTable(context, bind_data.object_name);
		is_view = !table || StringUtil::CIEquals(table->type, "VIEW");
		if (!is_view) {
			vector<FusionCatalogScanState::KeyPart> parts;
			bool seekable = true;
			for (const auto &name : bind_data.state->OrderKey(context, *table)) {
				order_by_names += (order_by_names.empty() ? "" : ", ") + KeywordHelper::WriteQuotedAndEscaped(name, '"');
				ordered_names.push_back(name);
				optional_ptr<const FusionColumn> column;
				for (const auto &candidate : bind_data.columns) {
					if (StringUtil::CIEquals(candidate.name, name)) {
						column = &candidate;
					}
				}
				ofquack::KeyKind kind = ofquack::KeyKind::TEXT;
				if (!column || !column->type_from_dictionary || !KeyKindOf(column->type, column->oracle_type_name, kind)) {
					// A key of a type whose value cannot be written back as a
					// literal: the order still holds, the seek does not.
					seekable = false;
					continue;
				}
				parts.push_back({KeywordHelper::WriteQuotedAndEscaped(name, '"'), column->name, kind});
			}
			if (seekable && parts.empty()) {
				// No key at all. ROWID is unique and, short of row movement,
				// stable; a seek on it is a range scan from where the last page
				// ended rather than a sort of the table.
				parts.push_back({"ROWID", "OFQUACK_ROWID", ofquack::KeyKind::ROWID});
			}
			if (seekable) {
				state->mode = FusionCatalogScanState::PagingMode::KEYSET;
				state->key = std::move(parts);
				for (const auto &part : state->key) {
					// The seek reads the key back from each page, so the key
					// travels with it even when it was not asked for.
					bool projected = false;
					for (const auto &name : state->projected_names) {
						projected = projected || StringUtil::CIEquals(name, part.xml_name);
					}
					if (!projected) {
						select_list +=
						    ", " + (part.kind == ofquack::KeyKind::ROWID ? string("ROWIDTOCHAR(ROWID) AS \"OFQUACK_ROWID\"")
						                                                 : part.expression);
					}
					state->order_clause += (state->order_clause.empty() ? "" : ", ") + part.expression;
				}
			}
		}
	}

	state->select_from = "SELECT " + select_list + from_table;
	state->base_sql = state->select_from + where;
	if (bind_data.row_limit) {
		state->base_sql += " FETCH FIRST " + std::to_string(bind_data.row_limit) + " ROWS ONLY";
	}
	if (state->mode == FusionCatalogScanState::PagingMode::OFFSET && bind_data.state->options.stable_paging) {
		if (!order_by_names.empty()) {
			// A key that orders but cannot be sought: by name, since Oracle
			// allows ordering by a column it does not return.
			state->base_sql += " ORDER BY " + order_by_names;
		} else if (!is_view) {
			state->base_sql += " ORDER BY ROWID";
		} else {
			// A view has no key. Every projected column is a total order on
			// the output -- rows that tie on all of them are interchangeable --
			// and it is the only order there is, whatever it costs.
			std::vector<uint64_t> positions;
			for (idx_t i = 0; i < selected.size(); i++) {
				if (ofquack::IsSortableOracleType(bind_data.columns[selected[i]].oracle_type_name)) {
					positions.push_back(static_cast<uint64_t>(i) + 1);
					state->order_columns.push_back(state->projected_names[i]);
				}
			}
			if (!positions.empty()) {
				state->base_sql = ofquack::AppendOrderByPositions(state->base_sql, positions);
			} else {
				// Only LOBs are read: the view's other columns are read along,
				// as a key is, to order by and to tell ties apart.
				string extra;
				string names;
				for (const auto &column : bind_data.columns) {
					if (ofquack::IsSortableOracleType(column.oracle_type_name)) {
						const auto quoted = KeywordHelper::WriteQuotedAndEscaped(column.name, '"');
						extra += ", " + quoted;
						names += (names.empty() ? "" : ", ") + quoted;
						state->order_columns.push_back(column.name);
					}
				}
				if (names.empty()) {
					throw IOException("Every column of %s is a LOB, which Oracle cannot order by, so its pages "
					                  "cannot be kept consistent.\nRead it in one request with fetch_size := 0",
					                  bind_data.object_name);
				}
				state->select_from = "SELECT " + select_list + extra + from_table;
				state->base_sql = state->select_from + where + " ORDER BY " + names;
			}
		}
	}

	// Text equality sent to Oracle is exact only when it compares byte by byte,
	// and text orders a page boundary only so. A key of numbers needs neither.
	// Text by the column, wherever it is ordered by (a key not projected included);
	// a column not found is taken for text.
	const auto is_text = [&](const string &name) {
		for (const auto &column : bind_data.columns) {
			if (StringUtil::CIEquals(column.name, name)) {
				return column.type.id() == LogicalTypeId::VARCHAR && !ofquack::IsNumberOracleType(column.oracle_type_name);
			}
		}
		return true;
	};
	bool orders_text = false;
	if (state->paginate && bind_data.state->options.stable_paging &&
	    state->mode == FusionCatalogScanState::PagingMode::OFFSET) {
		for (const auto &name : ordered_names) {
			orders_text = orders_text || is_text(name);
		}
		for (const auto &name : state->order_columns) {
			orders_text = orders_text || is_text(name);
		}
	}
	for (const auto &part : state->key) {
		orders_text = orders_text || (state->paginate && part.kind == ofquack::KeyKind::TEXT);
	}
	if (orders_text || compares_text) {
		RequireBinarySort(EndpointKey(bind_data.state->config, string(), bind_data.state->principal),
		                  [&](const string &sql) { return FetchCatalogStatement(bind_data, *state, context, sql); });
	}
	state->page = FetchCatalogPage(bind_data, *state, context, 0);
	NoteLastKey(*state, bind_data.object_name);
	if (state->page.truncated && !state->paginate) {
		// Paging carries on from the rows received; without it the rows past
		// the cut are gone, and a silent short answer is worse than an error.
		throw IOException("Oracle Fusion cut the response off after %llu rows (%llu bytes) of %s: the report "
		                  "returns at most that much in one response, and paging is off (fetch_size := 0). Turn "
		                  "paging on so the table is read in pages",
		                  static_cast<uint64_t>(state->page.rows.size()),
		                  static_cast<uint64_t>(state->page.truncated_at_bytes), bind_data.object_name);
	}
	state->more_pages = state->paginate && !state->page.rows.empty();
	return std::move(state);
}

void FusionCatalogScan(ClientContext &context, TableFunctionInput &data, DataChunk &output);

//! One chunk, before the filters Oracle was not sent.
void FusionCatalogScanRows(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &bind_data = data.bind_data->CastNoConst<FusionCatalogScanBindData>();
	auto &state = data.global_state->Cast<FusionCatalogScanState>();

	while (state.offset_in_page >= state.page.rows.size()) {
		if (!state.more_pages) {
			output.SetChildCardinality(0);
			return;
		}
		auto fetched = FetchCatalogPage(bind_data, state, context, state.rows_emitted);
		// A report that ignores the row-limiting clause would hand back the same
		// rows for ever now that only an empty page ends a scan. Rows of a view can
		// be equal all the same, so it is asked for rows past any end, once.
		const bool repeated = !fetched.rows.empty() && state.page.rows == fetched.rows && !state.offset_honoured;
		if (repeated && state.mode == FusionCatalogScanState::PagingMode::OFFSET) {
			state.offset_honoured =
			    FetchCatalogStatement(bind_data, state, context, ofquack::ProbePastAnyEnd(state.base_sql)).rows.empty();
		}
		if (repeated && !state.offset_honoured) {
			throw IOException("Oracle Fusion returned the same rows again for OFFSET %llu of %s, so the statement is "
			                  "not being paged and reading it would never end",
			                  static_cast<uint64_t>(state.rows_emitted), bind_data.object_name);
		}
		if (const auto column = ofquack::ColumnSplittingATie(state.page, fetched, state.order_columns)) {
			throw IOException("Rows of %s at a page boundary tie on every column the order can use, and %s is not "
			                  "one of them, so their order is not fixed and the pages could repeat one and lose "
			                  "another.\nRead it in one request with fetch_size := 0",
			                  bind_data.object_name, *column);
		}
		state.page = std::move(fetched);
		state.offset_in_page = 0;
		NoteLastKey(state, bind_data.object_name);
		// Only an empty page ends the scan. A short one used to, and that is
		// wrong twice over: BI Publisher truncates a response that grows too
		// large without saying so, and a truncated page is indistinguishable
		// from the last one. The price of being sure is one request per scan.
		state.more_pages = !state.page.rows.empty();
	}

	const idx_t to_emit = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.page.rows.size() - state.offset_in_page);
	output.SetChildCardinality(to_emit);

	// COUNT(*) wants the cardinality and no vectors at all; writing one would
	// be writing past the chunk.
	for (idx_t column_index = 0; column_index < state.chunk_columns; column_index++) {
		auto &vector = output.data[column_index];
		auto &validity = FlatVector::ValidityMutable(vector);
		const auto &column_name = state.projected_names[column_index];
		const auto &type = state.projected_types[column_index];
		const bool as_varchar = type.id() == LogicalTypeId::VARCHAR;
		auto entries = as_varchar ? FlatVector::GetDataMutable<string_t>(vector) : nullptr;

		for (idx_t row_index = 0; row_index < to_emit; row_index++) {
			const auto &row = state.page.rows[state.offset_in_page + row_index];
			const auto entry = row.find(column_name);
			// Absent is NULL, and empty too unless it can only be an empty CLOB.
			if (entry == row.end() || (entry->second.empty() && !state.page.empty_is_text)) {
				validity.SetInvalid(row_index);
				continue;
			}
			if (as_varchar) {
				entries[row_index] = StringVector::AddString(vector, entry->second);
				continue;
			}
			string conversion_error;
			const auto converted = Value(entry->second).DefaultTryCastAs(type, &conversion_error);
			if (!converted) {
				// The dictionary can disagree with the data -- a NUMBER column
				// holding something Oracle stored before the type was narrowed,
				// say. Same choice as the query function, and the same default.
				// An aggregate Oracle computed has no row to blame: a sum past what
				// the type holds is an overflow, never a NULL.
				if (bind_data.state->options.on_cast_error == CastErrorMode::FAIL || !bind_data.pushed_sql.empty()) {
					ThrowConversionError(bind_data.object_name, column_name, type, entry->second, conversion_error);
				}
				validity.SetInvalid(row_index);
				continue;
			}
			vector.SetValue(row_index, *converted);
		}
	}
	state.offset_in_page += to_emit;
	state.rows_emitted += to_emit;
}

void FusionCatalogScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<FusionCatalogScanState>();
	while (true) {
		FusionCatalogScanRows(context, data, output);
		if (!state.local_filter || output.size() == 0) {
			return;
		}
		ExpressionExecutor executor(context, *state.local_filter);
		SelectionVector selection(STANDARD_VECTOR_SIZE);
		const auto kept = executor.SelectExpression(output, selection);
		if (kept == output.size()) {
			return;
		}
		if (kept > 0) {
			output.Slice(selection, kept);
			return;
		}
		// A chunk the filters empty is not the end of the scan, which an empty
		// chunk says: the next one is read.
		output.Reset();
	}
}

//! Without this DuckDB does not recognise the scan as reading a base table.
optional_ptr<TableCatalogEntry> FusionCatalogScanTableEntry(optional_ptr<const FunctionData> bind_data) {
	auto &bind = bind_data->Cast<FusionCatalogScanBindData>();
	if (!bind.table_entry) {
		throw InternalException("an attached Oracle Fusion scan has no table entry");
	}
	return bind.table_entry;
}

// ---------------------------------------------------------------------------
// Catalog entries
// ---------------------------------------------------------------------------

//! What an attached table is assumed to hold; see GetScanFunction.
constexpr idx_t FUSION_TABLE_ROWS_GUESS = 1000000;

class FusionTableEntry : public TableCatalogEntry {
public:
	FusionTableEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info,
	                 std::shared_ptr<FusionAttachedState> state_p, string object_name_p, vector<FusionColumn> columns_p,
	                 uint64_t tables_revision_p, uint64_t columns_revision_p)
	    : TableCatalogEntry(catalog, schema, info), state(std::move(state_p)),
	      object_name(std::move(object_name_p)), fusion_columns(std::move(columns_p)),
	      tables_revision(tables_revision_p), columns_revision(columns_revision_p) {
		column_versions.push_back(make_uniq<ColumnList>(std::move(info.columns)));
		columns = column_versions.back().get();
	}

	//! DuckDB 2.0 leaves the column list to the entry, as DuckTableEntry keeps
	//! its own. It is virtual now, which 1.5 was not, but this still answers
	//! from what is already known: it has no ClientContext to cancel a fetch
	//! with, and a schema listing may ask it of every table there is.
	const ColumnList &GetColumns() const override {
		return *columns.load();
	}

	//! Returns nullptr when Fusion has no such object.
	//!
	//! That is not an error: DuckDB asks every attached catalog about names
	//! that may belong to none of them, and a catalog that throws on an unknown
	//! name breaks those lookups.
	//! `lazy` means "do not go to Fusion for this table's columns".
	//!
	//! Listing a schema materialises every name it offers, so a catalog that
	//! fetched columns there would spend one request per table on `SHOW TABLES`
	//! -- tens of thousands of them. A lazily created entry carries a single
	//! placeholder column instead, and fills in the real ones the moment the
	//! table is actually queried; see ResolveColumns.
	static unique_ptr<FusionTableEntry> Create(ClientContext &context, Catalog &catalog, SchemaCatalogEntry &schema,
	                                           const std::shared_ptr<FusionAttachedState> &state,
	                                           const string &object_name, bool lazy = false) {
		std::lock_guard<std::mutex> guard(state->metadata_lock);
		auto table = state->FindTable(context, object_name);
		if (!table) {
			// Not ours. DuckDB asks every attached catalog about every name,
			// including its own system tables, so this is the normal answer.
			return nullptr;
		}
		const auto source = state->SourceOf(*table);
		if (lazy && !state->ColumnsAreCached(source)) {
			auto info = make_uniq<CreateTableInfo>(schema, Identifier(table->name));
			info->columns.AddColumn(ColumnDefinition(UNRESOLVED_COLUMN, LogicalType::VARCHAR));
			info->on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
			auto &cache = MetadataCache::Get();
			auto entry = make_uniq<FusionTableEntry>(catalog, schema, *info, state, source.name,
			                                         vector<FusionColumn> {},
			                                         cache.TablesRevision(state->endpoint_key), 0);
			entry->unresolved = true;
			return entry;
		}
		auto columns = state->Columns(context, source);
		if (columns.empty()) {
			// The name *is* in Fusion's dictionary, so reporting that it does
			// not exist would be a lie that sends the user looking for a typo.
			// FND_TABLES lists objects with no rows in FND_COLUMNS at all.
			throw BinderException(
			    "Oracle Fusion lists \"%s\" but returned no column information for it, so it cannot be "
			    "queried through the catalog.\nSELECT * FROM oracle_fusion_columns('%s') shows what the "
			    "dictionary says. Querying it directly still works:\n"
			    "  SELECT * FROM oracle_fusion_query('SELECT * FROM %s WHERE ROWNUM <= 100');",
			    source.name, source.name, source.name);
		}

		auto info = make_uniq<CreateTableInfo>(schema, Identifier(table->name));
		vector<FusionColumn> fusion_columns;
		for (const auto &column : columns) {
			bool from_dictionary = false;
			bool lossy = false;
			auto type = TypeOf(column, state->options.number_mode, from_dictionary, lossy);
			info->columns.AddColumn(ColumnDefinition(Identifier(column.name), type));
			fusion_columns.push_back(FusionColumn {column.name, type, column.type_name, from_dictionary, lossy});
		}
		info->on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
		auto &cache = MetadataCache::Get();
		return make_uniq<FusionTableEntry>(catalog, schema, *info, state, source.name, std::move(fusion_columns),
		                                   cache.TablesRevision(state->endpoint_key),
		                                   cache.ColumnsRevision(state->endpoint_key, source.name));
	}

	//! Fetches this table's real columns, replacing the placeholder a lazily
	//! listed entry was created with.
	//!
	//! Called from GetScanFunction, which the binder invokes before it reads
	//! GetColumns() (planner/binder/tableref/bind_basetableref.cpp), so a query
	//! always sees the real schema. Anything that reads the column list without
	//! going through a scan -- duckdb_columns(), DESCRIBE -- sees the
	//! placeholder until the table has been queried once.
	void ResolveColumns(ClientContext &context) {
		if (!unresolved) {
			return;
		}
		ofquack::TableInfo source;
		{
			std::lock_guard<std::mutex> guard(state->metadata_lock);
			if (!unresolved) {
				return;
			}
			auto table = state->FindTable(context, name.GetIdentifierName());
			if (!table) {
				throw BinderException("Oracle Fusion no longer lists \"%s\"", object_name);
			}
			source = state->SourceOf(*table);
		}
		// The read itself without the lock: it takes seconds, and every other
		// lookup in this catalog -- a listing, another table -- would wait.
		const auto read = state->WarmColumns(context, source);
		std::lock_guard<std::mutex> guard(state->metadata_lock);
		// Another binder may have resolved it while this one waited; replacing
		// the columns again would pull them out from under that binder.
		if (!unresolved) {
			return;
		}
		auto fetched = state->Columns(context, source, read ? &*read : nullptr);
		if (fetched.empty()) {
			throw BinderException(
			    "Oracle Fusion lists \"%s\" but returned no column information for it, so it cannot be "
			    "queried through the catalog.\nSELECT * FROM oracle_fusion_columns('%s') shows what the "
			    "dictionary says. Querying it directly still works:\n"
			    "  SELECT * FROM oracle_fusion_query('SELECT * FROM %s WHERE ROWNUM <= 100');",
			    object_name, object_name, object_name);
		}
		ColumnList resolved;
		vector<FusionColumn> described;
		for (const auto &column : fetched) {
			bool from_dictionary = false;
			bool lossy = false;
			auto type = TypeOf(column, state->options.number_mode, from_dictionary, lossy);
			resolved.AddColumn(ColumnDefinition(Identifier(column.name), type));
			described.push_back(FusionColumn {column.name, type, column.type_name, from_dictionary, lossy});
		}
		// Replacing the entry's column list is what turns a listed name into a
		// queryable table. The placeholder list stays alive: a listing may be
		// reading it on another thread right now, without a lock.
		column_versions.push_back(make_uniq<ColumnList>(std::move(resolved)));
		columns = column_versions.back().get();
		fusion_columns = std::move(described);
		// Both revisions as of these columns: a listing refreshed since this entry
		// was created is not a change after the columns were read.
		tables_revision = MetadataCache::Get().TablesRevision(state->endpoint_key);
		columns_revision = MetadataCache::Get().ColumnsRevision(state->endpoint_key, object_name);
		unresolved = false;
	}

	TableFunction GetScanFunction(ClientContext &context, unique_ptr<FunctionData> &bind_data) override {
		state->RequireSamePrincipal();
		ResolveColumns(context);
		auto &cache = MetadataCache::Get();
		if (tables_revision != cache.TablesRevision(state->endpoint_key) ||
		    columns_revision != cache.ColumnsRevision(state->endpoint_key, object_name)) {
			throw BinderException(
			    "Cached metadata for Oracle Fusion table \"%s\" changed after it was attached. DETACH this catalog "
			    "and ATTACH it again before querying the table",
			    object_name);
		}
		auto scan_bind = make_uniq<FusionCatalogScanBindData>();
		scan_bind->state = state;
		scan_bind->object_name = object_name;
		scan_bind->columns = fusion_columns;
		scan_bind->table_entry = this;
		bind_data = std::move(scan_bind);

		// No bind function: the bind data is supplied above, and the statement
		// cannot be written until init, which is where the projection and the
		// filters arrive. Nothing reaches Fusion during binding.
		TableFunction function({}, FusionCatalogScan, nullptr, FusionCatalogScanInit);
		function.name = "fusion_scanner_attached_scan";
		function.get_table_entry = FusionCatalogScanTableEntry;
		function.to_string = FusionCatalogScanToString;
		function.projection_pushdown = true;
		// Unknown, and DuckDB took that for one row: it then built a join's hash
		// table on the Fusion side and never handed the scan the other side's
		// keys. Rows from Fusion are the expensive ones, so it is said to be the
		// larger side. shortcut: a guess, not NUM_ROWS; read it from the dictionary
		// if join order between two Fusion tables starts to matter.
		function.cardinality = [](ClientContext &, const FunctionData *) {
			return make_uniq<NodeStatistics>(FUSION_TABLE_ROWS_GUESS);
		};

		Value pushdown;
		function.filter_pushdown =
		    context.TryGetCurrentSetting("fusion_scanner_filter_pushdown", pushdown) && BooleanValue::Get(pushdown);
		return function;
	}

	TableStorageInfo GetStorageInfo(ClientContext &) override {
		return {};
	}

	//! A BI Publisher report has no row identifier, and the base class offers
	//! one by default. Left in place, DuckDB plans scans that ask for it and
	//! the scan is handed a column id it cannot map to anything.
	virtual_column_map_t GetVirtualColumns() const override {
		return {};
	}

	vector<column_t> GetRowIdColumns() const override {
		return {};
	}

	unique_ptr<BaseStatistics> GetStatistics(ClientContext &, column_t) override {
		return nullptr;
	}

	//! The base implementation throws InternalException, which marks the whole
	//! database invalid and kills the connection. DuckDB reaches for local
	//! storage on paths that assume a DuckDB-native table, so this must fail
	//! gracefully instead.
	DataTable &GetStorage() override {
		throw NotImplementedException("Oracle Fusion table \"%s\" has no local storage", object_name);
	}

	void OnDrop() override {
		throw NotImplementedException("Oracle Fusion table \"%s\" cannot be dropped: ofquack is read-only",
		                              object_name);
	}

private:
	//! Every list this entry has shown, kept for as long as the entry: readers
	//! hold references into them without a lock.
	vector<unique_ptr<ColumnList>> column_versions;
	std::atomic<ColumnList *> columns {nullptr};
	std::shared_ptr<FusionAttachedState> state;
	string object_name;
	vector<FusionColumn> fusion_columns;
	uint64_t tables_revision;
	uint64_t columns_revision;
	//! True while this entry holds the placeholder column rather than Fusion's.
	//! Read before the lock and again under it: entries are shared by every thread.
	std::atomic<bool> unresolved {false};
};

//! Materialises table entries on demand.
//!
//! CreateDefaultEntry is how `SELECT * FROM f.main.T` resolves, and it costs
//! the columns of one table. GetDefaultEntries is the expensive one -- it lists
//! the whole schema -- and DuckDB only calls it for SHOW TABLES, duckdb_tables()
//! and completion, once per catalog.
class FusionTableGenerator : public DefaultGenerator {
public:
	FusionTableGenerator(Catalog &catalog, SchemaCatalogEntry &schema_p, std::shared_ptr<FusionAttachedState> state_p)
	    : DefaultGenerator(catalog), schema(schema_p), state(std::move(state_p)) {
	}

	//! Every name returned here MUST be creatable by CreateDefaultEntry.
	//!
	//! DuckDB treats a name it was offered and then refused as an internal
	//! error and aborts the whole scan -- so listing a table whose columns turn
	//! out to be unavailable takes down `SHOW TABLES` and every catalog browser
	//! with it. Fusion's dictionary has plenty of those: FND_TABLES lists
	//! objects that have no rows in FND_COLUMNS.
	//!
	//! So only tables whose columns are already known are offered. Cold, that
	//! is none: the alternative is a multi-second dictionary read per table
	//! before the list can even be returned, from a callback that has no
	//! ClientContext to cancel. Use fusion_scanner_cache_warm() to fill it in.
	vector<Identifier> GetDefaultEntries() override {
		std::lock_guard<std::mutex> guard(state->metadata_lock);
		auto &cache = MetadataCache::Get();
		const auto current_tables_revision = cache.TablesRevision(state->endpoint_key);
		if (state->tables_loaded && state->tables_revision != current_tables_revision) {
			state->tables_loaded = false;
			state->tables.clear();
			state->indexed_tables = nullptr;
			state->columns_by_table.clear();
			state->column_revisions.clear();
			state->order_keys.clear();
		}
		if (!state->tables_loaded) {
			std::vector<ofquack::TableInfo> cached;
			if (cache.TryGetTables(state->endpoint_key, CATALOG_CACHE_TTL_SECONDS, cached)) {
				state->tables = std::move(cached);
				state->tables_loaded = true;
				state->tables_revision = cache.TablesRevision(state->endpoint_key);
			}
		}

		// Every name the dictionary holds, whether or not its columns have been
		// read. That is what a person expects a schema tree to contain, and it
		// is what the JDBC driver's getTables() gives DBeaver. The columns are
		// not needed to say a table exists, and CreateDefaultEntry is told not
		// to fetch them.
		vector<Identifier> names;
		names.reserve(state->tables.size());
		for (const auto &table : state->tables) {
			names.emplace_back(table.name);
		}
		state->listed_generation = cache.Generation();
		state->listed_with_columns = std::make_unique<std::unordered_set<string>>(
		    cache.TablesWithColumns(state->endpoint_key, CATALOG_CACHE_TTL_SECONDS));
		return offered.Offer(std::move(names));
	}

	//! Called once per name offered by GetDefaultEntries, and once for a name
	//! looked up directly. Both must be cheap, so neither fetches columns: a
	//! query resolves them in GetScanFunction instead.
	unique_ptr<CatalogEntry> CreateDefaultEntry(ClientContext &context, const Identifier &entry_name) override {
		auto entry = FusionTableEntry::Create(context, catalog, schema, state, entry_name.GetIdentifierName(),
		                                      /* lazy */ true);
		return entry ? std::move(entry) : offered.None(entry_name);
	}

private:
	SchemaCatalogEntry &schema;
	std::shared_ptr<FusionAttachedState> state;
	OfferedNames offered;
};

//! The schema of an attached catalog that holds the RODS views.
const char *const RODS_SCHEMA = "rods";

//! A schema nothing can be created, altered or dropped in: DuckDB would keep
//! the new object locally, and a view would stand in for the Fusion table of
//! its name.
class FusionSchemaEntry : public DuckSchemaEntry {
public:
	using DuckSchemaEntry::DuckSchemaEntry;

	optional_ptr<CatalogEntry> CreateFunction(CatalogTransaction, CreateFunctionInfo &) override {
		Refuse();
	}
	optional_ptr<CatalogEntry> CreateIndex(CatalogTransaction, CreateIndexInfo &, TableCatalogEntry &) override {
		Refuse();
	}
	optional_ptr<CatalogEntry> CreateView(CatalogTransaction, CreateViewInfo &) override {
		Refuse();
	}
	optional_ptr<CatalogEntry> CreateSequence(CatalogTransaction, CreateSequenceInfo &) override {
		Refuse();
	}
	optional_ptr<CatalogEntry> CreateTableFunction(CatalogTransaction, CreateTableFunctionInfo &) override {
		Refuse();
	}
	optional_ptr<CatalogEntry> CreateType(CatalogTransaction, CreateTypeInfo &) override {
		Refuse();
	}
	//! COMMENT ON too: the entries of Fusion's tables have no copy to alter, and
	//! DuckDB answers that with an internal error that invalidates the database.
	void Alter(CatalogTransaction, AlterInfo &) override {
		Refuse();
	}
	void DropEntry(ClientContext &, DropInfo &) override {
		Refuse();
	}

private:
	[[noreturn]] static void Refuse() {
		throw NotImplementedException("ofquack is read-only: nothing can be created, altered or dropped in an attached "
		                              "Oracle Fusion catalog");
	}
};

class FusionCatalog : public DuckCatalog {
public:
	FusionCatalog(AttachedDatabase &db, std::shared_ptr<FusionAttachedState> state_p)
	    : DuckCatalog(db), state(std::move(state_p)) {
	}

	string GetCatalogType() override {
		return STORAGE_TYPE;
	}

	//! Deliberately does not talk to Fusion. The schema is fixed, so an ATTACH
	//! costs nothing; the first question about a table is what pays.
	void Initialize(bool load_builtin) override {
		// Only this makes the rods and rest schemas; CREATE SCHEMA f.rods may not.
		initializing = true;
		DuckCatalog::Initialize(load_builtin);
		auto transaction = CatalogTransaction::GetSystemTransaction(GetAttached().GetDatabase());
		auto &schema = GetSchema(transaction, DEFAULT_SCHEMA).Cast<DuckSchemaEntry>();
		auto table_generator = make_uniq<FusionTableGenerator>(*this, schema, state);
		generator = table_generator.get();
		schema.GetCatalogSet(CatalogType::TABLE_ENTRY).SetDefaultGenerator(std::move(table_generator));
		// The business object views, when the secret says where BOSS is.
		if (!state->options.sso.boss_scope.empty()) {
			CreateSchemaInfo info;
			info.SetQualifiedName(QualifiedName({Identifier(RODS_SCHEMA)}, Identifier()));
			info.on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
			CreateSchema(transaction, info);
			auto &rods = GetSchema(transaction, RODS_SCHEMA).Cast<DuckSchemaEntry>();
			auto views = MakeRodsViewGenerator(*this, rods, state->config, state->options, state->principal);
			rods_generator = views.get();
			rods.GetCatalogSet(CatalogType::TABLE_ENTRY).SetDefaultGenerator(std::move(views));
		}
		// DuckDB initializes a catalog twice, and the second time replaces the generators.
		rest_generators.clear();
		for (const auto &family : ofquack::REST_FAMILIES) {
			CreateSchemaInfo info;
			info.SetQualifiedName(QualifiedName({Identifier(family.schema)}, Identifier()));
			info.on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
			CreateSchema(transaction, info);
			auto &rest = GetSchema(transaction, family.schema).Cast<DuckSchemaEntry>();
			auto resources = MakeRestGenerator(*this, rest, family, state->config, state->options, state->principal);
			rest_generators.push_back(*resources);
			rest.GetCatalogSet(CatalogType::TABLE_ENTRY).SetDefaultGenerator(std::move(resources));
		}
		initializing = false;
	}

	//! Every entry lookup passes through here first, which makes it the place
	//! to undo what a schema listing does to the generator.
	//!
	//! Once CatalogSet::Scan has asked the generator for all its entries -- a
	//! SHOW TABLES, a client expanding the table tree, even the "did you mean"
	//! search after a failed lookup -- it sets created_all_entries, and from
	//! then on a name that is not already an entry is never offered to the
	//! generator again. For a generator whose listing is deliberately partial
	//! (only tables whose columns are cached; the rest would cost a request
	//! each) that froze the catalog: a table first asked for after the
	//! listing "did not exist", however real it was. Clearing the flag before
	//! each lookup keeps the generator in the loop. The listing is repeated on
	//! the next scan as a consequence, which costs one read of the cache.
	optional_ptr<SchemaCatalogEntry> LookupSchema(CatalogTransaction transaction, const EntryLookupInfo &schema_lookup,
	                                              OnEntryNotFound if_not_found) override {
		if (generator) {
			generator->created_all_entries = false;
		}
		if (rods_generator) {
			rods_generator->created_all_entries = false;
		}
		for (auto &rest_generator : rest_generators) {
			rest_generator.get().created_all_entries = false;
		}
		return DuckCatalog::LookupSchema(transaction, schema_lookup, if_not_found);
	}

	//! duckdb_tables() and SHOW TABLES arrive here rather than through a schema
	//! lookup, and they carry the same hazard: a listing made before the
	//! dictionary was cached returned nothing and set created_all_entries, after
	//! which the tree stayed empty however many tables were cached later.
	void ScanSchemas(ClientContext &context, std::function<void(SchemaCatalogEntry &)> callback) override {
		// Not to anyone else, nor once nobody is signed in. Tables already looked
		// up are listed without the generator, so it is here and not there.
		if (!state->principal.empty() && CachePrincipal(state->config) != state->principal) {
			return;
		}
		if (generator) {
			generator->created_all_entries = false;
		}
		if (rods_generator) {
			rods_generator->created_all_entries = false;
		}
		for (auto &rest_generator : rest_generators) {
			rest_generator.get().created_all_entries = false;
		}
		DuckCatalog::ScanSchemas(context, std::move(callback));
	}

	optional_ptr<CatalogEntry> CreateSchema(CatalogTransaction transaction, CreateSchemaInfo &info) override {
		// DuckCatalog::Initialize creates `main` through this very method, so
		// refusing unconditionally would refuse our own construction.
		if (initializing) {
			auto entry = make_uniq<FusionSchemaEntry>(*this, info);
			auto &created = *entry;
			if (GetSchemaCatalogSet().CreateEntry(transaction, info.SchemaName(), std::move(entry), LogicalDependencyList())) {
				return created;
			}
			return nullptr;
		}
		if (info.on_conflict == OnCreateConflict::IGNORE_ON_CONFLICT && info.ParentSchemas().empty() &&
		    GetSchemaCatalogSet().GetEntry(transaction, info.SchemaName())) {
			return nullptr;
		}
		throw NotImplementedException("ofquack exposes its own schemas and cannot create another");
	}

	void DropSchema(ClientContext &, DropInfo &) override {
		throw NotImplementedException("ofquack is read-only: schemas cannot be dropped");
	}

	//! CREATE TABLE does not go through PlanCreateTableAs, so without this a
	//! plain CREATE TABLE would quietly succeed -- making a DuckDB-local table
	//! inside a catalog that is supposed to be a window onto Fusion, which
	//! would then shadow a real Fusion table of the same name.
	ErrorData SupportsCreateTable(BoundCreateTableInfo &) override {
		return ErrorData(ExceptionType::NOT_IMPLEMENTED,
		                 "ofquack is read-only: tables cannot be created in an attached Oracle Fusion catalog");
	}

	PhysicalOperator &PlanInsert(ClientContext &, PhysicalPlanGenerator &, LogicalInsert &,
	                             optional_ptr<PhysicalOperator>) override {
		throw NotImplementedException("ofquack is read-only: Oracle Fusion cannot be written through BI Publisher");
	}

	PhysicalOperator &PlanDelete(ClientContext &, PhysicalPlanGenerator &, LogicalDelete &,
	                             PhysicalOperator &) override {
		throw NotImplementedException("ofquack is read-only: Oracle Fusion cannot be written through BI Publisher");
	}

	PhysicalOperator &PlanUpdate(ClientContext &, PhysicalPlanGenerator &, LogicalUpdate &,
	                             PhysicalOperator &) override {
		throw NotImplementedException("ofquack is read-only: Oracle Fusion cannot be written through BI Publisher");
	}

	PhysicalOperator &PlanCreateTableAs(ClientContext &, PhysicalPlanGenerator &, LogicalCreateTable &,
	                                    PhysicalOperator &) override {
		throw NotImplementedException("ofquack is read-only: tables cannot be created in Oracle Fusion");
	}

private:
	std::shared_ptr<FusionAttachedState> state;
	//! Owned by the table CatalogSet; kept here to reset its flag on lookup.
	optional_ptr<FusionTableGenerator> generator;
	optional_ptr<DefaultGenerator> rods_generator;
	vector<reference<DefaultGenerator>> rest_generators;
	bool initializing = false;
};

// ---------------------------------------------------------------------------
// ATTACH
// ---------------------------------------------------------------------------

unique_ptr<Catalog> FusionAttach(optional_ptr<StorageExtensionInfo>, ClientContext &context, AttachedDatabase &db,
                                 const string &, AttachInfo &info, AttachOptions &options) {
	auto state = std::make_shared<FusionAttachedState>();

	// The named parameters of the query function are reused here, so ATTACH
	// accepts the same spellings; the secret may come from the path or from a
	// SECRET option.
	named_argument_map_t parameters;
	for (const auto &option : info.options) {
		const auto key = StringUtil::Lower(option.first);
		if (key == "type" || key == "read_only" || key == "readonly") {
			continue;
		}
		parameters[Identifier(key)] = option.second;
	}
	if (!info.path.empty() && parameters.find("secret") == parameters.end()) {
		parameters["secret"] = Value(info.path);
	}
	// Consumed here, and removed so that nothing downstream sees them. A
	// DuckCatalog opens a local StorageManager, and that one rejects any
	// option it does not know -- "Unrecognized option for attach
	// \"fetch_size\"" -- without knowing that the option was ours.
	options.options.clear();
	for (auto entry = info.options.begin(); entry != info.options.end();) {
		entry = StringUtil::Lower(entry->first) == "type" ? std::next(entry) : info.options.erase(entry);
	}

	// A misspelt option would otherwise be ignored without a word.
	for (const auto &parameter : parameters) {
		const auto name = parameter.first.GetIdentifierName();
		if (name == "all_varchar") {
			throw BinderException("ATTACH takes its column types from Fusion's dictionary; all_varchar applies to "
			                      "oracle_fusion_query only");
		}
		if (name != "secret" && !IsFusionOption(name)) {
			throw BinderException("ATTACH of an oracle_fusion catalog has no option \"%s\"", name);
		}
	}
	state->config = ResolveFusionConfig(context, parameters, state->options);
	RequireUsableCredentials(state->config);
	state->principal = CachePrincipal(state->config);
	state->endpoint_key = EndpointKey(state->config, state->options.schema, state->principal);
	state->transport = ofquack::CreateTransport(state->config);

	// DuckDB builds a local StorageManager for a DuckCatalog from info.path,
	// and our path is a secret name rather than a file.
	//
	// The access mode is deliberately left alone. Marking the attachment
	// READ_ONLY would be the tidier contract, but DuckDB refuses to open an
	// in-memory database read-only, and the storage it opens here is the local
	// one. Read-only is therefore enforced by the catalog itself: every DDL and
	// DML entry point below throws. That covers the paths DuckDB's own
	// modified_databases check would have caught, and the internal ones it
	// would not.
	// ATTACH ... (READ_ONLY) has already marked the database by now, so DuckDB
	// refuses writes to it itself; only its local storage is opened as usual.
	options.access_mode = AccessMode::AUTOMATIC;
	info.path = ":memory:";

	auto catalog = make_uniq<FusionCatalog>(db, std::move(state));
	catalog->Initialize(false);
	return std::move(catalog);
}

unique_ptr<TransactionManager> FusionCreateTransactionManager(optional_ptr<StorageExtensionInfo>, AttachedDatabase &db,
                                                              Catalog &) {
	// Legitimate only because the catalog is a DuckCatalog: the transaction
	// governs the local catalog, not anything on the Fusion side. Each scan
	// opens its own BI Publisher session and nothing spans them.
	return make_uniq<DuckTransactionManager>(db);
}

} // namespace

bool CatalogColumnsSurviveInvalidationForTesting(ClientContext &context) {
	auto &cache = MetadataCache::Get();
	const std::string endpoint_key = "catalog-retained-columns-test";
	ofquack::TableInfo table;
	table.name = "T";
	table.type = "TABLE";
	table.table_id = "1";

	ofquack::ColumnInfo before;
	before.table_name = table.name;
	before.name = "BEFORE";
	before.type_name = "VARCHAR2";
	cache.PutColumns(endpoint_key, table.name, {before});

	FusionAttachedState state;
	state.endpoint_key = endpoint_key;
	auto retained = state.Columns(context, table);

	cache.InvalidateColumns(endpoint_key, table.name);
	ofquack::ColumnInfo after = before;
	after.name = "AFTER";
	cache.PutColumns(endpoint_key, table.name, {after});
	auto refreshed = state.Columns(context, table);

	const bool survived = retained.size() == 1 && retained[0].name == "BEFORE" && refreshed.size() == 1 &&
	                      refreshed[0].name == "AFTER";
	cache.InvalidateColumns(endpoint_key, table.name);
	return survived;
}

// ---------------------------------------------------------------------------
// Aggregates computed by Oracle
// ---------------------------------------------------------------------------
//
// `SELECT g, count(*) FROM f.main.T WHERE ... GROUP BY g` plans as an AGGREGATE
// over the scan, and the scan reads every row for DuckDB to add up. When Oracle
// computes the aggregate exactly as DuckDB would, the AGGREGATE and the scan are
// replaced by a scan of `SELECT g, COUNT(*) FROM T WHERE ... GROUP BY g`, so the
// groups travel and not the rows. Ported from quack-oracle's PushAggregate.
//
// "Exactly as DuckDB would" is narrow on purpose: COUNT(*), COUNT(column), SUM of
// integers and fixed-scale decimals, MIN and MAX of numbers and timestamps; group
// keys of integers, decimals, timestamps and VARCHAR2, which Oracle compares by
// bytes once RequireBinarySort says so. No DISTINCT, FILTER, ORDER BY or GROUPING
// SETS; every filter of the scan must have gone to Oracle, with none left for
// DuckDB to apply to rows it would now see as groups; no sample, and no filter a
// join adds later. Anything else leaves the plan as it was.

namespace {

//! Follows an expression down through projections that pass columns on
//! unchanged, or cast them once, to a column of the scan.
bool ResolveToScanColumn(const vector<LogicalProjection *> &projections, const LogicalGet &get,
                         const Expression &expression, PushedItem &item) {
	const auto *current = &expression;
	for (idx_t level = 0;; level++) {
		if (BoundCastExpression::IsCast(*current)) {
			const auto &cast = current->Cast<BoundFunctionExpression>();
			if (item.cast.id() != LogicalTypeId::INVALID || BoundCastExpression::IsTryCast(cast)) {
				return false;
			}
			item.cast = cast.GetReturnType();
			current = &BoundCastExpression::Child(cast);
		}
		if (current->GetExpressionClass() != ExpressionClass::BOUND_COLUMN_REF) {
			return false;
		}
		const auto binding = current->Cast<BoundColumnRefExpression>().Binding();
		if (level < projections.size()) {
			if (binding.table_index != projections[level]->table_index) {
				return false;
			}
			current = &projections[level]->GetExpression(binding);
			continue;
		}
		const auto &column_ids = get.GetColumnIds();
		const auto position = binding.column_index.GetIndex();
		if (binding.table_index != get.table_index || position >= column_ids.size() || column_ids[position].HasChildren()) {
			return false;
		}
		item.column = column_ids[position].GetPrimaryIndex();
		return true;
	}
}

bool ExactNumber(const LogicalType &type) {
	return type.IsIntegral() || type.id() == LogicalTypeId::DECIMAL;
}

//! The bind data of a scan whose rows are `items` (`groups` keys first) as
//! Oracle computes them, or null when it would not do so exactly as DuckDB.
unique_ptr<FunctionData> PushOracleAggregate(const FusionCatalogScanBindData &bind, const vector<column_t> &scanned,
                                             optional_ptr<TableFilterSet> filters, const vector<PushedItem> &items,
                                             idx_t groups) {
	if (!bind.pushed_sql.empty()) {
		return nullptr;
	}
	string where;
	bool compares_text = false;
	if (filters) {
		auto split = SplitFusionFilters(*filters, bind.columns, scanned);
		if (split.local) {
			return nullptr;
		}
		where = std::move(split.where);
		compares_text = split.compares_text;
	}
	vector<FusionColumn> columns;
	string select_list;
	string group_list;
	const auto add = [&](const string &sql, const LogicalType &type) {
		FusionColumn column;
		column.name = "C" + std::to_string(columns.size());
		column.type = type;
		column.type_from_dictionary = true;
		select_list += (select_list.empty() ? "" : ", ") + sql + " " + column.name;
		columns.push_back(std::move(column));
	};
	for (const auto &item : items) {
		const auto &name = item.function;
		const auto &wanted = item.type;
		if (name == "count_star") {
			add("COUNT(*)", wanted);
			continue;
		}
		if (item.cast.id() != LogicalTypeId::INVALID || item.column >= bind.columns.size() ||
		    !bind.columns[item.column].type_from_dictionary) {
			return nullptr;
		}
		const auto &column = bind.columns[item.column];
		const auto &type = column.type;
		const auto quoted = KeywordHelper::WriteQuotedAndEscaped(column.name, '"');
		if (name.empty()) {
			// Grouping needs only equality: by value for numbers and timestamps, by
			// bytes for VARCHAR2 (CHAR pads; a double can merge distinct NUMBERs).
			const bool text = type.id() == LogicalTypeId::VARCHAR && IsVarchar2(column.oracle_type_name);
			if (type != wanted || (!ExactNumber(type) && type.id() != LogicalTypeId::TIMESTAMP && !text) || column.lossy) {
				return nullptr;
			}
			compares_text = compares_text || text;
			add(quoted, type);
			group_list += (group_list.empty() ? "" : ", ") + quoted;
		} else if (name == "count" && wanted == LogicalType::BIGINT && ofquack::IsSortableOracleType(column.oracle_type_name) &&
		    // A NUMBER past what a lossy DECIMAL holds reads as NULL here, and DuckDB would not count it.
		    !(column.lossy && type.id() == LogicalTypeId::DECIMAL)) {
			// Not a LOB or LONG, which Oracle does not count the way it counts the rest.
			add("COUNT(" + quoted + ")", wanted);
		} else if ((name == "min" || name == "max") && wanted == type &&
		           (ExactNumber(type) || type.id() == LogicalTypeId::DOUBLE || type.id() == LogicalTypeId::TIMESTAMP) &&
		           // A lossy DECIMAL may not hold Oracle's extreme, where DuckDB's would be of the rounded values.
		           !(column.lossy && type.id() == LogicalTypeId::DECIMAL)) {
			// Converting a NUMBER to a double keeps its order, so the extreme is the same.
			add(StringUtil::Upper(name) + "(" + quoted + ")", wanted);
		} else if (name == "sum" && !column.lossy && ((type.IsIntegral() && wanted == LogicalType::HUGEINT) ||
		                             (type.id() == LogicalTypeId::DECIMAL &&
		                              wanted == LogicalType::DECIMAL(38, DecimalType::GetScale(type))))) {
			// As text: a sum can outgrow what a NUMBER reads back as here, and the
			// decimal point must not be the session's.
			add("TO_CHAR(SUM(" + quoted + "), 'TM9', 'NLS_NUMERIC_CHARACTERS=''.,''')", wanted);
		} else {
			return nullptr;
		}
	}
	auto pushed = make_uniq<FusionCatalogScanBindData>();
	pushed->state = bind.state;
	pushed->object_name = bind.object_name;
	pushed->pushed_sql = "SELECT " + select_list + " FROM " + KeywordHelper::WriteQuotedAndEscaped(bind.object_name, '"') +
	                     (where.empty() ? "" : " WHERE " + where) + (group_list.empty() ? "" : " GROUP BY " + group_list);
	pushed->pushed_groups = groups;
	pushed->pushed_compares_text = compares_text;
	pushed->columns = std::move(columns);
	return std::move(pushed);
}

//! Replaces an AGGREGATE, or a SELECT DISTINCT of a RODS view, over a scan with
//! a scan of what it computes.
void PushAggregate(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &op, ColumnBindingReplacer &replacer) {
	vector<LogicalProjection *> projections;
	auto *node = op->children[0].get();
	while (node->type == LogicalOperatorType::LOGICAL_PROJECTION) {
		projections.push_back(&node->Cast<LogicalProjection>());
		node = node->children[0].get();
	}
	if (node->type != LogicalOperatorType::LOGICAL_GET) {
		return;
	}
	auto &get = node->Cast<LogicalGet>();
	if (!get.bind_data || get.extra_info.sample_options ||
	    (get.dynamic_filters && get.dynamic_filters->HasFilters())) {
		return;
	}
	vector<column_t> scanned;
	for (const auto &id : get.GetColumnIds()) {
		if (id.HasChildren()) {
			return;
		}
		scanned.push_back(id.GetPrimaryIndex());
	}
	// Groups first, then aggregates; and what each is read as above.
	vector<PushedItem> items;
	vector<ColumnBinding> read_as;
	const auto add = [&](const string &function, optional_ptr<const Expression> of, const LogicalType &type,
	                     ColumnBinding binding) {
		PushedItem item;
		item.function = function;
		item.type = type;
		if (of && !ResolveToScanColumn(projections, get, *of, item)) {
			return false;
		}
		items.push_back(std::move(item));
		read_as.push_back(binding);
		return true;
	};
	idx_t groups;
	if (op->type == LogicalOperatorType::LOGICAL_DISTINCT) {
		// Its rows are its child's: each column of them has to be a target.
		const auto &distinct = op->Cast<LogicalDistinct>();
		const auto bindings = op->GetColumnBindings();
		if (distinct.distinct_type != DistinctType::DISTINCT || distinct.order_by ||
		    distinct.distinct_targets.size() != bindings.size()) {
			return;
		}
		// In the order of its columns, which what is above can read by position.
		for (const auto &binding : bindings) {
			const auto target = std::find_if(distinct.distinct_targets.begin(), distinct.distinct_targets.end(),
			                                 [&](const unique_ptr<Expression> &candidate) {
				                                 return candidate->GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF &&
				                                        candidate->Cast<BoundColumnRefExpression>().Binding() == binding;
			                                 });
			if (target == distinct.distinct_targets.end() || !add("", **target, (*target)->GetReturnType(), binding)) {
				return;
			}
		}
		groups = items.size();
	} else {
		const auto &aggregate = op->Cast<LogicalAggregate>();
		if (!aggregate.grouping_functions.empty() || aggregate.grouping_sets.size() > 1 ||
		    (aggregate.grouping_sets.size() == 1 && aggregate.grouping_sets[0].size() != aggregate.groups.size())) {
			return;
		}
		for (const auto &group : aggregate.groups) {
			if (!add("", *group, group->GetReturnType(),
			         ColumnBinding(aggregate.group_index, ProjectionIndex(items.size())))) {
				return;
			}
		}
		groups = items.size();
		for (const auto &expression : aggregate.expressions) {
			if (expression->GetExpressionClass() != ExpressionClass::BOUND_AGGREGATE) {
				return;
			}
			const auto &call = expression->Cast<BoundAggregateExpression>();
			const auto name = StringUtil::Lower(call.Function().GetName().GetIdentifierName());
			if (call.IsDistinct() || call.GetFilter() || call.GetOrderBys() ||
			    call.GetChildren().size() != (name == "count_star" ? 0 : 1)) {
				return;
			}
			optional_ptr<const Expression> argument;
			if (!call.GetChildren().empty()) {
				argument = *call.GetChildren()[0];
			}
			if (!add(name, argument, call.GetReturnType(),
			         ColumnBinding(aggregate.aggregate_index, ProjectionIndex(items.size() - groups)))) {
				return;
			}
		}
	}
	if (items.empty()) {
		return;
	}
	const optional_ptr<TableFilterSet> filters =
	    get.table_filters.HasFilters() || get.table_filters.HasMultiColumnFilters() ? &get.table_filters : nullptr;
	unique_ptr<FunctionData> pushed;
	const auto *bind = dynamic_cast<const FusionCatalogScanBindData *>(get.bind_data.get());
	if (!bind) {
		pushed = PushRodsAggregate(*get.bind_data, scanned, filters, items);
	} else if (op->type != LogicalOperatorType::LOGICAL_DISTINCT) {
		pushed = PushOracleAggregate(*bind, scanned, filters, items, groups);
	}
	if (!pushed) {
		return;
	}
	vector<LogicalType> types;
	vector<Identifier> names;
	for (const auto &item : items) {
		names.emplace_back("C" + std::to_string(types.size()));
		types.push_back(item.type);
	}

	BoundTableFunction function(get.function);
	function.filter_pushdown = false;
	function.projection_pushdown = false;
	function.cardinality = nullptr;
	function.get_table_entry = nullptr;
	// Indexes of their own: a DISTINCT has its child's bindings, so a scan that kept
	// the old index would have the projection below read itself.
	const auto scan_index = input.optimizer.binder.GenerateTableIndex();
	auto scan = make_uniq<LogicalGet>(scan_index, std::move(function), std::move(pushed), types, names);
	vector<ColumnIndex> ids;
	vector<unique_ptr<Expression>> select;
	for (idx_t index = 0; index < types.size(); index++) {
		ids.emplace_back(index);
		select.push_back(make_uniq<BoundColumnRefExpression>(types[index], ColumnBinding(scan_index, ProjectionIndex(index))));
	}
	scan->SetColumnIds(std::move(ids));

	const auto estimate = op->has_estimated_cardinality ? op->estimated_cardinality : 1;
	const auto index = input.optimizer.binder.GenerateTableIndex();
	auto projection = make_uniq<LogicalProjection>(index, std::move(select));
	projection->children.push_back(std::move(scan));
	projection->SetEstimatedCardinality(estimate);
	op = std::move(projection);
	for (idx_t item = 0; item < read_as.size(); item++) {
		replacer.replacement_bindings.emplace_back(read_as[item], ColumnBinding(index, ProjectionIndex(item)));
	}
}

void Walk(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &op, ColumnBindingReplacer &replacer) {
	for (auto &child : op->children) {
		Walk(input, child, replacer);
	}
	if (!replacer.replacement_bindings.empty()) {
		replacer.VisitOperator(*op);
	}
	if (op->type == LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY ||
	    op->type == LogicalOperatorType::LOGICAL_DISTINCT) {
		PushAggregate(input, op, replacer);
	}
}

//! A LIMIT (no ORDER BY: that is a TOP_N) over an attached table's scan, through
//! projections: one request for the rows it keeps, when every filter goes to Oracle
//! and the rows fit in a page -- a cut response without paging is an error.
void PushLimit(LogicalOperator &op) {
	const auto &limit = op.Cast<LogicalLimit>();
	if (limit.limit_val.Type() != LimitNodeType::CONSTANT_VALUE ||
	    (limit.offset_val.Type() != LimitNodeType::UNSET && limit.offset_val.Type() != LimitNodeType::CONSTANT_VALUE)) {
		return;
	}
	auto *node = op.children[0].get();
	while (node->type == LogicalOperatorType::LOGICAL_PROJECTION) {
		node = node->children[0].get();
	}
	if (node->type != LogicalOperatorType::LOGICAL_GET) {
		return;
	}
	auto &get = node->Cast<LogicalGet>();
	auto *scan = dynamic_cast<FusionCatalogScanBindData *>(get.bind_data.get());
	if (!scan || !scan->pushed_sql.empty() || get.extra_info.sample_options ||
	    (get.dynamic_filters && get.dynamic_filters->HasFilters())) {
		return;
	}
	const auto rows = limit.limit_val.GetConstantValue() +
	                  (limit.offset_val.Type() == LimitNodeType::CONSTANT_VALUE ? limit.offset_val.GetConstantValue() : 0);
	const auto fetch_size = scan->state->options.fetch_size;
	if (rows == 0 || fetch_size == 0 || rows > fetch_size) {
		return;
	}
	if (get.table_filters.HasFilters() || get.table_filters.HasMultiColumnFilters()) {
		vector<column_t> ids;
		for (const auto &column : get.GetColumnIds()) {
			ids.push_back(column.GetPrimaryIndex());
		}
		if (SplitFusionFilters(get.table_filters, scan->columns, ids).local) {
			return; // DuckDB would drop some of the n rows and the LIMIT would come up short
		}
	}
	scan->row_limit = rows;
}

void PushLimits(LogicalOperator &op) {
	for (auto &child : op.children) {
		PushLimits(*child);
	}
	if (op.type == LogicalOperatorType::LOGICAL_LIMIT) {
		PushLimit(op);
	}
}

//! Works out what each Fusion and RODS scan of the final plan sends, for
//! EXPLAIN: the filters and columns are known only now, after the optimizer,
//! and the scan's to_string sees nothing but its bind data.
void ExplainScans(LogicalOperator &op) {
	for (auto &child : op.children) {
		ExplainScans(*child);
	}
	if (op.type != LogicalOperatorType::LOGICAL_GET) {
		return;
	}
	auto &get = op.Cast<LogicalGet>();
	if (!get.bind_data) {
		return;
	}
	vector<column_t> ids;
	for (const auto &column : get.GetColumnIds()) {
		ids.push_back(column.GetPrimaryIndex());
	}
	const optional_ptr<TableFilterSet> filters =
	    get.table_filters.HasFilters() || get.table_filters.HasMultiColumnFilters() ? &get.table_filters : nullptr;
	if (ExplainRodsScan(*get.bind_data, ids, filters) || ExplainRestScan(*get.bind_data, ids, filters)) {
		return;
	}
	auto *scan = dynamic_cast<FusionCatalogScanBindData *>(get.bind_data.get());
	if (!scan) {
		return;
	}
	if (!scan->pushed_sql.empty()) {
		scan->explained = scan->pushed_sql;
		return;
	}
	string select_list;
	for (const auto id : ids) {
		if (id < scan->columns.size()) {
			select_list += (select_list.empty() ? "" : ", ") +
			               KeywordHelper::WriteQuotedAndEscaped(scan->columns[id].name, '"');
		}
	}
	if (select_list.empty() && !scan->columns.empty()) {
		// COUNT(*) reads no column, and the scan then asks Oracle for the first.
		select_list = KeywordHelper::WriteQuotedAndEscaped(scan->columns[0].name, '"');
	}
	scan->explained = "SELECT " + select_list + " FROM " +
	                  KeywordHelper::WriteQuotedAndEscaped(scan->object_name, '"');
	if (filters) {
		const auto split = SplitFusionFilters(*filters, scan->columns, ids);
		if (!split.where.empty()) {
			scan->explained += " WHERE " + split.where;
		}
		if (split.local) {
			scan->explained += "\n(and filters Oracle is not sent, applied by DuckDB)";
		}
	}
	if (scan->row_limit) {
		scan->explained += " FETCH FIRST " + std::to_string(scan->row_limit) + " ROWS ONLY";
	}
}

void OptimizeFusionPlan(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (!plan) {
		return;
	}
	Value enabled;
	if (!(input.context.TryGetCurrentSetting("fusion_scanner_aggregate_pushdown", enabled) && !enabled.IsNull() &&
	      !BooleanValue::Get(enabled))) {
		ColumnBindingReplacer replacer;
		Walk(input, plan, replacer);
		if (!replacer.replacement_bindings.empty()) {
			replacer.VisitOperator(*plan);
		}
	}
	PushLimits(*plan);
	ExplainScans(*plan);
}

} // namespace

void RegisterFusionCatalog(ExtensionLoader &loader) {
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	config.AddExtensionOption("fusion_scanner_aggregate_pushdown",
	                          "Let Fusion compute COUNT, SUM, MIN, MAX and GROUP BY over an attached table when it "
	                          "computes them exactly as DuckDB would, so the groups travel and not the rows.",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(true));
	OptimizerExtension optimizer;
	optimizer.optimize_function = OptimizeFusionPlan;
	OptimizerExtension::Register(config, std::move(optimizer));
	config.AddExtensionOption("fusion_scanner_filter_pushdown",
	                          "Send WHERE predicates on an attached Oracle Fusion table to Fusion. What cannot be "
	                          "written exactly as Oracle SQL is applied by the scan to the rows that come back.",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(true));
	config.AddExtensionOption("fusion_scanner_stable_paging",
	                          "Give a paged statement an order, so that its pages partition the result instead of "
	                          "sampling it: an attached table by its primary key (or ROWID), a query by every "
	                          "column it returns. On by default; turn it off only if Oracle refuses the ordering, "
	                          "and expect pages to repeat and skip rows when you do.",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(true));

	auto extension = make_shared_ptr<StorageExtension>();
	extension->attach = FusionAttach;
	extension->create_transaction_manager = FusionCreateTransactionManager;
	StorageExtension::Register(config, STORAGE_TYPE, std::move(extension));
}

} // namespace duckdb

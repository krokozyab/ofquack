#include "ofquack/metadata_fetch.hpp"

#include "ofquack/error_decoder.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/metadata_queries.hpp"
#include "ofquack/xml_report.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>

namespace ofquack {

namespace {

//! Upper bound on how many dictionary rows one listing may return, as a guard
//! against a paging loop that never terminates.
constexpr size_t MAX_METADATA_ROWS = 500000;

std::string Upper(const std::string &text) {
	std::string upper;
	upper.reserve(text.size());
	for (const char c : text) {
		upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
	}
	return upper;
}

std::string Trim(const std::string &text) {
	const auto first = text.find_first_not_of(" \t\r\n");
	if (first == std::string::npos) {
		return {};
	}
	const auto last = text.find_last_not_of(" \t\r\n");
	return text.substr(first, last - first + 1);
}

//! Reads a field by name, tolerating either case.
//!
//! dbms_xmlgen upper-cases element names, but the JDBC driver lower-cased some
//! result sets and not others, and the two conventions leaked into its cache.
//! Accepting both here means the case a response happens to use never matters.
std::string Field(const ReportRow &row, const std::string &name) {
	const auto upper = row.find(Upper(name));
	if (upper != row.end()) {
		return Trim(upper->second);
	}
	std::string lower = name;
	for (auto &c : lower) {
		c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	}
	const auto found = row.find(lower);
	return found == row.end() ? std::string() : Trim(found->second);
}

int64_t IntField(const ReportRow &row, const std::string &name, int64_t fallback = 0) {
	const auto text = Field(row, name);
	if (text.empty()) {
		return fallback;
	}
	try {
		return std::stoll(text);
	} catch (const std::exception &) {
		return fallback;
	}
}

//! Runs one statement and returns its rows.
//!
//! The parse errors are turned into something readable here rather than left
//! to escape. "Missing SOAP Envelope" is true but useless: it describes the
//! shape of a response without saying what the response was, and the answer is
//! usually visible in the first line of it.
ParsedReport QueryReport(FusionTransport &transport, const RequestContext &context, const std::string &sql) {
	const auto response = transport.Execute(sql, context);
	try {
		return ParseRows(ExtractReportXML(response));
	} catch (const std::runtime_error &parse_error) {
		const auto described = DescribeFailure(response);
		if (!described.empty()) {
			throw PermanentError("Oracle Fusion rejected a metadata query: " + described + "\nSQL: " + sql);
		}
		// Nothing recognisable: show the start of what did arrive, which is
		// how a sign-in page or a proxy notice announces itself.
		auto preview = response.substr(0, 300);
		for (auto &c : preview) {
			if (c == '\n' || c == '\r' || c == '\t') {
				c = ' ';
			}
		}
		throw PermanentError("Could not read the response to a metadata query (" + std::string(parse_error.what()) +
		                     ").\nThe response began: " + (preview.empty() ? "<empty>" : preview) + "\nSQL: " + sql);
	}
}

std::vector<ReportRow> Query(FusionTransport &transport, const RequestContext &context, const std::string &sql) {
	auto report = QueryReport(transport, context, sql);
	// Unpaged, so a cut answer is a part taken for the whole: half a key is no key.
	if (report.truncated) {
		throw RetryableError("Oracle Fusion cut off the answer to a metadata query after " +
		                     std::to_string(report.rows.size()) + " rows.\nSQL: " + sql);
	}
	return std::move(report.rows);
}

//! Runs a statement page by page. A complete short page is the end; a short
//! page whose XML was truncated resumes from the rows that arrived whole.
std::vector<ReportRow> QueryPaged(FusionTransport &transport, const RequestContext &context,
                                  const std::string &base_sql) {
	std::vector<ReportRow> all;
	uint64_t offset = 0;
	constexpr auto page_size = metadata::COLUMN_PAGE_SIZE;
	ReportRow previous_first;
	for (;;) {
		auto report = QueryReport(transport, context, metadata::PaginateByOffset(base_sql, offset, page_size));
		auto &page = report.rows;
		if (page.empty()) {
			return all;
		}
		const auto rows_received = page.size();
		if (offset > 0 && !previous_first.empty() && page.front() == previous_first) {
			throw PermanentError("Oracle Fusion returned the same metadata page for OFFSET " + std::to_string(offset) +
			                     "; refusing to cache a result that is not advancing");
		}
		previous_first = page.front();
		for (auto &row : page) {
			// OFFSET/FETCH adds no columns of its own, so nothing to strip.
			all.push_back(std::move(row));
		}
		// ParseRows distinguishes a server cut-off from a legitimate short page.
		// Only the former needs another request; the latter is the end and avoids
		// both a terminal empty request and a session reset.
		if (!report.truncated && rows_received < page_size) {
			return all;
		}
		offset += rows_received;
		// A server that keeps returning rows without advancing would loop for
		// ever; the dictionary is large but finite.
		if (all.size() > MAX_METADATA_ROWS) {
			throw PermanentError("Oracle Fusion returned more than " + std::to_string(MAX_METADATA_ROWS) +
			                     " dictionary rows without ending; giving up rather than looping");
		}
	}
}

//! TABLE beats VIEW beats SYNONYM when one name arrives as more than one kind.
int TypePriority(const std::string &type) {
	const auto upper = Upper(type);
	if (upper == "TABLE") {
		return 1;
	}
	if (upper == "VIEW") {
		return 2;
	}
	if (upper == "SYNONYM") {
		return 3;
	}
	return 4;
}

} // namespace

bool IsNumericTableId(const std::string &table_id) {
	return !table_id.empty() &&
	       std::all_of(table_id.begin(), table_id.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); });
}

ParsedReport RunMetadataQuery(FusionTransport &transport, const RequestContext &context, const std::string &sql) {
	return QueryReport(transport, context, sql);
}

std::vector<TableInfo> FetchTables(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                                   const std::vector<std::string> &types, uint64_t page_size, int64_t *expected_out) {
	const auto rows_per_page = page_size > 0 ? page_size : metadata::TABLE_LIST_PAGE_SIZE;
	// Asked before the listing rather than after, so that a listing which comes
	// back short is recognised as short by whoever asked for it -- the catalog
	// and the cache warmer just as much as oracle_fusion_tables().
	const auto expected = FetchTableCount(transport, context, schema, types);
	if (expected_out) {
		*expected_out = expected;
	}
	// Paged by seeking from the last name seen rather than by OFFSET: see
	// TablesAfter for why depth-proportional paging fails against this report.
	std::vector<ReportRow> rows;
	std::string after_name;
	std::string after_type;
	for (;;) {
		// Paged: a cut page continues from its last name, so the cut is no error here.
		auto page = QueryReport(transport, context, metadata::TablesAfter(schema, types, after_name, after_type, rows_per_page)).rows;
		if (page.empty()) {
			// An empty page is how the end of the data looks. Before the end is
			// believed, the same page is asked once more on a fresh session --
			// insurance, at the price of one request, against a session that
			// has gone stale and answers with nothing rather than an error.
			// (The listing that stopped short on a real instance turned out to
			// be a cut-off block, now handled in ParseRows, not a session; this
			// stays because it is cheap and the failure it guards against is
			// silent.)
			transport.ResetSession();
			page = QueryReport(transport, context, metadata::TablesAfter(schema, types, after_name, after_type, rows_per_page)).rows;
			if (page.empty()) {
				break;
			}
		}

		// The cursor comes from the last row of the page as the server ordered
		// it, so a page truncated mid-way simply resumes from where it stopped.
		const auto next_name = Field(page.back(), "TABLE_NAME");
		const auto next_type = Field(page.back(), "TABLE_TYPE");
		if (next_name.empty() || (next_name == after_name && next_type == after_type)) {
			throw PermanentError("Oracle Fusion's dictionary listing did not advance past " +
			                     (after_name.empty() ? std::string("its first page") : after_name) +
			                     "; refusing to cache a possibly partial result");
		}
		after_name = next_name;
		after_type = next_type;

		for (auto &row : page) {
			rows.push_back(std::move(row));
		}
		if (rows.size() > MAX_METADATA_ROWS) {
			throw PermanentError("Oracle Fusion returned more than " + std::to_string(MAX_METADATA_ROWS) +
			                     " dictionary rows without ending; giving up rather than looping");
		}
	}

	// One name can arrive as both a table and a view; keeping both would make
	// the catalog ambiguous, so the more concrete kind wins.
	std::unordered_map<std::string, TableInfo> best;
	std::vector<std::string> order;
	for (const auto &row : rows) {
		TableInfo table;
		table.name = Field(row, "TABLE_NAME");
		if (table.name.empty()) {
			continue;
		}
		table.type = Field(row, "TABLE_TYPE");
		table.remarks = Field(row, "REMARKS");
		table.table_id = Field(row, "TABLE_ID");

		const auto key = Upper(table.name);
		const auto existing = best.find(key);
		if (existing == best.end()) {
			order.push_back(key);
			best.emplace(key, std::move(table));
			continue;
		}
		if (TypePriority(table.type) < TypePriority(existing->second.type)) {
			existing->second = std::move(table);
		}
	}

	std::vector<TableInfo> tables;
	tables.reserve(order.size());
	for (const auto &key : order) {
		tables.push_back(best.at(key));
	}
	std::sort(tables.begin(), tables.end(),
	          [](const TableInfo &a, const TableInfo &b) { return Upper(a.name) < Upper(b.name); });

	if (expected >= 0 && static_cast<int64_t>(tables.size()) < expected) {
		// Where it stopped is the useful part: it says more about why than the
		// count does. Thrown rather than returned, because a partial dictionary
		// that looks complete gets cached, and every later lookup then misses
		// without anything to show for it.
		const auto reached = tables.empty() ? std::string("nothing") : tables.back().name;
		throw PermanentError(
		    "Oracle Fusion says its dictionary holds " + std::to_string(expected) +
		    " tables and views but the listing returned only " + std::to_string(tables.size()) + ", stopping after " +
		    reached +
		    ".\nThe list is incomplete and has not been cached. This is a limit on the report rather than on the "
		    "query -- retry, and if it stops in the same place again, ask for smaller pages: SET "
		    "fusion_scanner_metadata_page_size = " +
		    std::to_string(rows_per_page / 2) + ".");
	}
	return tables;
}

int64_t FetchTableCount(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                        const std::vector<std::string> &types) {
	try {
		const auto rows = Query(transport, context, metadata::TableCount(types));
		if (rows.empty()) {
			return -1;
		}
		return IntField(rows.front(), "TABLE_COUNT", -1);
	} catch (const CancelledError &) {
		// Cancellation is not "the instance would not answer": swallowing it
		// here would start the far more expensive listing right after the user
		// pressed Ctrl-C.
		throw;
	} catch (const AuthenticationError &) {
		throw;
	} catch (const RetryableError &) {
		throw;
	} catch (const TokenExpiredError &) {
		throw;
	} catch (const CircuitOpenError &) {
		throw;
	} catch (const PermanentError &) {
		// A count is a convenience, not a requirement: an instance that will
		// not answer it must not stop the listing that follows.
		return -1;
	}
}

std::vector<ColumnInfo> FetchColumnsOfTables(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                                             const std::vector<TableInfo> &tables) {
	// Maps the FND id back to the name, so a batched response can be split up.
	std::unordered_map<std::string, std::string> name_by_id;
	std::vector<std::string> ids;
	for (const auto &table : tables) {
		// The statement drops any other id; a batch of only those would be IN ().
		if (IsNumericTableId(table.table_id)) {
			name_by_id.emplace(table.table_id, table.name);
			ids.push_back(table.table_id);
		}
	}

	std::vector<ColumnInfo> columns;
	std::unordered_set<std::string> seen;
	for (size_t start = 0; start < ids.size(); start += metadata::COLUMN_BATCH_SIZE) {
		const auto end = std::min(start + metadata::COLUMN_BATCH_SIZE, ids.size());
		const std::vector<std::string> batch(ids.begin() + static_cast<std::ptrdiff_t>(start),
		                                     ids.begin() + static_cast<std::ptrdiff_t>(end));

		for (const auto &row : QueryPaged(transport, context, metadata::ColumnsByTableIds(schema, batch))) {
			ColumnInfo column;
			column.table_name = Field(row, "TABLE_NAME");
			if (column.table_name.empty()) {
				const auto id = Field(row, "TABLE_ID");
				const auto known = name_by_id.find(id);
				if (known == name_by_id.end()) {
					continue;
				}
				column.table_name = known->second;
			}
			column.name = Field(row, "COLUMN_NAME");
			if (column.name.empty()) {
				continue;
			}
			// The dictionary aliases are shifted: DECIMAL_DIGITS carries the
			// precision and NUM_PREC_RADIX the scale. Un-shifted here, once, so
			// that nothing downstream has to know.
			column.type_name = Field(row, "TYPE_NAME");
			column.precision = IntField(row, "DECIMAL_DIGITS");
			column.scale = IntField(row, "NUM_PREC_RADIX");
			column.ordinal = IntField(row, "ORDINAL_POSITION");
			column.nullable = IntField(row, "NULLABLE", 1) != 0;
			column.remarks = Field(row, "REMARKS");

			// A quoted and an unquoted spelling of one column are one column.
			auto bare = column.name;
			bare.erase(std::remove(bare.begin(), bare.end(), '"'), bare.end());
			if (!seen.insert(Upper(column.table_name) + "|" + Upper(bare)).second) {
				continue;
			}
			columns.push_back(std::move(column));
		}
	}
	return columns;
}

std::vector<ColumnInfo> FetchColumnsOfView(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                                           const std::string &view_name) {
	std::vector<ColumnInfo> columns;
	std::unordered_set<std::string> seen;
	for (const auto &row : QueryPaged(transport, context, metadata::ColumnsOfViews(schema, view_name))) {
		ColumnInfo column;
		column.table_name = Field(row, "TABLE_NAME");
		column.name = Field(row, "COLUMN_NAME");
		if (column.name.empty()) {
			continue;
		}
		column.type_name = Field(row, "TYPE_NAME");
		column.precision = IntField(row, "DECIMAL_DIGITS");
		column.scale = IntField(row, "NUM_PREC_RADIX");
		column.ordinal = IntField(row, "ORDINAL_POSITION");
		column.nullable = IntField(row, "NULLABLE", 1) != 0;

		auto bare = column.name;
		bare.erase(std::remove(bare.begin(), bare.end(), '"'), bare.end());
		if (!seen.insert(Upper(column.table_name) + "|" + Upper(bare)).second) {
			continue;
		}
		columns.push_back(std::move(column));
	}
	return columns;
}

std::vector<IndexInfo> FetchUniqueIndexes(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                                          const std::string &table_name) {
	auto rows = Query(transport, context, metadata::Indexes(schema, table_name, true));
	std::sort(rows.begin(), rows.end(), [](const ReportRow &a, const ReportRow &b) {
		const auto name_a = Field(a, "INDEX_NAME");
		const auto name_b = Field(b, "INDEX_NAME");
		if (name_a != name_b) {
			return name_a < name_b;
		}
		return IntField(a, "ORDINAL_POSITION") < IntField(b, "ORDINAL_POSITION");
	});

	std::vector<IndexInfo> indexes;
	for (const auto &row : rows) {
		const auto name = Field(row, "INDEX_NAME");
		const auto column = Field(row, "COLUMN_NAME");
		if (name.empty() || column.empty()) {
			continue;
		}
		if (indexes.empty() || indexes.back().name != name) {
			indexes.push_back(IndexInfo {name, {}});
		}
		indexes.back().columns.push_back(column);
	}
	// Fewest columns first: a one-column key makes the cheapest seek. Stable,
	// so equal widths keep their name order.
	std::stable_sort(indexes.begin(), indexes.end(),
	                 [](const IndexInfo &a, const IndexInfo &b) { return a.columns.size() < b.columns.size(); });
	return indexes;
}

std::vector<std::string> FetchPrimaryKey(FusionTransport &transport, const RequestContext &context, const std::string &schema,
                                         const std::string &table_name) {
	auto rows = Query(transport, context, metadata::PrimaryKeys(schema, table_name));
	std::sort(rows.begin(), rows.end(),
	          [](const ReportRow &a, const ReportRow &b) { return IntField(a, "KEY_SEQ") < IntField(b, "KEY_SEQ"); });

	std::vector<std::string> key_columns;
	for (const auto &row : rows) {
		auto name = Field(row, "COLUMN_NAME");
		if (!name.empty()) {
			key_columns.push_back(std::move(name));
		}
	}
	return key_columns;
}

} // namespace ofquack

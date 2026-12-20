#include "ofquack/metadata_cache.hpp"

#include "duckdb/common/file_system.hpp"
#include "duckdb/main/appender.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/jwt.hpp"
#include "ofquack/token_cache.hpp"

#include <unordered_set>
#include <system_error>
#include <chrono>
#include <filesystem>
#include <cstdint>
#include <set>

namespace duckdb {

namespace {

//! Bumped to 2: caches written before the dictionary listing was fixed hold a
//! silently truncated table list and no expected count, so nothing marks them
//! as partial. Dropping them is cheaper than explaining to every user why a
//! refresh is needed.
constexpr const char *SCHEMA_VERSION = "3";

//! Bumping this is how an incompatible layout change is handled: the old tables
//! are dropped rather than migrated, since everything in them can be refetched.
constexpr const char *CREATE_META = "CREATE TABLE IF NOT EXISTS CACHE_META (KEY VARCHAR PRIMARY KEY, VALUE VARCHAR)";

constexpr const char *CREATE_TABLES = R"(
CREATE TABLE IF NOT EXISTS CACHED_TABLES (
    ENDPOINT_KEY VARCHAR,
    TABLE_NAME VARCHAR,
    TABLE_TYPE VARCHAR,
    REMARKS VARCHAR,
    TABLE_ID VARCHAR,
    FETCHED_AT_EPOCH BIGINT,
    PRIMARY KEY (ENDPOINT_KEY, TABLE_NAME)
))";

constexpr const char *CREATE_COLUMNS = R"(
CREATE TABLE IF NOT EXISTS CACHED_COLUMNS (
    ENDPOINT_KEY VARCHAR,
    TABLE_NAME VARCHAR,
    COLUMN_NAME VARCHAR,
    TYPE_NAME VARCHAR,
    PRECISION BIGINT,
    SCALE BIGINT,
    ORDINAL BIGINT,
    NULLABLE BOOLEAN,
    REMARKS VARCHAR,
    FETCHED_AT_EPOCH BIGINT,
    PRIMARY KEY (ENDPOINT_KEY, TABLE_NAME, COLUMN_NAME)
))";

constexpr const char *CREATE_ORDER_KEYS = R"(
CREATE TABLE IF NOT EXISTS CACHED_ORDER_KEYS (
    ENDPOINT_KEY VARCHAR,
    TABLE_NAME VARCHAR,
    KEY_COLUMNS VARCHAR,
    FETCHED_AT_EPOCH BIGINT,
    PRIMARY KEY (ENDPOINT_KEY, TABLE_NAME)
))";

//! Written as the sole row of a table whose column list came back empty, so
//! that "asked, and the answer was nothing" is distinguishable from "never
//! asked". Not a legal Oracle column name, which is what keeps it unambiguous.
constexpr const char *NO_COLUMNS_MARKER = "!ofquack:no-columns";

std::string DefaultCachePath() {
	auto fs = FileSystem::CreateLocal();
	const auto home = fs->GetHomeDirectory();
	if (home.empty()) {
		return {};
	}
	const auto directory = fs->JoinPath(home, ".fusion_scanner");
	try {
		if (!fs->DirectoryExists(directory)) {
			fs->CreateDirectory(directory);
		}
		// Its owner's alone: user names, the dictionary and the browser's profile are in it.
		std::error_code ignored;
		std::filesystem::permissions(std::filesystem::u8path(directory), std::filesystem::perms::owner_all, ignored);
	} catch (const std::exception &) {
		return {};
	}
	return fs->JoinPath(directory, "metadata.duckdb");
}

//! Seconds since the epoch, as C++ sees them.
//!
//! Freshness is compared against this rather than against SQL now(), because
//! now() carries a time zone and the stored value would not: a cache written in
//! UTC and read back in any other zone looked hours stale, so every lookup
//! missed and the cache never did anything at all.
int64_t NowEpochSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

//! Ages a row out. A TTL of zero or less means "never expire".
std::string FreshnessPredicate(int64_t ttl_seconds) {
	if (ttl_seconds <= 0) {
		return {};
	}
	return " AND FETCHED_AT_EPOCH > " + std::to_string(NowEpochSeconds() - ttl_seconds);
}

std::string Escape(const std::string &value) {
	std::string escaped;
	escaped.reserve(value.size());
	for (const char c : value) {
		if (c == '\'') {
			escaped.push_back('\'');
		}
		escaped.push_back(c);
	}
	return escaped;
}

//! The rows of a cache query, read up front.
//!
//! DuckDB 2.0 hands back a QueryResult that is read unit by unit, with no
//! (column, row) access. Every reader here wants a handful of values after the
//! fact, so this collects them once. A failure, whenever it surfaced, leaves it
//! failed and empty -- which every caller already treats as a cache miss.
class CacheRows {
public:
	CacheRows(Connection &connection, const std::string &sql) {
		try {
			auto result = connection.Query(sql);
			if (!result || result->HasError()) {
				failed = true;
				return;
			}
			const auto column_count = result->ColumnCount();
			while (auto chunk = result->Fetch()) {
				if (chunk->size() == 0) {
					break;
				}
				for (idx_t row = 0; row < chunk->size(); row++) {
					std::vector<Value> values;
					values.reserve(column_count);
					for (idx_t column = 0; column < column_count; column++) {
						values.push_back(chunk->GetValue(column, row));
					}
					rows.push_back(std::move(values));
				}
			}
			failed = result->HasError();
		} catch (const std::exception &) {
			failed = true;
		}
		if (failed) {
			rows.clear();
		}
	}

	bool HasError() const {
		return failed;
	}
	idx_t RowCount() const {
		return rows.size();
	}
	const Value &GetValue(idx_t column, idx_t row) const {
		return rows.at(row).at(column);
	}

private:
	bool failed = false;
	std::vector<std::vector<Value>> rows;
};

unique_ptr<CacheRows> ReadRows(Connection &connection, const std::string &sql) {
	return make_uniq<CacheRows>(connection, sql);
}

void CheckedQuery(Connection &connection, const std::string &sql) {
	auto result = connection.Query(sql);
	if (!result || result->HasError()) {
		throw std::runtime_error(result ? result->GetError() : "DuckDB returned no cache query result");
	}
}

void SafeRollback(Connection &connection) {
	try {
		if (connection.HasActiveTransaction()) {
			connection.Rollback();
		}
	} catch (const std::exception &) {
	}
}

} // namespace

std::string CachePrincipal(const ofquack::FusionConfig &config) {
	if (config.auth == ofquack::AuthMode::BASIC) {
		return "basic:" + config.username;
	}
	if (config.auth == ofquack::AuthMode::OAUTH) {
		// The client is the identity; another scope may see other objects.
		return "oauth:" + config.oauth.client_id + " " + config.oauth.scope + "@" + config.oauth.token_endpoint;
	}
	const auto token = ofquack::TokenFor(ofquack::HostOf(config.endpoint), config.token);
	return ofquack::TokenPrincipal(token);
}

namespace {

//! Which endpoint and person were found to compare text byte by byte.
struct SortChecks {
	std::mutex lock;
	std::set<std::string> binary;
	bool skip = false;
};

SortChecks &Checks() {
	static SortChecks checks;
	return checks;
}

} // namespace

void SkipSortCheckForTesting(bool skip) {
	auto &checks = Checks();
	std::lock_guard<std::mutex> guard(checks.lock);
	checks.skip = skip;
	checks.binary.clear();
}

void RequireBinarySort(const std::string &key, const std::function<ofquack::ParsedReport(const std::string &)> &run) {
	auto &checks = Checks();
	{
		std::lock_guard<std::mutex> guard(checks.lock);
		if (checks.skip || checks.binary.count(key)) {
			return;
		}
	}
	const auto answer =
	    run("SELECT parameter, value FROM nls_session_parameters WHERE parameter IN ('NLS_SORT', 'NLS_COMP')");
	// Each of the two, once: two rows of one name confirm only that one.
	std::set<std::string> confirmed_names;
	for (const auto &row : answer.rows) {
		const auto parameter = row.find("PARAMETER");
		const auto value = row.find("VALUE");
		if (parameter != row.end() && value != row.end() && value->second == "BINARY") {
			confirmed_names.insert(parameter->second);
			continue;
		}
		if (parameter != row.end()) {
			throw IOException("Oracle Fusion compares text here by %s=%s, under which rows that differ can sort as "
			                  "equal, so pages cut from an order the scan chose could repeat or lose rows.\nGive the "
			                  "statement an ORDER BY of its own, or fetch it in one request with fetch_size := 0.",
			                  parameter->second, value == row.end() ? string("NULL") : value->second);
		}
	}
	// An answer that does not say BINARY for both is no answer: assuming it
	// would page by an order that may tie rows that differ.
	if (confirmed_names.size() != 2) {
		throw IOException("Could not confirm that Oracle Fusion compares text byte by byte (NLS_SORT and NLS_COMP), "
		                  "which paging by an order the scan chose needs.\nGive the statement an ORDER BY of its own, "
		                  "or fetch it in one request with fetch_size := 0.");
	}
	std::lock_guard<std::mutex> guard(checks.lock);
	checks.binary.insert(key);
}

void PinTo(ofquack::RequestContext &request, const std::string &principal) {
	// Only a token can change hands; a password or an OAuth client cannot.
	if (principal.rfind("bearer:", 0) == 0 || principal.rfind("token:", 0) == 0) {
		request.principal = principal;
	}
}

std::string EndpointKey(const ofquack::FusionConfig &config, const std::string &schema, const std::string &principal) {
	const auto part = [](const std::string &value) {
		return std::to_string(value.size()) + ":" + value;
	};
	// The schema decides which objects the dictionary queries can see, so two
	// secrets that differ only there describe different catalogues.
	// So can two reports, over different data sources. Added only when set, which
	// keeps what is cached under the keys of those that do not.
	return part(config.endpoint) + part(config.report_path) + part(principal.empty() ? "bearer:unknown" : principal) + part(schema) +
	       (config.json_report.empty() ? std::string() : part(config.json_report));
}

MetadataCache &MetadataCache::Get() {
	// Deliberately never destroyed. The cache owns a DuckDB instance of its own,
	// and a function-local static is torn down by exit() alongside DuckDB's own
	// statics -- the block allocator's thread-local state among them. Ours ran
	// after those, so BlockAllocator::~BlockAllocator reached into storage that
	// was already gone and the process died on the way out: intermittently,
	// after the results had been printed, and taking the buffered output with it
	// whenever stdout was a pipe. Only the statically linked shell showed it; a
	// loaded extension is finalised in a different order. This is the same
	// reasoning that leaves curl_global_cleanup uncalled.
	//
	// The cost is that the cache database is not closed. DuckDB commits each
	// write and replays its WAL on the next open, so nothing is lost by it.
	static auto *cache = new MetadataCache();
	static std::once_flag opened;
	std::call_once(opened, [&]() { cache->Open(DefaultCachePath()); });
	return *cache;
}

void MetadataCache::ResetForTesting(const std::string &path) {
	auto &cache = Get();
	std::lock_guard<std::mutex> guard(cache.lock);
	cache.connection.reset();
	cache.database.reset();
	cache.table_revisions.clear();
	cache.all_column_revisions.clear();
	cache.column_revisions.clear();
	cache.next_revision = 1;
	cache.Open(path);
}

void MetadataCache::Open(const std::string &requested_path) {
	path = requested_path;

	// Read-write first; a second DuckDB process holding the file is the usual
	// reason this fails, and it is a downgrade rather than an error.
	if (!path.empty()) {
		try {
			DBConfig config;
			database = make_uniq<DuckDB>(path, &config);
			connection = make_uniq<Connection>(*database);
			mode = CacheMode::READ_WRITE;
			EnsureSchema();
			return;
		} catch (const std::exception &) {
			database.reset();
			connection.reset();
		}

		try {
			DBConfig config;
			config.options.access_mode = AccessMode::READ_ONLY;
			database = make_uniq<DuckDB>(path, &config);
			connection = make_uniq<Connection>(*database);
			auto version = ReadRows(*connection, "SELECT VALUE FROM CACHE_META WHERE KEY = 'schema_version'");
			if (!version || version->HasError() || version->RowCount() != 1 ||
			    version->GetValue(0, 0).ToString() != SCHEMA_VERSION) {
				throw std::runtime_error("the read-only metadata cache has an incompatible schema");
			}
			CheckedQuery(*connection, "SELECT 1 FROM CACHED_TABLES LIMIT 0");
			CheckedQuery(*connection, "SELECT 1 FROM CACHED_COLUMNS LIMIT 0");
			CheckedQuery(*connection, "SELECT 1 FROM CACHED_ORDER_KEYS LIMIT 0");
			mode = CacheMode::READ_ONLY;
			return;
		} catch (const std::exception &) {
			database.reset();
			connection.reset();
		}
	}

	// Last resort: a cache that lives as long as the process. Still better than
	// asking Fusion the same question twice in one session.
	try {
		database = make_uniq<DuckDB>(nullptr);
		connection = make_uniq<Connection>(*database);
		mode = CacheMode::MEMORY;
		path.clear();
		EnsureSchema();
	} catch (const std::exception &) {
		database.reset();
		connection.reset();
	}
}

void MetadataCache::EnsureSchema() {
	if (!connection) {
		return;
	}
	CheckedQuery(*connection, CREATE_META);
	auto version = ReadRows(*connection, "SELECT VALUE FROM CACHE_META WHERE KEY = 'schema_version'");
	const bool matches = version && !version->HasError() && version->RowCount() == 1 &&
	                     version->GetValue(0, 0).ToString() == SCHEMA_VERSION;
	if (!matches) {
		// Everything here can be refetched, so a layout change drops rather
		// than migrates.
		connection->BeginTransaction();
		try {
			CheckedQuery(*connection, "DROP TABLE IF EXISTS CACHED_TABLES");
			CheckedQuery(*connection, "DROP TABLE IF EXISTS CACHED_COLUMNS");
			CheckedQuery(*connection, "DROP TABLE IF EXISTS CACHED_ORDER_KEYS");
			CheckedQuery(*connection, "DELETE FROM CACHE_META");
			CheckedQuery(*connection,
			             std::string("INSERT INTO CACHE_META VALUES ('schema_version', '") + SCHEMA_VERSION + "')");
			connection->Commit();
		} catch (const std::exception &) {
			SafeRollback(*connection);
			throw;
		}
	}
	CheckedQuery(*connection, CREATE_TABLES);
	CheckedQuery(*connection, CREATE_COLUMNS);
	CheckedQuery(*connection, CREATE_ORDER_KEYS);
	CheckedQuery(*connection, "CHECKPOINT");
}

CacheMode MetadataCache::Mode() {
	std::lock_guard<std::mutex> guard(lock);
	return mode;
}

std::string MetadataCache::Path() {
	std::lock_guard<std::mutex> guard(lock);
	return path;
}

idx_t MetadataCache::CountTables(const std::string &endpoint_key) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return 0;
	}
	auto result =
	    ReadRows(*connection, "SELECT count(*) FROM CACHED_TABLES WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'");
	if (!result || result->HasError() || result->RowCount() != 1) {
		return 0;
	}
	return result->GetValue(0, 0).GetValue<idx_t>();
}

idx_t MetadataCache::CountColumns(const std::string &endpoint_key) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return 0;
	}
	// The marker rows are bookkeeping, not columns anyone asked about.
	auto result = ReadRows(*connection, "SELECT count(*) FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" +
	                                Escape(endpoint_key) + "' AND COLUMN_NAME <> '" + NO_COLUMNS_MARKER + "'");
	if (!result || result->HasError() || result->RowCount() != 1) {
		return 0;
	}
	return result->GetValue(0, 0).GetValue<idx_t>();
}

idx_t MetadataCache::CountFreshTables(const std::string &endpoint_key, int64_t ttl_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return 0;
	}
	auto result = ReadRows(*connection, "SELECT count(*) FROM CACHED_TABLES WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) +
	                                "'" + FreshnessPredicate(ttl_seconds));
	if (!result || result->HasError() || result->RowCount() != 1) {
		return 0;
	}
	return result->GetValue(0, 0).GetValue<idx_t>();
}

idx_t MetadataCache::CountFreshColumns(const std::string &endpoint_key, int64_t ttl_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return 0;
	}
	auto result =
	    ReadRows(*connection, "SELECT count(*) FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) +
	                      "' AND COLUMN_NAME <> '" + NO_COLUMNS_MARKER + "'" + FreshnessPredicate(ttl_seconds));
	if (!result || result->HasError() || result->RowCount() != 1) {
		return 0;
	}
	return result->GetValue(0, 0).GetValue<idx_t>();
}

idx_t MetadataCache::CountFreshDescribedTables(const std::string &endpoint_key, int64_t ttl_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return 0;
	}
	auto result = ReadRows(*connection, "SELECT count(DISTINCT upper(TABLE_NAME)) FROM CACHED_COLUMNS"
	                                " WHERE ENDPOINT_KEY = '" +
	                                Escape(endpoint_key) + "'" + FreshnessPredicate(ttl_seconds));
	if (!result || result->HasError() || result->RowCount() != 1) {
		return 0;
	}
	return result->GetValue(0, 0).GetValue<idx_t>();
}

uint64_t MetadataCache::TablesRevision(const std::string &endpoint_key) {
	std::lock_guard<std::mutex> guard(lock);
	const auto found = table_revisions.find(endpoint_key);
	return found == table_revisions.end() ? 0 : found->second;
}

uint64_t MetadataCache::Generation() {
	std::lock_guard<std::mutex> guard(lock);
	return next_revision;
}

uint64_t MetadataCache::ColumnsRevision(const std::string &endpoint_key, const std::string &table_name) {
	std::lock_guard<std::mutex> guard(lock);
	uint64_t revision = 0;
	const auto all = all_column_revisions.find(endpoint_key);
	if (all != all_column_revisions.end()) {
		revision = all->second;
	}
	const auto key = endpoint_key + "\n" + StringUtil::Upper(table_name);
	const auto one = column_revisions.find(key);
	if (one != column_revisions.end() && one->second > revision) {
		revision = one->second;
	}
	return revision;
}

int64_t MetadataCache::ExpectedTables(const std::string &endpoint_key) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return -1;
	}
	auto result =
	    ReadRows(*connection, "SELECT VALUE FROM CACHE_META WHERE KEY = 'tables_expected:" + Escape(endpoint_key) + "'");
	if (!result || result->HasError() || result->RowCount() != 1) {
		return -1;
	}
	try {
		return std::stoll(result->GetValue(0, 0).ToString());
	} catch (const std::exception &) {
		return -1;
	}
}

namespace {
constexpr char PK_SEPARATOR = '\n';
}

bool MetadataCache::TryGetOrderKey(const std::string &endpoint_key, const std::string &table_name, int64_t ttl_seconds,
                                   std::vector<std::string> &key_columns) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return false;
	}
	try {
		auto result = ReadRows(*connection, "SELECT KEY_COLUMNS FROM CACHED_ORDER_KEYS WHERE ENDPOINT_KEY = '" +
		                                Escape(endpoint_key) + "' AND upper(TABLE_NAME) = upper('" +
		                                Escape(table_name) + "')" + FreshnessPredicate(ttl_seconds));
		if (!result || result->HasError() || result->RowCount() != 1) {
			return false;
		}
		key_columns.clear();
		const auto joined = result->GetValue(0, 0).ToString();
		size_t at = 0;
		while (at < joined.size()) {
			const auto next = joined.find(PK_SEPARATOR, at);
			key_columns.push_back(joined.substr(at, next == std::string::npos ? std::string::npos : next - at));
			if (next == std::string::npos) {
				break;
			}
			at = next + 1;
		}
		return true;
	} catch (const std::exception &) {
		return false;
	}
}

void MetadataCache::PutOrderKey(const std::string &endpoint_key, const std::string &table_name,
                                const std::vector<std::string> &key_columns) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection || mode == CacheMode::READ_ONLY) {
		return;
	}
	try {
		std::string joined;
		for (const auto &column : key_columns) {
			if (!joined.empty()) {
				joined.push_back(PK_SEPARATOR);
			}
			joined += column;
		}
		connection->BeginTransaction();
		CheckedQuery(*connection, "DELETE FROM CACHED_ORDER_KEYS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) +
		                              "' AND upper(TABLE_NAME) = upper('" + Escape(table_name) + "')");
		CheckedQuery(*connection, "INSERT INTO CACHED_ORDER_KEYS VALUES ('" + Escape(endpoint_key) + "', '" +
		                              Escape(table_name) + "', '" + Escape(joined) + "', " +
		                              std::to_string(NowEpochSeconds()) + ")");
		connection->Commit();
	} catch (const std::exception &) {
		SafeRollback(*connection);
		// Best effort, like every other write here.
	}
}

bool MetadataCache::TryGetTables(const std::string &endpoint_key, int64_t ttl_seconds,
                                 std::vector<ofquack::TableInfo> &tables) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return false;
	}
	try {
		int64_t expected = -1;
		auto expected_result = ReadRows(*connection, "SELECT VALUE FROM CACHE_META WHERE KEY = 'tables_expected:" +
		                                         Escape(endpoint_key) + "'");
		if (expected_result && !expected_result->HasError() && expected_result->RowCount() == 1) {
			try {
				expected = std::stoll(expected_result->GetValue(0, 0).ToString());
			} catch (const std::exception &) {
				expected = -1;
			}
		}
		auto result =
		    ReadRows(*connection, "SELECT TABLE_NAME, TABLE_TYPE, REMARKS, TABLE_ID FROM CACHED_TABLES"
		                      " WHERE ENDPOINT_KEY = '" +
		                      Escape(endpoint_key) + "'" + FreshnessPredicate(ttl_seconds) + " ORDER BY TABLE_NAME");
		if (!result || result->HasError() || result->RowCount() == 0) {
			return false;
		}
		if (expected >= 0 && static_cast<int64_t>(result->RowCount()) < expected) {
			// Fewer than the instance said it has: this list was cut short.
			// Serving it would hide part of the dictionary for a week.
			return false;
		}
		for (idx_t row = 0; row < result->RowCount(); row++) {
			ofquack::TableInfo table;
			table.name = result->GetValue(0, row).ToString();
			table.type = result->GetValue(1, row).ToString();
			table.remarks = result->GetValue(2, row).IsNull() ? "" : result->GetValue(2, row).ToString();
			table.table_id = result->GetValue(3, row).IsNull() ? "" : result->GetValue(3, row).ToString();
			tables.push_back(std::move(table));
		}
		return true;
	} catch (const std::exception &) {
		return false;
	}
}

bool MetadataCache::TryGetColumns(const std::string &endpoint_key, const std::string &table_name, int64_t ttl_seconds,
                                  std::vector<ofquack::ColumnInfo> &columns) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection) {
		return false;
	}
	try {
		auto result = ReadRows(*connection, 
		    "SELECT COLUMN_NAME, TYPE_NAME, PRECISION, SCALE, ORDINAL, NULLABLE, REMARKS FROM CACHED_COLUMNS"
		    " WHERE ENDPOINT_KEY = '" +
		    Escape(endpoint_key) + "' AND upper(TABLE_NAME) = upper('" + Escape(table_name) + "')" +
		    FreshnessPredicate(ttl_seconds) + " ORDER BY ORDINAL");
		if (!result || result->HasError() || result->RowCount() == 0) {
			return false;
		}
		for (idx_t row = 0; row < result->RowCount(); row++) {
			ofquack::ColumnInfo column;
			column.table_name = table_name;
			column.name = result->GetValue(0, row).ToString();
			if (column.name == NO_COLUMNS_MARKER) {
				// A recorded empty answer: cached, and cached as empty.
				continue;
			}
			column.type_name = result->GetValue(1, row).IsNull() ? "" : result->GetValue(1, row).ToString();
			column.precision = result->GetValue(2, row).IsNull() ? 0 : result->GetValue(2, row).GetValue<int64_t>();
			column.scale = result->GetValue(3, row).IsNull() ? 0 : result->GetValue(3, row).GetValue<int64_t>();
			column.ordinal = result->GetValue(4, row).IsNull() ? 0 : result->GetValue(4, row).GetValue<int64_t>();
			column.nullable = result->GetValue(5, row).IsNull() || result->GetValue(5, row).GetValue<bool>();
			column.remarks = result->GetValue(6, row).IsNull() ? "" : result->GetValue(6, row).ToString();
			columns.push_back(std::move(column));
		}
		return true;
	} catch (const std::exception &) {
		return false;
	}
}

std::unordered_set<std::string> MetadataCache::TablesWithColumns(const std::string &endpoint_key, int64_t ttl_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	std::unordered_set<std::string> names;
	if (!connection) {
		return names;
	}
	try {
		// A table recorded as having no columns is not one whose columns are known:
		// creating its entry eagerly would fail the whole listing.
		auto result = ReadRows(*connection, "SELECT DISTINCT upper(TABLE_NAME) FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" +
		                                        Escape(endpoint_key) + "' AND COLUMN_NAME <> '" + NO_COLUMNS_MARKER + "'" +
		                                        FreshnessPredicate(ttl_seconds));
		if (!result || result->HasError()) {
			return names;
		}
		for (idx_t row = 0; row < result->RowCount(); row++) {
			names.insert(result->GetValue(0, row).ToString());
		}
	} catch (const std::exception &) {
		names.clear();
	}
	return names;
}

bool MetadataCache::PutTables(const std::string &endpoint_key, const std::vector<ofquack::TableInfo> &tables,
                              int64_t expected) {
	std::lock_guard<std::mutex> guard(lock);
	// Without the independent count, a BI Publisher response truncated at an
	// arbitrary page is indistinguishable from a complete dictionary. Serve the
	// fetched rows to the current caller, but never make them authoritative for a
	// week by persisting them.
	if (!connection || mode == CacheMode::READ_ONLY || expected < 0) {
		return false;
	}
	try {
		connection->BeginTransaction();
		CheckedQuery(*connection, "DELETE FROM CACHED_TABLES WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'");
		Appender appender(*connection, "CACHED_TABLES");
		const auto now = Value::BIGINT(NowEpochSeconds());
		for (const auto &table : tables) {
			appender.BeginRow();
			appender.Append(Value(endpoint_key));
			appender.Append(Value(table.name));
			appender.Append(Value(table.type));
			appender.Append(Value(table.remarks));
			appender.Append(Value(table.table_id));
			appender.Append(now);
			appender.EndRow();
		}
		appender.Close();
		const auto expected_key = "tables_expected:" + Escape(endpoint_key);
		CheckedQuery(*connection, "DELETE FROM CACHE_META WHERE KEY = '" + expected_key + "'");
		CheckedQuery(*connection,
		             "INSERT INTO CACHE_META VALUES ('" + expected_key + "', '" + std::to_string(expected) + "')");
		connection->Commit();
		table_revisions[endpoint_key] = next_revision++;
		return true;
	} catch (const std::exception &) {
		SafeRollback(*connection);
		// Caching is best effort: failing to write must not fail the query the
		// user actually asked for.
		return false;
	}
}

void MetadataCache::PutColumns(const std::string &endpoint_key, const std::string &table_name,
                               const std::vector<ofquack::ColumnInfo> &columns) {
	PutColumnsBatch(endpoint_key, {{table_name, columns}});
}

bool MetadataCache::PutColumnsBatch(
    const std::string &endpoint_key,
    const std::vector<std::pair<std::string, std::vector<ofquack::ColumnInfo>>> &columns_by_table) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection || mode == CacheMode::READ_ONLY || columns_by_table.empty()) {
		return columns_by_table.empty();
	}
	try {
		connection->BeginTransaction();
		for (const auto &entry : columns_by_table) {
			CheckedQuery(*connection, "DELETE FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) +
			                              "' AND upper(TABLE_NAME) = upper('" + Escape(entry.first) + "')");
		}
		Appender appender(*connection, "CACHED_COLUMNS");
		const auto now = Value::BIGINT(NowEpochSeconds());
		for (const auto &entry : columns_by_table) {
			const auto &table_name = entry.first;
			const auto &columns = entry.second;
			if (columns.empty()) {
				// "This table has no columns we can read" is an answer, and one that
				// cost a request to obtain. Without something written down it is
				// indistinguishable from never having asked, so every connection
				// would ask again -- for exactly the objects Fusion refuses to
				// describe, which are the ones most likely to be looked at twice.
				// The marker is filtered out on the way back.
				appender.BeginRow();
				appender.Append(Value(endpoint_key));
				appender.Append(Value(table_name));
				appender.Append(Value(std::string(NO_COLUMNS_MARKER)));
				appender.Append(Value(std::string()));
				appender.Append(Value::BIGINT(0));
				appender.Append(Value::BIGINT(0));
				appender.Append(Value::BIGINT(-1));
				appender.Append(Value::BOOLEAN(true));
				appender.Append(Value(std::string()));
				appender.Append(now);
				appender.EndRow();
			}
			for (const auto &column : columns) {
				appender.BeginRow();
				appender.Append(Value(endpoint_key));
				appender.Append(Value(table_name));
				appender.Append(Value(column.name));
				appender.Append(Value(column.type_name));
				appender.Append(Value::BIGINT(column.precision));
				appender.Append(Value::BIGINT(column.scale));
				appender.Append(Value::BIGINT(column.ordinal));
				appender.Append(Value::BOOLEAN(column.nullable));
				appender.Append(Value(column.remarks));
				appender.Append(now);
				appender.EndRow();
			}
		}
		appender.Close();
		connection->Commit();
		for (const auto &entry : columns_by_table) {
			column_revisions[endpoint_key + "\n" + StringUtil::Upper(entry.first)] = next_revision++;
		}
		return true;
	} catch (const std::exception &) {
		SafeRollback(*connection);
		return false;
	}
}

std::shared_ptr<std::mutex> MetadataCache::PopulationMutex(const std::string &resource_key) {
	std::lock_guard<std::mutex> guard(population_lock);
	auto &entry = population_mutexes[resource_key];
	if (auto existing = entry.lock()) {
		return existing;
	}

	auto *raw = new std::mutex();
	// An init-capture, so the closure holds a plain std::string. Capturing the
	// const reference by copy would make the member const, and moving the
	// closure would then copy the string -- which can throw where a move must not.
	std::shared_ptr<std::mutex> created(raw, [this, key = resource_key](std::mutex *released) {
		// Declared before the guard, so it is released after it: were it the
		// last owner of a replacement, its deleter would take population_lock,
		// which must not still be held here.
		std::shared_ptr<std::mutex> replacement;
		std::lock_guard<std::mutex> cleanup_guard(population_lock);
		const auto found = population_mutexes.find(key);
		if (found != population_mutexes.end()) {
			replacement = found->second.lock();
			// The last owner can disappear just before another caller takes the
			// map lock and installs a replacement. Do not let the old deleter erase
			// that new mutex; the old object is still alive here, so pointer identity
			// cannot be confused by allocator reuse.
			if (!replacement || replacement.get() == released) {
				population_mutexes.erase(found);
			}
		}
		delete released;
	});
	entry = created;
	return created;
}

void MetadataCache::InvalidateTables(const std::string &endpoint_key) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection || mode == CacheMode::READ_ONLY) {
		return;
	}
	try {
		connection->BeginTransaction();
		CheckedQuery(*connection, "DELETE FROM CACHED_TABLES WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'");
		CheckedQuery(*connection, "DELETE FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'");
		CheckedQuery(*connection, "DELETE FROM CACHED_ORDER_KEYS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'");
		CheckedQuery(*connection, "DELETE FROM CACHE_META WHERE KEY = 'tables_expected:" + Escape(endpoint_key) + "'");
		connection->Commit();
		table_revisions[endpoint_key] = next_revision++;
		all_column_revisions[endpoint_key] = next_revision++;
	} catch (const std::exception &) {
		SafeRollback(*connection);
	}
}

void MetadataCache::InvalidateColumns(const std::string &endpoint_key, const std::string &table_name) {
	std::lock_guard<std::mutex> guard(lock);
	if (!connection || mode == CacheMode::READ_ONLY) {
		return;
	}
	auto sql = "DELETE FROM CACHED_COLUMNS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'";
	if (!table_name.empty()) {
		sql += " AND upper(TABLE_NAME) = upper('" + Escape(table_name) + "')";
	}
	try {
		connection->BeginTransaction();
		CheckedQuery(*connection, sql);
		auto key_sql = "DELETE FROM CACHED_ORDER_KEYS WHERE ENDPOINT_KEY = '" + Escape(endpoint_key) + "'";
		if (!table_name.empty()) {
			key_sql += " AND upper(TABLE_NAME) = upper('" + Escape(table_name) + "')";
		}
		CheckedQuery(*connection, key_sql);
		connection->Commit();
		if (table_name.empty()) {
			all_column_revisions[endpoint_key] = next_revision++;
		} else {
			column_revisions[endpoint_key + "\n" + StringUtil::Upper(table_name)] = next_revision++;
		}
	} catch (const std::exception &) {
		SafeRollback(*connection);
	}
}

} // namespace duckdb

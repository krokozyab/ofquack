#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "ofquack/fusion_filter.hpp"
#include "ofquack/transport.hpp"

#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>

namespace duckdb {

//! The names a generator last offered a listing. DuckDB takes one it was
//! offered and then is not given for an internal error, which invalidates the
//! whole database: a refresh during the listing has to be an ordinary error.
class OfferedNames {
public:
	vector<Identifier> Offer(vector<Identifier> names) {
		std::lock_guard<std::mutex> guard(lock);
		offered = names;
		return names;
	}

	//! What to answer for a name there is no entry for.
	unique_ptr<CatalogEntry> None(const Identifier &name) {
		std::lock_guard<std::mutex> guard(lock);
		if (std::find(offered.begin(), offered.end(), name) != offered.end()) {
			throw CatalogException("Oracle Fusion no longer lists \"%s\": the list was refreshed meanwhile. Run the "
			                       "statement again",
			                       name.GetIdentifierName());
		}
		return nullptr;
	}

private:
	std::mutex lock;
	vector<Identifier> offered;
};

//! What reading a RODS view or a REST resource takes, once it was described.
struct RemoteRead {
	vector<FusionColumn> columns;
	unique_ptr<FunctionData> bind_data;
	TableFunction function;
};
using RemoteBinder = std::function<RemoteRead(ClientContext &, TableCatalogEntry &)>;

//! A table of an attached catalog read through BOSS or REST. Created with a
//! placeholder column, like a lazily listed table: its fields cost requests,
//! and a listing creates an entry for each of thousands of names.
class RemoteEntry : public TableCatalogEntry {
public:
	RemoteEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info, const string &placeholder,
	            ofquack::FusionConfig config, string principal, RemoteBinder binder);

	const ColumnList &GetColumns() const override;
	TableFunction GetScanFunction(ClientContext &context, unique_ptr<FunctionData> &bind_data) override;
	TableStorageInfo GetStorageInfo(ClientContext &context) override;
	virtual_column_map_t GetVirtualColumns() const override;
	vector<column_t> GetRowIdColumns() const override;
	unique_ptr<BaseStatistics> GetStatistics(ClientContext &context, column_t column) override;
	DataTable &GetStorage() override;
	void OnDrop() override;

private:
	std::mutex lock;
	vector<unique_ptr<ColumnList>> column_versions;
	std::atomic<ColumnList *> columns {nullptr};
	ofquack::FusionConfig config;
	string principal;
	RemoteBinder binder;
	std::atomic<bool> unresolved {true};
};

} // namespace duckdb

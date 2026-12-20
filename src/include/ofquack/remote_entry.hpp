#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "ofquack/fusion_filter.hpp"
#include "ofquack/transport.hpp"

#include <atomic>
#include <functional>
#include <mutex>

namespace duckdb {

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

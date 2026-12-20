#include "ofquack/remote_entry.hpp"

#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/storage/table_storage_info.hpp"
#include "ofquack/metadata_cache.hpp"

namespace duckdb {

namespace {

//! Names and types both: a deployment that renamed or retyped a field keeps
//! the count, and the binder would read the new fields by the old ones.
bool SameColumns(const ColumnList &seen, const vector<FusionColumn> &read) {
	if (seen.LogicalColumnCount() != read.size()) {
		return false;
	}
	idx_t index = 0;
	for (const auto &column : seen.Logical()) {
		if (!StringUtil::CIEquals(column.Name().GetIdentifierName(), read[index].name) ||
		    column.Type() != read[index].type) {
			return false;
		}
		index++;
	}
	return true;
}

CreateTableInfo &WithPlaceholder(CreateTableInfo &info, const string &placeholder) {
	info.columns.AddColumn(ColumnDefinition(Identifier(placeholder), LogicalType::VARCHAR));
	info.on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
	return info;
}

} // namespace

RemoteEntry::RemoteEntry(Catalog &catalog, SchemaCatalogEntry &schema, CreateTableInfo &info, const string &placeholder,
                         ofquack::FusionConfig config_p, string principal_p, RemoteBinder binder_p)
    : TableCatalogEntry(catalog, schema, WithPlaceholder(info, placeholder)), config(std::move(config_p)),
      principal(std::move(principal_p)), binder(std::move(binder_p)) {
	column_versions.push_back(make_uniq<ColumnList>(std::move(info.columns)));
	columns = column_versions.back().get();
}

const ColumnList &RemoteEntry::GetColumns() const {
	return *columns.load();
}

TableFunction RemoteEntry::GetScanFunction(ClientContext &context, unique_ptr<FunctionData> &bind_data) {
	// The catalog is the person's who attached it, as its main schema is.
	// Not being signed in any more is left for the read to report.
	const auto current = CachePrincipal(config);
	if (!principal.empty() && !current.empty() && current != principal) {
		throw BinderException("Another user has signed in to Oracle Fusion since this catalog was attached. "
		                      "DETACH it and ATTACH it again");
	}
	auto read = binder(context, *this);
	{
		std::lock_guard<std::mutex> guard(lock);
		if (unresolved) {
			auto list = make_uniq<ColumnList>();
			for (const auto &column : read.columns) {
				list->AddColumn(ColumnDefinition(Identifier(column.name), column.type));
			}
			// The placeholder stays alive: a listing may be reading it now.
			column_versions.push_back(std::move(list));
			columns = column_versions.back().get();
			unresolved = false;
		} else if (!SameColumns(*columns.load(), read.columns)) {
			// The binder maps column ids by the list it saw first.
			throw BinderException("%s changed since it was first read; DETACH and ATTACH again", name);
		}
	}
	bind_data = std::move(read.bind_data);
	return read.function;
}

TableStorageInfo RemoteEntry::GetStorageInfo(ClientContext &) {
	return {};
}

virtual_column_map_t RemoteEntry::GetVirtualColumns() const {
	return {};
}

vector<column_t> RemoteEntry::GetRowIdColumns() const {
	return {};
}

unique_ptr<BaseStatistics> RemoteEntry::GetStatistics(ClientContext &, column_t) {
	return nullptr;
}

DataTable &RemoteEntry::GetStorage() {
	throw NotImplementedException("\"%s\" is read from Oracle Fusion and has no local storage", name);
}

void RemoteEntry::OnDrop() {
	throw NotImplementedException("\"%s\" cannot be dropped: ofquack is read-only", name);
}

} // namespace duckdb

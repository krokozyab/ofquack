#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "duckdb/planner/table_filter_set.hpp"
#include "ofquack/fusion_connection.hpp"

namespace duckdb {

class ExtensionLoader;

//! One group key or aggregate the optimizer asks a scan to have computed.
struct PushedItem {
	//! The aggregate's name; empty for a group key.
	string function;
	//! The scan's column it is of; none for count_star.
	column_t column = DConstants::INVALID_INDEX;
	//! What the query casts that column to first, or INVALID.
	LogicalType cast = LogicalType::INVALID;
	//! What it returns.
	LogicalType type;
};

//! oracle_fusion_rods(view): a RODS view read through BOSS (see rods.hpp).
void RegisterFusionRodsFunction(ExtensionLoader &loader);

//! Forgets the RODS metadata of a person's environment: the cached view list,
//! the deployment found and the views described.
void ForgetRodsMetadata(const ofquack::FusionConfig &config, const string &principal);

//! The one active default BOSS deployment of the secret's environment (an id),
//! or an exception saying why there is none.
string RodsDeploymentOf(ClientContext &context, const ofquack::FusionConfig &config, const string &principal);

//! The bind data of a read whose rows are `items` (group keys first) as BOSS
//! computes them over what a RODS scan would read; null when it is no RODS
//! scan, or BOSS would not compute them exactly as DuckDB does.
unique_ptr<FunctionData> PushRodsAggregate(const FunctionData &bind_data, const vector<column_t> &column_ids,
                                           optional_ptr<TableFilterSet> filters, const vector<PushedItem> &items);

//! Works out the first BOSS request of a RODS scan for EXPLAIN and keeps it in
//! its bind data; false when the bind data is no RODS scan's.
bool ExplainRodsScan(FunctionData &bind_data, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters);

//! The entries of an attached catalog's rods schema: the deployment's RODS
//! views as oracle_fusion_rods_views() cached them, read through BOSS.
unique_ptr<DefaultGenerator> MakeRodsViewGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                                    const ofquack::FusionConfig &config,
                                                    const FusionScanOptions &options, const string &principal);

} // namespace duckdb

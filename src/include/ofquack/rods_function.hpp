#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "duckdb/planner/table_filter_set.hpp"
#include "ofquack/fusion_connection.hpp"

namespace duckdb {

class ExtensionLoader;

//! oracle_fusion_rods(view): a RODS view read through BOSS (see rods.hpp).
void RegisterFusionRodsFunction(ExtensionLoader &loader);

//! Forgets the RODS metadata of a person's environment: the cached view list,
//! the deployment found and the views described.
void ForgetRodsMetadata(const ofquack::FusionConfig &config, const string &principal);

//! The one active default BOSS deployment of the secret's environment (an id),
//! or an exception saying why there is none.
string RodsDeploymentOf(ClientContext &context, const ofquack::FusionConfig &config, const string &principal);

//! Works out the first BOSS request of a RODS scan for EXPLAIN and keeps it in
//! its bind data; false when the bind data is no RODS scan's.
bool ExplainRodsScan(FunctionData &bind_data, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters);

//! The entries of an attached catalog's rods schema: the deployment's RODS
//! views as oracle_fusion_rods_views() cached them, read through BOSS.
unique_ptr<DefaultGenerator> MakeRodsViewGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                                    const ofquack::FusionConfig &config,
                                                    const FusionScanOptions &options, const string &principal);

} // namespace duckdb

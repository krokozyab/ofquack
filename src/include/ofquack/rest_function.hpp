#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "duckdb/planner/table_filter_set.hpp"
#include "ofquack/fusion_connection.hpp"
#include "ofquack/rest.hpp"

namespace duckdb {

class ExtensionLoader;

//! oracle_fusion_rest(resource), oracle_fusion_rest_resources() and
//! oracle_fusion_rest_describe(resource): Fusion's REST resources (see rest.hpp).
void RegisterFusionRestFunctions(ExtensionLoader &loader);

//! Forgets the REST metadata of a person's environment: the cached resource
//! lists and the resources described.
void ForgetRestMetadata(const ofquack::FusionConfig &config, const string &principal);

//! Works out the first request of a REST scan for EXPLAIN and keeps it in its
//! bind data; false when the bind data is no REST scan's.
bool ExplainRestScan(FunctionData &bind_data, const vector<column_t> &column_ids, optional_ptr<TableFilterSet> filters);

//! The entries of an attached catalog's REST schema: the family's resources as
//! their list was cached, and the children of those described so far.
unique_ptr<DefaultGenerator> MakeRestGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                               const ofquack::RestFamily &family, const ofquack::FusionConfig &config,
                                               const FusionScanOptions &options, const string &principal);

} // namespace duckdb

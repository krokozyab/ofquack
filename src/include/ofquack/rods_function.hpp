#pragma once

#include "duckdb.hpp"
#include "duckdb/catalog/default/default_generator.hpp"
#include "ofquack/fusion_connection.hpp"

namespace duckdb {

class ExtensionLoader;

//! oracle_fusion_rods(view): a RODS view read through BOSS (see rods.hpp).
void RegisterFusionRodsFunction(ExtensionLoader &loader);

//! The entries of an attached catalog's rods schema: the deployment's RODS
//! views as oracle_fusion_rods_views() cached them, read through BOSS.
unique_ptr<DefaultGenerator> MakeRodsViewGenerator(Catalog &catalog, SchemaCatalogEntry &schema,
                                                    const ofquack::FusionConfig &config,
                                                    const FusionScanOptions &options, const string &principal);

} // namespace duckdb

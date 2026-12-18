#pragma once

#include "duckdb.hpp"

namespace duckdb {

class ExtensionLoader;

//! oracle_fusion_rods(view): a RODS view read through BOSS (see rods.hpp).
void RegisterFusionRodsFunction(ExtensionLoader &loader);

} // namespace duckdb

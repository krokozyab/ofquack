#pragma once

#include "duckdb.hpp"

namespace duckdb {

class ExtensionLoader;

//! fusion_scanner_check_setup(): each step of reaching Fusion, its outcome and
//! what to do about a failure -- what a person otherwise works out by mail.
void RegisterCheckSetupFunction(ExtensionLoader &loader);

} // namespace duckdb

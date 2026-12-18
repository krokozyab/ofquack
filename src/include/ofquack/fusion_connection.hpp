#pragma once

#include "duckdb.hpp"
#include "ofquack/browser_auth.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/metadata_queries.hpp"
#include "ofquack/oracle_type_map.hpp"
#include "ofquack/transport.hpp"

namespace duckdb {

//! What a scan does with a value that does not fit the column's type.
//!
//! Types come from a sample of the first page, or from a dictionary that can
//! disagree with the data, so a later row can always turn out not to fit.
enum class CastErrorMode {
	//! The value becomes NULL. One odd row in a million should not cost the
	//! user the other 999,999, so this is the default -- but it is a silent
	//! loss, which is why the other mode exists.
	NULLIFY,
	//! The query fails, naming the value that did not fit. Not ERROR: that is a
	//! macro in wingdi.h, and scripts/check_windows_view.py exists to catch it.
	FAIL
};

//! Settings a scan needs beyond the connection itself.
struct FusionScanOptions {
	//! Filled in from the secret when browser sign-in is configured.
	ofquack::BrowserAuthSettings sso;
	//! Rows per request. 0 disables paging: one request, whatever comes back.
	idx_t fetch_size = 500;
	//! The owner the dictionary queries filter on. Part of the metadata cache
	//! key, so two secrets that differ only here do not share cached rows.
	std::string schema = ofquack::metadata::DICTIONARY_SCHEMA;
	bool secured_views = false;
	//! Skips type inference and returns every column as VARCHAR, for when a
	//! guess from the first page would be wrong for the rest of the data.
	bool all_varchar = false;
	CastErrorMode on_cast_error = CastErrorMode::NULLIFY;
	//! What an unconstrained Oracle NUMBER becomes. Only reaches types that come
	//! from the dictionary; oracle_fusion_query has no dictionary and infers from
	//! the data, where a value below one is evidence of a scale on its own.
	ofquack::NumberMode number_mode = ofquack::NumberMode::DOUBLE;
	//! Adds an ORDER BY over every column before paging, so that the pages of one
	//! result partition it rather than sampling it. Off only when Oracle refuses
	//! the ordering -- see fusion_scanner_stable_paging.
	bool stable_paging = true;
};

//! Resolves the connection from a secret plus any overriding named parameters.
//!
//! Secret lookup, in order:
//!   1. `secret := 'name'`        -- looked up by name;
//!   2. `endpoint := 'https://…'` -- looked up by scope, longest prefix wins;
//!   3. neither                   -- the only oracle_fusion secret, if there is
//!                                   exactly one.
//! Named parameters override whatever the secret carries.
ofquack::FusionConfig ResolveFusionConfig(ClientContext &context, const named_argument_map_t &named_parameters,
                                          FusionScanOptions &options);

//! Raised for a value that does not fit its column under
//! `on_cast_error := 'error'`. Shared by both scans, so the attached catalog and
//! the query function report the same thing the same way.
[[noreturn]] void ThrowConversionError(const string &source, const string &column_name, const LogicalType &type,
                                       const string &value, const string &reason);

//! extra_info that carries one of the codes in ofquack/error_codes.hpp.
unordered_map<string, string> WithErrorCode(const char *code);

//! Rethrows what the transport threw as the DuckDB exception for its kind, with
//! its code: cancellation as an interrupt, refused or missing credentials as
//! invalid input, the rest as I/O. Every scan and function translates through
//! here, so one failure reads -- and is coded -- the same wherever it surfaced.
//!
//! `sql`, when given, is appended to a failure of that statement. Not to a
//! sign-in failure or an open breaker, which are about the connection.
[[noreturn]] void ThrowFusionError(const ofquack::FusionError &error, const string &sql = string());

//! Fails when a bearer configuration has no token yet, naming the sign-in
//! function. Call from anything that is about to send a request; the SSO
//! functions deliberately do not.
void RequireUsableCredentials(const ofquack::FusionConfig &config);

//! Declares one optional named parameter on a table function.
//!
//! DuckDB 2.0 has no `named_parameters` map on a function: an optional named
//! argument is an option of a typed `**options` parameter, as read_csv declares
//! its own. The bind still finds it in `input.named_parameters`.
void AddNamedParameter(TableFunction &function, const std::string &name, LogicalType type);

//! Whether some function of this extension takes the named parameter.
bool IsFusionOption(const std::string &name);

//! Registers `secret`, `endpoint`, `report_path`, `fetch_size` and friends on a
//! table function, so every entry point accepts the same spelling.
void AddFusionNamedParameters(TableFunction &function);

} // namespace duckdb

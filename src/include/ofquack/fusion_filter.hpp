#pragma once

#include "duckdb.hpp"
#include "duckdb/planner/table_filter.hpp"

namespace duckdb {

//! One column as the catalog knows it.
struct FusionColumn {
	string name;
	LogicalType type;
	//! The Oracle type as the dictionary spells it, empty when it was inferred.
	//! Used to keep the large object types out of a paging ORDER BY.
	string oracle_type_name;
	//! False when the type was guessed from data rather than read from Fusion's
	//! dictionary. Filters are never pushed on such a column: the comparison
	//! Oracle would perform and the one DuckDB would perform need not agree.
	bool type_from_dictionary = false;
	//! The type is this extension's choice for a NUMBER declared without
	//! precision, and can round: such a column groups and sums apart from Oracle.
	bool lossy = false;
};

//! Whether Oracle compares this column's text as DuckDB does, byte by byte with
//! no padding: VARCHAR2 and NVARCHAR2, however the dictionary spells them.
bool IsVarchar2(const string &oracle_type_name);

//! The filters DuckDB handed a scan, split between Oracle and the scan.
struct FusionFilterSplit {
	//! What Oracle is sent, written exactly; empty for nothing.
	string where;
	//! Everything else, over the scan's output chunk, for the scan to apply to
	//! the rows that come back; null for nothing.
	unique_ptr<Expression> local;
	//! Whether `where` compares text, which is exact only when Oracle compares
	//! byte by byte.
	bool compares_text = false;
};

//! Once DuckDB gives a filter to a scan it removes it from the plan, so every
//! part of it must be applied exactly, by one side or the other. What can be
//! written as Oracle SQL with certainty goes into `where`; the rest is left in
//! `local` rather than approximated. A refusal costs speed, never rows.
//!
//! `scanned_columns` maps a filter's key to a column: the keys of
//! TableFilterSet are indexes into the projection, not column ids.
//!
//! `translate`, when given, writes a one-column predicate for another
//! dialect instead (false: it cannot), and `where` joins its pieces with AND.
using FusionFilterTranslator = std::function<bool(const Expression &, const FusionColumn &, string &)>;
FusionFilterSplit SplitFusionFilters(const TableFilterSet &filters, const vector<FusionColumn> &columns,
                                     const vector<column_t> &scanned_columns,
                                     const FusionFilterTranslator &translate = nullptr);

//! The keys a join's build side left in a run-time prefix-range filter, as
//! ascending disjoint ranges: exactly, or a superset when there are many. False
//! for any other expression. Only a hint's answer: the join still decides.
bool KeyIntervals(const Expression &expression, vector<std::pair<int64_t, int64_t>> &intervals);

//! Keeps the rows of the chunk the filter holds for; false when none is left.
bool ApplyLocalFilter(ClientContext &context, const Expression &filter, DataChunk &output);

} // namespace duckdb

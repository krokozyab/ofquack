#include "ofquack/oracle_type_map.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>

namespace ofquack {

namespace {

std::string UpperTrimmed(const std::string &text) {
	const auto first = text.find_first_not_of(" \t\r\n");
	if (first == std::string::npos) {
		return {};
	}
	const auto last = text.find_last_not_of(" \t\r\n");
	std::string result = text.substr(first, last - first + 1);
	for (auto &c : result) {
		c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	}
	return result;
}

bool StartsWith(const std::string &text, const char *prefix) {
	const std::string needle = prefix;
	return text.size() >= needle.size() && text.compare(0, needle.size(), needle) == 0;
}

} // namespace

DictionaryColumnType MapOracleType(const std::string &type_name, int64_t precision, int64_t scale,
                                   NumberMode number_mode) {
	const auto type = UpperTrimmed(type_name);
	if (type.empty()) {
		return {};
	}

	if (StartsWith(type, "VARCHAR") || StartsWith(type, "NVARCHAR") || type == "CHAR" || type == "NCHAR" ||
	    type == "CLOB" || type == "NCLOB" || type == "LONG" || type == "C" || type == "V") {
		return {true, InferredType::VARCHAR, 0};
	}

	if (type == "BINARY_DOUBLE" || type == "BINARY_FLOAT") {
		// Binary floating point already: a double holds it, and DECIMAL would
		// lose its range. TEXT still means text.
		return number_mode == NumberMode::TEXT ? DictionaryColumnType {true, InferredType::VARCHAR, 0, false}
		                                       : DictionaryColumnType {true, InferredType::DOUBLE, 0, true};
	}
	// FLOAT(p) gives p in bits, not digits, and a fraction at any p; a scale
	// beyond what DECIMAL holds, or a negative one, is no DECIMAL(38, s) either.
	const bool undeclared = type == "FLOAT" || scale < 0 || scale > 38 || precision > 38;
	if (type == "NUMBER" || type == "FLOAT" || type == "INTEGER" || type == "N") {
		if (undeclared) {
			precision = 0;
			scale = 0;
		}
		if (scale == 0 && precision >= 1 && precision <= 9) {
			return {true, InferredType::INTEGER, 0};
		}
		if (scale == 0 && precision >= 10 && precision <= 18) {
			return {true, InferredType::BIGINT, 0};
		}
		// Nothing declared at all: a bare NUMBER, or one of the genuinely binary
		// floating types, which carry no precision either. DECIMAL needs a scale
		// and the only one available here is zero, so `.84` -- how Oracle writes
		// a value below one -- was read as 1. GL_JE_LINES.ENTERED_DR is declared
		// this way, and so is every amount column beside it.
		//
		// There is no lossless choice, only a choice of loss, so the caller gets
		// to make it. What each mode gives up is on NumberMode.
		if (precision <= 0 && scale <= 0) {
			switch (number_mode) {
			case NumberMode::TEXT:
				return {true, InferredType::VARCHAR, 0, false};
			case NumberMode::DECIMAL:
				return {true, InferredType::DECIMAL, UNCONSTRAINED_DECIMAL_SCALE, true};
			default:
				return {true, InferredType::DOUBLE, 0, true};
			}
		}
		// A declared scale is exact, and DECIMAL keeps it that way.
		const auto effective_scale = static_cast<uint8_t>(std::min<int64_t>(std::max<int64_t>(scale, 0), 38));
		return {true, InferredType::DECIMAL, effective_scale};
	}

	// Oracle's DATE carries a time of day, so TIMESTAMP is the honest mapping;
	// DATE would silently truncate it.
	if (type.find("TIME ZONE") != std::string::npos) {
		// An offset or a zone a naive TIMESTAMP would drop, and comparisons and
		// groups that would differ from Oracle's: left to inference.
		return {};
	}
	if (StartsWith(type, "TIMESTAMP(")) {
		// Finer than a microsecond is finer than DuckDB's TIMESTAMP.
		const auto digits = std::atoi(type.c_str() + 10);
		if (digits > 6) {
			return {};
		}
	}
	if (type == "DATE" || type == "D" || type == "T" || StartsWith(type, "TIMESTAMP")) {
		return {true, InferredType::TIMESTAMP, 0};
	}

	// RAW, BLOB, intervals, object types: not recognised, so the caller falls
	// back to inference rather than guessing wrong.
	return {};
}

bool IsNumberOracleType(const std::string &type_name) {
	std::string type = type_name;
	std::transform(type.begin(), type.end(), type.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
	return type == "NUMBER" || type == "FLOAT" || type == "INTEGER" || type == "N";
}

bool IsSortableOracleType(const std::string &type_name) {
	auto upper = type_name;
	for (auto &c : upper) {
		c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
	}
	// Matched as prefixes: the dictionary spells them plain, but a synonym or a
	// vendor type can arrive as CLOB(4000) or NCLOB CHARACTER SET ...
	static const char *const UNSORTABLE[] = {"CLOB", "NCLOB", "BLOB", "BFILE", "LONG",
	                                         "RAW",  "XMLTYPE", "ANYDATA", "SDO_"};
	for (const auto *name : UNSORTABLE) {
		if (upper.compare(0, std::string(name).size(), name) == 0) {
			return false;
		}
	}
	// An unknown type is treated as sortable: the alternative is dropping
	// columns from the order for no reason, which weakens it for every type the
	// map has not learned yet.
	return true;
}

} // namespace ofquack

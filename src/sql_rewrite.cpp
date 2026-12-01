#include "ofquack/sql_rewrite.hpp"

#include "ofquack/sql_text.hpp"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace ofquack {

namespace {

//! Whether ROWNUM here numbers the rows of one ordered subquery: the FROM is
//! that subquery and nothing else. An ORDER BY anywhere else orders other rows.
bool NumbersOrderedRows(const std::string &query) {
	const auto text = TopLevelText(query);
	for (const auto *keyword : {"UNION", "INTERSECT", "MINUS", "EXCEPT"}) {
		if (FindKeyword(text, keyword) != std::string::npos) {
			return false;
		}
	}
	const auto from = FindKeyword(text, "FROM");
	const auto open = from == std::string::npos ? from : text.find_first_not_of(" \t\r\n", from + 4);
	if (open == std::string::npos || text[open] != '(') {
		return false;
	}
	const auto close = text.find(')', open);
	if (close == std::string::npos) {
		return false;
	}
	// At most an alias may follow before the WHERE.
	const auto where = FindKeyword(text, "WHERE", close);
	auto alias = text.substr(close + 1, where == std::string::npos ? where : where - close - 1);
	alias.erase(0, std::min(alias.find_first_not_of(" \t\r\n"), alias.size()));
	alias.erase(alias.find_last_not_of(" \t\r\n") + 1);
	if (alias.find_first_of(" \t\r\n,(") != std::string::npos) {
		return false;
	}
	const auto source = query.substr(open + 1, close - open - 1);
	return IsSelectStatement(source) && HasOrderBy(source);
}

//! Each page executes the statement again, so a limit in a subquery picks the
//! same rows every time only when the rows it cuts are ordered.
bool NestedLimitsAreOrdered(const std::string &sql) {
	for (const auto &group : ParenthesizedGroups(sql)) {
		const auto text = TopLevelText(group);
		if ((FindKeyword(text, "OFFSET") != std::string::npos || FindKeyword(text, "FETCH") != std::string::npos) &&
		    !HasOrderBy(group)) {
			return false;
		}
		if (FindKeyword(text, "ROWNUM") != std::string::npos && !NumbersOrderedRows(group)) {
			return false;
		}
		if (!NestedLimitsAreOrdered(group)) {
			return false;
		}
	}
	return true;
}

} // namespace

PaginationVerdict ClassifyForPagination(const std::string &normalized_sql, uint64_t fetch_size) {
	if (fetch_size == 0) {
		return PaginationVerdict::DISABLED;
	}
	if (!IsSelectStatement(normalized_sql)) {
		return PaginationVerdict::NOT_A_SELECT;
	}
	// Keyword search, not substring search: SELECT 'OFFSET' FROM t is pageable.
	const auto text = TopLevelText(normalized_sql);
	if (FindKeyword(text, "OFFSET") != std::string::npos || FindKeyword(text, "FETCH") != std::string::npos) {
		return PaginationVerdict::ALREADY_LIMITED;
	}
	if (FindKeyword(text, "ROWNUM") != std::string::npos) {
		return PaginationVerdict::USES_ROWNUM;
	}
	if (!NestedLimitsAreOrdered(normalized_sql)) {
		return PaginationVerdict::ALREADY_LIMITED;
	}
	return PaginationVerdict::YES;
}

namespace {

//! Drops a trailing semicolon, which is legal in a client but not inside the
//! report's bind variable, where it would land in the middle of the rewrite.
std::string Trimmed(const std::string &sql) {
	auto statement = sql;
	while (!statement.empty() && (statement.back() == ';' || statement.back() == ' ')) {
		statement.pop_back();
	}
	return statement;
}

} // namespace

std::string ApplyPagination(const std::string &normalized_sql, uint64_t offset, uint64_t fetch_size) {
	return Trimmed(normalized_sql) + " OFFSET " + std::to_string(offset) + " ROWS FETCH NEXT " +
	       std::to_string(fetch_size) + " ROWS ONLY";
}

bool HasOrderBy(const std::string &normalized_sql) {
	// An ORDER BY of a subquery or an OVER() orders nothing the caller sees.
	const auto text = TopLevelText(normalized_sql);
	// ORDER only introduces the clause when BY comes straight after it. On its
	// own it is a column name in plenty of places, and BY on its own belongs to
	// GROUP BY and PARTITION BY at least as often.
	for (size_t at = 0;;) {
		const auto order = FindKeyword(text, "ORDER", at);
		if (order == std::string::npos) {
			return false;
		}
		const auto after = order + 5;
		const auto by = FindKeyword(text, "BY", after);
		if (by != std::string::npos && text.find_first_not_of(" \t\r\n", after) == by) {
			return true;
		}
		at = after;
	}
}

std::string AppendOrderByPositions(const std::string &sql, const std::vector<uint64_t> &positions) {
	if (positions.empty()) {
		return Trimmed(sql);
	}
	std::string clause = " ORDER BY ";
	for (size_t i = 0; i < positions.size(); i++) {
		if (i > 0) {
			clause += ", ";
		}
		clause += std::to_string(positions[i]);
	}
	return Trimmed(sql) + clause;
}

std::string WrapWithOrderBy(const std::string &normalized_sql, size_t column_count) {
	std::vector<uint64_t> positions;
	positions.reserve(column_count);
	for (size_t i = 1; i <= column_count; i++) {
		positions.push_back(static_cast<uint64_t>(i));
	}
	// Wrapped rather than edited: the caller wrote this statement, and appending
	// to it would attach the ORDER BY to whichever query happens to come last in
	// a UNION rather than to the result as a whole.
	return AppendOrderByPositions("SELECT * FROM (" + Trimmed(normalized_sql) + ")", positions);
}

std::string WrapWithOrderByPositions(const std::string &normalized_sql, const std::vector<uint64_t> &positions) {
	return AppendOrderByPositions("SELECT * FROM (" + Trimmed(normalized_sql) + ")", positions);
}

std::string OrderProbe(const std::string &normalized_sql, const std::vector<uint64_t> &positions) {
	return AppendOrderByPositions("SELECT * FROM (SELECT * FROM (" + Trimmed(normalized_sql) + ") WHERE ROWNUM <= 1)",
	                              positions);
}

namespace {

bool LooksNumeric(const std::string &text) {
	if (text.empty()) {
		return false;
	}
	size_t i = text[0] == '-' ? 1 : 0;
	bool digits = false;
	bool dot = false;
	for (; i < text.size(); i++) {
		const char c = text[i];
		if (c >= '0' && c <= '9') {
			digits = true;
		} else if (c == '.' && !dot) {
			dot = true;
		} else {
			return false;
		}
	}
	return digits;
}

std::string Quoted(const std::string &text) {
	std::string out = "'";
	for (const char c : text) {
		if (c == '\'') {
			out.push_back('\'');
		}
		out.push_back(c);
	}
	out.push_back('\'');
	return out;
}

//! dbms_xmlgen writes a DATE or TIMESTAMP as ISO 8601 with a T; Oracle's
//! format model wants the T out of the way.
std::string IsoWithSpace(const std::string &text) {
	auto out = text;
	if (out.size() > 10 && out[10] == 'T') {
		out[10] = ' ';
	}
	return out;
}

} // namespace

std::string KeyLiteral(KeyKind kind, const std::string &text) {
	switch (kind) {
	case KeyKind::NUMBER:
		return LooksNumeric(text) ? text : std::string();
	case KeyKind::TEXT:
		// Oracle stores the empty string as NULL, and nothing sorts after NULL.
		return text.empty() ? std::string() : Quoted(text);
	case KeyKind::DATE:
		if (text.size() == 10) {
			return "TO_DATE(" + Quoted(text) + ", 'YYYY-MM-DD')";
		}
		if (text.size() >= 19) {
			return "TO_DATE(" + Quoted(IsoWithSpace(text).substr(0, 19)) + ", 'YYYY-MM-DD HH24:MI:SS')";
		}
		return {};
	case KeyKind::TIMESTAMP:
		if (text.size() == 10) {
			return "TO_TIMESTAMP(" + Quoted(text) + ", 'YYYY-MM-DD')";
		}
		if (text.size() >= 19) {
			const auto spaced = IsoWithSpace(text);
			const bool fraction = spaced.find('.', 19) != std::string::npos;
			// An offset is a zone this literal cannot carry, and RAW, which writes
			// one, cuts the fraction: seeking past either would repeat rows.
			if (spaced.find_first_not_of("0123456789", fraction ? 20 : 19) != std::string::npos) {
				return {};
			}
			return "TO_TIMESTAMP(" + Quoted(spaced) +
			       (fraction ? ", 'YYYY-MM-DD HH24:MI:SS.FF')" : ", 'YYYY-MM-DD HH24:MI:SS')");
		}
		return {};
	case KeyKind::ROWID:
		return text.empty() ? std::string() : "CHARTOROWID(" + Quoted(text) + ")";
	}
	return {};
}

std::string SeekPredicate(const std::vector<std::string> &expressions, const std::vector<std::string> &literals) {
	std::string predicate = "(";
	for (size_t i = 0; i < expressions.size() && i < literals.size(); i++) {
		if (i > 0) {
			predicate += " OR (";
		}
		for (size_t k = 0; k < i; k++) {
			predicate += expressions[k] + " = " + literals[k] + " AND ";
		}
		predicate += expressions[i] + " > " + literals[i];
		if (i > 0) {
			predicate += ")";
		}
	}
	return predicate + ")";
}

} // namespace ofquack

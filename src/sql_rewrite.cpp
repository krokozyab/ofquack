#include "ofquack/sql_rewrite.hpp"

#include "ofquack/sql_text.hpp"

#include <cctype>
#include <cstring>
#include <cstdint>
#include <vector>

namespace ofquack {

namespace {

bool WordIs(const SqlToken &token, const char *word) {
	if (token.kind != SqlToken::Kind::WORD || token.text.size() != std::strlen(word)) {
		return false;
	}
	for (size_t i = 0; i < token.text.size(); i++) {
		if (std::toupper(static_cast<unsigned char>(token.text[i])) != word[i]) {
			return false;
		}
	}
	return true;
}

//! OFFSET n ROW(S) or FETCH FIRST|NEXT, anywhere: not a column that happens to
//! be called offset (t.offset, or offset as an alias).
bool HasRowLimitingClause(const std::string &sql) {
	const auto tokens = Tokenize(sql);
	for (size_t i = 0; i < tokens.size(); i++) {
		const bool qualified = i > 0 && tokens[i - 1].text == ".";
		if (qualified) {
			continue;
		}
		if (WordIs(tokens[i], "FETCH") && i + 1 < tokens.size() &&
		    (WordIs(tokens[i + 1], "FIRST") || WordIs(tokens[i + 1], "NEXT"))) {
			return true;
		}
		// A column called offset compared or combined (offset = rows) is an operand.
		const auto operand = [&](size_t at) {
			if (at >= tokens.size()) {
				return false;
			}
			const auto &text = tokens[at].text;
			return (!text.empty() && std::string("=<>!^~").find(text[0]) != std::string::npos) ||
			       WordIs(tokens[at], "IS") || WordIs(tokens[at], "IN") || WordIs(tokens[at], "LIKE") ||
			       WordIs(tokens[at], "BETWEEN") || WordIs(tokens[at], "AND") || WordIs(tokens[at], "OR") ||
			       WordIs(tokens[at], "NOT");
		};
		if (WordIs(tokens[i], "OFFSET") && !operand(i + 1)) {
			// The count can be an expression, parentheses and all; ROW or ROWS at
			// its own level ends it, unless it is an alias (AS rows).
			int depth = 0;
			for (size_t j = i + 1; j < tokens.size(); j++) {
				if (tokens[j].text == "(") {
					depth++;
				} else if (tokens[j].text == ")") {
					if (--depth < 0) {
						break;
					}
				} else if (depth == 0 && (WordIs(tokens[j], "ROW") || WordIs(tokens[j], "ROWS"))) {
					// The clause ends the query or comes before FETCH; a column called
					// offset goes on (ROWS BETWEEN of a window, an alias rows FROM).
					const bool last = j + 1 >= tokens.size() || tokens[j + 1].text == ")" || tokens[j + 1].text == ";";
					if (last || WordIs(tokens[j + 1], "FETCH") || WordIs(tokens[j + 1], "FOR") ||
					    WordIs(tokens[j + 1], "UNION") || WordIs(tokens[j + 1], "INTERSECT") ||
					    WordIs(tokens[j + 1], "MINUS") || WordIs(tokens[j + 1], "EXCEPT")) {
						return true;
					}
					break;
				} else if (depth == 0 && (WordIs(tokens[j], "FROM") || WordIs(tokens[j], "WHERE") ||
				                          WordIs(tokens[j], "AS") || tokens[j].text == ",")) {
					break;
				}
			}
		}
	}
	return false;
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
	// In a subquery too: each page executes the statement again, and nothing
	// here can tell whether such a limit would pick the same rows every time.
	if (HasRowLimitingClause(normalized_sql)) {
		return PaginationVerdict::ALREADY_LIMITED;
	}
	if (FindKeyword(normalized_sql, "ROWNUM") != std::string::npos) {
		return PaginationVerdict::USES_ROWNUM;
	}
	return PaginationVerdict::YES;
}

namespace {

//! Drops a trailing semicolon, which is legal in a client but not inside the
//! report's bind variable, where it would land in the middle of the rewrite.
std::string Trimmed(const std::string &sql) {
	auto statement = sql;
	while (!statement.empty() && (statement.back() == ';' || std::isspace(static_cast<unsigned char>(statement.back())))) {
		statement.pop_back();
	}
	// A --+ hint on the last line needs the line break that ends it.
	const auto line = statement.rfind('\n');
	if (!sql.empty() && sql.back() == '\n' &&
	    statement.find("--+", line == std::string::npos ? 0 : line) != std::string::npos) {
		statement.push_back('\n');
	}
	return statement;
}

//! Without parentheses around the whole of it: (SELECT ... ORDER BY b) takes no
//! OFFSET after them (ORA-00907), and its own parentheses are no subquery.
std::string Unwrapped(const std::string &sql) {
	auto statement = Trimmed(sql);
	while (statement.size() >= 2 && statement.front() == '(' && statement.back() == ')' &&
	       TopLevelText(statement).find_first_not_of(' ', 1) == statement.size() - 1) {
		statement = statement.substr(1, statement.size() - 2);
		const auto first = statement.find_first_not_of(" \t\r\n");
		const auto last = statement.find_last_not_of(" \t\r\n");
		statement = first == std::string::npos ? std::string() : statement.substr(first, last - first + 1);
	}
	return statement;
}

} // namespace

std::string ApplyPagination(const std::string &normalized_sql, uint64_t offset, uint64_t fetch_size) {
	return Unwrapped(normalized_sql) + " OFFSET " + std::to_string(offset) + " ROWS FETCH NEXT " +
	       std::to_string(fetch_size) + " ROWS ONLY";
}

std::string ProbePastAnyEnd(const std::string &sql) {
	return Unwrapped(sql) + " OFFSET 1e15 ROW FETCH NEXT ROW ONLY";
}

bool HasOrderBy(const std::string &normalized_sql) {
	const auto statement = Unwrapped(normalized_sql);
	// An ORDER BY of a subquery or an OVER() orders nothing the caller sees.
	const auto text = TopLevelText(statement);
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
		// ORDER SIBLINGS BY orders a hierarchical query as the caller wants.
		const auto siblings = FindKeyword(text, "SIBLINGS", after);
		if (siblings != std::string::npos && text.find_first_not_of(" \t\r\n", after) == siblings && by != std::string::npos &&
		    text.find_first_not_of(" \t\r\n", siblings + 8) == by) {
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

namespace {

std::string OrderedBy(const std::string &sql, const std::vector<std::string> &terms) {
	std::string clause;
	for (const auto &term : terms) {
		clause += std::string(clause.empty() ? " ORDER BY " : ", ") + term;
	}
	return sql + clause;
}

} // namespace

std::string DecodeXmlgenName(const std::string &reported) {
	std::string name;
	for (size_t i = 0; i < reported.size(); i++) {
		// dbms_xmlgen writes the hex in capitals; my_xbeef_col is a name.
		if (reported.compare(i, 2, "_x") == 0 && i + 7 <= reported.size() && reported[i + 6] == '_' &&
		    reported.find_first_not_of("0123456789ABCDEF", i + 2) == i + 6) {
			const auto code = std::stoul(reported.substr(i + 2, 4), nullptr, 16);
			if (code == 0 || (code >= 0xD800 && code <= 0xDFFF)) {
				name += reported[i]; // no character of its own: kept as written
				continue;
			}
			if (code < 0x80) {
				name += static_cast<char>(code);
			} else if (code < 0x800) {
				name += static_cast<char>(0xC0 | (code >> 6));
				name += static_cast<char>(0x80 | (code & 0x3F));
			} else {
				name += static_cast<char>(0xE0 | (code >> 12));
				name += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
				name += static_cast<char>(0x80 | (code & 0x3F));
			}
			i += 6;
		} else {
			name += reported[i];
		}
	}
	return name;
}

std::string QuotedXmlgenColumn(const std::string &reported) {
	std::string quoted = "\"";
	// A decoded _x0022_ is a quote like any other and is doubled too.
	for (const char c : DecodeXmlgenName(reported)) {
		quoted += c == '"' ? std::string("\"\"") : std::string(1, c);
	}
	return quoted + "\"";
}

std::string WrapWithOrderBy(const std::string &normalized_sql, const std::vector<std::string> &terms) {
	// Wrapped rather than edited: the caller wrote this statement, and appending
	// to it would attach the ORDER BY to whichever query happens to come last in
	// a UNION rather than to the result as a whole.
	return OrderedBy("SELECT * FROM (" + Trimmed(normalized_sql) + ")", terms);
}

std::string OrderProbe(const std::string &normalized_sql, const std::vector<std::string> &terms) {
	return OrderedBy("SELECT * FROM (SELECT * FROM (" + Trimmed(normalized_sql) + ") WHERE ROWNUM <= 1)", terms);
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
		} else if ((c == 'e' || c == 'E') && digits) {
			// Oracle writes 1E+20 for a large NUMBER; the exponent is an integer.
			i++;
			if (i < text.size() && (text[i] == '+' || text[i] == '-')) {
				i++;
			}
			const auto exponent = i;
			while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
				i++;
			}
			return i > exponent && i == text.size();
		} else {
			return false;
		}
	}
	return digits;
}

//! Nothing after the seconds but an optional .digits: a zone, a stray dot or
//! digits run on would change the value or fail Oracle's format.
bool SecondsEndCleanly(const std::string &text) {
	if (text.size() == 19) {
		return true;
	}
	return text[19] == '.' && text.size() > 20 && text.find_first_not_of("0123456789", 20) == std::string::npos;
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
		if (text.size() >= 19 && SecondsEndCleanly(text)) {
			// A DATE has whole seconds; a fraction dbms_xmlgen prints is zeros.
			return "TO_DATE(" + Quoted(IsoWithSpace(text).substr(0, 19)) + ", 'YYYY-MM-DD HH24:MI:SS')";
		}
		return {};
	case KeyKind::TIMESTAMP:
		if (text.size() == 10) {
			return "TO_TIMESTAMP(" + Quoted(text) + ", 'YYYY-MM-DD')";
		}
		if (text.size() >= 19) {
			const auto spaced = IsoWithSpace(text);
			const bool fraction = text.size() > 19;
			// An offset is a zone this literal cannot carry.
			if (!SecondsEndCleanly(text)) {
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

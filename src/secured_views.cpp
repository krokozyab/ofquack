#include "ofquack/secured_views.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/sql_text.hpp"

#include <algorithm>
#include <cctype>
#include <functional>

namespace ofquack {

const std::vector<std::pair<std::string, std::string>> &SecuredViewMappings() {
	// HR_ALL_ORGANIZATION_UNITS_F maps to PER_LEGAL_EMPL_SECURED_LIST_V, not to
	// PER_DEPARTMENT_SECURED_LIST_V: the JDBC driver lists both and its map
	// keeps the last, so the department mapping has never been in effect.
	static const std::vector<std::pair<std::string, std::string>> MAPPINGS = {
	    {"HR_ALL_ORGANIZATION_UNITS_F", "PER_LEGAL_EMPL_SECURED_LIST_V"},
	    {"HR_ALL_POSITIONS_F", "PER_POSITION_SECURED_LIST_V"},
	    {"PER_JOBS_F", "PER_JOB_SECURED_LIST_V"},
	    {"PER_LOCATIONS", "PER_LOCATION_SECURED_LIST_V"},
	    {"PER_GRADES_F", "PER_GRADE_SECURED_LIST_V"},
	    {"PER_ALL_PEOPLE_F", "PER_PERSON_SECURED_LIST_V"},
	    {"PER_PERSONS", "PER_PUB_PERS_SECURED_LIST_V"},
	    {"PER_LEGISLATIVE_DATA_GROUPS", "PER_LDG_SECURED_LIST_V"},
	    {"PAY_ALL_PAYROLLS_F", "PAY_PAYROLL_SECURED_LIST_V"},
	    {"CMP_SALARY", "CMP_SALARY_SECURED_LIST_V"},
	    {"PER_ALL_ASSIGNMENTS_M", "PER_ASSIGNMENT_SECURED_LIST_V"},
	};
	return MAPPINGS;
}

namespace {

std::string Upper(std::string text) {
	std::transform(text.begin(), text.end(), text.begin(),
	               [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
	return text;
}

bool IsOneOf(const std::string &word, const std::vector<std::string> &words) {
	return std::find(words.begin(), words.end(), word) != words.end();
}

//! The view for a token that names a secured table, or null.
const std::string *ViewFor(const SqlToken &token) {
	for (const auto &mapping : SecuredViewMappings()) {
		if (token.kind == SqlToken::Kind::WORD ? Upper(token.text) == mapping.first
		                                       : token.text == "\"" + mapping.first + "\"") {
			return &mapping.second;
		}
	}
	return nullptr;
}

//! Refuses WITH PER_JOBS_F AS (…) and the same for a view's name: the replacement
//! would read that query, or be read by it, in place of the view.
void RefuseQueryName(const std::vector<SqlToken> &tokens, size_t at) {
	const auto &token = tokens[at];
	bool named = ViewFor(token) != nullptr;
	for (const auto &mapping : SecuredViewMappings()) {
		named = named || (token.kind == SqlToken::Kind::WORD ? Upper(token.text) == mapping.second
		                                                     : token.text == "\"" + mapping.second + "\"");
	}
	auto next = at + 1;
	if (named && next < tokens.size() && tokens[next].text == "(") {
		// Its column list.
		for (size_t depth = 0; next < tokens.size(); next++) {
			if (tokens[next].text == "(") {
				depth++;
			} else if (tokens[next].text == ")" && --depth == 0) {
				next++;
				break;
			}
		}
	}
	if (named && next + 1 < tokens.size() && Upper(tokens[next].text) == "AS" &&
	    (tokens[next + 1].text == "(" || Upper(tokens[next + 1].text) == "ANALYTIC")) {
		throw QueryRejectedError("With SECURED_VIEWS a WITH query cannot be named " + token.text +
		                         ", like a secured table or its view; give it another name");
	}
}

//! What one pair of parentheses holds, as far as naming tables goes.
struct Scope {
	bool has_select = false; //!< without one a FROM is a function's: TRIM(x FROM y)
	bool in_from = false;    //!< a comma starts another table
	bool expects_table = false;
	//! Parentheses where a table belongs -- ONLY(t), (t) -- whose table, if it is
	//! all they hold, takes its alias after the closing one.
	bool alias_after_close = false;
	//! ONLY(t), CONTAINERS(t): an alias is never allowed inside.
	bool only = false;
	std::string pending_alias;
	size_t pending_end = 0;
};

//! The last token of what stands between a table and its alias: AS OF SCN 100,
//! PARTITION (p), SAMPLE (1), or several. Includes the alias when there is one.
size_t LastOfModifier(const std::vector<SqlToken> &tokens, size_t from,
                      const std::function<bool(size_t)> &stops) {
	size_t depth = 0;
	auto last = from;
	for (size_t i = from; i < tokens.size(); i++) {
		const auto &text = tokens[i].text;
		if (text == "(") {
			depth++;
		} else if (text == ")") {
			if (depth == 0) {
				break;
			}
			depth--;
		} else if (depth == 0 && (text == "," || text == ";")) {
			break;
		} else if (depth == 0 && tokens[i].kind == SqlToken::Kind::WORD && Upper(text) == "FOR" &&
		           i + 1 < tokens.size() && Upper(tokens[i + 1].text) == "UPDATE") {
			// FOR UPDATE ends the query; PARTITION FOR (x) does not.
			break;
		} else if (depth == 0 && i > from && Upper(text) == "PARTITION" && i + 1 < tokens.size() &&
		           Upper(tokens[i + 1].text) == "BY") {
			// The PARTITION BY of a partitioned outer join comes after the alias.
			break;
		} else if (depth == 0 && tokens[i].kind == SqlToken::Kind::WORD && Upper(text) != "FOR" &&
		           stops(i)) {
			break;
		}
		last = i;
	}
	return last;
}

//! Whether that ends in an alias: a name straight after a complete operand.
bool EndsInAlias(const std::vector<SqlToken> &tokens, size_t last) {
	const auto &name = tokens[last];
	if (name.kind == SqlToken::Kind::OTHER || last == 0 || std::isdigit(static_cast<unsigned char>(name.text[0]))) {
		return false;
	}
	const auto &before = tokens[last - 1];
	if (before.kind == SqlToken::Kind::OTHER) {
		// INTERVAL '1' DAY ends in a word that is no name.
		return before.text == ")" || (before.text.back() == '\'' &&
		                              !IsOneOf(Upper(name.text), {"YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"}));
	}
	// AS OF PERIOD FOR valid_time SYSDATE: SYSDATE is the moment, not an alias.
	if (last >= 3 && Upper(tokens[last - 2].text) == "FOR" && Upper(tokens[last - 3].text) == "PERIOD") {
		return false;
	}
	return !IsOneOf(Upper(before.text), {"OF", "SCN", "TIMESTAMP", "AND", "BETWEEN", "TO", "FOR", "PERIOD", "INTERVAL"});
}

} // namespace

// Only a table in a FROM is replaced, and keeps its name as an alias, so every
// other mention -- a qualifier, an alias, a column -- goes on meaning what it did.
// Where the reading is uncertain it errs towards replacing: the statement then
// fails rather than reading the table.
std::string ApplySecuredViews(const std::string &sql) {
	// Reserved words that end a FROM. A word that can be an alias must not, nor
	// one that can follow a table: PARTITION FOR (x), another.
	static const std::vector<std::string> ENDS_FROM = {"WHERE", "GROUP",     "ORDER", "HAVING",
	                                                   "CONNECT", "START", "UNION", "INTERSECT", "MINUS"};
	// Words that join another table, and words that begin another clause. Only
	// some are reserved, so each can also be an alias; what follows tells.
	static const std::vector<std::string> JOINS = {"JOIN",    "INNER", "LEFT", "RIGHT", "FULL", "CROSS",
	                                               "NATURAL", "OUTER", "ON",   "USING"};
	static const std::vector<std::string> CLAUSES = {"FETCH", "OFFSET", "MODEL", "WINDOW", "QUALIFY", "EXCEPT"};

	const auto tokens = Tokenize(sql);
	const auto text_at = [&](size_t i) { return i < tokens.size() ? tokens[i].text : std::string(); };
	//! Whether the word at `i` says that what came before it has no alias.
	const auto ends_table = [&](size_t i) {
		if (i >= tokens.size() || tokens[i].kind != SqlToken::Kind::WORD) {
			return false;
		}
		const auto word = Upper(tokens[i].text);
		if (IsOneOf(word, ENDS_FROM) || word == "FOR" || word == "WITH") {
			return true;
		}
		const bool joins = IsOneOf(word, JOINS);
		if (!joins && !IsOneOf(word, CLAUSES)) {
			return false;
		}
		// Nothing more, or what can only come after an alias.
		const auto after = Upper(text_at(i + 1));
		const bool is_alias = after.empty() || after == "," || after == ")" || after == ";" || after == "FOR" ||
		                      IsOneOf(after, ENDS_FROM) || (!joins && (IsOneOf(after, JOINS) || IsOneOf(after, CLAUSES))) ||
		                      (joins && (after == "ON" || after == "USING"));
		return !is_alias;
	};
	//! Text to put in place of sql[begin, end).
	struct Edit {
		size_t begin;
		size_t end;
		std::string text;
	};
	std::vector<Edit> edits;

	for (size_t i = 0; i < tokens.size(); i++) {
		RefuseQueryName(tokens, i);
		// schema.table.column: the table becomes the view under the table's name
		// as an alias, and an alias takes no schema.
		if (ViewFor(tokens[i]) && i >= 2 && text_at(i - 1) == "." && text_at(i + 1) == "." &&
		    tokens[i - 2].kind != SqlToken::Kind::OTHER) {
			throw QueryRejectedError("With SECURED_VIEWS a column cannot be qualified as " + tokens[i - 2].text + "." +
			                         tokens[i].text + ".column; qualify it by the table name or an alias alone");
		}
	}

	std::vector<Scope> scopes(1);
	for (size_t i = 0; i < tokens.size(); i++) {
		const auto &token = tokens[i];
		auto &scope = scopes.back();
		if (token.kind == SqlToken::Kind::OTHER) {
			if (token.text == "(") {
				// Parentheses where a table belongs can hold one: FROM (a JOIN b), ONLY(a).
				Scope inner;
				inner.in_from = inner.expects_table = scope.expects_table;
				inner.alias_after_close = scope.expects_table;
				inner.only = scope.expects_table && IsOneOf(Upper(text_at(i - 1)), {"ONLY", "CONTAINERS"});
				scope.expects_table = false;
				scopes.push_back(inner);
			} else if (token.text == ")") {
				if (scopes.size() > 1) {
					const auto closed = scopes.back();
					scopes.pop_back();
					const auto next_kind = i + 1 < tokens.size() ? tokens[i + 1].kind : SqlToken::Kind::OTHER;
					const bool aliased =
					    next_kind == SqlToken::Kind::QUOTED || (next_kind == SqlToken::Kind::WORD && !ends_table(i + 1));
					if (!closed.pending_alias.empty() && !aliased) {
						// After ONLY(...); inside a plain (t), which Oracle takes.
						const auto end = closed.only ? token.begin + token.text.size() : closed.pending_end;
						edits.push_back(Edit {end, end, " " + closed.pending_alias});
					}
				}
			} else if (token.text == ",") {
				scope.expects_table = scope.in_from;
			}
			continue;
		}
		const auto word = token.kind == SqlToken::Kind::WORD ? Upper(token.text) : std::string();
		if (word == "SELECT") {
			scope = Scope();
			scope.has_select = true;
			continue;
		}
		if (word == "FROM") {
			scope.in_from = scope.expects_table = scope.has_select;
			continue;
		}
		if ((word == "JOIN" || word == "APPLY") && scope.in_from && text_at(i - 1) != ".") {
			// Outside a FROM either is a name, a column called apply say.
			scope.expects_table = true;
			continue;
		}
		if (IsOneOf(word, ENDS_FROM)) {
			scope.in_from = scope.expects_table = false;
			continue;
		}
		if (text_at(i + 1) == ".") {
			continue; // a schema; what follows the last point is the table
		}
		if (text_at(i + 1) == "(" && scope.expects_table) {
			// ONLY(t) and CONTAINERS(t) hold a table; TABLE(f(x)), JSON_TABLE(…)
			// and any other function hold arguments, which are not tables.
			if (!IsOneOf(word, {"ONLY", "CONTAINERS"})) {
				scope.expects_table = false;
			}
			continue;
		}
		const bool names_table = scope.expects_table;
		scope.expects_table = false;
		const auto *view = names_table ? ViewFor(token) : nullptr;
		if (!view) {
			continue;
		}
		const bool quoted = token.kind == SqlToken::Kind::QUOTED;
		auto name = quoted ? "\"" + *view + "\"" : *view;
		// After a database link the alias follows the link: t@link alias.
		size_t operand_end = i;
		if (text_at(i + 1) == "@") {
			operand_end = i + 2;
			while (operand_end + 2 < tokens.size() && text_at(operand_end + 1) == ".") {
				operand_end += 2;
			}
		}
		const auto next = operand_end + 1 < tokens.size() ? tokens[operand_end + 1].kind : SqlToken::Kind::OTHER;
		const auto next_word = Upper(text_at(operand_end + 1));
		// PARTITION BY (…) of a partitioned outer join comes after the alias.
		const bool partitioned_join = next_word == "PARTITION" && Upper(text_at(operand_end + 2)) == "BY";
		const bool has_alias = !partitioned_join && (next == SqlToken::Kind::QUOTED ||
		                                             (next == SqlToken::Kind::WORD && !ends_table(operand_end + 1)));
		edits.push_back(Edit {token.begin, token.begin + token.text.size(), name});
		if (!has_alias && scope.alias_after_close && text_at(operand_end + 1) == ")") {
			// ONLY(PER_JOBS_F): an alias inside would be ORA-00907; (PER_JOBS_F) j
			// has one after. Decided at the closing parenthesis.
			scope.pending_alias = token.text;
			scope.pending_end = tokens[operand_end].begin + tokens[operand_end].text.size();
		} else if (!has_alias && operand_end < tokens.size()) {
			const auto end = tokens[operand_end].begin + tokens[operand_end].text.size();
			edits.push_back(Edit {end, end, " " + token.text});
		}
		if (partitioned_join) {
			continue;
		}
		if (IsOneOf(next_word, {"AS", "VERSIONS", "PARTITION", "SUBPARTITION", "SAMPLE"})) {
			// An alias goes after all of that, unless the caller put one there.
			const auto last = LastOfModifier(tokens, operand_end + 1, [&](size_t at) {
				return ends_table(at) || IsOneOf(Upper(tokens[at].text), {"PIVOT", "UNPIVOT", "MATCH_RECOGNIZE"});
			});
			// Before PIVOT there is no alias: Oracle takes it after the pivot clause.
			const auto after = Upper(text_at(last + 1));
			const bool pivoted = after == "PIVOT" || after == "UNPIVOT" || after == "MATCH_RECOGNIZE";
			if (!EndsInAlias(tokens, last) && !pivoted) {
				const auto end = tokens[last].begin + tokens[last].text.size();
				edits.push_back(Edit {end, end, " " + token.text});
			}
		}
	}
	// A subquery in a modifier is edited before what follows the modifier.
	std::stable_sort(edits.begin(), edits.end(), [](const Edit &a, const Edit &b) { return a.begin < b.begin; });
	std::string rewritten;
	size_t copied = 0;
	for (const auto &edit : edits) {
		rewritten.append(sql, copied, edit.begin - copied);
		rewritten += edit.text;
		copied = edit.end;
	}
	return rewritten.append(sql, copied, std::string::npos);
}

} // namespace ofquack

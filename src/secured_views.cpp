#include "ofquack/secured_views.hpp"

#include "ofquack/sql_text.hpp"

#include <algorithm>
#include <cctype>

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

//! What one pair of parentheses holds, as far as naming tables goes.
struct Scope {
	bool in_from = false;      //!< a comma starts another table
	bool expects_table = false;
	bool in_with = false;      //!< a comma starts another named query
	bool expects_query_name = false;
};

} // namespace

// Only a table in a FROM is replaced, and keeps its name as an alias, so every
// other mention -- a qualifier, an alias, a column -- goes on meaning what it did.
// Where the reading is uncertain it errs towards replacing: the statement then
// fails rather than reading the table.
std::string ApplySecuredViews(const std::string &sql) {
	// Reserved words that end a FROM. A word that can be an alias must not.
	static const std::vector<std::string> ENDS_FROM = {"WHERE", "GROUP",     "ORDER", "HAVING", "CONNECT", "START",
	                                                   "UNION", "INTERSECT", "MINUS", "FOR",    "SELECT"};
	// Words after a table that are not its alias.
	static const std::vector<std::string> NOT_ALIAS = {
	    "JOIN",  "INNER",  "LEFT", "RIGHT", "FULL",   "CROSS",    "NATURAL", "OUTER",           "ON",     "USING",
	    "FETCH", "OFFSET", "AS",   "MODEL", "SAMPLE", "VERSIONS", "PIVOT",   "UNPIVOT",         "WINDOW", "QUALIFY",
	    "WITH",  "EXCEPT", "PARTITION",     "SUBPARTITION",       "MATCH_RECOGNIZE"};

	const auto tokens = Tokenize(sql);
	const auto text_at = [&](size_t i) { return i < tokens.size() ? tokens[i].text : std::string(); };
	std::string rewritten;
	size_t copied = 0;
	const auto replace = [&](const SqlToken &token, const std::string &with) {
		rewritten.append(sql, copied, token.begin - copied);
		rewritten += with;
		copied = token.begin + token.text.size();
	};

	std::vector<Scope> scopes(1);
	for (size_t i = 0; i < tokens.size(); i++) {
		const auto &token = tokens[i];
		auto &scope = scopes.back();
		if (token.kind == SqlToken::Kind::OTHER) {
			if (token.text == "(") {
				// Parentheses where a table belongs can hold one: FROM (a JOIN b), ONLY(a).
				Scope inner;
				inner.in_from = inner.expects_table = scope.expects_table;
				scope.expects_table = false;
				scopes.push_back(inner);
			} else if (token.text == ")") {
				if (scopes.size() > 1) {
					scopes.pop_back();
				}
			} else if (token.text == ",") {
				scope.expects_table = scope.in_from;
				scope.expects_query_name = scope.in_with;
			}
			continue;
		}
		const auto word = token.kind == SqlToken::Kind::WORD ? Upper(token.text) : std::string();
		if (word == "FROM") {
			scope.in_from = scope.expects_table = true;
			continue;
		}
		if (word == "JOIN" || word == "APPLY") {
			scope.expects_table = true;
			continue;
		}
		if (word == "WITH") {
			scope = Scope();
			scope.in_with = scope.expects_query_name = true;
			continue;
		}
		if (IsOneOf(word, ENDS_FROM)) {
			scope = Scope();
			continue;
		}
		if (text_at(i + 1) == ".") {
			continue; // a schema; what follows the last point is the table
		}
		if (text_at(i + 1) == "(" && scope.expects_table) {
			continue; // ONLY(…), CONTAINERS(…)
		}
		const bool names_table = scope.expects_table;
		const bool names_query = scope.expects_query_name;
		scope.expects_table = scope.expects_query_name = false;
		const auto *view = names_table || names_query ? ViewFor(token) : nullptr;
		if (!view) {
			continue;
		}
		const bool quoted = token.kind == SqlToken::Kind::QUOTED;
		auto name = quoted ? "\"" + *view + "\"" : *view;
		if (names_table) {
			const auto next = i + 1 < tokens.size() ? tokens[i + 1].kind : SqlToken::Kind::OTHER;
			const auto next_word = Upper(text_at(i + 1));
			const bool has_alias =
			    next == SqlToken::Kind::QUOTED || (next == SqlToken::Kind::WORD && !IsOneOf(next_word, ENDS_FROM) &&
			                                       !IsOneOf(next_word, NOT_ALIAS));
			if (!has_alias && text_at(i + 1) != "@") {
				name += " " + token.text;
			}
		}
		replace(token, name);
	}
	return rewritten.append(sql, copied, std::string::npos);
}

} // namespace ofquack

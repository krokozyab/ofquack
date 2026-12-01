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

//! Whether the identifier at [at, end) can name a table or qualify a column.
//! Every place a table is named follows one of these, so only an alias, an
//! output name the caller reads by, is told apart and kept.
bool NamesTable(const std::string &sql, size_t at, size_t end) {
	const char *const SPACE = " \t\r\n";
	auto before = sql.find_last_not_of(SPACE, at == 0 ? 0 : at - 1);
	// A hint may stand between.
	while (at > 0 && before != std::string::npos && before > 0 && sql.compare(before - 1, 2, "*/") == 0) {
		const auto open = sql.rfind("/*", before - 2);
		before = open == std::string::npos || open == 0 ? std::string::npos : sql.find_last_not_of(SPACE, open - 1);
	}
	if (at == 0 || before == std::string::npos) {
		return true;
	}
	if (std::string(".,(").find(sql[before]) != std::string::npos) {
		return true;
	}
	auto start = before + 1;
	while (start > 0 && (std::isalnum(static_cast<unsigned char>(sql[start - 1])) || sql[start - 1] == '_')) {
		start--;
	}
	auto word = sql.substr(start, before + 1 - start);
	std::transform(word.begin(), word.end(), word.begin(),
	               [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
	// WITH: a query named like the table is renamed along with its references.
	if (word == "FROM" || word == "JOIN" || word == "APPLY" || word == "WITH") {
		return true;
	}
	const auto after = sql.find_first_not_of(SPACE, end);
	return word != "AS" && after != std::string::npos && sql[after] == '.';
}

} // namespace

std::string ApplySecuredViews(const std::string &sql) {
	auto rewritten = sql;
	for (const auto &mapping : SecuredViewMappings()) {
		for (size_t from = 0;;) {
			const auto plain = FindKeyword(rewritten, mapping.first, from);
			const auto quoted = FindQuotedIdentifier(rewritten, mapping.first, from);
			const auto at = std::min(plain, quoted);
			if (at == std::string::npos) {
				break;
			}
			const size_t quotes = at == quoted ? 1 : 0;
			from = at + mapping.first.size() + 2 * quotes;
			if (NamesTable(rewritten, at, from)) {
				rewritten.replace(at + quotes, mapping.first.size(), mapping.second);
				from += mapping.second.size() - mapping.first.size();
			}
		}
	}
	return rewritten;
}

} // namespace ofquack

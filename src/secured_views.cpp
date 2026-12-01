#include "ofquack/secured_views.hpp"

#include "ofquack/sql_text.hpp"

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

std::string ApplySecuredViews(const std::string &sql) {
	auto rewritten = sql;
	for (const auto &mapping : SecuredViewMappings()) {
		// Always searching past what has already been replaced.
		for (size_t from = 0; (from = FindKeyword(rewritten, mapping.first, from)) != std::string::npos;) {
			rewritten.replace(from, mapping.first.size(), mapping.second);
			from += mapping.second.size();
		}
		for (size_t from = 0; (from = FindQuotedIdentifier(rewritten, mapping.first, from)) != std::string::npos;) {
			rewritten.replace(from + 1, mapping.first.size(), mapping.second);
			from += mapping.second.size() + 2;
		}
	}
	return rewritten;
}

} // namespace ofquack

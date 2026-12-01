#pragma once

#include <string>
#include <utility>
#include <vector>

namespace ofquack {

//! HR tables whose rows are restricted, paired with the view that applies the
//! restriction.
//!
//! Querying the base table returns rows the caller may not be entitled to see;
//! the *_SECURED_LIST_V views apply Fusion's row-level security. The JDBC
//! driver's list has twelve entries but only eleven mappings, because
//! HR_ALL_ORGANIZATION_UNITS_F appears twice and the later entry wins. That
//! resolution is reproduced here explicitly rather than left to map ordering,
//! which C++ does not guarantee.
const std::vector<std::pair<std::string, std::string>> &SecuredViewMappings();

//! Replaces every secured table read by `sql` with its view, the table's name
//! staying as the alias where that can be written. Unquoted names in any case,
//! quoted ones exactly. Throws when a WITH query has the name of either.
std::string ApplySecuredViews(const std::string &sql);

} // namespace ofquack

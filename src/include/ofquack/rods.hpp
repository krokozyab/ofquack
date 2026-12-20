#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ofquack {

//! RODS: Fusion's business object views read through BOSS
//! (POST /api/boss/extraction/extract), not through BI Publisher. Ported from
//! the JDBC driver (core/RodsSql.kt, RodsQueries.kt, RodsDictionary.kt); the
//! request shapes below are the ones it checked live.

//! One field a read can return. `type` is BOSS's wire type.
struct RodsField {
	std::string name;
	std::string type;
	bool nullable = true;
};

struct RodsView {
	std::string module;
	std::string business_object;
	std::string view;
	std::vector<RodsField> fields;
	//! The primary key, when every part is a non-null field of the view: what
	//! pages are ordered by. Empty when there is none.
	std::vector<std::string> key;
	//! Fields of the view this read leaves out, each with why: "name (translatable)".
	std::vector<std::string> not_read;

	const RodsField *Field(const std::string &name) const;
};

//! A business object's metadata, as far as a read needs it.
struct RodsObject {
	struct Field {
		std::string type;
		bool nullable = true;
		//! Readable within the module only; BOSS refuses such a field.
		bool module_only = false;
		//! A translatable field made a whole read come back empty.
		bool translatable = false;
	};
	std::map<std::string, Field> fields;
	//! $primary first, then the alternate keys by name.
	std::vector<std::vector<std::string>> keys;
	//! The parent (module, business object), if it inherits.
	std::optional<std::pair<std::string, std::string>> inherits;
};

//! Where the token cache holds the BOSS token for a host.
inline std::string RodsTokenKey(const std::string &host) {
	return "boss\n" + host;
}

//! BOSS's audience for a pod, as the token relay is asked for it.
std::string RodsScope(const std::string &pod);

//! Whether a BOSS pod name is safe to put into a scope: letters, digits, - and _.
bool ValidRodsPod(const std::string &pod);

//! The SQL, run through the report, for the active default BOSS deployment of
//! `origin` (https://host): column ID. Exactly one is expected; clones of an
//! environment keep other origins' rows, which the namespace keeps out.
std::string RodsDeploymentSql(const std::string &origin);

//! The SQL that finds a RODS view of that deployment: columns P (its path) and
//! F (its fields, JSON). `name` is a view name, or module.businessObject.view.
std::string RodsViewSql(const std::string &origin, const std::string &deployment, const std::string &name);

//! The SQL for one business object: F ($.fields), K ($.identifiedBy), I ($.inherits).
std::string RodsObjectSql(const std::string &origin, const std::string &deployment, const std::string &module,
                          const std::string &business_object);

//! Every RODS view of the deployment, path P and their number N (each read of
//! it costs a filter over every object's JSON), ordered by path so it pages.
std::string RodsViewsSql(const std::string &origin, const std::string &deployment);

//! A view as an attached catalog names it.
struct RodsListedView {
	std::string name; //!< the view's name, with __module (then __businessObject) when names repeat
	std::string module;
	std::string business_object;
	std::string view;

	//! module.businessObject.view: what DescribeRodsView takes to find exactly it.
	std::string Qualified() const {
		return module + "." + business_object + "." + view;
	}
};

//! Names for the views of `paths`, sorted: a name repeated across modules gets
//! __module, and one still repeated __businessObject too (as the JDBC driver
//! names them). Paths of another shape are left out.
std::vector<RodsListedView> NameRodsViews(const std::vector<std::string> &paths);

//! module, business object and view of a view's path; false for another shape.
bool SplitRodsViewPath(const std::string &path, std::string &module, std::string &business_object, std::string &view);

//! The field names of a BusinessView's $.fields, in order.
std::vector<std::string> RodsViewFieldNames(const std::string &fields_json);

RodsObject ParseRodsObject(const std::string &fields_json, const std::string &identified_by_json,
                           const std::string &inherits_json);

//! The view's readable fields: each described by the nearest object of
//! `chain` (the view's object, then what it inherits) that has it. Fields of a
//! type not read, readable only in their module, or translatable are left out.
RodsView ResolveRodsView(const std::string &module, const std::string &business_object, const std::string &view,
                         const std::vector<std::string> &names, const std::vector<RodsObject> &chain);

//! A value BOSS computes: BQL over `u.<field>Value`, and its wire type.
struct RodsItem {
	std::string bql;
	std::string type;
};

//! One read: `columns` returned in this order; `where` over `u.<field>Value`
//! (see RodsAlias), naming `where_fields`; `parameters` by name, each value
//! JSON text.
struct RodsRead {
	const RodsView *view = nullptr;
	std::vector<std::string> columns;
	std::string where;
	std::vector<std::string> where_fields;
	std::vector<std::pair<std::string, std::string>> parameters;
	//! Ordered by the view's key, so pages follow one another.
	bool by_key = false;
	//! An aggregate instead of rows: what each of `columns` (then names of its own)
	//! holds, the first `groups` of them the group keys. `where_fields` names the
	//! fields these use too.
	std::vector<RodsItem> items;
	size_t groups = 0;
	//! Reads the rows after this key, its parts whole numbers as text, and not by
	//! offset: a deep OFFSET of a view of 23 million rows took ten times as long.
	std::vector<std::string> after;
};

std::string RodsAlias(const std::string &field);

//! The extraction request for `limit` rows from `offset` on.
//! The BQL statement of a request BuildRodsRequest wrote (its last "select"),
//! and its "parameters" object as written; empty when there is none.
std::string RodsRequestSelect(const std::string &request);
std::string RodsRequestParameters(const std::string &request);

std::string BuildRodsRequest(const RodsRead &read, uint64_t offset, uint64_t limit);

//! The rows of a 200 answer, values in `columns` order, text as JSON has
//! it (numbers as OracleNumberText writes them). `types`: each column's wire
//! type. A key outside `columns`, or a value of another form than its type
//! (a fraction for int64, text for a boolean), is an error: a cast would round
//! or guess.
std::vector<std::vector<std::optional<std::string>>> ParseRodsRows(const std::string &body,
                                                                   const std::vector<std::string> &columns,
                                                                   const std::vector<std::string> &types);

//! Rows asked of BOSS per request: a smaller FETCH got a plan that timed out.
constexpr uint64_t RODS_PAGE_ROWS = 5000;

//! Rows asked for once a first page came full: on dev1 50,000 rows of 27
//! columns took as long as 5,000. Fewer for a wide read, to bound the answer.
constexpr uint64_t RODS_LARGE_PAGE_ROWS = 50000;
constexpr uint64_t RODS_LARGE_PAGE_CELLS = 1500000;

} // namespace ofquack

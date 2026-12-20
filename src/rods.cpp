#include "ofquack/rods.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/json_report.hpp"
#include "ofquack/json_util.hpp"

#include <optional>
#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>

namespace ofquack {

namespace {

const char *const VIEW_KEY = "rodsView";
const char *const ROWS_KEY = "rodsRows";
const std::string MODULES = "build/model/self/modules/";

bool IsSupportedType(const std::string &type) {
	static const std::set<std::string> SUPPORTED = {"string", "int64",     "int32", "big-decimal", "double",
	                                                "float",  "date",      "date-time", "boolean"};
	return SUPPORTED.count(type) != 0;
}

std::string Quoted(const std::string &text) {
	std::string out = "'";
	for (const char c : text) {
		out += c == '\'' ? std::string("''") : std::string(1, c);
	}
	return out + "'";
}

//! A name that goes into SQL and a path: letters, digits, _ and $ only.
bool IsName(const std::string &name) {
	return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) {
		return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$';
	});
}

void RequireName(const std::string &name, const std::string &what) {
	if (!IsName(name)) {
		throw PermanentError("RODS: '" + name + "' is not a " + what + " name");
	}
}

std::string Deployment(const std::string &origin, const std::string &deployment) {
	if (deployment.empty() || !std::all_of(deployment.begin(), deployment.end(),
	                                       [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) {
		throw PermanentError("RODS: '" + deployment + "' is not a deployment id");
	}
	return " FROM fnd_boss_deployment_cache c WHERE c.namespace = " + Quoted(origin) +
	       " AND c.deployment_id = " + deployment;
}

std::string Member(const std::vector<std::pair<std::string, std::optional<std::string>>> &object,
                   const std::string &name) {
	for (const auto &member : object) {
		if (member.first == name) {
			return member.second.value_or("");
		}
	}
	return {};
}

std::vector<std::pair<std::string, std::optional<std::string>>> ObjectOrEmpty(const std::string &json) {
	const auto start = json.find_first_not_of(" \t\r\n");
	if (start == std::string::npos || json[start] != '{') {
		return {};
	}
	return ReadJsonObject(json);
}

//! Whether a value of JSON kind `kind` is one of wire type `type`.
bool FitsType(char kind, const std::string &text, const std::string &type) {
	if (type == "int64" || type == "int32") {
		// OracleNumberText wrote it: digits only for a whole number in range.
		const auto digits = text[0] == '-' ? text.substr(1) : text;
		return kind == 'n' && !digits.empty() && digits.size() <= 19 &&
		       std::all_of(digits.begin(), digits.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }) &&
		       (digits.size() < 19 || digits <= (text[0] == '-' ? "9223372036854775808" : "9223372036854775807"));
	}
	if (type == "double" || type == "float") {
		return kind == 'n';
	}
	if (type == "big-decimal") {
		// Not ruled out that it comes as text.
		return kind == 'n' || kind == 's';
	}
	if (type == "boolean") {
		return kind == 'b';
	}
	return kind == 's';
}

} // namespace

const RodsField *RodsView::Field(const std::string &name) const {
	for (const auto &field : fields) {
		if (field.name == name) {
			return &field;
		}
	}
	return nullptr;
}

std::string RodsScope(const std::string &pod) {
	return "urn:opc:resource:fusion:" + pod + ":boss/";
}

bool ValidRodsPod(const std::string &pod) {
	return !pod.empty() && std::all_of(pod.begin(), pod.end(), [](char c) {
		return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_';
	});
}

std::string RodsDeploymentSql(const std::string &origin) {
	return "SELECT d.deployment_id ID FROM fnd_boss_deployments d WHERE d.namespace = " + Quoted(origin) +
	       " AND d.defaulted = 'Y' AND d.status = 'ACTIVE'";
}

std::string RodsViewSql(const std::string &origin, const std::string &deployment, const std::string &name) {
	std::string path;
	const auto first = name.find('.');
	if (first != std::string::npos) {
		const auto second = name.find('.', first + 1);
		if (second == std::string::npos || name.find('.', second + 1) != std::string::npos) {
			throw PermanentError("RODS: '" + name + "' is neither a view nor module.businessObject.view");
		}
		const auto module = name.substr(0, first);
		const auto business_object = name.substr(first + 1, second - first - 1);
		const auto view = name.substr(second + 1);
		RequireName(module, "module");
		RequireName(business_object, "business object");
		RequireName(view, "view");
		path = " AND c.path = " + Quoted(MODULES + module + "/businessObjects/" + business_object + "/views/" + view);
	} else {
		RequireName(name, "view");
		std::string escaped;
		for (const char c : name) {
			escaped += c == '_' ? std::string("\\_") : std::string(1, c);
		}
		path = " AND c.path LIKE " + Quoted(MODULES + "%/businessObjects/%/views/" + escaped) + " ESCAPE '\\'";
	}
	return "SELECT c.path P, json_query(c.content_json FORMAT JSON, '$.fields' RETURNING CLOB) F" +
	       Deployment(origin, deployment) +
	       " AND c.metadata_type = 'BusinessView'" + path +
	       " AND json_value(c.content_json FORMAT JSON, '$.dataStore.type') = 'rods'";
}

std::string RodsViewsSql(const std::string &origin, const std::string &deployment) {
	return "SELECT c.path P, COUNT(*) OVER () N" + Deployment(origin, deployment) +
	       " AND c.metadata_type = 'BusinessView' AND json_value(c.content_json FORMAT JSON, '$.dataStore.type') = "
	       "'rods' ORDER BY c.path";
}

std::vector<RodsListedView> NameRodsViews(const std::vector<std::string> &paths) {
	std::vector<RodsListedView> views;
	for (const auto &path : paths) {
		RodsListedView listed;
		if (SplitRodsViewPath(path, listed.module, listed.business_object, listed.view)) {
			views.push_back(std::move(listed));
		}
	}
	const auto lower = [](std::string text) {
		std::transform(text.begin(), text.end(), text.begin(),
		               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return text;
	};
	const auto repeated = [&](const std::function<std::string(const RodsListedView &)> &name_of) {
		std::map<std::string, int> counts;
		for (const auto &view : views) {
			counts[lower(name_of(view))]++;
		}
		return counts;
	};
	const auto by_view = repeated([](const RodsListedView &v) { return v.view; });
	for (auto &view : views) {
		view.name = by_view.at(lower(view.view)) == 1 ? view.view : view.view + "__" + view.module;
	}
	const auto by_name = repeated([](const RodsListedView &v) { return v.name; });
	for (auto &view : views) {
		if (by_name.at(lower(view.name)) > 1) {
			view.name += "__" + view.business_object;
		}
	}
	// A name can still repeat (foo__m1 a view's own name beside a renamed foo):
	// numbered then, since the catalog takes each name once.
	std::map<std::string, int> taken;
	for (const auto &view : views) {
		taken[lower(view.name)]++;
	}
	std::map<std::string, int> seen;
	for (auto &view : views) {
		const auto key = lower(view.name);
		if (taken[key] > 1 && seen[key]++ > 0) {
			auto numbered = view.name + "_" + std::to_string(seen[key]);
			while (taken.count(lower(numbered))) {
				numbered += "_";
			}
			taken[lower(numbered)]++;
			view.name = numbered;
		}
	}
	std::sort(views.begin(), views.end(),
	          [&](const RodsListedView &a, const RodsListedView &b) { return lower(a.name) < lower(b.name); });
	return views;
}

std::string RodsObjectSql(const std::string &origin, const std::string &deployment, const std::string &module,
                          const std::string &business_object) {
	RequireName(module, "module");
	RequireName(business_object, "business object");
	return "SELECT json_query(c.content_json FORMAT JSON, '$.fields' RETURNING CLOB) F,"
	       " json_query(c.content_json FORMAT JSON, '$.identifiedBy' RETURNING CLOB) K,"
	       " json_query(c.content_json FORMAT JSON, '$.inherits' RETURNING CLOB) I" +
	       Deployment(origin, deployment) + " AND c.metadata_type = 'BusinessObject' AND c.path = " +
	       Quoted(MODULES + module + "/businessObjects/" + business_object + "/bo");
}

bool SplitRodsViewPath(const std::string &path, std::string &module, std::string &business_object,
                       std::string &view) {
	if (path.rfind(MODULES, 0) != 0) {
		return false;
	}
	const auto rest = path.substr(MODULES.size());
	const auto a = rest.find("/businessObjects/");
	const auto b = a == std::string::npos ? a : rest.find("/views/", a + 17);
	if (b == std::string::npos) {
		return false;
	}
	module = rest.substr(0, a);
	business_object = rest.substr(a + 17, b - a - 17);
	view = rest.substr(b + 7);
	return !module.empty() && !business_object.empty() && !view.empty() && view.find('/') == std::string::npos;
}

std::vector<std::string> RodsViewFieldNames(const std::string &fields_json) {
	std::vector<std::string> names;
	const auto start = fields_json.find_first_not_of(" \t\r\n");
	if (start != std::string::npos && fields_json[start] == '[') {
		// On a live instance: an array of names. A nested field (an object) is
		// not read.
		for (const auto &element : ReadJsonArray(fields_json)) {
			if (element && !element->empty() && element->front() != '{' && element->front() != '[') {
				names.push_back(*element);
			}
		}
		return names;
	}
	for (const auto &member : ObjectOrEmpty(fields_json)) {
		names.push_back(member.first);
	}
	return names;
}

RodsObject ParseRodsObject(const std::string &fields_json, const std::string &identified_by_json,
                           const std::string &inherits_json) {
	RodsObject object;
	for (const auto &member : ObjectOrEmpty(fields_json)) {
		const auto described = ObjectOrEmpty(member.second.value_or(""));
		RodsObject::Field field;
		field.type = Member(described, "type");
		field.nullable = Member(described, "nullable") != "false";
		const auto access = Member(described, "accessModifier");
		field.module_only = Member(described, "readable") == "module" || (!access.empty() && access != "public");
		const auto rdbms = ObjectOrEmpty(Member(ObjectOrEmpty(Member(described, "dataStoreMapping")), "rdbms"));
		field.translatable = Member(rdbms, "translatable") == "true";
		object.fields[member.first] = field;
	}
	// $primary first, then the alternate keys by name.
	auto identified_by = ObjectOrEmpty(identified_by_json);
	std::stable_sort(identified_by.begin(), identified_by.end(), [](const auto &a, const auto &b) {
		return (a.first != "$primary" && b.first == "$primary") ? false
		       : (a.first == "$primary" && b.first != "$primary") ? true
		                                                          : a.first < b.first;
	});
	for (const auto &key : identified_by) {
		std::vector<std::string> parts;
		if (key.second && key.second->rfind('[', 0) == 0) {
			for (const auto &part : ReadJsonArray(*key.second)) {
				parts.push_back(part.value_or(""));
			}
		}
		if (!parts.empty()) {
			object.keys.push_back(std::move(parts));
		}
	}
	const auto from = ObjectOrEmpty(Member(ObjectOrEmpty(inherits_json), "from"));
	const auto parent_module = Member(from, "module");
	const auto parent = Member(from, "businessObject");
	if (!parent_module.empty() && !parent.empty()) {
		object.inherits = std::make_pair(parent_module, parent);
	}
	return object;
}

RodsView ResolveRodsView(const std::string &module, const std::string &business_object, const std::string &view,
                         const std::vector<std::string> &names, const std::vector<RodsObject> &chain) {
	RodsView out;
	out.module = module;
	out.business_object = business_object;
	out.view = view;
	std::set<std::string> lowered;
	for (const auto &name : names) {
		bool described = false;
		if (!IsName(name)) {
			// It would go into the statement as it is.
			out.not_read.push_back(name + " (not a plain name)");
			continue;
		}
		for (const auto &object : chain) {
			const auto found = object.fields.find(name);
			if (found == object.fields.end()) {
				continue;
			}
			described = true;
			const auto &field = found->second;
			if (field.module_only) {
				out.not_read.push_back(name + " (readable in its module only)");
			} else if (field.translatable) {
				out.not_read.push_back(name + " (translatable)");
			} else if (!IsSupportedType(field.type)) {
				out.not_read.push_back(name + " (type " + (field.type.empty() ? std::string("unknown") : field.type) + ")");
			}
			if (IsSupportedType(field.type) && !field.module_only && !field.translatable) {
				// BOSS names are case sensitive, DuckDB's columns are not.
				std::string lower;
				for (const char c : name) {
					lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
				}
				if (!lowered.insert(lower).second) {
					throw PermanentError("RODS: view " + view + " has two fields named " + name +
					                     " but for case, which DuckDB cannot tell apart");
				}
				out.fields.push_back({name, field.type, field.nullable});
			}
			break;
		}
		if (!described) {
			out.not_read.push_back(name + " (not described by its business object)");
		}
	}
	// The nearest object's keys first, then its parents': a parent's $primary
	// can still be the key when no key of the child is usable.
	for (const auto &object : chain) {
		if (!out.key.empty()) {
			break;
		}
		for (const auto &key : object.keys) {
			const bool usable = std::all_of(key.begin(), key.end(), [&](const std::string &k) {
				const auto *field = out.Field(k);
				return field && !field->nullable;
			});
			if (usable) {
				out.key = key;
				break;
			}
		}
	}
	return out;
}

std::string RodsAlias(const std::string &field) {
	return field + "Value";
}

std::string RodsRequestSelect(const std::string &request) {
	// The outer select comes after the named selects, which have their own.
	const auto at = request.rfind("\"select\":");
	return at == std::string::npos ? std::string() : json::StringField(request.substr(at), "select");
}

std::string RodsRequestParameters(const std::string &request) {
	// Written last, as an object of strings and numbers: up to the closing brace.
	// The top-level object; a field called parameters is "parameters":"…" in fieldAliases.
	const auto at = request.rfind(",\"parameters\":{");
	if (at == std::string::npos) {
		return {};
	}
	const auto open = request.find('{', at);
	const auto close = request.rfind('}');
	return open == std::string::npos || close == std::string::npos || close <= open
	           ? std::string()
	           : request.substr(open, close - open);
}

//! u's rows past `after` in key order: BQL compares no row values, so k1 > a OR (k1 = a AND k2 > b).
static std::string SeekAfter(const std::vector<std::string> &key, const std::vector<std::string> &after,
                             std::vector<std::pair<std::string, std::string>> &parameters) {
	std::string seek;
	std::string equal;
	for (size_t i = 0; i < key.size(); i++) {
		const auto column = "u." + RodsAlias(key[i]);
		const auto name = "k" + std::to_string(i + 1);
		parameters.emplace_back(name, after.at(i));
		seek += (seek.empty() ? "" : " OR ") + std::string("(") + equal + column + " > :" + name + ")";
		equal += column + " = :" + name + " AND ";
	}
	return seek;
}

std::string BuildRodsRequest(const RodsRead &read, uint64_t offset, uint64_t limit) {
	const auto &view = *read.view;
	std::vector<std::string> fields;
	const auto add = [&](const std::string &name) {
		if (std::find(fields.begin(), fields.end(), name) == fields.end()) {
			fields.push_back(name);
		}
	};
	if (read.items.empty()) {
		for (const auto &name : read.columns) {
			add(name);
		}
	}
	for (const auto &name : read.where_fields) {
		add(name);
	}
	if (read.by_key) {
		for (const auto &name : view.key) {
			add(name);
		}
	}
	if (fields.empty()) {
		// COUNT(*) names no field, but a view is asked for at least one.
		add(view.fields.at(0).name);
	}
	std::string aliases;
	for (const auto &name : fields) {
		aliases += (aliases.empty() ? "" : ",") + json::QuoteString(name) + ":" + json::QuoteString(RodsAlias(name));
	}
	std::string body = "{\"viewQueries\":{\"" + std::string(VIEW_KEY) + "\":{\"module\":" +
	                   json::QuoteString(view.module) + ",\"businessObject\":" +
	                   json::QuoteString(view.business_object) + ",\"view\":" + json::QuoteString(view.view) +
	                   ",\"fieldAliases\":{" + aliases + "}}}";
	// A filtered read goes through a named select: the form checked with parameters.
	std::string from = std::string(VIEW_KEY) + " t";
	std::string t = "t";
	if (!read.where.empty() || !read.items.empty() || !read.after.empty()) {
		std::string all;
		for (const auto &name : fields) {
			all += (all.empty() ? "" : ", ") + std::string("t.") + RodsAlias(name);
		}
		body += ",\"namedSelects\":[{\"name\":\"" + std::string(ROWS_KEY) + "\",\"select\":" +
		        json::QuoteString("SELECT " + all + " FROM " + VIEW_KEY + " t") + "}]";
		from = std::string(ROWS_KEY) + " u";
		t = "u";
	}
	std::string items;
	std::string returned;
	std::string order;
	for (size_t i = 0; i < read.columns.size(); i++) {
		const auto &name = read.columns[i];
		const auto item = read.items.empty() ? RodsItem {t + "." + RodsAlias(name), view.Field(name)->type} : read.items[i];
		items += (items.empty() ? "" : ", ") + item.bql + " AS " + name;
		returned += (returned.empty() ? "" : ",") + std::string("{\"name\":") + json::QuoteString(name) +
		            ",\"type\":" + json::QuoteString(item.type) + "}";
		if (i < read.groups) {
			order += (order.empty() ? "" : ", ") + item.bql;
		}
	}
	auto select = "SELECT " + items + " FROM " + from;
	auto parameters = read.parameters;
	auto where = read.where;
	if (!read.after.empty()) {
		where += (where.empty() ? "(" : " AND (") + SeekAfter(view.key, read.after, parameters) + ")";
	}
	if (!where.empty()) {
		select += " WHERE " + where;
	}
	if (read.groups > 0) {
		select += " GROUP BY " + order;
	}
	if (read.by_key) {
		for (const auto &name : view.key) {
			order += (order.empty() ? "" : ", ") + t + "." + RodsAlias(name);
		}
	}
	if (!order.empty()) {
		select += " ORDER BY " + order;
	}
	// An aggregate without groups is one row: nothing to page.
	if (read.items.empty() || read.groups > 0) {
		select += offset == 0 ? " FETCH FIRST " + std::to_string(limit) + " ROWS ONLY"
	                      : " OFFSET " + std::to_string(offset) + " ROWS FETCH NEXT " + std::to_string(limit) +
	                            " ROWS ONLY";
	}
	body += ",\"select\":" + json::QuoteString(select) + ",\"return\":[" + returned + "]";
	if (!parameters.empty()) {
		std::string written;
		for (const auto &parameter : parameters) {
			written += (written.empty() ? "" : ",") + json::QuoteString(parameter.first) + ":" + parameter.second;
		}
		body += ",\"parameters\":{" + written + "}";
	}
	return body + "}";
}

std::vector<std::vector<std::optional<std::string>>> ParseRodsRows(const std::string &body,
                                                                   const std::vector<std::string> &columns,
                                                                   const std::vector<std::string> &types) {
	const auto start = body.find_first_not_of(" \t\r\n");
	if (start == std::string::npos || body[start] != '[') {
		throw PermanentError("RODS: BOSS answered something other than an array of rows: " + body.substr(0, 200));
	}
	std::vector<std::vector<std::optional<std::string>>> rows;
	for (const auto &element : ReadJsonArray(body)) {
		std::vector<std::optional<std::string>> row(columns.size());
		std::vector<char> kinds;
		std::vector<bool> seen(columns.size(), false);
		auto members = ReadJsonObject(element.value_or(""), &kinds);
		for (size_t m = 0; m < members.size(); m++) {
			auto &member = members[m];
			const auto at = std::find(columns.begin(), columns.end(), member.first);
			if (at == columns.end()) {
				throw PermanentError("RODS: BOSS returned a field that was not asked for: " + member.first);
			}
			const auto index = static_cast<size_t>(at - columns.begin());
			// A repeated key would leave one value silently in place of the other.
			if (seen[index]) {
				throw PermanentError("RODS: BOSS returned " + member.first + " twice in one row");
			}
			seen[index] = true;
			if (kinds[m] != 'z' && !FitsType(kinds[m], member.second.value_or(""), types[index])) {
				throw PermanentError("RODS: BOSS returned " + member.first + " = " + member.second.value_or("").substr(0, 50) +
				                     ", which is no " + types[index]);
			}
			row[index] = std::move(member.second);
		}
		rows.push_back(std::move(row));
	}
	return rows;
}

} // namespace ofquack

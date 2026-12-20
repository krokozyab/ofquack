#include "ofquack/rest.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/json_report.hpp"
#include "ofquack/json_util.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>

namespace ofquack {

namespace {

constexpr size_t KEYS_PER_REQUEST = 100;
constexpr size_t KEY_CHARS_PER_REQUEST = 1500;
const char *const PRIMARY_KEY = "PrimaryKey";

//! A JSON object with the kind of each member.
struct Object {
	std::vector<std::pair<std::string, std::optional<std::string>>> members;
	std::vector<char> kinds;

	explicit Object(const std::string &text) {
		members = ReadJsonObject(text, &kinds);
	}

	int64_t Find(const std::string &name) const {
		for (size_t i = 0; i < members.size(); i++) {
			if (members[i].first == name) {
				return static_cast<int64_t>(i);
			}
		}
		return -1;
	}
	//! The member's text when it is there and no null.
	std::optional<std::string> Get(const std::string &name) const {
		const auto at = Find(name);
		return at < 0 ? std::nullopt : members[static_cast<size_t>(at)].second;
	}
	std::string Text(const std::string &name) const {
		return Get(name).value_or("");
	}
	bool IsTrue(const std::string &name) const {
		return Text(name) == "true";
	}
	//! The elements of an array member; none when it is no array.
	std::vector<std::string> Elements(const std::string &name) const {
		std::vector<std::string> out;
		const auto text = Text(name);
		if (text.empty() || text[0] != '[') {
			return out;
		}
		for (auto &element : ReadJsonArray(text)) {
			out.push_back(element.value_or(""));
		}
		return out;
	}
	//! An object member, or an empty one.
	Object Nested(const std::string &name) const {
		const auto text = Text(name);
		return Object(text.empty() || text[0] != '{' ? "{}" : text);
	}
};

bool IsDigits(const std::string &text) {
	return !text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

bool IsWholeInt64(const std::string &text) {
	const bool negative = !text.empty() && text[0] == '-';
	auto digits = negative ? text.substr(1) : text;
	if (!IsDigits(digits)) {
		return false;
	}
	digits.erase(0, std::min(digits.find_first_not_of('0'), digits.size() - 1));
	return digits.size() < 19 ||
	       (digits.size() == 19 && digits <= (negative ? "9223372036854775808" : "9223372036854775807"));
}

//! What DECIMAL(38,10) holds without rounding: a filter Fusion applied saw the exact value.
bool IsExactDecimal(const std::string &text) {
	const auto unsigned_text = !text.empty() && text[0] == '-' ? text.substr(1) : text;
	const auto point = unsigned_text.find('.');
	auto whole = unsigned_text.substr(0, point);
	auto fraction = point == std::string::npos ? std::string() : unsigned_text.substr(point + 1);
	if ((whole.empty() && fraction.empty()) || (!whole.empty() && !IsDigits(whole)) ||
	    (!fraction.empty() && !IsDigits(fraction))) {
		return false;
	}
	whole.erase(0, std::min(whole.find_first_not_of('0'), whole.size()));
	fraction.erase(fraction.find_last_not_of('0') + 1);
	return whole.size() <= 28 && fraction.size() <= 10;
}

//! `9` in the shape stands for any digit.
bool HasShape(const std::string &text, const std::string &shape) {
	return text.size() == shape.size() && std::equal(text.begin(), text.end(), shape.begin(), [](char c, char s) {
		       return s == '9' ? c >= '0' && c <= '9' : c == s;
	       });
}

//! With its offset: without one the moment would be the session's guess.
bool IsDateTime(const std::string &text) {
	if (!HasShape(text.substr(0, 19), "9999-99-99T99:99:99")) {
		return false;
	}
	auto rest = text.substr(19);
	if (!rest.empty() && rest[0] == '.') {
		const auto end = rest.find_first_not_of("0123456789", 1);
		// Microseconds are what a TIMESTAMP keeps.
		if (end == std::string::npos || end < 2 || end > 7) {
			return false;
		}
		rest = rest.substr(end);
	}
	return rest == "Z" || HasShape(rest, "+99:99") || HasShape(rest, "-99:99");
}

bool Fits(char kind, const std::string &text, const std::string &type) {
	if (kind == 'o') {
		return false;
	}
	if (type == "integer") {
		return IsWholeInt64(text);
	}
	if (type == "number") {
		return IsExactDecimal(text);
	}
	if (type == "date") {
		return HasShape(text, "9999-99-99");
	}
	if (type == "datetime") {
		return IsDateTime(text);
	}
	if (type == "boolean") {
		return text == "true" || text == "false";
	}
	return true;
}

std::string Encode(const std::string &text) {
	static const char *const HEX = "0123456789ABCDEF";
	std::string out;
	for (const char c : text) {
		const auto byte = static_cast<unsigned char>(c);
		if ((byte < 0x80 && std::isalnum(byte)) || c == '-' || c == '_' || c == '.' || c == '~') {
			out += c;
		} else {
			out += '%';
			out += HEX[byte >> 4];
			out += HEX[byte & 15];
		}
	}
	return out;
}

std::string Lower(std::string text) {
	std::transform(text.begin(), text.end(), text.begin(),
	               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	return text;
}

RestNode ParseNode(const std::string &name, const Object &node) {
	RestNode out;
	out.name = name;
	out.title = node.Text("title");
	std::set<std::string> names;
	for (const auto &text : node.Elements("attributes")) {
		const Object attribute(text);
		RestAttribute read;
		read.name = attribute.Text("name");
		read.type = Lower(attribute.Text("type"));
		read.queryable = attribute.IsTrue("queryable");
		read.title = attribute.Text("title");
		if (read.name.empty()) {
			continue;
		}
		// DuckDB's columns ignore case: one of the two would be read as the other.
		if (!names.insert(Lower(read.name)).second) {
			throw PermanentError("REST resource " + name + " has two attributes named " + read.name);
		}
		out.attributes.push_back(std::move(read));
	}
	for (const auto &text : node.Nested("collection").Elements("finders")) {
		const Object finder(text);
		RestFinder read;
		read.name = finder.Text("name");
		read.title = finder.Text("title");
		for (const auto &parameter_text : finder.Elements("attributes")) {
			const Object parameter(parameter_text);
			const auto required = Lower(parameter.Text("required"));
			read.parameters.push_back(
			    {parameter.Text("name"), Lower(parameter.Text("type")), required == "required" || required == "true"});
		}
		if (read.name != PRIMARY_KEY) {
			out.finders.push_back(std::move(read));
			continue;
		}
		for (const auto &parameter : read.parameters) {
			const auto *attribute = out.Attribute(parameter.name);
			if (!attribute || !attribute->Readable()) {
				// A key the rows do not carry tells none of them apart.
				out.key.clear();
				break;
			}
			out.key.push_back(parameter.name);
		}
	}
	const auto children = node.Nested("children");
	for (const auto &child : children.members) {
		if (child.second && !child.second->empty() && (*child.second)[0] == '{') {
			out.children.push_back(ParseNode(child.first, Object(*child.second)));
		}
	}
	return out;
}

std::string LinkTo(const Object &item, const std::string &relation, const std::string &name = "") {
	for (const auto &text : item.Elements("links")) {
		const Object link(text);
		if (link.Text("rel") == relation && (name.empty() || link.Text("name") == name)) {
			return link.Text("href");
		}
	}
	return {};
}

} // namespace

bool RestAttribute::Readable() const {
	static const std::set<std::string> READ = {"string", "integer", "number", "date", "datetime", "boolean"};
	return READ.count(type) != 0;
}

const RestAttribute *RestNode::Attribute(const std::string &attribute) const {
	for (const auto &candidate : attributes) {
		if (candidate.name == attribute) {
			return &candidate;
		}
	}
	return nullptr;
}

std::string RestUrl(const std::string &path, const RestParams &params) {
	auto out = path;
	for (const auto &param : params) {
		out += (out.find('?') == std::string::npos ? "?" : "&") + param.first + "=" + Encode(param.second);
	}
	return out;
}

std::string RestResourcePath(const std::string &family, const std::string &resource) {
	return "/" + family + "/resources/latest/" + Encode(resource);
}

std::vector<std::string> ParseRestList(const std::string &body) {
	const Object answer(body);
	if (answer.Text("Resources").empty()) {
		throw PermanentError("REST: the answer listing the resources has no Resources");
	}
	std::vector<std::string> names;
	for (const auto &member : answer.Nested("Resources").members) {
		names.push_back(member.first);
	}
	std::sort(names.begin(), names.end());
	return names;
}

RestNode ParseRestDescribe(const std::string &name, const std::string &body) {
	const auto resources = Object(body).Nested("Resources");
	if (resources.Text(name).empty()) {
		throw PermanentError("REST: the describe of " + name + " does not describe it");
	}
	return ParseNode(name, resources.Nested(name));
}

RestPage ParseRestPage(const std::string &body, uint64_t offset, const std::vector<RestField> &fields,
                       const std::string &child) {
	const Object answer(body);
	const auto items = answer.Text("items");
	if (items.empty() || items[0] != '[') {
		throw PermanentError("REST: the answer holds no items: " + json::Utf8Prefix(body, 200));
	}
	RestPage page;
	const auto more = answer.Text("hasMore");
	if (more != "true" && more != "false") {
		throw PermanentError("REST: the answer does not say whether more rows follow (hasMore)");
	}
	page.has_more = more == "true";
	if (const auto total = answer.Get("totalResults"); total && IsWholeInt64(*total)) {
		page.total = std::stoll(*total);
	}
	for (const auto &text : ReadJsonArray(items)) {
		const Object row(text.value_or(""));
		RestItem item;
		for (const auto &field : fields) {
			const auto at = row.Find(field.name);
			if (at < 0) {
				// Fusion writes an empty field as null; one not there was lost.
				throw PermanentError("REST: a row came without the field " + field.name);
			}
			auto value = row.members[static_cast<size_t>(at)].second;
			if (value && !Fits(row.kinds[static_cast<size_t>(at)], *value, field.type)) {
				throw PermanentError("REST: " + field.name + " is " + json::Utf8Prefix(*value, 60) + ", which its type (" +
				                     field.type + ") cannot hold exactly. Leave the column out" +
				                     (field.type == "number" ? ", or read numbers as text with number_mode := 'text'" : ""));
			}
			item.values.push_back(std::move(value));
		}
		item.self = LinkTo(row, "self");
		if (!child.empty()) {
			item.child = LinkTo(row, "child", child);
			item.nested = row.Get(child);
		}
		page.items.push_back(std::move(item));
	}
	if (const auto count = answer.Get("count"); count && *count != std::to_string(page.items.size())) {
		throw PermanentError("REST: a page says it holds " + *count + " rows but holds " +
		                     std::to_string(page.items.size()));
	}
	if (const auto from = answer.Get("offset"); from && *from != std::to_string(offset)) {
		throw PermanentError("REST: asked for the rows from " + std::to_string(offset) + ", Fusion answered those from " +
		                     *from);
	}
	if (page.items.empty() && page.has_more) {
		throw PermanentError("REST: an empty page says more rows follow, so the read would be incomplete");
	}
	return page;
}

std::optional<RestPage> WholeNestedPage(const std::optional<std::string> &nested, const std::vector<RestField> &fields) {
	if (!nested || nested->empty() || (*nested)[0] != '{') {
		return std::nullopt;
	}
	const Object collection(*nested);
	if (collection.Text("items").empty() || collection.Text("hasMore") != "false") {
		return std::nullopt;
	}
	auto page = ParseRestPage(*nested, 0, fields);
	if (page.total > static_cast<int64_t>(page.items.size())) {
		return std::nullopt;
	}
	return page;
}

std::string NestedSelf(const std::optional<std::string> &nested) {
	return nested && !nested->empty() && (*nested)[0] == '{' ? LinkTo(Object(*nested), "self") : std::string();
}

std::string RestRelative(const std::string &href, const std::string &host, const std::string &family) {
	const std::string scheme = "https://";
	const auto slash = href.find('/', scheme.size());
	auto authority = slash == std::string::npos ? std::string() : Lower(href.substr(0, slash));
	if (authority == scheme + Lower(host) + ":443") {
		authority.resize(authority.size() - 4);
	}
	if (authority != scheme + Lower(host)) {
		throw PermanentError("REST: a link points to another host and is not followed");
	}
	const auto path = href.substr(slash);
	const auto bare = Lower(path.substr(0, path.find_first_of("?#")));
	if (path.rfind("/" + family + "/resources/", 0) != 0 || bare.find("/..") != std::string::npos ||
	    bare.find("%2e") != std::string::npos || bare.find("%2f") != std::string::npos ||
	    bare.find("%5c") != std::string::npos || bare.find('\\') != std::string::npos ||
	    std::any_of(path.begin(), path.end(), [](char c) { return static_cast<unsigned char>(c) <= ' '; })) {
		throw PermanentError("REST: a link leads outside /" + family + "/resources/ and is not followed");
	}
	return path.substr(0, path.find('#'));
}

std::string RestReason(const std::string &body) {
	std::string said;
	try {
		const Object answer(body);
		for (const auto &text : answer.Elements("o:errorDetails")) {
			const auto detail = Object(text).Text("detail");
			said += (said.empty() || detail.empty() ? "" : "; ") + detail;
		}
		if (said.empty()) {
			said = answer.Text("detail").empty() ? answer.Text("title") : answer.Text("detail");
		}
	} catch (const std::runtime_error &) {
		const auto start = body.find_first_not_of(" \t\r\n");
		if (start != std::string::npos && body[start] != '<') {
			said = body.substr(start);
		}
	}
	return json::ValidUtf8(json::Utf8Prefix(said, 500));
}

std::optional<std::string> RestTextLiteral(const std::string &text) {
	if (text.empty() || std::any_of(text.begin(), text.end(), [](char c) {
		    return static_cast<unsigned char>(c) < ' ' || c == '\'' || c == '*' || c == '\\' || c == ';';
	    })) {
		return std::nullopt;
	}
	return "'" + text + "'";
}

std::vector<std::string> RestKeyBatches(const std::string &attribute, const std::vector<std::string> &literals,
                                        const std::vector<std::pair<int64_t, int64_t>> &ranges) {
	std::vector<std::string> batches;
	std::string list;
	size_t held = 0;
	const auto flush = [&]() {
		if (held > 0) {
			batches.push_back(attribute + " in (" + list + ")");
		}
		list.clear();
		held = 0;
	};
	// A key in two requests would be read twice.
	std::set<std::string> sent;
	for (const auto &literal : literals) {
		if (!sent.insert(literal).second) {
			continue;
		}
		if (held == KEYS_PER_REQUEST || (held > 0 && list.size() + literal.size() + 1 > KEY_CHARS_PER_REQUEST)) {
			flush();
		}
		list += (held == 0 ? "" : ",") + literal;
		held++;
	}
	flush();
	for (const auto &range : ranges) {
		batches.push_back(attribute + " >= " + std::to_string(range.first) + " and " + attribute +
		                  " <= " + std::to_string(range.second));
	}
	return batches;
}

std::string RestFinderCall(const RestNode &resource, const std::string &finder,
                           const std::vector<std::pair<std::string, std::string>> &values) {
	const RestFinder *found = nullptr;
	std::string known;
	for (const auto &candidate : resource.finders) {
		known += (known.empty() ? "" : ", ") + candidate.name;
		if (Lower(candidate.name) == Lower(finder)) {
			found = &candidate;
		}
	}
	if (!found) {
		throw PermanentError("REST resource " + resource.name + " has no finder '" + finder +
		                     "'; its finders: " + (known.empty() ? "none" : known));
	}
	std::string call;
	std::set<std::string> given;
	for (const auto &value : values) {
		const RestFinder::Parameter *parameter = nullptr;
		std::string names;
		for (const auto &candidate : found->parameters) {
			names += (names.empty() ? "" : ", ") + candidate.name;
			if (Lower(candidate.name) == Lower(value.first)) {
				parameter = &candidate;
			}
		}
		if (!parameter) {
			throw PermanentError("Finder " + found->name + " of " + resource.name + " has no parameter '" + value.first +
			                     "'; its parameters: " + (names.empty() ? "none" : names));
		}
		const auto &text = value.second;
		if (text.empty() || std::any_of(text.begin(), text.end(), [](char c) {
			    return static_cast<unsigned char>(c) < ' ' || c == ',' || c == ';' || c == '=' || c == '"';
		    })) {
			throw PermanentError("Finder " + found->name + ": the value of " + parameter->name +
			                     " is empty or contains , ; = or \", which a finder cannot carry");
		}
		if (parameter->type != "datetime" && !Fits('s', text, parameter->type)) {
			throw PermanentError("Finder " + found->name + ": " + parameter->name + " takes a value of type " +
			                     parameter->type + ", and '" + text + "' is none");
		}
		if (!given.insert(parameter->name).second) {
			throw PermanentError("Finder " + found->name + ": " + parameter->name + " is given twice");
		}
		call += (call.empty() ? ";" : ",") + parameter->name + "=" + text;
	}
	std::string missing;
	for (const auto &parameter : found->parameters) {
		if (parameter.required && given.count(parameter.name) == 0) {
			missing += (missing.empty() ? "" : ", ") + parameter.name;
		}
	}
	if (!missing.empty()) {
		throw PermanentError("Finder " + found->name + " of " + resource.name + " needs " + missing);
	}
	return found->name + call;
}

RestPager::RestPager(std::string label_p, const RestNode &node, std::string q_p, std::string finder_p,
                     std::vector<size_t> key_positions_p, bool top_level, uint64_t limit_p)
    : label(std::move(label_p)), q(std::move(q_p)), finder(std::move(finder_p)),
      key_positions(std::move(key_positions_p)), limit(limit_p) {
	bool sortable = !node.key.empty();
	for (const auto &name : node.key) {
		const auto *attribute = node.Attribute(name);
		sortable = sortable && attribute && attribute->queryable;
		order_by += (order_by.empty() ? "" : ",") + name + ":asc";
	}
	if (!sortable) {
		order_by.clear();
	}
	// shortcut: a child collection and a finder are paged by offset, as q= on
	// them is not proven live; by key once it is.
	by_key = sortable && top_level && finder.empty() && node.key.size() == 1 &&
	         node.Attribute(node.key[0])->type == "integer";
	if (by_key) {
		key = node.key[0];
	}
}

RestParams RestPager::Next() const {
	RestParams params = {{"limit", std::to_string(limit)}};
	if (!by_key) {
		params.emplace_back("offset", std::to_string(offset));
	}
	if (!order_by.empty()) {
		params.emplace_back("orderBy", order_by);
	}
	const auto filter = last ? (q.empty() ? "" : q + " and ") + key + " > " + *last : q;
	if (!filter.empty()) {
		params.emplace_back("q", filter);
	}
	if (!finder.empty()) {
		params.emplace_back("finder", finder);
	}
	if (pages == 0) {
		params.emplace_back("totalResults", "true");
	}
	return params;
}

void RestPager::Accept(const RestPage &page) {
	if (pages == 0) {
		total = page.total;
	}
	pages++;
	for (const auto &item : page.items) {
		std::string identity;
		for (const auto position : key_positions) {
			const auto &value = item.values[position];
			if (by_key && !value) {
				throw PermanentError("REST: a row of " + label + " came without its key " + key);
			}
			identity += value.value_or("\x01") + '\x00';
		}
		if (key_positions.empty()) {
			identity = item.self;
		}
		if (by_key) {
			const auto value = item.values[key_positions[0]].value_or("");
			if (last && std::stoll(value) <= std::stoll(*last)) {
				throw PermanentError("REST: the rows of " + label + " do not follow its key " + key + " (" + value +
				                     " after " + *last + "), so the read would repeat or miss rows");
			}
			last = value;
			continue;
		}
		if (identity.empty() && (pages > 1 || page.has_more)) {
			throw PermanentError("REST: " + label + " has no key and no links to tell its rows apart, and more than one "
			                     "page of them. Narrow it with a filter");
		}
		if (!identity.empty() && !seen.insert(std::move(identity)).second) {
			throw PermanentError("REST: a read of " + label + " repeats a row, so it may miss others too. Narrow it with "
			                     "a filter, or run it again");
		}
	}
	offset += page.items.size();
	if (page.has_more) {
		return;
	}
	const bool short_of_total = total >= 0 && offset < static_cast<uint64_t>(total);
	if (by_key) {
		// Rows deleted meanwhile, or an end said too early: one more request tells.
		done = !short_of_total || page.items.empty();
		if (done && short_of_total && !last) {
			throw PermanentError("REST: Fusion counts " + std::to_string(total) + " rows of " + label + " but returned none");
		}
		return;
	}
	if (pages > 1 && total < 0) {
		throw PermanentError("REST: Fusion did not say how many rows " + label +
		                     " has, so a read of several pages cannot be checked. Narrow it with a filter");
	}
	if (short_of_total) {
		throw PermanentError("REST: " + label + " returned " + std::to_string(offset) + " of the " + std::to_string(total) +
		                     " rows Fusion counts. Run it again, or narrow it with a filter");
	}
	done = true;
}

} // namespace ofquack

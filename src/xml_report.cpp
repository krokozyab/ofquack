#include "ofquack/xml_report.hpp"

#include <optional>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <set>
#include <string_view>
#include <string>
#include <unordered_map>

#include "base64.h"
#include "ofquack/errors.hpp"
#include "ofquack/json_report.hpp"
#include "ofquack/json_util.hpp"

#include <stdexcept>
#include <tinyxml2.h>
#include <unordered_set>
#include <vector>

// Aliased to avoid a symbol collision with MSXML on Windows.
namespace tx2 = tinyxml2;

namespace ofquack {

namespace {

//! Element name with any namespace prefix removed ("pub:reportBytes" -> "reportBytes").
std::string LocalName(const tx2::XMLElement &element) {
	std::string full = element.Name();
	const auto pos = full.find(':');
	return pos == std::string::npos ? full : full.substr(pos + 1);
}

//! True when the text holds nothing but whitespace.
bool IsBlank(const char *text) {
	for (const char *c = text; *c; c++) {
		if (!std::isspace(static_cast<unsigned char>(*c))) {
			return false;
		}
	}
	return true;
}

//! Direct child with the given local name, or nullptr.
tx2::XMLElement *FindChild(tx2::XMLNode &parent, const std::string &local_name) {
	for (auto node = parent.FirstChild(); node; node = node->NextSibling()) {
		auto element = node->ToElement();
		if (element && LocalName(*element) == local_name) {
			return element;
		}
	}
	return nullptr;
}

//! First descendant with the given local name, depth first, or nullptr.
tx2::XMLElement *FindDescendant(tx2::XMLNode &node, const std::string &local_name) {
	for (auto child = node.FirstChild(); child; child = child->NextSibling()) {
		auto element = child->ToElement();
		if (element && LocalName(*element) == local_name) {
			return element;
		}
		if (auto found = FindDescendant(*child, local_name)) {
			return found;
		}
	}
	return nullptr;
}

void CollectResultElements(tx2::XMLNode &node, std::vector<tx2::XMLElement *> &out) {
	for (auto child = node.FirstChild(); child; child = child->NextSibling()) {
		if (auto element = child->ToElement()) {
			if (LocalName(*element) == "RESULT") {
				out.push_back(element);
			}
			CollectResultElements(*child, out);
		}
	}
}

//! XML 1.0 characters permitted by the fifth edition. This is used only for
//! numeric character references; UTF-8 bytes are otherwise copied verbatim.
bool IsXml10Character(uint32_t value) {
	return value == 0x09 || value == 0x0A || value == 0x0D || (value >= 0x20 && value <= 0xD7FF) ||
	       (value >= 0xE000 && value <= 0xFFFD) || (value >= 0x10000 && value <= 0x10FFFF);
}

bool IsDigitForBase(char value, uint32_t base, uint32_t &digit) {
	if (value >= '0' && value <= '9') {
		digit = static_cast<uint32_t>(value - '0');
	} else if (base == 16 && value >= 'a' && value <= 'f') {
		digit = static_cast<uint32_t>(value - 'a' + 10);
	} else if (base == 16 && value >= 'A' && value <= 'F') {
		digit = static_cast<uint32_t>(value - 'A' + 10);
	} else {
		return false;
	}
	return digit < base;
}

//! True when the ampersand at `at` begins an entity that a strict XML 1.0
//! parser can consume. Requiring the semicolon prevents a stray "&amp" from
//! swallowing following text.
bool IsValidEntity(const std::string &xml, size_t at) {
	static const char *NAMED_ENTITIES[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"};
	for (const auto entity : NAMED_ENTITIES) {
		if (xml.compare(at, std::char_traits<char>::length(entity), entity) == 0) {
			return true;
		}
	}

	if (at + 3 >= xml.size() || xml[at + 1] != '#') {
		return false;
	}
	size_t cursor = at + 2;
	uint32_t base = 10;
	if (xml[cursor] == 'x') {
		base = 16;
		cursor++;
	}
	const size_t first_digit = cursor;
	uint32_t code_point = 0;
	for (; cursor < xml.size() && xml[cursor] != ';'; cursor++) {
		uint32_t digit = 0;
		if (!IsDigitForBase(xml[cursor], base, digit) || code_point > (0x10FFFF - digit) / base) {
			return false;
		}
		code_point = code_point * base + digit;
	}
	return cursor > first_digit && cursor < xml.size() && xml[cursor] == ';' && IsXml10Character(code_point);
}

bool IsNameStart(char c) {
	// A byte of a UTF-8 sequence: XML names take letters of any script.
	return std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == ':' || static_cast<unsigned char>(c) >= 0x80;
}

bool IsNameChar(char c) {
	return IsNameStart(c) || std::isdigit(static_cast<unsigned char>(c)) || c == '-' || c == '.';
}

//! The select list's order, as far as the rows tell it: dbms_xmlgen leaves out
//! a NULL, so no one row need hold every column, and the first to show a
//! column need not show its neighbours. Each distinct row shape says which of
//! its columns come before which; the order is the one all of them agree on,
//! earliest seen first where they say nothing.
struct ColumnOrder {
	void Add(const std::vector<std::string> &names) {
		std::string shape;
		for (const auto &name : names) {
			shape += name + '\x01';
		}
		if (!shapes.insert(shape).second) {
			return;
		}
		for (size_t i = 0; i < names.size(); i++) {
			if (index.emplace(names[i], index.size()).second) {
				seen.push_back(names[i]);
				after.emplace_back();
			}
			if (i > 0) {
				after[index.at(names[i - 1])].insert(index.at(names[i]));
			}
		}
	}
	std::vector<std::string> Sorted() const {
		std::vector<size_t> before(seen.size(), 0);
		for (const auto &next : after) {
			for (const auto to : next) {
				before[to]++;
			}
		}
		std::vector<std::string> order;
		std::vector<bool> done(seen.size(), false);
		while (order.size() < seen.size()) {
			size_t pick = seen.size();
			for (size_t i = 0; i < seen.size() && pick == seen.size(); i++) {
				if (!done[i] && before[i] == 0) {
					pick = i;
				}
			}
			// Rows that disagree (they cannot, from one statement): first seen.
			for (size_t i = 0; i < seen.size() && pick == seen.size(); i++) {
				if (!done[i]) {
					pick = i;
				}
			}
			done[pick] = true;
			order.push_back(seen[pick]);
			for (const auto to : after[pick]) {
				before[to] = before[to] > 0 ? before[to] - 1 : 0;
			}
		}
		return order;
	}
	std::unordered_set<std::string> shapes;
	std::unordered_map<std::string, size_t> index;
	std::vector<std::string> seen;
	std::vector<std::set<size_t>> after;
};

//! A column's value. Markup that parsed inside it -- <NOTE>See <a>x</a></NOTE>
//! from a value holding tags the report did not escape -- is part of the
//! value, written back as it came rather than lost to GetText, which sees only
//! a leading text node.
std::string ColumnText(const tx2::XMLElement &column) {
	// Text and CDATA alone: their values, all of them, not GetText's first.
	std::string text;
	bool markup = false;
	for (auto node = column.FirstChild(); node && !markup; node = node->NextSibling()) {
		if (node->ToText()) {
			text += node->Value();
		} else {
			markup = true;
		}
	}
	if (!markup) {
		return text;
	}
	// Markup is XML, printed as XML: its text and attributes keep their escapes.
	tx2::XMLPrinter printer(nullptr, true);
	for (auto node = column.FirstChild(); node; node = node->NextSibling()) {
		node->Accept(&printer);
	}
	return printer.CStr();
}

//! What a '<' at `at` begins, if it is a tag at all.
struct TagScan {
	bool is_tag = false;
	bool closing = false;
	bool self_closing = false;
	std::string name;
	size_t end = 0; //!< index just past the '>'
};

//! Reads a start, end or empty-element tag at `at`. Loose about attributes --
//! the report writes `xsi:nil = "true"` with spaces, and tinyxml2 accepts it
//! -- but strict about the name, and a '<' before the closing '>' means this
//! was never a tag.
TagScan ScanTag(const std::string &xml, size_t at) {
	TagScan scan;
	size_t i = at + 1;
	if (i < xml.size() && xml[i] == '/') {
		scan.closing = true;
		i++;
	}
	if (i >= xml.size() || !IsNameStart(xml[i])) {
		return scan;
	}
	const auto name_start = i;
	while (i < xml.size() && IsNameChar(xml[i])) {
		i++;
	}
	scan.name = xml.substr(name_start, i - name_start);
	char quote = '\0';
	for (; i < xml.size(); i++) {
		const char c = xml[i];
		if (quote) {
			if (c == quote) {
				quote = '\0';
			}
			continue;
		}
		if (c == '"' || c == '\'') {
			quote = c;
		} else if (c == '<') {
			return scan;
		} else if (c == '>') {
			scan.self_closing = !scan.closing && i > name_start && xml[i - 1] == '/';
			scan.is_tag = true;
			scan.end = i + 1;
			return scan;
		} else if (scan.closing && !std::isspace(static_cast<unsigned char>(c))) {
			// An end tag carries nothing but its name.
			return scan;
		}
	}
	return scan;
}

//! Repairs the data-level defects seen in BI Publisher output: a stray '&', a
//! control character, and a '<' inside a value -- a table described as
//! "a dictionary of <area_id, date> combinations" arrives with the brackets
//! unescaped, and that is data, not markup.
//!
//! The document's shape is what makes the last one decidable: ROWSET holds
//! ROWs, a ROW holds one element per column, and a column holds text and
//! nothing else. So inside a column, the only '<' that is markup is the
//! column's own end tag; every other one is escaped. Outside a column the
//! text is left alone.
//!
//! Document structure is deliberately not repaired: a truncated response must
//! remain an error rather than become an apparently complete result.
std::string SanitizeInnerXml(const std::string &xml) {
	std::string sanitized;
	sanitized.reserve(xml.size());
	std::vector<std::string> open;
	// Inside a column: the element on top of the stack is a child of a ROW.
	const auto in_column = [&]() { return open.size() >= 2 && open[open.size() - 2] == "ROW"; };

	for (size_t i = 0; i < xml.size(); i++) {
		const auto byte = static_cast<unsigned char>(xml[i]);
		if (byte == '<') {
			// Prolog, comment and CDATA are copied through outside a column;
			// inside one they are text, the report never writes them there.
			if (!in_column() && i + 1 < xml.size() && (xml[i + 1] == '?' || xml[i + 1] == '!')) {
				const char *terminator = xml[i + 1] == '?'                      ? "?>"
				                         : xml.compare(i, 9, "<![CDATA[") == 0 ? "]]>"
				                         : xml.compare(i, 4, "<!--") == 0      ? "-->"
				                                                                : ">";
				const auto end = xml.find(terminator, i);
				const auto stop = end == std::string::npos ? xml.size() : end + std::char_traits<char>::length(terminator);
				sanitized.append(xml, i, stop - i);
				i = stop - 1;
				continue;
			}
			const auto tag = ScanTag(xml, i);
			const bool closes_column = tag.is_tag && tag.closing && in_column() && tag.name == open.back();
			if (in_column() && !closes_column) {
				sanitized += "&lt;";
				continue;
			}
			if (!tag.is_tag) {
				// Not inside a column and not a tag either: left for the parser
				// to report, since guessing here would hide real damage.
				sanitized.push_back('<');
				continue;
			}
			if (tag.closing) {
				if (!open.empty() && open.back() == tag.name) {
					open.pop_back();
				}
			} else if (!tag.self_closing) {
				open.push_back(tag.name);
			}
			sanitized.append(xml, i, tag.end - i);
			i = tag.end - 1;
			continue;
		}
		if (byte == '&') {
			if (!IsValidEntity(xml, i)) {
				sanitized += "&amp;";
			} else {
				sanitized.push_back('&');
			}
			continue;
		}
		// Treat bytes above ASCII as opaque UTF-8. Only forbidden C0 controls
		// can be identified safely one byte at a time.
		if (byte < 0x20 && byte != '\t' && byte != '\n' && byte != '\r') {
			continue;
		}
		sanitized.push_back(xml[i]);
	}
	return sanitized;
}

//! The rows that arrived whole from a block that was cut off: everything up to
//! the last </ROW>, closed again. Empty when no row completed. A </ROW> inside
//! a value cannot mislead this, since the value would carry it escaped.
std::string CompleteRowsOf(const std::string &xml) {
	static const std::string ROW_END = "</ROW>";
	const auto last_row_end = xml.rfind(ROW_END);
	if (last_row_end == std::string::npos) {
		return {};
	}
	return xml.substr(0, last_row_end + ROW_END.size()) + "</ROWSET>";
}

//! Reads a ROWSET by dbms_xmlgen's layout, one column per line at fixed indents.
//!
//! BI Publisher writes the values as they are, so the text is not XML: a value
//! of "<b>" or "&lt;" means exactly that, and parsing it as XML loses the first
//! and rewrites the second. A value ends at its closing tag and a line break
//! followed by the next column or the end of the row. Only a value holding that
//! very sequence is ambiguous.
class XmlgenLayout {
public:
	explicit XmlgenLayout(const std::string &text_p) : text(text_p) {
	}

	//! Whether the text has this layout, leaving the position at the first row.
	bool Detect() {
		at = text.find_first_not_of(" \t\r\n");
		if (at != std::string::npos && StartsWith("<?xml")) {
			const auto end = text.find("?>", at);
			at = end == std::string::npos ? end : text.find_first_not_of(" \t\r\n", end + 2);
		}
		if (at == std::string::npos || !StartsWith("<ROWSET")) {
			return false;
		}
		const auto end = text.find('>', at);
		if (end == std::string::npos) {
			return false;
		}
		at = end + 1;
		eol = StartsWith("\r\n") ? "\r\n" : "\n";
		return Accept(eol) && (StartsWith(" <ROW>" + eol) || StartsWith("</ROWSET>"));
	}

	//! Appends the rows. False when the text ends before the ROWSET does; rows
	//! that arrived whole are kept. Throws when it is damaged rather than cut.
	bool Read(ParsedReport &report, ColumnOrder &seen_columns) {
		while (Accept(" <ROW>" + eol)) {
			ReportRow row;
			std::vector<std::string> names;
			if (!ReadRow(row, names)) {
				return Broken();
			}
			seen_columns.Add(names);
			report.rows.push_back(std::move(row));
		}
		if (!Accept("</ROWSET>")) {
			return Broken();
		}
		// Anything after the end is damage, not a cut.
		if (text.find_first_not_of(" \t\r\n", at) != std::string::npos) {
			throw std::runtime_error("A result block of the report has text after </ROWSET> at byte " +
			                         std::to_string(at));
		}
		return true;
	}

private:
	bool StartsWith(const std::string &token, size_t offset = 0) const {
		return at + offset <= text.size() && text.compare(at + offset, token.size(), token) == 0;
	}

	bool Accept(const std::string &token) {
		if (!StartsWith(token)) {
			return false;
		}
		at += token.size();
		return true;
	}

	bool ReadRow(ReportRow &row, std::vector<std::string> &names) {
		while (!Accept(" </ROW>" + eol)) {
			if (!Accept("  <")) {
				return false;
			}
			const auto end = text.find_first_of(" />\r\n", at);
			if (end == std::string::npos || end == at) {
				return false;
			}
			const auto name = text.substr(at, end - at);
			at = end;
			std::string value;
			if (!Accept(" xsi:nil = \"true\"/>" + eol) && !Accept(" xsi:nil=\"true\"/>" + eol) && !Accept("/>" + eol)) {
				if (!Accept(">")) {
					return false;
				}
				const auto close = "</" + name + ">" + eol;
				const auto start = at;
				for (;; at++) {
					at = text.find(close, at);
					if (at == std::string::npos) {
						at = text.size();
						return false;
					}
					if (StartsWith("  <", close.size()) || StartsWith(" </ROW>" + eol, close.size())) {
						break;
					}
				}
				value = text.substr(start, at - start);
				at += close.size();
			}
			if (!row.emplace(name, std::move(value)).second) {
				ThrowDuplicateColumn(name);
			}
			names.push_back(name);
		}
		return true;
	}

	//! A block that still ends with </ROWSET> was not cut, so it is damaged.
	bool Broken() const {
		static const std::string END = "</ROWSET>";
		const auto last = text.find_last_not_of(" \t\r\n");
		if (last != std::string::npos && last + 1 >= END.size() &&
		    text.compare(last + 1 - END.size(), END.size(), END) == 0) {
			throw std::runtime_error("A result block of the report does not follow dbms_xmlgen's layout at byte " +
			                         std::to_string(at) + " of " + std::to_string(text.size()));
		}
		return false;
	}

	const std::string &text;
	std::string eol;
	size_t at = 0;
};

//! Carriage returns between the first RESULT and the last as references, which
//! the XML parser does not normalise; outside the root it takes no references.
std::string KeepCarriageReturns(const std::string &xml) {
	// Only in a RESULT's text (any prefix, any attributes), outside CDATA, where
	// a reference would be read literally: between elements and inside a tag a
	// carriage return is markup, and a reference there breaks the document.
	const auto result_tag = [&](size_t at, bool closing) -> size_t {
		// The end of <[p:]RESULT ...> or </[p:]RESULT> starting at `at`, or npos.
		size_t name = at + (closing ? 2 : 1);
		const auto end = xml.find_first_of(" \t\r\n/>", name);
		if (end == std::string::npos) {
			return std::string::npos;
		}
		// Within the tag: a search of the whole text for each one took quadratic time.
		const auto colon = std::string_view(xml).substr(name, end - name).rfind(':');
		const auto local = colon != std::string_view::npos ? name + colon + 1 : name;
		if (xml.compare(local, end - local, "RESULT") != 0 || end - local != 6) {
			return std::string::npos;
		}
		const auto close = xml.find('>', end);
		return close == std::string::npos || (!closing && xml[close - 1] == '/') ? std::string::npos : close;
	};
	std::string kept;
	kept.reserve(xml.size());
	bool in_result = false;
	for (size_t i = 0; i < xml.size(); i++) {
		const char c = xml[i];
		if (c == '<') {
			const bool closing = i + 1 < xml.size() && xml[i + 1] == '/';
			const auto tag_end = result_tag(i, closing);
			if (tag_end != std::string::npos) {
				in_result = !closing;
				kept.append(xml, i, tag_end - i + 1);
				i = tag_end;
				continue;
			}
			if (in_result && xml.compare(i, 9, "<![CDATA[") == 0) {
				const auto cdata_end = xml.find("]]>", i);
				const auto stop = cdata_end == std::string::npos ? xml.size() : cdata_end + 3;
				kept.append(xml, i, stop - i);
				i = stop - 1;
				continue;
			}
		}
		if (c == '\r' && in_result) {
			kept += "&#13;";
		} else {
			kept.push_back(c);
		}
	}
	return kept;
}

//! A window of the text around the line the parser complained about, with the
//! line breaks made visible. A parse error names a line and nothing else, and
//! the line is inside a document nobody else ever sees -- this is the only way
//! for anyone to learn what is actually there.
std::string Excerpt(const std::string &text, int line) {
	size_t at = 0;
	for (int current = 1; current < line && at < text.size(); current++) {
		const auto next = text.find('\n', at);
		if (next == std::string::npos) {
			break;
		}
		at = next + 1;
	}
	constexpr size_t RADIUS = 240;
	const auto from = at > RADIUS ? at - RADIUS : 0;
	auto window = text.substr(from, std::min(text.size() - from, 2 * RADIUS));
	std::string shown;
	shown.reserve(window.size());
	for (const char c : window) {
		if (c == '\n') {
			shown += "\\n";
		} else if (c == '\r') {
			shown += "\\r";
		} else if (c == '\t') {
			shown += "\\t";
		} else {
			shown.push_back(c);
		}
	}
	return shown;
}

bool HasInvalidXml10Control(const std::string &xml) {
	for (const auto value : xml) {
		const auto byte = static_cast<unsigned char>(value);
		if (byte < 0x20 && byte != '\t' && byte != '\n' && byte != '\r') {
			return true;
		}
	}
	return false;
}

} // namespace

std::string ExtractReportXML(const std::string &soap_xml) {
	tx2::XMLDocument doc;
	if (doc.Parse(soap_xml.c_str()) != tx2::XML_SUCCESS) {
		throw std::runtime_error("Failed to parse SOAP XML");
	}
	auto envelope = FindChild(doc, "Envelope");
	if (!envelope) {
		throw std::runtime_error("Missing SOAP Envelope");
	}
	auto body = FindChild(*envelope, "Body");
	if (!body) {
		throw std::runtime_error("Missing SOAP Body");
	}
	auto report_bytes = FindDescendant(*body, "reportBytes");
	if (!report_bytes || !report_bytes->GetText()) {
		throw std::runtime_error("Missing reportBytes in response");
	}
	// The explicit std::string is load-bearing: base64.h only declares its
	// string_view overloads under C++17, so a bare const char* is ambiguous.
	// std::string is the overload that was selected before this target left
	// C++11, so decoding behaviour is unchanged.
	// Whitespace in the element is wrapping, not data; and a length the decoder
	// cannot take is a damaged response, reported like any other.
	try {
		// Any whitespace is wrapping (CRLF too), not data.
		std::string encoded;
		for (const char *c = report_bytes->GetText(); *c; c++) {
			if (!std::isspace(static_cast<unsigned char>(*c))) {
				encoded.push_back(*c);
			}
		}
		return base64_decode(encoded, false);
	} catch (const std::logic_error &error) {
		throw std::runtime_error(std::string("The report's reportBytes are not base64: ") + error.what());
	}
}

std::optional<std::string> SoapElementText(const std::string &soap_xml, const std::string &local_name) {
	tx2::XMLDocument doc;
	if (doc.Parse(soap_xml.c_str()) != tx2::XML_SUCCESS) {
		return std::nullopt;
	}
	const auto element = FindDescendant(doc, local_name);
	const char *text = element ? element->GetText() : nullptr;
	return text ? std::optional<std::string>(text) : std::nullopt;
}

void ThrowDuplicateColumn(const std::string &name) {
	throw QueryRejectedError("The result has two columns named " + name + "; give them aliases");
}

ParsedReport ParseRows(const std::string &xml) {
	if (IsJsonReport(xml)) {
		return ParseJsonReport(xml);
	}
	tx2::XMLDocument doc;
	if (doc.Parse(KeepCarriageReturns(xml).c_str()) != tx2::XML_SUCCESS) {
		throw std::runtime_error("Bad report XML");
	}
	std::vector<tx2::XMLElement *> result_elements;
	CollectResultElements(doc, result_elements);
	if (result_elements.empty()) {
		// No rows come as an empty <G_1> beside the parameters. Anything else here is
		// not a result, and read as one it would end a scan as if at its last page.
		const auto *root = doc.RootElement();
		if (!root || LocalName(*root) != "DATA_DS") {
			throw std::runtime_error("The report returned something other than a data set: " + json::Utf8Prefix(xml, 200));
		}
		for (auto child = root->FirstChildElement(); child; child = child->NextSiblingElement()) {
			const auto name = LocalName(*child);
			const char *text = child->GetText();
			if (name.rfind("P_", 0) != 0 && name.rfind("p_", 0) != 0 &&
			    (child->FirstChildElement() || (text && !IsBlank(text)))) {
				throw std::runtime_error("The report returned <" + name + "> where its rows belong" +
				                         (text ? ": " + json::Utf8Prefix(text, 200) : std::string()));
			}
		}
	}

	ParsedReport report;
	// Tracks which names have been recorded; `report.columns` keeps the order.
	ColumnOrder seen_columns;
	for (auto result_element : result_elements) {
		const char *inner = result_element->GetText();
		// A block with no text is a result set with no rows, which is an answer
		// rather than a problem.
		if (!inner || IsBlank(inner)) {
			continue;
		}
		// The text of <RESULT> is a whole escaped document, not child nodes.
		tx2::XMLDocument inner_doc;
		const std::string inner_xml(inner);
		XmlgenLayout layout(inner_xml);
		if (layout.Detect()) {
			const auto rows_before = report.rows.size();
			if (!layout.Read(report, seen_columns)) {
				if (report.rows.size() == rows_before) {
					throw std::runtime_error(
					    "The report's response was cut off before its first row was complete (" +
					    std::to_string(inner_xml.size()) +
					    " bytes arrived). One row is larger than the report returns in a single response; "
					    "select fewer or narrower columns");
				}
				report.truncated = true;
				report.truncated_at_bytes = inner_xml.size();
			}
			continue;
		}
		const auto strict_result = inner_doc.Parse(inner);
		// tinyxml2 accepts some forbidden C0 controls despite XML 1.0. Treat
		// that as a failed strict validation so they cannot leak into values.
		const bool invalid_control = HasInvalidXml10Control(inner_xml);
		if (strict_result != tx2::XML_SUCCESS || invalid_control) {
			const std::string strict_error =
			    invalid_control ? "forbidden XML 1.0 control character" : inner_doc.ErrorStr();
			const auto sanitized = SanitizeInnerXml(inner_xml);
			inner_doc.Clear();
			if (inner_doc.Parse(sanitized.c_str()) != tx2::XML_SUCCESS) {
				const std::string sanitized_error = inner_doc.ErrorStr();
				const int failed_line = inner_doc.ErrorLineNum();
				// The report has a limit on how much one response carries, and
				// when it is reached the block simply stops -- mid-element, with
				// no indication that anything is missing. That is what this
				// usually is. The rows before the cut are intact, so they are
				// kept and the block is marked, which lets a caller that pages
				// by the rows it received carry on from the right place. Only
				// complete rows are kept: a cut anywhere else still fails, so a
				// block damaged in the middle is not passed off as whole.
				// A block that ends with </ROWSET> was not cut: it is damaged
				// in the middle, and its rows before the damage are not the result.
				// Asked of the block as it came: the repair escapes a </ROWSET> it
				// finds inside an unclosed value.
				const auto last = inner_xml.find_last_not_of(" \t\r\n");
				const bool ends_properly =
				    last != std::string::npos && last >= 8 && inner_xml.compare(last - 8, 9, "</ROWSET>") == 0;
				const auto complete = ends_properly ? std::string() : CompleteRowsOf(sanitized);
				inner_doc.Clear();
				if (complete.empty() || inner_doc.Parse(complete.c_str()) != tx2::XML_SUCCESS) {
					if (complete.empty() && !ends_properly && sanitized.find("<ROW>") != std::string::npos) {
						throw std::runtime_error(
						    "The report's response was cut off before its first row was complete (" +
						    std::to_string(sanitized.size()) +
						    " bytes arrived). One row is larger than the report returns in a single response; "
						    "select fewer or narrower columns");
					}
					// Skipping it would hand back the rows of the blocks that did
					// parse and call that the answer. A report that arrives
					// structurally damaged has to be reported as damaged: a
					// partial result that looks whole is the one failure the
					// caller cannot detect.
					const std::string rows_state =
					    complete.empty() ? "no complete row" : "the rows before the last </ROW> do not parse either";
					throw std::runtime_error(
					    std::string("A result block of the report is not valid XML after conservative sanitization: ") +
					    sanitized_error + " (initial parse: " + strict_error + "). The block is " +
					    std::to_string(sanitized.size()) + " bytes, " +
					    (ends_properly ? "ends with </ROWSET>" : "does not end with </ROWSET>") + ", " + rows_state +
					    ".\nAround line " + std::to_string(failed_line) + ": " + Excerpt(sanitized, failed_line));
				}
				report.truncated = true;
				report.truncated_at_bytes = inner_xml.size();
			}
		}
		auto rowset = FindChild(inner_doc, "ROWSET");
		if (!rowset) {
			throw std::runtime_error("A result block of the report holds no ROWSET element");
		}
		for (auto row = rowset->FirstChildElement("ROW"); row; row = row->NextSiblingElement("ROW")) {
			ReportRow parsed;
			std::vector<std::string> names;
			for (auto col = row->FirstChildElement(); col; col = col->NextSiblingElement()) {
				auto name = LocalName(*col);
				const auto text = ColumnText(*col);
				if (!parsed.emplace(name, text).second) {
					ThrowDuplicateColumn(name);
				}
				names.push_back(std::move(name));
			}
			seen_columns.Add(names);
			report.rows.push_back(std::move(parsed));
		}
	}
	report.columns = seen_columns.Sorted();
	return report;
}

std::optional<std::string> ColumnSplittingATie(const ParsedReport &before, const ParsedReport &after,
                                               const std::vector<std::string> &order) {
	if (order.empty() || before.rows.empty() || after.rows.empty()) {
		return std::nullopt;
	}
	// Absent is NULL, and so is empty unless it can only be an empty CLOB.
	const auto value = [](const ParsedReport &page, const ReportRow &row,
	                      const std::string &column) -> std::optional<std::string> {
		const auto entry = row.find(column);
		if (entry == row.end() || (entry->second.empty() && !page.empty_is_text)) {
			return std::nullopt;
		}
		return entry->second;
	};
	const auto &edge = before.rows.back();
	const auto tied = [&](const ParsedReport &page, const ReportRow &row) {
		for (const auto &column : order) {
			if (value(page, row, column) != value(before, edge, column)) {
				return false;
			}
		}
		return true;
	};
	if (!tied(after, after.rows.front())) {
		return std::nullopt;
	}
	// Equal rows do not make it safe: a, a, b tied, read as a, a then a again,
	// looks like equal rows and has lost b. Only a column the order covers
	// can tell the rows of a tie apart, so any other column is the risk.
	for (const auto *page : {&before, &after}) {
		for (const auto &column : page->columns) {
			if (std::find(order.begin(), order.end(), column) == order.end()) {
				return column;
			}
		}
	}
	return std::nullopt;
}

} // namespace ofquack

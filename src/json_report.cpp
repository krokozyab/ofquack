#include "ofquack/json_report.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ofquack {

namespace {

//! The payload ended where more was due: a cut-off response, not a damaged one.
struct UnexpectedEnd : public std::runtime_error {
	UnexpectedEnd() : std::runtime_error("The report's response was cut off") {
	}
};

bool IsDigit(char c) {
	return c >= '0' && c <= '9';
}

//! -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? -- "---" or "1.2.3" is no number.
bool IsJsonNumber(const std::string &text) {
	size_t i = 0;
	const auto digits = [&]() {
		const auto start = i;
		while (i < text.size() && IsDigit(text[i])) {
			i++;
		}
		return i - start;
	};
	if (i < text.size() && text[i] == '-') {
		i++;
	}
	const auto whole = digits();
	if (whole == 0 || (whole > 1 && text[i - whole] == '0')) {
		return false;
	}
	if (i < text.size() && text[i] == '.') {
		i++;
		if (digits() == 0) {
			return false;
		}
	}
	if (i < text.size() && (text[i] == 'e' || text[i] == 'E')) {
		i++;
		if (i < text.size() && (text[i] == '+' || text[i] == '-')) {
			i++;
		}
		if (digits() == 0) {
			return false;
		}
	}
	return i == text.size();
}

void AppendUtf8(std::string &out, uint32_t code) {
	if (code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
		code = 0xFFFD;
	}
	if (code < 0x80) {
		out.push_back(static_cast<char>(code));
	} else if (code < 0x800) {
		out.push_back(static_cast<char>(0xC0 | (code >> 6)));
		out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
	} else if (code < 0x10000) {
		out.push_back(static_cast<char>(0xE0 | (code >> 12)));
		out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
	} else {
		out.push_back(static_cast<char>(0xF0 | (code >> 18)));
		out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
	}
}

class Cursor {
public:
	explicit Cursor(const std::string &text_p, size_t at_p = 0) : text(text_p), at(at_p) {
	}

	char Peek() const {
		if (at >= text.size()) {
			throw UnexpectedEnd();
		}
		return text[at];
	}
	char Next() {
		const char c = Peek();
		at++;
		return c;
	}
	std::optional<std::string> ReadAnyValue() {
		return ReadValue();
	}
	bool StartsWithEnd() const {
		return at >= text.size();
	}
	bool StartsWith(const std::string &token) const {
		return text.compare(at, token.size(), token) == 0;
	}
	bool Accept(const std::string &token) {
		if (!StartsWith(token)) {
			return false;
		}
		at += token.size();
		return true;
	}
	void Expect(const std::string &token) {
		if (Accept(token)) {
			return;
		}
		// A token the text ends inside of was cut off; anything else is damage.
		if (CutInside(token)) {
			throw UnexpectedEnd();
		}
		Fail(token);
	}
	bool CutInside(const std::string &token) const {
		return text.size() - at < token.size() && token.compare(0, text.size() - at, text, at, std::string::npos) == 0;
	}
	[[noreturn]] void Fail(const std::string &wanted) const {
		throw std::runtime_error("Malformed JSON report: expected " + wanted + " at byte " + std::to_string(at));
	}
	void SkipSpace() {
		while (at < text.size() && std::isspace(static_cast<unsigned char>(text[at]))) {
			at++;
		}
	}
	using Object = std::vector<std::pair<std::string, std::optional<std::string>>>;

	//! Per member ReadObject read last: s string, n number, b boolean, z null,
	//! o object or array.
	std::vector<char> kinds;

	//! One JSON object as column and text, a NULL as no text.
	Object ReadObject() {
		kinds.clear();
		Object object;
		Expect("{");
		SkipSpace();
		if (Accept("}")) {
			return object;
		}
		for (;;) {
			SkipSpace();
			auto name = ReadString();
			SkipSpace();
			Expect(":");
			SkipSpace();
			kinds.push_back(Kind(Peek()));
			auto value = ReadValue();
			object.emplace_back(std::move(name), std::move(value));
			SkipSpace();
			const char c = Next();
			if (c == '}') {
				return object;
			}
			if (c != ',') {
				Fail("',' or '}'");
			}
		}
	}

private:
	static char Kind(char first) {
		switch (first) {
		case '"':
			return 's';
		case '{':
		case '[':
			return 'o';
		case 'n':
			return 'z';
		case 't':
		case 'f':
			return 'b';
		default:
			return 'n';
		}
	}

	std::optional<std::string> ReadValue() {
		switch (Peek()) {
		case '"':
			return ReadString();
		case '{':
		case '[':
			return ReadNested();
		case 'n':
			Expect("null");
			return std::nullopt;
		case 't':
			Expect("true");
			return "true";
		case 'f':
			Expect("false");
			return "false";
		default:
			break;
		}
		std::string number;
		while (IsDigit(Peek()) || std::string("+-.eE").find(Peek()) != std::string::npos) {
			number.push_back(Next());
		}
		if (!IsJsonNumber(number)) {
			Fail("a value");
		}
		return OracleNumberText(number);
	}

	uint32_t ReadHex4() {
		uint32_t code = 0;
		for (int i = 0; i < 4; i++) {
			const char c = Next();
			if (!std::isxdigit(static_cast<unsigned char>(c))) {
				Fail("a hex digit");
			}
			code = code * 16 + static_cast<uint32_t>(IsDigit(c) ? c - '0' : (c | 0x20) - 'a' + 10);
		}
		return code;
	}

	std::string ReadString() {
		Expect("\"");
		std::string out;
		for (;;) {
			const char c = Next();
			if (c == '"') {
				return out;
			}
			if (c != '\\') {
				out.push_back(c);
				continue;
			}
			const char e = Next();
			switch (e) {
			case '"':
			case '\\':
			case '/':
				out.push_back(e);
				break;
			case 'b':
				out.push_back('\b');
				break;
			case 'f':
				out.push_back('\f');
				break;
			case 'n':
				out.push_back('\n');
				break;
			case 'r':
				out.push_back('\r');
				break;
			case 't':
				out.push_back('\t');
				break;
			case 'u': {
				auto code = ReadHex4();
				// A lone high surrogate before a valid pair must not take the
				// pair's high half with it: each high one tries the next escape.
				while (code >= 0xD800 && code <= 0xDBFF && Accept("\\u")) {
					const auto low = ReadHex4();
					if (low >= 0xDC00 && low <= 0xDFFF) {
						code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
						break;
					}
					AppendUtf8(out, code);
					code = low;
				}
				AppendUtf8(out, code);
				break;
			}
			default:
				Fail("an escape");
			}
		}
	}

	//! A JSON column (FORMAT JSON), as its JSON text.
	std::string ReadNested() {
		std::string out;
		int depth = 0;
		bool in_string = false;
		for (;;) {
			const char c = Next();
			out.push_back(c);
			if (in_string) {
				if (c == '\\') {
					out.push_back(Next());
				} else if (c == '"') {
					in_string = false;
				}
			} else if (c == '"') {
				in_string = true;
			} else if (c == '{' || c == '[') {
				depth++;
			} else if ((c == '}' || c == ']') && --depth == 0) {
				return out;
			}
		}
	}

	const std::string &text;
	size_t at;
};

//! False when the column is known already.
bool AddColumn(ParsedReport &report, std::unordered_set<std::string> &known, const std::string &name) {
	if (!known.insert(name).second) {
		return false;
	}
	report.columns.push_back(name);
	return true;
}

//! The object in <element>…</element>.
Cursor::Object ReadElement(Cursor &cursor, const std::string &element) {
	cursor.SkipSpace();
	if (cursor.Accept("<" + element + "/>") || cursor.Accept("<" + element + " xsi:nil=\"true\"/>") ||
	    cursor.Accept("<" + element + " xsi:nil = \"true\"/>")) {
		return {};
	}
	if (cursor.CutInside("<" + element + " xsi:nil=\"true\"/>") || cursor.CutInside("<" + element + " xsi:nil = \"true\"/>") ||
	    cursor.CutInside("<" + element + "/>")) {
		throw UnexpectedEnd();
	}
	cursor.Expect("<" + element + ">");
	cursor.SkipSpace();
	auto object = cursor.ReadObject();
	cursor.SkipSpace();
	cursor.Expect("</" + element + ">");
	return object;
}

//! Steps into data set `name`; false when it is empty or absent.
bool EnterDataSet(Cursor &cursor, const std::string &name) {
	cursor.SkipSpace();
	if (cursor.Accept("<" + name + "/>") || cursor.Accept("<" + name + " xsi:nil=\"true\"/>") ||
	    cursor.Accept("<" + name + " xsi:nil = \"true\"/>")) {
		return false;
	}
	return cursor.Accept("<" + name + ">");
}

//! Steps into the next ROW of data set `name`; false at its end.
bool EnterRow(Cursor &cursor, const std::string &name) {
	cursor.SkipSpace();
	if (cursor.StartsWith("</")) {
		cursor.Expect("</" + name + ">");
		return false;
	}
	cursor.Expect("<ROW>");
	return true;
}

size_t AfterRootTag(const std::string &payload) {
	const auto root = payload.find("<DATA_DS");
	const auto end = root == std::string::npos ? root : payload.find('>', root);
	if (end == std::string::npos) {
		return end;
	}
	// A data model with parameter tags writes them (<P_MODE>...) before the data
	// sets: they are stepped over whole, since a value can hold the text <DS_ROWS>.
	const auto first = payload.find_first_not_of(" \t\r\n", end + 1);
	for (auto at = first; at != std::string::npos && payload[at] == '<';
	     at = payload.find_first_not_of(" \t\r\n", at)) {
		const auto name_end = payload.find_first_of(" \t\r\n/>", at + 1);
		const auto open_end = payload.find('>', at);
		if (name_end == std::string::npos || open_end == std::string::npos) {
			break;
		}
		const auto name = payload.substr(at + 1, name_end - at - 1);
		if (name == "DS_COLS" || name == "DS_ROWS") {
			return at;
		}
		if (payload[open_end - 1] == '/') {
			at = open_end + 1;
			continue;
		}
		const auto close = "</" + name + ">";
		const auto closed = name.empty() ? std::string::npos : payload.find(close, open_end);
		if (closed == std::string::npos) {
			break;
		}
		at = closed + close.size();
	}
	return first;
}

} // namespace

bool IsJsonReport(const std::string &payload) {
	const auto at = AfterRootTag(payload);
	const auto after = at == std::string::npos || at + 8 >= payload.size() ? '>' : payload[at + 8];
	return at != std::string::npos && (after == '>' || after == '/' || after == ' ') &&
	       (payload.compare(at, 8, "<DS_COLS") == 0 || payload.compare(at, 8, "<DS_ROWS") == 0);
}

ParsedReport ParseJsonReport(const std::string &payload) {
	ParsedReport report;
	report.empty_is_text = true;
	const auto start = AfterRootTag(payload);
	if (start == std::string::npos) {
		throw std::runtime_error("Malformed JSON report: no DATA_DS element");
	}
	Cursor cursor(payload, start);
	std::unordered_set<std::string> known_columns;
	try {
		if (EnterDataSet(cursor, "DS_COLS")) {
			while (EnterRow(cursor, "DS_COLS")) {
				for (const auto &column : ReadElement(cursor, "C")) {
					if (!AddColumn(report, known_columns, column.first)) {
						ThrowDuplicateColumn(column.first);
					}
				}
				cursor.SkipSpace();
				cursor.Expect("</ROW>");
			}
		}
		if (EnterDataSet(cursor, "DS_ROWS")) {
			while (EnterRow(cursor, "DS_ROWS")) {
				ReportRow row;
				std::unordered_set<std::string> nulls;
				for (auto &value : ReadElement(cursor, "J")) {
					AddColumn(report, known_columns, value.first);
					const bool known = row.count(value.first) != 0 || nulls.count(value.first) != 0;
					if (!value.second && !known) {
						nulls.insert(value.first);
						continue;
					}
					if (known) {
						ThrowDuplicateColumn(value.first);
					}
					row.emplace(value.first, std::move(*value.second));
				}
				cursor.SkipSpace();
				cursor.Expect("</ROW>");
				report.rows.push_back(std::move(row));
			}
		}
		cursor.SkipSpace();
		cursor.Expect("</DATA_DS>");
	} catch (const UnexpectedEnd &) {
		// The rows before the cut arrived whole, as in ParseRows.
		if (report.rows.empty()) {
			throw std::runtime_error("The report's response was cut off before its first row was complete (" +
			                         std::to_string(payload.size()) + " bytes arrived)");
		}
		report.truncated = true;
		report.truncated_at_bytes = payload.size();
	}
	return report;
}

std::vector<std::pair<std::string, std::optional<std::string>>> ReadJsonObject(const std::string &text,
                                                                               std::vector<char> *kinds) {
	const auto start = text.find_first_not_of(" \t\r\n");
	try {
		Cursor cursor(text, start == std::string::npos ? text.size() : start);
		auto object = cursor.ReadObject();
		if (kinds) {
			*kinds = cursor.kinds;
		}
		cursor.SkipSpace();
		if (cursor.StartsWithEnd()) {
			return object;
		}
		cursor.Fail("the end of the object");
	} catch (const UnexpectedEnd &) {
		throw std::runtime_error("Malformed JSON: it ends inside an object");
	}
}

std::vector<std::optional<std::string>> ReadJsonArray(const std::string &text) {
	const auto start = text.find_first_not_of(" \t\r\n");
	std::vector<std::optional<std::string>> values;
	try {
		Cursor cursor(text, start == std::string::npos ? text.size() : start);
		cursor.Expect("[");
		cursor.SkipSpace();
		if (cursor.Accept("]")) {
			return values;
		}
		for (;;) {
			cursor.SkipSpace();
			values.push_back(cursor.ReadAnyValue());
			cursor.SkipSpace();
			const char c = cursor.Next();
			if (c == ']') {
				cursor.SkipSpace();
				if (!cursor.StartsWithEnd()) {
					cursor.Fail("the end of the array");
				}
				return values;
			}
			if (c != ',') {
				cursor.Fail("',' or ']'");
			}
		}
	} catch (const UnexpectedEnd &) {
		throw std::runtime_error("Malformed JSON: it ends inside an array");
	}
}

std::string OracleNumberText(const std::string &token) {
	size_t at = 0;
	const bool negative = token[0] == '-';
	if (negative || token[0] == '+') {
		at++;
	}
	std::string digits;
	int64_t point = -1;
	for (; at < token.size() && (IsDigit(token[at]) || (token[at] == '.' && point < 0)); at++) {
		if (token[at] == '.') {
			point = static_cast<int64_t>(digits.size());
		} else {
			digits.push_back(token[at]);
		}
	}
	if (point < 0) {
		point = static_cast<int64_t>(digits.size());
	}
	if (digits.empty()) {
		return token;
	}
	if (at < token.size()) {
		// Oracle's exponents end at 125; anything past this is no NUMBER.
		const auto exponent_text = token.substr(at + 1);
		char *end = nullptr;
		const auto exponent = std::strtol(exponent_text.c_str(), &end, 10);
		if ((token[at] != 'e' && token[at] != 'E') || end == exponent_text.c_str() || *end || exponent > 400 ||
		    exponent < -400) {
			return token;
		}
		point += exponent;
	}
	if (point < 0) {
		digits.insert(0, static_cast<size_t>(-point), '0');
		point = 0;
	}
	if (static_cast<size_t>(point) > digits.size()) {
		digits.append(static_cast<size_t>(point) - digits.size(), '0');
	}
	auto whole = digits.substr(0, static_cast<size_t>(point));
	auto fraction = digits.substr(static_cast<size_t>(point));
	whole.erase(0, std::min(whole.find_first_not_of('0'), whole.size()));
	fraction.erase(fraction.find_last_not_of('0') + 1);
	if (whole.empty() && fraction.empty()) {
		return "0";
	}
	return (negative ? "-" : "") + whole + (fraction.empty() ? "" : "." + fraction);
}

} // namespace ofquack

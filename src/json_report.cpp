#include "ofquack/json_report.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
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

//! Appends the entity `name` stands for; false when it is none of XML's.
bool AppendEntity(std::string &out, const std::string &name) {
	static const std::pair<const char *, char> NAMED[] = {
	    {"quot", '"'}, {"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"apos", '\''}};
	for (const auto &entity : NAMED) {
		if (name == entity.first) {
			out.push_back(entity.second);
			return true;
		}
	}
	if (name.size() < 2 || name[0] != '#') {
		return false;
	}
	const bool hex = name[1] == 'x' || name[1] == 'X';
	const auto digits = name.substr(hex ? 2 : 1);
	const auto valid = [hex](char c) {
		return hex ? std::isxdigit(static_cast<unsigned char>(c)) != 0 : IsDigit(c);
	};
	if (digits.empty() || !std::all_of(digits.begin(), digits.end(), valid)) {
		return false;
	}
	AppendUtf8(out, static_cast<uint32_t>(std::min(0x110000UL, std::strtoul(digits.c_str(), nullptr, hex ? 16 : 10))));
	return true;
}

//! Decodes entities. `lenient` keeps an '&' that starts none, as a raw CLOB has.
std::string UnescapeXml(const std::string &text, bool lenient) {
	std::string out;
	out.reserve(text.size());
	for (size_t i = 0; i < text.size(); i++) {
		if (text[i] != '&') {
			out.push_back(text[i]);
			continue;
		}
		const auto window = text.substr(i + 1, 11);
		const auto end = window.find(';');
		if (end != std::string::npos && AppendEntity(out, window.substr(0, end))) {
			i += end + 1;
			continue;
		}
		if (!lenient) {
			throw std::runtime_error("Malformed JSON report: unknown entity at &" + window);
		}
		out.push_back('&');
	}
	return out;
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
		if (text.size() - at < token.size() && token.compare(0, text.size() - at, text, at, std::string::npos) == 0) {
			throw UnexpectedEnd();
		}
		Fail(token);
	}
	[[noreturn]] void Fail(const std::string &wanted) const {
		throw std::runtime_error("Malformed JSON report: expected " + wanted + " at byte " + std::to_string(at));
	}
	void SkipSpace() {
		while (at < text.size() && std::isspace(static_cast<unsigned char>(text[at]))) {
			at++;
		}
	}
	//! The text up to the next of `stops`, which is left unread.
	std::string Until(const char *stops) {
		const auto end = text.find_first_of(stops, at);
		if (end == std::string::npos) {
			throw UnexpectedEnd();
		}
		auto taken = text.substr(at, end - at);
		at = end;
		return taken;
	}
	//! The text up to `token`, which is consumed.
	std::string Through(const std::string &token) {
		const auto end = text.find(token, at);
		if (end == std::string::npos) {
			throw UnexpectedEnd();
		}
		auto taken = text.substr(at, end - at);
		at = end + token.size();
		return taken;
	}

	using Object = std::vector<std::pair<std::string, std::string>>;

	//! One JSON object as column and text, NULLs included as empty text.
	Object ReadObject() {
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
	std::string ReadValue() {
		switch (Peek()) {
		case '"':
			return JsonValueText(ReadString());
		case '{':
		case '[':
			return ReadNested();
		case 'n':
			Expect("null");
			return {};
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
		if (number.empty()) {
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
				if (code >= 0xD800 && code <= 0xDBFF && Accept("\\u")) {
					const auto low = ReadHex4();
					if (low >= 0xDC00 && low <= 0xDFFF) {
						code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
					} else {
						AppendUtf8(out, code);
						code = low;
					}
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

void AddColumn(ParsedReport &report, const std::string &name) {
	if (std::find(report.columns.begin(), report.columns.end(), name) == report.columns.end()) {
		report.columns.push_back(name);
	}
}

//! The object in <element>…</element>, escaped (VARCHAR2) or raw (CLOB).
Cursor::Object ReadElement(Cursor &cursor, const std::string &element) {
	cursor.SkipSpace();
	if (cursor.Accept("<" + element + "/>")) {
		return {};
	}
	cursor.Expect("<" + element + ">");
	cursor.SkipSpace();
	Cursor::Object object;
	if (cursor.StartsWith("{&")) {
		const auto text = UnescapeXml(cursor.Until("<"), false);
		Cursor inner(text);
		try {
			object = inner.ReadObject();
		} catch (const UnexpectedEnd &) {
			// Its closing tag is there, so this is damage rather than a cut.
			throw std::runtime_error("Malformed JSON report: a row ends inside its object");
		}
	} else {
		object = cursor.ReadObject();
	}
	cursor.SkipSpace();
	cursor.Expect("</" + element + ">");
	return object;
}

//! A DATE or TIMESTAMP of the RAW cursor, …T01:02:03.123+00:00, in our form.
std::string CursorValueText(std::string text) {
	if (text.size() != 29 || text[10] != 'T' || text.compare(23, 6, "+00:00") != 0) {
		return text;
	}
	static const std::string SHAPE = "dddd-dd-ddTdd:dd:dd.ddd";
	for (size_t i = 0; i < SHAPE.size(); i++) {
		if (SHAPE[i] == 'd' ? !IsDigit(text[i]) : text[i] != SHAPE[i]) {
			return text;
		}
	}
	text.resize(23);
	text[10] = ' ';
	return text;
}

//! Steps into data set `name`; false when it is empty or absent.
bool EnterDataSet(Cursor &cursor, const std::string &name) {
	cursor.SkipSpace();
	if (cursor.Accept("<" + name + "/>")) {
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

void ReadRawRow(Cursor &cursor, ParsedReport &report, ReportRow &row) {
	for (;;) {
		cursor.SkipSpace();
		if (cursor.StartsWith("</")) {
			cursor.Expect("</ROW>");
			return;
		}
		cursor.Expect("<");
		const auto name = cursor.Until("/>");
		if (name.empty()) {
			cursor.Fail("</ROW>");
		}
		std::string value;
		if (!cursor.Accept("/>")) {
			cursor.Expect(">");
			value = CursorValueText(UnescapeXml(cursor.Through("</" + name + ">"), true));
		}
		AddColumn(report, name);
		row[name] = std::move(value);
	}
}

size_t AfterRootTag(const std::string &payload) {
	const auto root = payload.find("<DATA_DS");
	const auto end = root == std::string::npos ? root : payload.find('>', root);
	return end == std::string::npos ? end : payload.find_first_not_of(" \t\r\n", end + 1);
}

} // namespace

bool IsJsonReport(const std::string &payload) {
	const auto at = AfterRootTag(payload);
	return at != std::string::npos &&
	       (payload.compare(at, 8, "<DS_COLS") == 0 || payload.compare(at, 8, "<DS_ROWS") == 0);
}

ParsedReport ParseJsonReport(const std::string &payload) {
	ParsedReport report;
	Cursor cursor(payload, AfterRootTag(payload));
	try {
		// RAW answers without names, which is what tells its rows apart.
		bool raw = true;
		if (EnterDataSet(cursor, "DS_COLS")) {
			while (EnterRow(cursor, "DS_COLS")) {
				raw = false;
				for (const auto &column : ReadElement(cursor, "C")) {
					AddColumn(report, column.first);
				}
				cursor.SkipSpace();
				cursor.Expect("</ROW>");
			}
		}
		if (EnterDataSet(cursor, "DS_ROWS")) {
			while (EnterRow(cursor, "DS_ROWS")) {
				ReportRow row;
				if (raw) {
					ReadRawRow(cursor, report, row);
				} else {
					for (auto &value : ReadElement(cursor, "J")) {
						AddColumn(report, value.first);
						row[value.first] = std::move(value.second);
					}
					cursor.SkipSpace();
					cursor.Expect("</ROW>");
				}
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

std::string JsonValueText(const std::string &text) {
	// JSON_OBJECT writes six fraction digits (nine for TIMESTAMP(9)) or none;
	// any other fraction is text that only looks like a timestamp.
	static const std::string SHAPE = "dddd-dd-ddTdd:dd:dd";
	if (text.size() < SHAPE.size()) {
		return text;
	}
	for (size_t i = 0; i < SHAPE.size(); i++) {
		if (SHAPE[i] == 'd' ? !IsDigit(text[i]) : text[i] != SHAPE[i]) {
			return text;
		}
	}
	const bool utc = text.back() == 'Z';
	auto fraction = text.substr(SHAPE.size(), text.size() - SHAPE.size() - (utc ? 1 : 0));
	if (fraction.empty()) {
		fraction = ".000000";
	} else if (fraction[0] != '.' || (fraction.size() != 7 && fraction.size() != 10) ||
	           !std::all_of(fraction.begin() + 1, fraction.end(), IsDigit)) {
		return text;
	}
	return text.substr(0, 10) + " " + text.substr(11, 8) + fraction + (utc ? " +00:00" : "");
}

std::string OracleNumberText(const std::string &token) {
	size_t at = 0;
	const bool negative = token[0] == '-';
	if (negative || token[0] == '+') {
		at++;
	}
	std::string digits;
	long point = -1;
	for (; at < token.size() && (IsDigit(token[at]) || (token[at] == '.' && point < 0)); at++) {
		if (token[at] == '.') {
			point = static_cast<long>(digits.size());
		} else {
			digits.push_back(token[at]);
		}
	}
	if (point < 0) {
		point = static_cast<long>(digits.size());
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

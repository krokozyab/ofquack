#include "ofquack/json_util.hpp"

#include <cctype>
#include <cstdint>
#include <cmath>
#include <cstdlib>
#include <locale>
#include <sstream>
#include <string>

namespace ofquack {
namespace json {

namespace {

//! Position just past the colon of `"name":`, or npos.
size_t FindFieldValue(const std::string &document, const std::string &name) {
	const auto key = "\"" + name + "\"";
	auto at = document.find(key);
	while (at != std::string::npos) {
		auto cursor = at + key.size();
		while (cursor < document.size() && std::isspace(static_cast<unsigned char>(document[cursor]))) {
			cursor++;
		}
		// Not "status" closing a key such as "foo\"status".
		if (cursor < document.size() && document[cursor] == ':' && (at == 0 || document[at - 1] != '\\')) {
			cursor++;
			while (cursor < document.size() && std::isspace(static_cast<unsigned char>(document[cursor]))) {
				cursor++;
			}
			return cursor;
		}
		// The name appeared as a value rather than a key; keep looking.
		at = document.find(key, at + 1);
	}
	return std::string::npos;
}

std::string Unescape(const std::string &escaped) {
	std::string text;
	text.reserve(escaped.size());
	for (size_t i = 0; i < escaped.size(); i++) {
		if (escaped[i] != '\\' || i + 1 >= escaped.size()) {
			text.push_back(escaped[i]);
			continue;
		}
		switch (escaped[++i]) {
		case 'n':
			text.push_back('\n');
			break;
		case 't':
			text.push_back('\t');
			break;
		case 'r':
			text.push_back('\r');
			break;
		case 'b':
			text.push_back('\b');
			break;
		case 'f':
			text.push_back('\f');
			break;
		case 'u': {
			// As UTF-8, from exactly four hex digits; a surrogate pair as the one
			// character it is, a lone half as U+FFFD.
			const auto hex4 = [&](size_t from, uint32_t &code) {
				if (from + 4 > escaped.size()) {
					return false;
				}
				code = 0;
				for (size_t k = from; k < from + 4; k++) {
					const auto c = static_cast<unsigned char>(escaped[k]);
					if (!std::isxdigit(c)) {
						return false;
					}
					code = code * 16 + static_cast<uint32_t>(std::isdigit(c) ? c - '0' : (c | 0x20) - 'a' + 10);
				}
				return true;
			};
			uint32_t code = 0;
			if (!hex4(i + 1, code)) {
				text.push_back('u');
				break;
			}
			i += 4;
			if (code >= 0xD800 && code <= 0xDBFF) {
				uint32_t low = 0;
				if (i + 2 < escaped.size() && escaped[i + 1] == '\\' && escaped[i + 2] == 'u' && hex4(i + 3, low) &&
				    low >= 0xDC00 && low <= 0xDFFF) {
					code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
					i += 6;
				} else {
					code = 0xFFFD;
				}
			} else if (code >= 0xDC00 && code <= 0xDFFF) {
				code = 0xFFFD;
			}
			if (code < 0x80) {
				text.push_back(static_cast<char>(code));
			} else if (code < 0x800) {
				text.push_back(static_cast<char>(0xC0 | (code >> 6)));
				text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
			} else if (code < 0x10000) {
				text.push_back(static_cast<char>(0xE0 | (code >> 12)));
				text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
				text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
			} else {
				text.push_back(static_cast<char>(0xF0 | (code >> 18)));
				text.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
				text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
				text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
			}
			break;
		}
		default:
			text.push_back(escaped[i]);
			break;
		}
	}
	return text;
}

} // namespace

std::string StringField(const std::string &document, const std::string &name) {
	auto cursor = FindFieldValue(document, name);
	if (cursor == std::string::npos || cursor >= document.size() || document[cursor] != '"') {
		return {};
	}
	cursor++;
	std::string escaped;
	while (cursor < document.size() && document[cursor] != '"') {
		if (document[cursor] == '\\' && cursor + 1 < document.size()) {
			escaped.push_back(document[cursor++]);
		}
		escaped.push_back(document[cursor++]);
	}
	return Unescape(escaped);
}

int64_t IntegerField(const std::string &document, const std::string &name) {
	const auto cursor = FindFieldValue(document, name);
	if (cursor == std::string::npos || cursor >= document.size()) {
		return 0;
	}
	if (document[cursor] != '-' && !std::isdigit(static_cast<unsigned char>(document[cursor]))) {
		return 0;
	}
	const auto end = document.find_first_not_of("0123456789+-.eE", cursor);
	return static_cast<int64_t>(ParseNumber(document.substr(cursor, end == std::string::npos ? end : end - cursor)));
}

std::string Utf8Prefix(const std::string &text, size_t max) {
	if (text.size() <= max) {
		return text;
	}
	size_t end = max;
	// Back over continuation bytes to the start of the character cut in two.
	while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80) {
		end--;
	}
	return text.substr(0, end);
}

std::string ValidUtf8(const std::string &text) {
	std::string out;
	out.reserve(text.size());
	for (size_t i = 0; i < text.size();) {
		const auto c = static_cast<unsigned char>(text[i]);
		const size_t length = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 0;
		bool valid = length > 0 && i + length <= text.size() && !(length == 2 && c < 0xC2);
		for (size_t k = 1; valid && k < length; k++) {
			valid = (static_cast<unsigned char>(text[i + k]) & 0xC0) == 0x80;
		}
		if (valid && length == 3) {
			const auto c1 = static_cast<unsigned char>(text[i + 1]);
			valid = !(c == 0xE0 && c1 < 0xA0) && !(c == 0xED && c1 >= 0xA0); // overlong, surrogate
		}
		if (valid && length == 4) {
			const auto c1 = static_cast<unsigned char>(text[i + 1]);
			valid = !(c == 0xF0 && c1 < 0x90) && !(c == 0xF4 && c1 >= 0x90) && c <= 0xF4;
		}
		if (valid) {
			out.append(text, i, length);
			i += length;
		} else {
			out.push_back('?');
			i++;
		}
	}
	return out;
}

double ParseNumber(const std::string &text) {
	// The classic locale: under de_DE strtod reads 1.7e9 as 1.
	std::istringstream in(text);
	in.imbue(std::locale::classic());
	double value = 0;
	in >> value;
	// The whole text, or "1700000000foo" would read as a number.
	if (!in.fail() && !in.eof()) {
		in >> std::ws;
	}
	// Whole seconds since 1970 or a count, nothing a cast could overflow on.
	if (in.fail() || !in.eof() || !std::isfinite(value) || value < -9.2e18 || value > 9.2e18) {
		return 0;
	}
	return value;
}

std::vector<std::string> ParseArray(const std::string &document) {
	std::vector<std::string> elements;
	const auto open = document.find('[');
	if (open == std::string::npos) {
		return elements;
	}

	int depth = 0;
	bool in_string = false;
	size_t element_start = std::string::npos;
	for (size_t i = open; i < document.size(); i++) {
		const char c = document[i];
		if (in_string) {
			if (c == '\\') {
				i++;
			} else if (c == '"') {
				in_string = false;
			}
			continue;
		}
		switch (c) {
		case '"':
			in_string = true;
			break;
		case '[':
		case '{':
			depth++;
			if (depth == 2 && element_start == std::string::npos) {
				element_start = i;
			}
			break;
		case ']':
		case '}':
			depth--;
			if (depth == 1 && element_start != std::string::npos) {
				elements.push_back(document.substr(element_start, i - element_start + 1));
				element_start = std::string::npos;
			}
			if (depth == 0) {
				return elements;
			}
			break;
		default:
			break;
		}
	}
	return elements;
}

std::string QuoteString(const std::string &text) {
	std::string quoted = "\"";
	for (const char c : text) {
		switch (c) {
		case '"':
			quoted += "\\\"";
			break;
		case '\\':
			quoted += "\\\\";
			break;
		case '\n':
			quoted += "\\n";
			break;
		case '\r':
			quoted += "\\r";
			break;
		case '\t':
			quoted += "\\t";
			break;
		default:
			if (static_cast<unsigned char>(c) < 0x20) {
				static const char *HEX = "0123456789abcdef";
				quoted += "\\u00";
				quoted.push_back(HEX[(c >> 4) & 0xF]);
				quoted.push_back(HEX[c & 0xF]);
			} else {
				quoted.push_back(c);
			}
			break;
		}
	}
	quoted.push_back('"');
	return quoted;
}

} // namespace json
} // namespace ofquack

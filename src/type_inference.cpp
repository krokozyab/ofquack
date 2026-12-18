#include "ofquack/type_inference.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <string>

namespace ofquack {

namespace {

bool IsDigit(char c) {
	return std::isdigit(static_cast<unsigned char>(c)) != 0;
}

bool AllDigits(const std::string &text, size_t from, size_t to) {
	if (from >= to) {
		return false;
	}
	for (size_t i = from; i < to; i++) {
		if (!IsDigit(text[i])) {
			return false;
		}
	}
	return true;
}

struct NumericShape {
	bool is_integer = false;
	bool is_decimal = false;
	size_t integer_digits = 0;
	size_t scale = 0;
};

//! Recognises the numeric shapes dbms_xmlgen emits, and rejects anything with a
//! leading zero.
NumericShape ClassifyNumeric(const std::string &value) {
	NumericShape shape;
	size_t at = 0;
	// dbms_xmlgen never writes a '+': a leading one is a phone number.
	if (at < value.size() && value[at] == '-') {
		at++;
	}
	const auto digits_start = at;
	while (at < value.size() && IsDigit(value[at])) {
		at++;
	}
	const auto integer_digits = at - digits_start;
	// Oracle writes a value below one without its integer part: dbms_xmlgen emits
	// ".84", never "0.84". Such a value has no integer digits at all, and is a
	// number exactly when a fraction follows -- which is what the whole column of
	// GL_JE_LINES.ENTERED_DR turns on.
	if (integer_digits == 0 && (at == value.size() || value[at] != '.')) {
		return shape;
	}
	// "0" itself is a number; "0123" is an identifier that happens to be digits.
	const bool leading_zero = integer_digits > 1 && value[digits_start] == '0';
	if (leading_zero) {
		return shape;
	}

	if (at == value.size()) {
		shape.is_integer = true;
		shape.integer_digits = integer_digits;
		return shape;
	}
	if (value[at] != '.') {
		return shape;
	}
	const auto fraction_start = ++at;
	if (!AllDigits(value, fraction_start, value.size())) {
		return shape;
	}
	shape.is_decimal = true;
	shape.integer_digits = integer_digits;
	shape.scale = value.size() - fraction_start;
	return shape;
}

int Number(const std::string &value, size_t from, size_t to) {
	return std::atoi(value.substr(from, to - from).c_str());
}

bool LooksLikeDate(const std::string &value) {
	// YYYY-MM-DD, with a month and day that exist: a cast refuses 1234-56-78,
	// and every row of the column would become NULL.
	if (!(value.size() == 10 && AllDigits(value, 0, 4) && value[4] == '-' && AllDigits(value, 5, 7) &&
	      value[7] == '-' && AllDigits(value, 8, 10))) {
		return false;
	}
	const int year = Number(value, 0, 4);
	const int month = Number(value, 5, 7);
	const int day = Number(value, 8, 10);
	if (year <= 0 || month < 1 || month > 12 || day < 1) {
		return false;
	}
	// 2024-02-31 is no date either: the cast would make every row of it NULL.
	static const int DAYS[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
	return day <= DAYS[month - 1] + (month == 2 && leap ? 1 : 0);
}

bool LooksLikeTimestamp(const std::string &value) {
	// YYYY-MM-DD[T ]HH:MM:SS, then only a fraction and a zone: a log line that
	// starts with a time is text.
	if (value.size() < 19 || !LooksLikeDate(value.substr(0, 10))) {
		return false;
	}
	if (value[10] != 'T' && value[10] != ' ') {
		return false;
	}
	if (!(AllDigits(value, 11, 13) && value[13] == ':' && AllDigits(value, 14, 16) && value[16] == ':' &&
	      AllDigits(value, 17, 19) && Number(value, 11, 13) < 24 && Number(value, 14, 16) < 60 &&
	      Number(value, 17, 19) < 60)) {
		return false;
	}
	// Then a fraction of at most six digits and nothing else. A zone is text: a
	// TIMESTAMP would drop the offset and make different moments equal; more
	// digits than microseconds would be cut off.
	size_t at = 19;
	if (at < value.size() && value[at] == '.') {
		const auto start = ++at;
		while (at < value.size() && IsDigit(value[at])) {
			at++;
		}
		if (at == start || at - start > 6) {
			return false;
		}
	}
	// Z is UTC, which a TIMESTAMP keeps as it is: every value of the column says
	// the same zone. Only an offset that varies is lost.
	return at == value.size() || (value[at] == 'Z' && at + 1 == value.size());
}

} // namespace

InferredColumn InferColumnType(const std::vector<std::string> &samples) {
	bool saw_value = false;
	bool all_integer = true;
	bool all_bigint = true;
	bool all_decimal = true;
	bool all_date = true;
	bool all_timestamp = true;
	size_t max_scale = 0;
	size_t max_integer_digits = 0;

	for (const auto &value : samples) {
		if (value.empty()) {
			continue; // an empty value fits any type
		}
		saw_value = true;

		const auto numeric = ClassifyNumeric(value);
		// Nine digits always fit INT32; ten to eighteen always fit INT64.
		all_integer = all_integer && numeric.is_integer && numeric.integer_digits <= 9;
		all_bigint = all_bigint && numeric.is_integer && numeric.integer_digits <= 18;
		all_decimal = all_decimal && (numeric.is_decimal || numeric.is_integer);
		if (numeric.is_decimal) {
			max_scale = std::max(max_scale, numeric.scale);
		}
		// A lone 0 before the point takes no room of its own.
		const bool zero = value[value[0] == '-' || value[0] == '+' ? 1 : 0] == '0';
		max_integer_digits = std::max(max_integer_digits, zero ? 0 : numeric.integer_digits);

		all_date = all_date && LooksLikeDate(value);
		all_timestamp = all_timestamp && LooksLikeTimestamp(value);

		if (!all_integer && !all_bigint && !all_decimal && !all_date && !all_timestamp) {
			break; // nothing left to narrow
		}
	}

	if (!saw_value) {
		return {InferredType::VARCHAR, 0};
	}
	// Narrowest first, so a column of small integers is not widened to DECIMAL.
	if (all_integer) {
		return {InferredType::INTEGER, 0};
	}
	if (all_bigint) {
		return {InferredType::BIGINT, 0};
	}
	// DECIMAL(38, scale) has room for 38 digits on both sides of the point. A
	// NUMBER that needs more would be read as NULL or rounded, so it stays text.
	if (all_decimal && max_integer_digits + max_scale <= 38) {
		return {InferredType::DECIMAL, static_cast<uint8_t>(max_scale)};
	}
	// Checked after the numeric shapes: a date can never look like a number.
	if (all_timestamp) {
		return {InferredType::TIMESTAMP, 0};
	}
	if (all_date) {
		return {InferredType::DATE, 0};
	}
	return {InferredType::VARCHAR, 0};
}

} // namespace ofquack

#include "ofquack/sql_text.hpp"

#include <cctype>

namespace ofquack {

namespace {

enum class State { CODE, STRING, QUOTED_IDENT, LINE_COMMENT, BLOCK_COMMENT, HINT, LINE_HINT };

bool IsIdentifierChar(char c) {
	const auto uc = static_cast<unsigned char>(c);
	return std::isalnum(uc) || c == '_' || c == '$' || c == '#';
}

bool EqualsIgnoringCase(char a, char b) {
	return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
}

//! End of the q'[...]' literal starting at `at`, or 0 when none does. Nothing
//! inside it is special but its own closing delimiter and quote.
size_t AlternativeQuoteEnd(const std::string &sql, size_t at) {
	if ((sql[at] != 'q' && sql[at] != 'Q') || at + 2 >= sql.size() || sql[at + 1] != '\'' ||
	    std::isspace(static_cast<unsigned char>(sql[at + 2]))) {
		return 0;
	}
	// nq'[...]' is the national spelling; after any other letter this is a name.
	const bool national = at > 0 && (sql[at - 1] == 'n' || sql[at - 1] == 'N');
	const auto start = national ? at - 1 : at;
	if (start > 0 && IsIdentifierChar(sql[start - 1])) {
		return 0;
	}
	// The delimiter is one character, which can be several bytes of UTF-8.
	auto length = size_t(1);
	while (at + 2 + length < sql.size() && (static_cast<unsigned char>(sql[at + 2]) & 0xC0) == 0xC0 &&
	       (static_cast<unsigned char>(sql[at + 2 + length]) & 0xC0) == 0x80) {
		length++;
	}
	auto close = sql.substr(at + 2, length);
	static const std::string OPENING = "[{(<";
	static const std::string CLOSING = "]})>";
	const auto bracket = OPENING.find(close);
	if (bracket != std::string::npos) {
		close = CLOSING.substr(bracket, 1);
	}
	const auto end = sql.find(close + "'", at + 2 + length);
	return end == std::string::npos ? sql.size() : end + close.size() + 1;
}

//! Walks the statement, calling `visit(state, index)` for every character with
//! the state it belongs to. Both NormalizeSql and FindKeyword need the same
//! lexing; writing it twice is how the two drift apart.
template <typename Visitor>
void Lex(const std::string &sql, Visitor &&visit) {
	State state = State::CODE;
	// The last word of code before here, comments skipped: a hint follows
	// SELECT and its kin, and "-- note\n/*+ x */" after a SELECT is still one.
	std::string word;
	std::string last_word;
	const auto end_word = [&]() {
		if (!word.empty()) {
			last_word = word;
			word.clear();
		}
	};
	const auto after_hint_keyword = [&]() {
		end_word();
		return last_word == "SELECT" || last_word == "INSERT" || last_word == "UPDATE" || last_word == "DELETE" ||
		       last_word == "MERGE";
	};
	size_t i = 0;
	while (i < sql.size()) {
		const char c = sql[i];
		const char next = i + 1 < sql.size() ? sql[i + 1] : '\0';
		switch (state) {
		case State::CODE:
			if (IsIdentifierChar(c)) {
				word.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
			} else {
				// A comment ends a word too (ALL/* x */SELECT is two), but is skipped
				// for the last word, which a hint after it looks at.
				end_word();
				if (!std::isspace(static_cast<unsigned char>(c)) && !((c == '-' && next == '-') || (c == '/' && next == '*'))) {
					last_word.clear();
				}
			}
			if (const auto quoted_end = AlternativeQuoteEnd(sql, i)) {
				for (; i < quoted_end; i++) {
					visit(State::STRING, i);
				}
				continue;
			}
			if (c == '\'') {
				state = State::STRING;
			} else if (c == '"') {
				state = State::QUOTED_IDENT;
			} else if (c == '-' && next == '-') {
				// --+ after SELECT is Oracle's one-line hint, kept like /*+ */.
				const bool hint = i + 2 < sql.size() && sql[i + 2] == '+' && after_hint_keyword();
				state = hint ? State::LINE_HINT : State::LINE_COMMENT;
				visit(state, i);
				visit(state, i + 1);
				i += 2;
				continue;
			} else if (c == '/' && next == '*') {
				// A hint is a comment to the lexer but part of the statement to
				// Oracle, so it is tracked separately and survives normalisation.
				state = (i + 2 < sql.size() && sql[i + 2] == '+' && after_hint_keyword()) ? State::HINT
				                                                                           : State::BLOCK_COMMENT;
				visit(state, i);
				visit(state, i + 1);
				i += 2;
				continue;
			}
			visit(state, i);
			i++;
			continue;

		case State::STRING:
			visit(state, i);
			if (c == '\'') {
				if (next == '\'') {
					// Doubled quote is an escaped quote, still inside the literal.
					visit(state, i + 1);
					i += 2;
					continue;
				}
				state = State::CODE;
			}
			i++;
			continue;

		case State::QUOTED_IDENT:
			visit(state, i);
			if (c == '"') {
				state = State::CODE;
			}
			i++;
			continue;

		case State::LINE_COMMENT:
		case State::LINE_HINT:
			visit(state, i);
			if (c == '\n') {
				state = State::CODE;
			}
			i++;
			continue;

		case State::BLOCK_COMMENT:
		case State::HINT:
			visit(state, i);
			if (c == '*' && next == '/') {
				visit(state, i + 1);
				state = State::CODE;
				i += 2;
				continue;
			}
			i++;
			continue;
		}
	}
}

} // namespace

std::string NormalizeSql(const std::string &sql) {
	std::string out;
	out.reserve(sql.size());
	bool pending_space = false;
	bool ends_in_hint = false;

	Lex(sql, [&](State state, size_t index) {
		if (index >= sql.size()) {
			return;
		}
		const char c = sql[index];
		switch (state) {
		case State::LINE_COMMENT:
		case State::BLOCK_COMMENT:
			// Dropped, but a comment separates tokens, so it leaves a space.
			pending_space = true;
			return;
		case State::CODE:
			if (std::isspace(static_cast<unsigned char>(c))) {
				pending_space = true;
				return;
			}
			break;
		default:
			break;
		}
		if (pending_space && !out.empty()) {
			out.push_back(' ');
		}
		pending_space = false;
		ends_in_hint = state == State::LINE_HINT;
		out.push_back(c);
	});

	// Trim: leading space is suppressed above, trailing may remain.
	const auto last = out.find_last_not_of(" \t\r\n");
	if (last == std::string::npos) {
		return {};
	}
	out.resize(last + 1);
	if (ends_in_hint) {
		// What is appended to the statement must not become part of the hint.
		out.push_back('\n');
	}
	return out;
}

size_t FindKeyword(const std::string &sql, const std::string &keyword, size_t from) {
	if (keyword.empty()) {
		return std::string::npos;
	}
	size_t found = std::string::npos;

	Lex(sql, [&](State state, size_t index) {
		if (found != std::string::npos || state != State::CODE || index < from || index >= sql.size()) {
			return;
		}
		if (index + keyword.size() > sql.size()) {
			return;
		}
		for (size_t k = 0; k < keyword.size(); k++) {
			if (!EqualsIgnoringCase(sql[index + k], keyword[k])) {
				return;
			}
		}
		// Word boundaries, so OFFSETS does not match OFFSET.
		if (index > 0 && IsIdentifierChar(sql[index - 1])) {
			return;
		}
		const auto after = index + keyword.size();
		if (after < sql.size() && IsIdentifierChar(sql[after])) {
			return;
		}
		found = index;
	});
	return found;
}

std::string TopLevelText(const std::string &sql) {
	auto text = sql;
	size_t depth = 0;
	Lex(sql, [&](State state, size_t index) {
		if (index >= sql.size()) {
			return;
		}
		const bool code = state == State::CODE;
		if (code && sql[index] == ')' && depth > 0) {
			depth--;
		}
		if (depth > 0) {
			text[index] = ' ';
		}
		if (code && sql[index] == '(') {
			depth++;
		}
	});
	return text;
}

std::vector<SqlToken> Tokenize(const std::string &sql) {
	std::vector<State> states(sql.size(), State::CODE);
	Lex(sql, [&](State state, size_t index) {
		if (index < sql.size()) {
			states[index] = state;
		}
	});
	const auto in_word = [&](size_t i) {
		return i < sql.size() && states[i] == State::CODE &&
		       (IsIdentifierChar(sql[i]) || static_cast<unsigned char>(sql[i]) >= 0x80);
	};

	std::vector<SqlToken> tokens;
	for (size_t i = 0; i < sql.size();) {
		const auto begin = i;
		auto kind = SqlToken::Kind::OTHER;
		if (states[i] == State::QUOTED_IDENT) {
			kind = SqlToken::Kind::QUOTED;
			const auto end = sql.find('"', i + 1);
			i = end == std::string::npos ? sql.size() : end + 1;
		} else if (states[i] != State::CODE) {
			const auto state = states[i];
			while (i < sql.size() && states[i] == state) {
				i++;
			}
			if (state != State::STRING) {
				continue;
			}
		} else if (std::isspace(static_cast<unsigned char>(sql[i]))) {
			i++;
			continue;
		} else if (in_word(i)) {
			kind = SqlToken::Kind::WORD;
			while (in_word(i)) {
				i++;
			}
		} else {
			i++;
		}
		tokens.push_back(SqlToken {kind, begin, sql.substr(begin, i - begin)});
	}
	return tokens;
}

bool IsSelectStatement(const std::string &sql) {
	const auto normalized = NormalizeSql(sql);
	size_t at = 0;
	while (at < normalized.size() && std::isspace(static_cast<unsigned char>(normalized[at]))) {
		at++;
	}
	// A parenthesised SELECT is still a SELECT.
	while (at < normalized.size() && normalized[at] == '(') {
		at++;
		while (at < normalized.size() && std::isspace(static_cast<unsigned char>(normalized[at]))) {
			at++;
		}
	}
	for (const auto *prefix : {"SELECT", "WITH"}) {
		const std::string keyword = prefix;
		if (at + keyword.size() > normalized.size()) {
			continue;
		}
		bool matches = true;
		for (size_t k = 0; k < keyword.size(); k++) {
			if (!EqualsIgnoringCase(normalized[at + k], keyword[k])) {
				matches = false;
				break;
			}
		}
		const auto after = at + keyword.size();
		if (matches && (after >= normalized.size() || !IsIdentifierChar(normalized[after]))) {
			return true;
		}
	}
	return false;
}

} // namespace ofquack

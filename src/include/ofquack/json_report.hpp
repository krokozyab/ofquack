#pragma once

#include "ofquack/xml_report.hpp"

#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ofquack {

//! Whether a decoded payload came from the JSON data model (DM_ARB2_V3).
bool IsJsonReport(const std::string &payload);

//! Rows of the JSON data model. DS_COLS names the columns in order, also for an
//! empty result; DS_ROWS has one JSON object per row without its NULLs.
//!
//! BI Publisher writes the objects, CLOBs, as they are, so this is not XML and
//! is read by JSON grammar, never by its closing tag.
ParsedReport ParseJsonReport(const std::string &payload);

//! The members of one JSON object, in order: strings unescaped, numbers as
//! OracleNumberText writes them, true/false as text, null as no value, and a
//! nested object or array as its JSON text. Throws on anything else.
//! `kinds`, if given, gets each member's JSON kind: s string, n number,
//! b boolean, z null, o object or array.
std::vector<std::pair<std::string, std::optional<std::string>>> ReadJsonObject(const std::string &text,
                                                                               std::vector<char> *kinds = nullptr);

//! The elements of one JSON array, read as ReadJsonObject reads a member.
std::vector<std::optional<std::string>> ReadJsonArray(const std::string &text);

//! A JSON number as Oracle prints a NUMBER: plain digits, `.5` not `0.5`.
std::string OracleNumberText(const std::string &token);

} // namespace ofquack

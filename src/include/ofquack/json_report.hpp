#pragma once

#include "ofquack/xml_report.hpp"

#include <string>

namespace ofquack {

//! Whether a decoded payload came from the JSON data model (DM_ARB2_V3).
bool IsJsonReport(const std::string &payload);

//! Rows of the JSON data model. DS_COLS names the columns in order, also for an
//! empty result; DS_ROWS has one JSON object per row without its NULLs, or, in
//! RAW mode (DS_COLS empty), the statement's own cursor as elements.
//!
//! BI Publisher escapes a VARCHAR2 object but writes a CLOB one as it is, so
//! this is not XML and is read by JSON grammar, never by its closing tag.
ParsedReport ParseJsonReport(const std::string &payload);

//! A JSON string value as the text the rest of the extension types by:
//! `2024-09-16T18:24:53` (a DATE) as `2024-09-16 18:24:53.000000`.
std::string JsonValueText(const std::string &text);

//! A JSON number as Oracle prints a NUMBER: plain digits, `.5` not `0.5`.
std::string OracleNumberText(const std::string &token);

} // namespace ofquack

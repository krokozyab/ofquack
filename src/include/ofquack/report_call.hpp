#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace ofquack {

//! How a statement reaches a report. XMLGEN is DM_ARB (p_sql, one RESULT); the
//! others are DM_ARB2_V3 with that p_mode: ABS writes each row as a JSON CLOB,
//! RAW is the statement's own cursor as XML.
//!
//! The model's default, ABSV (VARCHAR2), is not used: BI Publisher leaves an
//! "&lt;" already in a value as it is while escaping "<" to the same text, so
//! the two cannot be told apart, and an "&quot;" breaks the JSON. It writes a
//! CLOB untouched.
enum class ReportCall { XMLGEN, ABS, RAW };

//! The longest SQL, in bytes of UTF-8, each data model takes.
constexpr size_t XMLGEN_MAX_SQL_BYTES = 32767;
constexpr size_t JSON_CHUNK_BYTES = 24000;
constexpr size_t JSON_CHUNKS = 16;

//! The SQL as base64 parameters q1..q16, cut between characters. Throws
//! PermanentError when it does not fit.
std::vector<std::string> JsonSqlChunks(const std::string &sql);

//! The runReport body for one call. Throws PermanentError when the SQL is
//! longer than the data model takes.
std::string BuildReportCall(ReportCall call, const std::string &sql, const std::string &report_path);

//! Whether a report is there for this user, as a SOAP body and its answer;
//! empty when the response, a fault say, does not answer.
std::string BuildReportExists(const std::string &report_path);
std::optional<bool> ReportExistsAnswer(const std::string &response);

//! RP_ARB2_V3.xdo in the folder of `report_path`.
std::string JsonReportNextTo(const std::string &report_path);

bool SameReport(const std::string &a, const std::string &b);

using SendReport = std::function<std::string(ReportCall, const std::string &report_path)>;

//! Runs one statement through the JSON model, with its fallback: duplicate
//! names (ORA-00918) and types JSON_OBJECT does not write (ORA-40654: ROWID, LONG, XMLTYPE) go
//! through `xmlgen_report`; the types also as RAW when that one cannot run it.
std::string ExecuteJsonReport(const std::string &json_report, const std::string &xmlgen_report,
                              const SendReport &send);

} // namespace ofquack

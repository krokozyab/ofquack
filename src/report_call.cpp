#include "ofquack/report_call.hpp"

#include "base64.h"
#include "ofquack/errors.hpp"
#include "ofquack/soap_envelope.hpp"
#include "ofquack/xml_report.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace ofquack {

namespace {

ReportUnusableError SqlTooLong(size_t bytes, size_t limit) {
	return ReportUnusableError("The statement is " + std::to_string(bytes) + " bytes long, and the report takes at most " +
	                      std::to_string(limit));
}

} // namespace

std::vector<std::string> JsonSqlChunks(const std::string &sql) {
	std::vector<std::string> chunks;
	for (size_t start = 0; start < sql.size();) {
		auto end = std::min(sql.size(), start + JSON_CHUNK_BYTES);
		// Each chunk is decoded to text on its own, so none may end inside a
		// UTF-8 sequence.
		while (end < sql.size() && end > start + 1 && (static_cast<unsigned char>(sql[end]) & 0xC0) == 0x80) {
			end--;
		}
		chunks.push_back(base64_encode(reinterpret_cast<const unsigned char *>(sql.data() + start), end - start));
		start = end;
	}
	if (chunks.size() > JSON_CHUNKS) {
		throw SqlTooLong(sql.size(), JSON_CHUNKS * (JSON_CHUNK_BYTES - 3));
	}
	return chunks;
}

std::string BuildReportCall(ReportCall call, const std::string &sql, const std::string &report_path) {
	if (call == ReportCall::XMLGEN) {
		if (sql.size() > XMLGEN_MAX_SQL_BYTES) {
			throw SqlTooLong(sql.size(), XMLGEN_MAX_SQL_BYTES);
		}
		return BuildEnvelope(sql, report_path);
	}
	std::vector<std::pair<std::string, std::string>> parameters;
	const auto chunks = JsonSqlChunks(sql);
	parameters.reserve(chunks.size() + 1);
	for (size_t i = 0; i < chunks.size(); i++) {
		parameters.emplace_back("q" + std::to_string(i + 1), chunks[i]);
	}
	parameters.emplace_back("p_mode", "ABS");
	return BuildRunReport(report_path, parameters);
}

std::string BuildReportExists(const std::string &report_path) {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
	       "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
	       " xmlns:pub=\"http://xmlns.oracle.com/oxp/service/PublicReportService\">"
	       "<soap:Body><pub:isReportExist><pub:reportAbsolutePath>" +
	       EscapeXmlText(report_path) +
	       "</pub:reportAbsolutePath></pub:isReportExist></soap:Body></soap:Envelope>";
}

std::optional<bool> ReportExistsAnswer(const std::string &response) {
	auto answer = SoapElementText(response, "isReportExistReturn").value_or("");
	answer.erase(0, std::min(answer.find_first_not_of(" \t\r\n"), answer.size()));
	answer.erase(answer.find_last_not_of(" \t\r\n") + 1);
	// xsd:boolean has two spellings of each.
	if (answer == "true" || answer == "1") {
		return true;
	}
	if (answer == "false" || answer == "0") {
		return false;
	}
	return std::nullopt;
}

std::string JsonReportNextTo(const std::string &report_path) {
	const auto slash = report_path.rfind('/');
	return (slash == std::string::npos ? std::string() : report_path.substr(0, slash)) + "/RP_ARB2_V3.xdo";
}

bool SameReport(const std::string &a, const std::string &b) {
	return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
		       return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
	       });
}

// shortcut: every page of a statement that needs a fallback first fails as ABS; remember the mode per scan if that
// shows up in practice.
std::string ExecuteJsonReport(const std::string &json_report, const std::string &xmlgen_report,
                              const SendReport &send) {
	std::string refusal;
	try {
		return send(ReportCall::ABS, json_report);
	} catch (const QueryRejectedError &error) {
		refusal = error.what();
		if (refusal.find("ORA-00918") != std::string::npos) {
			throw QueryRejectedError(refusal + ". Give columns of the same name aliases");
		}
		if (refusal.find("ORA-40654") == std::string::npos) {
			throw;
		}
	}
	const std::string hint = "\nThe JSON data model does not take ROWID, LONG or XMLTYPE columns: select "
	                         "ROWIDTOCHAR(…) or XMLSERIALIZE(CONTENT … AS CLOB), or deploy RP_ARB.xdo and set it as "
	                         "REPORT_PATH";
	if (SameReport(json_report, xmlgen_report)) {
		throw QueryRejectedError(refusal + hint);
	}
	try {
		return send(ReportCall::XMLGEN, xmlgen_report);
	} catch (const ReportUnusableError &error) {
		throw QueryRejectedError(refusal + ". " + error.what() + hint);
	}
}

std::optional<bool> KnownReports::Find(const std::string &key, int64_t now_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	const auto found = known.find(key);
	if (found == known.end() || (!found->second.first && now_seconds - found->second.second >= ABSENT_FOR_SECONDS)) {
		return std::nullopt;
	}
	return found->second.first;
}

void KnownReports::Put(const std::string &key, bool exists, int64_t now_seconds) {
	std::lock_guard<std::mutex> guard(lock);
	known[key] = {exists, now_seconds};
}

} // namespace ofquack

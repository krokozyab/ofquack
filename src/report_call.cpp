#include "ofquack/report_call.hpp"

#include "base64.h"
#include "ofquack/errors.hpp"
#include "ofquack/soap_envelope.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace ofquack {

namespace {

PermanentError SqlTooLong(size_t bytes, size_t limit) {
	return PermanentError("The statement is " + std::to_string(bytes) + " bytes long, and the report takes at most " +
	                      std::to_string(limit));
}

const char *ModeName(ReportCall call) {
	switch (call) {
	case ReportCall::ABS:
		return "ABS";
	case ReportCall::RAW:
		return "RAW";
	default:
		return "ABSV";
	}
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
	for (size_t i = 0; i < chunks.size(); i++) {
		parameters.emplace_back("q" + std::to_string(i + 1), chunks[i]);
	}
	parameters.emplace_back("p_mode", ModeName(call));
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

bool ReportExistsAnswer(const std::string &response) {
	static const std::string TAG = "isReportExistReturn>";
	const auto found = response.find(TAG);
	if (found == std::string::npos) {
		return false;
	}
	const auto value = response.find_first_not_of(" \t\r\n", found + TAG.size());
	return value != std::string::npos && response.compare(value, 4, "true") == 0;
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

// shortcut: every page of a statement that needs a fallback first fails as ABSV; remember the mode per scan if that
// shows up in practice.
std::string ExecuteJsonReport(const std::string &json_report, const std::string &xmlgen_report,
                              const SendReport &send) {
	std::string refusal;
	try {
		return send(ReportCall::ABSV, json_report);
	} catch (const QueryRejectedError &error) {
		refusal = error.what();
		const bool unsupported = refusal.find("ORA-00918") != std::string::npos ||
		                         refusal.find("ORA-40654") != std::string::npos;
		if (!unsupported && refusal.find("ORA-40478") == std::string::npos) {
			throw;
		}
	}
	if (refusal.find("ORA-40478") != std::string::npos) {
		return send(ReportCall::ABS, json_report);
	}
	if (!SameReport(json_report, xmlgen_report)) {
		try {
			return send(ReportCall::XMLGEN, xmlgen_report);
		} catch (const QueryRejectedError &) {
			throw;
		} catch (const AuthenticationError &) {
			throw;
		} catch (const PermanentError &) {
			// Not deployed, or the SQL is too long for it.
		}
	}
	return send(ReportCall::RAW, json_report);
}

} // namespace ofquack

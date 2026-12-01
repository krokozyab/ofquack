#include "ofquack/soap_envelope.hpp"

#include <sstream>

namespace ofquack {

std::string EscapeCdata(const std::string &text) {
	static const std::string TERMINATOR = "]]>";
	// "]]" stays in the current section, ">" starts a fresh one; a parser
	// concatenates the two sections back into the original "]]>".
	static const std::string REPLACEMENT = "]]]]><![CDATA[>";

	std::string escaped;
	size_t search_from = 0;
	for (;;) {
		const auto found = text.find(TERMINATOR, search_from);
		if (found == std::string::npos) {
			escaped.append(text, search_from, std::string::npos);
			return escaped;
		}
		escaped.append(text, search_from, found - search_from);
		escaped.append(REPLACEMENT);
		search_from = found + TERMINATOR.size();
	}
}

std::string EscapeXmlText(const std::string &text) {
	std::string escaped;
	for (const char c : text) {
		switch (c) {
		case '&':
			escaped += "&amp;";
			break;
		case '<':
			escaped += "&lt;";
			break;
		case '>':
			escaped += "&gt;";
			break;
		default:
			escaped.push_back(c);
		}
	}
	return escaped;
}

namespace {

//! The runReport body around ready-made parameter items.
std::string RunReport(const std::string &report_path, const std::string &items) {
	std::ostringstream oss;
	oss << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
	    << "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
	    << " xmlns:pub=\"http://xmlns.oracle.com/oxp/service/PublicReportService\">"
	    << "<soap:Body><pub:runReport><pub:reportRequest>"
	    << "<pub:attributeFormat>xml</pub:attributeFormat>"
	    << "<pub:byPassCache>true</pub:byPassCache>"
	    << "<pub:reportAbsolutePath>" << EscapeXmlText(report_path) << "</pub:reportAbsolutePath>"
	    << "<pub:sizeOfDataChunkDownload>-1</pub:sizeOfDataChunkDownload>"
	    << "<pub:parameterNameValues>" << items << "</pub:parameterNameValues>"
	    << "</pub:reportRequest></pub:runReport></soap:Body></soap:Envelope>";
	return oss.str();
}

std::string Item(const std::string &name, const std::string &value_xml) {
	return "<pub:item><pub:name>" + name + "</pub:name><pub:values><pub:item>" + value_xml +
	       "</pub:item></pub:values></pub:item>";
}

} // namespace

std::string BuildRunReport(const std::string &report_path,
                           const std::vector<std::pair<std::string, std::string>> &parameters) {
	std::string items;
	for (const auto &parameter : parameters) {
		items += Item(EscapeXmlText(parameter.first), EscapeXmlText(parameter.second));
	}
	return RunReport(report_path, items);
}

std::string BuildEnvelope(const std::string &sql, const std::string &report_path) {
	return RunReport(report_path, Item("p_sql", "<![CDATA[" + EscapeCdata(sql) + "]]>"));
}

} // namespace ofquack

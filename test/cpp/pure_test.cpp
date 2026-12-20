// Unit tests for the pure layer: envelope construction, report parsing and
// error decoding.
//
// Nothing here touches DuckDB or the network, so this binary builds and runs in
// about a second and can be run on every push.

#include "base64.h"
#include "ofquack/circuit_breaker.hpp"
#include "ofquack/error_decoder.hpp"
#include "ofquack/errors.hpp"
#include "ofquack/host_throttle.hpp"
#include "ofquack/http_curl.hpp"
#include "ofquack/retry.hpp"
#include "ofquack/browser_auth.hpp"
#include "ofquack/json_util.hpp"
#include "ofquack/jwt.hpp"
#include "ofquack/json_report.hpp"
#include "ofquack/report_call.hpp"
#include "ofquack/last_request.hpp"
#include "ofquack/rest.hpp"
#include "ofquack/rods.hpp"
#include "ofquack/metadata_queries.hpp"
#include "ofquack/oracle_type_map.hpp"
#include "ofquack/proc.hpp"
#include "ofquack/secured_views.hpp"
#include "ofquack/soap_envelope.hpp"
#include "ofquack/sql_rewrite.hpp"
#include "ofquack/sql_text.hpp"
#include "ofquack/token_cache.hpp"
#include "ofquack/type_inference.hpp"
#include "ofquack/websocket.hpp"
#include "ofquack/xml_report.hpp"
#include "ofquack/oauth.hpp"

#include <optional>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <cstdio>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

// A release build defines NDEBUG, and assert() then removes not just the check
// but the call inside it, so a suite written with assert silently stops testing
// in exactly the build that ships. CHECK always evaluates and always reports.
[[noreturn]] static void CheckFailed(const char *expression, const char *file, int line) {
	std::cerr << file << ":" << line << ": check failed: " << expression << std::endl;
	std::abort();
}

#define CHECK(expression)                                                                                              \
	do {                                                                                                               \
		if (!(expression)) {                                                                                           \
			CheckFailed(#expression, __FILE__, __LINE__);                                                              \
		}                                                                                                              \
	} while (0)

using ofquack::BuildEnvelope;
using ofquack::DescribeFailure;
using ofquack::EscapeCdata;
using ofquack::ExtractOracleErrors;
using ofquack::ComputeBackoffDelay;
using ofquack::ExtractReportXML;
using ofquack::ParseRows;

namespace {

bool Contains(const std::string &haystack, const std::string &needle) {
	return haystack.find(needle) != std::string::npos;
}

//! Wraps a report payload the way BI Publisher does: base64 inside <reportBytes>,
//! under a Body, with namespace prefixes that differ from the envelope's.
std::string MakeSoapResponse(const std::string &report_xml, const std::string &prefix = "ns2:") {
	const auto encoded = base64_encode(reinterpret_cast<const unsigned char *>(report_xml.c_str()), report_xml.size());
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
	       "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\">"
	       "<soap:Body><" +
	       prefix + "runReportResponse><" + prefix + "runReportReturn><" + prefix + "reportBytes>" + encoded + "</" +
	       prefix + "reportBytes></" + prefix + "runReportReturn></" + prefix + "runReportResponse>"
	                                                                           "</soap:Body></soap:Envelope>";
}

//! The report payload nests a second, escaped document inside <RESULT>.
std::string MakeReportXML(const std::string &escaped_rowset) {
	return "<DATA_DS><P_SQL>ignored</P_SQL><G_1><RESULT>" + escaped_rowset + "</RESULT></G_1></DATA_DS>";
}

template <typename Callable>
bool Throws(Callable &&callable) {
	try {
		callable();
	} catch (const std::exception &) {
		return true;
	}
	return false;
}

void TestEnvelopeCarriesSqlAndReportPath() {
	const auto envelope = BuildEnvelope("SELECT 1 FROM DUAL", "/Custom/Financials/RP_ARB.xdo");

	CHECK(Contains(envelope, "<![CDATA[SELECT 1 FROM DUAL]]>"));
	CHECK(Contains(envelope, "<pub:reportAbsolutePath>/Custom/Financials/RP_ARB.xdo</pub:reportAbsolutePath>"));
	CHECK(Contains(envelope, "<pub:name>p_sql</pub:name>"));
	// BI Publisher's own chunking is deliberately unused; paging rewrites the SQL.
	CHECK(Contains(envelope, "<pub:sizeOfDataChunkDownload>-1</pub:sizeOfDataChunkDownload>"));
	CHECK(Contains(envelope, "<pub:attributeFormat>xml</pub:attributeFormat>"));
}

//! "]]>" inside the SQL would otherwise end the CDATA section early and inject
//! the rest of the query into the envelope as markup.
void TestEnvelopeEscapesCdataTerminator() {
	CHECK(EscapeCdata("plain text") == "plain text");
	CHECK(EscapeCdata("a]]>b") == "a]]]]><![CDATA[>b");
	CHECK(EscapeCdata("]]>") == "]]]]><![CDATA[>");
	CHECK(EscapeCdata("]]>]]>") == "]]]]><![CDATA[>]]]]><![CDATA[>");
	// "]]" on its own is harmless and must not be touched.
	CHECK(EscapeCdata("a]]b") == "a]]b");
	CHECK(EscapeCdata("x > y") == "x > y");

	const auto envelope = BuildEnvelope("SELECT ']]>' FROM DUAL", "/r.xdo");
	// Exactly one section terminator, and it is the one that closes the value.
	size_t terminators = 0;
	for (size_t at = envelope.find("]]></pub:item>"); at != std::string::npos;
	     at = envelope.find("]]></pub:item>", at + 1)) {
		terminators++;
	}
	CHECK(terminators == 1);
	CHECK(Contains(envelope, "<![CDATA[SELECT ']]]]><![CDATA[>' FROM DUAL]]>"));
}

void TestExtractIgnoresNamespacePrefixes() {
	const auto report = MakeReportXML("&lt;ROWSET/&gt;");

	// Fusion is not consistent about which prefix it uses, so lookup is by local name.
	CHECK(ExtractReportXML(MakeSoapResponse(report, "ns2:")) == report);
	CHECK(ExtractReportXML(MakeSoapResponse(report, "")) == report);
	CHECK(ExtractReportXML(MakeSoapResponse(report, "pub:")) == report);
}

void TestExtractRejectsMalformedResponses() {
	CHECK(Throws([]() { ExtractReportXML("not xml at all <<<"); }));
	CHECK(Throws([]() { ExtractReportXML("<other:Thing/>"); }));
	CHECK(Throws(
	    []() { ExtractReportXML("<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"/>"); }));
	// Envelope and Body present, but no reportBytes: a SOAP fault looks like this.
	CHECK(Throws([]() {
		ExtractReportXML("<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"><soap:Body>"
		                 "<soap:Fault><soap:Reason><soap:Text>boom</soap:Text></soap:Reason></soap:Fault>"
		                 "</soap:Body></soap:Envelope>");
	}));
}

void TestParseRowsReadsNestedDocument() {
	const auto report =
	    ParseRows(MakeReportXML("&lt;ROWSET&gt;"
	                            "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;A&lt;/CODE&gt;&lt;/ROW&gt;"
	                            "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;CODE&gt;B&lt;/CODE&gt;&lt;/ROW&gt;"
	                            "&lt;/ROWSET&gt;"));

	CHECK(report.rows.size() == 2);
	CHECK(report.rows[0].at("NAME") == "Alpha");
	CHECK(report.rows[0].at("CODE") == "A");
	CHECK(report.rows[1].at("NAME") == "Beta");
	CHECK(report.columns.size() == 2);
}

void TestParseRowsSanitizesBareAmpersand() {
	// The outer document correctly escapes the ampersand, but decoding its text
	// exposes the malformed inner XML emitted by BI Publisher.
	const auto report = ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;REMARKS&gt;"
	                                                "Description with &amp; character"
	                                                "&lt;/REMARKS&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));

	CHECK(report.rows.size() == 1);
	CHECK(report.rows[0].at("REMARKS") == "Description with & character");
}

void TestParseRowsPreservesValidEntities() {
	// Entities belonging to the inner document are escaped once more in the
	// outer one. A bare ampersand forces the fallback, which must not turn the
	// valid entities beside it into literal "&amp;...;" text.
	const auto report = ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;VALUE&gt;"
	                                                "bare &amp; then &amp;amp;&amp;lt;&amp;gt;&amp;quot;&amp;apos;"
	                                                "&amp;#65;&amp;#x42;"
	                                                "&lt;/VALUE&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));

	CHECK(report.rows.size() == 1);
	CHECK(report.rows[0].at("VALUE") == "bare & then &<>\"'AB");
}

//! The real one. A table described as "a dictionary of <area_id, date>
//! combinations" reaches us with the brackets unescaped, and the whole
//! 112 KB page failed to parse -- which, skipped as unparseable, is what
//! ended the dictionary listing at FFS_MSG_AGENT_CREDENTIAL.
void TestParseRowsKeepsAngleBracketsInsideValues() {
	const auto report = ParseRows(MakeReportXML(
	    "&lt;ROWSET&gt;\n"
	    " &lt;ROW&gt;\n"
	    "  &lt;TABLE_CAT xsi:nil = \"true\"/&gt;\n"
	    "  &lt;TABLE_NAME&gt;FFS_QBI_QUOTA_PAGE&lt;/TABLE_NAME&gt;\n"
	    "  &lt;REMARKS&gt;Stores a dictionary of &lt;area_id, date&gt; combinations.&lt;/REMARKS&gt;\n"
	    "  &lt;TABLE_ID&gt;21186&lt;/TABLE_ID&gt;\n"
	    " &lt;/ROW&gt;\n"
	    " &lt;ROW&gt;\n"
	    "  &lt;TABLE_NAME&gt;NEXT_ONE&lt;/TABLE_NAME&gt;\n"
	    // Something that looks exactly like markup is still data in a value.
	    "  &lt;REMARKS&gt;Use &lt;b&gt;bold&lt;/b&gt; and a &lt; b and x &lt;&lt; 2&lt;/REMARKS&gt;\n"
	    " &lt;/ROW&gt;\n"
	    "&lt;/ROWSET&gt;"));

	CHECK(!report.truncated);
	CHECK(report.rows.size() == 2);
	CHECK(report.rows[0].at("TABLE_NAME") == "FFS_QBI_QUOTA_PAGE");
	CHECK(report.rows[0].at("REMARKS") == "Stores a dictionary of <area_id, date> combinations.");
	CHECK(report.rows[0].at("TABLE_ID") == "21186");
	// The nil column is an element with no text, not a lost one.
	CHECK(report.rows[0].count("TABLE_CAT") == 1);
	CHECK(report.rows[1].at("TABLE_NAME") == "NEXT_ONE");
	CHECK(report.rows[1].at("REMARKS") == "Use <b>bold</b> and a < b and x << 2");
}

void TestParseRowsDropsInvalidControlCharacters() {
	std::string escaped = "&lt;ROWSET&gt;&lt;ROW&gt;&lt;REMARKS&gt;before";
	escaped.push_back('\x01');
	escaped += "after&lt;/REMARKS&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;";
	const auto report = ParseRows(MakeReportXML(escaped));

	CHECK(report.rows.size() == 1);
	CHECK(report.rows[0].at("REMARKS") == "beforeafter");
}

//! The report has a limit on how much one response carries, and when it is
//! reached the block just stops mid-element. That is what stopped the table
//! listing partway through the alphabet: the block failed to parse, was
//! skipped, the page looked empty, and empty meant the end. The rows before
//! the cut are intact and are what the next page should continue from.
void TestTruncatedBlockKeepsTheCompleteRows() {
	// dbms_xmlgen pretty-prints, so the cut lands inside an element on its own
	// line, as it does on a real instance.
	const auto report = ParseRows(MakeReportXML("&lt;ROWSET&gt;\n"
	                                            " &lt;ROW&gt;\n  &lt;N&gt;1&lt;/N&gt;\n  &lt;S&gt;a&lt;/S&gt;\n &lt;/ROW&gt;\n"
	                                            " &lt;ROW&gt;\n  &lt;N&gt;2&lt;/N&gt;\n  &lt;S&gt;b&lt;/S&gt;\n &lt;/ROW&gt;\n"
	                                            " &lt;ROW&gt;\n  &lt;N&gt;3&lt;/N&gt;\n  &lt;S&gt;long description that was cu"));

	CHECK(report.truncated);
	CHECK(report.truncated_at_bytes > 0);
	CHECK(report.rows.size() == 2);
	CHECK(report.rows[0].at("N") == "1");
	CHECK(report.rows[1].at("S") == "b");
	// Column order still comes from the rows that did arrive.
	CHECK(report.columns.size() == 2);

	// A block that parses is not truncated, whatever else happened to it.
	CHECK(!ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"))
	           .truncated);
}

//! Cut before the first row completed: nothing can be continued from, and the
//! reason -- one row too wide for the report -- is worth naming.
void TestTruncatedBeforeTheFirstRowIsReported() {
	try {
		ParseRows(MakeReportXML("&lt;ROWSET&gt;\n &lt;ROW&gt;\n  &lt;DOC&gt;enormous value that never en"));
		CHECK(false);
	} catch (const std::runtime_error &error) {
		CHECK(std::string(error.what()).find("before its first row was complete") != std::string::npos);
		CHECK(std::string(error.what()).find("bytes arrived") != std::string::npos);
	}
}

//! A damaged block used to be skipped, and the rows of the blocks that did
//! parse were handed back as the answer. There is no way for a caller to see
//! that, which makes it the one failure worth being loud about.
void TestDamagedResultBlockIsReported() {
	CHECK(Throws([]() { ParseRows("<DATA_DS><G_1><RESULT>&lt;ROWSET&gt;&lt;ROW&gt;</RESULT></G_1></DATA_DS>"); }));

	// Two blocks, the second unreadable: the rows of the first must not be
	// passed off as the whole result.
	CHECK(Throws([]() {
		ParseRows("<DATA_DS><G_1>"
		          "<RESULT>&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;</RESULT>"
		          "<RESULT>&lt;ROWSET&gt;&lt;ROW&gt;</RESULT>"
		          "</G_1></DATA_DS>");
	}));

	// An empty block is a result set with no rows, which is an answer.
	// How dev1 answers no rows, seen live, and what is no answer at all.
	CHECK(ParseRows("<?xml version=\"1.0\"?>\n<!--Generated by Oracle Analytics Publisher -->\n<DATA_DS><P_SQL>SELECT 1 FROM "
	                "t</P_SQL>\n<G_1>\n</G_1>\n</DATA_DS>").rows.empty());
	CHECK(Throws([]() { ParseRows("<DATA_DS><ERROR>unexpected dataset</ERROR></DATA_DS>"); }));
	CHECK(Throws([]() { ParseRows("<DATA_DS><G_1><OTHER>1</OTHER></G_1></DATA_DS>"); }));
	CHECK(Throws([]() { ParseRows("<html><body/></html>"); }));
	const auto empty = ParseRows("<DATA_DS><G_1><RESULT></RESULT></G_1></DATA_DS>");
	CHECK(empty.rows.empty());
}

//! Column order follows the document, which follows the SELECT list. This used
//! to come out of a std::set, so it was alphabetical and a SELECT of A, B came
//! back as B, A whenever the names sorted that way.
void TestColumnOrderFollowsTheSelectList() {
	const auto report = ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;"
	                                            "&lt;ZETA&gt;z&lt;/ZETA&gt;&lt;ALPHA&gt;a&lt;/ALPHA&gt;"
	                                            "&lt;MIDDLE&gt;m&lt;/MIDDLE&gt;"
	                                            "&lt;/ROW&gt;&lt;/ROWSET&gt;"));

	CHECK(report.columns.size() == 3);
	CHECK(report.columns[0] == "ZETA");
	CHECK(report.columns[1] == "ALPHA");
	CHECK(report.columns[2] == "MIDDLE");
}

//! A column first seen on a later row still lands at the end, once.
void TestColumnListIsDeduplicatedAcrossRows() {
	const auto report =
	    ParseRows(MakeReportXML("&lt;ROWSET&gt;"
	                            "&lt;ROW&gt;&lt;A&gt;1&lt;/A&gt;&lt;/ROW&gt;"
	                            "&lt;ROW&gt;&lt;A&gt;2&lt;/A&gt;&lt;B&gt;x&lt;/B&gt;&lt;/ROW&gt;"
	                            "&lt;ROW&gt;&lt;A&gt;3&lt;/A&gt;&lt;B&gt;y&lt;/B&gt;&lt;/ROW&gt;"
	                            "&lt;/ROWSET&gt;"));

	CHECK(report.columns.size() == 2);
	CHECK(report.columns[0] == "A");
	CHECK(report.columns[1] == "B");
}

void TestParseRowsOmitsNullColumns() {
	// dbms_xmlgen drops NULL elements, so a row can simply lack a column.
	const auto report =
	    ParseRows(MakeReportXML("&lt;ROWSET&gt;"
	                            "&lt;ROW&gt;&lt;NAME&gt;Alpha&lt;/NAME&gt;&lt;CODE&gt;A&lt;/CODE&gt;&lt;/ROW&gt;"
	                            "&lt;ROW&gt;&lt;NAME&gt;Beta&lt;/NAME&gt;&lt;/ROW&gt;"
	                            "&lt;/ROWSET&gt;"));

	CHECK(report.rows.size() == 2);
	CHECK(report.rows[1].find("CODE") == report.rows[1].end());
	// The column still belongs to the schema: another row had it.
	CHECK(report.columns.size() == 2);
}

void TestParseRowsKeepsEmptyElementsDistinctFromMissingOnes() {
	const auto report =
	    ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;NAME&gt;&lt;/NAME&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;"));

	CHECK(report.rows.size() == 1);
	// Present but empty is an empty string; absent is NULL. Not the same value.
	CHECK(report.rows[0].find("NAME") != report.rows[0].end());
	CHECK(report.rows[0].at("NAME").empty());
}

void TestParseRowsHandlesEmptyAndMultipleResults() {
	{
		const auto report = ParseRows(MakeReportXML("&lt;ROWSET/&gt;"));
		CHECK(report.rows.empty());
		CHECK(report.columns.empty());
	}
	{
		// A large report comes back as several <RESULT> elements.
		const auto report =
		    ParseRows("<DATA_DS><G_1>"
		              "<RESULT>&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;1&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;</RESULT>"
		              "<RESULT>&lt;ROWSET&gt;&lt;ROW&gt;&lt;N&gt;2&lt;/N&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;</RESULT>"
		              "</G_1></DATA_DS>");
		CHECK(report.rows.size() == 2);
		CHECK(report.rows[0].at("N") == "1");
		CHECK(report.rows[1].at("N") == "2");
		CHECK(report.columns.size() == 1);
	}
}

void TestParseRowsRejectsUnparseablePayload() {
	CHECK(Throws([]() { ParseRows("<DATA_DS><unclosed>"); }));
}

void TestExtractOracleErrors() {
	CHECK(ExtractOracleErrors("nothing to see here").empty());
	CHECK(ExtractOracleErrors("ORA-00942: table or view does not exist") ==
	      "ORA-00942: table or view does not exist");
	// Several codes in one message are all reported, in order.
	CHECK(ExtractOracleErrors("ORA-06550: line 1\nORA-00904: invalid identifier") ==
	      "ORA-06550: line 1; ORA-00904: invalid identifier");
	// "ORA-" without five digits is not a code.
	CHECK(ExtractOracleErrors("ORA-BAD: nope").empty());
}

void TestDescribeFailure() {
	// Oracle's own code wins over the SOAP wrapper around it.
	CHECK(DescribeFailure("<soap:Envelope><soap:Body><soap:Fault><faultstring>oracle.xdo.XDOException: "
	                      "ORA-00942: table or view does not exist</faultstring></soap:Fault>"
	                      "</soap:Body></soap:Envelope>") == "ORA-00942: table or view does not exist");

	// SOAP 1.1 fault with no ORA- code falls back to faultstring.
	CHECK(DescribeFailure("<soap:Envelope><soap:Body><soap:Fault>"
	                      "<faultstring>Access denied</faultstring></soap:Fault></soap:Body></soap:Envelope>") ==
	      "Access denied");

	// SOAP 1.2 puts it in Reason/Text.
	CHECK(DescribeFailure("<env:Envelope><env:Body><env:Fault><env:Reason>"
	                      "<env:Text xml:lang=\"en\">Invalid report path</env:Text>"
	                      "</env:Reason></env:Fault></env:Body></env:Envelope>") == "Invalid report path");

	// A login redirect arrives as HTML, which is the single most common failure.
	CHECK(DescribeFailure("<html><head><title>Oracle Fusion Sign In</title></head><body/></html>") ==
	      "Oracle Fusion Sign In");

	// A valid report is not a failure.
	CHECK(DescribeFailure(MakeSoapResponse(MakeReportXML("&lt;ROWSET/&gt;"))).empty());
}

void TestDescribeFailureTruncatesRunawayMessages() {
	const std::string huge = "ORA-06512: at line 1, " + std::string(8000, 'x');
	const auto described = DescribeFailure(huge);

	CHECK(!described.empty());
	CHECK(described.size() < huge.size());
	CHECK(described.size() <= ofquack::MAX_REPORTED_ERROR_LENGTH + 32);
}

// ---------------------------------------------------------------------------
// Retry policy
// ---------------------------------------------------------------------------

//! With the jitter dial at zero the delays are exactly the exponential series,
//! which is the part worth asserting; the random part is checked separately.
void TestBackoffGrowsExponentiallyAndIsCapped() {
	ofquack::RetryPolicy policy;
	policy.base_delay_ms = 1000;
	policy.multiplier = 2.0;
	policy.max_delay_ms = 30000;
	policy.jitter = 0.0;
	const auto no_jitter = []() { return 0.5; };

	CHECK(ComputeBackoffDelay(policy, 0, no_jitter) == 1000);
	CHECK(ComputeBackoffDelay(policy, 1, no_jitter) == 2000);
	CHECK(ComputeBackoffDelay(policy, 2, no_jitter) == 4000);
	// Capped, and the cap holds however far the attempt counter runs.
	CHECK(ComputeBackoffDelay(policy, 20, no_jitter) == 30000);
}

//! Jitter spreads the delay either way, so a set of clients that failed
//! together does not retry in lockstep forever.
void TestBackoffAppliesJitterBothWays() {
	ofquack::RetryPolicy policy;
	policy.base_delay_ms = 1000;
	policy.jitter = 0.2;

	CHECK(ComputeBackoffDelay(policy, 0, []() { return 0.5; }) == 1000); // centre
	CHECK(ComputeBackoffDelay(policy, 0, []() { return 0.0; }) == 800);  // -20%
	CHECK(ComputeBackoffDelay(policy, 0, []() { return 1.0; }) == 1200); // +20%
}

void TestRetryableClassification() {
	// Transient server-side failures and rate limiting are worth another go.
	CHECK(ofquack::IsRetryableStatus(500));
	CHECK(ofquack::IsRetryableStatus(503));
	CHECK(ofquack::IsRetryableStatus(429));
	CHECK(ofquack::IsRetryableStatus(408));
	// A refusal is not.
	CHECK(!ofquack::IsRetryableStatus(200));
	CHECK(!ofquack::IsRetryableStatus(401));
	CHECK(!ofquack::IsRetryableStatus(404));

	CHECK(ofquack::IsRetryableCurlError(28)); // CURLE_OPERATION_TIMEDOUT
	CHECK(ofquack::IsRetryableCurlError(7));  // CURLE_COULDNT_CONNECT
	// An unresolvable host is a configuration mistake, not a blip.
	CHECK(!ofquack::IsRetryableCurlError(6)); // CURLE_COULDNT_RESOLVE_HOST
	CHECK(!ofquack::IsRetryableCurlError(60)); // CURLE_PEER_FAILED_VERIFICATION
}

//! Retrying a statement Oracle already refused just makes the user wait three
//! times as long for the same error -- and repeating a bad password can lock
//! the account.
void TestPermanentFailuresAreNotRetried() {
	CHECK(ofquack::DescribesPermanentFailure("ORA-00942: table or view does not exist"));
	CHECK(ofquack::DescribesPermanentFailure("Authentication Failed"));
	CHECK(ofquack::DescribesPermanentFailure("invalid username or password"));
	CHECK(!ofquack::DescribesPermanentFailure("Service temporarily unavailable"));
	CHECK(!ofquack::DescribesPermanentFailure(""));
}

//! The retry loop is a free function precisely so it can be exercised here,
//! with no network and no waiting: the sleep is a parameter.
void TestRetryLoopSucceedsAfterTransientFailures() {
	ofquack::RetryPolicy policy;
	policy.max_attempts = 3;
	int calls = 0;
	std::vector<uint64_t> slept;

	const auto result = ofquack::ExecuteWithRetry(
	    policy,
	    [&]() -> std::string {
		    if (++calls < 3) {
			    throw ofquack::RetryableError("503 Service Unavailable");
		    }
		    return "ok";
	    },
	    [&](uint64_t delay) { slept.push_back(delay); }, []() { return 0.5; });

	CHECK(result == "ok");
	CHECK(calls == 3);
	// Two failures, so two waits -- and no wait before the first attempt.
	CHECK(slept.size() == 2);
	CHECK(slept[0] == 1000);
	CHECK(slept[1] == 2000);
}

void TestRetryLoopGivesUpAndSaysSo() {
	ofquack::RetryPolicy policy;
	policy.max_attempts = 3;
	int calls = 0;

	try {
		ofquack::ExecuteWithRetry(
		    policy,
		    [&]() -> std::string {
			    calls++;
			    throw ofquack::RetryableError("503 Service Unavailable");
		    },
		    [](uint64_t) {}, []() { return 0.5; });
		CHECK(false);
	} catch (const ofquack::RetryableError &error) {
		CHECK(calls == 3);
		const std::string message = error.what();
		CHECK(message.find("gave up after 3 attempts") != std::string::npos);
		// The original failure is still named, not replaced by the summary.
		CHECK(message.find("503") != std::string::npos);
	}
}

//! A statement Oracle refused, or a password it rejected, must fail on the
//! first attempt: retrying wastes time and can lock the account.
void TestRetryLoopDoesNotRetryPermanentFailures() {
	ofquack::RetryPolicy policy;
	policy.max_attempts = 5;
	int calls = 0;

	CHECK(Throws([&]() {
		ofquack::ExecuteWithRetry(
		    policy,
		    [&]() -> std::string {
			    calls++;
			    throw ofquack::AuthenticationError("wrong password");
		    },
		    [](uint64_t) {}, []() { return 0.5; });
	}));
	CHECK(calls == 1);
}

// ---------------------------------------------------------------------------
// SQL normalisation
// ---------------------------------------------------------------------------

//! The reason this is a state machine and not a regular expression: a naive
//! whitespace collapse rewrites the *data*.
void TestNormalizePreservesLiterals() {
	CHECK(ofquack::NormalizeSql("SELECT   a,   b   FROM t") == "SELECT a, b FROM t");
	// Spaces inside a literal are part of the value.
	CHECK(ofquack::NormalizeSql("SELECT 'a   b' FROM t") == "SELECT 'a   b' FROM t");
	// A doubled quote is an escaped quote, not the end of the literal.
	CHECK(ofquack::NormalizeSql("SELECT 'it''s   here' FROM t") == "SELECT 'it''s   here' FROM t");
	// Quoted identifiers keep their exact spelling.
	CHECK(ofquack::NormalizeSql("SELECT \"Odd  Name\" FROM t") == "SELECT \"Odd  Name\" FROM t");
}

void TestNormalizeStripsComments() {
	CHECK(ofquack::NormalizeSql("SELECT a -- trailing\nFROM t") == "SELECT a FROM t");
	CHECK(ofquack::NormalizeSql("SELECT a /* block */ FROM t") == "SELECT a FROM t");
	// A comment separates tokens, so removing it must not join them.
	CHECK(ofquack::NormalizeSql("SELECT a/**/FROM t") == "SELECT a FROM t");
	// Comment markers inside a literal are data.
	CHECK(ofquack::NormalizeSql("SELECT '-- not a comment' FROM t") == "SELECT '-- not a comment' FROM t");
}

//! An Oracle hint is lexically a block comment. Stripping it silently discards
//! the plan the author asked for -- the JDBC driver has exactly this bug.
void TestNormalizeKeepsOptimiserHints() {
	CHECK(ofquack::NormalizeSql("SELECT /*+ FIRST_ROWS(1000) */ a FROM t") ==
	      "SELECT /*+ FIRST_ROWS(1000) */ a FROM t");
	CHECK(ofquack::NormalizeSql("SELECT /*+ PARALLEL(4) */ a /* dropped */ FROM t") ==
	      "SELECT /*+ PARALLEL(4) */ a FROM t");
}

//! A keyword inside a literal is not a keyword, which is the distinction a
//! plain substring search misses -- and getting it wrong means silently
//! refusing to page a perfectly pageable query.
void TestFindKeywordIgnoresLiteralsAndComments() {
	CHECK(ofquack::FindKeyword("SELECT a FROM t OFFSET 5 ROWS", "OFFSET") != std::string::npos);
	CHECK(ofquack::FindKeyword("SELECT 'OFFSET' FROM t", "OFFSET") == std::string::npos);
	CHECK(ofquack::FindKeyword("SELECT a FROM t -- OFFSET\n", "OFFSET") == std::string::npos);
	CHECK(ofquack::FindKeyword("SELECT \"OFFSET\" FROM t", "OFFSET") == std::string::npos);
	// Case insensitive, and only on word boundaries.
	CHECK(ofquack::FindKeyword("select a from t offset 5 rows", "OFFSET") != std::string::npos);
	CHECK(ofquack::FindKeyword("SELECT offsets FROM t", "OFFSET") == std::string::npos);
	CHECK(ofquack::FindKeyword("SELECT a FROM my_offset", "OFFSET") == std::string::npos);
}

void TestIsSelectStatement() {
	CHECK(ofquack::IsSelectStatement("SELECT 1 FROM DUAL"));
	CHECK(ofquack::IsSelectStatement("  \n  select 1 from dual"));
	CHECK(ofquack::IsSelectStatement("/* lead */ SELECT 1 FROM DUAL"));
	CHECK(ofquack::IsSelectStatement("WITH x AS (SELECT 1 FROM DUAL) SELECT * FROM x"));
	CHECK(ofquack::IsSelectStatement("(SELECT 1 FROM DUAL)"));
	CHECK(!ofquack::IsSelectStatement("BEGIN NULL; END;"));
	CHECK(!ofquack::IsSelectStatement("UPDATE t SET a = 1"));
	CHECK(!ofquack::IsSelectStatement("SELECTED FROM t"));
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

void TestPaginationClassification() {
	using ofquack::ClassifyForPagination;
	using ofquack::PaginationVerdict;

	CHECK(ClassifyForPagination("SELECT a FROM t", 500) == PaginationVerdict::YES);
	CHECK(ClassifyForPagination("SELECT a FROM t", 0) == PaginationVerdict::DISABLED);
	CHECK(ClassifyForPagination("BEGIN NULL; END;", 500) == PaginationVerdict::NOT_A_SELECT);

	// The author already limited the result; wrapping ours around theirs would
	// change which rows come back, so their intent wins.
	CHECK(ClassifyForPagination("SELECT a FROM t OFFSET 10 ROWS", 500) == PaginationVerdict::ALREADY_LIMITED);
	CHECK(ClassifyForPagination("SELECT a FROM t FETCH FIRST 10 ROWS ONLY", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);

	// ROWNUM is assigned before ORDER BY and does not compose with OFFSET.
	CHECK(ClassifyForPagination("SELECT a FROM t WHERE ROWNUM < 10", 500) == PaginationVerdict::USES_ROWNUM);

	// ...but only when they are really keywords.
	CHECK(ClassifyForPagination("SELECT 'OFFSET' FROM t", 500) == PaginationVerdict::YES);
	CHECK(ClassifyForPagination("SELECT a FROM t WHERE note = 'ROWNUM'", 500) == PaginationVerdict::YES);
}

//! OFFSET/FETCH only partitions a result the server has ordered, so knowing
//! whether the author supplied an order decides whether one has to be added.
void TestOrderByDetection() {
	using ofquack::HasOrderBy;

	CHECK(!HasOrderBy("SELECT a FROM t"));
	CHECK(HasOrderBy("SELECT a FROM t ORDER BY a"));
	CHECK(HasOrderBy("SELECT a FROM t ORDER BY a DESC, b"));

	// A literal is data, not a clause.
	CHECK(!HasOrderBy("SELECT 'ORDER BY' FROM t"));
	// ORDER is a column name often enough, and BY belongs to other clauses.
	CHECK(!HasOrderBy("SELECT \"ORDER\" FROM t"));
	CHECK(!HasOrderBy("SELECT a, count(*) FROM t GROUP BY a"));
	// Both present, in that order: the ORDER BY is still there.
	CHECK(HasOrderBy("SELECT a, count(*) FROM t GROUP BY a ORDER BY a"));
	// ORDER without a BY after it is not the clause.
	CHECK(!HasOrderBy("SELECT ORDER FROM t WHERE x = 1"));
}

void TestOrderingRewrites() {
	using ofquack::AppendOrderByPositions;
	using ofquack::WrapWithOrderBy;

	CHECK(AppendOrderByPositions("SELECT a, b FROM t", {1, 2}) == "SELECT a, b FROM t ORDER BY 1, 2");
	// A trailing semicolon would land in the middle of the rewrite.
	CHECK(AppendOrderByPositions("SELECT a FROM t;", {1}) == "SELECT a FROM t ORDER BY 1");
	// Nothing sortable to order by: the statement is left as it is rather than
	// given an empty clause.
	CHECK(AppendOrderByPositions("SELECT a FROM t", {}) == "SELECT a FROM t");
	// Positions may skip a column, which is what keeps a CLOB out of the order.
	CHECK(AppendOrderByPositions("SELECT a, doc, b FROM t", {1, 3}) == "SELECT a, doc, b FROM t ORDER BY 1, 3");

	// Wrapped rather than appended to: appending would attach the clause to the
	// last branch of a UNION rather than to the result as a whole.
	CHECK(WrapWithOrderBy("SELECT a FROM t UNION ALL SELECT a FROM u", {"1"}) ==
	      "SELECT * FROM (SELECT a FROM t UNION ALL SELECT a FROM u) ORDER BY 1");
	CHECK(WrapWithOrderBy("SELECT a, b, c FROM t;", {"\"A\"", "2"}) ==
	      "SELECT * FROM (SELECT a, b, c FROM t) ORDER BY \"A\", 2");
	// Named as Oracle names them, not as dbms_xmlgen escapes them for XML.
	using ofquack::QuotedXmlgenColumn;
	CHECK(QuotedXmlgenColumn("COUNT_x0028__x002A__x0029_") == "\"COUNT(*)\"");
	CHECK(QuotedXmlgenColumn("a_x0020_b") == "\"a b\"");
	CHECK(QuotedXmlgenColumn("Q\"_x00E9__x20AC_") == "\"Q\"\"\xC3\xA9\xE2\x82\xAC\"");
	CHECK(QuotedXmlgenColumn("A_x00") == "\"A_x00\"");
	CHECK(QuotedXmlgenColumn("B_x12345_") == "\"B_x12345_\"");
	CHECK(QuotedXmlgenColumn("C_xZZZZ_") == "\"C_xZZZZ_\"");
}

//! The probe that asks whether Oracle will order by a set of columns must
//! not make it do any work: one row, taken before the ORDER BY applies.
void TestOrderProbe() {
	CHECK(ofquack::OrderProbe("SELECT a, doc, b FROM t", {"1", "3"}) ==
	      "SELECT * FROM (SELECT * FROM (SELECT a, doc, b FROM t) WHERE ROWNUM <= 1) ORDER BY 1, 3");
}

//! A seek writes the last row's key back into the next statement. The report
//! hands every value over as text; the literal has to say what the text is
//! in a way no session setting can reinterpret.
void TestKeyLiterals() {
	using ofquack::KeyKind;
	using ofquack::KeyLiteral;

	CHECK(KeyLiteral(KeyKind::NUMBER, "42") == "42");
	CHECK(KeyLiteral(KeyKind::NUMBER, "-1.5") == "-1.5");
	CHECK(KeyLiteral(KeyKind::NUMBER, "") == "");
	CHECK(KeyLiteral(KeyKind::NUMBER, "12abc") == "");
	CHECK(KeyLiteral(KeyKind::NUMBER, "1.2.3") == "");

	CHECK(KeyLiteral(KeyKind::TEXT, "INV-001") == "'INV-001'");
	CHECK(KeyLiteral(KeyKind::TEXT, "O'Brien") == "'O''Brien'");
	// Oracle stores '' as NULL, and nothing sorts after NULL.
	CHECK(KeyLiteral(KeyKind::TEXT, "") == "");

	// dbms_xmlgen writes dates in ISO 8601 with a T; the format model is spelt
	// out so NLS_DATE_FORMAT has no say.
	CHECK(KeyLiteral(KeyKind::DATE, "2024-01-31") == "TO_DATE('2024-01-31', 'YYYY-MM-DD')");
	CHECK(KeyLiteral(KeyKind::DATE, "2024-01-31T10:20:30") ==
	      "TO_DATE('2024-01-31 10:20:30', 'YYYY-MM-DD HH24:MI:SS')");
	CHECK(KeyLiteral(KeyKind::DATE, "31-JAN-24") == "");
	CHECK(KeyLiteral(KeyKind::TIMESTAMP, "2024-01-31T10:20:30.123456") ==
	      "TO_TIMESTAMP('2024-01-31 10:20:30.123456', 'YYYY-MM-DD HH24:MI:SS.FF')");
	CHECK(KeyLiteral(KeyKind::TIMESTAMP, "2024-01-31T10:20:30") ==
	      "TO_TIMESTAMP('2024-01-31 10:20:30', 'YYYY-MM-DD HH24:MI:SS')");

	CHECK(KeyLiteral(KeyKind::ROWID, "AAAR3sAAEAAAACXAAA") == "CHARTOROWID('AAAR3sAAEAAAACXAAA')");
	CHECK(KeyLiteral(KeyKind::ROWID, "") == "");
	// A zone cannot be written back: no seek.
	CHECK(ofquack::KeyLiteral(ofquack::KeyKind::TIMESTAMP, "2026-01-01T01:02:03.123+00:00").empty());
	CHECK(ofquack::KeyLiteral(ofquack::KeyKind::TIMESTAMP, "2026-01-01T01:02:03Z").empty());
	CHECK(!ofquack::KeyLiteral(ofquack::KeyKind::TIMESTAMP, "2026-01-01T01:02:03.123456").empty());
}

//! "After this row" over a composite key, expanded the way Oracle needs it.
void TestSeekPredicate() {
	using ofquack::SeekPredicate;

	CHECK(SeekPredicate({"\"ID\""}, {"42"}) == "(\"ID\" > 42)");
	CHECK(SeekPredicate({"\"A\"", "\"B\""}, {"1", "'x'"}) == "(\"A\" > 1 OR (\"A\" = 1 AND \"B\" > 'x'))");
	CHECK(SeekPredicate({"\"A\"", "\"B\"", "\"C\""}, {"1", "2", "3"}) ==
	      "(\"A\" > 1 OR (\"A\" = 1 AND \"B\" > 2) OR (\"A\" = 1 AND \"B\" = 2 AND \"C\" > 3))");
}

//! Sorting by a LOB is ORA-00932, so those columns have to stay out of an
//! ordering that exists only to make paging deterministic.
void TestSortableOracleTypes() {
	using ofquack::IsSortableOracleType;

	CHECK(IsSortableOracleType("VARCHAR2"));
	CHECK(IsSortableOracleType("NUMBER"));
	CHECK(IsSortableOracleType("DATE"));
	CHECK(IsSortableOracleType("TIMESTAMP(6)"));

	CHECK(!IsSortableOracleType("CLOB"));
	CHECK(!IsSortableOracleType("clob"));
	CHECK(!IsSortableOracleType("NCLOB"));
	CHECK(!IsSortableOracleType("BLOB"));
	CHECK(!IsSortableOracleType("LONG RAW"));
	CHECK(!IsSortableOracleType("XMLTYPE"));

	// An unknown type is assumed sortable: dropping columns from the order for
	// no reason weakens it for every type the map has not learned yet.
	CHECK(IsSortableOracleType("SOME_FUTURE_TYPE"));
	CHECK(IsSortableOracleType(""));
}

void TestApplyPagination() {
	CHECK(ofquack::ApplyPagination("SELECT a FROM t", 0, 500) ==
	      "SELECT a FROM t OFFSET 0 ROWS FETCH NEXT 500 ROWS ONLY");
	CHECK(ofquack::ApplyPagination("SELECT a FROM t", 1000, 500) ==
	      "SELECT a FROM t OFFSET 1000 ROWS FETCH NEXT 500 ROWS ONLY");
	// A trailing semicolon would land in the middle of the rewritten text.
	CHECK(ofquack::ApplyPagination("SELECT a FROM t;", 0, 10) ==
	      "SELECT a FROM t OFFSET 0 ROWS FETCH NEXT 10 ROWS ONLY");
}

// ---------------------------------------------------------------------------
// Type inference
// ---------------------------------------------------------------------------

void TestTypeInference() {
	using ofquack::InferColumnType;
	using ofquack::InferredType;

	CHECK(InferColumnType({"1", "2", "-3"}).type == InferredType::INTEGER);
	CHECK(InferColumnType({"999999999"}).type == InferredType::INTEGER);   // 9 digits
	CHECK(InferColumnType({"1000000000"}).type == InferredType::BIGINT);   // 10 digits
	CHECK(InferColumnType({"123456789012345678"}).type == InferredType::BIGINT);
	// Wider than BIGINT: falls back to DECIMAL rather than overflowing.
	CHECK(InferColumnType({"1234567890123456789012"}).type == InferredType::DECIMAL);

	const auto decimal = InferColumnType({"1.5", "2.25"});
	CHECK(decimal.type == InferredType::DECIMAL);
	CHECK(decimal.scale == 2); // widest scale seen

	CHECK(InferColumnType({"2024-01-31"}).type == InferredType::DATE);
	CHECK(InferColumnType({"2024-01-31 12:00:00"}).type == InferredType::TIMESTAMP);
	CHECK(InferColumnType({"2024-01-31T12:00:00"}).type == InferredType::TIMESTAMP);
	CHECK(InferColumnType({"2024-01-31T12:00:00.123"}).type == InferredType::TIMESTAMP);

	CHECK(InferColumnType({"hello"}).type == InferredType::VARCHAR);
	// One value that does not fit drops the whole column: half a column of
	// NULLs is worse than a column of strings.
	CHECK(InferColumnType({"1", "2", "not a number"}).type == InferredType::VARCHAR);
	CHECK(InferColumnType({"2024-01-31", "31/01/2024"}).type == InferredType::VARCHAR);
	// Mixed integers and decimals are all numbers.
	CHECK(InferColumnType({"1", "2.5"}).type == InferredType::DECIMAL);

	// Oracle writes a value below one without its integer part, so a column of
	// amounts arrives as ".84" and not "0.84". Read as text, GL_JE_LINES.ENTERED_DR
	// came back VARCHAR on a live instance.
	const auto no_integer_part = InferColumnType({".84", "0", "-.5"});
	CHECK(no_integer_part.type == InferredType::DECIMAL);
	CHECK(no_integer_part.scale == 2);
	CHECK(InferColumnType({".84"}).type == InferredType::DECIMAL);
	CHECK(InferColumnType({"-.84"}).type == InferredType::DECIMAL);
	// A bare separator is not a number, with or without a sign.
	CHECK(InferColumnType({"."}).type == InferredType::VARCHAR);
	CHECK(InferColumnType({"-."}).type == InferredType::VARCHAR);
	CHECK(InferColumnType({".x"}).type == InferredType::VARCHAR);
}

//! A NUMBER with nothing declared has no lossless mapping, so the choice of
//! loss belongs to whoever is going to read the column.
void TestOracleNumberModes() {
	using ofquack::InferredType;
	using ofquack::MapOracleType;
	using ofquack::NumberMode;

	const auto as_double = MapOracleType("NUMBER", 0, 0, NumberMode::DOUBLE);
	CHECK(as_double.type == InferredType::DOUBLE);
	CHECK(as_double.lossy);

	const auto as_decimal = MapOracleType("NUMBER", 0, 0, NumberMode::DECIMAL);
	CHECK(as_decimal.type == InferredType::DECIMAL);
	CHECK(as_decimal.scale == ofquack::UNCONSTRAINED_DECIMAL_SCALE);
	// Not DECIMAL(38,0): that read Oracle's ".84" as 1, which is the bug the
	// whole mapping exists to avoid.
	CHECK(as_decimal.scale > 0);
	CHECK(as_decimal.lossy);

	// Text is the only mode that gives nothing up, which is why it is the only
	// one not marked lossy.
	const auto as_text = MapOracleType("NUMBER", 0, 0, NumberMode::TEXT);
	CHECK(as_text.type == InferredType::VARCHAR);
	CHECK(!as_text.lossy);

	// A declared precision or scale is a fact, not a choice: the mode has no say
	// over it and nothing is lost.
	for (const auto mode : {NumberMode::DOUBLE, NumberMode::DECIMAL, NumberMode::TEXT}) {
		CHECK(MapOracleType("NUMBER", 18, 0, mode).type == InferredType::BIGINT);
		CHECK(!MapOracleType("NUMBER", 18, 0, mode).lossy);
		const auto money = MapOracleType("NUMBER", 12, 2, mode);
		CHECK(money.type == InferredType::DECIMAL);
		CHECK(money.scale == 2);
		CHECK(!money.lossy);
		// Nor over anything that was never a number.
		CHECK(MapOracleType("VARCHAR2", 0, 0, mode).type == InferredType::VARCHAR);
		CHECK(MapOracleType("DATE", 0, 0, mode).type == InferredType::TIMESTAMP);
	}

	// The binary floating types carry no precision either and follow the mode.
	CHECK(MapOracleType("BINARY_DOUBLE", 0, 0, NumberMode::TEXT).type == InferredType::VARCHAR);
}

//! '00123' is an account code, and reading it as 123 loses information the
//! user cannot get back.
void TestTypeInferenceKeepsLeadingZeros() {
	using ofquack::InferColumnType;
	using ofquack::InferredType;

	CHECK(InferColumnType({"00123"}).type == InferredType::VARCHAR);
	CHECK(InferColumnType({"1", "2", "007"}).type == InferredType::VARCHAR);
	// A plain zero is still a number.
	CHECK(InferColumnType({"0", "1"}).type == InferredType::INTEGER);
	CHECK(InferColumnType({"0.50"}).type == InferredType::DECIMAL);
}

void TestTypeInferenceWithEmptyValues() {
	using ofquack::InferColumnType;
	using ofquack::InferredType;

	// Empty values fit any type and are skipped.
	CHECK(InferColumnType({"", "42", ""}).type == InferredType::INTEGER);
	// A column of nothing but empties has no evidence at all.
	CHECK(InferColumnType({"", "", ""}).type == InferredType::VARCHAR);
	CHECK(InferColumnType({}).type == InferredType::VARCHAR);
}

// ---------------------------------------------------------------------------
// Secured views
// ---------------------------------------------------------------------------

//! The JDBC driver lists twelve pairs but only eleven take effect, because
//! HR_ALL_ORGANIZATION_UNITS_F appears twice and its map keeps the last. That
//! resolution is pinned here rather than left to map ordering, which C++ does
//! not guarantee -- otherwise the same query could hit different views on
//! different platforms.
void TestSecuredViewMappings() {
	const auto &mappings = ofquack::SecuredViewMappings();
	CHECK(mappings.size() == 11);

	bool found_org_units = false;
	for (const auto &mapping : mappings) {
		if (mapping.first == "HR_ALL_ORGANIZATION_UNITS_F") {
			CHECK(!found_org_units); // exactly once
			found_org_units = true;
			CHECK(mapping.second == "PER_LEGAL_EMPL_SECURED_LIST_V");
		}
	}
	CHECK(found_org_units);
}

void TestApplySecuredViews() {
	CHECK(ofquack::ApplySecuredViews("SELECT * FROM PER_ALL_PEOPLE_F") ==
	      "SELECT * FROM PER_PERSON_SECURED_LIST_V PER_ALL_PEOPLE_F");
	// Case insensitive.
	CHECK(ofquack::ApplySecuredViews("select * from per_all_people_f") ==
	      "select * from PER_PERSON_SECURED_LIST_V per_all_people_f");
	// Untouched when nothing matches.
	CHECK(ofquack::ApplySecuredViews("SELECT * FROM GL_JE_HEADERS") == "SELECT * FROM GL_JE_HEADERS");
	// Word boundaries: a longer name that merely contains one is not a match.
	CHECK(ofquack::ApplySecuredViews("SELECT * FROM PER_LOCATIONS_X") == "SELECT * FROM PER_LOCATIONS_X");
	// A value that happens to spell a table name is data, not a table.
	CHECK(ofquack::ApplySecuredViews("SELECT * FROM t WHERE note = 'PER_PERSONS'") ==
	      "SELECT * FROM t WHERE note = 'PER_PERSONS'");
}

// ---------------------------------------------------------------------------
// Dictionary queries and type mapping
// ---------------------------------------------------------------------------

void TestMetadataQueriesUseFusionDictionary() {
	const auto tables = ofquack::metadata::TablesAfter(ofquack::metadata::DICTIONARY_SCHEMA, {"TABLE", "VIEW"}, "", "", 400);
	// FND_VIEWS and FND_TABLES, not ALL_TABLES: only Fusion's own dictionary
	// carries TABLE_ID, and TABLE_ID is how columns are found.
	CHECK(Contains(tables, "FROM FND_VIEWS"));
	CHECK(Contains(tables, "FROM FND_TABLES"));
	CHECK(Contains(tables, "t.table_id AS TABLE_ID"));
	CHECK(Contains(tables, "'TABLE','VIEW'"));

	const auto columns = ofquack::metadata::ColumnsByTableIds(ofquack::metadata::DICTIONARY_SCHEMA, {"101", "102"});
	CHECK(Contains(columns, "FROM FND_COLUMNS c"));
	CHECK(Contains(columns, "JOIN FND_TABLES t ON c.table_id = t.table_id"));
	CHECK(Contains(columns, "IN (101,102)"));
	// Both column queries have to shift the aliases the same way round, or one
	// of them arrives at the mapper transposed. This one used to select the
	// scale as DECIMAL_DIGITS and a literal radix 10 as NUM_PREC_RADIX, so
	// GL_JE_LINES.JE_HEADER_ID -- NUMBER(18,0) in FND_COLUMNS on a live
	// instance -- reached it as precision 0, scale 10 and became
	// DECIMAL(38,10) instead of BIGINT.
	CHECK(Contains(columns, "c.\"PRECISION\" AS DECIMAL_DIGITS"));
	CHECK(Contains(columns, "c.\"SCALE\" AS NUM_PREC_RADIX"));
	CHECK(!Contains(columns, "THEN 10 ELSE NULL END AS NUM_PREC_RADIX"));
	CHECK(Contains(ofquack::metadata::ColumnsOfViews(ofquack::metadata::DICTIONARY_SCHEMA, "V"), "data_precision AS DECIMAL_DIGITS"));
	CHECK(Contains(ofquack::metadata::ColumnsOfViews(ofquack::metadata::DICTIONARY_SCHEMA, "V"), "data_scale AS NUM_PREC_RADIX"));

	// Views are not in FND_COLUMNS at all, and a concrete object name is an
	// equality comparison: underscores in it must not become LIKE wildcards.
	const auto view_columns = ofquack::metadata::ColumnsOfViews(ofquack::metadata::DICTIONARY_SCHEMA, "GL_BALANCES_V");
	CHECK(Contains(view_columns, "FROM all_tab_columns"));
	CHECK(Contains(view_columns, "table_name = 'GL_BALANCES_V'"));
	CHECK(!Contains(view_columns, "UPPER(table_name)"));
	CHECK(!Contains(view_columns, "table_name LIKE"));
	CHECK(Contains(ofquack::metadata::PrimaryKeys(ofquack::metadata::DICTIONARY_SCHEMA, "T"), "constraint_type = 'P'"));
	CHECK(Contains(ofquack::metadata::ForeignKeys(ofquack::metadata::DICTIONARY_SCHEMA, "T"), "constraint_type = 'R'"));
	// The predicate, not the CASE in the select list, which is always there.
	CHECK(Contains(ofquack::metadata::Indexes(ofquack::metadata::DICTIONARY_SCHEMA, "T", true), "AND idx.uniqueness = 'UNIQUE'"));
	CHECK(!Contains(ofquack::metadata::Indexes(ofquack::metadata::DICTIONARY_SCHEMA, "T", false), "AND idx.uniqueness = 'UNIQUE'"));

	// Every object-name lookup compares the bare column against an upper-cased
	// value. Oracle stores dictionary object names in upper case, so UPPER() on
	// the column matches nothing extra and only costs the index -- and these run
	// once per attached table, against dictionary views the size of ALL_INDEXES.
	// The caller's spelling is what gets normalised.
	CHECK(Contains(ofquack::metadata::PrimaryKeys(ofquack::metadata::DICTIONARY_SCHEMA, "gl_je_lines"), "AND c.table_name = 'GL_JE_LINES'"));
	CHECK(Contains(ofquack::metadata::ForeignKeys(ofquack::metadata::DICTIONARY_SCHEMA, "gl_je_lines"), "AND c.table_name = 'GL_JE_LINES'"));
	CHECK(Contains(ofquack::metadata::Indexes(ofquack::metadata::DICTIONARY_SCHEMA, "gl_je_lines", true), "AND idx.table_name = 'GL_JE_LINES'"));
	CHECK(!Contains(ofquack::metadata::PrimaryKeys(ofquack::metadata::DICTIONARY_SCHEMA, "T"), "UPPER("));
	CHECK(!Contains(ofquack::metadata::ForeignKeys(ofquack::metadata::DICTIONARY_SCHEMA, "T"), "UPPER("));
	CHECK(!Contains(ofquack::metadata::Indexes(ofquack::metadata::DICTIONARY_SCHEMA, "T", false), "UPPER("));
	CHECK(!Contains(ofquack::metadata::ColumnsOfViews(ofquack::metadata::DICTIONARY_SCHEMA, "T"), "UPPER("));
	// The one UPPER that stays: an aggregate over the whole union, not a
	// predicate. The listing collapses a name that is both a table and a view,
	// so counting rows would report every complete listing as short.
	CHECK(Contains(ofquack::metadata::TableCount({}), "COUNT(DISTINCT UPPER(t.table_name))"));
}

//! These statements are built by concatenation, and the JDBC driver interpolates
//! names into them raw -- so an apostrophe in a name breaks the statement, and
//! could carry more than a name.
void TestMetadataQueriesEscapeLiterals() {
	CHECK(ofquack::metadata::QuoteLiteral("O'Brien") == "O''Brien");
	const auto sql = ofquack::metadata::PrimaryKeys(ofquack::metadata::DICTIONARY_SCHEMA, "T' OR '1'='1");
	CHECK(Contains(sql, "T'' OR ''1''=''1"));

	// A non-numeric TABLE_ID never reaches the statement.
	const auto columns = ofquack::metadata::ColumnsByTableIds(ofquack::metadata::DICTIONARY_SCHEMA, {"1", "2); DROP TABLE x--", "3"});
	CHECK(Contains(columns, "IN (1,3)"));
	CHECK(!Contains(columns, "DROP TABLE"));
}

void TestOffsetPagination() {
	// Columns still page by OFFSET: a batch of ten tables is a few hundred
	// rows, so depth never becomes a problem there.
	const auto first = ofquack::metadata::PaginateByOffset("SELECT a FROM t ORDER BY a", 0, 400);
	CHECK(first == "SELECT a FROM t ORDER BY a OFFSET 0 ROWS FETCH NEXT 400 ROWS ONLY");
	CHECK(!Contains(first, "ROWNUM"));
}

//! The table listing seeks from the last name instead, because OFFSET paging
//! gets more expensive with depth and is correspondingly more exposed to report
//! timeouts and resource limits. Seeking keeps every page's cost flat.
void TestTableListingSeeksRatherThanOffsets() {
	using ofquack::metadata::TablesAfter;

	const auto first = TablesAfter(ofquack::metadata::DICTIONARY_SCHEMA, {"TABLE", "VIEW"}, "", "", ofquack::metadata::TABLE_LIST_PAGE_SIZE);
	CHECK(!Contains(first, "OFFSET"));
	CHECK(Contains(first, "FETCH FIRST 2000 ROWS ONLY"));
	CHECK(Contains(first, "ORDER BY NLSSORT(t.table_name, 'NLS_SORT=BINARY'), t.table_type"));

	// The seek compares the ordering pair, since Oracle has no row-value
	// comparison outside IN.
	const auto next = TablesAfter(ofquack::metadata::DICTIONARY_SCHEMA, {"TABLE", "VIEW"}, "GL_JE_HEADERS", "TABLE", 400);
	CHECK(Contains(next, "NLSSORT(t.table_name, 'NLS_SORT=BINARY') > NLSSORT('GL_JE_HEADERS', 'NLS_SORT=BINARY')"));
	CHECK(Contains(next, "NLSSORT(t.table_name, 'NLS_SORT=BINARY') = NLSSORT('GL_JE_HEADERS', 'NLS_SORT=BINARY') AND t.table_type > 'TABLE'"));
	CHECK(!Contains(next, "OFFSET"));

	// A name with an apostrophe must not break out of the literal.
	CHECK(Contains(TablesAfter(ofquack::metadata::DICTIONARY_SCHEMA, {}, "O'BRIEN", "TABLE", 10), "'O''BRIEN'"));
}

//! The owner was a compile-time constant, so a deployment whose dictionary does
//! not live under FUSION could not be reached at all. It is a secret parameter
//! now, which also means it is user input in a statement built by concatenation.
void TestMetadataQueriesTakeTheSchema() {
	using namespace ofquack::metadata;

	// The predicates -- these decide what the query can see.
	CHECK(Contains(ColumnsOfViews("CUSTOM", "V"), "WHERE owner = 'CUSTOM'"));
	CHECK(Contains(PrimaryKeys("CUSTOM", "T"), "AND c.owner = 'CUSTOM'"));
	CHECK(Contains(ForeignKeys("CUSTOM", "T"), "AND c.owner = 'CUSTOM'"));
	CHECK(Contains(Indexes("CUSTOM", "T", true), "WHERE idx.table_owner = 'CUSTOM'"));
	// A function-based or descending unique index names a hidden SYS_NC column.
	CHECK(Contains(Indexes("CUSTOM", "T", true), "idx.index_type = 'NORMAL' AND idx.status = 'VALID'"));
	// And the reported schema, which would otherwise claim FUSION for rows that
	// did not come from it.
	CHECK(Contains(TablesAfter("CUSTOM", {}, "", "", 10), "'CUSTOM' AS TABLE_SCHEM"));
	CHECK(Contains(ColumnsByTableIds("CUSTOM", {"1"}), "'CUSTOM' AS TABLE_SCHEM"));

	// Oracle stores object owners in upper case, and the predicates compare the
	// bare column, so the caller's spelling is what gets normalised.
	CHECK(Contains(PrimaryKeys("custom", "T"), "AND c.owner = 'CUSTOM'"));

	// It reaches the statement by concatenation like every other name here.
	CHECK(Contains(ColumnsOfViews("O'BRIEN", "V"), "WHERE owner = 'O''BRIEN'"));
	// The apostrophe is doubled, so the tail stays inside the literal instead of
	// closing it and becoming another predicate.
	CHECK(Contains(Indexes("X' OR 1=1--", "T", false), "idx.table_owner = 'X'' OR 1=1--'"));

	// Nothing quietly falls back to the default once a schema is given.
	CHECK(!Contains(PrimaryKeys("CUSTOM", "T"), "FUSION"));
	CHECK(Contains(PrimaryKeys(DICTIONARY_SCHEMA, "T"), "AND c.owner = 'FUSION'"));
}

//! The count exists to be compared against what a listing produced, so it has
//! to count the same things. The listing collapses a name that exists as both
//! a table and a view onto one entry; counting rows of the union would exceed
//! it by however many names overlap, and every complete listing would then be
//! reported as short.
void TestTableCountCountsDistinctNames() {
	const auto sql = ofquack::metadata::TableCount({"TABLE", "VIEW"});
	CHECK(Contains(sql, "COUNT(DISTINCT UPPER(t.table_name))"));
	CHECK(Contains(sql, "FND_VIEWS"));
	CHECK(Contains(sql, "FND_TABLES"));
}

//! The dictionary aliases are shifted by one: the column labelled
//! DECIMAL_DIGITS carries the precision. The fetcher un-shifts them, so this
//! mapper takes precision and scale in their true meaning.
void TestOracleTypeMapping() {
	using ofquack::InferredType;
	using ofquack::MapOracleType;

	CHECK(MapOracleType("VARCHAR2", 0, 0).type == InferredType::VARCHAR);
	CHECK(MapOracleType("CLOB", 0, 0).type == InferredType::VARCHAR);
	// FND's single-letter domain codes.
	CHECK(MapOracleType("V", 0, 0).type == InferredType::VARCHAR);

	CHECK(MapOracleType("NUMBER", 9, 0).type == InferredType::INTEGER);
	CHECK(MapOracleType("NUMBER", 10, 0).type == InferredType::BIGINT);
	CHECK(MapOracleType("NUMBER", 18, 0).type == InferredType::BIGINT);
	// Too wide for BIGINT, or fractional.
	CHECK(MapOracleType("NUMBER", 19, 0).type == InferredType::DECIMAL);
	const auto money = MapOracleType("NUMBER", 12, 2);
	CHECK(money.type == InferredType::DECIMAL);
	CHECK(money.scale == 2);
	// NUMBER with nothing declared has no scale to give DECIMAL, and the only
	// one available was zero -- which read GL_JE_LINES.ENTERED_DR, an amount, as
	// a whole number and rounded `.84` to 1. Every Fusion amount column is
	// declared this way.
	CHECK(MapOracleType("NUMBER", 0, 0).type == InferredType::DOUBLE);
	// The genuinely binary types carry no precision either, and DOUBLE is what
	// they actually are.
	CHECK(MapOracleType("BINARY_DOUBLE", 0, 0).type == InferredType::DOUBLE);
	CHECK(MapOracleType("BINARY_FLOAT", 0, 0).type == InferredType::DOUBLE);
	CHECK(MapOracleType("FLOAT", 0, 0).type == InferredType::DOUBLE);
	// FND's single-letter code for a number, which never carries precision.
	CHECK(MapOracleType("N", 0, 0).type == InferredType::DOUBLE);
	// A declared scale is exact and stays exact: NUMBER(*,2) keeps DECIMAL.
	const auto scaled_only = MapOracleType("NUMBER", 0, 2);
	CHECK(scaled_only.type == InferredType::DECIMAL);
	CHECK(scaled_only.scale == 2);

	// Oracle's DATE carries a time of day, so DATE would truncate it.
	CHECK(MapOracleType("DATE", 0, 0).type == InferredType::TIMESTAMP);
	CHECK(MapOracleType("TIMESTAMP(6)", 0, 0).type == InferredType::TIMESTAMP);

	// Unrecognised: the caller falls back to inference rather than guessing.
	CHECK(!MapOracleType("RAW", 0, 0).known);
	CHECK(!MapOracleType("BLOB", 0, 0).known);
	CHECK(!MapOracleType("", 0, 0).known);
}

// ---------------------------------------------------------------------------
// SSO: JWT, token cache, WebSocket framing, JSON
// ---------------------------------------------------------------------------

//! Builds a JWT with the given payload. The signature is nonsense on purpose:
//! nothing here verifies it, and nothing should -- Fusion authenticates the
//! token when it is used, and this only wants to know when to ask for another.
std::string MakeJwt(const std::string &payload_json) {
	const auto encode = [](const std::string &text) {
		auto encoded = base64_encode(reinterpret_cast<const unsigned char *>(text.c_str()), text.size(), true);
		while (!encoded.empty() && encoded.back() == '=') {
			encoded.pop_back();
		}
		return encoded;
	};
	return encode("{\"alg\":\"RS256\"}") + "." + encode(payload_json) + ".not-a-real-signature";
}

void TestJwtClaims() {
	const auto claims = ofquack::ParseJwtClaims(MakeJwt("{\"sub\":\"analyst@example.com\",\"exp\":1893456000}"));
	CHECK(claims.parsed);
	CHECK(claims.expires_at_epoch == 1893456000);
	CHECK(claims.subject == "analyst@example.com");

	// A token without exp still parses; the cache falls back to a fixed life.
	const auto no_expiry = ofquack::ParseJwtClaims(MakeJwt("{\"sub\":\"x\"}"));
	CHECK(no_expiry.parsed);
	CHECK(no_expiry.expires_at_epoch == 0);

	// Not a JWT at all.
	CHECK(!ofquack::ParseJwtClaims("").parsed);
	CHECK(!ofquack::ParseJwtClaims("not.a.jwt").parsed);
	CHECK(!ofquack::ParseJwtClaims("onlyonepart").parsed);
}

void TestBase64UrlDecoding() {
	// base64url swaps two characters and drops the padding.
	CHECK(ofquack::DecodeBase64Url("YQ") == "a");
	CHECK(ofquack::DecodeBase64Url("YWJj") == "abc");
	// '-' and '_' stand in for '+' and '/'.
	CHECK(ofquack::DecodeBase64Url("--__").size() == 3);
}

void TestTokenCacheExpiryAndRefresh() {
	int64_t now = 1000000;
	ofquack::TokenCache::SetClockForTesting([&now]() { return now; });
	ofquack::TokenCache::Get().Clear();
	auto &cache = ofquack::TokenCache::Get();

	// exp one hour out; the cache holds it back by the safety buffer.
	cache.Store("host", MakeJwt("{\"sub\":\"a\",\"exp\":" + std::to_string(now + 3600) + "}"), "refresh", 0);
	auto token = cache.Lookup("host");
	CHECK(token.Valid());
	CHECK(token.subject == "a");
	CHECK(token.expires_at_epoch == now + 3600 - ofquack::TOKEN_EXPIRY_BUFFER_SECONDS);

	// Fresh: no reason to refresh yet.
	CHECK(!cache.ShouldRefresh("host"));

	// Past 80% of its life, a refresh is due -- between queries, rather than in
	// the middle of one.
	now += static_cast<int64_t>((3600 - ofquack::TOKEN_EXPIRY_BUFFER_SECONDS) * 0.85);
	CHECK(cache.ShouldRefresh("host"));

	// Past the (buffered) expiry it is gone entirely.
	now += 3600;
	CHECK(!cache.Lookup("host").Valid());

	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::SetClockForTesting(nullptr);
}

//! A secret's own token says who is asking. Whoever signed in to the host in the
//! meantime is somebody else, unless the token says the same name.
void TestTokenForKeepsToOnePerson() {
	auto &cache = ofquack::TokenCache::Get();
	cache.Clear();
	const auto token = [](const std::string &who, const std::string &note) {
		return MakeJwt("{\"sub\":\"" + who + "\",\"n\":\"" + note + "\"}");
	};
	const auto configured = token("a", "old");
	CHECK(ofquack::TokenFor("host", "").empty());
	CHECK(ofquack::TokenFor("host", configured) == configured);
	cache.Store("host", token("b", "new"), "", 3600);
	CHECK(ofquack::TokenFor("host", configured) == configured);
	CHECK(ofquack::TokenFor("host", "") == token("b", "new"));
	// Not even the same person's: the browser's sign-in may carry other rights.
	cache.Store("host", token("a", "new"), "", 3600);
	CHECK(ofquack::TokenFor("host", configured) == configured);
	cache.Clear();
}

//! The probe has to fit wherever a later page of the same statement does.
void TestProbePastAnyEndIsNoLongerThanAPage() {
	CHECK(ofquack::ProbePastAnyEnd("SELECT a FROM t;").size() <= ofquack::ApplyPagination("SELECT a FROM t;", 1, 1).size());
	CHECK(Contains(ofquack::ProbePastAnyEnd("SELECT a FROM t"), "SELECT a FROM t OFFSET 1e15 ROW"));
}

void TestTokenCacheFallbackLifetime() {
	int64_t now = 500000;
	ofquack::TokenCache::SetClockForTesting([&now]() { return now; });
	ofquack::TokenCache::Get().Clear();
	auto &cache = ofquack::TokenCache::Get();

	// No exp and no expires_in: a fixed lifetime rather than treating it as
	// eternal, which would mean discovering the expiry as a failed query.
	cache.Store("host", "not-a-jwt", "", 0);
	auto token = cache.Lookup("host");
	CHECK(token.Valid());
	CHECK(token.expires_at_epoch ==
	      now + ofquack::FALLBACK_TOKEN_LIFETIME_SECONDS - ofquack::TOKEN_EXPIRY_BUFFER_SECONDS);

	// expires_in is used when the token says nothing itself. Note the safety
	// margin is capped at half the life: a two-minute token would otherwise be
	// discarded on arrival, since the full margin exceeds it.
	cache.Store("other", "not-a-jwt", "", 120);
	auto short_token = cache.Lookup("other");
	CHECK(short_token.Valid());
	CHECK(short_token.expires_at_epoch == now + 60);

	// Tokens are per host: signing in to one instance is not signing in to another.
	CHECK(!cache.Lookup("third").Valid());

	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::SetClockForTesting(nullptr);
}

void TestWebSocketUrlParsing() {
	std::string host;
	uint16_t port = 0;
	std::string path;

	CHECK(ofquack::ParseWebSocketUrl("ws://127.0.0.1:9222/devtools/page/ABC", host, port, path));
	CHECK(host == "127.0.0.1");
	CHECK(port == 9222);
	CHECK(path == "/devtools/page/ABC");

	CHECK(ofquack::ParseWebSocketUrl("ws://127.0.0.1/x", host, port, path));
	CHECK(port == 80);

	// Only ws:// -- the debugging port is plain HTTP on loopback.
	CHECK(!ofquack::ParseWebSocketUrl("wss://example.com/x", host, port, path));
	CHECK(!ofquack::ParseWebSocketUrl("http://127.0.0.1:9222/x", host, port, path));
}

//! The handshake value from RFC 6455's own example, so this checks the SHA-1
//! and base64 wiring against a published vector rather than against itself.
void TestWebSocketAcceptKey() {
	CHECK(ofquack::ComputeWebSocketAccept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

void TestJsonFieldReading() {
	const std::string document = R"({"id":7,"result":{"value":{"status":"success","token":"abc.def","expiresIn":3600}}})";

	CHECK(ofquack::json::StringField(document, "status") == "success");
	CHECK(ofquack::json::StringField(document, "token") == "abc.def");
	CHECK(ofquack::json::IntegerField(document, "expiresIn") == 3600);
	CHECK(ofquack::json::IntegerField(document, "id") == 7);
	CHECK(ofquack::json::StringField(document, "missing").empty());
	// A number is not a string, and vice versa.
	CHECK(ofquack::json::StringField(document, "expiresIn").empty());
	CHECK(ofquack::json::IntegerField(document, "status") == 0);

	// Escapes are undone.
	CHECK(ofquack::json::StringField(R"({"a":"line\nbreak"})", "a") == "line\nbreak");
	CHECK(ofquack::json::StringField(R"({"a":"quote\"inside"})", "a") == "quote\"inside");
}

void TestJsonArraySplitting() {
	const std::string targets = R"([{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:9222/a"},)"
	                            R"({"type":"background_page","webSocketDebuggerUrl":"ws://127.0.0.1:9222/b"}])";
	const auto elements = ofquack::json::ParseArray(targets);
	CHECK(elements.size() == 2);
	CHECK(ofquack::json::StringField(elements[0], "type") == "page");
	CHECK(ofquack::json::StringField(elements[1], "type") == "background_page");

	CHECK(ofquack::json::ParseArray("[]").empty());
	CHECK(ofquack::json::ParseArray("not json").empty());
}

void TestJsonQuoting() {
	CHECK(ofquack::json::QuoteString("plain") == "\"plain\"");
	CHECK(ofquack::json::QuoteString("say \"hi\"") == "\"say \\\"hi\\\"\"");
	CHECK(ofquack::json::QuoteString("a\nb") == "\"a\\nb\"");
	CHECK(ofquack::json::QuoteString("back\\slash") == "\"back\\\\slash\"");
}

//! The BI Publisher service is at the same path on every Fusion instance, so
//! naming the host is enough; requiring the whole URL asks the user to repeat
//! a constant, and getting it slightly wrong sends the request to the
//! application, which answers with its home page.
void TestEndpointNormalisation() {
	using ofquack::NormalizeFusionEndpoint;
	const std::string SERVICE = "/xmlpserver/services/ExternalReportWSSService?WSDL";

	CHECK(NormalizeFusionEndpoint("https://fa.example.com") == "https://fa.example.com" + SERVICE);
	CHECK(NormalizeFusionEndpoint("https://fa.example.com/") == "https://fa.example.com" + SERVICE);
	// A missing scheme is assumed to be https, not http.
	CHECK(NormalizeFusionEndpoint("fa.example.com") == "https://fa.example.com" + SERVICE);
	CHECK(NormalizeFusionEndpoint("  https://fa.example.com  ") == "https://fa.example.com" + SERVICE);
	CHECK(NormalizeFusionEndpoint("https://fa.example.com:443") == "https://fa.example.com:443" + SERVICE);

	// An endpoint that already carries a path was written deliberately.
	const auto full = "https://fa.example.com" + SERVICE;
	CHECK(NormalizeFusionEndpoint(full) == full);
	CHECK(NormalizeFusionEndpoint("https://proxy.example.com/fusion/xmlpserver/services/X?WSDL") ==
	      "https://proxy.example.com/fusion/xmlpserver/services/X?WSDL");

	CHECK(NormalizeFusionEndpoint("").empty());
	CHECK(NormalizeFusionEndpoint("   ").empty());
}

//! Messages show where a request went, never what else its URL carried.
void TestUrlsAreShownWithoutCredentials() {
	using ofquack::PrintableUrl;
	CHECK(PrintableUrl("https://u:p%40ss@fa.example.com:8443/a/b?token=x#y") == "https://fa.example.com:8443/a/b");
	CHECK(PrintableUrl("u:p@fa.example.com") == "fa.example.com");
	CHECK(PrintableUrl("https://fa.example.com/a@b") == "https://fa.example.com/a@b");
	CHECK(PrintableUrl("https://u:p@h?x=/@y") == "https://h" && PrintableUrl("").empty());

	CHECK(!ofquack::SendsInTheClear("HTTPS://fa.example.com") && ofquack::SendsInTheClear("http://fa.example.com"));
	CHECK(!ofquack::SendsInTheClear("http://127.0.0.1:80/x") && !ofquack::SendsInTheClear("http://[::1]:80/x"));
	// A name that only begins like this machine's.
	CHECK(ofquack::SendsInTheClear("http://127.0.0.1.example.com") &&
	      ofquack::SendsInTheClear("http://localhost@fa.example.com"));

	ofquack::HttpRequest request;
	request.url = "http://user:hidden@127.0.0.1:1/path?key=secret";
	request.connect_timeout_seconds = 1;
	request.read_timeout_seconds = 1;
	std::string error;
	try {
		ofquack::HttpClient().Get(request);
	} catch (const ofquack::FusionError &failed) {
		error = failed.what();
	}
	CHECK(error.find("GET http://127.0.0.1:1/path") != std::string::npos);
	CHECK(error.find("hidden") == std::string::npos && error.find("secret") == std::string::npos);
}

//! A report deployed while the process runs is found, one that is there is not asked about again.
void TestAbsentReportIsAskedAboutAgain() {
	ofquack::KnownReports known;
	const auto later = 1000 + ofquack::KnownReports::ABSENT_FOR_SECONDS;
	CHECK(!known.Find("r", 1000));
	known.Put("r", false, 1000);
	CHECK(known.Find("r", later - 1) == std::optional<bool>(false) && !known.Find("r", later));
	known.Put("r", true, later);
	CHECK(known.Find("r", later * 100) == std::optional<bool>(true));
}

//! sso_login_url is optional: the report endpoint and the application share a
//! host, and reaching the application unauthenticated is what triggers the
//! sign-on redirect. Asking for it again would be asking twice for one fact.
void TestDefaultLoginUrl() {
	CHECK(ofquack::DefaultLoginUrl("https://fa.example.com/xmlpserver/services/X?WSDL") == "https://fa.example.com");
	CHECK(ofquack::DefaultLoginUrl("https://fa.example.com:443/x") == "https://fa.example.com:443");
	// An endpoint with no scheme still yields something openable.
	CHECK(ofquack::DefaultLoginUrl("fa.example.com/x") == "https://fa.example.com");
	// Credentials in the authority must not be handed to the browser.
	CHECK(ofquack::DefaultLoginUrl("https://user:pass@fa.example.com/x") == "https://fa.example.com");
	CHECK(ofquack::DefaultLoginUrl("").empty());
}

//! The script is what actually collects the token, so the endpoints it calls
//! are worth pinning: they are the whole integration contract with Fusion.
void TestTokenCollectionScript() {
	const std::string script = ofquack::TokenCollectionScript();
	CHECK(Contains(script, "/fscmRestApi/anticsrf"));
	CHECK(Contains(script, "/fscmRestApi/tokenrelay"));
	// tokenrelay refuses a request without the anti-CSRF header, which is what
	// stops another site from collecting a token this way.
	CHECK(Contains(script, "X-XSRF-TOKEN"));
	CHECK(Contains(script, "same-origin"));
	// It reports rather than throws while the user is still signing in.
	CHECK(Contains(script, "waiting"));

	// It must survive being embedded in a JSON message to Chrome.
	const auto quoted = ofquack::json::QuoteString(script);
	CHECK(quoted.front() == '"');
	CHECK(quoted.back() == '"');
}

// ---------------------------------------------------------------------------
// Circuit breaker
// ---------------------------------------------------------------------------

//! A fake clock, so the suite can cross the recovery window without sleeping.
struct TestClock {
	std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();

	std::function<std::chrono::steady_clock::time_point()> Fn() {
		return [this]() { return now; };
	}
	void Advance(int64_t ms) {
		now += std::chrono::milliseconds(ms);
	}
};

void TestBreakerOpensAfterConsecutiveFailures() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {3, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	breaker.RequireClosed("host"); // fine while closed
	breaker.RecordFailure();
	breaker.RecordFailure();
	breaker.RequireClosed("host"); // still under the threshold
	breaker.RecordFailure();

	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::OPEN);
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));
}

//! One success is enough to forget the earlier failures: they have to be
//! consecutive, otherwise a long-lived connection trips on unrelated blips.
void TestBreakerResetsOnSuccess() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {3, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	breaker.RecordFailure();
	breaker.RecordFailure();
	breaker.RecordSuccess();
	breaker.RecordFailure();
	breaker.RecordFailure();

	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::CLOSED);
}

void TestBreakerProbesAfterRecoveryWindow() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {1, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	breaker.RecordFailure();
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	clock.Advance(59000);
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	// Window passed: one probe is let through.
	clock.Advance(2000);
	breaker.RequireClosed("host");
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::HALF_OPEN);

	// The probe failed, so the wait starts again rather than admitting a flood.
	breaker.RecordFailure(true);
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::OPEN);
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	// A successful probe closes it.
	clock.Advance(61000);
	breaker.RequireClosed("host");
	breaker.RecordSuccess();
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::CLOSED);
}

//! Half-open means one probe, not "everyone who arrives after the wait".
//! Letting them all through is the stampede into a sick instance the breaker
//! exists to prevent, and with BI Publisher each of them leaves a session
//! behind on a server that is already struggling.
void TestBreakerAdmitsOnlyOneProbe() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {1, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	breaker.RecordFailure();
	clock.Advance(61000);

	breaker.RequireClosed("host");
	// The probe is out and has not reported back, so the next caller waits.
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	// Once it reports, the breaker is closed and everyone goes through.
	breaker.RecordSuccess();
	breaker.RequireClosed("host");
	breaker.RequireClosed("host");

	// The same holds after a failed probe: the wait restarts, and when it is
	// over exactly one caller gets to try again.
	breaker.RecordFailure();
	clock.Advance(61000);
	breaker.RequireClosed("host");
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));
}

//! A probe that ends in a refusal reports no outcome. It used to keep the probe
//! flag set, so every later request was told a probe was out -- for as long as
//! the process lived. Released, it hands the probe to the next caller.
void TestBreakerReleasedProbeLetsNextCallerProbe() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {1, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	CHECK(!breaker.RequireClosed("host")); // closed: not a probe

	breaker.RecordFailure();
	clock.Advance(61000);
	CHECK(breaker.RequireClosed("host")); // the probe
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	breaker.ReleaseProbe();
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::HALF_OPEN);
	CHECK(breaker.RequireClosed("host")); // the next caller probes
	CHECK(Throws([&]() { breaker.RequireClosed("host"); }));

	breaker.RecordSuccess();
	CHECK(!breaker.RequireClosed("host"));
}

//! A request let through while the breaker was closed can fail after it opened.
//! That failure used to free the probe's slot and restart the wait under a
//! probe still out, so a second probe went in beside it, and a failed probe
//! after a late success reopened nothing.
void TestBreakerLateFailureLeavesProbeAlone() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {1, 60000});
	TestClock clock;
	breaker.SetClockForTesting(clock.Fn());

	CHECK(!breaker.RequireClosed("host")); // the late one, sent while closed
	breaker.RecordFailure();               // another request opens it
	clock.Advance(61000);
	CHECK(breaker.RequireClosed("host")); // the probe

	breaker.RecordFailure(); // the late one fails now
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::HALF_OPEN);
	CHECK(Throws([&]() { breaker.RequireClosed("host"); })); // the probe still holds the slot

	breaker.RecordFailure(true); // the probe's own verdict counts
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::OPEN);

	// A probe failing after a late success closed the breaker is an ordinary failure.
	clock.Advance(61000);
	CHECK(breaker.RequireClosed("host"));
	breaker.RecordSuccess();
	breaker.RecordFailure(true);
	CHECK(breaker.CurrentState() == ofquack::CircuitBreaker::State::OPEN);
}

//! A refusal is not a failure. A token without the Access SOAP privilege used
//! to count, and on a live instance two such queries opened the breaker and
//! blocked the host for a minute.
void TestBreakerCountsOnlyInstanceFailures() {
	CHECK(ofquack::CountsAgainstBreaker(ofquack::RetryableError("timeout")));
	CHECK(ofquack::CountsAgainstBreaker(ofquack::FusionError("unexpected")));
	CHECK(!ofquack::CountsAgainstBreaker(ofquack::PermanentError("ORA-00942")));
	CHECK(!ofquack::CountsAgainstBreaker(ofquack::AuthenticationError("bad password")));
	CHECK(!ofquack::CountsAgainstBreaker(ofquack::TokenExpiredError("lacks the Access SOAP privilege")));
	CHECK(!ofquack::CountsAgainstBreaker(ofquack::CancelledError("interrupted")));
}

//! The error names the host and says how long the wait is, since "circuit open"
//! on its own tells an analyst nothing actionable.
void TestBreakerErrorIsInformative() {
	ofquack::CircuitBreaker breaker(ofquack::CircuitBreakerSettings {1, 60000});
	breaker.RecordFailure();
	try {
		breaker.RequireClosed("fusion.example.com");
		CHECK(false);
	} catch (const ofquack::CircuitOpenError &error) {
		const std::string message = error.what();
		CHECK(message.find("fusion.example.com") != std::string::npos);
		CHECK(message.find("not attempted") != std::string::npos);
	}
}

// ---------------------------------------------------------------------------
// Host keys
// ---------------------------------------------------------------------------

//! Two spellings of one instance must map to one throttle, or the limit that
//! protects the server silently doubles.
void TestHostOf() {
	CHECK(ofquack::HostOf("https://fusion.example.com/xmlpserver/services/X?WSDL") == "fusion.example.com");
	CHECK(ofquack::HostOf("http://fusion.example.com") == "fusion.example.com");
	// The default port and the case of a name say nothing different.
	CHECK(ofquack::HostOf("https://fusion.example.com:443/path") == "fusion.example.com");
	CHECK(ofquack::HostOf("https://FA.Example.com/x") == "fa.example.com");
	CHECK(ofquack::HostOf("https://fusion.example.com:8443/path") == "fusion.example.com:8443");
	CHECK(ofquack::HostOf("http://fusion.example.com:443/path") == "fusion.example.com:443");
	CHECK(ofquack::IsRetryableCurlError(16) && ofquack::IsRetryableCurlError(92));
	// Credentials in the authority would otherwise leak into error messages.
	CHECK(ofquack::HostOf("https://user:pass@fusion.example.com/x") == "fusion.example.com");
}

//! The throttle bounds concurrency rather than rate: the slot is held for the
//! whole request, so a second caller waits for the first to finish.
//! The browser's output goes nowhere: a daemon that signs in through Chrome
//! must not find Chrome's updater and crash reporter in its own log.
void TestChildOutputStaysOutOfOurs() {
#ifndef _WIN32
	char path[] = "/tmp/fusion_scanner_child_output_XXXXXX";
	const int capture = mkstemp(path);
	CHECK(capture >= 0);
	std::fflush(stdout);
	std::fflush(stderr);
	const int saved_out = dup(STDOUT_FILENO);
	const int saved_err = dup(STDERR_FILENO);
	dup2(capture, STDOUT_FILENO);
	dup2(capture, STDERR_FILENO);
	{
		ofquack::ChildProcess child("/bin/sh", {"-c", "echo to-stdout; echo to-stderr >&2"});
		const auto give_up = std::chrono::steady_clock::now() + std::chrono::seconds(10);
		while (child.IsRunning() && std::chrono::steady_clock::now() < give_up) {
			std::this_thread::sleep_for(std::chrono::milliseconds(10));
		}
	}
	dup2(saved_out, STDOUT_FILENO);
	dup2(saved_err, STDERR_FILENO);
	close(saved_out);
	close(saved_err);
	char buffer[64];
	const auto read_bytes = pread(capture, buffer, sizeof(buffer), 0);
	close(capture);
	unlink(path);
	CHECK(read_bytes == 0);
#endif
}

void TestThrottleSerialisesConcurrentCallers() {
	ofquack::ResetHostStateForTesting();
	auto throttle = ofquack::ThrottleForHost("host", 1);

	std::atomic<int> concurrent {0};
	std::atomic<int> peak {0};
	std::vector<std::thread> workers;
	for (int i = 0; i < 4; i++) {
		workers.emplace_back([&]() {
			ofquack::HostThrottle::Slot slot(*throttle);
			const int now = ++concurrent;
			int seen = peak.load();
			while (now > seen && !peak.compare_exchange_weak(seen, now)) {
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
			--concurrent;
		});
	}
	for (auto &worker : workers) {
		worker.join();
	}
	CHECK(peak.load() == 1);
	ofquack::ResetHostStateForTesting();
}

//! The JSON data model's payload as BI Publisher writes it.
std::string MakeJsonReport(const std::string &names, const std::vector<std::string> &rows) {
	std::string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!--Generated by Oracle Analytics Publisher -->\n"
	                  "<DATA_DS><DS_COLS>\n";
	xml += names.empty() ? "" : "<ROW>\n<C>\n" + names + "</C>\n</ROW>\n";
	xml += "</DS_COLS>\n<DS_ROWS>\n";
	for (const auto &row : rows) {
		xml += "<ROW>\n<J>" + row + "</J>\n</ROW>\n";
	}
	return xml + "</DS_ROWS>\n</DATA_DS>";
}

void TestJsonReportReadsRows() {
	const auto report = ParseRows(MakeJsonReport("{\"Amount (USD)\":null,\"B\":null,\"S\":null}",
	                                             {"{\"Amount (USD)\":0.5,\"S\":\"a<b & c\"}", "\n{\"S\":\"x\"}", "{}"}));
	CHECK((report.columns == std::vector<std::string> {"Amount (USD)", "B", "S"}));
	CHECK(report.rows.size() == 3 && !report.truncated);
	CHECK(report.rows[0].at("Amount (USD)") == ".5");
	CHECK(report.rows[0].at("S") == "a<b & c");
	CHECK(report.rows[0].count("B") == 0);
	CHECK(report.rows[1].at("S") == "x");
	CHECK(report.rows[2].empty());

	// The names arrive even when no row does.
	const auto empty = ParseRows(MakeJsonReport("{\"A\":null}", {}));
	CHECK(empty.rows.empty() && empty.columns.size() == 1);
	CHECK(ParseRows("<DATA_DS><DS_COLS/><DS_ROWS/></DATA_DS>").rows.empty());
}

//! Entities in a value are the value: nothing on the way escapes a CLOB. Two
//! distinct values that used to arrive as one, and one that forged a column.
void TestJsonReportKeepsEntitiesInValues() {
	const auto report = ParseRows(MakeJsonReport(
	    "{\"A\":null,\"B\":null}", {"{\"A\":\"&lt;&amp;&quot;&#65;\",\"B\":\"<&\"}", "{\"A\":\"x&quot;,&quot;B&quot;:&quot;y\"}"}));
	CHECK(report.rows[0].at("A") == "&lt;&amp;&quot;&#65;" && report.rows[0].at("B") == "<&");
	CHECK(report.rows[1].at("A") == "x&quot;,&quot;B&quot;:&quot;y" && report.rows[1].count("B") == 0);
	// An escaped object is the VARCHAR2 form, which loses that difference.
	CHECK(Throws([]() { ParseRows(MakeJsonReport("{\"A\":null}", {"{&quot;A&quot;:1}"})); }));
}

void TestJsonReportReadsRawClobRows() {
	const auto report = ParseRows(MakeJsonReport(
	    "{\"S\":null,\"N\":null}", {"\n{\"S\":\"a<b & c </J>\\n</ROW> \\\"q\\\" \\u00e9 \\ud834\\udd1e\",\"N\":-0.25}",
	                                "\n{\"S\":{\"k\":[1,\"}\"]},\"N\":1E+3}", "{\"S\":null}"}));
	CHECK(report.rows.size() == 3);
	CHECK(report.rows[0].at("S") == "a<b & c </J>\n</ROW> \"q\" \xC3\xA9 \xF0\x9D\x84\x9E");
	CHECK(report.rows[0].at("N") == "-.25");
	CHECK(report.rows[1].at("S") == "{\"k\":[1,\"}\"]}");
	CHECK(report.rows[1].at("N") == "1000");
	CHECK(report.rows[2].count("S") == 0);
	// An empty CLOB is a value; a NULL is not there.
	const auto clob = ParseRows(MakeJsonReport("{\"C\":null}", {"{\"C\":\"\"}"}));
	CHECK(clob.empty_is_text && clob.rows[0].count("C") == 1 && clob.rows[0].at("C").empty());
	CHECK(!ParseRows(MakeReportXML("&lt;ROWSET&gt;&lt;ROW&gt;&lt;C/&gt;&lt;/ROW&gt;&lt;/ROWSET&gt;")).empty_is_text);
}

//! Wherever the response is cut, the rows that arrived whole are kept and the
//! cut is marked; none is ever invented, and no cut passes for the whole.
void TestJsonReportCutAnywhere() {
	const auto whole = MakeJsonReport("{\"A\":null}", {"{\"A\":1}", "\n{\"A\":2}"});
	const auto first_row_end = whole.find("</ROW>", whole.find("<DS_ROWS>")) + 6;
	for (size_t size = whole.find("<DS_COLS") + 9; size < whole.size(); size++) {
		const auto cut = whole.substr(0, size);
		if (size < first_row_end) {
			CHECK(Throws([&]() { ParseRows(cut); }));
			continue;
		}
		const auto report = ParseRows(cut);
		CHECK(report.truncated && !report.rows.empty() && report.rows.size() <= 2);
	}
	// Damage in the middle is an error, not a cut.
	CHECK(Throws([]() { ParseRows(MakeJsonReport("{\"A\":null}", {"{\"A\":1}", "{\"A\":", "{}"})); }));
	// A cut inside an empty element's tag is a cut too; a nil data set is empty.
	const auto nil_cut = ParseRows(whole.substr(0, first_row_end) + "\n<ROW><J/");
	CHECK(nil_cut.truncated && nil_cut.rows.size() == 1);
	CHECK(ParseRows("<DATA_DS><DS_COLS/><DS_ROWS xsi:nil=\"true\"/></DATA_DS>").rows.empty());
}

//! Rows tied on the order at a page boundary can trade places between the two
//! executions, unless nothing tells them apart.
void TestColumnSplittingATie() {
	using ofquack::ColumnSplittingATie;
	const auto page = [](std::vector<ofquack::ReportRow> rows) {
		ofquack::ParsedReport report;
		report.rows = std::move(rows);
		report.columns = {"S", "T"};
		return report;
	};
	const auto a = page({{{"S", "x"}, {"T", "a"}}, {{"S", "x"}, {"T", "b"}}});
	CHECK(ColumnSplittingATie(a, page({{{"S", "x"}, {"T", "c"}}}), {"S"}) == std::optional<std::string>("T"));
	// Not tied at the boundary, or ordered by everything that differs.
	CHECK(!ColumnSplittingATie(a, page({{{"S", "y"}, {"T", "c"}}}), {"S"}));
	CHECK(!ColumnSplittingATie(a, page({{{"S", "x"}, {"T", "c"}}}), {"S", "T"}));
	CHECK(!ColumnSplittingATie(a, page({{{"S", "x"}, {"T", "c"}}}), {}));
	// Equal rows are no proof: a, a, b tied may be read as a, a and a again.
	const auto same = page({{{"S", "x"}, {"T", "a"}}, {{"S", "x"}, {"T", "a"}}});
	CHECK(ColumnSplittingATie(same, page({{{"S", "x"}, {"T", "a"}}}), {"S"}) == std::optional<std::string>("T"));
	// Absent and empty are both NULL in the old model, so these tie.
	CHECK(ColumnSplittingATie(page({{{"S", "x"}}}), page({{{"S", "y"}, {"T", ""}}}), {"T"}) ==
	      std::optional<std::string>("S"));
}

//! The client credentials request, every value form-encoded.
void TestOAuthTokenForm() {
	ofquack::OAuthClient client;
	client.client_id = "app";
	CHECK(ofquack::OAuthTokenForm(client) == "grant_type=client_credentials&client_id=app");
	client.client_secret = "s&x=1";
	client.scope = "urn:opc:resource:a b";
	CHECK(ofquack::OAuthTokenForm(client) == "grant_type=client_credentials&client_id=app&client_secret=s%26x%3D1"
	                                         "&scope=urn%3Aopc%3Aresource%3Aa%20b");
	// In a header instead, each part form-encoded first (RFC 6749 2.3.1).
	client.client_auth = "basic";
	CHECK(ofquack::OAuthTokenForm(client) == "grant_type=client_credentials&scope=urn%3Aopc%3Aresource%3Aa%20b");
	CHECK(ofquack::OAuthBasicHeader(client) == "Authorization: Basic YXBwOnMlMjZ4JTNEMQ==");
}

void TestJsonReportRefusesDuplicateNames() {
	for (const std::string rows : {"", "{\"ID\":1,\"ID\":2}"}) {
		CHECK(Throws([&]() {
			ParseRows(MakeJsonReport("{\"ID\":null,\"ID\":null}", rows.empty() ? std::vector<std::string>() : std::vector<std::string> {rows}));
		}));
	}
	for (const std::string row : {"{\"ID\":1,\"ID\":2}", "{\"ID\":null,\"ID\":7}", "{\"ID\":7,\"ID\":null}",
	                              "{\"ID\":null,\"ID\":null}"}) {
		CHECK(Throws([&]() { ParseRows(MakeJsonReport("{\"ID\":null}", {row})); }));
	}
}

void TestInferenceKeepsNumbersThatDoNotFit() {
	using ofquack::InferColumnType;
	using ofquack::InferredType;
	const auto type = [](const std::vector<std::string> &values) { return InferColumnType(values).type; };
	CHECK(type({"1" + std::string(125, '0')}) == InferredType::VARCHAR);
	CHECK(type({"." + std::string(129, '0') + "1"}) == InferredType::VARCHAR);
	// 38 digits fit, 39 do not, wherever the point is and across rows.
	CHECK(type({std::string(38, '9')}) == InferredType::DECIMAL);
	CHECK(type({std::string(39, '9')}) == InferredType::VARCHAR);
	CHECK(type({std::string(30, '9') + ".12345678"}) == InferredType::DECIMAL);
	CHECK(type({std::string(30, '9') + ".123456789"}) == InferredType::VARCHAR);
	CHECK(type({std::string(30, '9'), ".123456789"}) == InferredType::VARCHAR);
	CHECK(InferColumnType({"12.5", ".125"}).scale == 3);
	// Zero needs no digit before the point.
	const std::string tiny = "." + std::string(37, '0') + "1";
	for (const std::string zero : {"0", "-0", "0.0"}) {
		CHECK(type({zero, tiny}) == InferredType::DECIMAL && InferColumnType({zero, tiny}).scale == 38);
	}
	CHECK(type({"1", tiny}) == InferredType::VARCHAR);
}

//! RAW mode's rows are not read: what its values say cannot be told.
void TestJsonReportRefusesRawCursor() {
	CHECK(Throws([]() { ParseRows("<DATA_DS><DS_COLS/><DS_ROWS><ROW><C>1</C></ROW></DS_ROWS></DATA_DS>"); }));
	// The first model is still read as before, also with its parameters echoed.
	CHECK(!ofquack::IsJsonReport(MakeReportXML("&lt;ROWSET/&gt;")));
}

void TestJsonValuesReadAsOracleText() {
	using ofquack::OracleNumberText;
	// Text is text, also when it looks like what JSON_OBJECT writes for a DATE.
	for (const std::string text : {"2024-09-16T18:24:53", "2024-09-16T18:24:53.123456", "2026-11-21T10:30:00Z"}) {
		CHECK(ParseRows(MakeJsonReport("{\"A\":null}", {"{\"A\":\"" + text + "\"}"})).rows[0].at("A") == text);
		CHECK(ofquack::InferColumnType({text}).type == ofquack::InferredType::TIMESTAMP);
	}
	const std::pair<const char *, std::string> NUMBERS[] = {
	    {"0.5", ".5"},   {"-0.25", "-.25"},   {"0", "0"},       {"-0.0", "0"},           {"-7", "-7"},
	    {"1.50", "1.5"}, {"1E+3", "1000"},    {"100", "100"},   {"-0.000001", "-.000001"}, {"12.5e-3", ".0125"},
	    {"1.25e1", "12.5"}, {"12345678901234567890", "12345678901234567890"}, {"1E+125", "1" + std::string(125, '0')}};
	for (const auto &number : NUMBERS) {
		CHECK(OracleNumberText(number.first) == number.second);
	}
}

void TestReportCallCarriesChunksAndMode() {
	using ofquack::ReportCall;
	std::string sql = "select '";
	while (sql.size() < 3 * ofquack::JSON_CHUNK_BYTES) {
		sql += "\xD0\xB6\xE2\x82\xAC\xF0\x9D\x84\x9E" "a";
	}
	std::string joined;
	for (const auto &chunk : ofquack::JsonSqlChunks(sql)) {
		const auto decoded = base64_decode(chunk);
		CHECK(decoded.size() <= ofquack::JSON_CHUNK_BYTES);
		CHECK((static_cast<unsigned char>(decoded[0]) & 0xC0) != 0x80);
		joined += decoded;
	}
	CHECK(joined == sql);
	const std::string too_long(ofquack::JSON_CHUNKS * ofquack::JSON_CHUNK_BYTES + 1, 'x');
	CHECK(Throws([&]() { ofquack::JsonSqlChunks(too_long); }));
	CHECK(Throws([&]() { ofquack::BuildReportCall(ReportCall::XMLGEN, sql, "/r.xdo"); }));

	const auto body = ofquack::BuildReportCall(ReportCall::ABS, "select 1 from dual", "/Custom/A&B/RP.xdo");
	CHECK(Contains(body, "<pub:name>q1</pub:name>") && !Contains(body, "<pub:name>q2</pub:name>"));
	CHECK(Contains(body, "<pub:name>p_mode</pub:name><pub:values><pub:item>ABS</pub:item>"));
	CHECK(Contains(body, "/Custom/A&amp;B/RP.xdo"));
	CHECK(ofquack::JsonReportNextTo("/Custom/Financials/RP_ARB.xdo") == "/Custom/Financials/RP_ARB2_V3.xdo");
	CHECK(ofquack::ReportExistsAnswer("<ns2:isReportExistReturn>true</ns2:isReportExistReturn>") == true);
	CHECK(ofquack::ReportExistsAnswer("<ns2:isReportExistReturn>false</ns2:isReportExistReturn>") == false);
	CHECK(!ofquack::ReportExistsAnswer("<env:Fault><env:Reason/></env:Fault>").has_value());
	CHECK(!ofquack::ReportExistsAnswer("<isReportExistReturn>").has_value());
	CHECK(!ofquack::ReportExistsAnswer("<isReportExistReturn>maybe</isReportExistReturn>").has_value());
	CHECK(ofquack::ReportExistsAnswer("<e:B xmlns:e='e'><p:isReportExistReturn xmlns:p=\"urn:test\" a='b'>\n true \n"
	                                  "</p:isReportExistReturn></e:B>") == true);
	CHECK(ofquack::ReportExistsAnswer("<isReportExistReturn>1</isReportExistReturn>") == true);
	CHECK(ofquack::ReportExistsAnswer("<isReportExistReturn>0</isReportExistReturn>") == false);
}

void TestJsonReportFallbacks() {
	using ofquack::ReportCall;
	std::string calls;
	// What each call fails with: "" succeeds, ORA- is a refusal, the rest is permanent.
	const auto run = [&](const std::string &abs, const std::string &xmlgen, const std::string &own) {
		calls.clear();
		return ofquack::ExecuteJsonReport("/j.xdo", own, [&](ReportCall call, const std::string &path) -> std::string {
			static const char *const NAMES[] = {"XMLGEN", "ABS"};
			const std::string name = NAMES[static_cast<int>(call)];
			calls += name + path + " ";
			const std::string failure = call == ReportCall::ABS ? abs : call == ReportCall::XMLGEN ? xmlgen : "";
			if (failure.compare(0, 4, "ORA-") == 0) {
				throw ofquack::QueryRejectedError(failure);
			}
			if (failure == "401") {
				throw ofquack::AuthenticationError(failure);
			}
			if (failure == "Report definition not found") {
				throw ofquack::ReportUnusableError(failure);
			}
			if (!failure.empty()) {
				throw ofquack::PermanentError(failure);
			}
			return name;
		});
	};
	CHECK(run("", "", "/x.xdo") == "ABS");
	const std::string type = "ORA-40654: type";
	CHECK(run(type, "", "/x.xdo") == "XMLGEN");
	CHECK(Throws([&]() { run(type, "ORA-01722: number", "/x.xdo"); }));
	CHECK(Throws([&]() { run(type, "401", "/x.xdo"); }));
	// No dbms_xmlgen report to turn to: the refusal, and what to do about it.
	for (const std::string own : {"/J.xdo", "/x.xdo"}) {
		std::string message;
		try {
			run(type, "Report definition not found", own);
		} catch (const ofquack::QueryRejectedError &error) {
			message = error.what();
		}
		CHECK(Contains(message, "ORA-40654") && Contains(message, "ROWIDTOCHAR"));
		CHECK(calls == (own == "/J.xdo" ? "ABS/j.xdo " : "ABS/j.xdo XMLGEN/x.xdo "));
	}
	CHECK(Throws([&]() { run(type, "report engine busy", "/x.xdo"); }));
	// Duplicate names are refused by every model; asking the next is a waste.
	std::string refusal;
	try {
		run("ORA-00918: ambiguous", "", "/x.xdo");
	} catch (const ofquack::QueryRejectedError &error) {
		refusal = error.what();
	}
	CHECK(Contains(refusal, "ORA-00918") && Contains(refusal, "aliases"));
	CHECK(calls == "ABS/j.xdo ");
	CHECK(Throws([&]() { run("ORA-00904: invalid", "", "/x.xdo"); }));
	CHECK(calls == "ABS/j.xdo ");
}

//! Values arrive as they are inside the layout. These are BI Publisher's own
//! responses, recorded live by the JDBC driver.
void TestXmlgenLayoutKeepsValuesVerbatim() {
	const auto escape = [](const std::string &text) {
		std::string out;
		for (const char c : text) {
			out += c == '<' ? "&lt;" : c == '>' ? "&gt;" : c == '&' ? "&amp;" : std::string(1, c);
		}
		return out;
	};
	const std::string body = "<ROWSET xmlns:xsi = \"http://www.w3.org/2001/XMLSchema-instance\">\n"
	                         " <ROW>\n"
	                         "  <NL xsi:nil = \"true\"/>\n"
	                         "  <B><b>bold</b></B>\n"
	                         "  <LT>&lt;</LT>\n"
	                         "  <AMP>a<b & c &amp;</AMP>\n"
	                         "  <SP>   </SP>\n"
	                         "  <ML>line1\n  <FAKE>v</FAKE>\n </ML>\n"
	                         "  <CR>\r\ncrlf</CR>\n"
	                         "  <C>x</C>y</C>\n"
	                         "  <CDATA><![CDATA[z]]></CDATA>\n"
	                         "  <COLL>\n   <NUMBER>1</NUMBER>\n  </COLL>\n"
	                         "  <E/>\n"
	                         " </ROW>\n"
	                         " <ROW>\n  <B>2</B>\n </ROW>\n"
	                         "</ROWSET>\n";
	const auto report = ParseRows(MakeReportXML(escape(body)));
	CHECK(report.rows.size() == 2 && !report.truncated);
	const auto &row = report.rows[0];
	CHECK(row.at("NL").empty() && row.at("E").empty());
	CHECK(row.at("B") == "<b>bold</b>");
	CHECK(row.at("LT") == "&lt;");
	CHECK(row.at("AMP") == "a<b & c &amp;");
	CHECK(row.at("SP") == "   ");
	CHECK(row.at("ML") == "line1\n  <FAKE>v</FAKE>\n ");
	CHECK(row.at("CR") == "\r\ncrlf");
	CHECK(row.at("C") == "x</C>y");
	CHECK(row.at("CDATA") == "<![CDATA[z]]>");
	CHECK(row.at("COLL") == "\n   <NUMBER>1</NUMBER>\n  ");
	CHECK(report.columns.front() == "NL" && report.columns.back() == "E");

	// Cut anywhere past the first row, the whole rows are kept and it shows.
	const auto first_row_end = body.find(" </ROW>\n") + 8;
	for (size_t size = first_row_end; size < body.rfind("</ROWSET>") + 9; size++) {
		const auto cut = ParseRows(MakeReportXML(escape(body.substr(0, size))));
		CHECK(cut.truncated && !cut.rows.empty() && cut.rows[0].at("B") == "<b>bold</b>");
	}
	// Damage in the middle of a block that is not cut is an error.
	auto damaged = body;
	damaged.replace(damaged.find("  <B>2"), 2, "");
	CHECK(Throws([&]() { ParseRows(MakeReportXML(escape(damaged))); }));
	// Line ends of the report do not change what its values say.
	CHECK(ParseRows("<DATA_DS>\r\n<G_1>\r\n<RESULT>&lt;ROWSET&gt;\r\n &lt;ROW&gt;\r\n  &lt;A&gt;&amp;lt;&lt;/A&gt;\r\n"
	                "  &lt;N xsi:nil = \"true\"/&gt;\r\n &lt;/ROW&gt;\r\n&lt;/ROWSET&gt;\r\n</RESULT>\r\n</G_1>\r\n</DATA_DS>\r\n")
	          .rows[0]
	          .at("A") == "&lt;");
	// Two columns of one name, one of them NULL, in the layout and out of it.
	CHECK(Throws([&]() {
		ParseRows(MakeReportXML(escape("<ROWSET>\n <ROW>\n  <ID>1</ID>\n  <ID xsi:nil = \"true\"/>\n </ROW>\n</ROWSET>\n")));
	}));
	CHECK(Throws([&]() { ParseRows(MakeReportXML(escape("<ROWSET><ROW><ID>1</ID><ID/></ROW></ROWSET>"))); }));
	// No rows is an answer.
	CHECK(ParseRows(MakeReportXML(escape("<ROWSET>\n</ROWSET>\n"))).rows.empty());
}

void TestAlternativeQuoting() {
	using ofquack::FindKeyword;
	using ofquack::NormalizeSql;
	for (const std::string literal : {"q'[it's a   b -- c]'", "Q'{it's  /* x */}'", "nq'!it's  !'", "q'<it's  >'",
	                                  "q'\xC2\xA7it's  \xC2\xA7'"}) {
		CHECK(NormalizeSql("SELECT " + literal + "   x,  'k   l'  FROM t") == "SELECT " + literal + " x, 'k   l' FROM t");
		CHECK(FindKeyword("SELECT " + literal + " FROM t ORDER BY 1", "ORDER") != std::string::npos);
	}
	CHECK(FindKeyword("SELECT q'[ ORDER BY ]' FROM t", "ORDER") == std::string::npos);
	// A name that ends in q is not a quoting prefix.
	CHECK(NormalizeSql("SELECT seq'a' FROM   t") == "SELECT seq'a' FROM t");
}

void TestNestedClausesAreNotTheStatements() {
	using ofquack::ClassifyForPagination;
	using ofquack::HasOrderBy;
	using ofquack::PaginationVerdict;
	CHECK(!HasOrderBy("SELECT a, ROW_NUMBER() OVER (ORDER BY b) r FROM t"));
	CHECK(!HasOrderBy("SELECT LISTAGG(a) WITHIN GROUP (ORDER BY a) FROM t"));
	CHECK(!HasOrderBy("SELECT * FROM (SELECT a FROM t ORDER BY a) x"));
	CHECK(HasOrderBy("SELECT a, ROW_NUMBER() OVER (ORDER BY b) r FROM t ORDER BY a"));
	CHECK(HasOrderBy("SELECT ')' x FROM (SELECT '(' FROM t) ORDER BY 1"));

	const auto verdict = [](const std::string &sql) { return ClassifyForPagination(sql, 500); };
	// A limit in a subquery is cut again for every page. Whether its order is
	// unique cannot be told, so it is never paged.
	CHECK(verdict("SELECT id FROM (SELECT id FROM emp ORDER BY d FETCH FIRST 100 ROWS ONLY) x ORDER BY id") ==
	      PaginationVerdict::ALREADY_LIMITED);
	CHECK(verdict("SELECT * FROM (SELECT * FROM (SELECT a FROM t ORDER BY a) WHERE ROWNUM < 5) x") ==
	      PaginationVerdict::USES_ROWNUM);
	CHECK(verdict("WITH x AS (SELECT a FROM t) SELECT * FROM x") == PaginationVerdict::YES);
}

void TestSecuredViewsReplaceTablesOnly() {
	using ofquack::ApplySecuredViews;
	// @ is the table, # the view and the table's name as its alias, ! the view.
	const auto fill = [](std::string text, const std::string &quote) {
		const auto put = [&](char mark, const std::string &with) {
			for (size_t at; (at = text.find(mark)) != std::string::npos;) {
				text.replace(at, 1, with);
			}
		};
		const auto table = quote + "PER_JOBS_F" + quote;
		const auto view = quote + "PER_JOB_SECURED_LIST_V" + quote;
		put('#', view + " " + table);
		put('!', view);
		put('@', table);
		return text;
	};
	const std::pair<const char *, const char *> FORMS[] = {
	    {"SELECT * FROM @", "SELECT * FROM #"},
	    {"SELECT @.x, @ . y FROM @ WHERE @.x = 1", "SELECT @.x, @ . y FROM # WHERE @.x = 1"},
	    {"SELECT * FROM a, @", "SELECT * FROM a, #"},
	    {"SELECT * FROM a x, @ y", "SELECT * FROM a x, ! y"},
	    {"SELECT \"y\".a FROM @ \"y\"", "SELECT \"y\".a FROM ! \"y\""},
	    {"SELECT * FROM @ j JOIN @ ON j.a = @.a", "SELECT * FROM ! j JOIN # ON j.a = @.a"},
	    {"SELECT * FROM @ LEFT JOIN @ k USING (a)", "SELECT * FROM # LEFT JOIN ! k USING (a)"},
	    {"SELECT * FROM a JOIN b ON f(a.x, b.y) = 1, @", "SELECT * FROM a JOIN b ON f(a.x, b.y) = 1, #"},
	    {"SELECT * FROM fusion.@", "SELECT * FROM fusion.#"},
	    {"SELECT * FROM (@)", "SELECT * FROM (#)"},
	    {"SELECT * FROM (@ JOIN a ON 1 = 1), @", "SELECT * FROM (# JOIN a ON 1 = 1), #"},
	    // Oracle takes the alias after ONLY (...), not inside it (ORA-00907).
	    {"SELECT * FROM ONLY(@)", "SELECT * FROM ONLY(!) @"},
	    {"SELECT * FROM a CROSS APPLY @", "SELECT * FROM a CROSS APPLY #"},
	    {"SELECT * FROM a, (SELECT 1 FROM b), @", "SELECT * FROM a, (SELECT 1 FROM b), #"},
	    {"SELECT * FROM a WHERE x IN (SELECT x FROM @)", "SELECT * FROM a WHERE x IN (SELECT x FROM #)"},
	    {"SELECT (SELECT MAX(x) FROM @) FROM a, @", "SELECT (SELECT MAX(x) FROM #) FROM a, #"},
	    {"SELECT 1 FROM a UNION ALL SELECT 2 FROM @", "SELECT 1 FROM a UNION ALL SELECT 2 FROM #"},
	    {"SELECT * FROM /*+ h */ @", "SELECT * FROM /*+ h */ #"},
	    // Words that are legal aliases do not end the list of tables.
	    {"SELECT * FROM a offset, @", "SELECT * FROM a offset, #"},
	    {"SELECT * FROM a model, @", "SELECT * FROM a model, #"},
	    {"SELECT * FROM a window, b fetch, @", "SELECT * FROM a window, b fetch, #"},
	    // Nor do words that can follow a table.
	    {"SELECT * FROM a PARTITION FOR (1), @", "SELECT * FROM a PARTITION FOR (1), #"},
	    {"SELECT * FROM a AS OF PERIOD FOR v 1, @", "SELECT * FROM a AS OF PERIOD FOR v 1, #"},
	    // The alias of a table with a modifier comes after it.
	    {"SELECT * FROM @ AS OF SCN 100 m", "SELECT * FROM ! AS OF SCN 100 m"},
	    {"SELECT * FROM @ SAMPLE (1) m, @", "SELECT * FROM ! SAMPLE (1) m, #"},
	    // A clause's word is an alias when nothing of the clause follows.
	    {"SELECT model.x FROM @ model", "SELECT model.x FROM ! model"},
	    {"SELECT * FROM @ offset, @ window WHERE 1 = 1", "SELECT * FROM ! offset, ! window WHERE 1 = 1"},
	    {"SELECT * FROM (SELECT 1 FROM @ fetch) v", "SELECT * FROM (SELECT 1 FROM ! fetch) v"},
	    {"SELECT * FROM @ model JOIN b ON 1 = 1", "SELECT * FROM ! model JOIN b ON 1 = 1"},
	    {"SELECT * FROM @ offset OFFSET 5 ROWS", "SELECT * FROM ! offset OFFSET 5 ROWS"},
	    {"SELECT * FROM @ left, b", "SELECT * FROM ! left, b"},
	    {"SELECT * FROM @ model FOR UPDATE", "SELECT * FROM ! model FOR UPDATE"},
	    {"SELECT * FROM @ left FOR UPDATE OF x", "SELECT * FROM ! left FOR UPDATE OF x"},
	    {"SELECT * FROM a JOIN @ left ON 1 = 1", "SELECT * FROM a JOIN ! left ON 1 = 1"},
	    {"SELECT * FROM a JOIN @ cross USING (x)", "SELECT * FROM a JOIN ! cross USING (x)"},
	    {"SELECT * FROM @ MODEL DIMENSION BY (a) MEASURES (b) RULES ()", "SELECT * FROM # MODEL DIMENSION BY (a) MEASURES (b) RULES ()"},
	    {"SELECT * FROM @ OFFSET 5 ROWS", "SELECT * FROM # OFFSET 5 ROWS"},
	    {"SELECT * FROM @ FETCH FIRST 5 ROWS ONLY", "SELECT * FROM # FETCH FIRST 5 ROWS ONLY"},
	    {"SELECT * FROM @ LEFT JOIN b ON 1 = 1", "SELECT * FROM # LEFT JOIN b ON 1 = 1"},
	    {"SELECT * FROM @ FULL OUTER JOIN b ON 1 = 1", "SELECT * FROM # FULL OUTER JOIN b ON 1 = 1"},
	    {"SELECT * FROM @ AS OF SCN 100 model", "SELECT * FROM ! AS OF SCN 100 model"},
	    {"SELECT * FROM @ AS OF SCN 100 FETCH FIRST 5 ROWS ONLY", "SELECT * FROM ! AS OF SCN 100 @ FETCH FIRST 5 ROWS ONLY"},
	    {"SELECT @.x FROM @ AS OF SCN 100", "SELECT @.x FROM ! AS OF SCN 100 @"},
	    {"SELECT @.x FROM @ AS OF SCN 100 WHERE @.x = 1", "SELECT @.x FROM ! AS OF SCN 100 @ WHERE @.x = 1"},
	    {"SELECT @.x FROM @ AS OF SCN s, b", "SELECT @.x FROM ! AS OF SCN s @, b"},
	    {"SELECT * FROM @ AS OF SCN s m", "SELECT * FROM ! AS OF SCN s m"},
	    {"SELECT * FROM @ AS OF SCN f(1) \"m\" JOIN b ON 1 = 1", "SELECT * FROM ! AS OF SCN f(1) \"m\" JOIN b ON 1 = 1"},
	    {"SELECT * FROM @ AS OF TIMESTAMP SYSTIMESTAMP - INTERVAL '1' DAY LEFT JOIN b ON 1 = 1",
	     "SELECT * FROM ! AS OF TIMESTAMP SYSTIMESTAMP - INTERVAL '1' DAY @ LEFT JOIN b ON 1 = 1"},
	    {"SELECT * FROM @ AS OF TIMESTAMP TO_TIMESTAMP('x') m", "SELECT * FROM ! AS OF TIMESTAMP TO_TIMESTAMP('x') m"},
	    {"SELECT * FROM @ AS OF TIMESTAMP TIMESTAMP '2026-01-01' m", "SELECT * FROM ! AS OF TIMESTAMP TIMESTAMP '2026-01-01' m"},
	    {"SELECT * FROM @ VERSIONS BETWEEN SCN MINVALUE AND MAXVALUE",
	     "SELECT * FROM ! VERSIONS BETWEEN SCN MINVALUE AND MAXVALUE @"},
	    {"SELECT * FROM (SELECT @.x FROM @ AS OF SCN 1) v", "SELECT * FROM (SELECT @.x FROM ! AS OF SCN 1 @) v"},
	    {"SELECT * FROM @ AS OF SCN (SELECT MAX(s) FROM @)", "SELECT * FROM ! AS OF SCN (SELECT MAX(s) FROM #) @"},
	    {"SELECT @.x FROM @ PARTITION FOR (1)", "SELECT @.x FROM ! PARTITION FOR (1) @"},
	    {"SELECT @.x FROM @ SAMPLE (1) SEED (2)", "SELECT @.x FROM ! SAMPLE (1) SEED (2) @"},
	    {"SELECT * FROM @ PIVOT (MAX(a) FOR b IN (1)) p", "SELECT * FROM ! PIVOT (MAX(a) FOR b IN (1)) p"},
	    {"SELECT * FROM @ FOR UPDATE", "SELECT * FROM # FOR UPDATE"},
	    // A FROM of a function names no table, but a query in it does.
	    {"SELECT TRIM(BOTH 'x' FROM @) FROM t", "SELECT TRIM(BOTH 'x' FROM @) FROM t"},
	    {"SELECT EXTRACT(YEAR FROM @.d) FROM @", "SELECT EXTRACT(YEAR FROM @.d) FROM #"},
	    {"SELECT TRIM('x' FROM (SELECT a FROM @)) FROM t", "SELECT TRIM('x' FROM (SELECT a FROM #)) FROM t"},
	    {"SELECT 1 FROM t START WITH @ = 1 CONNECT BY a = b", "SELECT 1 FROM t START WITH @ = 1 CONNECT BY a = b"},
	    {"WITH q AS (SELECT 1 FROM @) SELECT * FROM q, @", "WITH q AS (SELECT 1 FROM #) SELECT * FROM q, #"},
	    // Aliases and columns are the caller's.
	    {"SELECT 1 AS @ FROM DUAL", "SELECT 1 AS @ FROM DUAL"},
	    {"SELECT a @ FROM DUAL ORDER BY 1, @", "SELECT a @ FROM DUAL ORDER BY 1, @"},
	    {"SELECT @.DUMMY FROM DUAL @", "SELECT @.DUMMY FROM DUAL @"},
	    {"SELECT t.@, MAX(@) FROM (SELECT 1 @ FROM DUAL) t", "SELECT t.@, MAX(@) FROM (SELECT 1 @ FROM DUAL) t"},
	    {"SELECT a, @ FROM t GROUP BY a, @", "SELECT a, @ FROM t GROUP BY a, @"},
	    {"SELECT '@' FROM t", "SELECT '@' FROM t"},
	    {"SELECT q'[FROM @]' FROM t", "SELECT q'[FROM @]' FROM t"},
	};
	for (const auto &form : FORMS) {
		for (const std::string quote : {"", "\""}) {
			CHECK(ApplySecuredViews(fill(form.first, quote)) == fill(form.second, quote));
		}
	}
	CHECK(ApplySecuredViews("SELECT * FROM PER_JOBS_F@link x") == "SELECT * FROM PER_JOB_SECURED_LIST_V@link x");
	// A WITH query of either name would be read in place of the view.
	for (const std::string name : {"PER_JOBS_F", "per_job_secured_list_v", "\"PER_JOB_SECURED_LIST_V\""}) {
		for (const std::string list : {"", " (a, b)"}) {
			CHECK(Throws([&]() { ApplySecuredViews("WITH " + name + list + " AS (SELECT 1 FROM t) SELECT 1 FROM x"); }));
			CHECK(Throws([&]() {
				ApplySecuredViews("WITH q AS (SELECT 1 FROM t), " + name + list + " AS (SELECT 1 FROM t) SELECT 1 FROM x");
			}));
		}
	}
	// Another object.
	CHECK(ApplySecuredViews("SELECT * FROM \"per_jobs_f\"") == "SELECT * FROM \"per_jobs_f\"");
}

void TestSoapFaultDetection() {
	CHECK(ofquack::IsSoapFault("<env:Body><env:Fault><x/></env:Fault></env:Body>"));
	CHECK(ofquack::IsSoapFault("<Fault xmlns=\"e\">"));
	CHECK(!ofquack::IsSoapFault("<html><h1>Internal Fault</h1></html>"));
	CHECK(!ofquack::IsSoapFault("<faultstring>x</faultstring>"));
	CHECK(!ofquack::CountsAgainstBreaker(ofquack::SlowQueryError("slow")));
}

//! A server that takes the request and says nothing: the statement is running,
//! so this is not a failure another attempt would survive.
void TestReadTimeoutIsNotRetryable() {
#ifndef _WIN32
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in address {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t length = sizeof(address);
	CHECK(bind(listener, reinterpret_cast<sockaddr *>(&address), length) == 0 && listen(listener, 1) == 0);
	CHECK(getsockname(listener, reinterpret_cast<sockaddr *>(&address), &length) == 0);
	ofquack::HttpRequest request;
	request.url = "http://127.0.0.1:" + std::to_string(ntohs(address.sin_port)) + "/";
	request.connect_timeout_seconds = 1;
	request.read_timeout_seconds = 1;
	bool slow = false;
	try {
		ofquack::HttpClient().Post(request);
	} catch (const ofquack::SlowQueryError &) {
		slow = true;
	}
	close(listener);
	CHECK(slow);
#endif
}

//! Ctrl-C ends the wait for a slot, and the slot is still there for the next.
void TestThrottleWaitCanBeCancelled() {
	ofquack::HostThrottle throttle(1);
	{
		ofquack::HostThrottle::Slot held(throttle);
		CHECK(Throws([&]() {
			ofquack::HostThrottle::Slot waiting(throttle, []() { throw ofquack::CancelledError("stop"); });
		}));
	}
	ofquack::HostThrottle::Slot free(throttle, []() { throw ofquack::CancelledError("stop"); });
}


// ---------------------------------------------------------------------------
// RODS

ofquack::RodsView JournalLines() {
	ofquack::RodsView view;
	view.module = "oraErpCoreAccountingEntries";
	view.business_object = "JournalLine";
	view.view = "journalLinesExtract";
	view.fields = {{"journalHeaderId", "int64", false}, {"periodName", "string", true}, {"accountingDate", "date", true}};
	view.key = {"journalHeaderId"};
	return view;
}

//! The request is the one the JDBC driver checked live, byte for byte.
void TestRodsRequestMatchesTheCheckedShape() {
	const auto view = JournalLines();
	ofquack::RodsRead read;
	read.view = &view;
	read.columns = {"journalHeaderId", "periodName"};
	read.where = "u.accountingDateValue >= DATE '2026-12-01' AND u.periodNameValue = :s1";
	read.where_fields = {"accountingDate", "periodName"};
	read.parameters = {{"s1", "\"Dec-26\""}};
	read.by_key = true;
	CHECK(ofquack::BuildRodsRequest(read, 0, 5000) ==
	      "{\"viewQueries\":{\"rodsView\":{\"module\":\"oraErpCoreAccountingEntries\",\"businessObject\":"
	      "\"JournalLine\",\"view\":\"journalLinesExtract\",\"fieldAliases\":{\"journalHeaderId\":"
	      "\"journalHeaderIdValue\",\"periodName\":\"periodNameValue\",\"accountingDate\":\"accountingDateValue\"}}},"
	      "\"namedSelects\":[{\"name\":\"rodsRows\",\"select\":\"SELECT t.journalHeaderIdValue, t.periodNameValue, "
	      "t.accountingDateValue FROM rodsView t\"}],\"select\":\"SELECT u.journalHeaderIdValue AS journalHeaderId, "
	      "u.periodNameValue AS periodName FROM rodsRows u WHERE u.accountingDateValue >= DATE '2026-12-01' AND "
	      "u.periodNameValue = :s1 ORDER BY u.journalHeaderIdValue FETCH FIRST 5000 ROWS ONLY\",\"return\":[{\"name\":"
	      "\"journalHeaderId\",\"type\":\"int64\"},{\"name\":\"periodName\",\"type\":\"string\"}],\"parameters\":"
	      "{\"s1\":\"Dec-26\"}}");
}

//! Audit: what a crafted address, link, name or value may not do.
void TestHostileAddressesAndValues() {
	using namespace ofquack;
	// A :// in a query starts no authority, \ ends one, a scheme has any case.
	CHECK(HostOf("attacker.com/token?x=://127.0.0.1") == "attacker.com");
	CHECK(HostOf("https://evil.com\\@good.com/") == "evil.com");
	CHECK(HostOf("HttpS://Fa.example.com:443/x") == "fa.example.com");
	CHECK(SendsInTheClear("attacker.com/token?x=://127.0.0.1") && SendsInTheClear("file://localhost/etc/passwd"));
	CHECK(SendsInTheClear("gopher://127.0.0.1:6379/x") && !SendsInTheClear("http://127.0.0.1:8080/x"));
	CHECK(PrintableUrl("a.com/x?secret=://b") == "a.com/x");
	std::string host;
	std::string path;
	uint16_t port = 0;
	CHECK(!ParseWebSocketUrl("ws://127.0.0.1:9222/a\r\nX: y", host, port, path));
	CHECK(ParseWebSocketUrl("ws://127.0.0.1:9222/devtools/page/1", host, port, path));
	try {
		WebSocket socket("ws://169.254.169.254:80/latest");
		CHECK(false);
	} catch (const PermanentError &) {
	}
	// Only the page of a host the token is for is asked for one.
	CHECK(TokenCollectionScript("", {"fa.example.com"}).find("const hosts = [\"fa.example.com\"]") != std::string::npos);
	for (const auto *link : {"..%2f..%2fx", "a%5C..%5Cx", "a\\x", "../x"}) {
		try {
			RestRelative("https://h/fscmRestApi/resources/" + std::string(link), "h", "fscmRestApi");
			CHECK(false);
		} catch (const PermanentError &) {
		}
	}
	// A value that holds the text of a data set's tag is a value.
	CHECK(!IsJsonReport("<DATA_DS><P_SQL>SELECT '<DS_ROWS>' FROM t</P_SQL><G_1><RESULT><![CDATA[<DS_ROWS>]]></RESULT></G_1></DATA_DS>"));
	CHECK(IsJsonReport("<DATA_DS>\n<P_MODE>x</P_MODE><P_NONE/><DS_ROWS/></DATA_DS>"));
	// What follows a one-line hint at the end stays a clause.
	CHECK(ApplyPagination(NormalizeSql("SELECT * FROM dual merge --+ note\n"), 0, 5).find("note\n OFFSET 0 ROWS") !=
	      std::string::npos);
	CHECK(ApplyPagination("((SELECT a FROM t ORDER BY a))", 5, 5) ==
	      "SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT 5 ROWS ONLY");
	CHECK(ApplyPagination("(SELECT 1 FROM t) UNION (SELECT 2 FROM t)", 0, 5).rfind("(SELECT 1", 0) == 0);
	CHECK(DecodeXmlgenName("A_x0000_B") == "A_x0000_B" && DecodeXmlgenName("A_xD800_") == "A_xD800_");
	CHECK(DecodeXmlgenName("A_x0023_") == "A#");
	// Fusion counts more nested rows than it gave: not the whole collection.
	CHECK(!WholeNestedPage(std::string("{\"items\":[{\"Id\":1}],\"hasMore\":false,\"totalResults\":2}"), {{"Id", "integer"}}));
	CHECK(WholeNestedPage(std::string("{\"items\":[{\"Id\":1}],\"hasMore\":false,\"totalResults\":1}"), {{"Id", "integer"}}));
	// No colon anywhere: the prefix search used to run to the start for every tag.
	std::string page = "<Envelope>";
	for (int i = 0; i < 400000; i++) {
		page += "<b>x</b>";
	}
	const auto began = std::chrono::steady_clock::now();
	DescribeFailure(page);
	CHECK(std::chrono::steady_clock::now() - began < std::chrono::seconds(5));
}

//! The next page of a two-part key, beside a filter: the shape checked live.
void TestRodsRequestSeeksAfterTheLastKey() {
	auto view = JournalLines();
	view.fields.push_back({"lineNumber", "int64", false});
	view.key = {"journalHeaderId", "lineNumber"};
	ofquack::RodsRead read;
	read.view = &view;
	read.columns = {"journalHeaderId", "lineNumber"};
	read.where = "u.periodNameValue = :s1";
	read.where_fields = {"periodName"};
	read.parameters = {{"s1", "\"Dec-26\""}};
	read.by_key = true;
	read.after = {"7", "12"};
	const auto body = ofquack::BuildRodsRequest(read, 0, 50000);
	CHECK(body.find("WHERE u.periodNameValue = :s1 AND ((u.journalHeaderIdValue > :k1) OR (u.journalHeaderIdValue = :k1 "
	                "AND u.lineNumberValue > :k2)) ORDER BY u.journalHeaderIdValue, u.lineNumberValue FETCH FIRST 50000 "
	                "ROWS ONLY") != std::string::npos);
	CHECK(body.find("\"parameters\":{\"s1\":\"Dec-26\",\"k1\":7,\"k2\":12}") != std::string::npos);
}

void TestRodsRequestWithoutFilterReadsTheView() {
	const auto view = JournalLines();
	ofquack::RodsRead read;
	read.view = &view;
	read.columns = {"periodName"};
	const auto body = ofquack::BuildRodsRequest(read, 5000, 5000);
	CHECK(body.find("namedSelects") == std::string::npos);
	CHECK(body.find("SELECT t.periodNameValue AS periodName FROM rodsView t OFFSET 5000 ROWS FETCH NEXT 5000 ROWS "
	                "ONLY") != std::string::npos);
	CHECK(body.find("parameters") == std::string::npos);
	// The BQL of a request is its outer select, not a named select's.
	CHECK(ofquack::RodsRequestSelect(body) ==
	      "SELECT t.periodNameValue AS periodName FROM rodsView t OFFSET 5000 ROWS FETCH NEXT 5000 ROWS ONLY");
	CHECK(ofquack::RodsRequestParameters(body).empty());
}

//! The last request of each kind, kept with how it ended.
void TestReview16Parsers() {
	using ofquack::PaginationVerdict;
	// A cut never splits a character; what is not UTF-8 becomes '?'.
	CHECK(ofquack::json::Utf8Prefix("ab\xC3\xA9", 3) == "ab");
	CHECK(ofquack::json::Utf8Prefix("ab\xC3\xA9", 4) == "ab\xC3\xA9");
	CHECK(ofquack::json::ValidUtf8(std::string("a\xC3") + "b\xFF\xC3\xA9") == "a?b?\xC3\xA9");
	// "ORA-" quoted inside a message does not end it.
	CHECK(ofquack::ExtractOracleErrors("ORA-00904: \"ORA-CODE\": invalid identifier") ==
	      "ORA-00904: \"ORA-CODE\": invalid identifier");
	// A column called offset in a condition.
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t WHERE offset = rows", 500) == PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t WHERE offset = 0 AND kind = row", 500) == PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t OFFSET 5 ROWS", 500) == PaginationVerdict::ALREADY_LIMITED);
	// An escaped subject is the same subject.
	CHECK(ofquack::ParseJwtClaims(MakeJwt("{\"sub\":\"\\u0041\"}")).subject == "A");
	// A field called parameters is no parameters object.
	const std::string request = "{\"viewQueries\":{\"rodsView\":{\"fieldAliases\":{\"parameters\":\"parametersValue\"}}},"
	                            "\"select\":\"SELECT t.parametersValue AS parameters FROM rodsView t\","
	                            "\"return\":[{\"name\":\"parameters\",\"type\":\"string\"}]}";
	CHECK(ofquack::RodsRequestParameters(request).empty());
	CHECK(ofquack::RodsRequestSelect(request) == "SELECT t.parametersValue AS parameters FROM rodsView t");
}

//! A success from a request let in before the breaker opened neither closes it
//! nor speaks for the probe.
void TestBreakerIgnoresAStaleSuccess() {
	ofquack::CircuitBreakerSettings settings;
	settings.failure_threshold = 1;
	settings.recovery_ms = 0;
	ofquack::CircuitBreaker breaker(settings);
	uint64_t stale = 0;
	breaker.RequireClosed("h", &stale);
	breaker.RecordFailure(false); // another request opens it
	uint64_t probe_generation = 0;
	CHECK(breaker.RequireClosed("h", &probe_generation)); // the probe
	breaker.RecordSuccess(stale);
	CHECK(breaker.CurrentState() != ofquack::CircuitBreaker::State::CLOSED);
	breaker.RecordFailure(true);
	CHECK(probe_generation != stale);
}

//! A carriage return is kept only in a RESULT's text: inside a tag between two
//! RESULT blocks it is markup, and a reference there broke the document.
void TestCarriageReturnsOnlyInResultText() {
	// dbms_xmlgen's own layout, which is read as text, carriage returns and all.
	const std::string escaped = "&lt;ROWSET&gt;\n &lt;ROW&gt;\n  &lt;N&gt;X\rY&lt;/N&gt;\n &lt;/ROW&gt;\n&lt;/ROWSET&gt;\n";
	const auto xml = "<DATA_DS><G_1><RESULT>" + escaped + "</RESULT></G_1\r\n><G_1><RESULT>" + escaped +
	                 "</RESULT></G_1></DATA_DS>";
	const auto report = ParseRows(xml);
	CHECK(report.rows.size() == 2 && report.rows[0].at("N") == "X\rY" && report.rows[1].at("N") == "X\rY");
}

void TestLastRequestIsKept() {
	ofquack::RequestRecord first("report", "/r.xdo", "SELECT 1 FROM DUAL");
	ofquack::NoteAttempt();
	ofquack::NoteHttpStatus(500);
	first.Finish(ofquack::LastHttpStatus(), "ORA-00942");
	// Began before the second, ended after it: not the last.
	ofquack::RequestRecord older("report", "/r.xdo", "SELECT 0 FROM DUAL");
	ofquack::RequestRecord second("report", "/r.xdo", "SELECT 2 FROM DUAL");
	ofquack::NoteAttempt();
	ofquack::NoteHttpStatus(200);
	second.Finish(ofquack::LastHttpStatus(), "");
	ofquack::NoteAttempt();
	older.Finish(0, "Could not connect");
	// Refused before it was sent: not recorded.
	ofquack::RequestRecord refused("report", "/r.xdo", "SELECT 3 FROM DUAL");
	refused.Finish(0, "too long");
	const auto all = ofquack::LastRequests();
	const auto report = std::find_if(all.begin(), all.end(), [](const ofquack::LastRequest &r) { return r.kind == "report"; });
	CHECK(report != all.end() && report->request == "SELECT 2 FROM DUAL" && report->http_status == 200 &&
	      report->error.empty());
	// A new attempt has no status until it is answered.
	ofquack::NoteHttpStatus(503);
	ofquack::NoteAttempt();
	CHECK(ofquack::LastHttpStatus() == 0);
}

void TestRodsRowsAreReadByName() {
	const std::vector<std::string> types = {"int64", "string"};
	const auto rows = ofquack::ParseRodsRows(
	    "[{\"periodName\":\"Dec-26\",\"journalHeaderId\":300001},{\"journalHeaderId\":2,\"periodName\":null},"
	    "{\"journalHeaderId\":-9223372036854775808}]",
	    {"journalHeaderId", "periodName"}, types);
	CHECK(rows.size() == 3);
	CHECK(rows[0][0] == std::optional<std::string>("300001"));
	CHECK(rows[0][1] == std::optional<std::string>("Dec-26"));
	CHECK(!rows[1][1]);
	CHECK(!rows[2][1]); // a missing key is NULL
	CHECK(rows[2][0] == std::optional<std::string>("-9223372036854775808"));
	CHECK(ofquack::ParseRodsRows("[]", {"x"}, {"string"}).empty());
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"other\":1}]", {"x"}, {"int64"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("{\"title\":\"no\"}", {"x"}, {"int64"}); }));
	// A value of another form is an error: a cast would round 12.5 to 13.
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":12.5}]", {"x"}, {"int64"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":\"12\"}]", {"x"}, {"int64"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":9223372036854775808}]", {"x"}, {"int64"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":\"true\"}]", {"x"}, {"boolean"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":5}]", {"x"}, {"string"}); }));
	// A key twice would leave one value silently in place of the other.
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":1,\"x\":2}]", {"x"}, {"int64"}); }));
	CHECK(Throws([]() { ofquack::ParseRodsRows("[{\"x\":null,\"x\":2}]", {"x"}, {"int64"}); }));
	CHECK(ofquack::ParseRodsRows("[{\"x\":0.50}]", {"x"}, {"double"})[0][0] == std::optional<std::string>(".5"));
	CHECK(ofquack::ParseRodsRows("[{\"x\":true}]", {"x"}, {"boolean"})[0][0] == std::optional<std::string>("true"));
}

//! A view's fields come from its object and what that inherits; fields BOSS
//! refuses or returns nothing for are left out.
void TestRodsViewResolvesThroughItsObjects() {
	const auto child = ofquack::ParseRodsObject(
	    "{\"code\":{\"type\":\"string\",\"readable\":\"public\",\"nullable\":false,"
	    "\"dataStoreMapping\":{\"rdbms\":{\"column\":\"ITEM_CODE\"}}},"
	    "\"label\":{\"type\":\"string\",\"dataStoreMapping\":{\"rdbms\":{\"translatable\":true}}},"
	    "\"uom\":{\"type\":\"object\",\"target\":{\"module\":\"m\",\"businessObject\":\"U\",\"filter\":null},"
	    "\"mapping\":{\"uomCode\":\"code\"}},"
	    "\"secret\":{\"type\":\"int64\",\"accessModifier\":\"module\"},"
	    "\"hidden\":{\"type\":\"int64\",\"readable\":\"module\"}}",
	    "{\"byLabel\":[\"label\"],\"$primary\":[\"code\"]}", "{\"from\":{\"module\":\"base\",\"businessObject\":\"Item\"}}");
	CHECK(child.keys.size() == 2 && child.keys[0] == std::vector<std::string>({"code"}));
	CHECK(child.inherits && child.inherits->first == "base" && child.inherits->second == "Item");
	const auto parent = ofquack::ParseRodsObject("{\"created\":{\"type\":\"date-time\"},\"code\":{\"type\":\"int64\"}}", "",
	                                             "");
	const auto view = ofquack::ResolveRodsView("m", "B", "v", {"code", "label", "uom", "secret", "hidden", "created", "nowhere"},
	                                           {child, parent});
	CHECK(view.fields.size() == 2);
	CHECK(view.fields[0].name == "code" && view.fields[0].type == "string" && !view.fields[0].nullable);
	CHECK(view.fields[1].name == "created" && view.fields[1].type == "date-time");
	CHECK(view.key == std::vector<std::string>({"code"}));
	// What is left out says why, for EXPLAIN.
	CHECK((view.not_read == std::vector<std::string>({"label (translatable)", "uom (type object)",
	                                                   "secret (readable in its module only)",
	                                                   "hidden (readable in its module only)",
	                                                   "nowhere (not described by its business object)"})));
	// A key part that may be NULL orders nothing reliably; an alternate key may.
	const auto nullable = ofquack::ParseRodsObject(
	    "{\"id\":{\"type\":\"int64\"},\"code\":{\"type\":\"string\",\"nullable\":false}}",
	    "{\"$primary\":[\"id\"],\"zAlt\":[\"id\",\"code\"],\"byCode\":[\"code\"]}", "");
	CHECK(ofquack::ResolveRodsView("m", "B", "v", {"id", "code"}, {nullable}).key == std::vector<std::string>({"code"}));
	CHECK(ofquack::ResolveRodsView("m", "B", "v", {"id"}, {nullable}).key.empty());
	// No key of the child usable: the parent's $primary still is.
	const auto parent_key = ofquack::ParseRodsObject("{\"code\":{\"type\":\"string\",\"nullable\":false}}",
	                                                 "{\"$primary\":[\"code\"]}", "");
	const auto child_key = ofquack::ParseRodsObject("{\"id\":{\"type\":\"int64\"}}", "{\"$primary\":[\"id\"]}", "");
	CHECK(ofquack::ResolveRodsView("m", "B", "v", {"id", "code"}, {child_key, parent_key}).key ==
	      std::vector<std::string>({"code"}));
	// ORDER SIBLINGS BY is the caller's order; a newline before ';' is trimmed.
	CHECK(ofquack::HasOrderBy("SELECT * FROM t CONNECT BY PRIOR a = b ORDER SIBLINGS BY a"));
	CHECK(ofquack::ApplyPagination("SELECT 1 FROM DUAL;\n", 0, 5) == "SELECT 1 FROM DUAL OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY");
	// Two names DuckDB cannot tell apart.
	const auto cased = ofquack::ParseRodsObject("{\"a\":{\"type\":\"string\"},\"A\":{\"type\":\"string\"}}", "", "");
	CHECK(Throws([&]() { ofquack::ResolveRodsView("m", "B", "v", {"a", "A"}, {cased}); }));
}

void TestRodsViewsAreNamedApart() {
	const std::string base = "build/model/self/modules/";
	const auto views = ofquack::NameRodsViews({base + "m1/businessObjects/A/views/lines", base + "m2/businessObjects/A/views/lines",
	                                           base + "m2/businessObjects/B/views/Lines", base + "m3/businessObjects/C/views/uom",
	                                           base + "m3/businessObjects/C/bo"});
	CHECK(views.size() == 4);
	CHECK(views[0].name == "lines__m1");
	// Same view and module twice (case aside): the business object too.
	CHECK(views[1].name == "lines__m2__A" && views[2].name == "Lines__m2__B");
	CHECK(views[3].name == "uom" && views[3].Qualified() == "m3.C.uom");
	CHECK(ofquack::RodsViewsSql("o", "7").find("COUNT(*) OVER () N") != std::string::npos);
	// A view named like another's renamed one still gets a name of its own.
	const auto clash = ofquack::NameRodsViews({base + "m1/businessObjects/A/views/foo", base + "m2/businessObjects/B/views/foo",
	                                           base + "m3/businessObjects/A/views/foo__m1"});
	std::set<std::string> distinct;
	for (const auto &view : clash) {
		distinct.insert(view.name);
	}
	CHECK(distinct.size() == 3);
}

std::string RestItems(const std::string &items, const std::string &rest) {
	return "{\"items\":[" + items + "]," + rest + "}";
}

ofquack::RestNode RestInvoices() {
	return ofquack::ParseRestDescribe(
	    "invoices",
	    R"({"Resources":{"invoices":{"title":"Invoices","attributes":[
	    {"name":"InvoiceId","type":"integer","queryable":true},{"name":"Amount","type":"number","queryable":true},
	    {"name":"File","type":"attachment"}],
	    "collection":{"finders":[{"name":"PrimaryKey","attributes":[{"name":"InvoiceId","type":"integer"}]},
	    {"name":"ByTerm","attributes":[{"name":"Term","type":"string","required":"Required"},
	    {"name":"On","type":"date","required":"Optional"}]}]},
	    "children":{"lines":{"attributes":[{"name":"LineNumber","type":"integer","queryable":true}],
	    "collection":{"finders":[{"name":"PrimaryKey","attributes":[{"name":"Hidden","type":"string"}]}]}}}}}})");
}

void TestRestDescribe() {
	const auto node = RestInvoices();
	CHECK(node.key == std::vector<std::string>({"InvoiceId"}));
	CHECK(node.attributes.size() == 3 && !node.attributes[2].Readable());
	CHECK(node.finders.size() == 1 && node.finders[0].parameters[0].required && !node.finders[0].parameters[1].required);
	// A key its rows do not carry is no key.
	CHECK(node.children.size() == 1 && node.children[0].key.empty());
	CHECK(Throws([]() { ofquack::ParseRestDescribe("x", "{\"Resources\":{\"y\":{}}}"); }));
	CHECK(ofquack::ParseRestList("{\"Resources\":{\"b\":{},\"a\":{}}}") == std::vector<std::string>({"a", "b"}));
	CHECK(Throws([]() { ofquack::ParseRestList("{\"items\":[]}"); }));
}

//! Every odd page is an error, never data nor the end of it.
void TestRestPageIsChecked() {
	const std::vector<ofquack::RestField> id = {{"Id", "integer"}};
	const auto page = [&](const std::string &body) { return ofquack::ParseRestPage(body, 0, id); };
	const auto good = page(RestItems("{\"Id\":1},{\"Id\":null}", "\"count\":2,\"hasMore\":true,\"offset\":0,\"totalResults\":9"));
	CHECK(good.items.size() == 2 && good.has_more && good.total == 9 && !good.items[1].values[0]);
	CHECK(Throws([&]() { page("{\"count\":0,\"hasMore\":false}"); }));
	CHECK(Throws([&]() { page(RestItems("", "\"hasMore\":true")); }));
	CHECK(Throws([&]() { page(RestItems("{\"Id\":1}", "\"count\":1")); }));
	CHECK(Throws([&]() { page(RestItems("{\"Id\":1}", "\"count\":2,\"hasMore\":false")); }));
	CHECK(Throws([&]() { page(RestItems("{\"Id\":1}", "\"count\":1,\"hasMore\":false,\"offset\":500")); }));
	CHECK(Throws([&]() { page(RestItems("{\"Other\":1}", "\"hasMore\":false")); }));
	const auto holds = [](const std::string &type, const std::string &value) {
		return !Throws([&]() { ofquack::ParseRestPage(RestItems("{\"V\":" + value + "}", "\"hasMore\":false"), 0, {{"V", type}}); });
	};
	CHECK(holds("integer", "300000014084017") && holds("integer", "9223372036854775807"));
	CHECK(!holds("integer", "9223372036854775808") && !holds("integer", "1.5"));
	CHECK(holds("number", "1.0123456789") && !holds("number", "1.01234567891") && holds("string", "1.01234567891"));
	CHECK(holds("date", "\"2024-12-03\"") && !holds("date", "\"2024-12-03T00:00:00+00:00\""));
	CHECK(holds("datetime", "\"2024-12-03T09:28:24+00:00\"") && holds("datetime", "\"2024-12-03T09:28:24.123Z\""));
	CHECK(!holds("datetime", "\"2024-12-03T09:28:24\"") && !holds("datetime", "\"2024-12-03T09:28:24.1234567Z\""));
	CHECK(holds("boolean", "true") && !holds("boolean", "\"Y\""));
}

ofquack::RestPage RestRows(std::vector<std::string> ids, bool more, int64_t total = -1, bool links = false) {
	ofquack::RestPage page;
	for (auto &id : ids) {
		ofquack::RestItem item;
		if (links) {
			item.self = "/x/" + id;
		}
		item.values = {id};
		page.items.push_back(item);
	}
	page.has_more = more;
	page.total = total;
	return page;
}

std::string RestParam(const ofquack::RestPager &pager, const std::string &name) {
	for (const auto &param : pager.Next()) {
		if (param.first == name) {
			return param.second;
		}
	}
	return "-";
}

void TestRestPagerReadsTheWholeOrFails() {
	const auto node = RestInvoices();
	const auto by_key = [&]() { return ofquack::RestPager("invoices", node, "Amount > 1", "", {0}, true, 500); };
	auto pager = by_key();
	CHECK(RestParam(pager, "totalResults") == "true" && RestParam(pager, "offset") == "-");
	pager.Accept(RestRows({"1", "12"}, true, 3));
	CHECK(RestParam(pager, "q") == "Amount > 1 and InvoiceId > 12" && RestParam(pager, "orderBy") == "InvoiceId:asc");
	pager.Accept(RestRows({"100"}, false));
	CHECK(pager.Done());
	// Fewer rows than counted: one more request tells a deletion from a false end.
	auto early = by_key();
	early.Accept(RestRows({"1"}, false, 3));
	CHECK(!early.Done());
	early.Accept(RestRows({}, false));
	CHECK(early.Done());
	CHECK(Throws([&]() { by_key().Accept(RestRows({}, false, 3)); }));
	CHECK(Throws([&]() { by_key().Accept(RestRows({"2", "1"}, false)); }));
	CHECK(Throws([&]() { by_key().Accept(RestRows({"2", "2"}, false)); }));
	// By offset: steps by the rows received, and proves it repeated and missed none.
	const auto by_offset = [&]() { return ofquack::RestPager("invoices", node, "", "ByTerm;Term=a", {0}, true, 500); };
	auto steps = by_offset();
	steps.Accept(RestRows({"5", "3"}, true, 3));
	CHECK(RestParam(steps, "offset") == "2" && RestParam(steps, "finder") == "ByTerm;Term=a");
	auto repeats = steps;
	CHECK(Throws([&]() { repeats.Accept(RestRows({"3"}, false)); }));
	steps.Accept(RestRows({"4"}, false));
	CHECK(steps.Done());
	// Twice in one page too, though the count is right.
	CHECK(Throws([&]() { by_offset().Accept(RestRows({"1", "1", "3"}, false, 3)); }));
	auto misses = by_offset();
	misses.Accept(RestRows({"5"}, true, 3));
	CHECK(Throws([&]() { misses.Accept(RestRows({"4"}, false)); }));
	auto uncounted = by_offset();
	uncounted.Accept(RestRows({"5"}, true));
	CHECK(Throws([&]() { uncounted.Accept(RestRows({"4"}, false)); }));
	// Without a key the links tell rows apart; with neither, one page only.
	const auto keyless = [&]() { return ofquack::RestPager("lines", node.children[0], "", "", {}, false, 500); };
	auto linked = keyless();
	linked.Accept(RestRows({"1"}, true, 2, true));
	CHECK(Throws([&]() { auto again = linked; again.Accept(RestRows({"1"}, false, -1, true)); }));
	CHECK(Throws([&]() { keyless().Accept(RestRows({"1"}, true, 2)); }));
	CHECK(!Throws([&]() { keyless().Accept(RestRows({"1"}, false, 1)); }));
}

void TestRestFiltersAndLinks() {
	CHECK(ofquack::RestTextLiteral("A b").value() == "'A b'");
	for (const auto *refused : {"", "O'Neil", "A*", "a\\b", "a;b", "a\nb"}) {
		CHECK(!ofquack::RestTextLiteral(refused));
	}
	CHECK(ofquack::RestKeyBatches("Id", {"1", "2", "1"}) == std::vector<std::string>({"Id in (1,2)"}));
	CHECK(ofquack::RestKeyBatches("Id", {"1"}, {{5, 9}}) == std::vector<std::string>({"Id in (1)", "Id >= 5 and Id <= 9"}));
	std::vector<std::string> many;
	for (int i = 0; i < 250; i++) {
		many.push_back(std::to_string(i));
	}
	CHECK(ofquack::RestKeyBatches("Id", many).size() == 3);
	CHECK(ofquack::RestKeyBatches("Name", {std::string(1000, 'a'), std::string(1000, 'b')}).size() == 2);
	CHECK(ofquack::RestUrl("/a?x=1", {{"q", "A = 'b c'"}}) == "/a?x=1&q=A%20%3D%20%27b%20c%27");
	const auto path = std::string("/fscmRestApi/resources/11.13.18.05/invoices/1/child/lines");
	CHECK(ofquack::RestRelative("https://H.example.com:443" + path, "h.example.com", "fscmRestApi") == path);
	for (const auto &bad : {"https://evil.example.com" + path, "https://h.example.com.evil.com" + path,
	                        "http://h.example.com" + path, "https://x@h.example.com" + path, "https://h.example.com/hcmRestApi/resources/1/x" + std::string(),
	                        "https://h.example.com/fscmRestApi/resources/../../x" + std::string(),
	                        "https://h.example.com/fscmRestApi/resources/%2e%2e/x" + std::string(), std::string("/x"), std::string()}) {
		CHECK(Throws([&]() { ofquack::RestRelative(bad, "h.example.com", "fscmRestApi"); }));
	}
	CHECK(ofquack::RestReason("{\"title\":\"Bad\",\"o:errorDetails\":[{\"detail\":\"a\"},{\"detail\":\"b\"}]}") == "a; b");
	CHECK(ofquack::RestReason("<html>x</html>").empty() && ofquack::RestReason("plain") == "plain");
}

//! Fusion answers a finder without its value with every row, so it is checked here.
void TestRestFinderIsChecked() {
	const auto node = RestInvoices();
	using Values = std::vector<std::pair<std::string, std::string>>;
	const auto call = [&](const std::string &finder, const Values &values) { return ofquack::RestFinderCall(node, finder, values); };
	CHECK(call("byterm", {{"term", "a b"}, {"On", "2024-01-31"}}) == "ByTerm;Term=a b,On=2024-01-31");
	CHECK(Throws([&]() { call("Nope", {}); }));
	CHECK(Throws([&]() { call("ByTerm", {}); }));
	CHECK(Throws([&]() { call("ByTerm", {{"Term", ""}}); }));
	CHECK(Throws([&]() { call("ByTerm", {{"Term", "a,On=2020-01-01"}}); }));
	CHECK(Throws([&]() { call("ByTerm", {{"Term", "a"}, {"Nope", "b"}}); }));
	CHECK(Throws([&]() { call("ByTerm", {{"Term", "a"}, {"term", "b"}}); }));
	CHECK(Throws([&]() { call("ByTerm", {{"Term", "a"}, {"On", "31.01.2024"}}); }));
}

void TestRodsCatalogSql() {
	// A live instance lists a view's fields as an array of names.
	CHECK(ofquack::RodsViewFieldNames("[\"id\",\"code\",{\"lines\":[\"x\"]}]") == std::vector<std::string>({"id", "code"}));
	CHECK(ofquack::RodsViewFieldNames("{\"id\":{},\"code\":{}}") == std::vector<std::string>({"id", "code"}));
	CHECK(ofquack::RodsDeploymentSql("https://h.example.com").find(
	          "d.namespace = 'https://h.example.com' AND d.defaulted = 'Y' AND d.status = 'ACTIVE'") != std::string::npos);
	const auto sql = ofquack::RodsViewSql("https://h.example.com", "42", "a_b");
	CHECK(sql.find("c.namespace = 'https://h.example.com' AND c.deployment_id = 42") != std::string::npos);
	CHECK(Throws([]() { ofquack::RodsViewSql("o", "1 OR 1=1", "v"); }));
	CHECK(sql.find("LIKE 'build/model/self/modules/%/businessObjects/%/views/a\\_b' ESCAPE '\\'") != std::string::npos);
	CHECK(ofquack::RodsViewSql("o", "1", "m.B.v").find("c.path = 'build/model/self/modules/m/businessObjects/B/views/v'") !=
	      std::string::npos);
	CHECK(Throws([]() { ofquack::RodsViewSql("o", "1", "x' OR 1=1 --"); }));
	CHECK(Throws([]() { ofquack::RodsViewSql("o", "1", "a.b"); }));
	CHECK(ofquack::RodsObjectSql("o", "1", "m", "B").find("c.metadata_type = 'BusinessObject' AND c.path = 'build/model/self/modules/m/businessObjects/B/bo'") !=
	      std::string::npos);
	std::string module, object, view;
	CHECK(ofquack::SplitRodsViewPath("build/model/self/modules/m/businessObjects/B/views/v", module, object, view));
	CHECK(module == "m" && object == "B" && view == "v");
	CHECK(!ofquack::SplitRodsViewPath("build/model/self/modules/m/businessObjects/B/bo", module, object, view));
	CHECK(ofquack::ValidRodsPod("abc-1_2") && !ofquack::ValidRodsPod("a:b") && !ofquack::ValidRodsPod(""));
	CHECK(ofquack::RodsScope("p1") == "urn:opc:resource:fusion:p1:boss/");
}

void TestTokenCollectionScriptAsksForBossOnlyWithAScope() {
	const auto plain = ofquack::TokenCollectionScript();
	CHECK(plain.find("const bossScope = \"\";") != std::string::npos);
	const auto with = ofquack::TokenCollectionScript("urn:opc:resource:fusion:p1:boss/");
	CHECK(with.find("const bossScope = \"urn:opc:resource:fusion:p1:boss/\";") != std::string::npos);
	CHECK(with.find("scopesfq=") != std::string::npos);
}


// ---------------------------------------------------------------------------
// Review 10

void TestOracleTypesNoDecimalHolds() {
	using ofquack::InferredType;
	using ofquack::MapOracleType;
	using ofquack::NumberMode;
	// FLOAT's precision is in bits and it holds fractions at any of them.
	CHECK(MapOracleType("FLOAT", 126, 0, NumberMode::DOUBLE).type == InferredType::DOUBLE);
	CHECK(MapOracleType("FLOAT", 9, 0, NumberMode::DOUBLE).type == InferredType::DOUBLE);
	CHECK(MapOracleType("FLOAT", 126, 0, NumberMode::DOUBLE).lossy);
	CHECK(MapOracleType("BINARY_DOUBLE", 0, 0, NumberMode::DECIMAL).type == InferredType::DOUBLE);
	// Scales DECIMAL cannot hold are no declared scale.
	CHECK(MapOracleType("NUMBER", 10, 40, NumberMode::DOUBLE).type == InferredType::DOUBLE);
	CHECK(MapOracleType("NUMBER", 38, -10, NumberMode::DOUBLE).type == InferredType::DOUBLE);
	CHECK(MapOracleType("NUMBER", 12, 2, NumberMode::DOUBLE).type == InferredType::DECIMAL);
	// A zone or nanoseconds a TIMESTAMP would drop: left to inference.
	CHECK(!MapOracleType("TIMESTAMP(6) WITH TIME ZONE", 0, 6, NumberMode::DOUBLE).known);
	CHECK(!MapOracleType("TIMESTAMP(6) WITH LOCAL TIME ZONE", 0, 6, NumberMode::DOUBLE).known);
	CHECK(!MapOracleType("TIMESTAMP(9)", 0, 9, NumberMode::DOUBLE).known);
	CHECK(MapOracleType("TIMESTAMP(6)", 0, 6, NumberMode::DOUBLE).type == InferredType::TIMESTAMP);
	CHECK(MapOracleType("DATE", 0, 0, NumberMode::DOUBLE).type == InferredType::TIMESTAMP);
}

void TestInferenceKeepsTextThatOnlyStartsLikeAType() {
	using ofquack::InferredType;
	CHECK(ofquack::InferColumnType({"2024-01-15 10:30:00 Job completed"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"1234-56-78"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"2024-01-15T25:00:00"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"+14155551234"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"2024-01-15"}).type == InferredType::DATE);
	CHECK(ofquack::InferColumnType({"2024-01-15T10:30:00.123456"}).type == InferredType::TIMESTAMP);
	// A zone or nanoseconds a TIMESTAMP would lose keep the column text.
	CHECK(ofquack::InferColumnType({"2024-01-15T10:30:00+04:00"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"2024-01-15T10:30:00.123456789"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"2024-02-31"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"2024-02-29"}).type == InferredType::DATE);
	CHECK(ofquack::InferColumnType({"2023-02-29"}).type == InferredType::VARCHAR);
	CHECK(ofquack::InferColumnType({"-42"}).type == InferredType::INTEGER);
}

void TestSmallParsersReadWhatTheyAreGiven() {
	CHECK(ofquack::json::StringField("{\"detail\":\"caf\\u00e9\"}", "detail") == "caf\xC3\xA9");
	// exp written as a float; the claim parser needs no signature.
	const std::string claims = "{\"exp\":1.7e9}";
	const auto payload = base64_encode(reinterpret_cast<const unsigned char *>(claims.c_str()), claims.size());
	CHECK(ofquack::ParseJwtClaims("e30." + payload + ".x").expires_at_epoch == 1700000000);
}

void TestXmlgenNamesDecode() {
	CHECK(ofquack::DecodeXmlgenName("OBJ_x0023_") == "OBJ#");
	CHECK(ofquack::DecodeXmlgenName("PLAIN") == "PLAIN");
	CHECK(ofquack::QuotedXmlgenColumn("A_x0022_B") == "\"A\"\"B\"");
}

void TestWebSocketUrlRefusesAPortOutOfRange() {
	std::string host, path;
	uint16_t port = 0;
	CHECK(!ofquack::ParseWebSocketUrl("ws://127.0.0.1:70000/x", host, port, path));
	CHECK(!ofquack::ParseWebSocketUrl("ws://127.0.0.1:99999999999999999999/x", host, port, path));
	CHECK(ofquack::ParseWebSocketUrl("ws://127.0.0.1:9222/devtools", host, port, path) && port == 9222);
}

void TestColumnsByTableIdsPagesByAUniqueOrder() {
	const auto sql = ofquack::metadata::ColumnsByTableIds("FUSION", {"1"});
	CHECK(sql.find("application_id") == std::string::npos); // Fusion's FND_TABLES has none
	CHECK(sql.find("ORDER BY c.table_id, COALESCE(c.column_sequence, c.column_id), c.column_id, c.column_name") !=
	      std::string::npos);
}


// ---------------------------------------------------------------------------
// Review 10, deferred

std::string EscapedForResult(const std::string &inner) {
	std::string out;
	for (const char c : inner) {
		out += c == '&' ? std::string("&amp;") : c == '<' ? std::string("&lt;") : c == '>' ? std::string("&gt;") : std::string(1, c);
	}
	return out;
}

void TestLexerKnowsHintsFromBanners() {
	// A banner before the statement is a comment, so the statement is a SELECT.
	CHECK(ofquack::IsSelectStatement("/*+++ Report +++*/ SELECT 1 FROM DUAL"));
	CHECK(ofquack::NormalizeSql("/*+++ x +++*/ SELECT 1 FROM DUAL") == "SELECT 1 FROM DUAL");
	// After SELECT it is a hint, kept; --+ is Oracle's one-line hint.
	CHECK(ofquack::NormalizeSql("SELECT /*+ FULL(t) */ 1 FROM t") == "SELECT /*+ FULL(t) */ 1 FROM t");
	CHECK(ofquack::NormalizeSql("SELECT --+ FULL(t)\n 1 FROM t").find("--+ FULL(t)\n") != std::string::npos);
	CHECK(ofquack::NormalizeSql("SELECT -- note \n 1 FROM t") == "SELECT 1 FROM t");
}

void TestRowLimitIsAClauseNotAName() {
	using ofquack::PaginationVerdict;
	CHECK(ofquack::ClassifyForPagination("SELECT t.offset FROM t", 500) == PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT a offset, b fetch FROM t", 500) == PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t OFFSET 5 ROWS", 500) == PaginationVerdict::ALREADY_LIMITED);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t FETCH FIRST 5 ROWS ONLY", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM (SELECT * FROM t OFFSET :n + 1 ROWS)", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);
}

void TestKeyLiteralsAreExactOrNothing() {
	using ofquack::KeyKind;
	CHECK(ofquack::KeyLiteral(KeyKind::NUMBER, "1E+20") == "1E+20");
	CHECK(ofquack::KeyLiteral(KeyKind::NUMBER, "1E").empty());
	CHECK(ofquack::KeyLiteral(KeyKind::TIMESTAMP, "2024-01-15T12:34:56.").empty());
	CHECK(ofquack::KeyLiteral(KeyKind::TIMESTAMP, "2024-01-15T12:34:56123").empty());
	CHECK(!ofquack::KeyLiteral(KeyKind::TIMESTAMP, "2024-01-15T12:34:56.123").empty());
	CHECK(ofquack::KeyLiteral(KeyKind::DATE, "2024-01-15T10:00:00+02:00").empty());
	CHECK(!ofquack::KeyLiteral(KeyKind::DATE, "2024-01-15T10:00:00").empty());
}

void TestXmlRepairKnowsNamesAndComments() {
	// A name in another script, a comment holding '>', and a '<' in a value.
	const auto report = ParseRows(MakeReportXML(EscapedForResult(
	    "<ROWSET><!-- a > b --><ROW><NAME\xC3\xA4>x < y</NAME\xC3\xA4></ROW></ROWSET>")));
	CHECK(report.rows.size() == 1 && report.rows[0].at("NAME\xC3\xA4") == "x < y");
	// Damage before a proper end is damage, not a cut: no rows passed off as the result.
	CHECK(Throws([]() {
		ParseRows(MakeReportXML(EscapedForResult("<ROWSET><ROW><A>1</A></ROW><ROW><A>2</B></ROW></ROWSET>")));
	}));
}

void TestJsonReadsOnlyJson() {
	CHECK(Throws([]() { ofquack::ReadJsonObject("{\"x\":---}"); }));
	CHECK(Throws([]() { ofquack::ReadJsonObject("{\"x\":1.2.3}"); }));
	CHECK(Throws([]() { ofquack::ReadJsonObject("{\"x\":01}"); }));
	CHECK(ofquack::ReadJsonObject("{\"x\":-1.5e3}")[0].second == std::optional<std::string>("-1500"));
	// A lone high surrogate, then a valid pair: the pair survives.
	const auto value = ofquack::ReadJsonObject("{\"x\":\"\\uD800\\uD83D\\uDE00\"}")[0].second;
	CHECK(value == std::optional<std::string>("\xEF\xBF\xBD\xF0\x9F\x98\x80"));
}


void TestSecuredViewsKeepOracleSyntax() {
	const auto rewrite = [](const char *sql) { return ofquack::ApplySecuredViews(sql); };
	// The alias of a partitioned outer join goes before PARTITION BY.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F PARTITION BY (bg_id) RIGHT OUTER JOIN t ON 1 = 1") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V PER_JOBS_F PARTITION BY (bg_id) RIGHT OUTER JOIN t ON 1 = 1");
	// FOR UPDATE ends a modifier.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F PARTITION (p1) FOR UPDATE") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V PARTITION (p1) PER_JOBS_F FOR UPDATE");
	// Outside a FROM, apply is a name.
	CHECK(rewrite("SELECT apply PER_JOBS_F FROM dual") == "SELECT apply PER_JOBS_F FROM dual");
	// After a database link the alias follows the link.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F@remote.example") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V@remote.example PER_JOBS_F");
	// A pivot's alias comes after the pivot clause (Oracle's grammar), so none is added before it.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F PIVOT (count(*) FOR x IN (1))") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V PIVOT (count(*) FOR x IN (1))");
	// schema.table.column cannot survive the alias.
	CHECK(Throws([&]() { rewrite("SELECT FUSION.PER_JOBS_F.JOB_ID FROM FUSION.PER_JOBS_F"); }));
	CHECK(rewrite("SELECT * FROM FUSION.PER_JOBS_F") == "SELECT * FROM FUSION.PER_JOB_SECURED_LIST_V PER_JOBS_F");
}


void TestFaultTextIsFoundWhereItIs() {
	CHECK(ofquack::DescribeFailure("<env:Envelope><env:Body><env:Fault><faultstring><![CDATA[Report <x> missing]]>"
	                               "</faultstring></env:Fault></env:Body></env:Envelope>") == "Report <x> missing");
	CHECK(ofquack::DescribeFailure("<env:Envelope><env:Fault><faultstring/><env:Reason><env:Text>Bad request</env:Text>"
	                               "</env:Reason></env:Fault></env:Envelope>") == "Bad request");
	// Markup inside the message is dropped, not the text after it.
	CHECK(ofquack::DescribeFailure("<env:Envelope><env:Fault><env:Reason><env:Text>Report <b>RP</b> not found</env:Text>"
	                               "</env:Reason></env:Fault></env:Envelope>") == "Report RP not found");
	// A token with no subject is keyed the same in every build.
	CHECK(ofquack::TokenPrincipal("opaque") == "token:8726718400214209214");
	// An HTML page's SVG text is not the page's message.
	CHECK(ofquack::DescribeFailure("<html><head><title>Sign in</title></head><body><svg><text>logo</text></svg>"
	                               "</body></html>") == "Sign in");
}

void TestTokenFromAClockAheadStillLasts() {
	int64_t now = 2000000000;
	ofquack::TokenCache::SetClockForTesting([&]() { return now; });
	// exp 1900000000 is in the past by this clock: the relay's expires_in counts.
	const std::string claims = "{\"sub\":\"u\",\"exp\":1900000000}";
	const auto token = "e30." + base64_encode(reinterpret_cast<const unsigned char *>(claims.c_str()), claims.size()) + ".x";
	ofquack::TokenCache::Get().Store("skew.example.com", token, "", 3600);
	CHECK(ofquack::TokenCache::Get().Lookup("skew.example.com").Valid());
	ofquack::TokenCache::Get().Clear();
	ofquack::TokenCache::SetClockForTesting(nullptr);
}


void TestReview12Parsers() {
	using ofquack::PaginationVerdict;
	// OFFSET with parentheses in the count, and offset + 1 AS rows as a column.
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t OFFSET NVL(10, 0) ROWS", 500) == PaginationVerdict::ALREADY_LIMITED);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t OFFSET (SELECT 10 FROM dual) ROWS", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);
	CHECK(ofquack::ClassifyForPagination("SELECT offset + 1 AS rows FROM t", 500) == PaginationVerdict::YES);
	// The caller's ORDER BY inside the statement's own parentheses.
	CHECK(ofquack::HasOrderBy("(SELECT a, b FROM t ORDER BY b DESC)"));
	CHECK(!ofquack::HasOrderBy("(SELECT a FROM t ORDER BY a) UNION (SELECT b FROM u)"));
	// A hint after SELECT even past a comment; a banner after a comment is none.
	CHECK(ofquack::NormalizeSql("SELECT -- note \n /*+ FULL(t) */ a FROM t").find("/*+ FULL(t) */") != std::string::npos);
	CHECK(ofquack::IsSelectStatement("-- Report SELECT\n/*+ Banner */\nSELECT 1 FROM DUAL"));
	// dbms_xmlgen writes its hex in capitals.
	CHECK(ofquack::DecodeXmlgenName("my_xbeef_col") == "my_xbeef_col");
	// Fault only as a tag; ORA- only with its colon.
	CHECK(!ofquack::IsSoapFault("Error:Fault happened"));
	CHECK(ofquack::IsSoapFault("<env:Fault>"));
	CHECK(ofquack::ExtractOracleErrors("ORA-12345 rows were counted").empty());
	CHECK(!ofquack::ExtractOracleErrors("ORA-00942: table or view does not exist").empty());
	// CDATA after a line break.
	CHECK(ofquack::DescribeFailure("<env:Envelope><faultstring>\n  <![CDATA[Bad <x>]]></faultstring></env:Envelope>") ==
	      "Bad <x>");
	// Numbers whatever the locale, and surrogate pairs.
	CHECK(ofquack::json::IntegerField("{\"expires_in\":3.6e3}", "expires_in") == 3600);
	CHECK(ofquack::json::StringField("{\"t\":\"\\uD83D\\uDE00\"}", "t") == "\xF0\x9F\x98\x80");
	// Data after a parameter tag of the data model is still the JSON model's.
	CHECK(ofquack::IsJsonReport("<DATA_DS><P_MODE>ABS</P_MODE><DS_COLS><ROW><C>{\"A\":null}</C></ROW></DS_COLS></DATA_DS>"));
}

void TestColumnsHoldWhatParsedInside() {
	// Markup that parsed inside a value is part of it, not lost to a NULL.
	const auto report =
	    ParseRows(MakeReportXML(EscapedForResult("<ROWSET><ROW><NOTE>See <a>x</a> end</NOTE><B><b>bold</b></B></ROW></ROWSET>")));
	CHECK(report.rows.size() == 1);
	CHECK(report.rows[0].at("NOTE") == "See <a>x</a> end");
	CHECK(report.rows[0].at("B") == "<b>bold</b>");
	// A comment or CDATA among the text keeps all of it; markup keeps its escapes.
	const auto mixed = ParseRows(MakeReportXML(EscapedForResult(
	    "<ROWSET><ROW><NOTE>a<![CDATA[m]]>b</NOTE><X><a title=\"say &quot;hi&quot;\">1</a></X></ROW></ROWSET>")));
	CHECK(mixed.rows[0].at("NOTE") == "amb");
	CHECK(mixed.rows[0].at("X") == "<a title=\"say &quot;hi&quot;\">1</a>");
}

void TestColumnOrderSurvivesALeadingNull() {
	// dbms_xmlgen leaves A out of the first row; it still comes before B.
	const auto report = ParseRows(MakeReportXML(EscapedForResult(
	    "<ROWSET><ROW><B>1</B></ROW><ROW><A>2</A><B>3</B></ROW><ROW><A>4</A><C>5</C></ROW></ROWSET>")));
	CHECK(report.columns.size() == 3 && report.columns[0] == "A" && report.columns[1] == "B" && report.columns[2] == "C");
	// No row before the last holds A's neighbours both; every shape is heard.
	const auto spread = ParseRows(MakeReportXML(EscapedForResult(
	    "<ROWSET><ROW><B>1</B></ROW><ROW><A>2</A><C>3</C></ROW><ROW><A>4</A><B>5</B><C>6</C></ROW></ROWSET>")));
	CHECK(spread.columns.size() == 3 && spread.columns[0] == "A" && spread.columns[1] == "B" && spread.columns[2] == "C");
}

void TestReview13Parsers() {
	using ofquack::PaginationVerdict;
	// A column called offset: a window's ROWS BETWEEN, an alias rows without AS.
	CHECK(ofquack::ClassifyForPagination(
	          "SELECT SUM(v) OVER (ORDER BY offset ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM t", 500) ==
	      PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT offset rows FROM t", 500) == PaginationVerdict::YES);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT 5 ROWS ONLY", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);
	CHECK(ofquack::ClassifyForPagination("SELECT * FROM (SELECT * FROM t OFFSET 5 ROWS)", 500) ==
	      PaginationVerdict::ALREADY_LIMITED);
	// A comment ends a word: ALL/* x */SELECT is two, and the hint after it is kept.
	CHECK(ofquack::NormalizeSql("SELECT 1 FROM a UNION ALL/* b */SELECT /*+ FULL(t2) */ 1 FROM t2").find("/*+ FULL(t2) */") !=
	      std::string::npos);
	// The whole text a number.
	CHECK(ofquack::json::ParseNumber("1700000000foo") == 0);
	CHECK(ofquack::json::ParseNumber("1700000000;") == 0);
	CHECK(ofquack::json::ParseNumber("12 ") == 12);
	CHECK(ofquack::json::ParseNumber("12") == 12);
	CHECK(ofquack::json::StringField("{\"foo\\\"status\":\"x\",\"status\":\"ok\"}", "status") == "ok");
	// A tag that only starts like the data set's is not it.
	CHECK(!ofquack::IsJsonReport("<DATA_DS><DS_COLS_COUNT>1</DS_COLS_COUNT><G_1/></DATA_DS>"));
	// "sub": null is no subject.
	CHECK(ofquack::ParseJwtClaims(MakeJwt("{\"sub\":null,\"exp\":1893456000}")).subject.empty());
	// The token's own subject, not an actor's nested in it.
	CHECK(ofquack::ParseJwtClaims(MakeJwt("{\"act\":{\"sub\":\"A\"},\"sub\":\"B\"}")).subject == "B");
}

void TestSecuredViewsReview12() {
	const auto rewrite = [](const char *sql) { return ofquack::ApplySecuredViews(sql); };
	// A table function's arguments are no tables.
	CHECK(rewrite("SELECT * FROM TABLE(pkg.fn(a, PER_JOBS_F))") == "SELECT * FROM TABLE(pkg.fn(a, PER_JOBS_F))");
	// a.apply is a column.
	CHECK(rewrite("SELECT * FROM t JOIN u ON t.apply = u.x") == "SELECT * FROM t JOIN u ON t.apply = u.x");
	// The alias goes before a partitioned join's PARTITION BY, after a flashback clause.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F AS OF SCN 100 PARTITION BY (bg_id) RIGHT JOIN t ON 1 = 1") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V AS OF SCN 100 PER_JOBS_F PARTITION BY (bg_id) RIGHT JOIN t ON 1 = 1");
	// None before PIVOT, after a partition either.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F PARTITION (p1) PIVOT (count(*) FOR x IN (1))") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V PARTITION (p1) PIVOT (count(*) FOR x IN (1))");
	// SYSDATE after PERIOD FOR is the moment, not an alias.
	CHECK(rewrite("SELECT * FROM PER_JOBS_F AS OF PERIOD FOR valid_time SYSDATE") ==
	      "SELECT * FROM PER_JOB_SECURED_LIST_V AS OF PERIOD FOR valid_time SYSDATE PER_JOBS_F");
}

struct TestCase {
	const char *name;
	void (*run)();
};

const TestCase TESTS[] = {
    {"token for keeps to one person", TestTokenForKeepsToOnePerson},
    {"column splitting a tie", TestColumnSplittingATie},
    {"oauth token form", TestOAuthTokenForm},
    {"urls are shown without credentials", TestUrlsAreShownWithoutCredentials},
    {"absent report is asked about again", TestAbsentReportIsAskedAboutAgain},
    {"probe past any end is no longer than a page", TestProbePastAnyEndIsNoLongerThanAPage},
    {"json report refuses duplicate names", TestJsonReportRefusesDuplicateNames},
    {"inference keeps numbers that do not fit", TestInferenceKeepsNumbersThatDoNotFit},
    {"xmlgen layout keeps values verbatim", TestXmlgenLayoutKeepsValuesVerbatim},
    {"alternative quoting", TestAlternativeQuoting},
    {"nested clauses are not the statement's", TestNestedClausesAreNotTheStatements},
    {"secured views replace tables only", TestSecuredViewsReplaceTablesOnly},
    {"soap fault detection", TestSoapFaultDetection},
    {"read timeout is not retryable", TestReadTimeoutIsNotRetryable},
    {"throttle wait can be cancelled", TestThrottleWaitCanBeCancelled},
    {"json report reads rows", TestJsonReportReadsRows},
    {"json report keeps entities in values", TestJsonReportKeepsEntitiesInValues},
    {"json report reads raw clob rows", TestJsonReportReadsRawClobRows},
    {"json report cut anywhere", TestJsonReportCutAnywhere},
    {"json report refuses raw cursor", TestJsonReportRefusesRawCursor},
    {"json values read as oracle text", TestJsonValuesReadAsOracleText},
    {"report call carries chunks and mode", TestReportCallCarriesChunksAndMode},
    {"json report fallbacks", TestJsonReportFallbacks},
    {"envelope carries sql and report path", TestEnvelopeCarriesSqlAndReportPath},
    {"envelope escapes cdata terminator", TestEnvelopeEscapesCdataTerminator},
    {"extract ignores namespace prefixes", TestExtractIgnoresNamespacePrefixes},
    {"extract rejects malformed responses", TestExtractRejectsMalformedResponses},
    {"parse rows reads nested document", TestParseRowsReadsNestedDocument},
    {"parse rows sanitizes bare ampersand", TestParseRowsSanitizesBareAmpersand},
    {"parse rows preserves valid entities", TestParseRowsPreservesValidEntities},
    {"parse rows keeps angle brackets inside values", TestParseRowsKeepsAngleBracketsInsideValues},
    {"parse rows drops invalid controls", TestParseRowsDropsInvalidControlCharacters},
    {"a truncated block keeps the complete rows", TestTruncatedBlockKeepsTheCompleteRows},
    {"truncated before the first row is reported", TestTruncatedBeforeTheFirstRowIsReported},
    {"a damaged result block is reported", TestDamagedResultBlockIsReported},
    {"column order follows the select list", TestColumnOrderFollowsTheSelectList},
    {"column list is deduplicated across rows", TestColumnListIsDeduplicatedAcrossRows},
    {"parse rows omits null columns", TestParseRowsOmitsNullColumns},
    {"parse rows keeps empty elements", TestParseRowsKeepsEmptyElementsDistinctFromMissingOnes},
    {"parse rows handles empty and multiple results", TestParseRowsHandlesEmptyAndMultipleResults},
    {"parse rows rejects unparseable payload", TestParseRowsRejectsUnparseablePayload},
    {"extract oracle errors", TestExtractOracleErrors},
    {"describe failure", TestDescribeFailure},
    {"describe failure truncates runaway messages", TestDescribeFailureTruncatesRunawayMessages},
    {"backoff grows exponentially and is capped", TestBackoffGrowsExponentiallyAndIsCapped},
    {"backoff applies jitter both ways", TestBackoffAppliesJitterBothWays},
    {"retryable classification", TestRetryableClassification},
    {"permanent failures are not retried", TestPermanentFailuresAreNotRetried},
    {"retry loop succeeds after transient failures", TestRetryLoopSucceedsAfterTransientFailures},
    {"retry loop gives up and says so", TestRetryLoopGivesUpAndSaysSo},
    {"retry loop does not retry permanent failures", TestRetryLoopDoesNotRetryPermanentFailures},
    {"normalize preserves literals", TestNormalizePreservesLiterals},
    {"normalize strips comments", TestNormalizeStripsComments},
    {"normalize keeps optimiser hints", TestNormalizeKeepsOptimiserHints},
    {"find keyword ignores literals and comments", TestFindKeywordIgnoresLiteralsAndComments},
    {"is select statement", TestIsSelectStatement},
    {"pagination classification", TestPaginationClassification},
    {"apply pagination", TestApplyPagination},
    {"type inference", TestTypeInference},
    {"type inference keeps leading zeros", TestTypeInferenceKeepsLeadingZeros},
    {"type inference with empty values", TestTypeInferenceWithEmptyValues},
    {"secured view mappings", TestSecuredViewMappings},
    {"apply secured views", TestApplySecuredViews},
    {"metadata queries use fusion dictionary", TestMetadataQueriesUseFusionDictionary},
    {"metadata queries take the schema", TestMetadataQueriesTakeTheSchema},
    {"metadata queries escape literals", TestMetadataQueriesEscapeLiterals},
    {"offset pagination", TestOffsetPagination},
    {"table listing seeks rather than offsets", TestTableListingSeeksRatherThanOffsets},
    {"table count counts distinct names", TestTableCountCountsDistinctNames},
    {"oracle type mapping", TestOracleTypeMapping},
    {"oracle number modes", TestOracleNumberModes},
    {"jwt claims", TestJwtClaims},
    {"base64url decoding", TestBase64UrlDecoding},
    {"token cache expiry and refresh", TestTokenCacheExpiryAndRefresh},
    {"token cache fallback lifetime", TestTokenCacheFallbackLifetime},
    {"websocket url parsing", TestWebSocketUrlParsing},
    {"websocket accept key", TestWebSocketAcceptKey},
    {"json field reading", TestJsonFieldReading},
    {"json array splitting", TestJsonArraySplitting},
    {"json quoting", TestJsonQuoting},
    {"endpoint normalisation", TestEndpointNormalisation},
    {"default login url", TestDefaultLoginUrl},
    {"token collection script", TestTokenCollectionScript},
    {"token collection script asks for boss only with a scope", TestTokenCollectionScriptAsksForBossOnlyWithAScope},
    {"rods request matches the checked shape", TestRodsRequestMatchesTheCheckedShape},
    {"rods request without filter reads the view", TestRodsRequestWithoutFilterReadsTheView},
    {"rods request seeks after the last key", TestRodsRequestSeeksAfterTheLastKey},
    {"hostile addresses and values", TestHostileAddressesAndValues},
    {"last request is kept", TestLastRequestIsKept},
    {"carriage returns only in result text", TestCarriageReturnsOnlyInResultText},
    {"review 16 parsers", TestReview16Parsers},
    {"breaker ignores a stale success", TestBreakerIgnoresAStaleSuccess},
    {"rods rows are read by name", TestRodsRowsAreReadByName},
    {"rods view resolves through its objects", TestRodsViewResolvesThroughItsObjects},
    {"rods catalog sql", TestRodsCatalogSql},
    {"rest describe", TestRestDescribe},
    {"rest page is checked", TestRestPageIsChecked},
    {"rest pager reads the whole or fails", TestRestPagerReadsTheWholeOrFails},
    {"rest filters and links", TestRestFiltersAndLinks},
    {"rest finder is checked", TestRestFinderIsChecked},
    {"rods views are named apart", TestRodsViewsAreNamedApart},
    {"oracle types no decimal holds", TestOracleTypesNoDecimalHolds},
    {"inference keeps text that only starts like a type", TestInferenceKeepsTextThatOnlyStartsLikeAType},
    {"xmlgen names decode", TestXmlgenNamesDecode},
    {"lexer knows hints from banners", TestLexerKnowsHintsFromBanners},
    {"row limit is a clause not a name", TestRowLimitIsAClauseNotAName},
    {"key literals are exact or nothing", TestKeyLiteralsAreExactOrNothing},
    {"xml repair knows names and comments", TestXmlRepairKnowsNamesAndComments},
    {"json reads only json", TestJsonReadsOnlyJson},
    {"secured views keep oracle syntax", TestSecuredViewsKeepOracleSyntax},
    {"review 12 parsers", TestReview12Parsers},
    {"columns hold what parsed inside", TestColumnsHoldWhatParsedInside},
    {"review 13 parsers", TestReview13Parsers},
    {"column order survives a leading null", TestColumnOrderSurvivesALeadingNull},
    {"secured views review 12", TestSecuredViewsReview12},
    {"fault text is found where it is", TestFaultTextIsFoundWhereItIs},
    {"token from a clock ahead still lasts", TestTokenFromAClockAheadStillLasts},
    {"small parsers read what they are given", TestSmallParsersReadWhatTheyAreGiven},
    {"websocket url refuses a port out of range", TestWebSocketUrlRefusesAPortOutOfRange},
    {"columns by table ids pages by a unique order", TestColumnsByTableIdsPagesByAUniqueOrder},
    {"breaker opens after consecutive failures", TestBreakerOpensAfterConsecutiveFailures},
    {"breaker resets on success", TestBreakerResetsOnSuccess},
    {"breaker probes after recovery window", TestBreakerProbesAfterRecoveryWindow},
    {"breaker admits only one probe", TestBreakerAdmitsOnlyOneProbe},
    {"breaker released probe lets next caller probe", TestBreakerReleasedProbeLetsNextCallerProbe},
    {"breaker late failure leaves probe alone", TestBreakerLateFailureLeavesProbeAlone},
    {"breaker counts only instance failures", TestBreakerCountsOnlyInstanceFailures},
    {"breaker error is informative", TestBreakerErrorIsInformative},
    {"order by detection", TestOrderByDetection},
    {"ordering rewrites", TestOrderingRewrites},
    {"order probe", TestOrderProbe},
    {"key literals", TestKeyLiterals},
    {"seek predicate", TestSeekPredicate},
    {"sortable oracle types", TestSortableOracleTypes},
    {"host of", TestHostOf},
    {"throttle serialises concurrent callers", TestThrottleSerialisesConcurrentCallers},
    {"child output stays out of ours", TestChildOutputStaysOutOfOurs},
};

} // namespace

int main() {
	for (const auto &test : TESTS) {
		std::cout << "  " << test.name << std::endl;
		test.run();
	}
	std::cout << sizeof(TESTS) / sizeof(TESTS[0]) << " pure tests passed" << std::endl;
	return 0;
}

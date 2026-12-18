#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ofquack {

//! What was last sent to Fusion, per kind: the statement or the BOSS request,
//! how it ended and how long it took. Never a header or a token. Process-wide:
//! the last of all connections, which is what a person debugging one sees.
struct LastRequest {
	std::string kind; //!< "report" (BI Publisher) or "boss"
	std::string target; //!< the report path, or module.businessObject.view
	std::string request; //!< the SQL statement, or the BOSS request JSON
	int64_t sent_at_epoch_ms = 0;
	int64_t elapsed_ms = 0;
	int http_status = 0; //!< 0 when no answer came
	std::string error; //!< empty on success
};

//! Measures one request from construction and records it when Finish is called.
class RequestRecord {
public:
	RequestRecord(std::string kind, std::string target, std::string request);
	void Finish(int http_status, const std::string &error);

private:
	LastRequest entry;
	int64_t started_ms;
};

//! The status of the last HTTP answer on this thread, for the record of the
//! request that caused it; 0 resets it.
void NoteHttpStatus(int status);
int LastHttpStatus();

//! The last request of each kind, oldest first.
std::vector<LastRequest> LastRequests();

} // namespace ofquack

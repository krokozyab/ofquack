#include "ofquack/last_request.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <mutex>

namespace ofquack {

namespace {

std::mutex &Lock() {
	static std::mutex lock;
	return lock;
}

std::map<std::string, LastRequest> &Recorded() {
	static std::map<std::string, LastRequest> recorded;
	return recorded;
}

//! This thread's request: whether it went out, and the status of its attempt.
struct ThreadRequest {
	int status = 0;
	bool attempted = false;
};

ThreadRequest &Current() {
	thread_local ThreadRequest current;
	return current;
}

std::atomic<uint64_t> &NextSequence() {
	static std::atomic<uint64_t> next {0};
	return next;
}

int64_t SteadyMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

} // namespace

RequestRecord::RequestRecord(std::string kind, std::string target, std::string request) : started_ms(SteadyMs()) {
	entry.kind = std::move(kind);
	entry.target = std::move(target);
	entry.request = std::move(request);
	entry.sequence = ++NextSequence();
	Current().attempted = false;
	entry.sent_at_epoch_ms =
	    std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
	        .count();
	Current().status = 0;
}

void RequestRecord::Finish(int http_status, const std::string &error) {
	entry.elapsed_ms = SteadyMs() - started_ms;
	entry.http_status = http_status;
	entry.error = error;
	if (!Current().attempted) {
		// Refused here (too long, no token, the breaker open): nothing was sent.
		return;
	}
	std::lock_guard<std::mutex> guard(Lock());
	auto &kept = Recorded()[entry.kind];
	if (kept.sequence < entry.sequence) {
		kept = entry;
	}
}

void NoteAttempt() {
	Current().attempted = true;
	Current().status = 0;
}

void NoteHttpStatus(int status) {
	Current().status = status;
}

int LastHttpStatus() {
	return Current().status;
}

std::vector<LastRequest> LastRequests() {
	std::vector<LastRequest> all;
	{
		std::lock_guard<std::mutex> guard(Lock());
		for (const auto &entry : Recorded()) {
			all.push_back(entry.second);
		}
	}
	std::sort(all.begin(), all.end(),
	          [](const LastRequest &a, const LastRequest &b) { return a.sent_at_epoch_ms < b.sent_at_epoch_ms; });
	return all;
}

} // namespace ofquack

#pragma once

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace ofquack {

//! Limits how many requests may be in flight against one Fusion host.
//!
//! The default is one. This is not caution about our own resources: every
//! runReport call opens a BI Publisher session that the server keeps for a
//! while, and a handful of parallel scans is enough to leave hundreds of them
//! behind -- the JDBC driver ships the same limit for the same reason.
class HostThrottle {
public:
	explicit HostThrottle(uint32_t max_concurrent);

	//! Blocks until a slot is free, then holds it until destroyed.
	class Slot {
	public:
		//! `check` is called while waiting and ends the wait by throwing.
		explicit Slot(HostThrottle &owner_p, const std::function<void()> &check = nullptr);
		~Slot();
		Slot(const Slot &) = delete;
		Slot &operator=(const Slot &) = delete;

	private:
		HostThrottle &owner;
	};

private:
	friend class Slot;

	std::mutex lock;
	std::condition_variable slot_freed;
	uint32_t available;
};

class CircuitBreaker;
struct CircuitBreakerSettings;

//! Process-wide registry, keyed by host. Two connections to the same instance
//! share a limit, which is the point: the limit protects the server, not us.
std::shared_ptr<HostThrottle> ThrottleForHost(const std::string &host, uint32_t max_concurrent);

//! Likewise for the breaker: one failing instance should trip for every
//! connection that talks to it, not just the one that noticed.
std::shared_ptr<CircuitBreaker> BreakerForHost(const std::string &host, const CircuitBreakerSettings &settings);

//! Host part of a URL, used as the throttle and breaker key.
std::string HostOf(const std::string &url);

//! Whether the URL names this machine: 127.0.0.1, localhost or [::1].
bool IsLoopbackUrl(const std::string &url);

//! Whether credentials sent to the URL could be read on the way: anything but
//! https, except to this machine.
bool SendsInTheClear(const std::string &url);

//! The URL for a message: without the user and password, the query and the
//! fragment it may carry.
std::string PrintableUrl(const std::string &url);

//! Completes an endpoint that names only the instance.
//!
//! The BI Publisher service lives at the same path on every Fusion instance,
//! so making the user repeat it is asking for a constant. Given a bare host
//! this appends `/xmlpserver/services/ExternalReportWSSService?WSDL`, adds
//! https:// when no scheme is given, and leaves an endpoint that already has a
//! path alone -- that one was written deliberately.
std::string NormalizeFusionEndpoint(const std::string &endpoint);

//! Test seam: drops every registered throttle and breaker.
void ResetHostStateForTesting();

} // namespace ofquack

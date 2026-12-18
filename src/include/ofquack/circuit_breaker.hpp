#pragma once

#include <chrono>
#include <functional>
#include <cstdint>
#include <mutex>
#include <string>

namespace ofquack {

struct CircuitBreakerSettings {
	//! Consecutive failures before the circuit opens.
	uint32_t failure_threshold = 5;
	//! How long to stay open before letting one probe through.
	uint64_t recovery_ms = 60000;
};

//! Stops hammering a Fusion instance that is already failing.
//!
//! Every request opens a BI Publisher session, which the server holds for a
//! while. Retrying into an instance that is down therefore does not just waste
//! the caller's time, it piles up sessions that make recovery slower. After
//! `failure_threshold` consecutive failures the breaker opens and requests fail
//! immediately; after `recovery_ms` a single probe is allowed through, and its
//! outcome either closes the breaker or opens it again.
class CircuitBreaker {
public:
	enum class State { CLOSED, OPEN, HALF_OPEN };

	explicit CircuitBreaker(CircuitBreakerSettings settings = {});

	//! Called before a request. Throws CircuitOpenError if it must not proceed.
	//! `host` only shapes the error message. Returns true when the caller is the
	//! half-open probe, which then owes the breaker an outcome or a release.
	//! `admitted`, when given, receives the generation the request was let in
	//! under: RecordSuccess ignores a success from before the breaker opened.
	bool RequireClosed(const std::string &host, uint64_t *admitted = nullptr);

	void RecordSuccess(uint64_t admitted = UINT64_MAX);
	//! `probe`: whether the caller was the half-open probe (RequireClosed said
	//! so). Any other request failing once the breaker is no longer closed began
	//! before it opened: its failure is counted already, and must not overturn
	//! the probe's verdict or free its slot.
	void RecordFailure(bool probe = false);
	//! The probe ended without saying anything about the instance -- a refusal,
	//! a cancellation. The breaker stays half-open and the next caller probes.
	//! Without this the flag stayed set, and every later request was told a
	//! probe was out for the rest of the process.
	void ReleaseProbe();

	State CurrentState() const;

	//! Test seam: lets a suite move time without sleeping.
	void SetClockForTesting(std::function<std::chrono::steady_clock::time_point()> clock);

private:
	State StateAtLocked(std::chrono::steady_clock::time_point now) const;

	CircuitBreakerSettings settings;
	mutable std::mutex lock;
	State state = State::CLOSED;
	uint32_t consecutive_failures = 0;
	//! Set while a half-open probe is out, so only one request is let through.
	bool probe_in_flight = false;
	std::chrono::steady_clock::time_point opened_at;
	//! One more each time the breaker opens.
	uint64_t generation = 0;
	std::function<std::chrono::steady_clock::time_point()> now_fn;
};

class FusionError;

//! Whether an error says the instance is unwell, and so counts towards opening
//! the breaker. A refusal is not a failure: a PermanentError (bad SQL, a
//! rejected password, a bad CA file), a TokenExpiredError (a token that expired
//! or lacks the Access SOAP privilege) and a CancelledError (the caller
//! stopped) came from a host that answered, or from no host at all. Counting
//! them would block every other query to that host.
bool CountsAgainstBreaker(const FusionError &error);

} // namespace ofquack

#include "ofquack/circuit_breaker.hpp"

#include "ofquack/errors.hpp"

#include <cstdint>

namespace ofquack {

CircuitBreaker::CircuitBreaker(CircuitBreakerSettings settings_p)
    : settings(settings_p), now_fn([]() { return std::chrono::steady_clock::now(); }) {
}

void CircuitBreaker::SetClockForTesting(std::function<std::chrono::steady_clock::time_point()> clock) {
	std::lock_guard<std::mutex> guard(lock);
	now_fn = std::move(clock);
}

CircuitBreaker::State CircuitBreaker::StateAtLocked(std::chrono::steady_clock::time_point now) const {
	if (state != State::OPEN) {
		return state;
	}
	const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - opened_at).count();
	if (elapsed >= static_cast<int64_t>(settings.recovery_ms)) {
		return State::HALF_OPEN;
	}
	return State::OPEN;
}

bool CircuitBreaker::RequireClosed(const std::string &host, uint64_t *admitted) {
	std::lock_guard<std::mutex> guard(lock);
	const auto now = now_fn();
	const auto effective = StateAtLocked(now);
	if (effective == State::OPEN) {
		const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - opened_at).count();
		const auto remaining = static_cast<int64_t>(settings.recovery_ms) - elapsed;
		throw CircuitOpenError("Oracle Fusion at " + host + " has failed " +
		                       std::to_string(settings.failure_threshold) +
		                       " times in a row, so this request was not attempted. Retrying in " +
		                       std::to_string(remaining > 0 ? remaining / 1000 : 0) +
		                       "s. Check that the instance is reachable and that the report is deployed");
	}
	if (effective == State::HALF_OPEN) {
		// Exactly one probe, and it holds the right to be the probe until it
		// reports back. Without the flag every caller that arrived after the
		// recovery window saw HALF_OPEN and went through together, which is the
		// stampede into a sick instance the breaker exists to prevent.
		if (probe_in_flight) {
			throw CircuitOpenError("Oracle Fusion at " + host +
			                       " is being probed after a run of failures, so this request was not attempted. "
			                       "Retry once that probe has reported back");
		}
		probe_in_flight = true;
	}
	state = effective;
	if (admitted) {
		*admitted = generation;
	}
	return effective == State::HALF_OPEN;
}

void CircuitBreaker::ReleaseProbe() {
	std::lock_guard<std::mutex> guard(lock);
	probe_in_flight = false;
}

void CircuitBreaker::RecordSuccess(uint64_t admitted) {
	std::lock_guard<std::mutex> guard(lock);
	if (admitted != UINT64_MAX && admitted != generation) {
		// Let in before the breaker opened: it neither closes it nor ends the probe.
		return;
	}
	probe_in_flight = false;
	consecutive_failures = 0;
	state = State::CLOSED;
}

void CircuitBreaker::RecordFailure(bool probe) {
	std::lock_guard<std::mutex> guard(lock);
	if (!probe && state != State::CLOSED) {
		return;
	}
	if (probe) {
		probe_in_flight = false;
	}
	if (probe && state == State::HALF_OPEN) {
		// The probe failed: the instance is still unwell, so wait again from now.
		state = State::OPEN;
		opened_at = now_fn();
		generation++;
		return;
	}
	consecutive_failures++;
	if (consecutive_failures >= settings.failure_threshold) {
		state = State::OPEN;
		opened_at = now_fn();
		generation++;
	}
}

CircuitBreaker::State CircuitBreaker::CurrentState() const {
	std::lock_guard<std::mutex> guard(lock);
	return StateAtLocked(now_fn());
}

bool CountsAgainstBreaker(const FusionError &error) {
	return dynamic_cast<const PermanentError *>(&error) == nullptr &&
	       dynamic_cast<const TokenExpiredError *>(&error) == nullptr &&
	       dynamic_cast<const SlowQueryError *>(&error) == nullptr &&
	       dynamic_cast<const CancelledError *>(&error) == nullptr;
}

} // namespace ofquack

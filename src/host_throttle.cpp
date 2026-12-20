#include "ofquack/host_throttle.hpp"

#include "ofquack/circuit_breaker.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <unordered_map>

namespace ofquack {

HostThrottle::HostThrottle(uint32_t max_concurrent) : available(max_concurrent == 0 ? 1 : max_concurrent) {
}

HostThrottle::Slot::Slot(HostThrottle &owner_p, const std::function<void()> &check) : owner(owner_p) {
	std::unique_lock<std::mutex> guard(owner.lock);
	while (!owner.slot_freed.wait_for(guard, std::chrono::milliseconds(100), [this]() { return owner.available > 0; })) {
		if (check) {
			check();
		}
	}
	owner.available--;
}

HostThrottle::Slot::~Slot() {
	{
		std::lock_guard<std::mutex> guard(owner.lock);
		owner.available++;
	}
	owner.slot_freed.notify_one();
}

namespace {

struct HostRegistry {
	std::mutex lock;
	std::unordered_map<std::string, std::shared_ptr<HostThrottle>> throttles;
	std::unordered_map<std::string, std::shared_ptr<CircuitBreaker>> breakers;
};

HostRegistry &Registry() {
	static HostRegistry registry;
	return registry;
}

} // namespace

static std::string Lowered(std::string text) {
	std::transform(text.begin(), text.end(), text.begin(),
	               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	return text;
}

//! Past "scheme://", or 0 without one: a :// in a path or a query starts no authority.
static size_t AuthorityStart(const std::string &url) {
	const auto end = url.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-");
	return end != std::string::npos && end > 0 && url.compare(end, 3, "://") == 0 ? end + 3 : 0;
}

std::string HostOf(const std::string &url) {
	const auto start = AuthorityStart(url);
	auto rest = url.substr(start);
	// A browser reads \ as /.
	const auto path = rest.find_first_of("/?#\\");
	if (path != std::string::npos) {
		rest = rest.substr(0, path);
	}
	// Credentials in the authority would make two spellings of one host look
	// like two hosts, and would put a password into an error message.
	const auto at = rest.rfind('@');
	if (at != std::string::npos) {
		rest = rest.substr(at + 1);
	}
	// One host, one token, throttle and breaker: FA.example.com and
	// fa.example.com:443 are the same server.
	rest = Lowered(std::move(rest));
	const bool https = start == 0 || Lowered(url.substr(0, start)) == "https://";
	if (https && rest.size() > 4 && rest.compare(rest.size() - 4, 4, ":443") == 0) {
		rest.erase(rest.size() - 4);
	}
	return rest;
}

bool IsLoopbackUrl(const std::string &url) {
	const auto host = HostOf(url);
	// [::1]:8080 is one host with its port.
	const auto bare = host.rfind('[', 0) == 0 ? host.substr(0, host.find(']') + 1) : host.substr(0, host.find(':'));
	return bare == "127.0.0.1" || bare == "localhost" || bare == "[::1]";
}

bool SendsInTheClear(const std::string &url) {
	// Any other scheme is refused even to this machine: file:// and gopher:// are no Fusion.
	const auto scheme = Lowered(url.substr(0, AuthorityStart(url)));
	return scheme != "https://" && !(scheme == "http://" && IsLoopbackUrl(url));
}

std::string PrintableUrl(const std::string &url) {
	const auto authority = AuthorityStart(url);
	const auto path = std::min(url.find_first_of("/?#", authority), url.size());
	const auto end = std::min(url.find_first_of("?#", authority), url.size());
	const auto at = url.rfind('@', path);
	const auto host = at == std::string::npos || at < authority ? authority : at + 1;
	return url.substr(0, authority) + url.substr(host, end - host);
}

std::string NormalizeFusionEndpoint(const std::string &endpoint) {
	auto trimmed = endpoint;
	const auto first = trimmed.find_first_not_of(" \t\r\n");
	if (first == std::string::npos) {
		return {};
	}
	const auto last = trimmed.find_last_not_of(" \t\r\n");
	trimmed = trimmed.substr(first, last - first + 1);

	const auto authority = AuthorityStart(trimmed);
	const auto scheme = authority == 0 ? std::string("https://") : trimmed.substr(0, authority);
	auto rest = trimmed.substr(authority);

	// Anything past the authority is the user's own choice of path, including a
	// query string, and is kept.
	const auto path_start = rest.find_first_of("/?#");
	if (path_start != std::string::npos) {
		const auto path = rest.substr(path_start);
		if (path != "/") {
			return scheme + rest;
		}
		rest = rest.substr(0, path_start);
	}
	if (rest.empty()) {
		return {};
	}
	return scheme + rest + "/xmlpserver/services/ExternalReportWSSService?WSDL";
}

std::shared_ptr<HostThrottle> ThrottleForHost(const std::string &host, uint32_t max_concurrent) {
	auto &registry = Registry();
	std::lock_guard<std::mutex> guard(registry.lock);
	auto entry = registry.throttles.find(host);
	if (entry != registry.throttles.end()) {
		// The first caller's limit wins; a later one asking for more would
		// otherwise quietly widen a limit the server is relying on.
		return entry->second;
	}
	auto throttle = std::make_shared<HostThrottle>(max_concurrent);
	registry.throttles.emplace(host, throttle);
	return throttle;
}

std::shared_ptr<CircuitBreaker> BreakerForHost(const std::string &host, const CircuitBreakerSettings &settings) {
	auto &registry = Registry();
	std::lock_guard<std::mutex> guard(registry.lock);
	auto entry = registry.breakers.find(host);
	if (entry != registry.breakers.end()) {
		return entry->second;
	}
	auto breaker = std::make_shared<CircuitBreaker>(settings);
	registry.breakers.emplace(host, breaker);
	return breaker;
}

void ResetHostStateForTesting() {
	auto &registry = Registry();
	std::lock_guard<std::mutex> guard(registry.lock);
	registry.throttles.clear();
	registry.breakers.clear();
}

} // namespace ofquack

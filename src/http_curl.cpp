#include "ofquack/http_curl.hpp"

#include "ofquack/errors.hpp"
#include "ofquack/retry.hpp"

#include <algorithm>
#include <cctype>
#include <curl/curl.h>

namespace ofquack {

namespace {

// These three are called from inside libcurl, a C library: an exception must
// not unwind through it. Returning a short count, or non-zero from the
// progress callback, makes libcurl abort the transfer instead.
size_t AppendToString(void *contents, size_t size, size_t nmemb, void *userp) {
	const size_t byte_count = size * nmemb;
	try {
		static_cast<std::string *>(userp)->append(static_cast<char *>(contents), byte_count);
	} catch (...) {
		return 0;
	}
	return byte_count;
}

//! Captures the two headers that explain a failure: WWW-Authenticate, which
//! separates "wrong password" from "expired token" on a 401, and Location,
//! which names the page a redirect was pointing at.
size_t CollectHeaderOrThrow(char *buffer, size_t size, size_t nitems, void *userp) {
	auto &response = *static_cast<HttpResponse *>(userp);
	const size_t byte_count = size * nitems;
	const std::string line(buffer, byte_count);
	if (line.compare(0, 5, "HTTP/") == 0) {
		// A new response begins (after a 100 Continue, say): its headers only.
		response.www_authenticate.clear();
		response.location.clear();
	}

	const auto header_value = [&line](const std::string &name) -> std::string {
		if (line.size() <= name.size()) {
			return {};
		}
		std::string lowered = line.substr(0, name.size());
		std::transform(lowered.begin(), lowered.end(), lowered.begin(),
		               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		if (lowered != name) {
			return {};
		}
		auto value = line.substr(name.size());
		const auto first = value.find_first_not_of(" \t\r\n");
		const auto last = value.find_last_not_of(" \t\r\n");
		// An empty "Location: \r\n" is empty, not the line ending.
		return first == std::string::npos ? std::string() : value.substr(first, last - first + 1);
	};

	auto value = header_value("www-authenticate:");
	if (!value.empty()) {
		// A server may offer several schemes, one header each: keep them all.
		response.www_authenticate += (response.www_authenticate.empty() ? "" : ", ") + value;
	}
	value = header_value("location:");
	if (!value.empty()) {
		response.location = std::move(value);
	}
	return byte_count;
}

size_t CollectHeader(char *buffer, size_t size, size_t nitems, void *userp) {
	try {
		return CollectHeaderOrThrow(buffer, size, nitems, userp);
	} catch (...) {
		return 0;
	}
}

int ReportProgress(void *userp, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
	const auto &is_cancelled = *static_cast<const std::function<bool()> *>(userp);
	// A non-zero return aborts the transfer with CURLE_ABORTED_BY_CALLBACK.
	try {
		return is_cancelled && is_cancelled() ? 1 : 0;
	} catch (...) {
		return 1;
	}
}

long ClampedSeconds(uint64_t seconds) { // NOLINT(google-runtime-int): libcurl's type
	return static_cast<long>(std::min<uint64_t>(seconds, 0x7FFFFFFF)); // NOLINT(google-runtime-int)
}

struct HeaderList {
	curl_slist *list = nullptr;

	~HeaderList() {
		curl_slist_free_all(list);
	}
	void Append(const std::string &header) {
		auto *appended = curl_slist_append(list, header.c_str());
		if (!appended) {
			// The old list is still ours to free; sending without the header is not an option.
			throw PermanentError("Out of memory building an HTTP request");
		}
		list = appended;
	}
};

} // namespace

struct HttpClient::Impl {
	CURL *handle = nullptr;

	Impl() {
		handle = curl_easy_init();
		if (!handle) {
			throw PermanentError("Failed to initialise libcurl");
		}
		// An empty cookie file enables the in-memory cookie engine: nothing is
		// read from or written to disk, but cookies set by the server are kept
		// for the life of this handle. That is what preserves the BI Publisher
		// session between the pages of one result.
		curl_easy_setopt(handle, CURLOPT_COOKIEFILE, "");
		// libcurl advertises what it can decode and inflates the body itself.
		curl_easy_setopt(handle, CURLOPT_ACCEPT_ENCODING, "");
	}

	~Impl() {
		if (handle) {
			curl_easy_cleanup(handle);
		}
	}
};

HttpClient::HttpClient() : impl(new Impl()) {
}

HttpClient::~HttpClient() = default;

HttpResponse HttpClient::Get(const HttpRequest &request) {
	return Perform(request, false);
}

HttpResponse HttpClient::Post(const HttpRequest &request) {
	return Perform(request, true);
}

HttpResponse HttpClient::Perform(const HttpRequest &request, bool post) {
	auto *handle = impl->handle;
	curl_easy_reset(handle);
	// Reset clears the transfer options but keeps the cookie jar with the handle.
	curl_easy_setopt(handle, CURLOPT_COOKIEFILE, "");
	curl_easy_setopt(handle, CURLOPT_ACCEPT_ENCODING, "");

	HeaderList headers;
	for (const auto &header : request.headers) {
		headers.Append(header);
	}

	HttpResponse response;
	curl_easy_setopt(handle, CURLOPT_URL, request.url.c_str());
	curl_easy_setopt(handle, CURLOPT_HTTPHEADER, headers.list);
	if (post) {
		curl_easy_setopt(handle, CURLOPT_POST, 1L);
		curl_easy_setopt(handle, CURLOPT_POSTFIELDS, request.body.c_str());
		curl_easy_setopt(handle, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
	} else {
		curl_easy_setopt(handle, CURLOPT_HTTPGET, 1L);
	}
	curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, AppendToString);
	curl_easy_setopt(handle, CURLOPT_WRITEDATA, &response.body);
	curl_easy_setopt(handle, CURLOPT_HEADERFUNCTION, CollectHeader);
	curl_easy_setopt(handle, CURLOPT_HEADERDATA, &response);
	curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT, ClampedSeconds(request.connect_timeout_seconds));
	curl_easy_setopt(handle, CURLOPT_TIMEOUT, ClampedSeconds(request.read_timeout_seconds));
	// Timeouts by signal are not for a multi-threaded process.
	curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
	// The browser's debugging port is on this machine, whatever HTTP_PROXY says.
	// Only there: set at all, the option replaces NO_PROXY for every other host.
	const bool loopback = [&]() {
		const auto scheme = request.url.find("://");
		auto host = request.url.substr(scheme == std::string::npos ? 0 : scheme + 3);
		host = host.substr(0, host.find_first_of("/?#"));
		host = host.substr(host.rfind('@') == std::string::npos ? 0 : host.rfind('@') + 1);
		if (host.rfind('[', 0) != 0) {
			host = host.substr(0, host.find(':'));
		} else {
			host = host.substr(0, host.find(']') + 1);
		}
		std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return host == "127.0.0.1" || host == "localhost" || host == "[::1]";
	}();
	curl_easy_setopt(handle, CURLOPT_NOPROXY, loopback ? "*" : nullptr);
	curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);

	if (request.is_cancelled) {
		curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
		curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, ReportProgress);
		curl_easy_setopt(handle, CURLOPT_XFERINFODATA, &request.is_cancelled);
	}

	const CURLcode code = curl_easy_perform(handle);
	if (code == CURLE_ABORTED_BY_CALLBACK) {
		throw CancelledError("The Oracle Fusion request was cancelled");
	}
	if (code != CURLE_OK) {
		const std::string message =
		    std::string("Oracle Fusion request failed: ") + curl_easy_strerror(code) + " (" + request.url + ")";
		curl_off_t sent_at = 0;
		curl_easy_getinfo(handle, CURLINFO_PRETRANSFER_TIME_T, &sent_at);
		// Only a statement may still be running after a timeout; a token request
		// or the browser's port is simply asked again.
		if (code == CURLE_OPERATION_TIMEDOUT && sent_at > 0 && !request.may_resend) {
			throw SlowQueryError(message + ". No complete answer came within " +
			                     std::to_string(request.read_timeout_seconds) +
			                     "s and the statement may still be running, so it was not sent again. Narrow it, or "
			                     "raise READ_TIMEOUT on the secret");
		}
		if (IsRetryableCurlError(static_cast<int>(code))) {
			throw RetryableError(message);
		}
		throw PermanentError(message);
	}
	curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &response.status_code);
	return response;
}

} // namespace ofquack

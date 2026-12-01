#pragma once

#include <stdexcept>
#include <string>

namespace ofquack {

//! Base for everything this layer throws, so the DuckDB adapter can turn the
//! whole family into one typed database error.
class FusionError : public std::runtime_error {
public:
	explicit FusionError(const std::string &message) : std::runtime_error(message) {
	}
};

//! The request failed in a way that another attempt might survive: a timeout, a
//! dropped connection, a 503.
class RetryableError : public FusionError {
public:
	explicit RetryableError(const std::string &message) : FusionError(message) {
	}
};

//! The request failed in a way that will fail again: bad SQL, a missing table,
//! a rejected password. Retrying only makes the user wait longer.
class PermanentError : public FusionError {
public:
	explicit PermanentError(const std::string &message) : FusionError(message) {
	}
};

//! This report cannot run the statement at all: it is not there, or the SQL is
//! too long for it. Another report may.
class ReportUnusableError : public PermanentError {
public:
	explicit ReportUnusableError(const std::string &message) : PermanentError(message) {
	}
};

//! Credentials were rejected. Never retried: repeating a bad password can lock
//! the account out, and it will not start working on the second try.
class AuthenticationError : public PermanentError {
public:
	explicit AuthenticationError(const std::string &message) : PermanentError(message) {
	}
};

//! The username and password themselves were refused, as opposed to there being
//! nothing to send. A caller holding a saved password should drop it: sending it
//! again will be refused again, and each attempt counts towards a lockout.
class CredentialsRejectedError : public AuthenticationError {
public:
	explicit CredentialsRejectedError(const std::string &message) : AuthenticationError(message) {
	}
};

//! Oracle understood the statement and refused it: an ORA- error, a missing
//! table, a privilege the account lacks. The statement has to change, not the
//! connection.
class QueryRejectedError : public PermanentError {
public:
	explicit QueryRejectedError(const std::string &message) : PermanentError(message) {
	}
};

//! A bearer token has expired. Distinct from AuthenticationError because it is
//! recoverable -- refresh the token and try once more.
class TokenExpiredError : public FusionError {
public:
	explicit TokenExpiredError(const std::string &message) : FusionError(message) {
	}
};

//! Too many consecutive failures against this host, so the request was not
//! even attempted.
class CircuitOpenError : public FusionError {
public:
	explicit CircuitOpenError(const std::string &message) : FusionError(message) {
	}
};

//! No answer in time to a request that was sent: the statement may still be
//! running, so sending it again would run it again.
class SlowQueryError : public FusionError {
public:
	explicit SlowQueryError(const std::string &message) : FusionError(message) {
	}
};

//! The caller asked to stop, or the deadline passed.
class CancelledError : public FusionError {
public:
	explicit CancelledError(const std::string &message) : FusionError(message) {
	}
};

} // namespace ofquack

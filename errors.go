package ssobroker

import "fmt"

// ErrorCode identifies why an SSO operation failed. The values are the same
// as the Node.js SDK.
type ErrorCode string

const (
	// CodeMissingToken: the callback was reached without a token.
	CodeMissingToken ErrorCode = "missing_token"
	// CodeInvalidToken: the SSO server rejected the token, or the returned JWT failed verification.
	CodeInvalidToken ErrorCode = "invalid_token"
	// CodeSessionMismatch: sessionRequest in the payload does not belong to this browser.
	CodeSessionMismatch ErrorCode = "session_mismatch"
	// CodeNotAuthorized: the user has no access to this application (see Hooks.Authorize).
	CodeNotAuthorized ErrorCode = "not_authorized"
	// CodeServerError: the SSO server could not be reached or answered with an HTTP error.
	CodeServerError ErrorCode = "server_error"
	// CodeMisconfigured: required configuration is missing or invalid.
	CodeMisconfigured ErrorCode = "misconfigured"
	// CodeHookFailed: a hook (Authorize, OnLogin) returned an error.
	CodeHookFailed ErrorCode = "hook_failed"
)

var defaultStatus = map[ErrorCode]int{
	CodeMissingToken:    400,
	CodeInvalidToken:    403,
	CodeSessionMismatch: 403,
	CodeNotAuthorized:   403,
	CodeServerError:     502,
	CodeMisconfigured:   500,
	CodeHookFailed:      500,
}

// Error is an SSO failure. It is the equivalent of SSOAuthenticationException
// in the Laravel SDK and SSOError in the Node.js SDK.
type Error struct {
	Code    ErrorCode
	Status  int
	Message string
	// Payload is the decoded login payload, when the failure happened after decoding.
	Payload Payload
	// Err is the underlying cause, if any.
	Err error
}

func newError(code ErrorCode, message string, payload Payload, cause error) *Error {
	return &Error{Code: code, Status: defaultStatus[code], Message: message, Payload: payload, Err: cause}
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("sso-broker: %s: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("sso-broker: %s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

package hmacauth

import "errors"

var (
	ErrMissingAuthorization = errors.New("missing Authorization header")
	ErrBadAuthorizationFmt  = errors.New("authorization header does not start with 'Signature'")
	ErrMissingKeyIDOrSig    = errors.New("keyId or signature missing")
	ErrMissingAlgorithm     = errors.New("algorithm missing")
	ErrInvalidAlgorithm     = errors.New("invalid algorithm")
	ErrInvalidKeyID         = errors.New("invalid key_id")
	ErrMissingDate          = errors.New("date header missing for clock skew validation")
	ErrInvalidTimeFormat    = errors.New("invalid date (GMT) time format")
	ErrClockSkewExceeded    = errors.New("clock skew exceeded")
	ErrRequiredHeaderMiss   = errors.New("required signed header missing")
	ErrInvalidSignature     = errors.New("invalid signature")
	ErrInvalidDigest        = errors.New("invalid digest")
)

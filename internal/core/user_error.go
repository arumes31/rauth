package core

import (
	"errors"
	"fmt"
)

// UserError marks an error whose text is meant for the admin: bad input or a
// refused change. Handlers show only these; any other error is logged and
// answered with a generic message, since it may carry SQL or host details.
type UserError struct{ Err error }

func (e UserError) Error() string { return e.Err.Error() }
func (e UserError) Unwrap() error { return e.Err }

func userError(msg string) error { return UserError{errors.New(msg)} }

func userErrorf(format string, a ...any) error { return UserError{fmt.Errorf(format, a...)} }

// IsUserError reports whether err (or an error it wraps) is meant for the admin.
func IsUserError(err error) bool {
	var u UserError
	var w WAFChangeError
	return errors.As(err, &u) || errors.As(err, &w)
}

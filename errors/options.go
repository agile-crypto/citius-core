package errors

import "fmt"

type Option func(*options)

type options struct {
	withMessage string
	// withCode is a pointer because CodeInternal is the zero value of Code:
	// a plain field could not tell "unset" from "set to CodeInternal".
	withCode *Code
}

func getOpts(opts []Option) *options {
	o := getDefaultOptions()
	for _, opt := range opts {
		opt(o)
	}
	return o
}

func getDefaultOptions() *options {
	return &options{
		withMessage: "",
		withCode:    nil,
	}
}

func WithMessage(msg string, msgArgs ...any) Option {
	return func(opts *options) {
		if len(msgArgs) > 0 {
			opts.withMessage = fmt.Sprintf(msg, msgArgs...)
		} else {
			opts.withMessage = msg
		}
	}
}

// WithCode overrides the Code that Wrap would otherwise inherit from the
// wrapped error (or default to CodeInternal for non-core errors).
func WithCode(code Code) Option {
	return func(opts *options) {
		opts.withCode = &code
	}
}

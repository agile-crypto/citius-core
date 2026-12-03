// Package errors provides the structured error type used throughout the core.
//
// Errors carry an operation chain (Op), a typed code (Code), and an optional
// wrapped cause, enabling root-cause attribution without stack traces.
//
// The Op chain reads like a call stack: "core.(Service).ForStorage: store.Insert: duplicate key"
// but is built explicitly by each function, not via runtime reflection.
//
// Error codes (Code) are domain-specific (e.g., CodeKeyNotFound, CodePolicyViolation)
// and map to gRPC status codes via GRPCCode() at the transport boundary.
//
// # Backend-specific detail
//
// A Code describes a condition whose meaning is independent of the storage
// backend or provider: backend-neutral outcomes are codes. A lost
// compare-and-swap, for instance, is CodeStaleVersion whichever backend lost it.
// Backend-specific detail (a SQL deadlock, a serialization failure, a driver
// error) is never expressed as a new Code. Instead, the
// backend defines a sentinel error, wraps it under the matching core Code
// (using WithCode when the code is not inherited), and callers check for it
// with stderrs.Is:
//
//	err := errors.Wrap(ctx, op, fmt.Errorf("%w: %w", db.ErrDeadlock, driverErr),
//		errors.WithCode(errors.CodeConflict))
//	errors.IsConflict(err)          // true: the backend-neutral meaning
//	stderrs.Is(err, db.ErrDeadlock) // true: the backend-specific reason
//
// This package deliberately shadows the stdlib "errors" package within the module.
// For stdlib error functions, use the aliases in go_compat.go (stderrs.As, stderrs.Is).
package errors

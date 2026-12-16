package errors_test

import (
	"context"
	stderrors "errors"
	"testing"

	"github.com/agile-crypto/citius-core/errors"
	"google.golang.org/grpc/codes"
)

func TestIsKeyNotFound_true(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeKeyNotFound, "not found")
	if !errors.IsKeyNotFound(err) {
		t.Error("expected IsKeyNotFound=true")
	}
}

func TestIsKeyNotFound_false_wrongCode(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodePolicyViolation, "denied")
	if errors.IsKeyNotFound(err) {
		t.Error("expected IsKeyNotFound=false for CodePolicyViolation")
	}
}

func TestIsKeyNotFound_false_nonCoreError(t *testing.T) {
	err := stderrors.New("plain error")
	if errors.IsKeyNotFound(err) {
		t.Error("expected IsKeyNotFound=false for plain error")
	}
}

func TestIsPolicyViolation_true(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodePolicyViolation, "denied")
	if !errors.IsPolicyViolation(err) {
		t.Error("expected IsPolicyViolation=true")
	}
}

func TestIsNotFound_true_forKeyNotFound(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeKeyNotFound, "missing")
	if !errors.IsNotFound(err) {
		t.Error("CodeKeyNotFound should satisfy IsNotFound")
	}
}

func TestIsNotFound_true_forPolicyNotFound(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodePolicyNotFound, "missing")
	if !errors.IsNotFound(err) {
		t.Error("CodePolicyNotFound should satisfy IsNotFound")
	}
}

func TestGRPCCode_keyNotFound_mapsToNotFound(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeKeyNotFound, "x")
	if c := errors.GRPCCode(err); c != codes.NotFound {
		t.Errorf("GRPCCode: got %v want %v", c, codes.NotFound)
	}
}

func TestGRPCCode_policyViolation_mapsToPermissionDenied(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodePolicyViolation, "denied")
	if c := errors.GRPCCode(err); c != codes.PermissionDenied {
		t.Errorf("GRPCCode: got %v want %v", c, codes.PermissionDenied)
	}
}

func TestGRPCCode_invalidArgument_mapsToInvalidArgument(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeInvalidArgument, "bad param")
	if c := errors.GRPCCode(err); c != codes.InvalidArgument {
		t.Errorf("GRPCCode: got %v want %v", c, codes.InvalidArgument)
	}
}

func TestGRPCCode_notImplemented_mapsToUnimplemented(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeNotImplemented, "todo")
	if c := errors.GRPCCode(err); c != codes.Unimplemented {
		t.Errorf("GRPCCode: got %v want %v", c, codes.Unimplemented)
	}
}

func TestGRPCCode_nonCoreError_mapsToInternal(t *testing.T) {
	err := stderrors.New("raw error")
	if c := errors.GRPCCode(err); c != codes.Internal {
		t.Errorf("GRPCCode for raw error: got %v want %v", c, codes.Internal)
	}
}

func TestIsConflict(t *testing.T) {
	ctx := context.Background()
	if !errors.IsConflict(errors.New(ctx, testOp, errors.CodeConflict, "lost update")) {
		t.Error("expected IsConflict=true for CodeConflict")
	}
	if errors.IsConflict(errors.New(ctx, testOp, errors.CodeUnavailable, "down")) {
		t.Error("expected IsConflict=false for CodeUnavailable")
	}
	if errors.IsConflict(stderrors.New("plain error")) {
		t.Error("expected IsConflict=false for plain error")
	}
}

func TestIsUnavailable(t *testing.T) {
	ctx := context.Background()
	if !errors.IsUnavailable(errors.New(ctx, testOp, errors.CodeUnavailable, "down")) {
		t.Error("expected IsUnavailable=true for CodeUnavailable")
	}
	if errors.IsUnavailable(errors.New(ctx, testOp, errors.CodeConflict, "lost update")) {
		t.Error("expected IsUnavailable=false for CodeConflict")
	}
	if errors.IsUnavailable(stderrors.New("plain error")) {
		t.Error("expected IsUnavailable=false for plain error")
	}
}

func TestGRPCCode_conflict_mapsToAborted(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeConflict, "lost update")
	if c := errors.GRPCCode(err); c != codes.Aborted {
		t.Errorf("GRPCCode: got %v want %v", c, codes.Aborted)
	}
}

func TestIsStaleVersion(t *testing.T) {
	ctx := context.Background()
	if !errors.IsStaleVersion(errors.New(ctx, testOp, errors.CodeStaleVersion, "lost cas")) {
		t.Error("expected IsStaleVersion=true for CodeStaleVersion")
	}
	if errors.IsStaleVersion(errors.New(ctx, testOp, errors.CodeConflict, "deadlock")) {
		t.Error("expected IsStaleVersion=false for CodeConflict")
	}
	if errors.IsConflict(errors.New(ctx, testOp, errors.CodeStaleVersion, "lost cas")) {
		t.Error("expected IsConflict=false for CodeStaleVersion: codes are flat")
	}
	if errors.IsStaleVersion(stderrors.New("plain error")) {
		t.Error("expected IsStaleVersion=false for plain error")
	}
}

func TestGRPCCode_staleVersion_mapsToAborted(t *testing.T) {
	err := errors.New(context.Background(), testOp, errors.CodeStaleVersion, "lost cas")
	if c := errors.GRPCCode(err); c != codes.Aborted {
		t.Errorf("GRPCCode: got %v want %v", c, codes.Aborted)
	}
}

// TestCode_valuesArePinned guards the append-only rule: inserting or
// reordering a constant changes an integer value and fails this test.
func TestCode_valuesArePinned(t *testing.T) {
	tests := []struct {
		name string
		code errors.Code
		want int
	}{
		{"CodeInternal", errors.CodeInternal, 0},
		{"CodeInvalidArgument", errors.CodeInvalidArgument, 1},
		{"CodeNotFound", errors.CodeNotFound, 2},
		{"CodeKeyNotFound", errors.CodeKeyNotFound, 3},
		{"CodePolicyNotFound", errors.CodePolicyNotFound, 4},
		{"CodeTemplateNotFound", errors.CodeTemplateNotFound, 5},
		{"CodeProviderNotFound", errors.CodeProviderNotFound, 6},
		{"CodePolicyViolation", errors.CodePolicyViolation, 7},
		{"CodeAlreadyExists", errors.CodeAlreadyExists, 8},
		{"CodeNotImplemented", errors.CodeNotImplemented, 9},
		{"CodeUnauthenticated", errors.CodeUnauthenticated, 10},
		{"CodeUnavailable", errors.CodeUnavailable, 11},
		{"CodeDataLoss", errors.CodeDataLoss, 12},
		{"CodeFailedPrecondition", errors.CodeFailedPrecondition, 13},
		{"CodeConflict", errors.CodeConflict, 14},
		{"CodeStaleVersion", errors.CodeStaleVersion, 15},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if int(tt.code) != tt.want {
				t.Errorf("%s: got %d want %d", tt.name, int(tt.code), tt.want)
			}
		})
	}
}

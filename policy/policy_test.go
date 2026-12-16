package policy_test

import (
	"context"
	"testing"
	"time"

	core "github.com/agile-crypto/citius-core"
	"github.com/agile-crypto/citius-core/policy"
	storepb "github.com/agile-crypto/citius-core/store/v1"
	"github.com/agile-crypto/citius-core/timestamp/v1"
)

func TestPolicy_VetForWrite_Create_happyPath(t *testing.T) {
	p := policy.NewPolicy("pol_01HXYZ", "default-sig-policy", nil)
	if err := p.VetForWrite(context.Background(), core.OpCreate); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestPolicy_VetForWrite_Create_missingName(t *testing.T) {
	p := policy.NewPolicy("pol_01HXYZ", "", nil)
	err := p.VetForWrite(context.Background(), core.OpCreate)
	if err == nil {
		t.Fatal("expected error for missing Name")
	}
}

func TestPolicy_Clone_independent(t *testing.T) {
	p := policy.NewPolicy("pol_01HXYZ", "policy-1", nil,
		policy.WithLabels(map[string]string{"team": "security"}),
	)
	c := p.Clone()
	c.StoredPolicy().Labels["team"] = "platform"
	if p.StoredPolicy().Labels["team"] != "security" {
		t.Error("Clone() did not produce an independent copy")
	}
}

// The time getters return copies: changing what they return does not change
// the policy.
func TestPolicy_TimeGetters_ReturnCopies(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p := policy.New(&storepb.StoredPolicy{
		CreateTime: timestamp.New(created),
		UpdateTime: timestamp.New(created),
	})

	p.CreateTime().Timestamp.Seconds = 0
	p.UpdateTime().Timestamp.Seconds = 0

	if got := p.CreateTime().AsTime(); !got.Equal(created) {
		t.Errorf("CreateTime changed through its getter: %v, want %v", got, created)
	}
	if got := p.UpdateTime().AsTime(); !got.Equal(created) {
		t.Errorf("UpdateTime changed through its getter: %v, want %v", got, created)
	}
	if p.CreateTime() == p.StoredPolicy().GetCreateTime() {
		t.Error("CreateTime returned the stored message, not a copy")
	}
}

// TODO: AllowsOperation and AllowsTemplate tests deferred.
// StoredPolicy uses an opaque `rules_json` blob (not discrete AllowedOperations/
// AllowedAlgorithms fields). These behavioural methods will be implemented when
// the policy rules engine parses rules_json in the PolicyEngine.

// Compile-time assertion.
var _ core.VetForWriter = (*policy.Policy)(nil)

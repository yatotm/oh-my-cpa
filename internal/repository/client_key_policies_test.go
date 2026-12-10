package repository

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/domain"
	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
)

func openClientKeyPoliciesTestRepo(t *testing.T) *Repository {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := New(db)
	now := time.Now().UTC().Truncate(time.Second)
	if err := repo.UpsertInstance(ctx, domain.CPAInstance{
		ID:                      "default",
		Name:                    "Default",
		BaseURL:                 "http://127.0.0.1:8317",
		ManagementKeyCiphertext: []byte("test-ciphertext"),
		ManagementKeyNonce:      []byte("test-nonce"),
		CreatedAt:               now,
		UpdatedAt:               now,
	}); err != nil {
		t.Fatalf("seed default instance: %v", err)
	}
	return repo
}

func TestClientKeyPoliciesCRUDOptimisticLockingAndExclusives(t *testing.T) {
	ctx := context.Background()
	repo := openClientKeyPoliciesTestRepo(t)

	// Reject redacted fingerprint and control characters.
	if _, err := repo.SetClientKeyPolicy(ctx, "default", security.RedactedValue, ClientKeyPolicyInput{
		AllowModels: []string{"gpt-5"},
	}, 0, nil); !errors.Is(err, ErrClientKeyPolicyInvalid) {
		t.Fatalf("expected invalid error for redacted fingerprint, got %v", err)
	}
	if _, err := repo.SetClientKeyPolicy(ctx, "default", "fp-a", ClientKeyPolicyInput{
		AllowModels: []string{"bad\nmodel"},
	}, 0, nil); !errors.Is(err, ErrClientKeyPolicyInvalid) {
		t.Fatalf("expected invalid error for control char, got %v", err)
	}

	// Create policy with atomic exclusive auth_index binding.
	exclA := []string{"idx-k2", "idx-k1"}
	stored, err := repo.SetClientKeyPolicy(ctx, "default", "fp-a", ClientKeyPolicyInput{
		AllowModels:      []string{"gpt-6.2-*", "GPT-6.2-*", "qwen4-*"},
		DenyModels:       []string{"qwen4-secret"},
		AllowAuthIndexes: []string{"idx-k2", "idx-k2"},
	}, 0, &exclA)
	if err != nil {
		t.Fatalf("SetClientKeyPolicy create: %v", err)
	}
	if stored.Version != 1 {
		t.Fatalf("version=%d, want 1", stored.Version)
	}
	if !reflect.DeepEqual(stored.AllowModels, []string{"gpt-6.2-*", "qwen4-*"}) {
		t.Fatalf("unexpected AllowModels: %v", stored.AllowModels)
	}
	if !reflect.DeepEqual(stored.AllowAuthIndexes, []string{"idx-k2"}) {
		t.Fatalf("unexpected AllowAuthIndexes: %v", stored.AllowAuthIndexes)
	}

	// Stale version fails with conflict.
	if _, err := repo.SetClientKeyPolicy(ctx, "default", "fp-a", ClientKeyPolicyInput{
		AllowModels: []string{"claude-*"},
	}, 0, nil); !errors.Is(err, ErrClientKeyPolicyVersionConflict) {
		t.Fatalf("expected conflict for stale version, got %v", err)
	}

	// Second key shares exclusive idx-k2.
	exclB := []string{"idx-k2"}
	if _, err := repo.SetClientKeyPolicy(ctx, "default", "fp-b", ClientKeyPolicyInput{
		AllowAuthIndexes: []string{"idx-k2"},
	}, 0, &exclB); err != nil {
		t.Fatalf("SetClientKeyPolicy fp-b: %v", err)
	}
	exclusives, err := repo.ListACLExclusiveTargets(ctx, "default")
	if err != nil {
		t.Fatalf("ListACLExclusiveTargets: %v", err)
	}
	if len(exclusives) != 2 {
		t.Fatalf("expected 2 exclusive targets, got %+v", exclusives)
	}
	if exclusives[1].TargetID != "idx-k2" || !reflect.DeepEqual(exclusives[1].AllowedKeyFingerprints, []string{"fp-a", "fp-b"}) {
		t.Fatalf("expected idx-k2 shared by fp-a and fp-b, got %+v", exclusives[1])
	}

	// Clearing fp-a's policy + dropping exclusives leaves fp-b on idx-k2 and deletes idx-k1.
	emptyExcl := []string{}
	cleared, err := repo.SetClientKeyPolicy(ctx, "default", "fp-a", ClientKeyPolicyInput{}, 1, &emptyExcl)
	if err != nil {
		t.Fatalf("SetClientKeyPolicy clear: %v", err)
	}
	if cleared.Version != 0 {
		t.Fatalf("expected empty cleared policy, got %+v", cleared)
	}
	policies, err := repo.ListClientKeyPolicies(ctx, "default")
	if err != nil {
		t.Fatalf("ListClientKeyPolicies: %v", err)
	}
	if _, ok := policies["fp-a"]; ok {
		t.Fatalf("expected fp-a policy deleted")
	}
	exclusives, err = repo.ListACLExclusiveTargets(ctx, "default")
	if err != nil {
		t.Fatalf("ListACLExclusiveTargets after clear: %v", err)
	}
	if len(exclusives) != 1 || exclusives[0].TargetID != "idx-k2" || !reflect.DeepEqual(exclusives[0].AllowedKeyFingerprints, []string{"fp-b"}) {
		t.Fatalf("expected only idx-k2 owned by fp-b, got %+v", exclusives)
	}
}

func TestClientKeyPoliciesMigrationRemapAndDelete(t *testing.T) {
	ctx := context.Background()
	repo := openClientKeyPoliciesTestRepo(t)

	excl := []string{"idx-old"}
	if _, err := repo.SetClientKeyPolicy(ctx, "default", "fp-old", ClientKeyPolicyInput{
		AllowAuthIndexes: []string{"idx-old"},
		DenyAuthIndexes:  []string{"idx-other"},
	}, 0, &excl); err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	// Rotate client key fingerprint in place.
	if err := repo.MigrateClientKeyPolicyFingerprint(ctx, "default", "fp-old", "fp-new"); err != nil {
		t.Fatalf("MigrateClientKeyPolicyFingerprint: %v", err)
	}
	policies, err := repo.ListClientKeyPolicies(ctx, "default")
	if err != nil {
		t.Fatalf("ListClientKeyPolicies: %v", err)
	}
	if _, ok := policies["fp-new"]; !ok {
		t.Fatalf("expected fp-new policy after migration, got %+v", policies)
	}

	// Rotate upstream API key auth_index.
	if err := repo.RemapACLAuthIndex(ctx, "default", "idx-old", "idx-rotated"); err != nil {
		t.Fatalf("RemapACLAuthIndex: %v", err)
	}
	policies, _ = repo.ListClientKeyPolicies(ctx, "default")
	if !reflect.DeepEqual(policies["fp-new"].AllowAuthIndexes, []string{"idx-rotated"}) {
		t.Fatalf("expected remapped allow_auth_indexes=[idx-rotated], got %v", policies["fp-new"].AllowAuthIndexes)
	}
	exclusives, _ := repo.ListACLExclusiveTargets(ctx, "default")
	if len(exclusives) != 1 || exclusives[0].TargetID != "idx-rotated" || !reflect.DeepEqual(exclusives[0].AllowedKeyFingerprints, []string{"fp-new"}) {
		t.Fatalf("expected remapped exclusive target, got %+v", exclusives)
	}

	// Delete client key removes both policy and exclusive lock cleanly.
	if err := repo.DeleteClientKeyPolicy(ctx, "default", "fp-new"); err != nil {
		t.Fatalf("DeleteClientKeyPolicy: %v", err)
	}
	policies, _ = repo.ListClientKeyPolicies(ctx, "default")
	exclusives, _ = repo.ListACLExclusiveTargets(ctx, "default")
	if len(policies) != 0 || len(exclusives) != 0 {
		t.Fatalf("expected clean deletion, policies=%+v exclusives=%+v", policies, exclusives)
	}
}

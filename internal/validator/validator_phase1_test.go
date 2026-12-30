package validator_test

import (
	"context"
	"strings"
	"testing"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func u64(v uint64) *uint64 { return &v }
func u32(v uint32) *uint32 { return &v }

func TestPhase1ValidatorLayerEnforcementAndImmutability(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	val := validator.New(st, validator.Policy{BaseCurrency: "USD", MaxActiveKeysPerMember: 2})

	// Seed policies
	qpmPol := domain.RateLimitPolicy{Name: "ratelimit/qpm_only", QPM: u64(60), FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}
	concPol := domain.RateLimitPolicy{Name: "ratelimit/conc_only", Concurrency: u32(10), FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}
	tpmRawPol := domain.RateLimitPolicy{Name: "ratelimit/tpm_raw", TPM: u64(10000), Estimation: "ESTIMATION_CHARS_DIV_4", FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}
	tpmModelPol := domain.RateLimitPolicy{
		Name: "ratelimit/tpm_model", TPM: u64(10000), Estimation: "ESTIMATION_CHARS_DIV_4",
		FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS",
		ModelMatch: &domain.ModelMatch{Models: []string{"gpt-4o", "o3"}, BucketName: "frontier"},
	}
	usdQuota := domain.QuotaPolicy{Name: "quota/usd", Period: "PERIOD_DAILY", Timezone: "UTC", Unit: "UNIT_MICROS", Currency: "USD", HardLimit: 1000, MaxReservation: 100, FailureMode: "FAIL_CLOSED"}
	eurQuota := domain.QuotaPolicy{Name: "quota/eur", Period: "PERIOD_DAILY", Timezone: "UTC", Unit: "UNIT_MICROS", Currency: "EUR", HardLimit: 1000, MaxReservation: 100, FailureMode: "FAIL_CLOSED"}

	for _, r := range []domain.RateLimitPolicy{qpmPol, concPol, tpmRawPol, tpmModelPol} {
		if err := val.ValidateRateLimitPolicy(r); err != nil {
			t.Fatalf("ValidateRateLimitPolicy(%s): %v", r.Name, err)
		}
		_, _ = st.UpsertRateLimitPolicy(ctx, r, "test")
	}
	if err := val.ValidateQuotaPolicy(usdQuota); err != nil {
		t.Fatalf("ValidateQuotaPolicy(usd): %v", err)
	}
	if err := val.ValidateQuotaPolicy(eurQuota); err == nil || !strings.Contains(err.Error(), "base currency") {
		t.Fatalf("expected non-base currency EUR rejected, got %v", err)
	}
	_, _ = st.UpsertQuotaPolicy(ctx, usdQuota, "test")

	// Invalid ModelMatch combinations
	badMM1 := domain.RateLimitPolicy{
		Name: "ratelimit/bad_mm1", TPM: u64(100), Estimation: "ESTIMATION_CHARS_DIV_4", FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS",
		ModelMatch: &domain.ModelMatch{Models: []string{"gpt-4o"}, PerModel: true},
	}
	if err := val.ValidateRateLimitPolicy(badMM1); err == nil {
		t.Fatal("expected models + per_model=true rejected")
	}
	badMM2 := domain.RateLimitPolicy{
		Name: "ratelimit/bad_mm2", TPM: u64(100), Estimation: "ESTIMATION_CHARS_DIV_4", FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS",
		ModelMatch: &domain.ModelMatch{Models: []string{"gpt-4o", "claude-3-7"}}, // missing bucket_name
	}
	if err := val.ValidateRateLimitPolicy(badMM2); err == nil {
		t.Fatal("expected multi-model without bucket_name rejected")
	}

	// Team layer: allows conc + model_match TPM + USD quota; rejects QPM and raw TPM
	if err := val.ValidateTeamCtx(ctx, domain.Team{TeamID: "t1", DisplayName: "T1", Status: "ACTIVE", RateLimitPolicies: []string{"ratelimit/qpm_only"}}); err == nil {
		t.Fatal("team layer must reject QPM")
	}
	if err := val.ValidateTeamCtx(ctx, domain.Team{TeamID: "t1", DisplayName: "T1", Status: "ACTIVE", RateLimitPolicies: []string{"ratelimit/tpm_raw"}}); err == nil {
		t.Fatal("team layer must reject TPM without model_match")
	}
	team := domain.Team{
		TeamID: "t1", DisplayName: "T1", Status: "ACTIVE", Priority: "PRIORITY_P1_NORMAL",
		RateLimitPolicies: []string{"ratelimit/conc_only", "ratelimit/tpm_model"},
		QuotaPolicies:     []string{"quota/usd"},
	}
	if err := val.ValidateTeamCtx(ctx, team); err != nil {
		t.Fatalf("valid team rejected: %v", err)
	}
	_, _ = st.UpsertTeam(ctx, team, "test")

	// Member layer: allows ONLY concurrency + quota; rejects QPM/TPM/model_match; enforces user_id immutability
	if err := val.ValidateTeamMember(ctx, domain.TeamMember{TeamID: "t1", MemberID: "m1", UserID: "u1", Role: "ROLE_MEMBER", Status: "STATUS_ACTIVE", RateLimitPolicies: []string{"ratelimit/qpm_only"}}); err == nil {
		t.Fatal("member layer must reject QPM")
	}
	m1 := domain.TeamMember{TeamID: "t1", MemberID: "m1", UserID: "u1", Role: "ROLE_MEMBER", Status: "STATUS_ACTIVE", RateLimitPolicies: []string{"ratelimit/conc_only"}, QuotaPolicies: []string{"quota/usd"}}
	if err := val.ValidateTeamMember(ctx, m1); err != nil {
		t.Fatalf("valid member rejected: %v", err)
	}
	_, _ = st.UpsertTeamMember(ctx, m1, "test")
	// Mutating user_id once set MUST fail!
	m1Changed := m1
	m1Changed.UserID = "u2"
	if err := val.ValidateTeamMember(ctx, m1Changed); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("expected user_id immutability error, got %v", err)
	}

	// VirtualKey layer: priority_override cannot exceed team priority; rejects raw TPM; enforces max active keys per member
	_, _ = st.PutSecret(ctx, domain.SecretMeta{Name: "sds/hmac", Kind: domain.SecretKindGeneric, Purpose: domain.PurposeVKHMAC}, domain.SecretVersion{KeyID: "v1"}, "test")
	digest := make([]byte, 32)
	baseVK := domain.VirtualKey{
		KeyID: "vk_alpha001", TeamID: "t1", MemberID: "m1", Status: "STATUS_ACTIVE",
		VerifierAlgorithm: "ALGORITHM_HMAC_SHA256", VerifierVersion: 1, VerifierSecretName: "sds/hmac", VerifierDigest: digest,
		AllowedModels: []string{"*"}, AllowedRoutes: []string{"*"},
	}
	vkHighPrio := baseVK
	vkHighPrio.PriorityOverride = "PRIORITY_P0_CRITICAL"
	if err := val.ValidateVirtualKey(ctx, vkHighPrio); err == nil {
		t.Fatal("VK priority_override P0 must not exceed Team P1")
	}
	vkRawTPM := baseVK
	vkRawTPM.RateLimitPolicies = []string{"ratelimit/tpm_raw"}
	if err := val.ValidateVirtualKey(ctx, vkRawTPM); err == nil {
		t.Fatal("VK layer must reject TPM without model_match")
	}
	baseVK.RateLimitPolicies = []string{"ratelimit/qpm_only", "ratelimit/conc_only", "ratelimit/tpm_model"}
	baseVK.PriorityOverride = "PRIORITY_P2_BATCH"
	if err := val.ValidateVirtualKey(ctx, baseVK); err != nil {
		t.Fatalf("valid VK rejected: %v", err)
	}
	_, _ = st.UpsertVirtualKey(ctx, baseVK, "test")
	vk2 := baseVK
	vk2.KeyID = "vk_alpha002"
	_, _ = st.UpsertVirtualKey(ctx, vk2, "test")
	vk3 := baseVK
	vk3.KeyID = "vk_alpha003"
	if err := val.ValidateVirtualKey(ctx, vk3); err == nil || !strings.Contains(err.Error(), "active keys") {
		t.Fatalf("expected max active keys per member exceeded, got %v", err)
	}
}

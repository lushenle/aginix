package server_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
)

type fakeCPStore struct {
	fakeStore
	mu        sync.Mutex
	rev       int64
	tenants   map[string]store.TenantRecord
	mappings  []store.OrgTenantMapping
	mapRev    int64
	policies  map[string]store.TenantPolicyRecord
	profiles  map[string]store.PromptProfileRecord
	pricing   map[string]store.ModelPricingRecord
	obs       store.RuntimeObservabilitySettings
	dynModels map[string]store.DynamicModelProviderRecord
	dynOidc   map[string]store.DynamicOidcProviderRecord
	usage     *store.InMemoryUsageStore
	apiKeys   map[string]store.TenantAPIKeyRecord
	keySeq    int
	revisions []store.ControlPlaneRevision
	jobs      map[string]store.EmbeddingJobRecord
	chunks    []store.EmbeddingChunkItem
	updated   map[string]string
}

func newFakeCPStore() *fakeCPStore {
	return &fakeCPStore{
		tenants:  map[string]store.TenantRecord{},
		policies: map[string]store.TenantPolicyRecord{},
		pricing:  map[string]store.ModelPricingRecord{},
		obs: store.RuntimeObservabilitySettings{
			TraceSampleRatio:     1.0,
			SlowQueryThresholdMs: 1000,
			Revision:             1,
		},
		dynModels: map[string]store.DynamicModelProviderRecord{},
		dynOidc:   map[string]store.DynamicOidcProviderRecord{},
		usage:     store.NewInMemoryUsageStore(),
		apiKeys:   map[string]store.TenantAPIKeyRecord{},
		profiles: map[string]store.PromptProfileRecord{
			"default-grounded": {
				ProfileID:       "default-grounded",
				Name:            "Default Grounded",
				SystemPrompt:    "Cite sources strictly.",
				Temperature:     0.1,
				MaxContextChars: 12000,
				MinCitations:    1,
				Revision:        1,
				UpdatedAt:       time.Now(),
			},
		},
		jobs:    map[string]store.EmbeddingJobRecord{},
		updated: map[string]string{},
	}
}

func (f *fakeCPStore) GetControlPlaneSnapshot(_ context.Context, since int64) (*store.ControlPlaneSnapshot, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if since > 0 && since == f.rev {
		return nil, false, nil
	}
	tenants := make([]store.TenantRecord, 0, len(f.tenants))
	for _, t := range f.tenants {
		tenants = append(tenants, t)
	}
	policies := make([]store.TenantPolicyRecord, 0, len(f.policies))
	for _, p := range f.policies {
		policies = append(policies, p)
	}
	profiles := make([]store.PromptProfileRecord, 0, len(f.profiles))
	for _, p := range f.profiles {
		profiles = append(profiles, p)
	}
	apiKeys := make([]store.TenantAPIKeyRecord, 0, len(f.apiKeys))
	for _, k := range f.apiKeys {
		apiKeys = append(apiKeys, k)
	}
	pricing := make([]store.ModelPricingRecord, 0, len(f.pricing))
	for _, mp := range f.pricing {
		pricing = append(pricing, mp)
	}
	return &store.ControlPlaneSnapshot{
		Revision:       f.rev,
		Tenants:        tenants,
		OrgMappings:    append([]store.OrgTenantMapping(nil), f.mappings...),
		TenantPolicies: policies,
		PromptProfiles: profiles,
		APIKeys:        apiKeys,
		ModelPricing:   pricing,
	}, true, nil
}

func (f *fakeCPStore) ListTenants(context.Context) ([]store.TenantRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.TenantRecord, 0, len(f.tenants))
	for _, t := range f.tenants {
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeCPStore) UpsertTenant(_ context.Context, rec store.TenantRecord, expected *int64, actor store.ControlPlaneActor) (store.TenantRecord, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.tenants[rec.TenantID]
	if expected != nil {
		if (!ok && *expected != 0) || (ok && cur.Revision != *expected) {
			return store.TenantRecord{}, 0, store.ErrRevisionConflict
		}
	}
	rec.Revision = cur.Revision + 1
	if rec.Status == "" {
		rec.Status = "active"
	}
	rec.UpdatedAt = time.Now()
	f.tenants[rec.TenantID] = rec
	f.rev++
	raw, _ := json.Marshal(rec)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "tenant", TargetID: rec.TenantID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-1", CreatedAt: time.Now(),
	})
	return rec, f.rev, nil
}

func (f *fakeCPStore) ListOrgMappings(context.Context) ([]store.OrgTenantMapping, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.OrgTenantMapping(nil), f.mappings...), f.mapRev, nil
}

func (f *fakeCPStore) ReplaceOrgMappings(_ context.Context, mappings []store.OrgTenantMapping, expected *int64, actor store.ControlPlaneActor) ([]store.OrgTenantMapping, int64, error) {
	cleaned, err := store.ValidateAndCleanOrgMappings(mappings)
	if err != nil {
		return nil, 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if expected != nil && f.mapRev != *expected {
		return nil, 0, store.ErrRevisionConflict
	}
	f.mapRev++
	saved := make([]store.OrgTenantMapping, 0, len(cleaned))
	for _, m := range cleaned {
		m.Revision = f.mapRev
		m.UpdatedAt = time.Now()
		saved = append(saved, m)
	}
	f.mappings = saved
	f.rev++
	raw, _ := json.Marshal(saved)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "org_mapping", TargetID: "global", PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-2", CreatedAt: time.Now(),
	})
	return saved, f.rev, nil
}

func (f *fakeCPStore) GetTenantPolicy(_ context.Context, tid string) (*store.TenantPolicyRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.policies[tid]
	if !ok {
		return nil, nil
	}
	return &p, nil
}

func (f *fakeCPStore) UpsertTenantPolicy(_ context.Context, rec store.TenantPolicyRecord, expected *int64, actor store.ControlPlaneActor) (store.TenantPolicyRecord, int64, error) {
	validated, err := store.ValidateAndNormalizeTenantPolicy(rec)
	if err != nil {
		return store.TenantPolicyRecord{}, 0, err
	}
	rec = validated
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.policies[rec.TenantID]
	if expected != nil && ((!ok && *expected != 0) || (ok && cur.Revision != *expected)) {
		return store.TenantPolicyRecord{}, 0, store.ErrRevisionConflict
	}
	rec.Revision = cur.Revision + 1
	rec.UpdatedAt = time.Now()
	f.policies[rec.TenantID] = rec
	f.rev++
	raw, _ := json.Marshal(rec)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "tenant_policy", TargetID: rec.TenantID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-3", CreatedAt: time.Now(),
	})
	return rec, f.rev, nil
}

func (f *fakeCPStore) ListPromptProfiles(context.Context) ([]store.PromptProfileRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.PromptProfileRecord, 0, len(f.profiles))
	for _, p := range f.profiles {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeCPStore) UpsertPromptProfile(_ context.Context, rec store.PromptProfileRecord, expected *int64, actor store.ControlPlaneActor) (store.PromptProfileRecord, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.profiles[rec.ProfileID]
	if expected != nil && ((!ok && *expected != 0) || (ok && cur.Revision != *expected)) {
		return store.PromptProfileRecord{}, 0, store.ErrRevisionConflict
	}
	rec.Revision = cur.Revision + 1
	rec.UpdatedAt = time.Now()
	f.profiles[rec.ProfileID] = rec
	f.rev++
	return rec, f.rev, nil
}

func (f *fakeCPStore) DeletePromptProfile(_ context.Context, id string, _ store.ControlPlaneActor) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.profiles[id]; !ok {
		return 0, store.ErrControlPlaneNotFound
	}
	delete(f.profiles, id)
	f.rev++
	return f.rev, nil
}

func (f *fakeCPStore) ListModelPricing(context.Context) ([]store.ModelPricingRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.ModelPricingRecord, 0, len(f.pricing))
	for _, p := range f.pricing {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeCPStore) UpsertModelPricing(_ context.Context, rec store.ModelPricingRecord, actor store.ControlPlaneActor) (store.ModelPricingRecord, int64, error) {
	validated, err := store.ValidateModelPricing(rec)
	if err != nil {
		return store.ModelPricingRecord{}, 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	validated.UpdatedAt = time.Now().UTC()
	key := validated.ProviderID + "/" + validated.Model
	f.pricing[key] = validated
	f.rev++
	raw, _ := json.Marshal(validated)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "model_pricing", TargetID: key, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-mp", CreatedAt: time.Now(),
	})
	return validated, f.rev, nil
}

func (f *fakeCPStore) InsertTokenUsageBatch(ctx context.Context, records []store.TokenUsageRecord) (int, error) {
	return f.usage.InsertTokenUsageBatch(ctx, records)
}

func (f *fakeCPStore) QueryTokenUsageSummary(ctx context.Context, filter store.TokenUsageSummaryFilter) (store.TokenUsageSummary, error) {
	return f.usage.QueryTokenUsageSummary(ctx, filter)
}

func (f *fakeCPStore) ListAPIKeys(_ context.Context, tenantID string) ([]store.TenantAPIKeyRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.TenantAPIKeyRecord, 0, len(f.apiKeys))
	for _, k := range f.apiKeys {
		if tenantID == "" || k.TenantID == tenantID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeCPStore) GetAPIKey(_ context.Context, keyID string) (*store.TenantAPIKeyRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.apiKeys[keyID]
	if !ok {
		return nil, nil
	}
	return &k, nil
}

func (f *fakeCPStore) CreateAPIKey(_ context.Context, rec store.TenantAPIKeyRecord, actor store.ControlPlaneActor) (store.TenantAPIKeyRecord, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tenant, ok := f.tenants[rec.TenantID]
	if !ok {
		return store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneNotFound
	}
	if tenant.Status != "active" {
		return store.TenantAPIKeyRecord{}, 0, store.ErrInvalidControlPlaneInput
	}
	f.keySeq++
	if rec.KeyID == "" {
		rec.KeyID = "key-test-" + string(rune('a'+f.keySeq))
	}
	rec.Status = "active"
	rec.Revision = 1
	rec.CreatedAt = time.Now().UTC()
	if rec.CreatedByFP == "" {
		rec.CreatedByFP = actor.SubjectFP
	}
	f.apiKeys[rec.KeyID] = rec
	f.rev++
	raw, _ := json.Marshal(rec)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "api_key", TargetID: rec.KeyID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-ak", CreatedAt: time.Now(),
	})
	return rec, f.rev, nil
}

func (f *fakeCPStore) RotateAPIKey(_ context.Context, keyID, requiredTenantID string, newKey store.TenantAPIKeyRecord, expectedRevision *int64, actor store.ControlPlaneActor) (store.TenantAPIKeyRecord, store.TenantAPIKeyRecord, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.apiKeys[keyID]
	if !ok {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneNotFound
	}
	if requiredTenantID != "" && existing.TenantID != requiredTenantID {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneForbidden
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrRevisionConflict
	}
	if existing.Status != "active" {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrInvalidControlPlaneInput
	}
	tenant, ok := f.tenants[existing.TenantID]
	if !ok {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneNotFound
	}
	if tenant.Status != "active" {
		return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, store.ErrInvalidControlPlaneInput
	}
	now := time.Now().UTC()
	actorFP := actor.SubjectFP
	if actorFP == "" {
		actorFP = "unknown"
	}
	existing.Status = "revoked"
	existing.RevokedByFP = &actorFP
	existing.RevokedAt = &now
	existing.Revision++
	f.apiKeys[keyID] = existing

	f.keySeq++
	if newKey.KeyID == "" {
		newKey.KeyID = "key-rot-" + string(rune('a'+f.keySeq))
	}
	newKey.TenantID = existing.TenantID
	if strings.TrimSpace(newKey.Name) == "" {
		newKey.Name = existing.Name
	}
	if len(newKey.Permissions) == 0 {
		newKey.Permissions = append([]string(nil), existing.Permissions...)
	}
	if len(newKey.DataScopes) == 0 {
		newKey.DataScopes = append([]string(nil), existing.DataScopes...)
	}
	if newKey.ExpiresAt == nil {
		newKey.ExpiresAt = existing.ExpiresAt
	}
	newKey.Status = "active"
	newKey.Revision = 1
	newKey.CreatedAt = now
	newKey.CreatedByFP = actorFP
	f.apiKeys[newKey.KeyID] = newKey
	f.rev++
	raw, _ := json.Marshal(newKey)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "api_key", TargetID: newKey.KeyID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actorFP, AuditEventID: "audit-ak-rot", CreatedAt: now,
	})
	return existing, newKey, f.rev, nil
}

func (f *fakeCPStore) RevokeAPIKey(_ context.Context, keyID, requiredTenantID string, expectedRevision *int64, actor store.ControlPlaneActor) (store.TenantAPIKeyRecord, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.apiKeys[keyID]
	if !ok {
		return store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneNotFound
	}
	if requiredTenantID != "" && existing.TenantID != requiredTenantID {
		return store.TenantAPIKeyRecord{}, 0, store.ErrControlPlaneForbidden
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return store.TenantAPIKeyRecord{}, 0, store.ErrRevisionConflict
	}
	now := time.Now().UTC()
	actorFP := actor.SubjectFP
	if actorFP == "" {
		actorFP = "unknown"
	}
	existing.Status = "revoked"
	existing.RevokedByFP = &actorFP
	existing.RevokedAt = &now
	existing.Revision++
	f.apiKeys[keyID] = existing
	f.rev++
	raw, _ := json.Marshal(existing)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "api_key", TargetID: existing.KeyID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actorFP, AuditEventID: "audit-ak-rev", CreatedAt: now,
	})
	return existing, f.rev, nil
}

func (f *fakeCPStore) ListRevisions(context.Context, string, string, int) ([]store.ControlPlaneRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.ControlPlaneRevision(nil), f.revisions...), nil
}

func (f *fakeCPStore) GetRevision(_ context.Context, rev int64) (*store.ControlPlaneRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.revisions {
		if r.Revision == rev {
			copyRev := r
			return &copyRev, nil
		}
	}
	return nil, nil
}

func (f *fakeCPStore) GetObservabilitySettings(_ context.Context) (store.RuntimeObservabilitySettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.obs, nil
}

func (f *fakeCPStore) UpsertObservabilitySettings(_ context.Context, rec store.RuntimeObservabilitySettings, expectedRev *int64, actor store.ControlPlaneActor) (store.RuntimeObservabilitySettings, int64, error) {
	rec, err := store.ValidateObservabilitySettings(rec)
	if err != nil {
		return store.RuntimeObservabilitySettings{}, 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if expectedRev != nil && f.obs.Revision != *expectedRev {
		return store.RuntimeObservabilitySettings{}, 0, store.ErrRevisionConflict
	}
	rec.Revision = f.obs.Revision + 1
	rec.UpdatedAt = time.Now()
	f.obs = rec
	f.rev++
	raw, _ := json.Marshal(rec)
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "observability_settings", TargetID: "global", PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-obs", CreatedAt: time.Now(),
	})
	return rec, f.rev, nil
}

func (f *fakeCPStore) ListDynamicModelProviders(_ context.Context, includeSecrets bool) ([]store.DynamicModelProviderRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.DynamicModelProviderRecord, 0, len(f.dynModels))
	for _, r := range f.dynModels {
		if !includeSecrets {
			r = r.RedactedCopy()
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeCPStore) UpsertDynamicModelProvider(_ context.Context, rec store.DynamicModelProviderRecord, expectedRev *int64, actor store.ControlPlaneActor) (store.DynamicModelProviderRecord, int64, error) {
	rec, err := store.ValidateDynamicModelProvider(rec)
	if err != nil {
		return store.DynamicModelProviderRecord{}, 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	prev, exists := f.dynModels[rec.ProviderID]
	if expectedRev != nil && ((exists && prev.Revision != *expectedRev) || (!exists && *expectedRev != 0)) {
		return store.DynamicModelProviderRecord{}, 0, store.ErrRevisionConflict
	}
	if strings.TrimSpace(rec.APIKeyCiphertext) == "" {
		if !exists || prev.APIKeyCiphertext == "" {
			return store.DynamicModelProviderRecord{}, 0, store.ErrInvalidControlPlaneInput
		}
		rec.APIKeyCiphertext = prev.APIKeyCiphertext
	}
	rec.SecretConfigured = true
	rec.Revision = prev.Revision + 1
	rec.UpdatedAt = time.Now()
	f.dynModels[rec.ProviderID] = rec
	f.rev++
	raw, _ := json.Marshal(rec.RedactedCopy())
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "model_provider", TargetID: rec.ProviderID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-mp", CreatedAt: time.Now(),
	})
	return rec.RedactedCopy(), f.rev, nil
}

func (f *fakeCPStore) DeleteDynamicModelProvider(_ context.Context, pid string, _ store.ControlPlaneActor) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.dynModels[pid]; !ok {
		return 0, store.ErrControlPlaneNotFound
	}
	delete(f.dynModels, pid)
	f.rev++
	return f.rev, nil
}

func (f *fakeCPStore) ListDynamicOidcProviders(_ context.Context, includeSecrets bool) ([]store.DynamicOidcProviderRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.DynamicOidcProviderRecord, 0, len(f.dynOidc))
	for _, r := range f.dynOidc {
		if !includeSecrets {
			r = r.RedactedCopy()
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeCPStore) UpsertDynamicOidcProvider(_ context.Context, rec store.DynamicOidcProviderRecord, expectedRev *int64, actor store.ControlPlaneActor) (store.DynamicOidcProviderRecord, int64, error) {
	rec, err := store.ValidateDynamicOidcProvider(rec)
	if err != nil {
		return store.DynamicOidcProviderRecord{}, 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	prev, exists := f.dynOidc[rec.ProviderID]
	if expectedRev != nil && ((exists && prev.Revision != *expectedRev) || (!exists && *expectedRev != 0)) {
		return store.DynamicOidcProviderRecord{}, 0, store.ErrRevisionConflict
	}
	if strings.TrimSpace(rec.ClientSecretCiphertext) == "" {
		if !exists || prev.ClientSecretCiphertext == "" {
			return store.DynamicOidcProviderRecord{}, 0, store.ErrInvalidControlPlaneInput
		}
		rec.ClientSecretCiphertext = prev.ClientSecretCiphertext
	}
	rec.SecretConfigured = true
	rec.Revision = prev.Revision + 1
	rec.UpdatedAt = time.Now()
	f.dynOidc[rec.ProviderID] = rec
	f.rev++
	raw, _ := json.Marshal(rec.RedactedCopy())
	f.revisions = append(f.revisions, store.ControlPlaneRevision{
		Revision: f.rev, Kind: "oidc_provider", TargetID: rec.ProviderID, PayloadJSON: raw,
		ChangeSummary: actor.ChangeSummary, ActorSubjectFP: actor.SubjectFP, AuditEventID: "audit-oidc", CreatedAt: time.Now(),
	})
	return rec.RedactedCopy(), f.rev, nil
}

func (f *fakeCPStore) DeleteDynamicOidcProvider(_ context.Context, pid string, _ store.ControlPlaneActor) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.dynOidc[pid]; !ok {
		return 0, store.ErrControlPlaneNotFound
	}
	delete(f.dynOidc, pid)
	f.rev++
	return f.rev, nil
}

func (f *fakeCPStore) RollbackRevision(_ context.Context, rev int64, _ store.ControlPlaneActor) (store.ControlPlaneRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.revisions {
		if r.Revision == rev {
			f.rev++
			rolled := store.ControlPlaneRevision{
				Revision: f.rev, Kind: r.Kind, TargetID: r.TargetID, PayloadJSON: r.PayloadJSON,
				ChangeSummary: "rollback", ActorSubjectFP: "sub", AuditEventID: "audit-rb", CreatedAt: time.Now(),
			}
			f.revisions = append(f.revisions, rolled)
			return rolled, nil
		}
	}
	return store.ControlPlaneRevision{}, store.ErrControlPlaneNotFound
}

func (f *fakeCPStore) CreateEmbeddingJob(_ context.Context, job store.EmbeddingJobRecord) (store.EmbeddingJobRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if job.JobID == "" {
		job.JobID = "emb-test-1"
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 5
	}
	job.CreatedAt = time.Now()
	job.UpdatedAt = job.CreatedAt
	job.NextRunAt = job.CreatedAt
	f.jobs[job.JobID] = job
	return job, nil
}

func (f *fakeCPStore) GetEmbeddingJob(_ context.Context, id string) (*store.EmbeddingJobRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	if !ok {
		return nil, nil
	}
	return &j, nil
}

func (f *fakeCPStore) ListEmbeddingJobs(_ context.Context, tid string, _ int) ([]store.EmbeddingJobRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.EmbeddingJobRecord, 0)
	for _, j := range f.jobs {
		if tid == "" || j.TenantID == tid {
			out = append(out, j)
		}
	}
	return out, nil
}

func (f *fakeCPStore) CancelEmbeddingJob(_ context.Context, jobID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[jobID]
	if !ok || (j.Status != "queued" && j.Status != "running") {
		return nil
	}
	now := time.Now()
	j.Status = "cancelled"
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	j.UpdatedAt = now
	j.FinishedAt = &now
	f.jobs[jobID] = j
	return nil
}

func (f *fakeCPStore) RecoverInterruptedEmbeddingJobs(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var count int64
	code := "interrupted_by_restart"
	now := time.Now()
	for id, j := range f.jobs {
		if j.Status == "queued" || j.Status == "running" {
			j.Status = "failed"
			j.LastErrorCode = &code
			j.FinishedAt = &now
			j.UpdatedAt = now
			f.jobs[id] = j
			count++
		}
	}
	return count, nil
}

func (f *fakeCPStore) ClaimNextEmbeddingJob(_ context.Context, workerID string, leaseTTL time.Duration) (*store.EmbeddingJobRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for id, j := range f.jobs {
		if j.Status == "running" && (j.LeaseExpiresAt == nil || j.LeaseExpiresAt.Before(now)) && j.Attempt >= j.MaxAttempts {
			j.Status = "failed"
			j.LeaseOwner = nil
			j.LeaseExpiresAt = nil
			if j.LastErrorCode == nil || *j.LastErrorCode == "" {
				code := "lease_expired_max_attempts"
				j.LastErrorCode = &code
			}
			finished := now
			j.FinishedAt = &finished
			j.UpdatedAt = now
			f.jobs[id] = j
			continue
		}
		if j.Attempt >= j.MaxAttempts {
			continue
		}
		eligibleQueued := j.Status == "queued" && !j.NextRunAt.After(now)
		eligibleExpired := j.Status == "running" && (j.LeaseExpiresAt == nil || j.LeaseExpiresAt.Before(now))
		if eligibleQueued || eligibleExpired {
			j.Status = "running"
			owner := workerID
			exp := now.Add(leaseTTL)
			j.LeaseOwner = &owner
			j.LeaseExpiresAt = &exp
			j.Attempt++
			j.UpdatedAt = now
			f.jobs[id] = j
			cp := j
			return &cp, nil
		}
	}
	return nil, nil
}

func (f *fakeCPStore) RenewEmbeddingJobLease(_ context.Context, jobID, workerID string, attempt int, leaseTTL time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	j, ok := f.jobs[jobID]
	if !ok || j.Status != "running" || j.LeaseOwner == nil || *j.LeaseOwner != workerID || j.Attempt != attempt || j.LeaseExpiresAt == nil || !j.LeaseExpiresAt.After(now) {
		return false, nil
	}
	exp := now.Add(leaseTTL)
	j.LeaseExpiresAt = &exp
	f.jobs[jobID] = j
	return true, nil
}

func (f *fakeCPStore) CountChunksForEmbedding(context.Context, string, string, string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.chunks), nil
}

func (f *fakeCPStore) ListChunksForEmbeddingBatch(_ context.Context, _, _, _, cursorChunkID string, batchSize int) ([]store.EmbeddingChunkItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]store.EmbeddingChunkItem, 0, batchSize)
	for _, ch := range f.chunks {
		if ch.ChunkID > cursorChunkID {
			out = append(out, ch)
			if len(out) >= batchSize {
				break
			}
		}
	}
	return out, nil
}

func (f *fakeCPStore) CommitEmbeddingBatchAndAdvance(_ context.Context, jobID, workerID string, attempt int, updates []store.ChunkEmbeddingUpdate, processedDelta, failedDelta int, nextCursor string, lastErrCode *string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	j, ok := f.jobs[jobID]
	if !ok || j.Status != "running" || j.LeaseOwner == nil || *j.LeaseOwner != workerID || j.Attempt != attempt || j.LeaseExpiresAt == nil || !j.LeaseExpiresAt.After(now) {
		return store.ErrJobLeaseLost
	}
	for _, u := range updates {
		f.updated[u.DocumentID] = u.VectorLiteral
	}
	j.ProcessedDocs += processedDelta
	j.FailedDocs += failedDelta
	j.CursorChunkID = nextCursor
	if lastErrCode != nil {
		j.LastErrorCode = lastErrCode
	}
	j.UpdatedAt = now
	f.jobs[jobID] = j
	return nil
}

func (f *fakeCPStore) CompleteEmbeddingJob(_ context.Context, jobID, workerID string, attempt int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	j, ok := f.jobs[jobID]
	if !ok || j.Status != "running" || j.LeaseOwner == nil || *j.LeaseOwner != workerID || j.Attempt != attempt || j.LeaseExpiresAt == nil || !j.LeaseExpiresAt.After(now) {
		return false, nil
	}
	j.Status = "completed"
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	j.UpdatedAt = now
	j.FinishedAt = &now
	f.jobs[jobID] = j
	return true, nil
}

func (f *fakeCPStore) RescheduleOrFailEmbeddingJob(_ context.Context, jobID, workerID string, attempt int, lastErrCode string, backoff time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	j, ok := f.jobs[jobID]
	if !ok || j.Status != "running" || j.LeaseOwner == nil || *j.LeaseOwner != workerID || j.Attempt != attempt || j.LeaseExpiresAt == nil || !j.LeaseExpiresAt.After(now) {
		return false, nil
	}
	code := lastErrCode
	j.LastErrorCode = &code
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	if j.Attempt >= j.MaxAttempts {
		j.Status = "failed"
		j.FinishedAt = &now
	} else {
		j.Status = "queued"
		j.NextRunAt = now.Add(backoff)
	}
	j.UpdatedAt = now
	f.jobs[jobID] = j
	return true, nil
}

func TestControlPlaneEndpointsAuthCASRollbackAndEmbeddingJobs(t *testing.T) {
	st := newFakeCPStore()
	st.chunks = []store.EmbeddingChunkItem{
		{ChunkID: "doc-1#0", DocumentID: "doc-1", ChunkIndex: 0, Title: "A", Content: "Body A"},
		{ChunkID: "doc-2#0", DocumentID: "doc-2", ChunkIndex: 0, Title: "B", Content: "Body B"},
	}
	emb := &fakeEmbedder{enabled: true, vec: "[0.1,0.2,0.3]"}
	cfg := config.Config{
		SearchAPIKey:   "search-secret",
		BackendName:    "pgvector-test",
		IndexVersion:   "v1",
		MaxConcurrency: 8,
		MaxBodyBytes:   1024 * 1024,
		Vector:         config.VectorConfig{EmbeddingDims: 3},
		Embedding:      config.EmbeddingConfig{Endpoint: "https://api.example.com/v1/embeddings", APIKey: "emb-key", Model: "text-embedding-3-small", Timeout: 5 * time.Second},
		ControlPlane:   config.ControlPlaneConfig{APIKey: "cp-secret"},
	}
	rc := server.NewRouterController(cfg, st, nil, emb, nil)
	defer rc.Close()

	// 1. Search key must be rejected on control-plane endpoints.
	req := httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/tenants", nil)
	req.Header.Set("Authorization", "Bearer search-secret")
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong key, got %d", rec.Code)
	}

	// 2. Create tenant, verify CAS conflict, and verify incremental snapshot 304.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/tenants", bytes.NewBufferString(`{"tenant_id":"tenant-a","display_name":"Tenant A","status":"active","expected_revision":0}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create tenant failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, "/internal/v1/control-plane/tenants/tenant-a", bytes.NewBufferString(`{"display_name":"Stale","status":"active","expected_revision":99}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 CAS conflict, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/snapshot?since_revision=1", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 when unchanged, got %d", rec.Code)
	}

	// 3. Rollback requires explicit confirm=true.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/revisions/1/rollback", bytes.NewBufferString(`{"confirm":false}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without confirm=true, got %d", rec.Code)
	}

	// 4. Embedding probe + async backfill job processes both docs.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/embedding/probe", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"dims":3`)) {
		t.Fatalf("unexpected embedding probe response: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/internal/v1/embedding/jobs", bytes.NewBufferString(`{"tenant_id":"tenant-a","mode":"missing_only"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create embedding job failed: %d %s", rec.Code, rec.Body.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st.mu.Lock()
		done := len(st.updated) == 2
		st.mu.Unlock()
		if done {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st.mu.Lock()
	updatedCount := len(st.updated)
	st.mu.Unlock()
	if updatedCount != 2 {
		t.Fatalf("expected 2 embedded documents, got %d", updatedCount)
	}

	// 5. GET /revisions/:revision returns 200 for existing revision and 404 for unknown revision.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/revisions/1", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"tenant-a"`)) {
		t.Fatalf("expected 200 on GET revision 1, got %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/revisions/999", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown revision, got %d", rec.Code)
	}

	// 6. Blocker #2: cross-tenant embedding job cancel returns 404; matching tenant succeeds.
	st.mu.Lock()
	st.jobs["emb-cross-1"] = store.EmbeddingJobRecord{
		JobID:    "emb-cross-1",
		TenantID: "tenant-other",
		Mode:     "missing_only",
		Status:   "queued",
	}
	st.mu.Unlock()
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/embedding/jobs/emb-cross-1/cancel?tenant_id=tenant-a", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant job cancel, got %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/embedding/jobs/emb-cross-1/cancel?tenant_id=tenant-other", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-tenant job cancel, got %d %s", rec.Code, rec.Body.String())
	}

	// 7. Minor #8: whitespace-only permissions/scopes and non-positive policy ints return 400.
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/org-mappings", bytes.NewBufferString(`{"items":[{"organization":"org-ws","tenant_id":"tenant-a","permissions":["   "],"data_scopes":["docs"],"enabled":true}]}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for whitespace-only permissions, got %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", bytes.NewBufferString(`{"quota_max_requests":0,"max_sensitivity":"internal"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-positive quota_max_requests, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. OIDC provider column support: omitted provider defaults to "github", and same org name
	// across distinct providers ("github" vs "okta") is allowed and carried in snapshot.
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/org-mappings", bytes.NewBufferString(`{"items":[
		{"organization":"eng","tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"],"enabled":true},
		{"provider":"okta","organization":"eng","tenant_id":"tenant-a","permissions":["search:read","ops:read"],"data_scopes":["internal"],"enabled":true}
	]}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for multi-provider org mappings, got %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"provider":"github"`)) || !bytes.Contains(rec.Body.Bytes(), []byte(`"provider":"okta"`)) {
		t.Fatalf("expected github default and okta provider in response, got %s", rec.Body.String())
	}

	// 9. Tenant policy chat_fallback_models: valid <=4 items persist in policy, snapshot, and rollback;
	// >4 items, empty provider_id/model, and duplicate (provider_id, model) are rejected with 400.
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_provider_id":"primary",
			"chat_model":"gpt-a",
			"chat_fallback_models":[
				{"provider_id":"secondary","model":"gpt-b"},
				{"provider_id":"tertiary","model":"gpt-c"}
			]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving valid chat_fallback_models, got %d %s", rec.Code, rec.Body.String())
	}
	var policyResp struct {
		Policy         store.TenantPolicyRecord `json:"policy"`
		GlobalRevision int64                    `json:"global_revision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &policyResp); err != nil {
		t.Fatalf("decode policy response: %v", err)
	}
	if len(policyResp.Policy.ChatFallbackModels) != 2 ||
		policyResp.Policy.ChatFallbackModels[0].ProviderID != "secondary" ||
		policyResp.Policy.ChatFallbackModels[0].Model != "gpt-b" ||
		policyResp.Policy.ChatFallbackModels[1].ProviderID != "tertiary" ||
		policyResp.Policy.ChatFallbackModels[1].Model != "gpt-c" {
		t.Fatalf("unexpected saved chat_fallback_models: %+v", policyResp.Policy.ChatFallbackModels)
	}

	// Snapshot carries chat_fallback_models.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/snapshot", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	var snapWithFallback store.ControlPlaneSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snapWithFallback); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snapWithFallback.TenantPolicies) != 1 || len(snapWithFallback.TenantPolicies[0].ChatFallbackModels) != 2 {
		t.Fatalf("expected chat_fallback_models in snapshot, got %+v", snapWithFallback.TenantPolicies)
	}

	// Revision payload includes chat_fallback_models for rollback.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/revisions/"+strconvItoa(policyResp.GlobalRevision)+"/rollback", bytes.NewBufferString(`{"confirm":true}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"chat_fallback_models"`)) {
		t.Fatalf("expected rollback revision to carry chat_fallback_models, got %d %s", rec.Code, rec.Body.String())
	}

	// Reject > 4 fallback models.
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_fallback_models":[
				{"provider_id":"p1","model":"m1"},
				{"provider_id":"p2","model":"m2"},
				{"provider_id":"p3","model":"m3"},
				{"provider_id":"p4","model":"m4"},
				{"provider_id":"p5","model":"m5"}
			]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >4 fallback models, got %d %s", rec.Code, rec.Body.String())
	}

	// Reject empty provider_id or model.
	for _, badBody := range []string{
		`{"max_sensitivity":"internal","chat_fallback_models":[{"provider_id":"  ","model":"gpt-b"}]}`,
		`{"max_sensitivity":"internal","chat_fallback_models":[{"provider_id":"secondary","model":""}]}`,
	} {
		req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", bytes.NewBufferString(badBody))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for empty fallback field (%s), got %d %s", badBody, rec.Code, rec.Body.String())
		}
	}

	// Reject duplicate (provider_id, model).
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_fallback_models":[
				{"provider_id":"secondary","model":"gpt-b"},
				{"provider_id":" secondary ","model":"gpt-b "}
			]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate fallback target, got %d %s", rec.Code, rec.Body.String())
	}
}

func strconvItoa(v int64) string {
	b, _ := json.Marshal(v)
	return strings.TrimSpace(string(b))
}

func TestControlPlaneAPIKeysCrossLanguageHMACAndLifecycle(t *testing.T) {
	// Cross-language test vector shared byte-for-byte with Rust src/api_key_auth.rs tests.
	hmacKey, err := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	if err != nil {
		t.Fatal(err)
	}
	const (
		vectorPlaintext = "agx_1234abcd_00112233445566778899aabbccddeeff"
		vectorExpected  = "7fa24918bf5726e1681beb464d73e566b6fef6d0b82527e4c2e021c1c2777d88"
	)
	gotHash, err := store.ComputeAPIKeyHMAC(hmacKey, vectorPlaintext)
	if err != nil {
		t.Fatalf("ComputeAPIKeyHMAC failed: %v", err)
	}
	if gotHash != vectorExpected {
		t.Fatalf("cross-language HMAC mismatch: got %s want %s", gotHash, vectorExpected)
	}

	st := newFakeCPStore()
	st.tenants["tenant-a"] = store.TenantRecord{TenantID: "tenant-a", DisplayName: "A", Status: "active", Revision: 1}
	st.tenants["tenant-b"] = store.TenantRecord{TenantID: "tenant-b", DisplayName: "B", Status: "active", Revision: 1}

	cfg := config.Config{
		SearchAPIKey:   "search-secret",
		BackendName:    "pgvector-test",
		IndexVersion:   "v1",
		MaxConcurrency: 8,
		MaxBodyBytes:   1024 * 1024,
		Vector:         config.VectorConfig{EmbeddingDims: 3},
		ControlPlane: config.ControlPlaneConfig{
			APIKey:        "cp-secret",
			APIKeyHMACKey: hmacKey,
		},
	}
	rc := server.NewRouterController(cfg, st, nil, nil, nil)
	defer rc.Close()

	// 1. Create API key returns plaintext ONCE, stores prefix + HMAC hash only, and records revision/audit.
	futureExp := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	createBody := `{"tenant_id":"tenant-a","name":"ci-ingest","permissions":["search:read","documents:write"],"data_scopes":["docs","kb"],"expires_at":"` + futureExp + `"}`
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys", bytes.NewBufferString(createBody))
	req.Header.Set("Authorization", "Bearer cp-secret")
	req.Header.Set("X-Actor-Subject-Fp", "sub-admin-1")
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		APIKey         store.TenantAPIKeyRecord `json:"api_key"`
		PlaintextKey   string                   `json:"plaintext_key"`
		GlobalRevision int64                    `json:"global_revision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !strings.HasPrefix(createResp.PlaintextKey, "agx_") || len(createResp.PlaintextKey) != 45 {
		t.Fatalf("unexpected plaintext key format: %q", createResp.PlaintextKey)
	}
	if createResp.APIKey.KeyPrefix != createResp.PlaintextKey[:12] {
		t.Fatalf("prefix mismatch: %q vs %q", createResp.APIKey.KeyPrefix, createResp.PlaintextKey[:12])
	}
	expectedCreatedHash, _ := store.ComputeAPIKeyHMAC(hmacKey, createResp.PlaintextKey)
	if createResp.APIKey.KeyHash != expectedCreatedHash {
		t.Fatalf("stored key_hash mismatch: got %s want %s", createResp.APIKey.KeyHash, expectedCreatedHash)
	}
	if createResp.APIKey.Status != "active" || createResp.APIKey.Revision != 1 {
		t.Fatalf("unexpected created api_key state: %+v", createResp.APIKey)
	}

	// 2. List & Snapshot NEVER return plaintext key, only prefix + hash.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/api-keys?tenant_id=tenant-a", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list api keys failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(createResp.PlaintextKey)) {
		t.Fatalf("list response leaked plaintext key!")
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(createResp.APIKey.KeyPrefix)) || !bytes.Contains(rec.Body.Bytes(), []byte(createResp.APIKey.KeyHash)) {
		t.Fatalf("list response missing prefix/hash: %s", rec.Body.String())
	}

	// Cross-tenant list isolation: tenant-b sees 0 keys.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/api-keys?tenant_id=tenant-b", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || bytes.Contains(rec.Body.Bytes(), []byte(createResp.APIKey.KeyID)) {
		t.Fatalf("tenant-b list should not expose tenant-a keys: %d %s", rec.Code, rec.Body.String())
	}

	// Snapshot includes api_keys with prefix + hash and NO plaintext.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/snapshot", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(createResp.PlaintextKey)) {
		t.Fatalf("snapshot leaked plaintext key!")
	}
	var snap store.ControlPlaneSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(snap.APIKeys) != 1 || snap.APIKeys[0].KeyHash != expectedCreatedHash {
		t.Fatalf("unexpected snapshot api_keys: %+v", snap.APIKeys)
	}

	// 3. Cross-tenant rotate & revoke MUST be rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+createResp.APIKey.KeyID+"/rotate", bytes.NewBufferString(`{"tenant_id":"tenant-b"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant rotate, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+createResp.APIKey.KeyID+"/revoke?tenant_id=tenant-b", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant revoke, got %d %s", rec.Code, rec.Body.String())
	}

	// Unknown key returns 404.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/key-does-not-exist/revoke", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown key revoke, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Stale expected_revision returns 409 CAS conflict.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+createResp.APIKey.KeyID+"/rotate", bytes.NewBufferString(`{"tenant_id":"tenant-a","expected_revision":99}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 CAS conflict on rotate, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Rotate revokes old key and returns one new plaintext key.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+createResp.APIKey.KeyID+"/rotate", bytes.NewBufferString(`{"tenant_id":"tenant-a","expected_revision":1}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	req.Header.Set("X-Actor-Subject-Fp", "sub-admin-1")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate failed: %d %s", rec.Code, rec.Body.String())
	}
	var rotateResp struct {
		RevokedKey     store.TenantAPIKeyRecord `json:"revoked_key"`
		APIKey         store.TenantAPIKeyRecord `json:"api_key"`
		PlaintextKey   string                   `json:"plaintext_key"`
		GlobalRevision int64                    `json:"global_revision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rotateResp); err != nil {
		t.Fatalf("decode rotate response: %v", err)
	}
	if rotateResp.RevokedKey.Status != "revoked" || rotateResp.APIKey.Status != "active" {
		t.Fatalf("unexpected rotate statuses: old=%s new=%s", rotateResp.RevokedKey.Status, rotateResp.APIKey.Status)
	}
	if rotateResp.PlaintextKey == createResp.PlaintextKey || rotateResp.APIKey.KeyID == createResp.APIKey.KeyID {
		t.Fatalf("rotate must mint a distinct key id and plaintext")
	}

	// Rotating an already-revoked key fails with 400.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+createResp.APIKey.KeyID+"/rotate", bytes.NewBufferString(`{"tenant_id":"tenant-a"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rotating already revoked key, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Revoke new key succeeds with matching tenant & expected_revision.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+rotateResp.APIKey.KeyID+"/revoke", bytes.NewBufferString(`{"tenant_id":"tenant-a","expected_revision":1}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	req.Header.Set("X-Actor-Subject-Fp", "sub-admin-1")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"status":"revoked"`)) {
		t.Fatalf("expected revoked status in response: %s", rec.Body.String())
	}

	// 7. Reject past expires_at and empty permissions/scopes.
	pastExp := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys", bytes.NewBufferString(`{"tenant_id":"tenant-a","name":"expired","permissions":["search:read"],"data_scopes":["docs"],"expires_at":"`+pastExp+`"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for past expires_at, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. Without api_key_hmac_key_ref configured, create/rotate fail closed with 503.
	cfgNoHMAC := cfg
	cfgNoHMAC.ControlPlane.APIKeyHMACKey = nil
	rcNoHMAC := server.NewRouterController(cfgNoHMAC, st, nil, nil, nil)
	defer rcNoHMAC.Close()
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys", bytes.NewBufferString(createBody))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rcNoHMAC.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when api_key_hmac_key_ref is not configured, got %d %s", rec.Code, rec.Body.String())
	}

	// 9. Rotating an active API key belonging to a suspended tenant must be rejected with 400
	// and must leave the existing key untouched without minting a replacement.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys", bytes.NewBufferString(`{"tenant_id":"tenant-b","name":"susp-key","permissions":["search:read"],"data_scopes":["docs"]}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create tenant-b api key failed: %d %s", rec.Code, rec.Body.String())
	}
	var suspKeyResp struct {
		APIKey store.TenantAPIKeyRecord `json:"api_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &suspKeyResp); err != nil {
		t.Fatalf("decode tenant-b create response: %v", err)
	}
	st.mu.Lock()
	tb := st.tenants["tenant-b"]
	tb.Status = "suspended"
	st.tenants["tenant-b"] = tb
	keyCountBefore := len(st.apiKeys)
	st.mu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/api-keys/"+suspKeyResp.APIKey.KeyID+"/rotate", bytes.NewBufferString(`{"tenant_id":"tenant-b"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rotating API key for suspended tenant, got %d %s", rec.Code, rec.Body.String())
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.apiKeys) != keyCountBefore {
		t.Fatalf("suspended tenant rotation must not create replacement key: before=%d after=%d", keyCountBefore, len(st.apiKeys))
	}
	if st.apiKeys[suspKeyResp.APIKey.KeyID].Status != "active" {
		t.Fatalf("suspended tenant rotation must not revoke existing key: status=%s", st.apiKeys[suspKeyResp.APIKey.KeyID].Status)
	}
}

func TestControlPlaneUpsertTenantPolicyAllowedChatModelsValidation(t *testing.T) {
	st := newFakeCPStore()
	cfg := config.Config{
		SearchAPIKey:   "search-secret",
		BackendName:    "pgvector-test",
		IndexVersion:   "v1",
		MaxConcurrency: 8,
		MaxBodyBytes:   1024 * 1024,
		Vector:         config.VectorConfig{EmbeddingDims: 3},
		ControlPlane: config.ControlPlaneConfig{
			APIKey: "cp-secret",
			AllowedChatModels: map[string][]string{
				"primary":   {"gpt-a", "gpt-a-mini"},
				"secondary": {"gpt-b"},
			},
		},
	}
	rc := server.NewRouterController(cfg, st, nil, nil, nil)
	defer rc.Close()

	// Seed tenant.
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/tenants", bytes.NewBufferString(`{"tenant_id":"tenant-a","display_name":"Tenant A","status":"active"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("seed tenant failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Unregistered fallback provider_id -> 400 invalid_fallback_model (not persisted).
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_provider_id":"primary",
			"chat_model":"gpt-a",
			"chat_fallback_models":[{"provider_id":"rogue","model":"gpt-x"}]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte(`"invalid_fallback_model"`)) {
		t.Fatalf("expected 400 invalid_fallback_model for unregistered provider, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Unallowlisted fallback model -> 400 invalid_fallback_model (not persisted).
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_provider_id":"primary",
			"chat_model":"gpt-a",
			"chat_fallback_models":[
				{"provider_id":"secondary","model":"gpt-b"},
				{"provider_id":"secondary","model":"gpt-unlisted"}
			]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte(`"invalid_fallback_model"`)) {
		t.Fatalf("expected 400 invalid_fallback_model for unallowlisted model, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Unregistered primary provider or unallowlisted primary model -> 400 invalid_chat_model (not persisted).
	for _, badBody := range []string{
		`{"max_sensitivity":"internal","chat_provider_id":"rogue","chat_model":"gpt-a"}`,
		`{"max_sensitivity":"internal","chat_provider_id":"primary","chat_model":"gpt-unlisted"}`,
	} {
		req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", bytes.NewBufferString(badBody))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte(`"invalid_chat_model"`)) {
			t.Fatalf("expected 400 invalid_chat_model for %s, got %d %s", badBody, rec.Code, rec.Body.String())
		}
	}

	st.mu.Lock()
	_, existed := st.policies["tenant-a"]
	st.mu.Unlock()
	if existed {
		t.Fatal("rejected tenant policy writes must not persist to store")
	}

	// 4. Allowlisted primary + fallback models succeed and persist.
	req = httptest.NewRequest(
		http.MethodPut,
		"/internal/v1/control-plane/policies/tenant-a",
		bytes.NewBufferString(`{
			"max_sensitivity":"internal",
			"chat_provider_id":"primary",
			"chat_model":"gpt-a-mini",
			"chat_fallback_models":[{"provider_id":"secondary","model":"gpt-b"}]
		}`),
	)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving allowlisted models, got %d %s", rec.Code, rec.Body.String())
	}
	st.mu.Lock()
	savedPolicy, ok := st.policies["tenant-a"]
	st.mu.Unlock()
	if !ok || len(savedPolicy.ChatFallbackModels) != 1 || savedPolicy.ChatFallbackModels[0].ProviderID != "secondary" {
		t.Fatalf("expected persisted policy with secondary/gpt-b, got ok=%v policy=%+v", ok, savedPolicy)
	}

	// 5. Rolling back a tenant_policy revision referencing removed/stale primary or fallback models -> 400.
	stalePrimaryRev := int64(9001)
	staleFallbackRev := int64(9002)
	validRev := int64(9003)
	st.mu.Lock()
	st.revisions = append(st.revisions,
		store.ControlPlaneRevision{
			Revision:    stalePrimaryRev,
			Kind:        "tenant_policy",
			TargetID:    "tenant-a",
			PayloadJSON: []byte(`{"tenant_id":"tenant-a","max_sensitivity":"internal","chat_provider_id":"primary","chat_model":"gpt-removed"}`),
		},
		store.ControlPlaneRevision{
			Revision:    staleFallbackRev,
			Kind:        "tenant_policy",
			TargetID:    "tenant-a",
			PayloadJSON: []byte(`{"tenant_id":"tenant-a","max_sensitivity":"internal","chat_provider_id":"primary","chat_model":"gpt-a","chat_fallback_models":[{"provider_id":"legacy","model":"gpt-old"}]}`),
		},
		store.ControlPlaneRevision{
			Revision:    validRev,
			Kind:        "tenant_policy",
			TargetID:    "tenant-a",
			PayloadJSON: []byte(`{"tenant_id":"tenant-a","max_sensitivity":"internal","chat_provider_id":"primary","chat_model":"gpt-a","chat_fallback_models":[{"provider_id":"secondary","model":"gpt-b"}]}`),
		},
	)
	revCountBefore := len(st.revisions)
	st.mu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/revisions/9001/rollback", bytes.NewBufferString(`{"confirm":true}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte(`"invalid_chat_model"`)) {
		t.Fatalf("expected 400 invalid_chat_model rolling back stale primary model, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/revisions/9002/rollback", bytes.NewBufferString(`{"confirm":true}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte(`"invalid_fallback_model"`)) {
		t.Fatalf("expected 400 invalid_fallback_model rolling back stale fallback model, got %d %s", rec.Code, rec.Body.String())
	}

	st.mu.Lock()
	revCountAfterRejects := len(st.revisions)
	st.mu.Unlock()
	if revCountAfterRejects != revCountBefore {
		t.Fatalf("rejected rollbacks must not create new revisions: before=%d after=%d", revCountBefore, revCountAfterRejects)
	}

	// Rolling back a valid allowlisted tenant_policy revision succeeds.
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/control-plane/revisions/9003/rollback", bytes.NewBufferString(`{"confirm":true}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 rolling back valid allowlisted tenant_policy revision, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestUsageBatchSummaryAndModelPricingHandlers(t *testing.T) {
	st := newFakeCPStore()
	cfg := config.Config{
		SearchAPIKey:   "search-secret",
		MaxBodyBytes:   1 << 20,
		MaxConcurrency: 4,
		IndexVersion:   "v1",
		ControlPlane: config.ControlPlaneConfig{
			APIKey: "cp-secret",
		},
	}
	rc := server.NewRouterController(cfg, st, nil, nil, nil)

	// 1. Unauthorized usage batch rejected with 401.
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/usage/batch", bytes.NewBufferString(`{"records":[]}`))
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}

	// 2. PUT and GET model pricing + snapshot inclusion + tenant policy budget columns.
	pricingBody := `{"provider_id":"openai","model":"gpt-4o","input_cost_per_million_micros":2500000,"output_cost_per_million_micros":10000000,"change_summary":"set pricing"}`
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/model-pricing", bytes.NewBufferString(pricingBody))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 upserting model pricing, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/model-pricing", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"gpt-4o"`) {
		t.Fatalf("expected model pricing list containing gpt-4o, got %d %s", rec.Code, rec.Body.String())
	}

	policyBody := `{"daily_token_limit":10000,"monthly_token_limit":200000,"daily_cost_limit_micros":500000,"monthly_cost_limit_micros":5000000,"budget_warn_percent":75,"budget_exceeded_action":"reject_429","max_sensitivity":"internal"}`
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", bytes.NewBufferString(policyBody))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 upserting tenant policy with budget, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/snapshot", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 snapshot, got %d %s", rec.Code, rec.Body.String())
	}
	var snap store.ControlPlaneSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(snap.ModelPricing) != 1 || snap.ModelPricing[0].InputCostPerMillionMicros != 2500000 {
		t.Fatalf("expected model_pricing in snapshot, got %+v", snap.ModelPricing)
	}
	if len(snap.TenantPolicies) != 1 || snap.TenantPolicies[0].BudgetWarnPercent != 75 || snap.TenantPolicies[0].BudgetExceededAction != "reject_429" {
		t.Fatalf("expected budget fields in snapshot policy, got %+v", snap.TenantPolicies)
	}

	// 3. Idempotent POST /internal/v1/usage/batch + GET /internal/v1/usage/summary.
	usagePayload := `{
		"records": [
			{"request_id":"req-u1","tenant_id":"tenant-a","provider_id":"openai","model":"gpt-4o","input_tokens":400,"output_tokens":100,"cost_micros":2000,"estimated":false,"usage_date":"2026-12-27"},
			{"request_id":"req-u2","tenant_id":"tenant-a","provider_id":"openai","model":"gpt-4o","input_tokens":200,"output_tokens":50,"cost_micros":1000,"estimated":true,"usage_date":"2026-12-28"}
		]
	}`
	for attempt := 0; attempt < 2; attempt++ {
		req = httptest.NewRequest(http.MethodPost, "/internal/v1/usage/batch", bytes.NewBufferString(usagePayload))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200 posting usage batch, got %d %s", attempt, rec.Code, rec.Body.String())
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/usage/summary?tenant_id=tenant-a&from=2026-12-27&to=2026-12-28", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 querying usage summary, got %d %s", rec.Code, rec.Body.String())
	}
	var summary store.TokenUsageSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if summary.TotalTokens != 750 || summary.CostMicros != 3000 || summary.RequestCount != 2 || len(summary.ByDate) != 2 || len(summary.ByModel) != 1 {
		t.Fatalf("unexpected usage summary after duplicate replay: %+v", summary)
	}

	// 4. Date window > 93 days must be rejected with 400.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/usage/summary?tenant_id=tenant-a&from=2026-01-01&to=2026-06-01", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >93 day usage summary window, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. to=0001-01-01 with omitted from and control chars in tenant_id must be rejected with 400.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/usage/summary?to=0001-01-01", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for to=0001-01-01 with omitted from, got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/internal/v1/usage/summary?tenant_id=bad%0Atenant&from=2026-12-27&to=2026-12-28", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for control character in tenant_id, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestControlPlaneObservabilityAndPolicyExtensions(t *testing.T) {
	cp := newFakeCPStore()
	cfg := config.Config{
		SearchAPIKey:   "search-secret",
		MaxBodyBytes:   1 << 20,
		MaxConcurrency: 4,
		IndexVersion:   "v1",
		ControlPlane: config.ControlPlaneConfig{
			APIKey: "cp-secret",
		},
	}
	rc := server.NewRouterController(cfg, cp, nil, nil, nil)

	// 1. GET /internal/v1/control-plane/observability returns default settings.
	req := httptest.NewRequest(http.MethodGet, "/internal/v1/control-plane/observability", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"slow_query_threshold_ms":1000`) {
		t.Fatalf("GET observability: got %d %s", rec.Code, rec.Body.String())
	}

	// 2. PUT invalid bounds returns 400.
	for _, body := range []string{
		`{"trace_sample_ratio":1.5,"slow_query_threshold_ms":1000}`,
		`{"trace_sample_ratio":0.5,"slow_query_threshold_ms":10}`,
	} {
		req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/observability", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d %s", body, rec.Code, rec.Body.String())
		}
	}

	// 3. PUT valid observability succeeds and CAS conflict returns 409.
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/observability", strings.NewReader(`{"trace_sample_ratio":0.25,"slow_query_threshold_ms":500,"expected_revision":1,"change_summary":"tune sampling"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"trace_sample_ratio":0.25`) {
		t.Fatalf("PUT observability: got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/observability", strings.NewReader(`{"trace_sample_ratio":0.5,"slow_query_threshold_ms":800,"expected_revision":1}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 CAS conflict, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Policy governance extensions (reranker + chunking) validate and persist.
	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", strings.NewReader(`{"reranker_enabled":false,"reranker_top_n":12,"chunk_max_chars":800,"chunk_overlap_chars":100}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reranker_top_n":12`) || !strings.Contains(rec.Body.String(), `"chunk_max_chars":800`) {
		t.Fatalf("PUT policy governance: got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/policies/tenant-a", strings.NewReader(`{"chunk_max_chars":300,"chunk_overlap_chars":300}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when overlap >= max_chars, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestControlPlaneDynamicProviders(t *testing.T) {
	cp := newFakeCPStore()
	cfgNoKey := config.Config{
		SearchAPIKey:   "search-secret",
		MaxBodyBytes:   1 << 20,
		MaxConcurrency: 4,
		IndexVersion:   "v1",
		ControlPlane:   config.ControlPlaneConfig{APIKey: "cp-secret"},
	}
	rcNoKey := server.NewRouterController(cfgNoKey, cp, nil, nil, nil)
	req := httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/model-providers/dyn-1", strings.NewReader(`{"display_name":"Dyn","endpoint":"https://api.example.com/v1/chat/completions","allowed_hosts":["api.example.com"],"default_model":"m1","api_key":"sk-secret"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec := httptest.NewRecorder()
	rcNoKey.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without provider AES key, got %d %s", rec.Code, rec.Body.String())
	}

	aesKey := bytes.Repeat([]byte{0x42}, 32)
	cfg := cfgNoKey
	cfg.ControlPlane.ProviderSecretsAESKey = aesKey
	rc := server.NewRouterController(cfg, cp, nil, nil, nil)

	for _, bad := range []string{
		`{"display_name":"Bad","endpoint":"http://api.example.com/v1","allowed_hosts":["api.example.com"],"default_model":"m1","api_key":"sk-1"}`,
		`{"display_name":"Bad","endpoint":"https://evil.example.com/v1","allowed_hosts":["api.example.com"],"default_model":"m1","api_key":"sk-1"}`,
		`{"display_name":"Bad","endpoint":"https://api.example.com/v1","allowed_hosts":["*.example.com"],"default_model":"m1","api_key":"sk-1"}`,
	} {
		req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/model-providers/bad-1", strings.NewReader(bad))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/model-providers/deepseek-dyn", strings.NewReader(`{"display_name":"DeepSeek Dyn","endpoint":"https://api.deepseek.com/v1/chat/completions","allowed_hosts":["api.deepseek.com"],"default_model":"deepseek-chat","allowed_models":["deepseek-chat"],"api_key":"sk-live-secret"}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sk-live-secret") || strings.Contains(rec.Body.String(), "v1:") {
		t.Fatalf("PUT model provider: got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/model-providers/deepseek-dyn", strings.NewReader(`{"display_name":"DeepSeek Updated","endpoint":"https://api.deepseek.com/v1/chat/completions","allowed_hosts":["api.deepseek.com"],"default_model":"deepseek-chat","allowed_models":["deepseek-chat"],"expected_revision":1}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT update without secret failed: %d %s", rec.Code, rec.Body.String())
	}
	opened, err := store.OpenProviderSecret(aesKey, "model_provider", "deepseek-dyn", cp.dynModels["deepseek-dyn"].APIKeyCiphertext)
	if err != nil || opened != "sk-live-secret" {
		t.Fatalf("expected preserved ciphertext to decrypt to sk-live-secret, got %q err=%v", opened, err)
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/oidc-providers/github", strings.NewReader(`{"display_name":"Bad","issuer":"https://idp.example.com","client_id":"cid","client_secret":"sec","redirect_uri":"https://app.example.com/auth/oidc/github/callback","allowed_hosts":["idp.example.com"]}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved oidc provider_id=github, got %d", rec.Code)
	}

	for _, badRedirect := range []string{
		"http://app.example.com/auth/oidc/okta-dyn/callback",
		"https://app.example.com/auth/oidc/other/callback",
		"https://app.example.com/auth/oidc/okta-dyn/callback?foo=1",
	} {
		req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/oidc-providers/okta-dyn", strings.NewReader(`{"display_name":"Okta Bad","issuer":"https://corp.okta.com","client_id":"okta-cid","client_secret":"okta-secret-1","redirect_uri":"`+badRedirect+`","allowed_hosts":["corp.okta.com"]}`))
		req.Header.Set("Authorization", "Bearer cp-secret")
		rec = httptest.NewRecorder()
		rc.Engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid redirect_uri %q, got %d", badRedirect, rec.Code)
		}
	}

	req = httptest.NewRequest(http.MethodPut, "/internal/v1/control-plane/oidc-providers/okta-dyn", strings.NewReader(`{"display_name":"Okta Corp","issuer":"https://corp.okta.com","client_id":"okta-cid","client_secret":"okta-secret-1","redirect_uri":"https://app.example.com/auth/oidc/okta-dyn/callback","allowed_hosts":["corp.okta.com"]}`))
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "okta-secret-1") {
		t.Fatalf("PUT oidc provider: got %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/internal/v1/control-plane/oidc-providers/okta-dyn", nil)
	req.Header.Set("Authorization", "Bearer cp-secret")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE oidc provider: got %d %s", rec.Code, rec.Body.String())
	}
}

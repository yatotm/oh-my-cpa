import type {
  ACLExclusiveTarget,
  ClientKeyPolicy,
  ClientKeyPolicyPutPayload,
} from '../../../shared/types/providers';

export type ACLRuleMode = 'all' | 'allow' | 'deny';

export interface PolicyDraft {
  modelMode: ACLRuleMode;
  allowModels: string[];
  denyModels: string[];
  credMode: ACLRuleMode;
  allowAuthIndexes: string[];
  denyAuthIndexes: string[];
  allowProviders: string[];
  denyProviders: string[];
  exclusiveAuthIndexes: string[];
}

export interface PolicySummary {
  isRestricted: boolean;
  allowModelsCount: number;
  denyModelsCount: number;
  allowCredsCount: number;
  denyCredsCount: number;
  exclusiveOwnedCount: number;
}

export function exclusiveAuthIndexesForKey(
  exclusives: readonly ACLExclusiveTarget[] | undefined,
  fingerprint: string | undefined,
): string[] {
  if (!fingerprint || !exclusives?.length) return [];
  const out: string[] = [];
  for (const item of exclusives) {
    if (item.target_kind !== 'auth_index') continue;
    if (item.allowed_key_fingerprints.includes(fingerprint)) {
      out.push(item.target_id);
    }
  }
  return out.sort();
}

export function exclusiveOwnersByAuthIndex(
  exclusives: readonly ACLExclusiveTarget[] | undefined,
): Record<string, string[]> {
  const map: Record<string, string[]> = {};
  for (const item of exclusives ?? []) {
    if (item.target_kind !== 'auth_index' || !item.allowed_key_fingerprints.length) continue;
    map[item.target_id] = [...item.allowed_key_fingerprints];
  }
  return map;
}

export function summarizeKeyPolicy(
  policy: ClientKeyPolicy | undefined,
  exclusives: readonly ACLExclusiveTarget[] | undefined,
  fingerprint: string | undefined,
): PolicySummary {
  const allowModelsCount = policy?.allow_models?.length ?? 0;
  const denyModelsCount = policy?.deny_models?.length ?? 0;
  const allowCredsCount = (policy?.allow_auth_indexes?.length ?? 0) + (policy?.allow_providers?.length ?? 0);
  const denyCredsCount = (policy?.deny_auth_indexes?.length ?? 0) + (policy?.deny_providers?.length ?? 0);
  const exclusiveOwnedCount = exclusiveAuthIndexesForKey(exclusives, fingerprint).length;
  const isRestricted =
    allowModelsCount > 0 ||
    denyModelsCount > 0 ||
    allowCredsCount > 0 ||
    denyCredsCount > 0 ||
    exclusiveOwnedCount > 0;
  return {
    isRestricted,
    allowModelsCount,
    denyModelsCount,
    allowCredsCount,
    denyCredsCount,
    exclusiveOwnedCount,
  };
}

export function buildPolicyDraft(
  policy: ClientKeyPolicy | undefined,
  exclusives: readonly ACLExclusiveTarget[] | undefined,
  fingerprint: string | undefined,
): PolicyDraft {
  const allowModels = [...(policy?.allow_models ?? [])];
  const denyModels = [...(policy?.deny_models ?? [])];
  const allowAuthIndexes = [...(policy?.allow_auth_indexes ?? [])];
  const denyAuthIndexes = [...(policy?.deny_auth_indexes ?? [])];
  const allowProviders = [...(policy?.allow_providers ?? [])];
  const denyProviders = [...(policy?.deny_providers ?? [])];

  let modelMode: ACLRuleMode = 'all';
  if (allowModels.length > 0) {
    modelMode = 'allow';
  } else if (denyModels.length > 0) {
    modelMode = 'deny';
  }

  let credMode: ACLRuleMode = 'all';
  if (allowAuthIndexes.length > 0 || allowProviders.length > 0) {
    credMode = 'allow';
  } else if (denyAuthIndexes.length > 0 || denyProviders.length > 0) {
    credMode = 'deny';
  }

  return {
    modelMode,
    allowModels,
    denyModels,
    credMode,
    allowAuthIndexes,
    denyAuthIndexes,
    allowProviders,
    denyProviders,
    exclusiveAuthIndexes: exclusiveAuthIndexesForKey(exclusives, fingerprint),
  };
}

export function serializePolicyDraft(
  draft: PolicyDraft,
  fingerprint: string,
  version: number,
): ClientKeyPolicyPutPayload {
  const allowModels = draft.modelMode === 'allow' ? normalizeUnique(draft.allowModels, true) : [];
  const denyModels =
    draft.modelMode === 'deny' || draft.modelMode === 'allow'
      ? normalizeUnique(draft.denyModels, true)
      : [];
  const allowAuthIndexes = draft.credMode === 'allow' ? normalizeUnique(draft.allowAuthIndexes, false) : [];
  const denyAuthIndexes = draft.credMode === 'deny' ? normalizeUnique(draft.denyAuthIndexes, false) : [];
  const allowProviders = draft.credMode === 'allow' ? normalizeUnique(draft.allowProviders, true) : [];
  const denyProviders = draft.credMode === 'deny' ? normalizeUnique(draft.denyProviders, true) : [];
  const exclusiveAuthIndexes = normalizeUnique(draft.exclusiveAuthIndexes, false);

  return {
    key_fingerprint: fingerprint,
    allow_models: allowModels,
    deny_models: denyModels,
    allow_auth_indexes: allowAuthIndexes,
    deny_auth_indexes: denyAuthIndexes,
    allow_providers: allowProviders,
    deny_providers: denyProviders,
    exclusive_auth_indexes: exclusiveAuthIndexes,
    version,
  };
}

export function normalizeUnique(items: readonly string[], caseInsensitive: boolean): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of items) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = caseInsensitive ? trimmed.toLowerCase() : trimmed;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out.sort();
}

export function parseModelPatternInput(raw: string): string[] {
  return normalizeUnique(raw.split(/[\s,;]+/), true);
}

export function channelCheckState(
  selected: readonly string[],
  channelAuthIndexes: readonly string[],
): 'none' | 'partial' | 'all' {
  if (channelAuthIndexes.length === 0) return 'none';
  const set = new Set(selected);
  let count = 0;
  for (const id of channelAuthIndexes) {
    if (set.has(id)) count++;
  }
  if (count === 0) return 'none';
  if (count === channelAuthIndexes.length) return 'all';
  return 'partial';
}

export function toggleChannelSelection(
  selected: readonly string[],
  channelAuthIndexes: readonly string[],
): string[] {
  const state = channelCheckState(selected, channelAuthIndexes);
  const next = new Set(selected);
  if (state === 'all') {
    for (const id of channelAuthIndexes) next.delete(id);
  } else {
    for (const id of channelAuthIndexes) next.add(id);
  }
  return Array.from(next).sort();
}

export function toggleSingleItem(selected: readonly string[], id: string, caseInsensitive = false): string[] {
  const key = caseInsensitive ? id.toLowerCase() : id;
  const exists = selected.some((item) => (caseInsensitive ? item.toLowerCase() === key : item === key));
  if (exists) {
    return selected.filter((item) => (caseInsensitive ? item.toLowerCase() !== key : item !== key));
  }
  return normalizeUnique([...selected, id], caseInsensitive);
}

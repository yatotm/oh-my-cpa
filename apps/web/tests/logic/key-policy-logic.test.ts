import { describe, expect, it } from 'vitest';
import {
  buildPolicyDraft,
  channelCheckState,
  parseModelPatternInput,
  serializePolicyDraft,
  summarizeKeyPolicy,
  toggleChannelSelection,
  toggleSingleItem,
} from '../../src/features/keys/components/keyPolicyLogic';
import type { ACLExclusiveTarget, ClientKeyPolicy } from '../../src/shared/types/providers';

const samplePolicy: ClientKeyPolicy = {
  key_fingerprint: 'fp-a',
  allow_models: ['gpt-6.2-*', 'qwen4-*'],
  deny_models: ['qwen4-secret'],
  allow_auth_indexes: ['idx-k2'],
  deny_auth_indexes: [],
  allow_providers: [],
  deny_providers: [],
  version: 3,
  created_at_ms: 1000,
  updated_at_ms: 2000,
};

const sampleExclusives: ACLExclusiveTarget[] = [
  {
    target_kind: 'auth_index',
    target_id: 'idx-k2',
    allowed_key_fingerprints: ['fp-a'],
    version: 1,
    created_at_ms: 1000,
    updated_at_ms: 1000,
  },
  {
    target_kind: 'auth_index',
    target_id: 'idx-k1',
    allowed_key_fingerprints: ['fp-b'],
    version: 1,
    created_at_ms: 1000,
    updated_at_ms: 1000,
  },
];

describe('keyPolicyLogic', () => {
  it('summarizes unrestricted and restricted policies accurately', () => {
    expect(summarizeKeyPolicy(undefined, [], 'fp-x').isRestricted).toBe(false);

    const summary = summarizeKeyPolicy(samplePolicy, sampleExclusives, 'fp-a');
    expect(summary).toEqual({
      isRestricted: true,
      allowModelsCount: 2,
      denyModelsCount: 1,
      allowCredsCount: 1,
      denyCredsCount: 0,
      exclusiveOwnedCount: 1,
    });
  });

  it('builds and serializes drafts across all/allow/deny modes', () => {
    const draft = buildPolicyDraft(samplePolicy, sampleExclusives, 'fp-a');
    expect(draft.modelMode).toBe('allow');
    expect(draft.credMode).toBe('allow');
    expect(draft.exclusiveAuthIndexes).toEqual(['idx-k2']);

    const payload = serializePolicyDraft(draft, 'fp-a', 3);
    expect(payload.allow_models).toEqual(['gpt-6.2-*', 'qwen4-*']);
    expect(payload.deny_models).toEqual(['qwen4-secret']);
    expect(payload.allow_auth_indexes).toEqual(['idx-k2']);
    expect(payload.exclusive_auth_indexes).toEqual(['idx-k2']);

    const resetPayload = serializePolicyDraft(
      { ...draft, modelMode: 'all', credMode: 'all', exclusiveAuthIndexes: [] },
      'fp-a',
      3,
    );
    expect(resetPayload.allow_models).toEqual([]);
    expect(resetPayload.deny_models).toEqual([]);
    expect(resetPayload.allow_auth_indexes).toEqual([]);
    expect(resetPayload.exclusive_auth_indexes).toEqual([]);
  });

  it('handles 3-state channel selection and pattern parsing', () => {
    expect(channelCheckState([], ['k1', 'k2'])).toBe('none');
    expect(channelCheckState(['k1'], ['k1', 'k2'])).toBe('partial');
    expect(channelCheckState(['k1', 'k2'], ['k1', 'k2'])).toBe('all');

    expect(toggleChannelSelection(['k1'], ['k1', 'k2'])).toEqual(['k1', 'k2']);
    expect(toggleChannelSelection(['k1', 'k2'], ['k1', 'k2'])).toEqual([]);

    expect(toggleSingleItem(['gpt-5'], 'GPT-5', true)).toEqual([]);
    expect(parseModelPatternInput('gpt-6.2-*, qwen4-*\nGPT-6.2-* ; claude-?')).toEqual([
      'claude-?',
      'gpt-6.2-*',
      'qwen4-*',
    ]);
  });
});

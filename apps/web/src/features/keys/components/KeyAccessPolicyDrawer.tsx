import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Button } from '@/shared/components/ui/button';
import { Checkbox } from '@/shared/components/ui/checkbox';
import { Input } from '@/shared/components/ui/input';
import { Segmented } from '@/shared/components/ui/segmented';
import { AppDrawer } from '../../../shared/components/common/AppDrawer';
import { SearchInput } from '../../../shared/components/common/SearchInput';
import { Tooltip } from '../../../shared/components/common/Tooltip';
import { Notice } from '../../../shared/components/feedback';
import {
  CloseOutlined,
  DownOutlined,
  LockOutlined,
  PlusOutlined,
  RightOutlined,
} from '../../../shared/components/icons';
import { api } from '../../../shared/api/client';
import { QUERY_KEYS } from '../../../shared/api/queryKeys';
import { useT } from '../../../shared/i18n';
import type {
  ACLExclusiveTarget,
  ACLTargetChannel,
  ClientKeyPolicy,
  ClientKeyPolicyPutPayload,
} from '../../../shared/types/providers';
import { cn } from '@/shared/lib/utils';
import {
  buildPolicyDraft,
  channelCheckState,
  exclusiveOwnersByAuthIndex,
  normalizeUnique,
  parseModelPatternInput,
  serializePolicyDraft,
  toggleChannelSelection,
  toggleSingleItem,
  type ACLRuleMode,
  type PolicyDraft,
} from './keyPolicyLogic';
import styles from './KeyAccessPolicyDrawer.module.css';

export interface KeyAccessPolicyDrawerProps {
  open: boolean;
  keyLabel: string;
  keyFingerprint: string;
  policy?: ClientKeyPolicy;
  exclusives: readonly ACLExclusiveTarget[];
  pluginAvailable: boolean;
  keyNameByFingerprint: Readonly<Record<string, string>>;
  isSaving: boolean;
  onClose: () => void;
  onSave: (payload: ClientKeyPolicyPutPayload) => Promise<void>;
  onReset: (fingerprint: string) => Promise<void>;
}

export const KeyAccessPolicyDrawer: React.FC<KeyAccessPolicyDrawerProps> = ({
  open,
  keyLabel,
  keyFingerprint,
  policy,
  exclusives,
  pluginAvailable,
  keyNameByFingerprint,
  isSaving,
  onClose,
  onSave,
  onReset,
}) => {
  const t = useT();

  const targetsQuery = useQuery({
    queryKey: QUERY_KEYS.aclTargets,
    queryFn: () => api.getACLTargets(),
    enabled: open,
    staleTime: 15_000,
  });

  const [draft, setDraft] = React.useState<PolicyDraft>(() =>
    buildPolicyDraft(policy, exclusives, keyFingerprint),
  );
  const [expandedChannels, setExpandedChannels] = React.useState<ReadonlySet<string>>(() => new Set());
  const [credSearch, setCredSearch] = React.useState('');
  const [modelSearch, setModelSearch] = React.useState('');
  const [patternInput, setPatternInput] = React.useState('');
  const [extraDenyInput, setExtraDenyInput] = React.useState('');

  React.useEffect(() => {
    if (!open) return;
    setDraft(buildPolicyDraft(policy, exclusives, keyFingerprint));
    setCredSearch('');
    setModelSearch('');
    setPatternInput('');
    setExtraDenyInput('');
  }, [open, keyFingerprint, policy, exclusives]);

  // Auto-expand channels that already have selected or exclusive credentials when targets load.
  React.useEffect(() => {
    if (!open || !targetsQuery.data?.channels?.length) return;
    const active = new Set([
      ...draft.allowAuthIndexes,
      ...draft.denyAuthIndexes,
      ...draft.exclusiveAuthIndexes,
    ]);
    if (active.size === 0) return;
    setExpandedChannels((prev) => {
      const next = new Set(prev);
      for (const ch of targetsQuery.data.channels) {
        if (ch.credentials.some((c) => active.has(c.auth_index))) {
          next.add(ch.id);
        }
      }
      return next;
    });
  }, [open, targetsQuery.data, draft.allowAuthIndexes, draft.denyAuthIndexes, draft.exclusiveAuthIndexes]);

  const effectivePluginAvailable = targetsQuery.data?.plugin_available ?? pluginAvailable;
  const exclusiveOwnersMap = React.useMemo(() => exclusiveOwnersByAuthIndex(exclusives), [exclusives]);

  const activeCredList = draft.credMode === 'allow' ? draft.allowAuthIndexes : draft.denyAuthIndexes;
  const setActiveCredList = (next: string[]) => {
    setDraft((prev) =>
      prev.credMode === 'allow'
        ? { ...prev, allowAuthIndexes: next }
        : { ...prev, denyAuthIndexes: next },
    );
  };

  const activeModelList = draft.modelMode === 'allow' ? draft.allowModels : draft.denyModels;
  const setActiveModelList = (next: string[]) => {
    setDraft((prev) =>
      prev.modelMode === 'allow'
        ? { ...prev, allowModels: next }
        : { ...prev, denyModels: next },
    );
  };

  const toggleExpand = (channelID: string) => {
    setExpandedChannels((prev) => {
      const next = new Set(prev);
      if (!next.delete(channelID)) next.add(channelID);
      return next;
    });
  };

  const toggleChannelExclusive = (channel: ACLTargetChannel) => {
    const indexes = channel.credentials.map((c) => c.auth_index);
    if (indexes.length === 0) return;
    setDraft((prev) => ({
      ...prev,
      exclusiveAuthIndexes: toggleChannelSelection(prev.exclusiveAuthIndexes, indexes),
    }));
  };

  const addModelPatterns = () => {
    const parsed = parseModelPatternInput(patternInput);
    if (parsed.length === 0) return;
    setActiveModelList(normalizeUnique([...activeModelList, ...parsed], true));
    setPatternInput('');
  };

  const addExtraDenyPatterns = () => {
    const parsed = parseModelPatternInput(extraDenyInput);
    if (parsed.length === 0) return;
    setDraft((prev) => ({
      ...prev,
      denyModels: normalizeUnique([...prev.denyModels, ...parsed], true),
    }));
    setExtraDenyInput('');
  };

  const filteredChannels = React.useMemo(() => {
    const channels = targetsQuery.data?.channels ?? [];
    const q = credSearch.trim().toLowerCase();
    if (!q) return channels;
    return channels
      .map((ch) => {
        const channelMatches =
          ch.name.toLowerCase().includes(q) ||
          ch.protocol.toLowerCase().includes(q) ||
          (ch.endpoint_host ?? '').toLowerCase().includes(q) ||
          ch.models.some((m) => m.toLowerCase().includes(q));
        if (channelMatches) return ch;
        const matchingCreds = ch.credentials.filter(
          (c) =>
            c.label.toLowerCase().includes(q) ||
            (c.sub_label ?? '').toLowerCase().includes(q) ||
            c.auth_index.toLowerCase().includes(q) ||
            c.models.some((m) => m.toLowerCase().includes(q)),
        );
        if (matchingCreds.length === 0) return null;
        return { ...ch, credentials: matchingCreds };
      })
      .filter((item): item is ACLTargetChannel => item !== null);
  }, [targetsQuery.data, credSearch]);

  const oauthChannels = React.useMemo(
    () => filteredChannels.filter((c) => c.category === 'oauth'),
    [filteredChannels],
  );
  const apiKeyChannels = React.useMemo(
    () => filteredChannels.filter((c) => c.category === 'api_key'),
    [filteredChannels],
  );

  const filteredModels = React.useMemo(() => {
    const models = targetsQuery.data?.models ?? [];
    const q = modelSearch.trim().toLowerCase();
    if (!q) return models;
    return models.filter(
      (m) =>
        m.id.toLowerCase().includes(q) ||
        m.channels.some((c) => c.toLowerCase().includes(q)),
    );
  }, [targetsQuery.data, modelSearch]);

  const hasAnyRule =
    draft.modelMode !== 'all' ||
    draft.credMode !== 'all' ||
    draft.exclusiveAuthIndexes.length > 0 ||
    Boolean(policy);

  const handleSave = async () => {
    const payload = serializePolicyDraft(draft, keyFingerprint, policy?.version ?? 0);
    await onSave(payload);
  };

  const renderChannelTree = (channels: readonly ACLTargetChannel[]) => (
    <div className={styles['tree-card']}>
      {channels.map((channel) => {
        const authIndexes = channel.credentials.map((c) => c.auth_index);
        const checkState = channelCheckState(activeCredList, authIndexes);
        const exclState = channelCheckState(draft.exclusiveAuthIndexes, authIndexes);
        const isExpanded = expandedChannels.has(channel.id) || credSearch.trim() !== '';
        const countLabel =
          channel.category === 'oauth'
            ? t('keys.acl_oauth_count', { n: channel.credentials.length })
            : t('keys.acl_key_count', { n: channel.credentials.length });

        return (
          <div key={channel.id} className={styles['channel-block']}>
            <div className={styles['channel-row']}>
              <button
                type="button"
                className={styles['expand-btn']}
                aria-expanded={isExpanded}
                aria-label={channel.name}
                onClick={() => toggleExpand(channel.id)}
              >
                {isExpanded ? <DownOutlined /> : <RightOutlined />}
              </button>

              {draft.credMode !== 'all' && (
                <Checkbox
                  checked={checkState === 'all'}
                  indeterminate={checkState === 'partial'}
                  aria-label={`${channel.name} (${countLabel})`}
                  onCheckedChange={() =>
                    setActiveCredList(toggleChannelSelection(activeCredList, authIndexes))
                  }
                />
              )}

              <div className={styles['channel-meta']}>
                <div className={styles['channel-title-line']}>
                  <span className={styles['channel-name']}>{channel.name}</span>
                  <span className={styles['pill']}>{channel.protocol}</span>
                  {channel.disabled && (
                    <span className={cn(styles['pill'], styles['pill-warn'])}>
                      {t('keys.acl_disabled')}
                    </span>
                  )}
                </div>
                <div className={styles['channel-sub']}>
                  <span>{countLabel}</span>
                  <span>{t('keys.acl_model_count', { n: channel.models.length })}</span>
                  {channel.endpoint_host && <span>{channel.endpoint_host}</span>}
                </div>
              </div>

              <Tooltip title={t('keys.acl_channel_exclusive_tip')}>
                <button
                  type="button"
                  className={cn(
                    styles['exclusive-btn'],
                    exclState !== 'none' && styles['exclusive-btn-active'],
                  )}
                  aria-pressed={exclState === 'all'}
                  onClick={() => toggleChannelExclusive(channel)}
                >
                  <LockOutlined />
                  <span>
                    {exclState === 'all'
                      ? t('keys.acl_exclusive_on')
                      : exclState === 'partial'
                        ? t('keys.acl_exclusive_partial')
                        : t('keys.acl_exclusive_off')}
                  </span>
                </button>
              </Tooltip>
            </div>

            {isExpanded && (
              <div className={styles['cred-list']}>
                {channel.credentials.map((cred) => {
                  const isChecked = activeCredList.includes(cred.auth_index);
                  const isOwnedExclusive = draft.exclusiveAuthIndexes.includes(cred.auth_index);
                  const otherOwners = (exclusiveOwnersMap[cred.auth_index] ?? []).filter(
                    (fp) => fp !== keyFingerprint,
                  );
                  const otherNames = otherOwners
                    .map((fp) => keyNameByFingerprint[fp] ?? fp.slice(0, 12))
                    .join(', ');

                  return (
                    <div key={cred.auth_index} className={styles['cred-row']}>
                      {draft.credMode !== 'all' && (
                        <Checkbox
                          checked={isChecked}
                          aria-label={`${channel.name} ${cred.label}`}
                          onCheckedChange={() =>
                            setActiveCredList(toggleSingleItem(activeCredList, cred.auth_index))
                          }
                        />
                      )}

                      <div className={styles['cred-meta']}>
                        <div className={styles['cred-label-line']}>
                          <span className={styles['cred-label']}>{cred.label}</span>
                          {cred.sub_label && <span className={styles['cred-sub']}>{cred.sub_label}</span>}
                          {cred.disabled && (
                            <span className={cn(styles['pill'], styles['pill-warn'])}>
                              {t('keys.acl_disabled')}
                            </span>
                          )}
                        </div>
                        <span className={styles['cred-sub']}>
                          {t('keys.acl_model_count', { n: cred.models.length })}
                          {otherNames ? ` (${t('keys.acl_locked_by', { owners: otherNames })})` : ''}
                        </span>
                      </div>

                      <Tooltip
                        title={
                          isOwnedExclusive
                            ? t('keys.acl_cred_exclusive_active_tip')
                            : otherNames
                              ? t('keys.acl_cred_exclusive_other_tip', { owners: otherNames })
                              : t('keys.acl_cred_exclusive_tip')
                        }
                      >
                        <button
                          type="button"
                          className={cn(
                            styles['exclusive-btn'],
                            isOwnedExclusive && styles['exclusive-btn-active'],
                            !isOwnedExclusive && otherOwners.length > 0 && styles['exclusive-btn-other'],
                          )}
                          aria-pressed={isOwnedExclusive}
                          onClick={() =>
                            setDraft((prev) => ({
                              ...prev,
                              exclusiveAuthIndexes: toggleSingleItem(
                                prev.exclusiveAuthIndexes,
                                cred.auth_index,
                              ),
                            }))
                          }
                        >
                          <LockOutlined />
                          <span>
                            {isOwnedExclusive
                              ? t('keys.acl_exclusive_on')
                              : otherOwners.length > 0
                                ? t('keys.acl_exclusive_shared')
                                : t('keys.acl_exclusive_off')}
                          </span>
                        </button>
                      </Tooltip>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );

  const modeOptions: { value: ACLRuleMode; label: string }[] = [
    { value: 'all', label: t('keys.acl_mode_all') },
    { value: 'allow', label: t('keys.acl_mode_allow') },
    { value: 'deny', label: t('keys.acl_mode_deny') },
  ];

  return (
    <AppDrawer
      widthKey="api_key_access_policy"
      title={t('keys.acl_drawer_title', { name: keyLabel })}
      open={open}
      onClose={onClose}
      width="medium"
      destroyOnHidden
      footerStart={
        hasAnyRule ? (
          <Button
            danger
            variant="ghost"
            disabled={isSaving}
            onClick={() => void onReset(keyFingerprint)}
          >
            {t('keys.acl_reset')}
          </Button>
        ) : undefined
      }
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            loading={isSaving}
            onClick={() => void handleSave()}
          >
            {t('common.save')}
          </Button>
        </>
      }
    >
      <div className={styles['stack']}>
        {!effectivePluginAvailable && (
          <Notice
            tone="warning"
            title={t('keys.acl_plugin_unavailable_title')}
            description={t('keys.acl_plugin_unavailable_desc')}
          />
        )}

        {/* Section 1: Upstream credential & channel granularity */}
        <section className={styles['section']} aria-label={t('keys.acl_creds_title')}>
          <div className={styles['section-head']}>
            <h3 className={styles['section-title']}>{t('keys.acl_creds_title')}</h3>
            <Segmented
              size="sm"
              value={draft.credMode}
              onChange={(value) => setDraft((prev) => ({ ...prev, credMode: value }))}
              options={modeOptions}
            />
          </div>
          <p className={styles['section-desc']}>{t('keys.acl_creds_desc')}</p>

          <SearchInput
            label={t('keys.acl_creds_search')}
            value={credSearch}
            onChange={setCredSearch}
          />

          {targetsQuery.isPending ? (
            <div className={styles['empty-state']}>{t('common.loading')}</div>
          ) : filteredChannels.length === 0 ? (
            <div className={styles['empty-state']}>{t('keys.acl_creds_empty')}</div>
          ) : (
            <>
              {oauthChannels.length > 0 && (
                <div className={styles['group-block']}>
                  <div className={styles['group-label']}>{t('keys.acl_group_oauth')}</div>
                  {renderChannelTree(oauthChannels)}
                </div>
              )}
              {apiKeyChannels.length > 0 && (
                <div className={styles['group-block']}>
                  <div className={styles['group-label']}>{t('keys.acl_group_api_keys')}</div>
                  {renderChannelTree(apiKeyChannels)}
                </div>
              )}
            </>
          )}
        </section>

        {/* Section 2: Model allowlist / denylist + wildcards */}
        <section className={styles['section']} aria-label={t('keys.acl_models_title')}>
          <div className={styles['section-head']}>
            <h3 className={styles['section-title']}>{t('keys.acl_models_title')}</h3>
            <Segmented
              size="sm"
              value={draft.modelMode}
              onChange={(value) => setDraft((prev) => ({ ...prev, modelMode: value }))}
              options={modeOptions}
            />
          </div>
          <p className={styles['section-desc']}>{t('keys.acl_models_desc')}</p>

          {draft.modelMode !== 'all' && (
            <>
              <div className={styles['pattern-bar']}>
                <Input
                  placeholder={t('keys.acl_pattern_placeholder')}
                  value={patternInput}
                  onChange={(e) => setPatternInput(e.target.value)}
                  onPressEnter={addModelPatterns}
                />
                <Button icon={<PlusOutlined />} onClick={addModelPatterns} disabled={!patternInput.trim()}>
                  {t('keys.acl_pattern_add')}
                </Button>
              </div>

              {activeModelList.length > 0 && (
                <div className={styles['chip-list']}>
                  {activeModelList.map((pattern) => (
                    <span
                      key={pattern}
                      className={cn(styles['chip'], draft.modelMode === 'deny' && styles['chip-deny'])}
                    >
                      <span>{pattern}</span>
                      <button
                        type="button"
                        className={styles['chip-remove']}
                        aria-label={`${t('common.delete')}: ${pattern}`}
                        onClick={() =>
                          setActiveModelList(toggleSingleItem(activeModelList, pattern, true))
                        }
                      >
                        <CloseOutlined />
                      </button>
                    </span>
                  ))}
                </div>
              )}

              <SearchInput
                label={t('keys.acl_models_search')}
                value={modelSearch}
                onChange={setModelSearch}
              />

              <div className={styles['model-list']}>
                {filteredModels.length === 0 ? (
                  <div className={styles['empty-state']}>{t('keys.acl_models_empty')}</div>
                ) : (
                  filteredModels.map((model) => {
                    const checked = activeModelList.some(
                      (item) => item.toLowerCase() === model.id.toLowerCase(),
                    );
                    return (
                      <div key={model.id} className={styles['model-row']}>
                        <Checkbox
                          checked={checked}
                          onCheckedChange={() =>
                            setActiveModelList(toggleSingleItem(activeModelList, model.id, true))
                          }
                        >
                          <span className={styles['model-id']}>{model.id}</span>
                        </Checkbox>
                        <Tooltip title={model.channels.join(', ')}>
                          <span className={styles['model-channels']}>
                            {model.channels.join(', ')}
                          </span>
                        </Tooltip>
                      </div>
                    );
                  })
                )}
              </div>

              {draft.modelMode === 'allow' && (
                <div className={styles['deny-box']}>
                  <span className={styles['section-desc']}>{t('keys.acl_extra_deny_label')}</span>
                  <div className={styles['pattern-bar']}>
                    <Input
                      placeholder={t('keys.acl_extra_deny_placeholder')}
                      value={extraDenyInput}
                      onChange={(e) => setExtraDenyInput(e.target.value)}
                      onPressEnter={addExtraDenyPatterns}
                    />
                    <Button
                      size="sm"
                      icon={<PlusOutlined />}
                      onClick={addExtraDenyPatterns}
                      disabled={!extraDenyInput.trim()}
                    >
                      {t('keys.acl_pattern_add')}
                    </Button>
                  </div>
                  {draft.denyModels.length > 0 && (
                    <div className={styles['chip-list']}>
                      {draft.denyModels.map((pattern) => (
                        <span key={pattern} className={cn(styles['chip'], styles['chip-deny'])}>
                          <span>{pattern}</span>
                          <button
                            type="button"
                            className={styles['chip-remove']}
                            aria-label={`${t('common.delete')}: ${pattern}`}
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                denyModels: toggleSingleItem(prev.denyModels, pattern, true),
                              }))
                            }
                          >
                            <CloseOutlined />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </AppDrawer>
  );
};

import { ChevronDown, CircleAlert, CircleCheck, Cpu, Globe, HardDrive, Monitor, Sparkles } from 'lucide-react'
import React, { useEffect, useState } from 'react'
import type { ParsedAppError } from '../../i18n'
import { I18nKey, t } from '../../i18n'
import type { AutoInstallDraftFields } from '../../lib/autoInstallDraft'
import {
  controllerLabel,
  formatMemory,
  formatResolutionLabel,
  FullscreenDisplayPreset,
  gpuLabel,
  guestLangLabel,
} from '../../lib/format'
import type {
  AutoInstallerProviderView,
  CreateOpts,
  HostReport,
  Locale,
  Release,
  ValidationIssue,
  VMNetworkPlan,
  VMNetworkSettings,
} from '../../types'
import { Button } from '../../ui/controls'
import { SetRow, Switch } from '../../ui/settings'
import { AutoInstallOCRStatusRow, AutoInstallPreflightFields } from '../AutoInstallPanel'
import { WizardCustomizeSection } from './WizardCustomizeSection'
import { describeWizardSource, isCustomizeIssue, SOURCES, stepOfIssue } from './wizardDefaults'

interface Props {
  locale: Locale
  host: HostReport
  opts: CreateOpts
  releases: Release[] | null
  cached: boolean
  captureSupported: boolean
  windowPresets: FullscreenDisplayPreset[]
  activePresets: FullscreenDisplayPreset[]
  autoPreset: FullscreenDisplayPreset
  networkMode: 'off' | 'nat' | 'bridge' | 'proxy'
  networkAdapters: VMNetworkSettings['adapters'] | null
  networkError: ParsedAppError | null
  networkPlan: VMNetworkPlan | null
  networkPlanning: boolean
  networkPlanError: ParsedAppError | null
  issues: ValidationIssue[]
  provisionErrorCount: number
  checking: boolean
  command: string
  provisionSupported: boolean
  autoInstaller?: AutoInstallerProviderView
  autoDraft: AutoInstallDraftFields
  onAutoDraft: (next: AutoInstallDraftFields) => void
  onBackToSource: () => void
  onPatchOpts: (patch: Partial<CreateOpts>) => void
  onChangeGraphics: (graphics: CreateOpts['graphics']) => void
  onSelectResolution: (value: string) => void
  onToggleBorderless: (borderless: boolean) => void
  onNetworkMode: (mode: 'off' | 'nat' | 'bridge' | 'proxy') => void
  onDependencyBusy: (busy: boolean) => void
  onDependencyInstalled: () => void
  onPickDir: () => void
}

export const WizardSummaryStep: React.FC<Props> = ({
  locale,
  host,
  opts,
  releases,
  cached,
  captureSupported,
  windowPresets,
  activePresets,
  autoPreset,
  networkMode,
  networkAdapters,
  networkError,
  networkPlan,
  networkPlanning,
  networkPlanError,
  issues,
  provisionErrorCount,
  checking,
  command,
  provisionSupported,
  autoInstaller,
  autoDraft,
  onAutoDraft,
  onBackToSource,
  onPatchOpts,
  onChangeGraphics,
  onSelectResolution,
  onToggleBorderless,
  onNetworkMode,
  onDependencyBusy,
  onDependencyInstalled,
  onPickDir,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const [customOpen, setCustomOpen] = useState(false)
  const [provisionOpen, setProvisionOpen] = useState(() => autoDraft.enabled || autoDraft.autoInstall)

  const step1Issues = issues.filter((i) => stepOfIssue(i) === 1)
  const customIssues = issues.filter((i) => isCustomizeIssue(i))
  const nameIssue = issues.find((i) => i.field === 'name')?.message
  const generalIssues = issues.filter((i) => stepOfIssue(i) !== 1 && !isCustomizeIssue(i) && i.field !== 'name')

  useEffect(() => {
    if (customIssues.length > 0) setCustomOpen(true)
  }, [customIssues.length])

  useEffect(() => {
    if (provisionErrorCount > 0 || autoDraft.enabled || autoDraft.autoInstall) {
      setProvisionOpen(true)
    }
  }, [provisionErrorCount, autoDraft.enabled, autoDraft.autoInstall])

  const sourceInfo = describeWizardSource(locale, opts, releases, cached)
  const sourceMeta = SOURCES.find((s) => s.mode === sourceInfo.mode) ?? SOURCES[0]
  const SourceIcon = sourceMeta.icon

  const resLabel = formatResolutionLabel(opts.resolution ?? '', !!opts.auto_resolution, tr)
  const graphicsSummary = opts.graphics === 'reims-vgpu'
    ? `${gpuLabel(locale, opts.gpu, host)} · ${(opts.displays ?? 1) > 1 ? `${opts.displays} × ${resLabel}` : resLabel}`
    : tr('softwareGraphics')

  const diskSummary = opts.physical_disk_id ? opts.disk : opts.source_mode !== 'disk'
    ? `${formatMemory(opts.disk_size ?? '128G')} · ${controllerLabel(opts.disk_controller ?? 'nvme')}`
    : `${tr(opts.disk_mode === 'in-place' ? 'diskModeInPlace' : 'diskModeCopy')} · ${controllerLabel(opts.disk_controller ?? 'nvme')}`

  const uplinkName = networkAdapters?.find((a) => a.guid === opts.uplink_guid)?.name
  const netSummary = networkMode === 'bridge'
    ? (uplinkName ? `${tr('networkBridge')} · ${uplinkName}` : tr('networkBridge'))
    : networkMode === 'proxy'
      ? tr('networkProxy')
      : networkMode === 'nat'
        ? (opts.ssh_port ? `${tr('networkNAT')} · SSH ${opts.ssh_port}` : tr('networkNAT'))
        : tr('off')
  const langSummary = guestLangLabel(locale, opts.guest_lang)

  const totalIssues = issues.length + provisionErrorCount
  const startLocked = !!autoInstaller && autoDraft.autoInstall
  const provisionActive = (provisionSupported && autoDraft.enabled) || (!!autoInstaller && autoDraft.autoInstall)

  return (
    <div className="v2-wiz-stack">
      {/* Selected source summary pill */}
      <div className={`v2-wiz-source-pill${step1Issues.length > 0 ? ' has-issue' : ''}`}>
        <div className="v2-wiz-source-pill-main">
          <span className={`source-icon source-icon-${sourceInfo.mode} v2-wiz-pill-icon`} aria-hidden="true">
            <SourceIcon size={18} />
          </span>
          <div className="v2-wiz-source-pill-copy">
            <div className="v2-wiz-source-pill-title" title={sourceInfo.title}>{sourceInfo.title}</div>
            <div className="v2-wiz-source-pill-sub">{sourceInfo.subtitle}</div>
          </div>
        </div>
        <Button variant="ghost" onClick={onBackToSource}>{tr('summaryEdit')}</Button>
      </div>

      {step1Issues.length > 0 && (
        <div className="notice notice-error" role="alert">
          <ul className="v2-wiz-issue-list">
            {step1Issues.map((i) => <li key={i.field + i.code}>{i.message}</li>)}
          </ul>
        </div>
      )}

      {/* VM Name input */}
      <div className="v2-wiz-name-block">
        <label className="v2-wiz-field-label" htmlFor="v2-wiz-vm-name">{tr('vmName')}</label>
        <input
          id="v2-wiz-vm-name"
          className={`input rg-p-input v2-wiz-name-input${nameIssue ? ' is-invalid' : ''}`}
          aria-label={tr('vmName')}
          value={opts.name}
          onChange={(e) => onPatchOpts({ name: e.target.value })}
          spellCheck={false}
        />
        {nameIssue && <div className="v2-wiz-field-error" role="alert">{nameIssue}</div>}
      </div>

      {/* Recommended Spec Summary Card + Inline Customize */}
      <section className={`v2-wiz-spec-card${customIssues.length > 0 ? ' has-issue' : ''}`} aria-label={tr('inspectorTabConfig')}>
        <div className="v2-wiz-spec-head">
          <div className="v2-wiz-spec-head-left">
            <span className="v2-wiz-spec-title">{tr('inspectorTabConfig')}</span>
            <span className="badge rg-p-badge badge-accent">{tr('setupRecommended')}</span>
          </div>
          <button
            type="button"
            className="v2-wiz-custom-toggle"
            aria-expanded={customOpen}
            onClick={() => setCustomOpen((open) => !open)}
          >
            <span>{tr(customOpen ? 'autoInstallHideOptions' : 'affinityModeCustom')}</span>
            <ChevronDown size={14} className={`v2-wiz-chev${customOpen ? ' is-open' : ''}`} aria-hidden="true" />
          </button>
        </div>

        <div className="v2-wiz-pillars">
          <div className="v2-wiz-pillar">
            <span className="v2-wiz-pillar-ic" aria-hidden="true"><Cpu size={14} /></span>
            <div className="v2-wiz-pillar-copy">
              <div className="v2-wiz-pillar-label">{tr('step2')}</div>
              <div className="v2-wiz-pillar-val">{tr('cores', { n: opts.cpus })} · {formatMemory(opts.memory)}</div>
            </div>
          </div>
          <div className="v2-wiz-pillar">
            <span className="v2-wiz-pillar-ic" aria-hidden="true"><HardDrive size={14} /></span>
            <div className="v2-wiz-pillar-copy">
              <div className="v2-wiz-pillar-label">{tr('step3')}</div>
              <div className="v2-wiz-pillar-val" title={diskSummary}>{diskSummary}</div>
            </div>
          </div>
          <div className="v2-wiz-pillar">
            <span className="v2-wiz-pillar-ic" aria-hidden="true"><Monitor size={14} /></span>
            <div className="v2-wiz-pillar-copy">
              <div className="v2-wiz-pillar-label">{tr('groupGraphics')}</div>
              <div className="v2-wiz-pillar-val" title={graphicsSummary}>{graphicsSummary}</div>
            </div>
          </div>
          <div className="v2-wiz-pillar">
            <span className="v2-wiz-pillar-ic" aria-hidden="true"><Globe size={14} /></span>
            <div className="v2-wiz-pillar-copy">
              <div className="v2-wiz-pillar-label">{tr('fieldNetwork')} · {tr('specLang')}</div>
              <div className="v2-wiz-pillar-val" title={`${netSummary} · ${langSummary}`}>{netSummary} · {langSummary}</div>
            </div>
          </div>
        </div>

        {opts.source_mode === 'offline' && networkMode === 'off' && (
          <div className="v2-wiz-spec-footnote">{tr('networkOfflineHint')}</div>
        )}

        {customIssues.length > 0 && (
          <ul className="review-issues v2-wiz-spec-issues">
            {customIssues.map((i) => <li key={i.field + i.code}><CircleAlert size={12} />{i.message}</li>)}
          </ul>
        )}

        {customOpen && (
          <WizardCustomizeSection
            locale={locale}
            host={host}
            opts={opts}
            captureSupported={captureSupported}
            windowPresets={windowPresets}
            activePresets={activePresets}
            autoPreset={autoPreset}
            networkMode={networkMode}
            networkAdapters={networkAdapters}
            networkError={networkError}
            networkPlan={networkPlan}
            networkPlanning={networkPlanning}
            networkPlanError={networkPlanError}
            checking={checking}
            command={command}
            issues={issues}
            startLocked={startLocked}
            onPatchOpts={onPatchOpts}
            onChangeGraphics={onChangeGraphics}
            onSelectResolution={onSelectResolution}
            onToggleBorderless={onToggleBorderless}
            onNetworkMode={onNetworkMode}
            onDependencyBusy={onDependencyBusy}
            onDependencyInstalled={onDependencyInstalled}
            onPickDir={onPickDir}
          />
        )}
      </section>

      {opts.physical_disk_id && (
        <div className="notice notice-error" role="alert">
          <strong>{opts.disk}</strong> · {tr('physicalConfirm')}
        </div>
      )}

      {/* Collapsible Auto-install & Unattended Provisioning */}
      {(provisionSupported || !!autoInstaller) && (
        <section className={`v2-wiz-provision-card${provisionErrorCount > 0 ? ' has-issue' : ''}`}>
          <button
            type="button"
            className="v2-wiz-provision-head"
            aria-expanded={provisionOpen}
            onClick={() => setProvisionOpen((open) => !open)}
          >
            <span className="v2-wiz-provision-left">
              <Sparkles size={14} className="v2-wiz-provision-ic" aria-hidden="true" />
              <span className="v2-wiz-provision-title">
                {tr(autoInstaller ? 'autoSetupGroupTitle' : 'provisionGroupTitle')}
              </span>
              {provisionActive && (
                <span className="badge rg-p-badge badge-accent">{tr('summaryOn')}</span>
              )}
            </span>
            <ChevronDown size={14} className={`v2-wiz-chev${provisionOpen ? ' is-open' : ''}`} aria-hidden="true" />
          </button>

          {provisionOpen && (
            <div className="v2-wiz-provision-body">
              {autoInstaller && (
                <>
                  <SetRow
                    title={tr('autoRecoveryToggle')}
                    desc={tr('autoRecoveryDesc')}
                    control={
                      <Switch
                        label={tr('autoRecoveryToggle')}
                        checked={autoDraft.autoInstall}
                        onChange={(autoInstall) => onAutoDraft({ ...autoDraft, autoInstall })}
                      />
                    }
                  />
                  {autoDraft.autoInstall && (
                    <AutoInstallOCRStatusRow
                      locale={locale}
                      provider={autoInstaller}
                      guestLang={opts.guest_lang || 'zh-Hans:0'}
                    />
                  )}
                </>
              )}
              {provisionSupported && (
                <>
                  <SetRow
                    title={tr('provisionToggle')}
                    desc={tr('provisionDesc')}
                    control={
                      <Switch
                        label={tr('provisionToggle')}
                        checked={autoDraft.enabled}
                        onChange={(enabled) => onAutoDraft({ ...autoDraft, enabled })}
                      />
                    }
                  />
                  {autoDraft.enabled && (
                    <AutoInstallPreflightFields
                      locale={locale}
                      provider={autoInstaller}
                      showPluginFields={!!autoInstaller && autoDraft.autoInstall}
                      showOCRRow={false}
                      showGuestToolsOption={true}
                      guestLang={opts.guest_lang || 'zh-Hans:0'}
                      draft={autoDraft}
                      onChange={onAutoDraft}
                    />
                  )}
                </>
              )}
            </div>
          )}
        </section>
      )}

      {generalIssues.length > 0 && (
        <div className="notice notice-error" role="alert">
          <ul className="v2-wiz-issue-list">
            {generalIssues.map((i) => <li key={i.field + i.code}>{i.message}</li>)}
          </ul>
        </div>
      )}

      {checking && totalIssues === 0 ? (
        <div className="review-status v2-wiz-status">{tr('validationChecking')}</div>
      ) : totalIssues > 0 ? (
        <div className="review-status v2-wiz-status bad"><CircleAlert size={14} />{tr('issuesCount', { n: totalIssues })}</div>
      ) : (
        <div className="review-status v2-wiz-status ok"><CircleCheck size={14} />{tr('validationPassed')}</div>
      )}
    </div>
  )
}

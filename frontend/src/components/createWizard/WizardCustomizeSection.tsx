import { Check, ChevronRight, Copy } from 'lucide-react'
import React, { useState } from 'react'
import type { ParsedAppError } from '../../i18n'
import { I18nKey, t } from '../../i18n'
import {
  AUTO_RESOLUTION_OPTION,
  buildResolutionOptions,
  supportsAutoResolution,
} from '../../lib/displayResolution'
import {
  findGPU,
  formatMemory,
  FullscreenDisplayPreset,
  gpuCompatHint,
  gpuOptionValue,
  guestLangOptions,
  hidpiLooksLike,
  hostDisplayAdvice,
  hostDisplayDesc,
  MEMORY_MARKS,
  parseMemoryGB,
  recommendedCPUs,
  recommendedMemoryGB,
  memorySafeLimitGB,
  shortGPUName,
  sshCommand,
  defaultGuestLang,
} from '../../lib/format'
import type {
  CreateOpts,
  HostReport,
  Locale,
  ValidationIssue,
  VMNetworkPlan,
  VMNetworkSettings,
} from '../../types'
import { Button, IconButton } from '../../ui/controls'
import {
  NumberField,
  OptionCards,
  PopupSelect,
  RangeField,
  ScreenArt,
  Segmented,
  SetGroup,
  SetRow,
  Switch,
} from '../../ui/settings'
import { NetworkErrorNotice } from '../NetworkErrorNotice'
import { hostCapabilities } from '../../lib/hostCapabilities'
import { PhysicalTarget } from './PhysicalTarget'
import { NpcapDependency } from '../NpcapDependency'

interface Props {
  locale: Locale
  host: HostReport
  opts: CreateOpts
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
  checking: boolean
  command: string
  issues: ValidationIssue[]
  startLocked: boolean
  onPatchOpts: (patch: Partial<CreateOpts>) => void
  onChangeGraphics: (graphics: CreateOpts['graphics']) => void
  onSelectResolution: (value: string) => void
  onToggleBorderless: (borderless: boolean) => void
  onNetworkMode: (mode: 'off' | 'nat' | 'bridge' | 'proxy') => void
  onDependencyBusy: (busy: boolean) => void
  onDependencyInstalled: () => void
  onPickDir: () => void
}

const resArt = (r: string) => {
  const m = /^(\d+)\s*[x×]\s*(\d+)$/i.exec(r)
  return m ? <ScreenArt w={Number(m[1])} h={Number(m[2])} /> : <ScreenArt w={16} h={10} />
}

export const WizardCustomizeSection: React.FC<Props> = ({
  locale,
  host,
  opts,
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
  checking,
  command,
  issues,
  startLocked,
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
  const [copied, setCopied] = useState(false)

  const realGPUs = (host.gpus ?? []).filter((g) => g.kind !== 'virtual')
  const selectedGPU = findGPU(host, opts.gpu)
  const selectedGPUHint = gpuCompatHint(locale, selectedGPU)
  const threads = Math.max(host.logical_cpus || 0, 1)
  const cpuRec = recommendedCPUs(host)
  const memRec = recommendedMemoryGB(host)
  const memSafe = memorySafeLimitGB(host)
  const memMax = Math.max(Math.floor((host.total_ram_gb || 16) * 0.85), memRec, 4)
  const memGB = Math.round(parseMemoryGB(opts.memory) ?? memRec)
  const dirIssue = issues.find((i) => i.field === 'dir')?.message

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch (e) {
      console.warn('[wizard] clipboard write failed:', e)
    }
  }

  return (
    <div className="v2-wiz-custom-body">
      <SetGroup title={tr('step2')}>
        <SetRow
          title={tr('vcpus')}
          desc={(opts.cpus ?? 0) > threads - 2 && threads > 2
            ? <span className="warn-text">{tr('cpuOverHint')}</span>
            : tr('cpuRecHint', { rec: cpuRec, n: threads })}
          block={
            <RangeField
              label={tr('vcpus')}
              value={opts.cpus ?? cpuRec}
              min={1}
              max={threads}
              unit={tr('coresUnit')}
              onChange={(cpus) => onPatchOpts({ cpus })}
              recommend={[Math.min(4, cpuRec), cpuRec]}
              warnFrom={threads > 2 ? threads - 1 : undefined}
              marks={[1, 2, 4, 6, 8, 12, 16, 24, 32, 48, 64].concat(threads).map((n) => ({ value: n, label: String(n) }))}
            />
          }
        />
        <SetRow
          title={tr('guestMemory')}
          desc={memGB > memSafe
            ? <span className="warn-text">{tr('memOverHint')}</span>
            : host.commit_avail_gb > 0
              ? tr('memCommitHint', { avail: host.commit_avail_gb.toFixed(1), rec: memRec })
              : tr('memRecHint', { rec: memRec, n: host.total_ram_gb.toFixed(0) })}
          block={
            <RangeField
              label={tr('guestMemory')}
              value={memGB}
              min={2}
              max={memMax}
              unit="GB"
              onChange={(gb) => onPatchOpts({ memory: `${gb}G` })}
              recommend={[Math.min(4, memRec), memRec]}
              warnFrom={memSafe + 1}
              marks={MEMORY_MARKS.concat(memMax).map((n) => ({ value: n, label: String(n) }))}
            />
          }
        />
      </SetGroup>

      <SetGroup title={tr('step3')}>
        {opts.source_mode !== 'disk' && hostCapabilities(host).raw_disk && (
          <PhysicalTarget locale={locale} opts={opts} onChange={onPatchOpts} />
        )}
        {opts.physical_disk_id ? null : opts.source_mode !== 'disk' ? (
          <SetRow
            title={tr('diskSize')}
            desc={tr('diskSizeHint')}
            control={
              <Segmented
                label={tr('diskSize')}
                value={opts.disk_size}
                onChange={(disk_size) => onPatchOpts({ disk_size })}
                options={Array.from(new Set(['64G', '128G', '256G', '512G', opts.disk_size ?? '128G'])).map((v) => ({ value: v, label: formatMemory(v) }))}
              />
            }
          />
        ) : (
          <SetRow
            title={tr('diskMode')}
            control={
              <Segmented
                label={tr('diskMode')}
                value={opts.disk_mode}
                onChange={(disk_mode) => onPatchOpts({ disk_mode })}
                options={[
                  { value: 'copy' as const, label: tr('diskModeCopy') },
                  { value: 'in-place' as const, label: tr('diskModeInPlace') },
                ]}
              />
            }
          />
        )}
        <SetRow
          title={tr('diskController')}
          desc={tr('diskControllerNvmeHint')}
          control={
            <Segmented
              label={tr('diskController')}
              value={opts.disk_controller ?? 'nvme'}
              onChange={(disk_controller) => onPatchOpts({ disk_controller })}
              options={[
                { value: 'nvme' as const, label: 'NVMe' },
                { value: 'ahci' as const, label: 'SATA' },
                ...(opts.source_mode === 'disk' ? [{ value: 'virtio' as const, label: 'VirtIO' }] : []),
              ]}
            />
          }
        />
        <SetRow
          title={tr('vmDir')}
          desc={opts.dir ? <span className="mono path-text" title={opts.dir}>{opts.dir}</span> : tr('summaryDefaultDir')}
          error={dirIssue}
          control={
            <div className="hstack">
              {opts.dir && <Button variant="ghost" onClick={() => onPatchOpts({ dir: '' })}>{tr('useDefault')}</Button>}
              <Button onClick={onPickDir}>{tr('wizChooseFile')}</Button>
            </div>
          }
        />
      </SetGroup>

      <SetGroup title={tr('groupGraphics')}>
        <SetRow
          title={tr('graphicsBackend')}
          desc={opts.graphics === 'vmware-svga' ? tr('graphicsSvgaDesc') : tr('graphicsReimsDesc')}
          control={
            <Segmented
              label={tr('graphicsBackend')}
              value={opts.graphics}
              onChange={onChangeGraphics}
              options={[
                { value: 'reims-vgpu' as const, label: tr('graphicsReimsShort') },
                { value: 'vmware-svga' as const, label: tr('graphicsSvgaShort') },
              ]}
            />
          }
        />
        <SetRow
          title={tr('gpuSelect')}
          disabled={opts.graphics !== 'reims-vgpu'}
          reason={tr('gpuSvgaReason')}
          desc={
            realGPUs.length === 0 ? (
              <span className="warn-text">{tr('gpuUnavailableHint')}</span>
            ) : selectedGPUHint ? (
              <span className="warn-text">
                {selectedGPUHint}{' '}
                <button type="button" className="link-btn" onClick={() => onChangeGraphics('vmware-svga')}>
                  {tr('gpuSwitchSvga')}
                </button>
              </span>
            ) : undefined
          }
          control={
            <PopupSelect
              id="vm-gpu"
              label={tr('gpuSelect')}
              value={opts.gpu}
              onChange={(gpu) => onPatchOpts({ gpu })}
              options={[
                { value: 'auto', label: tr('gpuAutoTitle'), detail: host.recommended_gpu ? shortGPUName(host.recommended_gpu.name) : undefined },
                ...realGPUs.map((g) => ({
                  value: gpuOptionValue(g, realGPUs),
                  label: shortGPUName(g.name),
                  detail:
                    g.compat === 'unsupported'
                      ? tr('gpuCompatUnsupported')
                      : g.compat === 'warn'
                        ? tr('gpuCompatWarn')
                        : g.vulkan_version
                          ? `Vulkan ${g.vulkan_version}`
                          : undefined,
                })),
              ]}
            />
          }
        />
        <SetRow
          title={tr('resolution')}
          disabled={opts.graphics !== 'reims-vgpu'}
          reason={tr('gpuSvgaReason')}
          desc={[hostDisplayDesc(host, tr), !opts.borderless ? hostDisplayAdvice(host, tr, windowPresets) : undefined].filter(Boolean).join(' · ') || undefined}
          block={
            <OptionCards
              label={tr('resolution')}
              value={supportsAutoResolution(opts.graphics) && opts.auto_resolution ? AUTO_RESOLUTION_OPTION : opts.resolution}
              onChange={onSelectResolution}
              options={buildResolutionOptions({
                graphics: opts.graphics,
                autoPreset,
                activePresets,
              }).map((item) => {
                const p = item.preset!
                if (item.kind === 'auto') {
                  return {
                    value: item.value,
                    title: tr('resAuto'),
                    sub: tr('resAutoSub', { res: p.label }),
                    art: resArt(p.resolution),
                    badges: [
                      p.hidpi ? tr('hidpiPresetBadge') : '',
                      p.scaleBadge ?? '',
                      tr('recommendedBadge'),
                    ].filter(Boolean),
                  }
                }
                return {
                  value: item.value,
                  title: p.label,
                  sub: p.hidpi ? hidpiLooksLike(p.resolution, tr) : undefined,
                  art: resArt(p.resolution),
                  badges: [
                    p.hidpi ? tr('hidpiPresetBadge') : '',
                    p.scaleBadge ?? '',
                    p.native ? tr('resNativeBadge') : '',
                    p.scaleToFit ? tr('resScaleToFitWindow') : '',
                    p.recommended ? tr('recommendedBadge') : '',
                  ].filter(Boolean),
                }
              })}
            />
          }
        />
        <SetRow
          title={tr('displays')}
          disabled={opts.graphics !== 'reims-vgpu'}
          reason={tr('gpuSvgaReason')}
          control={
            <Segmented
              label={tr('displays')}
              value={opts.displays}
              onChange={(displays) => onPatchOpts({ displays })}
              options={[1, 2, 3, 4].map((d) => ({ value: d, label: String(d) }))}
            />
          }
        />
        <SetRow
          title={tr('fullscreenLaunch')}
          desc={opts.borderless ? tr('fullscreenDecoupledHint') : tr('fullscreenLaunchHint')}
          control={
            <Switch
              label={tr('fullscreenLaunch')}
              checked={!!opts.borderless}
              onChange={onToggleBorderless}
            />
          }
        />
      </SetGroup>

      <SetGroup title={tr('wizOptions')}>
        <SetRow
          title={tr('networkTitle')}
          desc={opts.source_mode === 'offline' && networkMode === 'off' ? tr('networkOfflineHint') : tr('bridgeModeDesc')}
          control={
            <Segmented
              label={tr('networkTitle')}
              value={networkMode}
              wide
              onChange={onNetworkMode}
              options={[
                { value: 'off', label: tr('off') },
                { value: 'nat', label: tr('networkNAT') },
                { value: 'bridge', label: tr('networkBridge') },
                { value: 'proxy', label: tr('networkProxy') },
              ]}
            />
          }
        />
        {networkMode === 'bridge' && (
          <SetRow
            title={tr('bridgeUplink')}
            desc={tr('bridgeUplinkHint')}
            block={
              <div className="bridge-adapters" role="radiogroup" aria-label={tr('bridgeUplink')}>
                <NetworkErrorNotice error={networkError} locale={locale} />
                {networkAdapters === null && !networkError && <span className="muted">{tr('bridgeLoading')}</span>}
                {networkAdapters?.map((adapter) => (
                  <label key={adapter.guid} className="bridge-adapter">
                    <input
                      type="radio"
                      name="create-bridge-uplink"
                      checked={opts.uplink_guid === adapter.guid}
                      disabled={adapter.status !== 'Up'}
                      onChange={() => onPatchOpts({ uplink_guid: adapter.guid })}
                    />
                    <span>
                      <strong>{adapter.name}</strong>
                      <span className="srow-desc">{adapter.description}</span>
                      <span className="srow-desc">{tr(adapter.status === 'Up' ? 'bridgeConnected' : 'bridgeDisconnected')} · {adapter.speed}</span>
                    </span>
                  </label>
                ))}
                {networkAdapters?.length === 0 && <span className="muted">{tr('bridgeNoAdapters')}</span>}
              </div>
            }
          />
        )}
        {networkMode === 'bridge' && (
          <>
            <NpcapDependency
              plan={networkPlan}
              locale={locale}
              disabled={checking}
              onBusy={onDependencyBusy}
              onInstalled={onDependencyInstalled}
            />
            {networkPlanning && <div className="srow-desc" role="status">{tr('bridgePlanPending')}</div>}
            <NetworkErrorNotice error={networkPlanError} locale={locale} />
          </>
        )}
        {networkMode === 'proxy' && (
          <>
            <SetRow title={tr('proxyGatewayTitle')} desc={tr('proxyModeHint')} />
            {(networkPlanning || networkPlanError) && (
              <div className="srow">
                {networkPlanning && <div className="srow-desc" role="status">{tr('proxyPlanPending')}</div>}
                <NetworkErrorNotice error={networkPlanError} locale={locale} />
              </div>
            )}
          </>
        )}
        <SetRow
          title={tr('sshForward')}
          desc={(opts.ssh_port ?? 0) > 0 ? <code className="inline-code">{sshCommand(opts.ssh_port ?? 0)}</code> : tr('sshOffDesc')}
          disabled={networkMode !== 'nat'}
          reason={tr(networkMode === 'bridge' || networkMode === 'proxy' ? 'sshNeedsNAT' : 'sshNeedsNetwork')}
          control={
            <div className="hstack">
              {(opts.ssh_port ?? 0) > 0 && (
                <NumberField label={tr('sshPort')} value={opts.ssh_port ?? 0} min={1} max={65535} onChange={(ssh_port) => onPatchOpts({ ssh_port })} />
              )}
              <Switch label={tr('sshForward')} checked={(opts.ssh_port ?? 0) > 0} onChange={(on) => onPatchOpts({ ssh_port: on ? 2222 : 0 })} />
            </div>
          }
        />
        <SetRow
          title={tr('guestLangShort')}
          desc={tr('guestLangHint')}
          control={
            <PopupSelect
              id="vm-guest-lang"
              label={tr('guestLangShort')}
              value={opts.guest_lang || defaultGuestLang(locale)}
              onChange={(guest_lang) => onPatchOpts({ guest_lang })}
              options={guestLangOptions(locale)}
            />
          }
        />
        <SetRow
          title={tr('enableAudio')}
          control={<Switch label={tr('enableAudio')} checked={!!opts.audio} onChange={(audio) => onPatchOpts({ audio })} />}
        />
        {captureSupported && (
          <SetRow
            title={tr('captureInput')}
            desc={tr('captureInputHint')}
            control={<Switch label={tr('captureInput')} checked={!!opts.capture} onChange={(capture) => onPatchOpts({ capture })} />}
          />
        )}
        <SetRow
          title={tr('enableLogs')}
          control={<Switch label={tr('enableLogs')} checked={!!opts.logs} onChange={(logs) => onPatchOpts({ logs })} />}
        />
        <SetRow
          title={tr('startAfterCreate')}
          disabled={startLocked}
          control={<Switch label={tr('startAfterCreate')} checked={!!opts.start || startLocked} disabled={startLocked} onChange={(start) => onPatchOpts({ start })} />}
        />
      </SetGroup>

      <details className="review-cmd">
        <summary><ChevronRight size={14} />{tr('commandToggle')}</summary>
        <div className="review-cmd-body">
          <span className="hint">{tr('commandToggleHint')}</span>
          {(opts.network_mode === 'bridge' || opts.network_mode === 'proxy') && (
            <span className="hint">{tr(opts.network_mode === 'proxy' ? 'proxyCreateCommandHint' : 'bridgeCreateCommandHint')}</span>
          )}
          <div className="review-cmd-box">
            <div className="code">{command || '…'}</div>
            <IconButton
              small
              label={copied ? tr('toastCopied') : tr('copy')}
              icon={copied ? <Check size={14} /> : <Copy size={14} />}
              disabled={!command}
              onClick={() => void copyCommand()}
            />
          </div>
        </div>
      </details>
    </div>
  )
}

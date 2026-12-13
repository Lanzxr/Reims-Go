import React from 'react'
import { I18nKey, t } from '../../i18n'
import { formatBytes, sshCommand } from '../../lib/format'
import type { DiskCache, HostReport, Locale, SetOpts, VMDetail, VMStats } from '../../types'
import { NumberField, Segmented, SetGroup, SetRow, SetValue, Switch } from '../../ui/settings'
import { VMNetworkSettings } from '../VMNetworkSettings'
import { hostCapabilities } from '../../lib/hostCapabilities'
import { DefenderExclusionRow, DiskMaintenanceRows, useDiskMaintenance } from './disk'
import { DiskCacheRow } from './diskCache'
import { ExtraDevices } from './ExtraDevices'
import { useVMPluginSettings, VMPluginGroup } from './plugins'
import { DriveShareSection, SharedFolderSection, useDriveShares, useSharedFolders } from './sharing'

type Field = Exclude<keyof SetOpts, 'name' | 'env'>
type RowPropsFn = (f: Field) => {
  field: Field
  dirty: boolean
  onReset: () => void
  resetLabel: string
  error: string | undefined
}

const LOG_LEVELS = ['error', 'warn', 'info', 'debug', 'trace'] as const
const CUSTOM_LOG = '__custom'

interface StoragePaneProps {
  locale: Locale
  host: HostReport
  detail: VMDetail
  stats?: VMStats | null
  form: SetOpts
  base: SetOpts
  running: boolean
  busy: boolean
  changedCount: number
  diskCacheSupported: boolean
  toolsVersion: number
  disk: ReturnType<typeof useDiskMaintenance>
  drives: ReturnType<typeof useDriveShares>
  folders: ReturnType<typeof useSharedFolders>
  plugins: ReturnType<typeof useVMPluginSettings>
  dirty: (f: Field) => boolean
  reset: (f: Field) => () => void
  issueOf: (f: Field) => string | undefined
  rowProps: RowPropsFn
  set: (patch: Partial<SetOpts>) => void
  setBusy: (b: boolean) => void
  setErr: (e: string) => void
  onCopy?: (text: string) => void
  onSaved: () => void
  onDevicesChanged?: () => void
}

export const StorageSettingsPane: React.FC<StoragePaneProps> = ({
  locale,
  host,
  detail,
  stats,
  form,
  base,
  running,
  busy,
  changedCount,
  diskCacheSupported,
  toolsVersion,
  disk,
  drives,
  folders,
  plugins,
  dirty,
  reset,
  issueOf,
  rowProps,
  set,
  setBusy,
  setErr,
  onCopy,
  onSaved,
  onDevicesChanged,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const sshOn = (form.ssh_port ?? 0) > 0
  const diskControllerDesc = detail.has_installer
    ? tr('diskControllerInstallHint')
    : form.disk_controller === 'virtio'
      ? tr('diskControllerVirtioHint')
      : form.disk_controller === 'nvme'
        ? tr('diskControllerNvmeReadyHint')
        : tr('diskControllerNvmeHint')

  return (
    <>
      <SetGroup title={tr('catStorage')}>
        <SetValue title={tr('fieldDisk')} value={detail.disk} mono />
        {stats && stats.disk_virtual_bytes > 0 && (
          <SetValue
            title={tr('factDisk')}
            value={tr('diskUsageSummary', {
              actual: formatBytes(stats.disk_actual_bytes, locale),
              virtual: formatBytes(stats.disk_virtual_bytes, locale),
            })}
          />
        )}
        {stats && ((stats.disk_backing_depth ?? 0) >= 2 || stats.disk_backing_broken) && (
          <SetValue
            title={tr('factBackingChain')}
            value={
              stats.disk_backing_broken
                ? tr('diagBackingChainBroken', { depth: stats.disk_backing_depth ?? 1 })
                : tr('diagBackingChainWarn', { depth: stats.disk_backing_depth ?? 2 })
            }
          />
        )}
        <SetRow
          {...rowProps('disk_controller')}
          title={tr('diskController')}
          desc={diskControllerDesc}
          disabled={detail.has_installer}
          reason={tr('diskControllerWarn')}
          control={
            <Segmented
              label={tr('diskController')}
              value={form.disk_controller}
              onChange={(disk_controller) => set({ disk_controller })}
              options={[
                { value: 'ahci', label: 'SATA' },
                { value: 'nvme', label: 'NVMe' },
                { value: 'virtio', label: 'VirtIO' },
              ]}
            />
          }
        />
        <DiskCacheRow
          locale={locale}
          value={(form.disk_cache as DiskCache) || 'default'}
          dirty={dirty('disk_cache')}
          supported={diskCacheSupported}
          reason={tr('diskCacheRequiresRuntime')}
          onReset={reset('disk_cache')}
          resetLabel={tr('resetField')}
          error={issueOf('disk_cache')}
          onChange={(disk_cache) => set({ disk_cache })}
        />
        <DiskMaintenanceRows locale={locale} running={running} state={disk} onCopy={onCopy} />
        {hostCapabilities(host).defender && host.defender_realtime_active && (
          <DefenderExclusionRow locale={locale} dataRoot={host.data_root} onCopy={onCopy} onError={setErr} />
        )}
      </SetGroup>
      <ExtraDevices key={detail.name} name={detail.name} locale={locale} running={running || detail.state === 'paused'}
        disabled={busy || detail.state === 'suspended'} stagedDirty={changedCount > 0} onBusy={setBusy} onSaved={onDevicesChanged} />
      <DriveShareSection locale={locale} detail={detail} state={drives} toolsVersion={toolsVersion} />
      <SharedFolderSection locale={locale} detail={detail} state={folders} toolsVersion={toolsVersion} />
      <VMNetworkSettings
        name={detail.name}
        locale={locale}
        running={running}
        disabled={busy}
        stagedDirty={changedCount > 0}
        pluginRefresh={plugins.saveTick}
        onBusy={setBusy}
        onSaved={onSaved}
      />
      {detail.network_mode === 'proxy' && <VMPluginGroup locale={locale} group="network" state={plugins} />}
      <SetGroup>
        <SetRow
          {...rowProps('ssh_port')}
          title={tr('sshForward')}
          desc={sshOn ? <code className="inline-code">{sshCommand(form.ssh_port ?? 0)}</code> : tr('sshOffDesc')}
          disabled={!form.network}
          reason={tr(detail.network_mode === 'bridge' || detail.network_mode === 'proxy' ? 'sshNeedsNAT' : 'sshNeedsNetwork')}
          control={
            <div className="hstack">
              {sshOn && (
                <NumberField label={tr('sshPort')} value={form.ssh_port ?? 0} min={1} max={65535} onChange={(ssh_port) => set({ ssh_port })} />
              )}
              <Switch
                label={tr('sshForward')}
                checked={sshOn}
                onChange={(on) => set({ ssh_port: on ? (base.ssh_port || 2222) : 0 })}
              />
            </div>
          }
        />
      </SetGroup>
    </>
  )
}

interface InputAudioPaneProps {
  locale: Locale
  host: HostReport
  detail: VMDetail
  form: SetOpts
  plugins: ReturnType<typeof useVMPluginSettings>
  rowProps: RowPropsFn
  set: (patch: Partial<SetOpts>) => void
}

export const InputAudioSettingsPane: React.FC<InputAudioPaneProps> = ({
  locale,
  host,
  detail,
  form,
  plugins,
  rowProps,
  set,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const hostAudio = host.audio
  const audioOutSummary = hostAudio
    ? hostAudio.output_count > 0
      ? `${hostAudio.output_count}${hostAudio.output_devices?.length ? ` · ${hostAudio.output_devices.slice(0, 2).join(', ')}` : ''}`
      : tr('hostAudioMissingOut')
    : '—'
  const audioInSummary = hostAudio
    ? hostAudio.input_count > 0
      ? `${hostAudio.input_count}${hostAudio.input_devices?.length ? ` · ${hostAudio.input_devices.slice(0, 2).join(', ')}` : ''}`
      : tr('hostAudioMissingIn')
    : '—'

  return (
    <>
      {detail.capture_supported && (
        <SetGroup title={tr('catInput')}>
          <SetRow
            {...rowProps('capture')}
            title={tr('captureInput')}
            desc={tr('captureInputHint')}
            control={<Switch label={tr('captureInput')} checked={!!form.capture} onChange={(capture) => set({ capture })} />}
          />
        </SetGroup>
      )}
      <VMPluginGroup locale={locale} group="keyboard" state={plugins} />
      <SetGroup title={tr('catAudio')} note={tr('audioTroubleshootNote')}>
        <SetRow
          {...rowProps('audio')}
          title={tr('enableAudio')}
          desc={tr('audioDesc')}
          control={<Switch label={tr('enableAudio')} checked={!!form.audio} onChange={(audio) => set({ audio })} />}
        />
        <SetRow
          {...rowProps('audio_backend')}
          title={tr('audioBackendTitle')}
          desc={tr('audioBackendDesc')}
          disabled={!form.audio}
          reason={tr('audioDisabledReason')}
          control={
            <Segmented
              label={tr('audioBackendTitle')}
              value={form.audio_backend || 'auto'}
              onChange={(audio_backend) => set({ audio_backend })}
              options={[
                { value: 'auto', label: tr('audioBackendAuto') },
                { value: 'dsound', label: tr('audioBackendDsound') },
                { value: 'none', label: tr('audioBackendNone') },
                ...(['auto', 'dsound', 'none'].includes(form.audio_backend || 'auto') ? [] : [{ value: form.audio_backend as string, label: form.audio_backend as string }]),
              ]}
            />
          }
        />
        {hostAudio && (
          <>
            <SetValue title={tr('hostAudioOutput')} value={audioOutSummary} />
            <SetValue title={tr('hostAudioInput')} value={audioInSummary} />
          </>
        )}
      </SetGroup>
    </>
  )
}

interface AdvancedPaneProps {
  locale: Locale
  form: SetOpts
  customLog: boolean
  setCustomLog: (v: boolean) => void
  rowProps: RowPropsFn
  set: (patch: Partial<SetOpts>) => void
}

export const AdvancedSettingsPane: React.FC<AdvancedPaneProps> = ({
  locale,
  form,
  customLog,
  setCustomLog,
  rowProps,
  set,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  return (
    <>
      <SetGroup title={tr('catLogs')}>
        <SetRow
          {...rowProps('logs')}
          title={tr('enableLogs')}
          control={<Switch label={tr('enableLogs')} checked={!!form.logs} onChange={(logs) => set({ logs })} />}
        />
        <SetRow
          {...rowProps('log_level')}
          title={tr('logLevel')}
          desc={tr('logLevelDesc')}
          block={
            <div className="stack-2">
              <Segmented
                label={tr('logLevel')}
                value={customLog ? CUSTOM_LOG : (form.log_level || 'info')}
                onChange={(v) => {
                  if (v === CUSTOM_LOG) { setCustomLog(true); return }
                  setCustomLog(false)
                  set({ log_level: v })
                }}
                options={[...LOG_LEVELS.map((l) => ({ value: l as string, label: l })), { value: CUSTOM_LOG, label: tr('logLevelCustom') }]}
              />
              {customLog && (
                <input
                  className="input rg-p-input mono"
                  aria-label={tr('logLevel')}
                  placeholder="info,reims=debug"
                  value={form.log_level ?? ''}
                  onChange={(e) => set({ log_level: e.target.value })}
                />
              )}
            </div>
          }
        />
      </SetGroup>
      <SetGroup title={tr('groupQemu')}>
        <SetRow
          {...rowProps('stop_timeout')}
          title={tr('stopTimeout')}
          desc={tr('stopTimeoutHint')}
          control={
            <NumberField
              label={tr('stopTimeout')}
              value={form.stop_timeout ?? 90}
              min={0}
              max={3600}
              unit={tr('secondsUnit')}
              onChange={(stop_timeout) => set({ stop_timeout })}
            />
          }
        />
        <SetRow
          {...rowProps('extra_args')}
          title={tr('extraArgs')}
          desc={tr('extraArgsDesc')}
          block={
            <input
              className="input rg-p-input mono"
              aria-label={tr('extraArgs')}
              value={form.extra_args ?? ''}
              onChange={(e) => set({ extra_args: e.target.value })}
            />
          }
        />
      </SetGroup>
    </>
  )
}

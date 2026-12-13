import { CircleAlert, Cpu, HardDrive, Info, Keyboard, LucideIcon, Monitor, Wrench } from 'lucide-react'
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import '../i18n/domains/settings.gen'
import '../i18n/domains/vm.gen'
import { I18nKey, parseAppError, t } from '../i18n'
import {
  buildSettingsSaveDiff,
  countChangedSettingsFields,
  deriveSettingsResolutionState,
  expandTouchedSettingsFields,
  isImmediateAspectLockOnlySave,
  normalizeResolution,
  reconcileSettingsFormOnBaseChange,
} from '../lib/displayResolution'
import { GUEST_LANG_PRESETS, guestLangOptions, parseMemoryGB } from '../lib/format'
import { shortcut, isShortcut } from '../lib/shortcuts'
import { hostCapabilities } from '../lib/hostCapabilities'
import { findOptimization } from '../lib/optimizations'
import { useVMStats } from '../lib/vmStats'
import {
  DiskCache,
  HostReport,
  Locale,
  Optimization,
  SetOpts,
  ValidationIssue,
  VMAffinityStatus,
  VMDetail,
  VMStats,
} from '../types'
import { Button } from '../ui/controls'
import { Modal } from '../ui/dialog'
import { PopupSelect, SetGroup, SetRow, SetValue } from '../ui/settings'
import type { ToastInput } from '../ui/toast'
import { api } from '../wails'
import { ComputeSettingsPane } from './vmSettings/ComputeSettingsPane'
import { DisplaySettingsPane } from './vmSettings/DisplaySettingsPane'
import { useDiskMaintenance } from './vmSettings/disk'
import { useVMPluginSettings, VMPluginGroup } from './vmSettings/plugins'
import { useDriveShares, useSharedFolders, WritableFolderDialog } from './vmSettings/sharing'
import { SMBIOSDialog, SMBIOSSection, useSMBIOS } from './vmSettings/smbios'
import {
  AdvancedSettingsPane,
  InputAudioSettingsPane,
  StorageSettingsPane,
} from './vmSettings/StorageInputAdvancedPanes'
import { useTargetDisplay } from './vmSettings/targetDisplay'
import { GuestTimezoneRow, useGuestTimezone } from './vmSettings/timezone'

type Cat = 'general' | 'compute' | 'display' | 'storage' | 'input' | 'advanced'

const CATS: { id: Cat; label: I18nKey; icon: LucideIcon; hasLiveControls?: boolean }[] = [
  { id: 'general', label: 'catGeneral', icon: Info, hasLiveControls: true },
  { id: 'compute', label: 'catCompute', icon: Cpu, hasLiveControls: true },
  { id: 'display', label: 'catGraphics', icon: Monitor, hasLiveControls: true },
  { id: 'storage', label: 'catStorageNet', icon: HardDrive, hasLiveControls: true },
  { id: 'input', label: 'catInputAudio', icon: Keyboard },
  { id: 'advanced', label: 'catAdvanced', icon: Wrench },
]

type Field = Exclude<keyof SetOpts, 'name' | 'env'>

const FIELD_CAT: Record<Field, Cat> = {
  guest_lang: 'general',
  cpus: 'compute',
  memory: 'compute',
  nested_virt: 'compute',
  graphics: 'display',
  gpu: 'display',
  resolution: 'display',
  auto_resolution: 'display',
  displays: 'display',
  borderless: 'display',
  lock_aspect_ratio: 'display',
  disk_controller: 'storage',
  disk_cache: 'storage',
  network: 'storage',
  ssh_port: 'storage',
  capture: 'input',
  audio: 'input',
  audio_backend: 'input',
  logs: 'advanced',
  log_level: 'advanced',
  stop_timeout: 'advanced',
  extra_args: 'advanced',
}
const FIELDS = Object.keys(FIELD_CAT) as Field[]
const LOG_LEVELS = ['error', 'warn', 'info', 'debug', 'trace'] as const

const normPath = (s: string | undefined) => (s ?? '').replace(/\//g, '\\').toLowerCase()

function same(field: Field, a: SetOpts[Field], b: SetOpts[Field]): boolean {
  switch (field) {
    case 'memory': return parseMemoryGB(a as string) === parseMemoryGB(b as string)
    case 'gpu': return normPath(a as string) === normPath(b as string)
    case 'resolution': return normalizeResolution(a as string) === normalizeResolution(b as string)
    case 'log_level':
    case 'extra_args':
    case 'audio_backend':
    case 'disk_cache':
    case 'guest_lang': return String(a ?? '').trim() === String(b ?? '').trim()
    default: return a === b
  }
}

function baseline(detail: VMDetail, host: HostReport): SetOpts {
  const icd = (host.gpus ?? []).find((g) => normPath(g.vulkan_icd) === normPath(detail.gpu))?.vulkan_icd
  return {
    name: detail.name,
    cpus: detail.cpus,
    memory: detail.memory,
    nested_virt: detail.nested_virt,
    graphics: detail.graphics,
    displays: detail.displays || 1,
    disk_controller: detail.disk_controller,
    disk_cache: (detail.disk_cache as DiskCache) || 'default',
    resolution: detail.resolution,
    auto_resolution: !!detail.auto_resolution,
    borderless: detail.borderless,
    lock_aspect_ratio: !!detail.lock_aspect_ratio,
    ...(detail.capture_supported ? { capture: detail.capture } : {}),
    gpu: icd ?? (detail.gpu || 'auto'),
    logs: detail.logs,
    log_level: detail.log_level,
    audio: detail.audio,
    audio_backend: detail.audio_backend || 'auto',
    network: detail.network,
    ssh_port: detail.ssh_port,
    stop_timeout: detail.stop_timeout,
    extra_args: detail.extra_args,
    guest_lang: detail.guest_lang || 'en-US:0',
  }
}

interface Props {
  locale: Locale
  detail: VMDetail
  driverID: string
  stats?: VMStats | null
  host: HostReport
  fixedModeSupported?: boolean
  diskCacheSupported?: boolean
  aspectLockSupported?: boolean
  optimizations?: Optimization[]
  running: boolean
  onCopy?: (text: string) => void
  onDiskChanged?: () => void
  onOpenAffinity?: () => void
  affinityVersion?: number
  /** Re-probe the host, e.g. after Windows' processor scheduling may have changed. */
  onHostChanged?: () => void
  onToast: (toast: ToastInput) => void
  onClose: () => void
  onSaved: (immediate?: boolean) => void
}

export const SettingsModal: React.FC<Props> = ({
  locale,
  detail,
  driverID,
  stats,
  host,
  fixedModeSupported = false,
  diskCacheSupported = false,
  aspectLockSupported = false,
  optimizations,
  running,
  onCopy,
  onDiskChanged,
  onOpenAffinity,
  affinityVersion = 0,
  onHostChanged,
  onToast,
  onClose,
  onSaved,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const irqOpt = findOptimization(optimizations, 'kernel_irqchip')
  const base = useMemo(() => baseline(detail, host), [detail, host])

  const [cat, setCat] = useState<Cat>('compute')
  const [busy, setBusy] = useState(false)
  const [issues, setIssues] = useState<ValidationIssue[]>([])
  const [err, setErr] = useState('')
  const [form, setForm] = useState<SetOpts>(base)
  const [affinityStatus, setAffinityStatus] = useState<VMAffinityStatus | null>(null)
  const [openingSched, setOpeningSched] = useState(false)
  const [forceCustomRes, setCustomRes] = useState(false)
  const [customLog, setCustomLog] = useState(!!form.log_level && !(LOG_LEVELS as readonly string[]).includes(form.log_level))

  const liveStats = useVMStats(driverID, detail.name, running) ?? stats
  const toolsConnected = liveStats?.guest_tools_connected ?? detail.guest_tools_connected ?? false
  const toolsVersion = toolsConnected ? liveStats?.guest_tools_agent_version ?? detail.guest_tools_agent_version ?? 0 : 0

  const drives = useDriveShares(detail.name)
  const folders = useSharedFolders(detail.name, locale)
  const smbios = useSMBIOS(detail, running)
  const plugins = useVMPluginSettings(`${driverID}:${detail.name}`, setErr)
  const disk = useDiskMaintenance({ locale, driverID, vm: detail.name, diskPath: detail.disk, running, stats, onError: setErr, onDiskChanged })
  const timezone = useGuestTimezone(driverID, detail.name, running, cat === 'general')
  const display = useTargetDisplay({
    locale,
    driverID,
    vm: detail.name,
    running,
    host,
    shown: cat === 'display',
    onToast,
    isBlocked: () => busy || timezone.isWriting(),
  })

  const { displayBusy, displayProfile } = display
  const tzBusy = timezone.tzBusy
  const pane = useRef<HTMLDivElement>(null)

  const resState = deriveSettingsResolutionState({ form, displayProfile, fixedModeSupported, forceCustomRes })
  const { resBad } = resState

  const vmIdentity = `${driverID}:${detail.name}`
  const vmIdentityRef = useRef(vmIdentity)
  const touchedFieldsRef = useRef<Set<Field>>(new Set())

  useEffect(() => {
    const prevKey = vmIdentityRef.current
    vmIdentityRef.current = vmIdentity
    if (prevKey !== vmIdentity) {
      touchedFieldsRef.current.clear()
      setIssues([])
      setErr('')
      setCustomRes(false)
      setCustomLog(!!base.log_level && !(LOG_LEVELS as readonly string[]).includes(base.log_level))
    } else {
      const touched = touchedFieldsRef.current
      if (!touched.has('resolution') && !touched.has('auto_resolution')) setCustomRes(false)
      if (!touched.has('log_level')) setCustomLog(!!base.log_level && !(LOG_LEVELS as readonly string[]).includes(base.log_level))
    }
    setForm((cur) => reconcileSettingsFormOnBaseChange({
      previousVMKey: prevKey,
      nextVMKey: vmIdentity,
      form: cur,
      base,
      touchedFields: touchedFieldsRef.current,
    }).form)
  }, [base, vmIdentity])

  useEffect(() => {
    setForm((f) => {
      if (!detail.capture_supported) return f.capture === undefined ? f : { ...f, capture: undefined }
      return f.capture === undefined ? { ...f, capture: detail.capture } : f
    })
  }, [detail.capture_supported, detail.capture])

  const set = (patch: Partial<SetOpts>) => {
    const touched = expandTouchedSettingsFields(Object.keys(patch)) as Field[]
    for (const f of touched) touchedFieldsRef.current.add(f)
    setForm((f) => ({ ...f, ...patch }))
    setIssues((list) => list.filter((i) => !touched.includes(i.field as Field)))
  }

  const dirty = (f: Field) => (f === 'capture' && !detail.capture_supported ? false : !same(f, form[f], base[f]))

  const reset = (f: Field) => () => {
    const toClear = expandTouchedSettingsFields([f]) as Field[]
    for (const field of toClear) touchedFieldsRef.current.delete(field)
    setForm((cur) => {
      const next = { ...cur }
      for (const field of toClear) {
        ;(next as unknown as Record<string, unknown>)[field] = (base as unknown as Record<string, unknown>)[field]
      }
      return next
    })
    setIssues((list) => list.filter((i) => !toClear.includes(i.field as Field)))
    if (f === 'resolution' || f === 'auto_resolution' || f === 'borderless') setCustomRes(false)
    if (f === 'log_level') setCustomLog(!!base.log_level && !(LOG_LEVELS as readonly string[]).includes(base.log_level))
  }

  const changed = FIELDS.filter(dirty)
  const changedCount = countChangedSettingsFields(changed)
  const changedIn = (c: Cat) => countChangedSettingsFields(changed.filter((f) => FIELD_CAT[f] === c))
  const issueOf = (f: Field) => issues.find((i) => i.field === f)?.message
  const issueIn = (c: Cat) => issues.some((i) => FIELD_CAT[i.field as Field] === c) || (c === 'display' && resBad)
  const strayIssues = issues.filter((i) => !(i.field in FIELD_CAT))
  const localBlock = resBad

  const rowProps = (f: Field) => ({
    field: f,
    dirty: dirty(f),
    onReset: reset(f),
    resetLabel: tr('resetField'),
    error: issueOf(f),
  })

  useEffect(() => {
    if (issues.length === 0) return
    const el = pane.current?.querySelector<HTMLElement>('[data-error]')
    el?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [issues, cat])

  const affinitySupported = hostCapabilities(host).cpu_affinity
  useEffect(() => {
    if (!affinitySupported) return
    let active = true
    api.GetVMAffinity(driverID, detail.name)
      .then((st) => { if (active) setAffinityStatus(st) })
      .catch((e) => console.warn('[settings] GetVMAffinity failed:', e))
    return () => { active = false }
  }, [driverID, detail.name, running, affinityVersion, affinitySupported])

  const openScheduling = async () => {
    setOpeningSched(true)
    try {
      await api.OpenProcessorScheduling()
      onHostChanged?.()
    } catch (e) {
      setErr(parseAppError(e).summary)
    } finally {
      setOpeningSched(false)
    }
  }

  const saveSessionRef = useRef(0)
  useLayoutEffect(() => () => { ++saveSessionRef.current }, [vmIdentity])

  const handleSave = async () => {
    const generation = saveSessionRef.current
    if (busy || display.isBusy() || timezone.isWriting() || changed.length === 0 || localBlock) return
    setErr('')
    setIssues([])
    setBusy(true)
    try {
      const diff = buildSettingsSaveDiff(detail.name, changed, form, base)
      const iss = await api.ValidateSet(diff)
      if (generation !== saveSessionRef.current) return
      if (iss && iss.length > 0) {
        setIssues(iss)
        const first = iss.map((i) => FIELD_CAT[i.field as Field]).find(Boolean)
        if (first) setCat(first)
        return
      }
      const immediate = isImmediateAspectLockOnlySave({
        changedFields: changed,
        running,
        nativeActive: detail.native_window_aspect_lock,
      })
      await api.ApplyVMSettings(diff)
      if (generation !== saveSessionRef.current) {
        // The write already committed on the backend; show confirmation using
        // the saved VM's running/immediate state and refresh without closing a
        // modal that may now belong to another VM.
        onToast({ kind: 'ok', title: tr(running && !immediate ? 'toastSavedNextStart' : 'toastSaved') })
        onHostChanged?.()
        return
      }
      onSaved(immediate)
    } catch (e) {
      if (generation === saveSessionRef.current) setErr(parseAppError(e).summary)
    } finally {
      if (generation === saveSessionRef.current) setBusy(false)
    }
  }

  const resetAll = () => {
    touchedFieldsRef.current.clear()
    setForm(base)
    setIssues([])
    setCustomRes(false)
    setCustomLog(!!base.log_level && !(LOG_LEVELS as readonly string[]).includes(base.log_level))
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (isShortcut(e.nativeEvent) && e.key.toLowerCase() === 's') {
      e.preventDefault()
      void handleSave()
    }
  }

  const general = (
    <>
      <SetGroup title={tr('groupMacOS')}>
        <SetRow
          {...rowProps('guest_lang')}
          title={tr('guestLangShort')}
          desc={tr('guestLangSettingsHint')}
          control={
            <PopupSelect
              label={tr('guestLangShort')}
              value={form.guest_lang || 'en-US:0'}
              onChange={(guest_lang) => set({ guest_lang })}
              options={[
                ...guestLangOptions(locale),
                ...(form.guest_lang && !GUEST_LANG_PRESETS.some((p) => p.value === form.guest_lang)
                  ? [{ value: form.guest_lang, label: form.guest_lang }]
                  : []),
              ]}
            />
          }
        />
        <GuestTimezoneRow
          locale={locale}
          detail={detail}
          hostTimezone={host.timezone}
          state={timezone}
          disabled={displayBusy || busy}
          isBlocked={() => busy || display.isBusy()}
          onToast={onToast}
          onCopy={onCopy}
        />
      </SetGroup>
      <SetGroup note={!detail.has_opencore ? tr('platformReadonly') : undefined}>
        <SetValue title={tr('vmName')} value={detail.name} />
        <SetValue title={tr('fieldKind')} value={detail.kind || '—'} />
        <SetValue title={tr('fieldCPUModel')} value={detail.cpu_model || '—'} mono />
        <SetValue title={tr('opencore')} value={detail.has_opencore ? tr('configured') : '—'} />
        <SetValue title={tr('fieldDir')} value={detail.directory} mono />
      </SetGroup>
      {detail.has_opencore && <SMBIOSSection locale={locale} state={smbios} onCopy={onCopy} />}
      <VMPluginGroup locale={locale} group="collaboration" state={plugins} />
    </>
  )

  const pages: Record<Cat, React.ReactNode> = {
    general,
    compute: (
      <ComputeSettingsPane
        locale={locale} host={host} detail={detail} form={form} base={base}
        irqOpt={irqOpt} affinityStatus={affinityStatus} openingSched={openingSched}
        onOpenAffinity={affinitySupported ? onOpenAffinity : undefined} onOpenScheduling={() => void openScheduling()}
        dirty={dirty} issueOf={issueOf} rowProps={rowProps} set={set}
      />
    ),
    display: (
      <DisplaySettingsPane
        locale={locale} host={host} detail={detail} form={form} base={base}
        running={running} busy={busy} aspectLockSupported={aspectLockSupported}
        display={display} forceCustomRes={forceCustomRes} setCustomRes={setCustomRes}
        resState={resState} dirty={dirty} reset={reset} issueOf={issueOf} rowProps={rowProps} set={set}
      />
    ),
    storage: (
      <StorageSettingsPane
        locale={locale} host={host} detail={detail} stats={stats} form={form} base={base}
        running={running} busy={busy} changedCount={changed.length} diskCacheSupported={diskCacheSupported}
        toolsVersion={toolsVersion} disk={disk} drives={drives} folders={folders} plugins={plugins}
        dirty={dirty} reset={reset} issueOf={issueOf} rowProps={rowProps} set={set}
        setBusy={setBusy} setErr={setErr} onCopy={onCopy} onSaved={() => onSaved()} onDevicesChanged={onDiskChanged}
      />
    ),
    input: (
      <InputAudioSettingsPane
        locale={locale} host={host} detail={detail} form={form}
        plugins={plugins} rowProps={rowProps} set={set}
      />
    ),
    advanced: (
      <AdvancedSettingsPane
        locale={locale} form={form} customLog={customLog} setCustomLog={setCustomLog}
        rowProps={rowProps} set={set}
      />
    ),
  }

  const activeCat = CATS.find((c) => c.id === cat)!
  const scopeLabel = running && activeCat.hasLiveControls
    ? `${tr('effectImmediate')} · ${tr('effectNextStart')}`
    : tr('effectNextStart')

  return (
    <>
      <Modal
        className="settings-dialog"
        title={tr('settingsTitle', { name: detail.name })}
        subtitle={`${tr('inspectorAdvancedEntry')} · ${tr(running ? 'state_running' : 'state_stopped')}`}
        closeLabel={tr('close')}
        dismissable={!busy && !displayBusy && !tzBusy && !folders.confirmRWFolder}
        onClose={onClose}
      >
        <div className="settings-split" onKeyDown={onKeyDown}>
          <nav className="settings-nav" aria-label={tr('settings')}>
            {CATS.map((c) => {
              const n = changedIn(c.id)
              const bad = issueIn(c.id)
              const Icon = c.icon
              return (
                <button
                  key={c.id}
                  type="button"
                  className="nav-item rg-p-nav-item"
                  aria-current={cat === c.id ? 'page' : undefined}
                  onClick={() => setCat(c.id)}
                >
                  <span className={`nav-icon-badge nav-icon-cat-${c.id}`} aria-hidden="true"><Icon size={14} /></span>
                  <span className="nav-label">{tr(c.label)}</span>
                  {bad
                    ? <CircleAlert size={14} className="nav-issue" aria-label={tr('navHasIssue')} />
                    : n > 0 && <span className="nav-count" aria-label={tr('pendingChanges', { n })}>{n}</span>}
                </button>
              )
            })}
          </nav>

          <div className="settings-pane" ref={pane}>
            <div className="settings-pane-head">
              <h2 className="settings-pane-title">{tr(activeCat.label)}</h2>
              <span className="settings-effect-pill">{scopeLabel}</span>
            </div>
            {err && <div className="notice notice-error">{err}</div>}
            {strayIssues.length > 0 && (
              <div className="notice notice-error">
                <ul>{strayIssues.map((i) => <li key={i.field + i.code}>{i.message}</li>)}</ul>
              </div>
            )}
            <div key={cat} className="pane-anim">{pages[cat]}</div>
          </div>
        </div>

        <div className="dialog-foot">
          <span className="foot-status" aria-live="polite">
            {changedCount > 0
              ? <><span className="dirty-dot" aria-hidden="true" />{tr('pendingChanges', { n: changedCount })}</>
              : <span className="muted">{tr('noChanges')}</span>}
            {changedCount > 0 && (
              <button type="button" className="link-btn" disabled={busy} onClick={resetAll}>{tr('resetAll')}</button>
            )}
          </span>
          <span className="hstack">
            <Button variant="ghost" disabled={busy || displayBusy || tzBusy} onClick={onClose}>{tr('cancel')}</Button>
            <Button variant="primary" busy={busy} disabled={displayBusy || tzBusy || changed.length === 0 || localBlock} onClick={handleSave} title={shortcut('S')}>
              {tr('save')}
            </Button>
          </span>
        </div>
        {smbios.smbiosOpen && <SMBIOSDialog locale={locale} state={smbios} onCopy={onCopy} />}
      </Modal>
      <WritableFolderDialog locale={locale} state={folders} />
    </>
  )
}

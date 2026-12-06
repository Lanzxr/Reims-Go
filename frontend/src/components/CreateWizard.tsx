import { Check, ChevronRight, CircleAlert, CircleCheck, CloudDownload, Copy, Disc3, HardDrive, LucideIcon, Package } from 'lucide-react'
import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react'
import { useNetworkPlan } from '../lib/useNetworkPlan'
import { NpcapDependency } from './NpcapDependency'
import { NetworkErrorNotice } from './NetworkErrorNotice'
import type { ParsedAppError } from '../i18n'
import '../i18n/domains/wizard.gen'
import '../i18n/domains/settings.gen'
import { I18nKey, locText, parseAppError, t } from '../i18n'
import {
  guestLangOptions,
  MEMORY_MARKS,
  controllerLabel,
  defaultGuestLang,
  findGPU,
  formatMemory,
  formatResolutionLabel,
  gpuCompatHint,
  gpuLabel,
  gpuOptionValue,
  guestLangLabel,
  memorySafeLimitGB,
  parseMemoryGB,
  recommendedCPUs,
  fullscreenDisplayPresets,
  FullscreenDisplayPreset,
  hidpiLooksLike,
  hostDisplayAdvice,
  hostDisplayDesc,
  resolveAutoDisplayPreset,
  windowDisplayPresets,
  recommendedMemoryGB,
  shortGPUName,
  sshCommand,
} from '../lib/format'
import {
  AUTO_RESOLUTION_OPTION,
  buildResolutionOptions,
  initialWizardManualResolution,
  initialWizardResolution,
  resolveEffectiveWizardOpts,
  selectWizardResolution,
  supportsAutoResolution,
  switchWizardGraphics,
  toggleWizardBorderless,
} from '../lib/displayResolution'
import { AutoInstallerProviderView, AutoInstallStartRequest, CachedInstaller, CreateOpts, DriverSummary, HostReport, Locale, ProvisionRequest, Release, Task, ValidationIssue, VMNetworkSettings } from '../types'
import { findActiveInstallerTask, findRunningRestoreTask, taskInstallerPhase, taskStopAction, taskTitle } from '../lib/tasks'
import { isMacOSDriver } from '../lib/endpoints'
import { defaultGuestDriver, hasRestoreImagePicker, restoreImageField } from '../lib/guestDrivers'
import { RestoreImageSource } from './RestoreImageSource'
import { Button, IconButton } from '../ui/controls'
import { NumberField, OptionCards, PopupSelect, RangeField, ScreenArt, Segmented, SetGroup, SetRow, Switch } from '../ui/settings'
import { Modal } from '../ui/dialog'
import { api } from '../wails'
import { AutoInstallDraftFields, defaultAutoInstallDraft, validateAutoInstallDraft } from '../lib/autoInstallDraft'
import { AutoInstallOCRStatusRow, AutoInstallPreflightFields } from './AutoInstallPanel'

const SchemaForm = lazy(() => import('./SchemaForm').then((m) => ({ default: m.SchemaForm })))

/** Reopen the wizard where the user left it (e.g. after a failed create). */
export type WizardDraft =
  | { opts: CreateOpts; step: number; manualResolution?: boolean; restoreImage?: never; name?: never }
  | { step: number; restoreImage: CachedInstaller; name: string; opts?: never; manualResolution?: never }

interface Props {
  locale: Locale
  host: HostReport
  drivers: DriverSummary[]
  fixedModeSupported?: boolean
  captureSupported?: boolean
  tasks?: Task[]
  draft?: WizardDraft | null
  autoInstallers?: AutoInstallerProviderView[]
  onCancelTask: (id: string) => Promise<void>
  onClose: () => void
  onDriverCreated: (driverID: string, name: string) => void
  /** Called with the cleaned payload; the caller runs the create in the background. */
  onSubmit: (payload: CreateOpts, draft: WizardDraft, autoInstall?: AutoInstallStartRequest, provision?: ProvisionRequest) => void
}

const REVIEW_STEP = 5

// Which wizard step owns each ValidationIssue.field (internal/macos/reims/reims.go ValidateCreate).
const STEP_OF_FIELD: Record<string, number> = {
  installer: 1, disk: 1, macos: 1, guest_lang: 1,
  cpus: 2, memory: 2,
  disk_size: 3, disk_controller: 3,
  graphics: 4, gpu: 4, resolution: 4, displays: 4, ssh_port: 4,
	 network_mode: 4, uplink_guid: 4,
}
const stepOfIssue = (i: ValidationIssue) => STEP_OF_FIELD[i.field] ?? REVIEW_STEP

// Step ① as large cards, one per way to get macOS (Parallels / UTM style).
const SOURCES: { mode: 'offline' | 'apple' | 'installer' | 'disk'; icon: LucideIcon; title: I18nKey; sub: I18nKey }[] = [
  { mode: 'offline', icon: Package, title: 'srcOfflineTitle', sub: 'srcOfflineSub' },
  { mode: 'apple', icon: CloudDownload, title: 'srcAppleTitle', sub: 'srcAppleSub' },
  { mode: 'installer', icon: Disc3, title: 'srcInstallerTitle', sub: 'srcInstallerSub' },
  { mode: 'disk', icon: HardDrive, title: 'srcDiskTitle', sub: 'srcDiskSub' },
]

export const CreateWizard: React.FC<Props> = ({ locale, host, drivers, fixedModeSupported = false, captureSupported = false, tasks = [], draft, autoInstallers = [], onCancelTask, onClose, onDriverCreated, onSubmit }) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const [step, setStep] = useState(draft?.step ?? 1)
  // Once the user has reached the review step, keep validating so step markers stay current.
  const [reviewed, setReviewed] = useState(draft?.step === REVIEW_STEP)
  const [checking, setChecking] = useState(false)
  const [err, setErr] = useState('')
  const [issues, setIssues] = useState<ValidationIssue[]>([])
  const [cmdPreview, setCmdPreview] = useState('')
  const [driverID, setDriverID] = useState(() => defaultGuestDriver(drivers, host, draft?.restoreImage ? 'ipsw' : draft?.opts ? 'offline' : undefined)?.id ?? '')
  const [driverOpts, setDriverOpts] = useState<Record<string, unknown>>({})
  const [restorePath, setRestorePath] = useState('')
  const [driverCreating, setDriverCreating] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const [dependencyBusy, setDependencyBusy] = useState(false)
  const [dependencyRefresh, setDependencyRefresh] = useState(0)
  const [autoDraft, setAutoDraft] = useState<AutoInstallDraftFields>(() => defaultAutoInstallDraft())
  const [validationRefresh, setValidationRefresh] = useState(0)

  const activeDriver = drivers.find((d) => d.id === driverID)
  const legacyDriver = !!activeDriver && isMacOSDriver(activeDriver.id)
  const restoreField = activeDriver && restoreImageField(activeDriver, host)
  const updateRestorePath = useCallback((path: string) => setRestorePath(path), [])

  const defaultGraphics = host.recommended_gpu ? 'reims-vgpu' : 'vmware-svga'
  const [opts, setOpts] = useState<CreateOpts>(draft?.opts ?? {
    name: draft?.name ?? 'macos-tahoe',
    dir: '',
    // 离线安装默认关闭网络，减少恢复环境依赖；用户仍可在第 4 步改为 NAT 或桥接。
    source_mode: 'offline',
    macos: '',
    offline: true,
    installer: '',
    cpus: recommendedCPUs(host),
    memory: `${recommendedMemoryGB(host)}G`,
    disk_size: '128G',
    disk: '',
    disk_mode: 'copy',
    disk_controller: 'nvme',
    graphics: defaultGraphics,
    // Default to "auto" rather than a DriverStore FileRepository ICD path so
    // Windows GPU driver updates never break existing VM configs.
    gpu: 'auto',
    ...initialWizardResolution(host, fixedModeSupported, defaultGraphics),
    displays: 1,
    borderless: false,
    ...(captureSupported ? { capture: false } : {}),
    audio: true,
    network: false,
    network_mode: 'off',
    ssh_port: 0,
    logs: true,
    guest_lang: defaultGuestLang(locale),
    start: true,
  })
  const [manualResolutionPicked, setManualResolutionPicked] = useState(() =>
    initialWizardManualResolution(draft?.opts ? { ...draft, opts: draft.opts } : null),
  )
  const [networkTouched, setNetworkTouched] = useState(!!draft?.opts)
  const set = (patch: Partial<CreateOpts>) => setOpts((o) => ({ ...o, ...patch }))
	const networkMode = opts.network_mode ?? (opts.network ? 'nat' : 'off')
	const [networkAdapters, setNetworkAdapters] = useState<VMNetworkSettings['adapters'] | null>(null)
	const [networkError, setNetworkError] = useState<ParsedAppError | null>(null)
  const { plan: networkPlan, planning: networkPlanning, planError: networkPlanError } = useNetworkPlan(opts.name.trim(), networkMode, opts.uplink_guid ?? '', legacyDriver && step >= 4 && (networkMode === 'bridge' || networkMode === 'proxy'), `${dependencyRefresh}:${locale}`)
  const networkBlocked = (networkMode === 'bridge' && (networkPlanning || !!networkPlanError || !networkPlan || !opts.uplink_guid)) || (networkMode === 'proxy' && (networkPlanning || !!networkPlanError || !networkPlan))
	useEffect(() => {
		if (!legacyDriver || step !== 4 || networkMode !== 'bridge') return
		let active = true
		setNetworkError(null)
		api.ListNetworkAdapters().then((list) => {
			if (!active) return
			setNetworkAdapters(list ?? [])
			const connected = (list ?? []).filter((adapter) => adapter.status === 'Up')
			if (connected.length === 1) setOpts((current) => current.uplink_guid ? current : { ...current, uplink_guid: connected[0].guid })
		}).catch((error) => { if (active) setNetworkError(parseAppError(error)) })
		return () => { active = false }
	}, [legacyDriver, step, networkMode, locale])
  const windowPresets = windowDisplayPresets(host, fixedModeSupported)
  const fullscreenPresets = fullscreenDisplayPresets(host)
  const activePresets: FullscreenDisplayPreset[] = opts.borderless ? fullscreenPresets : windowPresets
  const autoPreset = resolveAutoDisplayPreset(host, !!opts.borderless, fixedModeSupported)
  const effectiveOpts = useMemo(
    () => resolveEffectiveWizardOpts(opts, autoPreset),
    [opts, autoPreset.resolution],
  )
  const changeGraphics = (graphics: CreateOpts['graphics']) => {
    set(switchWizardGraphics({ graphics, manualResolutionPicked, autoPreset }))
  }
  const resArt = (r: string) => {
    const m = /^(\d+)\s*[x×]\s*(\d+)$/i.exec(r)
    return m ? <ScreenArt w={Number(m[1])} h={Number(m[2])} /> : <ScreenArt w={16} h={10} />
  }

  const buildPayload = (): CreateOpts => {
    const p: CreateOpts = { ...effectiveOpts, offline: effectiveOpts.source_mode === 'offline' }
    if (!captureSupported) {
      delete p.capture
    }
    if (p.source_mode === 'offline') {
      p.installer = ''
      p.disk = ''
    } else if (p.source_mode === 'apple') {
      p.installer = ''
      p.disk = ''
    } else if (p.source_mode === 'installer') {
      p.macos = ''
      p.disk = ''
    } else {
      p.macos = ''
      p.installer = ''
      p.disk_size = ''
    }
    return p
  }

  useEffect(() => {
    if (step === REVIEW_STEP) setReviewed(true)
  }, [step])

  // Offline releases come from Apple's catalog (a few seconds); downloaded ones are marked.
  const [releases, setReleases] = useState<Release[] | null>(null)
  const [cached, setCached] = useState<CachedInstaller[]>([])
  const [releasesErr, setReleasesErr] = useState('')
  useEffect(() => {
    if (!legacyDriver || opts.source_mode !== 'offline' || releases) return
    let live = true
    api.ListInstallers().then((l) => { if (live) setCached(l ?? []) }).catch((e) => console.warn('[wizard] ListInstallers failed:', e))
    api.ListOfflineReleases()
      .then((list) => {
        if (!live) return
        setReleases(list ?? [])
        if (!opts.macos && list && list.length > 0) set({ macos: list[0].version })
      })
      .catch((e) => { if (live) setReleasesErr(String(e).replace(/^Error:\s*/, '')) })
    return () => { live = false }
  }, [legacyDriver, opts.source_mode])
  const isCached = (v: string) => cached.some((c) => c.kind === 'offline' && !c.partial && c.version === v)
  const activeRelease = (v: string) => findActiveInstallerTask(tasks, 'offline', v)
  const chosenRelease = releases?.find((r) => r.version === opts.macos)
  // reims-util pre-allocates the whole image as it starts (19.7 GB for an 18.4 GB release, measured).
  const needGB = chosenRelease && !isCached(chosenRelease.version) && !activeRelease(chosenRelease.version)
    ? Math.ceil((chosenRelease.size * 1.1) / 1e9)
    : 0

  useEffect(() => {
    if (!reviewed || issues.length === 0) return
    const onFocus = () => setValidationRefresh((n) => n + 1)
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [reviewed, issues.length])

  useEffect(() => {
    if (!legacyDriver || (!reviewed && step !== REVIEW_STEP)) return
    let live = true
    setChecking(true)
    const timer = setTimeout(() => {
      const payload = buildPayload()
      Promise.all([api.ValidateCreate(payload), api.PreviewCreate(payload)])
        .then(([iss, cmd]) => {
          if (!live) return
          setIssues(iss ?? [])
          setCmdPreview(cmd)
          setErr('')
        })
        .catch((e) => { if (live) setErr(parseAppError(e).summary) })
        .finally(() => { if (live) setChecking(false) })
    }, 200)
    return () => { live = false; clearTimeout(timer) }
  }, [legacyDriver, step, reviewed, effectiveOpts, validationRefresh, captureSupported])

  const pickDir = async () => {
    const dir = await api.PickDirectory(tr('vmDir'))
    if (dir) set({ dir })
  }

  const pickFile = async (field: 'installer' | 'disk', pattern: string) => {
    const f = await api.PickFile(tr(field === 'installer' ? 'sourceInstaller' : 'sourceDisk'), pattern)
    if (f) set({ [field]: f })
  }

  const macAutoInstaller = autoInstallers.find((p) => !p.guest_families?.length || p.guest_families.includes('macos'))
  const provisionSupported = legacyDriver && (opts.source_mode === 'offline' || opts.source_mode === 'installer')
  const autoInstallSupported = provisionSupported && !!macAutoInstaller
  const provisionActive = provisionSupported && autoDraft.enabled
  const autoInstallActive = autoInstallSupported && autoDraft.autoInstall
  const autoInstallValid = (!provisionActive && !autoInstallActive) || validateAutoInstallDraft(autoDraft, true)

  const handleCreate = () => {
    if (dependencyBusy || networkBlocked || !autoInstallValid) return
    const payload = buildPayload()
    const savedDraft: WizardDraft = { opts: effectiveOpts, step: REVIEW_STEP, manualResolution: manualResolutionPicked }
    const provisionReq: ProvisionRequest | undefined = provisionActive
      ? {
          full_name: autoDraft.fullName.trim(),
          account_name: autoDraft.accountName.trim().toLowerCase(),
          password: autoDraft.password,
          appearance: autoDraft.appearance,
          sla_accepted: autoDraft.slaAccepted,
          install_guest_tools: autoDraft.installGuestTools,
        }
      : undefined
    if (autoInstallActive && macAutoInstaller) {
      const autoReq: AutoInstallStartRequest = {
        plugin_id: macAutoInstaller.plugin_id,
        driver_id: activeDriver?.id || 'builtin.driver.reims-macos',
        vm_name: payload.name,
        mode: provisionActive ? 'full' : 'recovery_only',
        guest_lang: payload.guest_lang || 'zh-Hans:0',
        full_name: provisionActive ? autoDraft.fullName.trim() : '',
        account_name: provisionActive ? autoDraft.accountName.trim().toLowerCase() : '',
        password: provisionActive ? autoDraft.password : '',
        appearance: provisionActive ? autoDraft.appearance : undefined,
        sla_accepted: autoDraft.slaAccepted,
        save_unlock_credential: provisionActive && autoDraft.saveUnlockCredential,
        install_guest_tools: provisionActive ? autoDraft.installGuestTools : undefined,
        start_vm_if_stopped: true,
      }
      onSubmit({ ...payload, start: false }, savedDraft, autoReq, provisionReq)
      return
    }
    onSubmit(payload, savedDraft, undefined, provisionReq)
  }
  const issueSteps = new Set(reviewed ? issues.map(stepOfIssue) : [])

  const realGPUs = (host.gpus ?? []).filter((g) => g.kind !== 'virtual')
  const selectedGPU = findGPU(host, opts.gpu)
  const selectedGPUHint = gpuCompatHint(locale, selectedGPU)
  const threads = Math.max(host.logical_cpus || 0, 1)
  const cpuRec = recommendedCPUs(host)
  const memRec = recommendedMemoryGB(host)
  const memSafe = memorySafeLimitGB(host)
  const memMax = Math.max(Math.floor((host.total_ram_gb || 16) * 0.85), memRec, 4)
  const memGB = Math.round(parseMemoryGB(opts.memory) ?? memRec)
  const steps: I18nKey[] = ['step1', 'step2', 'step3', 'step4', 'step5']
  const restoreTask = driverCreating ? findRunningRestoreTask(tasks, driverID, opts.name) : undefined

  return (
    <Modal className="wizard-dialog" title={tr('wizardTitle')} closeLabel={tr('close')} dismissable={!driverCreating} onClose={onClose}>
      {legacyDriver && <nav className="wizard-steps" aria-label={tr('wizardTitle')}>
        {steps.map((key, idx) => {
          const n = idx + 1
          const bad = issueSteps.has(n) && n !== REVIEW_STEP
          const done = !bad && (step > n || (reviewed && n < REVIEW_STEP))
          return (
            <button
              key={key}
              type="button"
              className={`wizard-step${done ? ' done' : ''}${bad ? ' has-issue' : ''}`}
              aria-current={step === n ? 'step' : undefined}
              onClick={() => setStep(n)}
            >
              {bad ? <CircleAlert size={12} /> : done && <Check size={12} />}
              {tr(key)}
            </button>
          )
        })}
      </nav>}

      <div className="dialog-body">
        {err && <div className="notice notice-error" role="alert">{err}</div>}
        {restoreTask && (
          <div role="status" className="hstack">
            <span>{taskTitle(locale, restoreTask)}</span>
            <progress aria-label={taskTitle(locale, restoreTask)} max={100} value={restoreTask.percent >= 0 ? restoreTask.percent : undefined} />
          </div>
        )}

        <div key={step} className="step-anim">
        {step === 1 && (
          <>
            {drivers.length > 1 && (
              <SetGroup title={tr('wizardDriverGroup')}>
                <SetRow
                  title={tr('wizardDriverType')}
                  disabled={driverCreating}
                  control={
                    <PopupSelect
                      label={tr('wizardDriverType')}
                      value={driverID}
                      options={drivers.map((d) => ({
                        value: d.id,
                        label: locText(d.name, locale, d.id),
                      }))}
                      onChange={(id) => { setDriverID(id); setDriverOpts({}); setRestorePath(''); setErr('') }}
                    />
                  }
                />
              </SetGroup>
            )}
            {!activeDriver ? <div className="notice notice-error" role="alert">{tr('wizardNoDriver')}</div> : !legacyDriver ? (
              <div className="stack-3">
                {restoreField && <RestoreImageSource
                  key={activeDriver.id}
                  locale={locale}
                  host={host}
                  tasks={tasks}
                  initialImage={draft?.restoreImage}
                  disabled={driverCreating}
                  selectedPath={restorePath}
                  onPathChange={updateRestorePath}
                  onCancelTask={onCancelTask}
                />}
                <SetGroup title={tr('wizardBasics')}>
                  <SetRow
                    title={tr('vmName')}
                    disabled={driverCreating}
                    control={<input aria-label={tr('vmName')} className="input rg-p-input" value={opts.name} onChange={(e) => set({ name: e.target.value })} />}
                  />
                </SetGroup>
                {activeDriver.create_schema && (
                  <Suspense fallback={null}>
                    <SchemaForm
                      key={activeDriver.id}
                      locale={locale}
                      schema={activeDriver.create_schema}
                      values={driverOpts}
                      disabled={driverCreating}
                      hideFields={restoreField ? [restoreField] : undefined}
                      onChange={setDriverOpts}
                      filePicker={activeDriver.builtin ? {
                        supports: (prop) => hasRestoreImagePicker(activeDriver, prop),
                        pick: (label) => api.PickFile(label, '*.ipsw'),
                      } : undefined}
                    />
                  </Suspense>
                )}
              </div>
            ) : (
            <>
            <div className="source-cards" role="radiogroup" aria-label={tr('step1')}>
              {SOURCES.map((s) => {
                const Icon = s.icon
                const on = opts.source_mode === s.mode
                return (
                  <label key={s.mode} className="source-card" data-selected={on || undefined}>
                    <input
                      type="radio"
                      name="source"
                      checked={on}
                      onChange={() => set({
                        source_mode: s.mode,
                        ...(s.mode === 'apple' ? { macos: 'tahoe' } : {}),
                        ...(s.mode === 'offline' ? { macos: releases?.[0]?.version ?? '' } : {}),
                        ...(!networkTouched ? {
                          network: s.mode !== 'offline',
                          network_mode: s.mode === 'offline' ? 'off' : 'nat',
                          ssh_port: 0,
                        } : {}),
                      })}
                    />
                    <span className={`source-icon source-icon-${s.mode}`} aria-hidden="true"><Icon size={20} /></span>
                    <span className="source-title">
                      {tr(s.title)}
                      {s.mode === 'offline' && <span className="badge rg-p-badge badge-accent">{tr('recommendedBadge')}</span>}
                    </span>
                    <span className="source-sub">{tr(s.sub)}</span>
                  </label>
                )
              })}
            </div>
            <div className="rg-slot-anchor" data-rg-slot="create.source" />

            <SetGroup>
              {opts.source_mode === 'apple' && (
                <SetRow
                  title={tr('macosVersion')}
                  control={<PopupSelect id="vm-macos" label={tr('macosVersion')} value={opts.macos} onChange={(macos) => set({ macos })} options={[{ value: 'tahoe', label: 'macOS Tahoe' }]} />}
                />
              )}
              {opts.source_mode === 'offline' && (
                <SetRow
                  title={tr('macosVersion')}
                  desc={releasesErr
                    ? <span className="warn-text">{tr('offlineListFailedDetail', { err: releasesErr })}</span>
                    : needGB > 0 && host.free_disk_gb > 0 && host.free_disk_gb < needGB + 10
                      ? <span className="warn-text">{tr('offlineSpaceWarn', { free: host.free_disk_gb.toFixed(0), need: needGB })}</span>
                      : tr('offlineHint')}
                  control={!releases
                    ? <span className="muted">{releasesErr ? '—' : tr('offlineLoading')}</span>
                    : (
                      <PopupSelect
                        id="vm-release"
                        label={tr('macosVersion')}
                        value={opts.macos}
                        onChange={(macos) => set({ macos })}
                        options={releases.map((r) => {
                          const active = activeRelease(r.version)
                          const statusTag = isCached(r.version)
                            ? tr('offlineCached')
                            : active
                              ? tr(taskInstallerPhase(active.primary) === 'queued' ? 'offlineQueued' : 'offlineDownloading')
                              : ''
                          return {
                            value: r.version,
                            label: `macOS ${r.version}`,
                            detail: `${(r.size / 1e9).toFixed(1)} GB${statusTag ? ` · ${statusTag}` : ''}`,
                          }
                        })}
                      />
                    )}
                />
              )}
              {(opts.source_mode === 'installer' || opts.source_mode === 'disk') && (() => {
                const isInstaller = opts.source_mode === 'installer'
                const file = (isInstaller ? opts.installer : opts.disk) ?? ''
                return (
                  <SetRow
                    title={tr(isInstaller ? 'srcInstallerTitle' : 'srcDiskTitle')}
                    desc={file ? <span className="mono path-text" title={file}>{file}</span> : tr('wizNoFile')}
                    control={
                      <Button onClick={() => (isInstaller
                        ? pickFile('installer', '*.img;*.dmg')
                        : pickFile('disk', '*.qcow2;*.img;*.vmdk;*.raw'))}
                      >
                        {tr('wizChooseFile')}
                      </Button>
                    }
                  />
                )
              })()}
              <SetRow
                title={tr('guestLangShort')}
                desc={tr('guestLangHint')}
                control={
                  <PopupSelect
                    id="vm-guest-lang"
                    label={tr('guestLangShort')}
                    value={opts.guest_lang || defaultGuestLang(locale)}
                    onChange={(guest_lang) => set({ guest_lang })}
                    options={guestLangOptions(locale)}
                  />
                }
              />
            </SetGroup>
            </>
            )}
          </>
        )}

        {step === 2 && (
          <SetGroup>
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
                  onChange={(cpus) => set({ cpus })}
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
                  onChange={(gb) => set({ memory: `${gb}G` })}
                  recommend={[Math.min(4, memRec), memRec]}
                  warnFrom={memSafe + 1}
                  marks={MEMORY_MARKS.concat(memMax).map((n) => ({ value: n, label: String(n) }))}
                />
              }
            />
          </SetGroup>
        )}

        {step === 3 && (
          <SetGroup>
            {opts.source_mode !== 'disk' ? (
              <SetRow
                title={tr('diskSize')}
                desc={tr('diskSizeHint')}
                control={
                  <Segmented
                    label={tr('diskSize')}
                    value={opts.disk_size}
                    onChange={(disk_size) => set({ disk_size })}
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
                    onChange={(disk_mode) => set({ disk_mode })}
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
                  onChange={(disk_controller) => set({ disk_controller })}
                  options={[
                    { value: 'nvme' as const, label: 'NVMe' },
                    { value: 'ahci' as const, label: 'SATA' },
                    ...(opts.source_mode === 'disk' ? [{ value: 'virtio' as const, label: 'VirtIO' }] : []),
                  ]}
                />
              }
            />
          </SetGroup>
        )}

        {step === 4 && (
          <>
            <SetGroup title={tr('groupGraphics')}>
              <SetRow
                title={tr('graphicsBackend')}
                desc={opts.graphics === 'vmware-svga' ? tr('graphicsSvgaDesc') : tr('graphicsReimsDesc')}
                control={
                  <Segmented
                    label={tr('graphicsBackend')}
                    value={opts.graphics}
                    onChange={changeGraphics}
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
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => changeGraphics('vmware-svga')}
                      >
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
                    onChange={(gpu) => set({ gpu })}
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
                    onChange={(v) => {
                      setManualResolutionPicked(v !== AUTO_RESOLUTION_OPTION)
                      set(selectWizardResolution(v, autoPreset))
                    }}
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
                    onChange={(displays) => set({ displays })}
                    options={[1, 2, 3, 4].map((d) => ({ value: d, label: String(d) }))}
                  />
                }
              />
            </SetGroup>

            <SetGroup title={tr('wizOptions')}>
              <SetRow
                title={tr('networkTitle')}
                desc={opts.source_mode === 'offline' && networkMode === 'off' ? tr('networkOfflineHint') : tr('bridgeModeDesc')}
                control={<Segmented label={tr('networkTitle')} value={networkMode} wide onChange={(mode) => { setNetworkTouched(true); set({ network_mode: mode, network: mode !== 'off', ssh_port: mode === 'nat' ? opts.ssh_port : 0 }) }} options={[{ value: 'off', label: tr('off') }, { value: 'nat', label: tr('networkNAT') }, { value: 'bridge', label: tr('networkBridge') }, { value: 'proxy', label: tr('networkProxy') }]} />}
              />
				{networkMode === 'bridge' && <SetRow title={tr('bridgeUplink')} desc={tr('bridgeUplinkHint')} block={<div className="bridge-adapters" role="radiogroup" aria-label={tr('bridgeUplink')}>
					<NetworkErrorNotice error={networkError} locale={locale} />
					{networkAdapters === null && !networkError && <span className="muted">{tr('bridgeLoading')}</span>}
					{networkAdapters?.map((adapter) => <label key={adapter.guid} className="bridge-adapter"><input type="radio" name="create-bridge-uplink" checked={opts.uplink_guid === adapter.guid} disabled={adapter.status !== 'Up'} onChange={() => set({ uplink_guid: adapter.guid })} /><span><strong>{adapter.name}</strong><span className="srow-desc">{adapter.description}</span><span className="srow-desc">{tr(adapter.status === 'Up' ? 'bridgeConnected' : 'bridgeDisconnected')} · {adapter.speed}</span></span></label>)}
					{networkAdapters?.length === 0 && <span className="muted">{tr('bridgeNoAdapters')}</span>}
				</div>} />}
              {networkMode === 'bridge' && <>
                <NpcapDependency plan={networkPlan} locale={locale} disabled={checking} onBusy={setDependencyBusy} onInstalled={() => setDependencyRefresh((value) => value + 1)} />
                {networkPlanning && <div className="srow-desc" role="status">{tr('bridgePlanPending')}</div>}
                <NetworkErrorNotice error={networkPlanError} locale={locale} />
              </>}
              {networkMode === 'proxy' && <>
                <SetRow title={tr('proxyGatewayTitle')} desc={tr('proxyModeHint')} />
                {(networkPlanning || networkPlanError) && (
                  <div className="srow">
                    {networkPlanning && <div className="srow-desc" role="status">{tr('proxyPlanPending')}</div>}
                    <NetworkErrorNotice error={networkPlanError} locale={locale} />
                  </div>
                )}
              </>}
              <SetRow
                title={tr('sshForward')}
                desc={(opts.ssh_port ?? 0) > 0 ? <code className="inline-code">{sshCommand(opts.ssh_port ?? 0)}</code> : tr('sshOffDesc')}
                disabled={networkMode !== 'nat'}
                reason={tr(networkMode === 'bridge' || networkMode === 'proxy' ? 'sshNeedsNAT' : 'sshNeedsNetwork')}
                control={
                  <div className="hstack">
                    {(opts.ssh_port ?? 0) > 0 && (
                      <NumberField label={tr('sshPort')} value={opts.ssh_port ?? 0} min={1} max={65535} onChange={(ssh_port) => set({ ssh_port })} />
                    )}
                    <Switch label={tr('sshForward')} checked={(opts.ssh_port ?? 0) > 0} onChange={(on) => set({ ssh_port: on ? 2222 : 0 })} />
                  </div>
                }
              />
              <SetRow
                title={tr('enableAudio')}
                control={<Switch label={tr('enableAudio')} checked={!!opts.audio} onChange={(audio) => set({ audio })} />}
              />
              {captureSupported && (
                <SetRow
                  title={tr('captureInput')}
                  desc={tr('captureInputHint')}
                  control={<Switch label={tr('captureInput')} checked={!!opts.capture} onChange={(capture) => set({ capture })} />}
                />
              )}
              <SetRow
                title={tr('fullscreenLaunch')}
                desc={opts.borderless ? tr('fullscreenDecoupledHint') : tr('fullscreenLaunchHint')}
                control={
                  <Switch
                    label={tr('fullscreenLaunch')}
                    checked={!!opts.borderless}
                    onChange={(borderless) => set(toggleWizardBorderless({
                      borderless,
                      opts,
                      host,
                      fixedModeSupported,
                      windowPresets,
                      fullscreenPresets,
                    }))}
                  />
                }
              />
              <SetRow
                title={tr('enableLogs')}
                control={<Switch label={tr('enableLogs')} checked={!!opts.logs} onChange={(logs) => set({ logs })} />}
              />
            </SetGroup>
          </>
        )}

        {step === 5 && (
          <Review
            locale={locale}
            host={host}
            opts={effectiveOpts}
            captureSupported={captureSupported}
            networkUplink={networkAdapters?.find((adapter) => adapter.guid === opts.uplink_guid)?.name}
            issues={issues}
            checking={checking}
            command={cmdPreview}
            provisionSupported={provisionSupported}
            autoInstaller={autoInstallSupported ? macAutoInstaller : undefined}
            autoDraft={autoDraft}
            onAutoDraft={setAutoDraft}
            onEdit={setStep}
            onName={(name) => set({ name })}
            onPickDir={pickDir}
            onDir={(dir) => set({ dir })}
            onStartAfter={(start) => set({ start })}
          />
        )}
        </div>
      </div>

      <div className="dialog-foot">
        {legacyDriver && <Button variant="ghost" disabled={step === 1} onClick={() => setStep(step - 1)}>{tr('back')}</Button>}
        {restoreTask && (
          <Button variant="ghost" busy={canceling} disabled={canceling} onClick={async () => {
            setCanceling(true)
            try {
              await onCancelTask(restoreTask.id)
            } catch (e) {
              setErr(parseAppError(e).summary)
              setCanceling(false)
            }
          }}>
            {taskStopAction(locale, restoreTask).label}
          </Button>
        )}
        {!legacyDriver ? (
          <Button
            variant="primary"
            busy={driverCreating}
            disabled={!activeDriver || !opts.name.trim() || driverCreating || (!!restoreField && !restorePath.trim())}
            onClick={async () => {
              const name = opts.name.trim()
              setDriverCreating(true)
              setErr('')
              try {
                const options = restoreField ? { ...driverOpts, [restoreField]: restorePath.trim() } : driverOpts
                await api.CreateVMWithDriver({ driver_id: driverID, name, dir: opts.dir, options })
                onDriverCreated(driverID, name)
                onClose()
              } catch (e) {
                const message = parseAppError(e).summary
                setErr(/\bcontext canceled\b/i.test(message) ? tr('toastCreateCanceled', { name }) : message)
              } finally {
                setCanceling(false)
                setDriverCreating(false)
              }
            }}
          >
            {tr('createNow')}
          </Button>
        ) : step < REVIEW_STEP ? (
          <Button variant="primary" disabled={dependencyBusy || (step === 4 && networkBlocked)} onClick={() => setStep(step + 1)}>{tr('next')}</Button>
        ) : (
          <Button
            variant="primary"
            disabled={dependencyBusy || checking || !!err || issues.length > 0 || !cmdPreview || networkBlocked || !autoInstallValid}
            title={!autoInstallValid ? tr('autoInstallSLAConfirm') : tr('createStartedHint')}
            onClick={handleCreate}
          >
            {tr('createNow')}
          </Button>
        )}
      </div>
    </Modal>
  )
}

interface ReviewProps {
  networkUplink?: string
  locale: Locale
  host: HostReport
  opts: CreateOpts
  captureSupported: boolean
  issues: ValidationIssue[]
  checking: boolean
  command: string
  provisionSupported: boolean
  autoInstaller?: AutoInstallerProviderView
  autoDraft: AutoInstallDraftFields
  onAutoDraft: (next: AutoInstallDraftFields) => void
  onEdit: (step: number) => void
  onName: (name: string) => void
  onDir: (dir: string) => void
  onPickDir: () => void
  onStartAfter: (start: boolean) => void
}

type Row = { label: string; value: string; mono?: boolean }

const fileName = (p?: string) => (p ?? '').split(/[\\/]/).pop() || (p ?? '')

/** Step ⑤: what will be created, grouped by the step that set it, with the CLI equivalent folded away. */
const Review: React.FC<ReviewProps> = ({ locale, host, opts, captureSupported, issues, checking, command, provisionSupported, autoInstaller, autoDraft, onAutoDraft, onEdit, onName, onDir, onPickDir, onStartAfter, networkUplink }) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const [copied, setCopied] = useState(false)
  const onOff = (b?: boolean) => tr(b ? 'summaryOn' : 'off')

  const source = opts.source_mode === 'offline'
    ? tr('summaryOfflineSource', { v: opts.macos ?? '' })
    : opts.source_mode === 'apple'
    ? tr('summaryAppleSource', { v: opts.macos === 'tahoe' ? 'macOS 26 Tahoe' : (opts.macos ?? '') })
    : opts.source_mode === 'installer'
      ? tr('summaryInstallerSource', { file: fileName(opts.installer) })
      : tr('summaryDiskSource', { file: fileName(opts.disk) })

  const res = formatResolutionLabel(opts.resolution ?? '', !!opts.auto_resolution, tr)
  const graphicsRows: Row[] = opts.graphics === 'reims-vgpu'
    ? [
        { label: tr('factGraphics'), value: `${gpuLabel(locale, opts.gpu, host)} · reims-vgpu` },
        { label: tr('resolution'), value: (opts.displays ?? 1) > 1 ? `${opts.displays} × (${res})` : res },
      ]
    : [{ label: tr('factGraphics'), value: `${tr('softwareGraphics')} · vmware-svga` }]

  const groups: { step: number; title: I18nKey; rows: Row[] }[] = [
    {
      step: 1,
      title: 'step1',
      rows: [
        { label: tr('summarySource'), value: source },
        { label: tr('guestLangShort'), value: guestLangLabel(locale, opts.guest_lang) },
      ],
    },
    {
      step: 2,
      title: 'step2',
      rows: [
        { label: tr('factCPU'), value: tr('cores', { n: opts.cpus }) },
        { label: tr('factMemory'), value: formatMemory(opts.memory) },
      ],
    },
    {
      step: 3,
      title: 'step3',
      rows: [
        ...(opts.source_mode !== 'disk'
          ? [{ label: tr('diskSize'), value: tr('summaryDiskGrow', { size: formatMemory(opts.disk_size ?? '') }) }]
          : [{ label: tr('diskMode'), value: tr(opts.disk_mode === 'in-place' ? 'diskModeInPlace' : 'diskModeCopy') }]),
        { label: tr('diskController'), value: controllerLabel(opts.disk_controller ?? 'nvme') },
      ],
    },
    {
      step: 4,
      title: 'step4',
      rows: [
        ...graphicsRows,
        { label: tr('fieldAudio'), value: onOff(opts.audio) },
        { label: tr('fieldNetwork'), value: opts.network_mode === 'bridge' ? `${tr('networkBridge')} · ${networkUplink ?? tr('bridgeUplink')}` : opts.network_mode === 'proxy' ? tr('networkProxy') : tr((opts.network_mode ?? (opts.network ? 'nat' : 'off')) === 'off' ? 'off' : 'networkNAT') },
        ...(captureSupported ? [{ label: tr('captureInput'), value: onOff(opts.capture) }] : []),
        { label: tr('summarySSH'), value: opts.ssh_port ? tr('summarySSHPort', { n: opts.ssh_port }) : tr('off') },
        { label: tr('summaryLogs'), value: onOff(opts.logs) },
      ],
    },
  ]

  const nameIssue = issues.find((i) => i.field === 'name')?.message
  const dirIssue = issues.find((i) => i.field === 'dir')?.message
  const general = issues.filter((i) => stepOfIssue(i) === REVIEW_STEP && i.field !== 'name' && i.field !== 'dir')

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch (e) {
      // clipboard unavailable; the text stays selectable
      console.warn('[wizard] clipboard write failed:', e)
    }
  }

  return (
    <>
      <SetGroup>
        <SetRow
          title={tr('vmName')}
          error={nameIssue}
          control={<input className="input rg-p-input name-input" aria-label={tr('vmName')} value={opts.name} onChange={(e) => onName(e.target.value)} spellCheck={false} />}
        />
        <SetRow
          title={tr('vmDir')}
          desc={opts.dir ? <span className="mono path-text" title={opts.dir}>{opts.dir}</span> : tr('summaryDefaultDir')}
          error={dirIssue}
          control={
            <div className="hstack">
              {opts.dir && <Button variant="ghost" onClick={() => onDir('')}>{tr('useDefault')}</Button>}
              <Button onClick={onPickDir}>{tr('wizChooseFile')}</Button>
            </div>
          }
        />
        <SetRow
          title={tr('startAfterCreate')}
          disabled={!!autoInstaller && autoDraft.autoInstall}
          control={<Switch label={tr('startAfterCreate')} checked={!!opts.start || (!!autoInstaller && autoDraft.autoInstall)} disabled={!!autoInstaller && autoDraft.autoInstall} onChange={onStartAfter} />}
        />
      </SetGroup>

      {provisionSupported && (
        <SetGroup title={tr(autoInstaller ? 'autoSetupGroupTitle' : 'provisionGroupTitle')}>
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
          {autoDraft.enabled ? (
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
          ) : (
            !!autoInstaller && autoDraft.autoInstall && (
              <SetRow
                title={tr('autoInstallSLAConfirm')}
                control={
                  <Switch
                    label={tr('autoInstallSLAConfirm')}
                    checked={autoDraft.slaAccepted}
                    onChange={(slaAccepted) => onAutoDraft({ ...autoDraft, slaAccepted })}
                  />
                }
              />
            )
          )}
        </SetGroup>
      )}

      {checking && issues.length === 0 ? (
        <div className="review-status">{tr('validationChecking')}</div>
      ) : issues.length > 0 ? (
        <div className="review-status bad"><CircleAlert size={14} />{tr('issuesCount', { n: issues.length })}</div>
      ) : (
        <div className="review-status ok"><CircleCheck size={14} />{tr('validationPassed')}</div>
      )}

      {general.length > 0 && (
        <div className="notice notice-error">
          <ul>{general.map((i) => <li key={i.field + i.code}>{i.message}</li>)}</ul>
        </div>
      )}

      <div className="review-groups">
        {groups.map((g) => {
          const own = issues.filter((i) => stepOfIssue(i) === g.step)
          return (
            <section key={g.step} className={`review-group${own.length ? ' has-issue' : ''}`} aria-label={tr(g.title)}>
              <header className="review-head">
                <span className="review-title">{tr(g.title)}</span>
                <button type="button" className="link-btn" onClick={() => onEdit(g.step)}>{tr('summaryEdit')}</button>
              </header>
              <dl className="review-rows">
                {g.rows.map((r) => (
                  <React.Fragment key={r.label}>
                    <dt>{r.label}</dt>
                    <dd className={r.mono ? 'mono' : undefined} title={r.value}>{r.value}</dd>
                  </React.Fragment>
                ))}
              </dl>
              {own.length > 0 && (
                <ul className="review-issues">
                  {own.map((i) => <li key={i.field + i.code}><CircleAlert size={12} />{i.message}</li>)}
                </ul>
              )}
            </section>
          )
        })}
      </div>

      <details className="review-cmd">
        <summary><ChevronRight size={14} />{tr('commandToggle')}</summary>
        <div className="review-cmd-body">
          <span className="hint">{tr('commandToggleHint')}</span>
          {(opts.network_mode === 'bridge' || opts.network_mode === 'proxy') && <span className="hint">{tr(opts.network_mode === 'proxy' ? 'proxyCreateCommandHint' : 'bridgeCreateCommandHint')}</span>}
          <div className="review-cmd-box">
            <div className="code">{command || '…'}</div>
            <IconButton
              small
              label={copied ? tr('toastCopied') : tr('copy')}
              icon={copied ? <Check size={14} /> : <Copy size={14} />}
              disabled={!command}
              onClick={copy}
            />
          </div>
        </div>
      </details>
    </>
  )
}

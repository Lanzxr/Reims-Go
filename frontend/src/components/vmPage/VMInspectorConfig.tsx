import { Activity, ChevronRight, SlidersHorizontal, Wifi } from 'lucide-react'
import React, { useEffect, useMemo, useRef, useState } from 'react'
import '../../i18n/domains/settings.gen'
import { I18nKey, parseAppError, type ParsedAppError, t } from '../../i18n'
import { deriveSettingsResolutionState, normalizeResolution } from '../../lib/displayResolution'
import { memorySafeLimitGB, parseMemoryGB } from '../../lib/format'
import { useNetworkPlan } from '../../lib/useNetworkPlan'
import type { HostReport, Locale, PendingChange, SetOpts, VMBusyAction, VMDetail, VMNetworkSettings, VMStats } from '../../types'
import { Button } from '../../ui/controls'
import { PopupSelect, Segmented, Switch } from '../../ui/settings'
import type { ToastInput } from '../../ui/toast'
import { api } from '../../wails'
import { NetworkErrorNotice } from '../NetworkErrorNotice'
import { NpcapDependency } from '../NpcapDependency'
import { useTargetDisplay } from '../vmSettings/targetDisplay'
import { HostDNSRows, type useHostDNS } from './hostDNS'

type InspectorNetMode = 'off' | 'nat' | 'bridge' | 'proxy'

function normalizeNetMode(mode?: string | null, networkEnabled?: boolean): InspectorNetMode {
  if (mode === 'bridge' || mode === 'proxy' || mode === 'off') return mode
  return networkEnabled ? 'nat' : 'off'
}

interface Props {
  locale: Locale
  driverID: string
  vmName: string
  detail: VMDetail | null
  detailStale?: boolean
  stats: VMStats | null
  host: HostReport
  running: boolean
  suspended: boolean
  installing: boolean
  pending: PendingChange[]
  fixedModeSupported: boolean
  hostDNS: ReturnType<typeof useHostDNS>
  canUseHostDNS: boolean
  busyAction?: VMBusyAction
  preventSleepBusy?: boolean
  focusRequest?: { field: 'cpu' | 'mem' | 'gfx'; seq: number } | null
  onCopy: (text: string) => void
  onTypeText: (text: string) => void
  onTogglePreventSleep: (enabled: boolean) => Promise<void> | void
  onOpenAdvancedSettings: () => void
  onSaved: () => void
  onRestart: () => void
  onToast: (toast: ToastInput) => void
  onError: (title: string, e: unknown) => void
}

const DISPLAY_COUNTS = [
  { value: '1', label: '1' },
  { value: '2', label: '2' },
  { value: '3', label: '3' },
  { value: '4', label: '4' },
]

export const VMInspectorConfig: React.FC<Props> = ({
  locale,
  driverID,
  vmName,
  detail,
  detailStale = false,
  stats,
  host,
  running,
  suspended,
  installing,
  pending,
  fixedModeSupported,
  hostDNS,
  canUseHostDNS,
  busyAction,
  preventSleepBusy = false,
  focusRequest,
  onCopy,
  onTypeText,
  onTogglePreventSleep,
  onOpenAdvancedSettings,
  onSaved,
  onRestart,
  onToast,
  onError,
}) => {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const detailMatches = !!detail && detail.name === vmName
  const rootRef = useRef<HTMLDivElement>(null)
  const gtSleepActive = stats?.guest_tools_sleep_guard ?? detail?.guest_tools_sleep_active ?? false

  useEffect(() => {
    if (!focusRequest) return
    const target = rootRef.current?.querySelector<HTMLElement>(`[data-insp-field="${focusRequest.field}"]`)
    if (!target) return
    target.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
    const focusable = target.matches('input, button, select') ? target : target.querySelector<HTMLElement>('input, button, select')
    focusable?.focus({ preventScroll: true })
  }, [focusRequest])
  const matchedDetail = detailMatches ? detail : null
  const maxCPUs = Math.max(matchedDetail?.cpus || 4, Math.min(32, host.logical_cpus || 16))
  const baseMemGB = Math.max(4, Math.round(parseMemoryGB(matchedDetail?.memory) ?? 8))
  const maxMemGB = Math.max(baseMemGB, Math.min(128, Math.max(16, memorySafeLimitGB(host) || 32)))
  const baseDisplays = Math.min(4, Math.max(1, matchedDetail?.displays || 1))
  const baseRes = normalizeResolution(matchedDetail?.resolution) || '2560x1600'

  const [cpus, setCpus] = useState(matchedDetail?.cpus || 4)
  const [memGB, setMemGB] = useState(baseMemGB)
  const [resolution, setResolution] = useState(baseRes)
  const [displays, setDisplays] = useState(baseDisplays)
  const [saving, setSaving] = useState(false)
  const prevBaseRef = useRef({
    vmKey: `${driverID}:${vmName}`,
    hasDetail: !!matchedDetail,
    cpus: matchedDetail?.cpus || 4,
    memGB: baseMemGB,
    res: baseRes,
    displays: baseDisplays,
  })

  useEffect(() => {
    const nextVMKey = `${driverID}:${vmName}`
    const nextCPUs = matchedDetail?.cpus || 4
    const prev = prevBaseRef.current
    if (prev.vmKey !== nextVMKey) {
      setCpus(nextCPUs)
      setMemGB(baseMemGB)
      setResolution(baseRes)
      setDisplays(baseDisplays)
      setSaving(false)
      prevBaseRef.current = { vmKey: nextVMKey, hasDetail: !!matchedDetail, cpus: nextCPUs, memGB: baseMemGB, res: baseRes, displays: baseDisplays }
      return
    }
    if (!matchedDetail) return
    if (!prev.hasDetail) {
      setCpus(nextCPUs)
      setMemGB(baseMemGB)
      setResolution(baseRes)
      setDisplays(baseDisplays)
    } else {
      setCpus((cur) => (cur === prev.cpus ? nextCPUs : cur))
      setMemGB((cur) => (cur === prev.memGB ? baseMemGB : cur))
      setResolution((cur) => (cur === prev.res ? baseRes : cur))
      setDisplays((cur) => (cur === prev.displays ? baseDisplays : cur))
    }
    prevBaseRef.current = { vmKey: nextVMKey, hasDetail: true, cpus: nextCPUs, memGB: baseMemGB, res: baseRes, displays: baseDisplays }
  }, [driverID, vmName, matchedDetail?.name, matchedDetail?.cpus, baseMemGB, baseRes, baseDisplays])

  const display = useTargetDisplay({
    locale,
    driverID,
    vm: vmName,
    running,
    host,
    shown: detailMatches,
    onToast,
    isBlocked: () => !detailMatches || detailStale || saving || suspended,
  })

  // Network state (independent transaction domain)
  const [netInfo, setNetInfo] = useState<VMNetworkSettings | null>(null)
  const [netMode, setNetMode] = useState<InspectorNetMode>(() =>
    normalizeNetMode(matchedDetail?.network_mode, matchedDetail?.network),
  )
  const [netUplink, setNetUplink] = useState('')
  const [netApplying, setNetApplying] = useState(false)
  const [netError, setNetError] = useState<ParsedAppError | null>(null)
  const [netDepRefresh, setNetDepRefresh] = useState(0)
  const prevNetBaseRef = useRef<{ vmKey: string; mode: InspectorNetMode; uplink: string }>({
    vmKey: `${driverID}:${vmName}`,
    mode: normalizeNetMode(matchedDetail?.network_mode, matchedDetail?.network),
    uplink: '',
  })

  useEffect(() => {
    const nextVMKey = `${driverID}:${vmName}`
    const switchedVM = prevNetBaseRef.current.vmKey !== nextVMKey
    if (switchedVM) {
      setNetInfo(null)
      setNetError(null)
      setNetApplying(false)
    }
    if (!matchedDetail) {
      if (switchedVM) {
        setNetMode('nat')
        setNetUplink('')
        prevNetBaseRef.current = { vmKey: nextVMKey, mode: 'nat', uplink: '' }
      }
      return
    }
    if (switchedVM) {
      const initMode = normalizeNetMode(matchedDetail.network_mode, matchedDetail.network)
      setNetMode(initMode)
      setNetUplink('')
      prevNetBaseRef.current = { vmKey: nextVMKey, mode: initMode, uplink: '' }
    }
    let live = true
    api.GetVMNetworkSettings(matchedDetail.name)
      .then((res) => {
        if (!live || !res) return
        setNetInfo(res)
        setNetDepRefresh((v) => v + 1)
        const m = normalizeNetMode(res.mode, true)
        const firstUp = res.adapters?.find((a) => a.status === 'Up')?.guid || res.adapters?.[0]?.guid || ''
        const nextUplink = res.uplink_guid || firstUp
        const prevNet = prevNetBaseRef.current
        if (prevNet.vmKey !== nextVMKey) {
          setNetMode(m)
          setNetUplink(nextUplink)
        } else {
          setNetMode((cur) => (cur === prevNet.mode ? m : cur))
          setNetUplink((cur) => (!cur || cur === prevNet.uplink ? nextUplink : cur))
        }
        prevNetBaseRef.current = { vmKey: nextVMKey, mode: m, uplink: nextUplink }
      })
      .catch((e) => {
        console.warn('[inspector] GetVMNetworkSettings failed:', e)
        if (live) setNetError(parseAppError(e))
      })
    return () => { live = false }
  }, [driverID, vmName, matchedDetail?.name, matchedDetail?.network, matchedDetail?.network_mode, running, locale])

  const netActive = running || !!netInfo?.running
  const netIsCustom = netInfo?.mode === 'custom' || matchedDetail?.network_mode === 'custom'
  const canSwitchUplink = netInfo?.mode === 'bridge' && netMode === 'bridge' && !netInfo.recovery_pending
  const canRepairRunningProxy = netInfo?.mode === 'proxy' && netMode === 'proxy' && !netInfo.recovery_pending
  const canApplyWhileRunning = canSwitchUplink || canRepairRunningProxy
  const { plan, planning, planError } = useNetworkPlan(
    matchedDetail?.name ?? '',
    netMode,
    netUplink,
    !!matchedDetail && !!netInfo && (netMode === 'bridge' || netMode === 'proxy') && !netIsCustom,
    `${netDepRefresh}:${locale}`,
  )

  const baseNetMode = netInfo
    ? normalizeNetMode(netInfo.mode, true)
    : normalizeNetMode(matchedDetail?.network_mode, matchedDetail?.network)
  const baseNetUplink = netInfo?.uplink_guid ?? ''
  const netDirty = !!matchedDetail && !!netInfo && !netIsCustom && (
    netMode !== baseNetMode || (netMode === 'bridge' && netUplink !== baseNetUplink)
  )
  const netLocked = !matchedDetail || detailStale || suspended || netApplying || !netInfo || netIsCustom
  const netModeDisabled = netLocked || netActive
  const netUplinkDisabled = netLocked || (netActive && !canSwitchUplink)
  const canRepairNet = !netLocked && (
    (!netActive && !!netInfo?.recovery_pending) ||
    (!netActive && (netInfo?.mode === 'bridge' || netInfo?.mode === 'proxy') && !netInfo.ready) ||
    (netActive && canRepairRunningProxy && !netInfo.ready)
  )
  const canApplyNet = !netLocked && !planning && !planError && (!netActive || canApplyWhileRunning) && (netMode !== 'bridge' || !!netUplink)

  const resState = useMemo(() => deriveSettingsResolutionState({
    form: {
      graphics: matchedDetail?.graphics ?? 'reims-vgpu',
      resolution,
      auto_resolution: false,
      borderless: !!matchedDetail?.borderless,
    },
    displayProfile: display.displayProfile,
    fixedModeSupported,
    forceCustomRes: false,
  }), [matchedDetail?.graphics, matchedDetail?.borderless, resolution, display.displayProfile, fixedModeSupported])

  const resOptions = useMemo(() => {
    const seen = new Set<string>()
    const list: { value: string; label: string }[] = []
    for (const p of resState.activePresets) {
      const val = normalizeResolution(p.resolution)
      if (!val || seen.has(val)) continue
      seen.add(val)
      list.push({ value: val, label: val.replace('x', '×') })
    }
    if (!seen.has(resolution)) {
      list.unshift({ value: resolution, label: resolution.replace('x', '×') })
    }
    return list
  }, [resState.activePresets, resolution])

  const cpuDirty = !!matchedDetail && cpus !== (matchedDetail.cpus || 4)
  const memDirty = !!matchedDetail && memGB !== baseMemGB
  const resDirty = !!matchedDetail && resolution !== baseRes
  const dispDirty = !!matchedDetail && displays !== baseDisplays
  const dirtyCount = Number(cpuDirty) + Number(memDirty) + Number(resDirty) + Number(dispDirty)

  const pendingCPU = pending.find((p) => p.field === 'cpus')
  const pCores = host.p_core_count > 0 ? host.p_core_count : 0
  const exceedsPCores = pCores > 0 && cpus > pCores
  const formDisabled = !matchedDetail || detailStale || suspended || saving

  const resetStaged = () => {
    setCpus(matchedDetail?.cpus || 4)
    setMemGB(baseMemGB)
    setResolution(baseRes)
    setDisplays(baseDisplays)
  }

  const commitStaged = async (andRestart: boolean) => {
    if (!matchedDetail || matchedDetail.name !== vmName || detailStale || saving || suspended || dirtyCount === 0) return
    setSaving(true)
    try {
      const opts = {
        name: matchedDetail.name,
        ...(cpuDirty ? { cpus } : {}),
        ...(memDirty ? { memory: `${memGB}G` } : {}),
        ...(resDirty ? { resolution, auto_resolution: false } : {}),
        ...(dispDirty ? { displays } : {}),
      } as SetOpts
      const issues = await api.ValidateSet(opts)
      if (issues && issues.length > 0) {
        onError(tr('failGeneric'), issues[0].message)
        return
      }
      await api.ApplyVMSettings(opts)
      onSaved()
      if (andRestart && running) {
        onRestart()
      }
    } catch (e) {
      onError(tr('failGeneric'), e)
    } finally {
      setSaving(false)
    }
  }

  const applyNetwork = async () => {
    if (!matchedDetail || matchedDetail.name !== vmName || !canApplyNet || (!netDirty && !canRepairNet)) return
    setNetApplying(true)
    setNetError(null)
    try {
      const updated = await api.ApplyVMNetwork(matchedDetail.name, netMode, netMode === 'bridge' ? netUplink : '')
      setNetInfo(updated)
      setNetDepRefresh((v) => v + 1)
      const nextMode = normalizeNetMode(updated.mode, true)
      if (updated.mode !== 'custom') setNetMode(nextMode)
      setNetUplink(updated.uplink_guid || '')
      prevNetBaseRef.current = { vmKey: `${driverID}:${vmName}`, mode: nextMode, uplink: updated.uplink_guid || '' }
      onSaved()
    } catch (e) {
      setNetError(parseAppError(e))
      try {
        const actual = await api.GetVMNetworkSettings(matchedDetail.name)
        setNetInfo(actual)
        if (actual.mode !== 'custom') setNetMode(normalizeNetMode(actual.mode, true))
        setNetUplink(actual.uplink_guid || '')
        setNetDepRefresh((v) => v + 1)
      } catch (refreshErr) {
        console.warn('[inspector] refresh network settings after apply failure:', refreshErr)
      }
    } finally {
      setNetApplying(false)
    }
  }

  const cancelNetwork = () => {
    setNetMode(baseNetMode)
    const firstUp = netInfo?.adapters?.find((a) => a.status === 'Up')?.guid || netInfo?.adapters?.[0]?.guid || ''
    setNetUplink(baseNetUplink || firstUp)
    setNetError(null)
  }

  const cpuPct = maxCPUs > 1 ? ((cpus - 1) / (maxCPUs - 1)) * 100 : 100
  const memPct = maxMemGB > 4 ? ((memGB - 4) / (maxMemGB - 4)) * 100 : 100

  const nicOptions = (netInfo?.adapters ?? []).map((a) => ({
    value: a.guid,
    label: a.name || a.description || a.guid,
    detail: a.status === 'Up' ? (a.speed || tr('bridgeConnected')) : tr('bridgeDisconnected'),
    disabled: a.status !== 'Up',
  }))

  return (
    <div ref={rootRef} className="insp-config-stack">
      <section className="insp-group">
        <div className="insp-group-title">{tr('inspectorGroupComputeDisplay')}</div>
        <div className="insp-card">
          <div className="insp-field-block" data-insp-field="cpu">
            <div className="insp-field-top">
              <span className="insp-field-label">
                {tr('inspectorFieldCPU')}
                {pendingCPU && !cpuDirty && <span className="insp-pending-dot" aria-hidden="true" />}
              </span>
              {cpuDirty ? (
                <span className="insp-field-diff">
                  <span className="muted">{matchedDetail?.cpus} →</span>{' '}
                  <span className="accent-val">{tr('cores', { n: cpus })}</span>
                </span>
              ) : pendingCPU ? (
                <span className="insp-field-pending">{tr('inspectorPendingVal', { val: pendingCPU.to })}</span>
              ) : (
                <span className="insp-field-val">{tr('cores', { n: cpus })}</span>
              )}
            </div>
            <div className="insp-slider-wrap">
              <input
                type="range"
                className="insp-slider"
                min={1}
                max={maxCPUs}
                step={1}
                value={cpus}
                disabled={formDisabled}
                aria-label={tr('inspectorFieldCPU')}
                style={{ '--slider-pct': `${cpuPct}%` } as React.CSSProperties}
                onChange={(e) => setCpus(Number(e.target.value))}
              />
            </div>
            {exceedsPCores && (
              <div className="insp-field-hint">{tr('inspectorExceedsPCores', { n: pCores })}</div>
            )}
          </div>

          <div className="insp-field-block has-sep" data-insp-field="mem">
            <div className="insp-field-top">
              <span className="insp-field-label">{tr('inspectorFieldMemory')}</span>
              {memDirty ? (
                <span className="insp-field-diff">
                  <span className="muted">{baseMemGB} GB →</span>{' '}
                  <span className="accent-val">{memGB} GB</span>
                </span>
              ) : (
                <span className="insp-field-val">{memGB} GB</span>
              )}
            </div>
            <div className="insp-slider-wrap">
              <input
                type="range"
                className="insp-slider"
                min={4}
                max={maxMemGB}
                step={2}
                value={memGB}
                disabled={formDisabled}
                aria-label={tr('inspectorFieldMemory')}
                style={{ '--slider-pct': `${memPct}%` } as React.CSSProperties}
                onChange={(e) => setMemGB(Number(e.target.value))}
              />
            </div>
          </div>

          <div className="insp-row has-sep" data-insp-field="gfx">
            <span className="insp-field-label">{tr('inspectorFieldResolution')}</span>
            <PopupSelect
              label={tr('inspectorFieldResolution')}
              value={resolution}
              options={resOptions}
              disabled={formDisabled}
              onChange={(v) => setResolution(v)}
            />
          </div>

          <div className="insp-row has-sep">
            <span className="insp-field-label">{tr('inspectorFieldDisplays')}</span>
            <Segmented
              label={tr('inspectorFieldDisplays')}
              value={String(displays)}
              options={DISPLAY_COUNTS.map((o) => ({ ...o, disabled: formDisabled }))}
              onChange={(v) => setDisplays(Number(v))}
            />
          </div>

          {dirtyCount > 0 && (
            <div className="insp-commit-bar" role="status">
              <span className="insp-commit-summary">{tr('inspectorUnsavedCount', { n: dirtyCount })}</span>
              <div className="insp-commit-actions">
                <Button variant="ghost" disabled={formDisabled} onClick={resetStaged}>{tr('inspectorUndo')}</Button>
                <Button variant="secondary" busy={saving} disabled={formDisabled} onClick={() => void commitStaged(false)}>{tr('inspectorSave')}</Button>
                {running && (
                  <Button variant="primary" busy={saving} disabled={formDisabled} onClick={() => void commitStaged(true)}>
                    {tr('inspectorSaveRestart')}
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="insp-group">
        <div className="insp-group-title">{tr('inspectorGroupLiveSession')}</div>
        <div className="insp-card">
          <div className="insp-row">
            <span className="insp-field-label">{tr('inspectorTargetDisplay')}</span>
            <PopupSelect
              label={tr('inspectorTargetDisplay')}
              value={display.selectedDisplayValue}
              options={display.displayOptions}
              disabled={!matchedDetail || detailStale || suspended || display.displayBusy || display.displayStatus === null}
              onChange={(v) => void display.handleTargetDisplayChange(v)}
            />
          </div>
          {!installing && matchedDetail && !matchedDetail.guest_tools_disabled && (
            <div className="insp-row has-sep">
              <div className="insp-dns-head">
                <span className="insp-field-label">{tr('inspectorPreventSleep')}</span>
                {gtSleepActive && (
                  <span className="conn-meta ok-text"><Activity size={12} aria-hidden="true" /> {tr('guestToolsSleepActive')}</span>
                )}
              </div>
              <Switch
                label={tr('inspectorPreventSleep')}
                checked={!!matchedDetail.guest_tools_prevent_sleep}
                disabled={detailStale || suspended || preventSleepBusy || busyAction !== undefined}
                onChange={(enabled) => {
                  void onTogglePreventSleep(enabled)
                }}
              />
            </div>
          )}
        </div>
      </section>

      <section className="insp-group">
        <div className="insp-group-title">{tr('inspectorGroupNetwork')}</div>
        <div className="insp-card">
          <div className="insp-field-block">
            <div className="insp-field-top">
              <span className="insp-field-label">{tr('inspectorFieldNetMode')}</span>
            </div>
            <Segmented
              label={tr('inspectorFieldNetMode')}
              value={netMode}
              wide
              options={[
                { value: 'off', label: tr('off'), disabled: netModeDisabled },
                { value: 'nat', label: tr('networkNAT'), disabled: netModeDisabled },
                { value: 'bridge', label: tr('networkBridge'), disabled: netModeDisabled },
                { value: 'proxy', label: tr('networkProxy'), disabled: netModeDisabled },
              ]}
              onChange={(v) => {
                const next = v as 'off' | 'nat' | 'bridge' | 'proxy'
                setNetMode(next)
                setNetError(null)
                if (next === 'bridge' && !netUplink) {
                  const firstUp = netInfo?.adapters?.find((a) => a.status === 'Up')?.guid || netInfo?.adapters?.[0]?.guid || ''
                  setNetUplink(firstUp)
                }
              }}
            />
            {netIsCustom && <div className="insp-field-hint">{tr('bridgeCustom')}</div>}
            {!netIsCustom && netActive && <div className="insp-field-hint">{tr('bridgeStopFirst')}</div>}
          </div>

          {netMode === 'bridge' && !netIsCustom && (
            <div className="insp-field-block has-sep">
              <div className="insp-field-top">
                <span className="insp-field-label">{tr('inspectorFieldHostNIC')}</span>
                {nicOptions.length > 0 ? (
                  <PopupSelect
                    label={tr('inspectorFieldHostNIC')}
                    value={netUplink}
                    options={nicOptions}
                    disabled={netUplinkDisabled}
                    onChange={(v) => { setNetUplink(v); setNetError(null) }}
                  />
                ) : (
                  <span className="insp-field-hint">{tr(netInfo ? 'bridgeNoAdapters' : 'bridgeLoading')}</span>
                )}
              </div>
              {netActive && canSwitchUplink && <div className="insp-field-hint">{tr('bridgeLiveSwitchHint')}</div>}
            </div>
          )}

          {netMode === 'proxy' && !netIsCustom && (
            <div className="insp-field-block has-sep">
              <div className="insp-field-hint">{tr('proxyModeHint')}</div>
            </div>
          )}

          {netMode === 'bridge' && !netIsCustom && plan && (
            <div className="insp-net-extra has-sep">
              <NpcapDependency
                plan={plan}
                locale={locale}
                disabled={netUplinkDisabled}
                onBusy={setNetApplying}
                onInstalled={() => setNetDepRefresh((v) => v + 1)}
              />
            </div>
          )}

          {(netInfo?.recovery_pending || planning || planError || netError || (netInfo?.notes && netInfo.notes.length > 0)) && (
            <div className="insp-field-block has-sep">
              {netInfo?.recovery_pending && <div className="notice notice-warn" role="status">{tr('bridgeRecoveryPending')}</div>}
              {planning && <div className="insp-field-hint" role="status">{tr(netMode === 'proxy' ? 'proxyPlanPending' : 'bridgePlanPending')}</div>}
              <NetworkErrorNotice error={planError} locale={locale} />
              {netInfo?.notes?.map((note) => <div key={note} className="insp-field-hint">{note}</div>)}
              <NetworkErrorNotice error={netError} locale={locale} />
            </div>
          )}

          {canUseHostDNS && matchedDetail && (
            <HostDNSRows
              locale={locale}
              detail={matchedDetail}
              running={running}
              busyAction={busyAction}
              state={hostDNS}
              onCopy={onCopy}
              onTypeText={onTypeText}
            />
          )}

          {(netDirty || canRepairNet) && (
            <div className="insp-net-bar" role="status">
              <span className="insp-net-warn">
                <Wifi size={13} aria-hidden="true" />
                <span>{tr(netDirty ? 'inspectorNetworkDisconnectWarn' : netInfo?.recovery_pending ? 'bridgeRecoveryPending' : netInfo?.mode === 'proxy' ? 'proxyNeedsRepair' : 'bridgeNeedsRepair')}</span>
              </span>
              <div className="insp-commit-actions">
                {netDirty && <Button variant="ghost" disabled={netApplying} onClick={cancelNetwork}>{tr('cancel')}</Button>}
                <Button variant="primary" busy={netApplying} disabled={!canApplyNet} onClick={() => void applyNetwork()}>
                  {tr(netDirty ? 'inspectorApply' : 'bridgeRepair')}
                </Button>
              </div>
            </div>
          )}
        </div>
      </section>

      <button type="button" className="insp-advanced-entry" disabled={!matchedDetail || detailStale || suspended} onClick={onOpenAdvancedSettings}>
        <span className="insp-advanced-left">
          <SlidersHorizontal size={14} aria-hidden="true" />
          <span>{tr('inspectorAdvancedEntry')}</span>
        </span>
        <ChevronRight size={14} aria-hidden="true" />
      </button>
    </div>
  )
}

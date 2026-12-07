import { useEffect, useState } from 'react'
import '../i18n/domains/settings.gen'
import { parseAppError, t } from '../i18n'
import type { I18nKey, ParsedAppError } from '../i18n'
import type { Locale, VMNetworkSettings as NetworkState } from '../types'
import { useNetworkPlan } from '../lib/useNetworkPlan'
import { NpcapDependency } from './NpcapDependency'
import { NetworkErrorNotice } from './NetworkErrorNotice'
import { Button } from '../ui/controls'
import { Segmented, SetGroup, SetRow, SetValue } from '../ui/settings'
import { api } from '../wails'

type Mode = 'off' | 'nat' | 'bridge' | 'proxy'

export function VMNetworkSettings({ name, locale, running, disabled, stagedDirty, pluginRefresh = 0, onBusy, onSaved }: {
  name: string
  locale: Locale
  running: boolean
  disabled: boolean
  stagedDirty: boolean
  pluginRefresh?: number
  onBusy: (busy: boolean) => void
  onSaved: () => void
}) {
  const tr = (key: I18nKey, vars?: Record<string, string | number>) => t(locale, key, vars)
  const [state, setState] = useState<NetworkState | null>(null)
  const [mode, setMode] = useState<Mode>('nat')
  const [uplink, setUplink] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ParsedAppError | null>(null)
  const [dependencyRefresh, setDependencyRefresh] = useState(0)
  const { plan, planning, planError } = useNetworkPlan(name, mode, uplink, !!state, `${dependencyRefresh}:${pluginRefresh}:${locale}`)

  useEffect(() => {
    let active = true
    setState(null)
    setError(null)
    api.GetVMNetworkSettings(name).then((next) => {
      if (!active) return
      setState(next)
      setDependencyRefresh((value) => value + 1)
      if (next.mode !== 'custom') setMode(next.mode as Mode)
      setUplink(next.uplink_guid)
    }).catch((err) => { if (active) setError(parseAppError(err)) })
    return () => { active = false }
  }, [name, running, locale])


  const apply = async () => {
    if (!state || busy || disabled || stagedDirty || planning || planError || (active && !canApplyWhileRunning)) return
    setBusy(true)
    onBusy(true)
    setError(null)
    try {
      const next = await api.ApplyVMNetwork(name, mode, uplink)
      setState(next)
      setDependencyRefresh((value) => value + 1)
      if (next.mode !== 'custom') setMode(next.mode as Mode)
      setUplink(next.uplink_guid)
      onSaved()
    } catch (err) {
      setError(parseAppError(err))
      // 失败后读取实际状态；回滚未完成时保留修复入口。
      try {
        const actual = await api.GetVMNetworkSettings(name)
        setState(actual)
        if (actual.mode !== 'custom') setMode(actual.mode as Mode)
        setUplink(actual.uplink_guid)
        setDependencyRefresh((value) => value + 1)
      } catch (refreshError) {
        console.warn('[network] refresh settings after apply failure:', refreshError)
      }
    } finally {
      setBusy(false)
      onBusy(false)
    }
  }

  const locked = disabled || busy || !state
  const active = running || !!state?.running
  const canSwitchUplink = state?.mode === 'bridge' && mode === 'bridge' && !state.recovery_pending
  const canRepairRunningProxy = state?.mode === 'proxy' && mode === 'proxy' && !state.recovery_pending
  const canApplyWhileRunning = canSwitchUplink || canRepairRunningProxy
  const changed = state && (mode !== state.mode || (mode === 'bridge' && uplink !== state.uplink_guid))
  const canRepair = state && (state.mode === 'bridge' || state.mode === 'proxy' || state.recovery_pending)
  const adapters = state?.adapters ?? []
  const status = !state ? tr('bridgeLoading')
    : state.mode === 'bridge'
      ? state.ready ? tr('bridgeReady') : tr('bridgeNeedsRepair')
      : state.mode === 'proxy'
        ? state.ready ? tr('proxyReady') : tr('proxyNeedsRepair')
        : state.mode === 'nat' ? tr('networkNAT') : state.mode === 'off' ? tr('off') : tr('bridgeCustom')

  return (
    <SetGroup title={tr('catNetwork')} note={tr('bridgeApplyHint')}>
      <SetValue title={tr('bridgeCurrent')} value={status} />
      <SetRow
        title={tr('networkTitle')}
        desc={tr('bridgeModeDesc')}
        disabled={locked || active || stagedDirty || state?.mode === 'custom'}
        reason={running || state?.running ? tr('bridgeStopFirst') : stagedDirty ? tr('bridgeSaveOther') : undefined}
        block={
          <Segmented label={tr('networkTitle')} value={mode} wide onChange={setMode} options={[
            { value: 'off', label: tr('off') },
            { value: 'nat', label: tr('networkNAT') },
            { value: 'bridge', label: tr('networkBridge') },
            { value: 'proxy', label: tr('networkProxy') },
          ]} />
        }
      />
      {mode === 'bridge' && (
        <SetRow
          title={tr('bridgeUplink')}
          desc={tr(active ? 'bridgeLiveSwitchHint' : 'bridgeUplinkHint')}
          disabled={locked || stagedDirty || (active && !canSwitchUplink) || state?.mode === 'custom'}
          block={
            <div className="bridge-adapters" role="radiogroup" aria-label={tr('bridgeUplink')}>
              {adapters.map((adapter) => (
                <label key={adapter.guid} className="bridge-adapter">
                  <input type="radio" name={`bridge-uplink-${name}`} value={adapter.guid} checked={adapter.guid === uplink} disabled={adapter.status !== 'Up'} onChange={() => setUplink(adapter.guid)} />
                  <span>
                    <strong>{adapter.name}</strong>
                    <span className="srow-desc">{adapter.description}</span>
                    <span className="srow-desc">{adapter.status === 'Up' ? tr('bridgeConnected') : tr('bridgeDisconnected')} · {adapter.speed}</span>
                  </span>
                </label>
              ))}
              {adapters.length === 0 && <span className="muted">{tr('bridgeNoAdapters')}</span>}
            </div>
          }
        />
      )}
      {state?.mode === 'bridge' && state.uplink_name && (
        <SetValue title={tr('bridgeUplink')} value={state.uplink_name} />
      )}
      {mode === 'bridge' && <NpcapDependency plan={plan} locale={locale} disabled={locked || stagedDirty} onBusy={(value) => { setBusy(value); onBusy(value) }} onInstalled={() => setDependencyRefresh((value) => value + 1)} />}
      {mode === 'proxy' && (
        <SetRow
          title={tr('proxyGatewayTitle')}
          desc={tr('proxyModeHint')}
        />
      )}
      {(state?.recovery_pending || planning || planError || (state?.notes?.length ?? 0) > 0 || error) && (
        <div className="srow">
          {state?.recovery_pending && <div className="notice notice-warn" role="status">{tr('bridgeRecoveryPending')}</div>}
          {planning && <div className="srow-desc" role="status">{tr(mode === 'proxy' ? 'proxyPlanPending' : 'bridgePlanPending')}</div>}
          <NetworkErrorNotice error={planError} locale={locale} />
          {state?.notes?.map((note) => <div key={note} className="srow-desc">{note}</div>)}
          <NetworkErrorNotice error={error} locale={locale} />
        </div>
      )}
      <SetRow
        title={tr('bridgeApplyTitle')}
        desc={tr(mode === 'proxy' ? 'proxyIndependentHint' : 'bridgeIndependentHint')}
        reason={active && !canApplyWhileRunning && (changed || canRepair) && !stagedDirty ? tr('bridgeStopFirst') : undefined}
        control={
          <Button busy={busy} disabled={locked || stagedDirty || planning || !!planError || (active && !canApplyWhileRunning) || (!changed && !canRepair) || (mode === 'bridge' && !uplink) || state?.mode === 'custom'} onClick={apply}>
            {changed ? tr('bridgeApply') : tr('bridgeRepair')}
          </Button>
        }
      />
    </SetGroup>
  )
}

import { Cpu, Globe, HardDrive, MemoryStick, Monitor, Network } from 'lucide-react'
import React from 'react'
import { I18nKey, t } from '../../i18n'
import { controllerLabel, formatBytes, formatDiskUsage, formatMemory, graphicsLabel, parseMemoryGB, resolveGuestLang } from '../../lib/format'
import { HostReport, Locale, VMDetail, VMInfo, VMStats } from '../../types'
import { Tip } from '../../ui/controls'

const GUEST_FAMILY_LABEL: Record<string, string> = { macos: 'macOS', linux: 'Linux', windows: 'Windows', android: 'Android' }

type Tone = '' | ' warn' | ' high'
const meterTone = (pct: number, warn = 75, high = 90): Tone => (pct >= high ? ' high' : pct >= warn ? ' warn' : '')
const clampPct = (v: number) => Math.min(100, Math.max(0, v))

interface Spec {
  key: string
  /** Shown only in the wide, single-column layout. */
  label: string
  icon: React.ReactNode
  value: string
  tip: string
  /** Cells in the first row reserve a meter slot so the row keeps its height. */
  meter?: { pct: number; tone: Tone; idle: boolean }
}

interface Props {
  locale: Locale
  running: boolean
  detail: VMDetail | null
  /** Non-macOS VMs: the cross-driver model. */
  vmInfo?: VMInfo | null
  isMacOSDriver: boolean
  guestFamily: string
  host: HostReport
  stats: VMStats | null
}

// Summary presents each fact once in user-facing words; raw upstream values stay in "Technical details".
function vmSpecs({ locale, running, detail, vmInfo, isMacOSDriver, guestFamily, host, stats }: Props): Spec[] {
  const tr = (k: I18nKey, v?: Record<string, string | number>) => t(locale, k, v)
  const specs: Spec[] = []
  if (detail) {
    const live = running && !!stats
    const cpuPct = live ? clampPct(stats!.cpu_percent || 0) : 0
    const memGB = parseMemoryGB(detail.memory) ?? 0
    const rss = live ? stats!.memory_rss_bytes : 0
    const memPct = memGB > 0 && rss > 0 ? clampPct((rss / (memGB * 1024 ** 3)) * 100) : 0
    const diskKnown = !!stats && stats.disk_virtual_bytes > 0 && stats.disk_actual_bytes > 0
    const diskPct = diskKnown ? clampPct((stats!.disk_actual_bytes / stats!.disk_virtual_bytes) * 100) : 0
    const mem = formatMemory(detail.memory, locale)

    specs.push(
      {
        key: 'cpu', label: tr('factCPU'), icon: <Cpu size={15} aria-hidden="true" />, value: tr('cores', { n: detail.cpus }),
        tip: live ? tr('specCPULiveTip', { n: detail.cpus, pct: Math.round(cpuPct) }) : tr('specCPUTip', { n: detail.cpus }),
        meter: { pct: cpuPct, tone: meterTone(cpuPct), idle: !live },
      },
      {
        key: 'mem', label: tr('factMemory'), icon: <MemoryStick size={15} aria-hidden="true" />, value: mem,
        tip: live && rss > 0 ? tr('specMemLiveTip', { mem, used: formatBytes(rss, locale) }) : tr('specMemTip', { mem }),
        meter: { pct: memPct, tone: '', idle: !live },
      },
      {
        key: 'disk', label: tr('factDisk'), icon: <HardDrive size={15} aria-hidden="true" />,
        value: diskKnown ? formatDiskUsage(stats!.disk_actual_bytes, stats!.disk_virtual_bytes, locale) : controllerLabel(detail.disk_controller),
        tip: diskKnown
          ? tr('specDiskUsage', { ctl: controllerLabel(detail.disk_controller), used: formatBytes(stats!.disk_actual_bytes, locale), max: formatBytes(stats!.disk_virtual_bytes, locale) })
          : tr('specDiskTip', { ctl: controllerLabel(detail.disk_controller) }),
        meter: { pct: diskPct, tone: meterTone(diskPct, 85, 95), idle: !diskKnown },
      },
      {
        key: 'gfx', label: tr('factGraphics'), icon: <Monitor size={15} aria-hidden="true" />,
        value: graphicsLabel(locale, detail, host),
        tip: tr('specGraphicsTip', { gfx: graphicsLabel(locale, detail, host) }),
      },
      {
        key: 'net', label: tr('fieldNetwork'), icon: <Network size={15} aria-hidden="true" />,
        value: detail.network_mode === 'bridge' ? tr('netBridge') : detail.network_mode === 'proxy' ? tr('netProxy') : detail.network_mode === 'custom' ? tr('netCustom') : detail.network ? tr('netShared') : tr('netOff'),
        tip: detail.network_mode === 'bridge' ? tr('specNetBridgeTip') : detail.network_mode === 'proxy' ? tr('specNetProxyTip') : !detail.network ? tr('specNetOffTip') : detail.ssh_port > 0 ? tr('specNetSSHTip', { port: detail.ssh_port }) : tr('specNetTip'),
      },
    )
    if (detail.guest_lang) {
      const lang = resolveGuestLang(locale, detail.guest_lang)
      specs.push({
        key: 'lang', label: tr('specLang'), icon: <Globe size={15} aria-hidden="true" />, value: lang.label,
        tip: lang.detail
          ? tr('specLangTipDetail', { label: lang.label, detail: lang.detail })
          : tr('specLangTip', { label: lang.label }),
      })
    }
  } else if (vmInfo && !isMacOSDriver) {
    // Other drivers describe a VM through the cross-driver model only.
    const live = running && !!stats
    const guestOS = vmInfo.guest_os
    const osName = [guestOS?.distro || GUEST_FAMILY_LABEL[guestFamily] || '', guestOS?.version ?? ''].filter(Boolean).join(' ')
    if (osName) {
      specs.push({
        key: 'os', label: tr('factGuestOS'), icon: <Monitor size={15} aria-hidden="true" />, value: osName,
        tip: guestOS?.arch ? `${osName} · ${guestOS.arch}` : osName,
      })
    }
    if ((vmInfo.cpus ?? 0) > 0) {
      const cpus = vmInfo.cpus ?? 0
      const cpuPct = live ? clampPct(stats!.cpu_percent || 0) : 0
      specs.push({
        key: 'cpu', label: tr('factCPU'), icon: <Cpu size={15} aria-hidden="true" />, value: tr('cores', { n: cpus }),
        tip: live ? tr('specCPULiveTip', { n: cpus, pct: Math.round(cpuPct) }) : tr('specCPUTip', { n: cpus }),
        meter: { pct: cpuPct, tone: meterTone(cpuPct), idle: !live },
      })
    }
    if (vmInfo.memory) {
      const memGB = parseMemoryGB(vmInfo.memory) ?? 0
      const rss = live ? stats!.memory_rss_bytes : 0
      const memPct = memGB > 0 && rss > 0 ? clampPct((rss / (memGB * 1024 ** 3)) * 100) : 0
      const mem = formatMemory(vmInfo.memory, locale)
      specs.push({
        key: 'mem', label: tr('factMemory'), icon: <MemoryStick size={15} aria-hidden="true" />, value: mem,
        tip: live && rss > 0 ? tr('specMemLiveTip', { mem, used: formatBytes(rss, locale) }) : tr('specMemTip', { mem }),
        meter: { pct: memPct, tone: '', idle: !live },
      })
    }
    if (vmInfo.disk_summary) {
      const diskKnown = !!stats && stats.disk_virtual_bytes > 0 && stats.disk_actual_bytes > 0
      const diskPct = diskKnown ? clampPct((stats!.disk_actual_bytes / stats!.disk_virtual_bytes) * 100) : 0
      specs.push({
        key: 'disk', label: tr('factDisk'), icon: <HardDrive size={15} aria-hidden="true" />,
        value: diskKnown ? formatDiskUsage(stats!.disk_actual_bytes, stats!.disk_virtual_bytes, locale) : vmInfo.disk_summary,
        tip: vmInfo.disk_summary,
        meter: { pct: diskPct, tone: meterTone(diskPct, 85, 95), idle: !diskKnown },
      })
    }
  }
  return specs
}

export const VMSummary: React.FC<Props> = (props) => {
  const specs = vmSpecs(props)
  if (specs.length === 0) return null
  return (
    <div className={`vm-spec-card rg-p-vm-summary${props.running ? ' is-live' : ''}`} role="list" data-rg-slot="vm.card">
      {specs.map((s) => (
        <Tip key={s.key} label={s.tip}>
          <div className="vm-spec-cell" role="listitem" tabIndex={0}>
            <span className="vm-spec-icon">{s.icon}</span>
            <span className="vm-spec-label">{s.label}</span>
            <span className="vm-spec-val">{s.value}</span>
            {s.meter && (
              <span className="vm-spec-meter" data-idle={s.meter.idle || undefined} aria-hidden="true">
                <span className={`meter-fill${s.meter.tone}`} style={{ transform: `scaleX(${s.meter.idle ? 0 : s.meter.pct / 100})` }} />
              </span>
            )}
          </div>
        </Tip>
      ))}
    </div>
  )
}

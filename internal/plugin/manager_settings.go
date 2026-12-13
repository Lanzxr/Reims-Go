package plugin

import (
	"fmt"
	"sort"

	"github.com/Nwflower/reims-go/internal/secretstore"
)

// --- Settings store (app-scoped & vm-scoped, hiding x-secret on readback) ---

func inheritsAppSetting(schema *SettingsSchema, key string) bool {
	if schema == nil {
		return false
	}
	prop, exists := schema.Properties[key]
	if !exists {
		return false
	}
	if prop.Scope != "" {
		return prop.Scope == "both"
	}
	return schema.Scope == "both"
}

func (m *Manager) GetSettings(pluginID, vmName string, maskSecrets bool) map[string]any {
	var schema *SettingsSchema
	if info, ok := m.registry.ManifestOf(pluginID); ok {
		schema = info.Settings
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]any{}
	// Seed defaults from schema.
	if schema != nil {
		for k, prop := range schema.Properties {
			if prop.Default != nil {
				out[k] = prop.Default
			}
		}
	}
	if m.state != nil {
		if rec := m.state.Plugins[pluginID]; rec != nil {
			for k, v := range rec.AppSettings {
				if vmName == "" || inheritsAppSetting(schema, k) {
					out[k] = v
				}
			}
			if vmName != "" {
				for k, v := range rec.VMSettings[vmName] {
					out[k] = v
				}
			}
		}
	}
	if maskSecrets {
		if schema == nil {
			return map[string]any{}
		}
		for k, v := range out {
			prop, ok := schema.Properties[k]
			if !ok {
				delete(out, k)
				continue
			}
			if (prop.Secret || secretstore.IsEnvelope(v)) && v != "" {
				out[k] = "••••••••"
			}
		}
	}
	return out
}

// DownloaderSettings returns a plugin's app settings to its own downloader
// sidecar, decrypting x-secret values only for that download request.
func (m *Manager) DownloaderSettings(pluginID string) (map[string]any, error) {
	info, ok := m.registry.Info(pluginID)
	if !ok {
		return nil, fmt.Errorf("plugin %q is unavailable", pluginID)
	}
	settings := m.GetSettings(pluginID, "", true)
	for key, value := range settings {
		if info.Settings == nil || !info.Settings.Properties[key].Secret {
			continue
		}
		if value == "" {
			continue
		}
		if !m.SettingConfigured(pluginID, "", key) {
			delete(settings, key)
			continue
		}
		plain, err := m.SecretSetting(pluginID, "", key)
		if err != nil {
			return nil, fmt.Errorf("decrypt downloader setting %q: %w", key, err)
		}
		settings[key] = plain
	}
	return settings, nil
}

// SettingConfigured reports whether a value was explicitly saved at the requested scope.
func (m *Manager) SettingConfigured(pluginID, vmName, key string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return false
	}
	rec := m.state.Plugins[pluginID]
	if rec == nil {
		return false
	}
	if vmName != "" {
		if _, ok := rec.VMSettings[vmName][key]; ok {
			return true
		}
		var schema *SettingsSchema
		if info, ok := m.registry.ManifestOf(pluginID); ok {
			schema = info.Settings
		}
		if !inheritsAppSetting(schema, key) {
			return false
		}
	}
	_, ok := rec.AppSettings[key]
	return ok
}

// SavedBoolSetting reads an explicitly stored boolean without applying schema
// defaults. Security decisions must not be authorized by plugin metadata.
func (m *Manager) SavedBoolSetting(pluginID, vmName, key string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return false
	}
	record := m.state.Plugins[pluginID]
	if record == nil {
		return false
	}
	values := record.AppSettings
	if vmName != "" {
		values = record.VMSettings[vmName]
	}
	enabled, _ := values[key].(bool)
	return enabled
}

func (m *Manager) SetSettings(pluginID, vmName string, values map[string]any) error {
	return m.setSettings(pluginID, vmName, values, internalSettings)
}

// HasSettingOverride reports whether vmName has an explicit per-VM entry for
// key, including an explicitly cleared empty string.
func (m *Manager) HasSettingOverride(pluginID, vmName, key string) bool {
	if vmName == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return false
	}
	record := m.state.Plugins[pluginID]
	if record == nil {
		return false
	}
	values := record.VMSettings[vmName]
	if values == nil {
		return false
	}
	_, ok := values[key]
	return ok
}

type settingPolicy int

const (
	internalSettings settingPolicy = iota
	declaredSettings
	secretOnly
)

// SetDeclaredSettings fences user input against stale or missing plugin schemas.
func (m *Manager) SetDeclaredSettings(pluginID, vmName string, values map[string]any) error {
	return m.setSettings(pluginID, vmName, values, declaredSettings)
}

// SetSecretSetting prevents a session from passing a password through a
// setting that lost its secret declaration during a plugin reload.
func (m *Manager) SetSecretSetting(pluginID, vmName, key, value string) error {
	err := m.setSettings(pluginID, vmName, map[string]any{key: value}, secretOnly)
	if err != nil && value == "" && m.opts.Logger != nil {
		m.opts.Logger("plugin", "Could not clear a protected setting. Check credential access and data folder permissions.")
	}
	return err
}

func (m *Manager) setSettings(pluginID, vmName string, values map[string]any, policy settingPolicy) error {
	info, _ := m.registry.ManifestOf(pluginID)
	prior, err := m.settingsSnapshot(pluginID, vmName)
	if err != nil {
		return err
	}
	tx := settingsChange{pluginID: pluginID, vm: vmName, schema: info.Settings, prior: prior, changes: make(map[string]any, len(values))}
	for key, value := range values {
		if policy != internalSettings {
			if info.Settings == nil {
				return fmt.Errorf("plugin %q has no settings schema", pluginID)
			}
			if _, ok := info.Settings.Properties[key]; !ok {
				return fmt.Errorf("unknown setting %q", key)
			}
		}
		if info.Settings == nil || !info.Settings.Properties[key].Secret {
			if policy == secretOnly || secretstore.IsEnvelope(prior[key]) {
				return fmt.Errorf("setting %q requires a secret schema", key)
			}
			tx.changes[key] = value
			continue
		}
		if policy != secretOnly && value == "••••••••" {
			continue
		}
		if old, exists := prior[key]; exists && old == nil {
			return secretstore.ErrCorrupt
		}
		scope := secretstore.Scope{Plugin: pluginID, VM: vmName, Setting: key}
		protected, err := m.prepareSecret(scope, &tx, value)
		if err != nil {
			return fmt.Errorf("protect secret setting %q: %w", key, err)
		}
		tx.changes[key] = protected
	}
	if len(tx.changes) == 0 {
		return nil
	}
	return m.saveSettings(tx)
}

// SavedVMSettingsForPlugin returns a copy of all saved per-VM setting maps for pluginID.
func (m *Manager) SavedVMSettingsForPlugin(pluginID string) map[string]map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return nil
	}
	rec := m.state.Plugins[pluginID]
	if rec == nil || len(rec.VMSettings) == 0 {
		return nil
	}
	out := make(map[string]map[string]any, len(rec.VMSettings))
	for vmName, kv := range rec.VMSettings {
		cp := make(map[string]any, len(kv))
		for k, v := range kv {
			cp[k] = v
		}
		out[vmName] = cp
	}
	return out
}

// GetAllVMSettings returns pluginID -> settings map for vmName across active plugins.
func (m *Manager) GetAllVMSettings(vmName string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, info := range m.registry.List() {
		if info.State != StateActive && info.State != StateDegraded {
			continue
		}
		if info.Settings == nil {
			continue
		}
		hasVMProp := info.Settings.Scope == "vm" || info.Settings.Scope == "both"
		if !hasVMProp {
			for _, p := range info.Settings.Properties {
				if p.Scope == "vm" || p.Scope == "both" {
					hasVMProp = true
					break
				}
			}
		}
		if hasVMProp {
			out[info.ID] = m.GetSettings(info.ID, vmName, true)
		}
	}
	return out
}

// ActiveVMNamesWithSetting scans saved VM settings for pluginID where key==true.
func (m *Manager) ActiveVMNamesWithSetting(pluginID, key string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == nil {
		return nil
	}
	rec := m.state.Plugins[pluginID]
	if rec == nil || len(rec.VMSettings) == 0 {
		return nil
	}
	var out []string
	for vmName, kv := range rec.VMSettings {
		if b, ok := kv[key].(bool); ok && b {
			out = append(out, vmName)
		}
	}
	sort.Strings(out)
	return out
}

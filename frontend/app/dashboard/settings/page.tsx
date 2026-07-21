"use client";

import { FormEvent, useEffect, useState } from "react";
import { BellRing, Moon, RefreshCw, Volume2 } from "lucide-react";
import { PageHeader } from "@/components/widgets/PageHeader";

type SettingsState = {
  denseTables: boolean;
  audibleAlerts: boolean;
  desktopNotifications: boolean;
  refreshSeconds: number;
};

const defaults: SettingsState = {
  denseTables: true,
  audibleAlerts: false,
  desktopNotifications: false,
  refreshSeconds: 5
};

export default function SettingsPage() {
  const [settings, setSettings] = useState<SettingsState>(defaults);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem("sentraiq-settings");
      if (raw) setSettings({ ...defaults, ...(JSON.parse(raw) as Partial<SettingsState>) });
    } catch {
      setSettings(defaults);
    }
  }, []);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    window.localStorage.setItem("sentraiq-settings", JSON.stringify(settings));
    setSaved(true);
    window.setTimeout(() => setSaved(false), 1800);
  }

  return (
    <div data-testid="settings-ready">
      <PageHeader kicker="Controls" title="System Settings" copy="Local operator preferences for the Next.js dashboard shell." />
      <form className="panel settings-grid" onSubmit={save}>
        <label className="setting-row">
          <span><Moon size={18} /> Dense table layout</span>
          <input type="checkbox" checked={settings.denseTables} onChange={(event) => setSettings({ ...settings, denseTables: event.target.checked })} />
        </label>
        <label className="setting-row">
          <span><Volume2 size={18} /> Audible critical alerts</span>
          <input type="checkbox" checked={settings.audibleAlerts} onChange={(event) => setSettings({ ...settings, audibleAlerts: event.target.checked })} />
        </label>
        <label className="setting-row">
          <span><BellRing size={18} /> Desktop notifications</span>
          <input type="checkbox" checked={settings.desktopNotifications} onChange={(event) => setSettings({ ...settings, desktopNotifications: event.target.checked })} />
        </label>
        <label className="setting-row stacked">
          <span><RefreshCw size={18} /> Background refresh interval</span>
          <input
            className="field"
            type="number"
            min={1}
            max={60}
            value={settings.refreshSeconds}
            onChange={(event) => setSettings({ ...settings, refreshSeconds: Number(event.target.value) })}
          />
        </label>
        <div className="form-actions">
          <button className="submit-button" type="submit">Save settings</button>
          {saved ? <span className="save-state">Saved</span> : null}
        </div>
      </form>
    </div>
  );
}

import { ThemeSettings, useThemeState } from "./ThemeControl";

export function SettingsPage() {
  const { theme, choose, announce } = useThemeState();
  return (
    <div className="panel">
      <h2>Appearance</h2>
      <ThemeSettings theme={theme} onChoose={choose} />
      <p className="muted">Existing owner pages stay available at <a href="/account">/account</a> and <a href="/approvals">/approvals</a>.</p>
      <div className="sr-only" aria-live="polite">{announce}</div>
    </div>
  );
}

export function PlaceholderPage({ title, href, label }: { title: string; href: string; label: string }) {
  return (
    <div className="panel">
      <h2>{title}</h2>
      <p>This console page ships in a later v0.4 pull request. The current owner page remains available.</p>
      <p><a className="btn" href={href}>{label}</a></p>
    </div>
  );
}

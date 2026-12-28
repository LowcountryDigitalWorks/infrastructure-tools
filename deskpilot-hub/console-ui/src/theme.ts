export type ThemeMode = "light" | "dark" | "system";

export const THEME_KEY = "deskpilot_theme";

export function isThemeMode(value: string | null | undefined): value is ThemeMode {
  return value === "light" || value === "dark" || value === "system";
}

export function readTheme(): ThemeMode {
  const attr = document.documentElement.getAttribute("data-theme");
  if (isThemeMode(attr)) return attr;
  try {
    const stored = window.localStorage.getItem(THEME_KEY);
    if (isThemeMode(stored)) return stored;
  } catch {
    /* ignore */
  }
  return "system";
}

export function applyTheme(mode: ThemeMode): void {
  document.documentElement.setAttribute("data-theme", mode);
  try {
    window.localStorage.setItem(THEME_KEY, mode);
  } catch {
    /* ignore */
  }
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${THEME_KEY}=${mode}; Path=/; SameSite=Lax; Max-Age=31536000${secure}`;
}

export function themeLabel(mode: ThemeMode): string {
  switch (mode) {
    case "light":
      return "Light";
    case "dark":
      return "Dark";
    case "system":
      return "System";
    default: {
      const exhaustive: never = mode;
      return exhaustive;
    }
  }
}

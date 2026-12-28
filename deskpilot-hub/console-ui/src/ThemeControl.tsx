import { Button } from "@base-ui/react/button";
import { Radio } from "@base-ui/react/radio";
import { RadioGroup } from "@base-ui/react/radio-group";
import { Check, Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { applyTheme, readTheme, themeLabel, type ThemeMode } from "./theme";

const MODES: ThemeMode[] = ["light", "dark", "system"];

function ModeIcon({ mode }: { mode: ThemeMode }) {
  switch (mode) {
    case "light":
      return <Sun size={18} aria-hidden="true" />;
    case "dark":
      return <Moon size={18} aria-hidden="true" />;
    case "system":
      return <Monitor size={18} aria-hidden="true" />;
    default: {
      const exhaustive: never = mode;
      return exhaustive;
    }
  }
}

export function useThemeState() {
  const [theme, setTheme] = useState<ThemeMode>(() => readTheme());
  const [announce, setAnnounce] = useState("");

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === "deskpilot_theme" && (event.newValue === "light" || event.newValue === "dark" || event.newValue === "system")) {
        applyTheme(event.newValue);
        setTheme(event.newValue);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const choose = (mode: ThemeMode) => {
    applyTheme(mode);
    setTheme(mode);
    setAnnounce(`Theme: ${themeLabel(mode)}`);
  };

  return { theme, choose, announce };
}

export function ThemeControl({
  theme,
  onChoose,
}: {
  theme: ThemeMode;
  onChoose: (mode: ThemeMode) => void;
}) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const buttonRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <>
      <div className="theme-seg" role="radiogroup" aria-label="Theme">
        {MODES.map((mode) => (
          <button
            key={mode}
            type="button"
            role="radio"
            aria-checked={theme === mode}
            tabIndex={theme === mode ? 0 : -1}
            onClick={() => onChoose(mode)}
            onKeyDown={(event) => {
              if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
              event.preventDefault();
              const index = MODES.indexOf(theme);
              const next = event.key === "ArrowRight" ? (index + 1) % MODES.length : (index + MODES.length - 1) % MODES.length;
              onChoose(MODES[next]);
            }}
          >
            <ModeIcon mode={mode} />
            {theme === mode ? <Check size={16} aria-hidden="true" /> : null}
            <span>{themeLabel(mode)}</span>
          </button>
        ))}
      </div>
      <div className="theme-menu">
        <Button
          ref={buttonRef}
          className="icon-btn"
          aria-label={`Theme: ${themeLabel(theme)}`}
          aria-haspopup="menu"
          aria-expanded={open}
          aria-controls={menuId}
          onClick={() => setOpen((value) => !value)}
        >
          <ModeIcon mode={theme} />
        </Button>
        {open ? (
          <div className="theme-menu-list" role="menu" id={menuId}>
            {MODES.map((mode) => (
              <button
                key={mode}
                type="button"
                role="menuitemradio"
                aria-checked={theme === mode}
                onClick={() => {
                  onChoose(mode);
                  setOpen(false);
                  buttonRef.current?.focus();
                }}
              >
                <ModeIcon mode={mode} />
                {themeLabel(mode)}
                {theme === mode ? <Check size={16} aria-hidden="true" /> : null}
              </button>
            ))}
          </div>
        ) : null}
      </div>
    </>
  );
}

export function ThemeSettings({
  theme,
  onChoose,
}: {
  theme: ThemeMode;
  onChoose: (mode: ThemeMode) => void;
}) {
  return (
    <RadioGroup
      className="theme-settings"
      aria-label="Theme"
      value={theme}
      onValueChange={(value) => {
        if (value === "light" || value === "dark" || value === "system") onChoose(value);
      }}
    >
      {MODES.map((mode) => (
        <label key={mode} className="chip">
          <Radio.Root value={mode}>
            <Radio.Indicator>
              <Check size={16} aria-hidden="true" />
            </Radio.Indicator>
          </Radio.Root>
          <ModeIcon mode={mode} />
          {themeLabel(mode)}
        </label>
      ))}
      <p className="muted">System follows your device setting.</p>
    </RadioGroup>
  );
}

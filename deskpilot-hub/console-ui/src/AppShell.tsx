import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import {
  Activity,
  CheckSquare,
  Files,
  FolderLock,
  MoreHorizontal,
  Server,
  Settings,
  Shield,
} from "lucide-react";
import { ThemeControl, useThemeState } from "./ThemeControl";

const NAV = [
  { to: "/fleet", label: "Fleet", icon: Server },
  { to: "/approvals", label: "Approvals", icon: Shield },
  { to: "/activity", label: "Activity", icon: Activity },
  { to: "/files", label: "Files", icon: Files },
  { to: "/checks", label: "Checks", icon: CheckSquare },
  { to: "/access", label: "Access", icon: FolderLock },
  { to: "/settings", label: "Settings", icon: Settings },
] as const;

export function AppShell() {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const { theme, choose, announce } = useThemeState();
  const title = NAV.find((item) => pathname === item.to || pathname.startsWith(`${item.to}/`))?.label ?? "Console";

  return (
    <div className="shell">
      <aside className="rail" aria-label="Console">
        <div className="rail-brand">DeskPilot</div>
        <nav className="rail-nav">
          {NAV.map((item) => {
            const Icon = item.icon;
            const current = pathname === item.to || pathname.startsWith(`${item.to}/`);
            return (
              <Link key={item.to} to={item.to} className="rail-link" aria-current={current ? "page" : undefined} aria-label={item.label}>
                <Icon size={18} aria-hidden="true" />
                <span className="rail-label">{item.label}</span>
              </Link>
            );
          })}
        </nav>
        <p className="rail-muted">Owner console · v0.4.0</p>
      </aside>
      <div className="main-col">
        <header className="header">
          <h1>{title}</h1>
          <div className="header-actions">
            <ThemeControl theme={theme} onChoose={choose} />
          </div>
        </header>
        <main id="main" className="content">
          <Outlet />
        </main>
        <nav className="bottom-tabs" aria-label="Primary">
          <Link to="/fleet" aria-current={pathname.startsWith("/fleet") ? "page" : undefined}>Fleet</Link>
          <Link to="/approvals" aria-current={pathname.startsWith("/approvals") ? "page" : undefined}>Approvals</Link>
          <Link to="/activity" aria-current={pathname.startsWith("/activity") ? "page" : undefined}>Activity</Link>
          <Link to="/files" aria-current={pathname.startsWith("/files") ? "page" : undefined}>Files</Link>
          <Link to="/settings" aria-current={pathname.startsWith("/settings") ? "page" : undefined}>
            <MoreHorizontal size={18} aria-hidden="true" />
            More
          </Link>
        </nav>
      </div>
      <div className="sr-only" aria-live="polite">{announce}</div>
    </div>
  );
}

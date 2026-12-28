import {
  createRootRoute,
  createRoute,
  createRouter,
  redirect,
} from "@tanstack/react-router";
import { AppShell } from "./AppShell";
import { FleetPage } from "./FleetPage";
import { PlaceholderPage, SettingsPage } from "./SettingsPage";
import { TargetDetailPage } from "./TargetDetailPage";

const rootRoute = createRootRoute({
  component: AppShell,
});

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  beforeLoad: () => {
    throw redirect({ to: "/fleet" });
  },
});

const fleetRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/fleet",
  component: FleetPage,
});

const fleetDetailRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/fleet/$targetId",
  component: TargetDetailPage,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/settings",
  component: SettingsPage,
});

const approvalsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/approvals",
  component: () => <PlaceholderPage title="Approvals" href="/approvals" label="Open current approvals" />,
});

const activityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/activity",
  component: () => <PlaceholderPage title="Activity" href="/account" label="Open control panel activity" />,
});

const filesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/files",
  component: () => <PlaceholderPage title="Files" href="/account" label="Open control panel" />,
});

const checksRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/checks",
  component: () => <PlaceholderPage title="Checks" href="/console/fleet" label="Run checks from Fleet" />,
});

const accessRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/access",
  component: () => <PlaceholderPage title="Access" href="/account" label="Open control panel access" />,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  fleetRoute,
  fleetDetailRoute,
  settingsRoute,
  approvalsRoute,
  activityRoute,
  filesRoute,
  checksRoute,
  accessRoute,
]);

export const router = createRouter({
  routeTree,
  basepath: "/console",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

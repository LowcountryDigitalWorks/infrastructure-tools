import { AlertTriangle, Ban, Circle, CircleHelp, ShieldAlert, WifiOff } from "lucide-react";
import { statusLabel, type FleetStatus } from "./status";

export function StatusPill({ status }: { status: FleetStatus }) {
  const label = statusLabel(status);
  let icon = <Circle size={14} aria-hidden="true" />;
  switch (status) {
    case "online":
      icon = <Circle size={14} aria-hidden="true" />;
      break;
    case "degraded":
      icon = <AlertTriangle size={14} aria-hidden="true" />;
      break;
    case "offline":
      icon = <WifiOff size={14} aria-hidden="true" />;
      break;
    case "disabled":
      icon = <Ban size={14} aria-hidden="true" />;
      break;
    case "unauthorized":
    case "token_insecure":
      icon = <ShieldAlert size={14} aria-hidden="true" />;
      break;
    case "unknown":
      icon = <CircleHelp size={14} aria-hidden="true" />;
      break;
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
  return (
    <span className={`badge badge-${status}`}>
      {icon}
      <span>{label}</span>
    </span>
  );
}

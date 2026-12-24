export const LIFECYCLE_STATES = [
  "LEAD",
  "QUALIFIED",
  "PROPOSED",
  "WON",
  "ACTIVE",
  "RENEWAL_DUE",
  "ENDED",
  "LOST",
] as const;

export type LifecycleState = (typeof LIFECYCLE_STATES)[number];

const FORWARD: Record<LifecycleState, readonly LifecycleState[]> = {
  LEAD: ["QUALIFIED", "LOST"],
  QUALIFIED: ["PROPOSED", "LOST"],
  PROPOSED: ["WON", "LOST"],
  WON: ["ACTIVE", "LOST"],
  ACTIVE: ["RENEWAL_DUE", "ENDED", "LOST"],
  RENEWAL_DUE: ["ACTIVE", "ENDED", "LOST"],
  ENDED: [],
  LOST: [],
};

export type LifecycleDecision =
  | { action: "apply"; next: LifecycleState }
  | { action: "noop"; reason: "replay" }
  | { action: "hold"; reason: "stale" | "cross_scope" | "illegal_transition" };

export function isLifecycleState(value: unknown): value is LifecycleState {
  return (
    typeof value === "string" &&
    (LIFECYCLE_STATES as readonly string[]).includes(value)
  );
}

export function decideLifecycleTransition(input: {
  current: LifecycleState;
  requested: LifecycleState;
  currentScope: string;
  requestedScope: string;
  currentRevision: number;
  requestedRevision: number;
}): LifecycleDecision {
  if (input.currentScope !== input.requestedScope) {
    return { action: "hold", reason: "cross_scope" };
  }
  if (input.requestedRevision < input.currentRevision) {
    return { action: "hold", reason: "stale" };
  }
  if (
    input.requested === input.current &&
    input.requestedRevision === input.currentRevision
  ) {
    return { action: "noop", reason: "replay" };
  }
  if (FORWARD[input.current].includes(input.requested)) {
    return { action: "apply", next: input.requested };
  }
  return { action: "hold", reason: "illegal_transition" };
}

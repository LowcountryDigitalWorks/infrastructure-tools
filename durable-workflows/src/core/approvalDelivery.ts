import type {
  AcceptApprovalResult,
  ApprovalDecision,
  ApprovalRequestRecord,
} from "./types.js";

export function isApprovalApplied(status: ApprovalRequestRecord["status"]): boolean {
  return status === "applied" || status === "consumed";
}

export function isApprovalAwaitingDelivery(
  status: ApprovalRequestRecord["status"],
): boolean {
  return (
    status === "accepted" ||
    status === "dispatch_unknown" ||
    status === "delivering" ||
    status === "delivered"
  );
}

export function expectedApprovalTokenHash(
  record: ApprovalRequestRecord,
  decision: ApprovalDecision,
): string {
  switch (decision) {
    case "approved":
      return record.approve_token_hash;
    case "rejected":
      return record.reject_token_hash;
    default: {
      const exhaustive: never = decision;
      return exhaustive;
    }
  }
}

export function evaluateApprovalAcceptance(input: {
  record: ApprovalRequestRecord | null;
  workflowId: string;
  decision: ApprovalDecision;
  tokenHash: string;
  acceptedAt: string;
}): AcceptApprovalResult {
  const { record } = input;
  if (!record) {
    return "missing";
  }
  if (record.workflow_id !== input.workflowId) {
    return "workflow_mismatch";
  }
  if (input.tokenHash !== expectedApprovalTokenHash(record, input.decision)) {
    return "token_mismatch";
  }
  if (record.status === "expired") {
    return "expired";
  }
  if (
    record.status === "pending" &&
    Date.parse(record.expires_at) <= Date.parse(input.acceptedAt)
  ) {
    return "expired";
  }
  if (isApprovalApplied(record.status)) {
    return "already_applied";
  }
  if (record.status === "pending") {
    return "accepted";
  }
  if (isApprovalAwaitingDelivery(record.status)) {
    if (record.decision === input.decision) {
      return "retry_delivery";
    }
    return "decision_conflict";
  }
  return "already_applied";
}

export function approvalApplicationObserved(input: {
  decision: ApprovalDecision;
  receiptStatus: string | null;
}): boolean {
  if (input.receiptStatus === null) {
    return false;
  }
  switch (input.decision) {
    case "rejected":
      return input.receiptStatus === "REJECTED";
    case "approved":
      return (
        input.receiptStatus === "COMPLETED" ||
        input.receiptStatus === "HELD" ||
        input.receiptStatus === "DISPATCHING" ||
        input.receiptStatus === "AMBIGUOUS_HOLD"
      );
    default: {
      const exhaustive: never = input.decision;
      return exhaustive;
    }
  }
}

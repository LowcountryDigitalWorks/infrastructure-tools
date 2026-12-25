import type {
  BillingEvent,
  MercuryReconciliationMatch,
  MercuryReconciliationReport,
  MercuryTransactionRecord,
  MercuryUnmatchedDeposit,
} from "./billingProvider.js";

export const DEFAULT_MERCURY_DATE_WINDOW_DAYS = 3;

export interface MercuryReconcileInput {
  paidInvoices: BillingEvent[];
  transactions: MercuryTransactionRecord[];
  dateWindowDays?: number;
}

function parseUtcDay(value: string): number | null {
  const isoDay = value.slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(isoDay)) {
    const parsed = Date.parse(value);
    if (Number.isNaN(parsed)) {
      return null;
    }
    return Math.floor(parsed / 86_400_000);
  }
  const parsed = Date.parse(`${isoDay}T00:00:00.000Z`);
  if (Number.isNaN(parsed)) {
    return null;
  }
  return Math.floor(parsed / 86_400_000);
}

function daysApart(left: string, right: string): number | null {
  const a = parseUtcDay(left);
  const b = parseUtcDay(right);
  if (a === null || b === null) {
    return null;
  }
  return Math.abs(a - b);
}

function invoiceAmount(event: BillingEvent): number | null {
  return event.amount_cents;
}

function findMatch(
  invoice: BillingEvent,
  transactions: MercuryTransactionRecord[],
  used: Set<string>,
  dateWindowDays: number,
): MercuryReconciliationMatch | null {
  const amount = invoiceAmount(invoice);
  if (amount === null) {
    return null;
  }

  const unused = transactions.filter((txn) => !used.has(txn.id));

  const byOperation = unused.find(
    (txn) =>
      txn.operation_ref === invoice.operation_ref && txn.amount_cents === amount,
  );
  if (byOperation) {
    return {
      invoice_event_id: invoice.event_id,
      operation_ref: invoice.operation_ref,
      invoice_number: invoice.invoice_number,
      amount_cents: amount,
      mercury_transaction_id: byOperation.id,
      match_basis: "operation_ref",
    };
  }

  if (invoice.invoice_number) {
    const byInvoice = unused.find(
      (txn) =>
        txn.invoice_number === invoice.invoice_number &&
        txn.amount_cents === amount,
    );
    if (byInvoice) {
      return {
        invoice_event_id: invoice.event_id,
        operation_ref: invoice.operation_ref,
        invoice_number: invoice.invoice_number,
        amount_cents: amount,
        mercury_transaction_id: byInvoice.id,
        match_basis: "invoice_number",
      };
    }
  }

  const byAmountDate = unused.find((txn) => {
    if (txn.amount_cents !== amount) {
      return false;
    }
    const delta = daysApart(txn.posted_at, invoice.occurred_at);
    return delta !== null && delta <= dateWindowDays;
  });
  if (byAmountDate) {
    return {
      invoice_event_id: invoice.event_id,
      operation_ref: invoice.operation_ref,
      invoice_number: invoice.invoice_number,
      amount_cents: amount,
      mercury_transaction_id: byAmountDate.id,
      match_basis: "amount_and_date",
    };
  }

  return null;
}

/**
 * Read-only matcher. Does not call Mercury, mutate inputs, or move money.
 */
export function reconcileMercuryDeposits(
  input: MercuryReconcileInput,
): MercuryReconciliationReport {
  const dateWindowDays =
    input.dateWindowDays ?? DEFAULT_MERCURY_DATE_WINDOW_DAYS;
  const paid = input.paidInvoices.filter(
    (event) => event.event_type === "invoice.paid",
  );
  const used = new Set<string>();
  const matches: MercuryReconciliationMatch[] = [];
  const unmatchedInvoices: MercuryReconciliationReport["unmatched_invoices"] = [];

  for (const invoice of paid) {
    const match = findMatch(
      invoice,
      input.transactions,
      used,
      dateWindowDays,
    );
    if (match) {
      used.add(match.mercury_transaction_id);
      matches.push(match);
    } else {
      unmatchedInvoices.push({
        event_id: invoice.event_id,
        operation_ref: invoice.operation_ref,
        invoice_number: invoice.invoice_number,
        amount_cents: invoice.amount_cents,
      });
    }
  }

  const unmatchedDeposits: MercuryUnmatchedDeposit[] = input.transactions
    .filter((txn) => txn.amount_cents > 0 && !used.has(txn.id))
    .map((txn) => ({
      mercury_transaction_id: txn.id,
      amount_cents: txn.amount_cents,
      posted_at: txn.posted_at,
      memo: txn.memo,
      reason: "unmatched_deposit" as const,
    }));

  return {
    matches,
    unmatched_deposits: unmatchedDeposits,
    unmatched_invoices: unmatchedInvoices,
  };
}

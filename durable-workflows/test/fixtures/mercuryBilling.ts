import type { MercuryTransactionRecord } from "../../src/billing/billingProvider.js";

export const MERCURY_TXN_FOUNDING_ACH: MercuryTransactionRecord = {
  id: "txn_test_founding_ach",
  amount_cents: 5000,
  posted_at: "2026-12-25T12:00:00.000Z",
  memo: "ACH op_founding_001 LDW-1001",
  invoice_number: "LDW-1001",
  operation_ref: "op_founding_001",
  counterparty: "Founding Customer",
};

export const MERCURY_TXN_INVOICE_ONLY: MercuryTransactionRecord = {
  id: "txn_test_invoice_only",
  amount_cents: 3500,
  posted_at: "2026-12-25T15:00:00.000Z",
  memo: "Wire LDW-FF-1",
  invoice_number: "LDW-FF-1",
  operation_ref: null,
  counterparty: "Friends Family",
};

export const MERCURY_TXN_AMOUNT_DATE: MercuryTransactionRecord = {
  id: "txn_test_amount_date",
  amount_cents: 9900,
  posted_at: "2026-12-26T00:00:00.000Z",
  memo: "ACH deposit",
  invoice_number: null,
  operation_ref: null,
  counterparty: "Retainer Client",
};

export const MERCURY_TXN_UNMATCHED: MercuryTransactionRecord = {
  id: "txn_test_unmatched",
  amount_cents: 7777,
  posted_at: "2026-12-25T18:00:00.000Z",
  memo: "Unknown deposit",
  invoice_number: null,
  operation_ref: null,
  counterparty: "Unknown",
};

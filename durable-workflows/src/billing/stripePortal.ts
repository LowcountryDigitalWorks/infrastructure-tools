import {
  stripeIdempotencyKey,
  type StripeWriteRequest,
} from "./billingProvider.js";

export const STRIPE_BILLING_PORTAL_CONFIGURATION_PATH =
  "/v1/billing_portal/configurations";
export const STRIPE_BILLING_PORTAL_SESSION_PATH = "/v1/billing_portal/sessions";

export interface BillingPortalConfigurationInput {
  operation_ref: string;
  headline?: string;
  privacy_policy_url?: string;
  terms_of_service_url?: string;
}

export interface BillingPortalSessionInput {
  operation_ref: string;
  customer_id: string;
  return_url: string;
  configuration_id?: string;
}

export function buildBillingPortalConfigurationRequest(
  input: BillingPortalConfigurationInput,
): StripeWriteRequest {
  const businessProfile: Record<string, string> = {
    headline: input.headline ?? "Lowcountry Digital Works billing",
  };
  if (input.privacy_policy_url) {
    businessProfile.privacy_policy_url = input.privacy_policy_url;
  }
  if (input.terms_of_service_url) {
    businessProfile.terms_of_service_url = input.terms_of_service_url;
  }

  return {
    method: "POST",
    path: STRIPE_BILLING_PORTAL_CONFIGURATION_PATH,
    idempotency_key: stripeIdempotencyKey(
      input.operation_ref,
      "billing_portal.configuration.create",
    ),
    body: {
      business_profile: businessProfile,
      features: {
        invoice_history: { enabled: true },
        payment_method_update: { enabled: true },
        subscription_cancel: {
          enabled: true,
          mode: "at_period_end",
        },
      },
      metadata: {
        operation_ref: input.operation_ref,
      },
    },
  };
}

export function buildBillingPortalSessionRequest(
  input: BillingPortalSessionInput,
): StripeWriteRequest {
  const body: Record<string, unknown> = {
    customer: input.customer_id,
    return_url: input.return_url,
  };
  if (input.configuration_id) {
    body.configuration = input.configuration_id;
  }
  return {
    method: "POST",
    path: STRIPE_BILLING_PORTAL_SESSION_PATH,
    idempotency_key: stripeIdempotencyKey(
      input.operation_ref,
      "billing_portal.session.create",
    ),
    body,
  };
}

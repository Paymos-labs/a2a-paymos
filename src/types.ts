/**
 * Paymos Merchant API v1 wire types and A2A v1.0 protocol & extension types
 * for `a2a-paymos`.
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosInvoiceWebhookEventType,
  PaymosPaymentChannelNetwork,
  PaymosRefundMode,
  PaymosTerminalInvoiceStatus,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";
import type { PaymosKeyEnvironment } from "./signer.js";

// ---------------------------------------------------------------------------
// Paymos Merchant API v1 Wire Types
// ---------------------------------------------------------------------------

/** Line item shape matching Paymos `contract.json` (`products_wire`). */
export interface PaymosInvoiceProductItem {
  readonly title: string;
  readonly description?: string | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

/** Normalized public order details returned on a Paymos invoice. */
export interface PaymosInvoiceOrderInfo {
  readonly external_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly client_id?: string | undefined;
  readonly price_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | undefined;
}

/** Normalized on-chain transfer entry inside `payment.transfers`. */
export interface PaymosInvoiceTransferInfo {
  readonly tx_hash: string;
  readonly amount: string;
  readonly status: string;
  readonly created_at?: number | undefined;
  readonly confirmed_at?: number | null | undefined;
  readonly required_confirmations?: number | undefined;
  readonly estimated_confirmation_at?: number | null | undefined;
  readonly explorer_url?: string | null | undefined;
}

/**
 * Normalized public on-chain payment details returned on a Paymos invoice.
 * Supports positive EVM & Tron (`728126428`) `chain_id` integers and signed negative
 * non-EVM `chain_id` identifiers (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI).
 */
export interface PaymosInvoicePaymentInfo {
  readonly network?: string | undefined;
  readonly currency?: PaymosCryptoAsset | undefined;
  readonly chain_id?: number | null | undefined;
  readonly address?: string | undefined;
  readonly contract_address?: string | undefined;
  readonly expected?: string | undefined;
  readonly paid?: string | undefined;
  readonly remaining?: string | undefined;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly exchange_rate?: string | undefined;
  readonly received?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfers?: readonly PaymosInvoiceTransferInfo[] | undefined;
}

/** Sanitized Paymos invoice state (zero secrets, validated `payment_url`, zero float amounts). */
export interface PaymosInvoiceState {
  readonly invoice_id: string;
  readonly status: PaymosInvoiceStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly hosted_checkout_url?: string | undefined;
  readonly payment_url?: string | undefined;
  readonly paid_late_at?: number | undefined;
  readonly project_id?: string | undefined;
  readonly external_order_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly order?: PaymosInvoiceOrderInfo | undefined;
  readonly payment?: PaymosInvoicePaymentInfo | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
}

/** Input payload for `POST /v1/invoices` (`CreateInvoiceRequest`). */
export interface CreatePaymosInvoiceInput {
  readonly project_id?: string | undefined;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly external_order_id: string;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly client_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | null | undefined;
}

/** Query filters for listing Paymos invoices (`GET /v1/invoices`). */
export interface ListPaymosInvoicesQuery {
  readonly project_id?: string | undefined;
  readonly status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly cursor?: string | undefined;
  readonly limit?: number | undefined;
}

export interface ListPaymosInvoicesResult {
  readonly items: readonly PaymosInvoiceState[];
  readonly next_cursor?: string | null | undefined;
}

/** Input payload for `POST /v1/invoices/{id}/confirm-payment`. */
export interface ConfirmPaymosInvoicePaymentInput {
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosDepositNetwork;
}

/** Allowed sandbox invoice simulation stages for `POST /v1/sandbox/invoices/{id}/simulate-payment`. */
export type PaymosSandboxInvoiceStage = "paid" | "overpaid" | "underpay" | "cancel";

/** Input payload for `POST /v1/sandbox/invoices/{id}/simulate-payment`. */
export interface SimulatePaymosInvoicePaymentInput {
  readonly stage: PaymosSandboxInvoiceStage;
}

/** Input payload for `POST /v1/withdrawals` (`rk_*` Payout key ONLY; optional `max_fee`, no `project_id`). */
export interface CreatePaymosWithdrawalInput {
  readonly destination_address: string;
  readonly network: PaymosWithdrawalNetwork;
  readonly currency: PaymosCryptoAsset;
  readonly amount: string;
  readonly external_order_id: string;
  readonly max_fee?: string | undefined;
}

/** Normalized Paymos withdrawal wire record returned by `/v1/withdrawals`. */
export interface PaymosWithdrawalRecord {
  readonly withdrawal_id: string;
  readonly external_order_id: string;
  readonly status: PaymosWithdrawalStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly fee?: string | undefined;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosWithdrawalNetwork;
  readonly destination_address: string;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at: number;
  readonly completed_at?: number | undefined;
  readonly failed_at?: number | undefined;
  readonly cancelled_at?: number | undefined;
}

/** Closed query filters for `GET /v1/withdrawals` (`rk_*` Payout key ONLY; no `currency`/`network`). */
export interface ListPaymosWithdrawalsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
}

export interface ListPaymosWithdrawalsResult {
  readonly items: readonly PaymosWithdrawalRecord[];
  readonly next_cursor: string | null;
}

/** Closed query filters for `GET /v1/refunds` (RFC 3339 timestamps for `created_from`/`created_to`). */
export interface ListPaymosRefundsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly invoice_id?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly created_from?: string | undefined;
  readonly created_to?: string | undefined;
}

export type PaymosPaymentChannelStatus = "active" | "blocked" | "provisioning";

/** Closed query filters for `GET /v1/payment-channels`. */
export interface ListPaymosPaymentChannelsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  readonly external_id?: string | undefined;
  readonly project_id?: string | undefined;
}

/** Input payload for `POST /v1/refunds` (server-calculated; amount/address/network forbidden). */
export interface CreatePaymosRefundInput {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

/** Normalized Paymos refund wire record returned by `/v1/refunds` or refund webhooks. */
export interface PaymosRefundRecord {
  readonly withdrawal_id: string;
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly amount: string;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: PaymosWithdrawalStatus;
  readonly first_sender: string;
  readonly created_at: number;
  readonly type: "refund";
  readonly project_id: string;
  readonly is_test: boolean;
  readonly external_order_id?: string | undefined;
  readonly is_final?: boolean | undefined;
  readonly completed_at?: number | undefined;
  readonly destination_address?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
}

export interface ListPaymosRefundsResult {
  readonly items: readonly PaymosRefundRecord[];
  readonly next_cursor: string | null;
}

/** Input payload for `POST /v1/payment-channels`. */
export interface CreatePaymosPaymentChannelInput {
  readonly project_id?: string | undefined;
  readonly external_id: string;
}

export interface PaymosPaymentChannelTokenInfo {
  readonly symbol: PaymosCryptoAsset;
  readonly minimum_deposit: string | null;
}

export interface PaymosPaymentChannelNetworkInfo {
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: string;
  readonly address: string | null;
  readonly tokens: readonly PaymosPaymentChannelTokenInfo[];
}

export interface PaymosPaymentChannelRecord {
  readonly id: string;
  readonly project_id: string;
  readonly external_id: string;
  readonly status: string;
  readonly is_accepting_payments: boolean;
  readonly is_fully_provisioned: boolean;
  readonly is_test: boolean;
  readonly applied_fee_percent: number;
  readonly customer_fee_percent: number;
  readonly networks: readonly PaymosPaymentChannelNetworkInfo[];
  readonly created_at: number;
  readonly updated_at: number;
}

export interface ListPaymosPaymentChannelsResult {
  readonly items: readonly PaymosPaymentChannelRecord[];
  readonly next_cursor: string | null;
}

export type PaymosPaymentChannelDepositStatus = "confirming" | "reorged" | "confirmed";

export interface PaymosPaymentChannelDepositRecord {
  readonly id: string;
  readonly payment_channel_id?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_external_id?: string | undefined;
  readonly status: PaymosPaymentChannelDepositStatus;
  readonly is_final?: boolean | undefined;
  readonly is_test: boolean;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly gross: string;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfer_id?: string | undefined;
  readonly source_address?: string | undefined;
  readonly destination_address?: string | undefined;
  readonly block_height?: number | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly confirmed_at?: number | undefined;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  readonly deposit_id: string;
  readonly reason: string;
}

/**
 * Query filters for `GET /v1/payment-channel-deposits`.
 * `confirmed_from` is bound into the server's cursor fingerprint and MUST remain
 * unchanged across paginated `next_cursor` calls.
 */
export interface ListPaymosPaymentChannelDepositsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_id?: string | undefined;
  readonly confirmed_from?: number | undefined;
}

export interface ListPaymosPaymentChannelDepositsResult {
  readonly items: readonly PaymosPaymentChannelDepositRecord[];
  readonly next_cursor: string;
  readonly confirmed_from?: number | undefined;
  readonly blocked?: PaymosPaymentChannelDepositFeedBlockage | undefined;
  /** Builds the next-page query with `confirmed_from` and scope filters preserved identically. */
  readonly nextQuery: (overrideLimit?: number) => ListPaymosPaymentChannelDepositsQuery;
}

/** Normalized Paymos merchant asset balance entry returned by `GET /v1/balances` (`rk_*` ONLY). */
export interface PaymosAssetBalance {
  readonly currency: PaymosCryptoAsset;
  readonly available: string;
  readonly pending?: string | undefined;
  readonly locked?: string | undefined;
  readonly total?: string | undefined;
}

/** System time response from unsigned `GET /v1/time`. */
export interface PaymosSystemTimeResult {
  readonly server_time: number;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface PaymosReconcileWebhookEnvelope {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly occurred_at: number;
  readonly data: Readonly<Record<string, unknown>>;
}

export interface PaymosReconcileInvoiceResult {
  readonly applied: boolean;
  readonly created: boolean;
  readonly reorgRewound: boolean;
  readonly reason:
    | "created"
    | "updated"
    | "reorg_rewound"
    | "unchanged"
    | "monotonic_status_preserved"
    | "paid_late_recorded";
  readonly invoice: PaymosInvoiceState;
}

// ---------------------------------------------------------------------------
// A2A v1.0 Core Protocol Types (matching a2aproject/A2A specification/a2a.proto)
// ---------------------------------------------------------------------------

export type A2ATaskState =
  | "TASK_STATE_UNSPECIFIED"
  | "TASK_STATE_SUBMITTED"
  | "TASK_STATE_WORKING"
  | "TASK_STATE_COMPLETED"
  | "TASK_STATE_FAILED"
  | "TASK_STATE_CANCELED"
  | "TASK_STATE_INPUT_REQUIRED"
  | "TASK_STATE_REJECTED"
  | "TASK_STATE_AUTH_REQUIRED";

export type A2ARole = "ROLE_UNSPECIFIED" | "ROLE_USER" | "ROLE_AGENT";

export interface A2APart {
  readonly text?: string | undefined;
  readonly raw?: string | undefined;
  readonly url?: string | undefined;
  readonly data?: unknown;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly filename?: string | undefined;
  readonly mediaType?: string | undefined;
}

export interface A2AMessage {
  readonly messageId: string;
  readonly contextId?: string | undefined;
  readonly taskId?: string | undefined;
  readonly role: A2ARole;
  readonly parts: readonly A2APart[];
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly extensions?: readonly string[] | undefined;
  readonly referenceTaskIds?: readonly string[] | undefined;
}

export interface A2AArtifact {
  readonly artifactId: string;
  readonly name?: string | undefined;
  readonly description?: string | undefined;
  readonly parts: readonly A2APart[];
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
  readonly extensions?: readonly string[] | undefined;
}

export interface A2ATaskStatus {
  readonly state: A2ATaskState;
  readonly message?: A2AMessage | undefined;
  readonly timestamp?: string | undefined;
}

export interface A2ATask {
  readonly id: string;
  readonly contextId?: string | undefined;
  readonly status: A2ATaskStatus;
  readonly artifacts?: readonly A2AArtifact[] | undefined;
  readonly history?: readonly A2AMessage[] | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface A2ATaskStatusUpdateEvent {
  readonly taskId: string;
  readonly contextId: string;
  readonly status: A2ATaskStatus;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface A2ATaskArtifactUpdateEvent {
  readonly taskId: string;
  readonly contextId: string;
  readonly artifact: A2AArtifact;
  readonly append?: boolean | undefined;
  readonly lastChunk?: boolean | undefined;
  readonly metadata?: Readonly<Record<string, unknown>> | undefined;
}

export interface A2AAgentExtension<TParams = Readonly<Record<string, unknown>>> {
  readonly uri: string;
  readonly description: string;
  readonly required: boolean;
  readonly params?: TParams | undefined;
}

export interface A2AAgentCapabilities {
  readonly streaming?: boolean | undefined;
  readonly pushNotifications?: boolean | undefined;
  readonly extensions?: readonly A2AAgentExtension[] | undefined;
  readonly extendedAgentCard?: boolean | undefined;
}

export interface A2AAgentInterface {
  readonly url: string;
  readonly protocolBinding: string;
  readonly protocolVersion: string;
  readonly tenant?: string | undefined;
}

export interface A2AAgentSkill {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly tags?: readonly string[] | undefined;
}

export interface A2AAgentCard {
  readonly name: string;
  readonly description: string;
  readonly version: string;
  readonly supportedInterfaces: readonly A2AAgentInterface[];
  readonly capabilities: A2AAgentCapabilities;
  readonly defaultInputModes: readonly string[];
  readonly defaultOutputModes: readonly string[];
  readonly skills: readonly A2AAgentSkill[];
}

// ---------------------------------------------------------------------------
// A2A Paymos Crypto Payments Extension (v1) Schemas
// ---------------------------------------------------------------------------

export type PaymosPaymentMode = "hosted_checkout" | "direct_transfer" | "payment_channel";

export type PaymosA2ASchemaKind =
  | "paymos.payment.requirement"
  | "paymos.payment.invoice"
  | "paymos.payment.submission"
  | "paymos.payment.settlement"
  | "paymos.payment.refund";

export interface PaymosA2AExtensionParams {
  readonly version: "1.0";
  readonly environment: PaymosKeyEnvironment;
  readonly modes: readonly PaymosPaymentMode[];
  readonly currencies?: readonly PaymosCurrency[] | undefined;
  readonly settlementAssets: readonly PaymosCryptoAsset[];
  readonly networks: readonly PaymosDepositNetwork[];
  readonly supportsRefunds?: boolean | undefined;
  readonly supportsLatePaymentNotice?: boolean | undefined;
}

export interface PaymosPaymentRequirement {
  readonly project_id: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly external_order_id: string;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly client_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | null | undefined;
  readonly modes?: readonly PaymosPaymentMode[] | undefined;
}

export type PaymosPaymentInvoice = PaymosInvoiceState;

export type PaymosPaymentSubmissionMode = "hosted_checkout" | "direct_transfer" | "confirm_payment";

export interface PaymosPaymentSubmission {
  readonly invoice_id: string;
  readonly mode: PaymosPaymentSubmissionMode;
  readonly currency?: PaymosCryptoAsset | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly tx_hash?: string | undefined;
  readonly submitted_at?: number | undefined;
}

export interface PaymosPaymentSettlement {
  readonly invoice_id: string;
  readonly status: PaymosTerminalInvoiceStatus;
  readonly is_final: true;
  readonly is_test: boolean;
  readonly verified_via: "webhook_hmac_sha256" | "api_poll";
  readonly settled_at: number;
  readonly event_id?: string | undefined;
  readonly event_type?: PaymosInvoiceWebhookEventType | undefined;
  readonly project_id?: string | undefined;
  readonly external_order_id?: string | undefined;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly paid_late_at?: number | undefined;
  readonly payment?: PaymosInvoicePaymentInfo | undefined;
}

export type PaymosPaymentRefund = PaymosRefundRecord;

export interface PaymosA2APayloadMap {
  readonly "paymos.payment.requirement": PaymosPaymentRequirement;
  readonly "paymos.payment.invoice": PaymosPaymentInvoice;
  readonly "paymos.payment.submission": PaymosPaymentSubmission;
  readonly "paymos.payment.settlement": PaymosPaymentSettlement;
  readonly "paymos.payment.refund": PaymosPaymentRefund;
}

export interface PaymosA2AMetadataEnvelope<
  TSchema extends PaymosA2ASchemaKind = PaymosA2ASchemaKind,
> {
  readonly schema: TSchema;
  readonly version: "1.0";
  readonly data: PaymosA2APayloadMap[TSchema];
}

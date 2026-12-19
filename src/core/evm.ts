import {
  type PaymosEvmNetworkCode,
  type PaymosInvoiceDepositNetwork,
  type PaymosNonEvmNetworkCode,
} from "./catalog.js";

export interface PaymosEvmNetworkInfo {
  readonly code: PaymosEvmNetworkCode;
  readonly name: string;
  readonly family: "evm";
  readonly chainId: number;
  readonly supportsInvoiceDeposit: true;
  readonly supportsPaymentChannel: true;
  readonly supportsWithdrawal: true;
  readonly depositOnly: false;
  readonly addressFormat: "0x + 40 hex (20 bytes)";
  readonly explorerTxBaseUrl: string;
}

export interface PaymosNonEvmNetworkInfo {
  readonly code: PaymosNonEvmNetworkCode;
  readonly name: string;
  readonly family: "tron" | "ton" | "solana" | "near" | "sui";
  readonly chainId: null;
  readonly supportsInvoiceDeposit: true;
  readonly supportsPaymentChannel: boolean;
  readonly supportsWithdrawal: boolean;
  readonly depositOnly: boolean;
  readonly addressFormat: string;
  readonly explorerTxBaseUrl: string;
}

export type PaymosNetworkInfo = PaymosEvmNetworkInfo | PaymosNonEvmNetworkInfo;

/**
 * Canonical 8 Paymos EVM mainnet networks with EIP-155 chain IDs.
 * All 8 EVM networks support invoice deposits, Payment Channels, and withdrawals.
 */
export const PAYMOS_EVM_NETWORKS: readonly PaymosEvmNetworkInfo[] = Object.freeze([
  Object.freeze({
    code: "ERC20",
    name: "Ethereum",
    family: "evm",
    chainId: 1,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://etherscan.io/tx/",
  }),
  Object.freeze({
    code: "BEP20",
    name: "BNB Smart Chain",
    family: "evm",
    chainId: 56,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://bscscan.com/tx/",
  }),
  Object.freeze({
    code: "POLYGON",
    name: "Polygon",
    family: "evm",
    chainId: 137,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://polygonscan.com/tx/",
  }),
  Object.freeze({
    code: "ARBITRUM",
    name: "Arbitrum",
    family: "evm",
    chainId: 42161,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://arbiscan.io/tx/",
  }),
  Object.freeze({
    code: "OPTIMISM",
    name: "Optimism",
    family: "evm",
    chainId: 10,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://optimistic.etherscan.io/tx/",
  }),
  Object.freeze({
    code: "BASE",
    name: "Base",
    family: "evm",
    chainId: 8453,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://basescan.org/tx/",
  }),
  Object.freeze({
    code: "AVAX",
    name: "Avalanche",
    family: "evm",
    chainId: 43114,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://snowtrace.io/tx/",
  }),
  Object.freeze({
    code: "PLASMA",
    name: "Plasma",
    family: "evm",
    chainId: 9745,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "0x + 40 hex (20 bytes)",
    explorerTxBaseUrl: "https://plasmascan.to/tx/",
  }),
]);

/**
 * Canonical 5 Paymos non-EVM mainnet networks.
 * `NEAR` and `SUI` are invoice deposit-only (excluded from Payment Channels and withdrawals).
 */
export const PAYMOS_NON_EVM_NETWORKS: readonly PaymosNonEvmNetworkInfo[] = Object.freeze([
  Object.freeze({
    code: "TRC20",
    name: "Tron",
    family: "tron",
    chainId: null,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "Base58Check starting with T (34 chars)",
    explorerTxBaseUrl: "https://tronscan.org/#/transaction/",
  }),
  Object.freeze({
    code: "TON",
    name: "TON",
    family: "ton",
    chainId: null,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "Base64url friendly (48 chars) or raw 0:<64-hex>",
    explorerTxBaseUrl: "https://tonviewer.com/transaction/",
  }),
  Object.freeze({
    code: "SOL",
    name: "Solana",
    family: "solana",
    chainId: null,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: true,
    supportsWithdrawal: true,
    depositOnly: false,
    addressFormat: "Base58 Ed25519 pubkey (32-44 chars)",
    explorerTxBaseUrl: "https://solscan.io/tx/",
  }),
  Object.freeze({
    code: "NEAR",
    name: "NEAR",
    family: "near",
    chainId: null,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: false,
    supportsWithdrawal: false,
    depositOnly: true,
    addressFormat: "NEAR account ID (2-64 chars) or 64-hex implicit",
    explorerTxBaseUrl: "https://nearblocks.io/txns/",
  }),
  Object.freeze({
    code: "SUI",
    name: "Sui",
    family: "sui",
    chainId: null,
    supportsInvoiceDeposit: true,
    supportsPaymentChannel: false,
    supportsWithdrawal: false,
    depositOnly: true,
    addressFormat: "0x + 64 hex (66 chars)",
    explorerTxBaseUrl: "https://suiscan.xyz/mainnet/tx/",
  }),
]);

/** All 13 canonical Paymos mainnet networks (8 EVM + 5 non-EVM). */
export const PAYMOS_ALL_NETWORKS: readonly PaymosNetworkInfo[] = Object.freeze([
  ...PAYMOS_EVM_NETWORKS,
  ...PAYMOS_NON_EVM_NETWORKS,
]);

const EVM_BY_CHAIN_ID: ReadonlyMap<number, PaymosEvmNetworkInfo> = new Map(
  PAYMOS_EVM_NETWORKS.map((network) => [network.chainId, network]),
);

const NETWORK_BY_CODE: ReadonlyMap<PaymosInvoiceDepositNetwork, PaymosNetworkInfo> = new Map(
  PAYMOS_ALL_NETWORKS.map((network) => [network.code, network]),
);

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const EVM_TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

/** Look up a Paymos EVM mainnet network by its EIP-155 chain ID. */
export function getPaymosEvmNetworkByChainId(chainId: number): PaymosEvmNetworkInfo | undefined {
  if (typeof chainId !== "number" || !Number.isSafeInteger(chainId) || chainId <= 0) {
    return undefined;
  }
  return EVM_BY_CHAIN_ID.get(chainId);
}

/** Look up any Paymos mainnet network by its canonical uppercase code (e.g. `ERC20`, `BASE`, `PLASMA`, `NEAR`). */
export function getPaymosNetworkByCode(code: string): PaymosNetworkInfo | undefined {
  if (typeof code !== "string") {
    return undefined;
  }
  return NETWORK_BY_CODE.get(code as PaymosInvoiceDepositNetwork);
}

/** Type guard checking whether a Paymos network metadata entry is an EVM network. */
export function isPaymosEvmNetworkInfo(network: PaymosNetworkInfo): network is PaymosEvmNetworkInfo {
  return network.family === "evm";
}

/** Validates a 20-byte hex EVM address (`0x` + 40 hex chars). */
export function isValidEvmAddress(address: string): boolean {
  return typeof address === "string" && EVM_ADDRESS_RE.test(address);
}

/** Validates a 32-byte hex EVM transaction hash (`0x` + 64 hex chars). */
export function isValidEvmTxHash(txHash: string): boolean {
  return typeof txHash === "string" && EVM_TX_HASH_RE.test(txHash);
}

/**
 * Builds a canonical block explorer transaction URL for a supported Paymos EVM network.
 * Rejects unsupported networks and malformed transaction hashes fail-closed.
 */
export function buildEvmExplorerTxUrl(
  chainIdOrCode: number | PaymosEvmNetworkCode,
  txHash: string,
): string {
  if (!isValidEvmTxHash(txHash)) {
    throw new TypeError("EVM transaction hash must match 0x followed by 64 hex characters.");
  }
  const network =
    typeof chainIdOrCode === "number"
      ? getPaymosEvmNetworkByChainId(chainIdOrCode)
      : getPaymosNetworkByCode(chainIdOrCode);
  if (!network || !isPaymosEvmNetworkInfo(network)) {
    throw new RangeError("Unsupported Paymos EVM mainnet network.");
  }
  return `${network.explorerTxBaseUrl}${txHash}`;
}

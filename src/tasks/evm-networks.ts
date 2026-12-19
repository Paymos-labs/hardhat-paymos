import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";
import type { NewTaskActionFunction } from "hardhat/types/tasks";
import {
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_DEPOSIT_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS,
  PAYMOS_STABLECOINS,
} from "../core/catalog.js";
import {
  getPaymosEvmNetworkByChainId,
  PAYMOS_EVM_NETWORKS,
  PAYMOS_NON_EVM_NETWORKS,
  type PaymosEvmNetworkInfo,
  type PaymosNonEvmNetworkInfo,
} from "../core/evm.js";
import { emitTaskOutput, failTask } from "./shared.js";

export interface EvmNetworksTaskArguments {
  readonly evmOnly: boolean;
  readonly chainId: number;
  readonly json: boolean;
  readonly quiet: boolean;
}

export interface EvmNetworksTaskOutput {
  readonly evmNetworks: readonly PaymosEvmNetworkInfo[];
  readonly nonEvmNetworks: readonly PaymosNonEvmNetworkInfo[];
  readonly stablecoins: readonly { readonly symbol: string; readonly decimals: 2 }[];
  readonly goldBackedAssets: readonly { readonly symbol: string; readonly decimals: 6 }[];
  readonly invoiceDepositNetworkCount: number;
  readonly paymentChannelAndWithdrawalNetworkCount: number;
}

const evmNetworksAction: NewTaskActionFunction<EvmNetworksTaskArguments> = async (
  taskArgs,
  _hre: HardhatRuntimeEnvironment,
): Promise<EvmNetworksTaskOutput> => {
  let evmNetworks: readonly PaymosEvmNetworkInfo[] = PAYMOS_EVM_NETWORKS;
  let nonEvmNetworks: readonly PaymosNonEvmNetworkInfo[] = taskArgs.evmOnly
    ? Object.freeze([])
    : PAYMOS_NON_EVM_NETWORKS;

  if (typeof taskArgs.chainId === "number" && taskArgs.chainId !== 0) {
    const matched = getPaymosEvmNetworkByChainId(taskArgs.chainId);
    if (!matched) {
      const supportedIds = PAYMOS_EVM_NETWORKS.map((n) => `${n.code}=${n.chainId}`).join(", ");
      failTask(
        `Unsupported Paymos EVM chain ID ${taskArgs.chainId}. Supported mainnet EVM chain IDs: ${supportedIds}.`,
      );
    }
    evmNetworks = Object.freeze([matched]);
    nonEvmNetworks = Object.freeze([]);
  }

  const stablecoins = Object.freeze(
    PAYMOS_STABLECOINS.map((symbol) =>
      Object.freeze({ symbol, decimals: PAYMOS_ASSET_DECIMALS[symbol] as 2 }),
    ),
  );
  const goldBackedAssets = Object.freeze(
    PAYMOS_GOLD_BACKED_ASSETS.map((symbol) =>
      Object.freeze({ symbol, decimals: PAYMOS_ASSET_DECIMALS[symbol] as 6 }),
    ),
  );

  const output: EvmNetworksTaskOutput = Object.freeze({
    evmNetworks,
    nonEvmNetworks,
    stablecoins,
    goldBackedAssets,
    invoiceDepositNetworkCount: PAYMOS_INVOICE_DEPOSIT_NETWORKS.length,
    paymentChannelAndWithdrawalNetworkCount:
      PAYMOS_PAYMENT_CHANNEL_AND_WITHDRAWAL_NETWORKS.length,
  });

  const lines: string[] = [
    `Paymos Mainnet Networks (${output.invoiceDepositNetworkCount} invoice deposit networks; ${output.paymentChannelAndWithdrawalNetworkCount} Payment Channel & withdrawal networks)`,
    "",
    `EVM Mainnet Networks (${evmNetworks.length}):`,
    ...evmNetworks.map(
      (net) =>
        `  ${net.code.padEnd(10)} ${net.name.padEnd(16)} chainId=${String(net.chainId).padEnd(6)} deposits/channels/withdrawals`,
    ),
  ];

  if (nonEvmNetworks.length > 0) {
    lines.push("", `Non-EVM Mainnet Networks (${nonEvmNetworks.length}):`);
    for (const net of nonEvmNetworks) {
      const scope = net.depositOnly
        ? "invoice deposit-only (excluded from Payment Channels & withdrawals)"
        : "deposits/channels/withdrawals";
      lines.push(`  ${net.code.padEnd(10)} ${net.name.padEnd(16)} ${scope}`);
    }
  }

  lines.push(
    "",
    "Accepted Assets (strictly separated):",
    `  4 stablecoins (2dp):       ${stablecoins.map((a) => a.symbol).join(", ")}`,
    `  1 gold-backed asset (6dp): ${goldBackedAssets.map((a) => a.symbol).join(", ")}`,
  );

  emitTaskOutput(output, { json: taskArgs.json, quiet: taskArgs.quiet, lines });
  return output;
};

export default evmNetworksAction;

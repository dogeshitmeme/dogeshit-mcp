export type RelayerErrorCode =
  | 'not_delegated'
  | 'delegated_elsewhere'
  | 'tx_failed'
  | 'invalid_authorization'
  | 'signer_mismatch'
  | 'wrong_delegation_target'
  | 'wrong_chain'
  | 'insufficient_relayer_balance'
  | 'max_supply_exceeded'
  | 'wallet_cap_reached'
  | 'global_cap_reached'
  | 'fee_insufficient'
  | 'gas_too_high'
  | 'queue_full'
  | 'queue_full_for_caller'
  | 'task_timeout'
  | 'receipt_timeout'
  | 'invalid_input';

export class RelayerError extends Error {
  constructor(
    public code: RelayerErrorCode,
    message: string,
    public details?: unknown,
  ) {
    super(message);
    this.name = 'RelayerError';
  }

  toJSON() {
    return { code: this.code, message: this.message, details: this.details };
  }
}

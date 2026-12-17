export type ActErrorCode =
  | 'INVALID_INPUT'
  | 'INVALID_PUBLIC_KEY'
  | 'UNENCRYPTED_CONTENT'
  | 'UNSUPPORTED_VERSION'
  | 'NOT_PUBLISHER'
  | 'NOT_A_GRANTEE'
  | 'HISTORY_ENTRY_NOT_FOUND'
  | 'GRANTEE_NOT_FOUND'
  | 'NOTHING_TO_UPDATE'
  | 'STALE_GRANTEE_LIST'
  | 'INCONSISTENT_HISTORY'
  | 'INVALID_DATA'

/**
 * An ACT failure with a stable `code`; errors thrown by the caller's `fetch` or `onChunk` pass through unchanged.
 */
export class ActError extends Error {
  readonly code: ActErrorCode

  /**
   * Creates an error with a machine-readable `code` and a message for people.
   */
  constructor(code: ActErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'ActError'
    this.code = code
  }
}

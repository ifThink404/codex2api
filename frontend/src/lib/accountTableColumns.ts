export const ACCOUNT_TABLE_COLUMNS = [
  'sequence', 'email', 'tags', 'groups', 'proxy', 'priority', 'plan', 'status',
  'today', 'requests', 'usage', 'billed', 'importTime', 'updatedAt', 'actions',
] as const

export type AccountTableColumn = (typeof ACCOUNT_TABLE_COLUMNS)[number]

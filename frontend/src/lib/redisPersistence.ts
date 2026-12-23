export interface RedisPersistenceRecord {
  revision: number
  draft?: Record<string, string>
  baseline?: Record<string, string>
  original?: Record<string,string>
  owned?: Record<string,string>
  previous?: Record<string, string>
  applied?: Record<string, string>
  status: string
  operation?: string
  last_result?: string
  persistent: boolean
}

export interface RedisPersistenceSample {
  at: string
  available: boolean
  target: string
  has_config_file: boolean
  values?: Record<string, number>
  device?: string
  write_mib_per_sec?: number
  shared?:{new_block_logical_bytes:number;new_block_stored_bytes:number;reused_bytes:number;budget_rejections:number}
  aof_status?: string
  rewrite_status?: string
  rdb_status?: string
}

export interface RedisPersistenceSettings {
  available: boolean
  target?: string
  managed?: boolean
  allow_persist?: boolean
  runtime?: Record<string, string> | null
  read_error?: string
  drift?: boolean
  encoding?: {enabled:boolean;min_kib:number;min_saving_percent:number}
  child_io?: {available:boolean;writable:boolean;device?:string;rdb?:string;aof?:string}
  record?: RedisPersistenceRecord
  export?: string
  sample?: RedisPersistenceSample
}

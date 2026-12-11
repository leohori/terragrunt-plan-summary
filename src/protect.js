// Resources that must not be destroyed or replaced without a second look, given as patterns
// on the resource type, address or previous address (where * matches any characters), or as a preset.

// Resources that hold data, logs or keys, where a destroy or replace loses something.
export const PRESETS = {
  'aws-stateful': [
    // Databases
    'aws_db_instance', 'aws_rds_cluster', 'aws_rds_global_cluster', 'aws_docdb_cluster', 'aws_docdb_global_cluster',
    'aws_docdbelastic_cluster', 'aws_neptune_cluster', 'aws_neptune_global_cluster', 'aws_redshift_cluster',
    'aws_redshiftserverless_namespace', 'aws_dynamodb_table', 'aws_dynamodb_global_table', 'aws_dsql_cluster',
    'aws_keyspaces_table', 'aws_timestreamwrite_table', 'aws_timestreaminfluxdb_db_instance', 'aws_qldb_ledger',
    'aws_elasticache_cluster', 'aws_elasticache_replication_group', 'aws_elasticache_serverless_cache',
    'aws_memorydb_cluster', 'aws_memorydb_multi_region_cluster', 'aws_opensearch_domain', 'aws_elasticsearch_domain',
    'aws_opensearchserverless_collection',
    // Storage
    'aws_s3_bucket', 'aws_s3_directory_bucket', 'aws_s3tables_table_bucket', 'aws_glacier_vault', 'aws_efs_file_system',
    'aws_fsx_*_file_system', 'aws_fsx_ontap_volume', 'aws_fsx_openzfs_volume', 'aws_ebs_volume', 'aws_backup_vault',
    'aws_backup_logically_air_gapped_vault', 'aws_cloudwatch_log_group',
    // Keys and secrets
    'aws_kms_key', 'aws_kms_replica_key', 'aws_kms_external_key', 'aws_kms_replica_external_key', 'aws_secretsmanager_secret',
    // Streams, queues, registries and identity
    'aws_msk_cluster', 'aws_kinesis_stream', 'aws_sqs_queue', 'aws_mq_broker', 'aws_ecr_repository',
    'aws_cognito_user_pool', 'aws_route53_zone',
  ],
};

const PRESET_NAME = /^[a-z0-9]+(-[a-z0-9]+)+$/i;

// Splits the input on commas, whitespace and newlines, except inside [...] or "...", so a
// for_each key like ["a, b#1"] stays whole. A "#" that starts an item comments out the line.
function tokens(text) {
  const out = [];
  let current = '';
  let depth = 0;
  let quoted = false;
  let comment = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (comment) {
      if (ch === '\n') comment = false;
      continue;
    }
    if (quoted) {
      current += ch;
      if (ch === '\\' && i + 1 < text.length) current += text[++i];
      else if (ch === '"') quoted = false;
      continue;
    }
    if (ch === '"') quoted = true;
    else if (ch === '[') depth += 1;
    else if (ch === ']') depth = Math.max(0, depth - 1);
    else if (depth === 0 && (ch === ',' || /\s/.test(ch))) {
      if (current) out.push(current);
      current = '';
      continue;
    } else if (depth === 0 && ch === '#' && current === '') {
      comment = true;
      continue;
    }
    current += ch;
  }
  if (current) out.push(current);
  return out;
}

// Patterns from the input, with presets expanded. `warn` hears about likely mistakes, such as
// a misspelled preset name, which would otherwise protect nothing.
export function parsePatterns(text, warn = () => {}) {
  const patterns = [];
  for (const item of tokens(String(text ?? ''))) {
    const preset = PRESETS[item.toLowerCase()];
    if (preset) patterns.push(...preset);
    else {
      if (PRESET_NAME.test(item)) warn(`"${item}" in protected-resources is not a known preset (${Object.keys(PRESETS).join(', ')}) and matches no resource type.`);
      patterns.push(item);
    }
  }
  return [...new Set(patterns)];
}

const toRegExp = (pattern) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);

// A matcher that is true when a resource's type, address or previous address fits a pattern.
export function protectionMatcher(patterns) {
  const regexps = patterns.map(toRegExp);
  return ({ type, address, from }) => regexps.some((re) => [type, address, from].some((v) => v && re.test(v)));
}

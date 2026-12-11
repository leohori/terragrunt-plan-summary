// Flags security-sensitive AWS changes in a plan. A rule reports only risk that the change
// introduces: comparing before and after keeps an already-open resource from being reported
// on every pull request. Messages never include attribute values from the plan.

const OPEN_CIDRS = new Set(['0.0.0.0/0', '::/0']);
const PUBLIC_ACLS = new Set(['public-read', 'public-read-write', 'authenticated-read']);
const PUBLIC_GRANTEES = /\/global\/(AllUsers|AuthenticatedUsers)$/;
const ADMIN_POLICY = /:policy\/AdministratorAccess$/;

// Condition keys that limit who the caller can be. Any other condition leaves a public principal public.
const RESTRICTING_CONDITION_KEYS = new Set([
  'aws:principalorgid', 'aws:principalorgpaths', 'aws:principalaccount', 'aws:principalarn', 'aws:principalservicename',
  'aws:sourceaccount', 'aws:sourcearn', 'aws:sourceowner', 'aws:sourceorgid', 'aws:sourceorgpaths', 'aws:sourcevpc',
  'aws:sourcevpce', 'aws:sourceip', 'aws:userid', 'kms:calleraccount', 's3:dataaccesspointaccount', 's3:dataaccesspointarn',
]);
// Only a positive match restricts: Not*, *IfExists and ForAllValues: all pass callers the value doesn't name.
const RESTRICTING_OPERATORS = /^(ForAnyValue:)?(StringEquals|StringEqualsIgnoreCase|StringLike|ArnEquals|ArnLike|IpAddress)$/i;

const SECURITY_GROUPS = new Set(['aws_security_group', 'aws_default_security_group']);
// Attachment resources, keyed by the attribute that holds the policy ARN or ARNs.
const POLICY_ATTACHMENTS = {
  aws_iam_role_policy_attachment: 'policy_arn',
  aws_iam_user_policy_attachment: 'policy_arn',
  aws_iam_group_policy_attachment: 'policy_arn',
  aws_iam_policy_attachment: 'policy_arn',
  aws_iam_role_policy_attachments_exclusive: 'policy_arns',
  aws_iam_user_policy_attachments_exclusive: 'policy_arns',
  aws_iam_group_policy_attachments_exclusive: 'policy_arns',
  aws_ssoadmin_managed_policy_attachment: 'managed_policy_arn',
  aws_iam_role: 'managed_policy_arns',
};
// Who an attachment grants to, as [kind, attribute].
const ATTACHMENT_TARGETS = {
  aws_iam_role_policy_attachment: [['role', 'role']],
  aws_iam_user_policy_attachment: [['user', 'user']],
  aws_iam_group_policy_attachment: [['group', 'group']],
  aws_iam_policy_attachment: [['role', 'roles'], ['user', 'users'], ['group', 'groups']],
  aws_iam_role_policy_attachments_exclusive: [['role', 'role_name']],
  aws_iam_user_policy_attachments_exclusive: [['user', 'user_name']],
  aws_iam_group_policy_attachments_exclusive: [['group', 'group_name']],
  aws_ssoadmin_managed_policy_attachment: [['permission-set', 'permission_set_arn']],
  aws_iam_role: [['role', 'name']],
};
// Identity policies, keyed by the attribute that holds the policy document.
const IDENTITY_POLICIES = {
  aws_iam_policy: 'policy',
  aws_iam_role_policy: 'policy',
  aws_iam_user_policy: 'policy',
  aws_iam_group_policy: 'policy',
  aws_ssoadmin_permission_set_inline_policy: 'inline_policy',
};
// Resource policies, keyed by the attribute that holds the policy document.
const RESOURCE_POLICIES = {
  aws_s3_bucket_policy: 'policy',
  aws_s3_bucket: 'policy',
  aws_s3_access_point: 'policy',
  aws_s3control_access_point_policy: 'policy',
  aws_sqs_queue_policy: 'policy',
  aws_sqs_queue: 'policy',
  aws_sns_topic_policy: 'policy',
  aws_sns_topic: 'policy',
  aws_kms_key: 'policy',
  aws_kms_key_policy: 'policy',
  aws_ecr_repository_policy: 'policy',
  aws_secretsmanager_secret_policy: 'policy',
  aws_secretsmanager_secret: 'policy',
  aws_efs_file_system_policy: 'policy',
  aws_backup_vault_policy: 'policy',
  aws_opensearch_domain_policy: 'access_policies',
  aws_opensearch_domain: 'access_policies',
  aws_iam_role: 'assume_role_policy',
};
const PUBLIC_ACCESS_BLOCKS = new Set(['aws_s3_bucket_public_access_block', 'aws_s3_account_public_access_block']);
const PUBLIC_ACCESS_FLAGS = ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets'];

// Deleting one of these turns off protection, logging or detection.
const PROTECTIVE_RESOURCES = {
  aws_kms_key: ['Encryption', 'Schedules the KMS key for deletion; data encrypted with it becomes unrecoverable'],
  aws_s3_bucket_server_side_encryption_configuration: ['Encryption', "Removes the bucket's encryption configuration"],
  aws_s3_bucket_public_access_block: ['Data exposure', 'Removes the bucket public access block'],
  aws_s3_account_public_access_block: ['Data exposure', 'Removes the account-wide S3 public access block'],
  aws_cloudtrail: ['Logging', 'Deletes a CloudTrail trail'],
  aws_guardduty_detector: ['Logging', 'Deletes the GuardDuty detector'],
  aws_config_configuration_recorder: ['Logging', 'Deletes the AWS Config recorder'],
  aws_config_configuration_recorder_status: ['Logging', 'Stops AWS Config recording'],
  aws_securityhub_account: ['Logging', 'Disables Security Hub'],
  aws_flow_log: ['Logging', 'Deletes a VPC flow log'],
};
// Resources whose deletion also deletes the flow logs attached to them.
const FLOW_LOG_PARENTS = new Set(['aws_vpc', 'aws_subnet', 'aws_network_interface', 'aws_ec2_transit_gateway', 'aws_ec2_transit_gateway_vpc_attachment']);
const FLOW_LOG_TARGETS = ['vpc_id', 'subnet_id', 'eni_id', 'transit_gateway_id', 'transit_gateway_attachment_id'];

// Boolean switches whose value turns a control off, as [category, value that is risky, message].
const RISKY_FLAGS = {
  aws_db_instance: { storage_encrypted: ['Encryption', false, 'Database storage is not encrypted'], publicly_accessible: ['Network exposure', true, 'Database is publicly accessible'] },
  aws_rds_cluster: { storage_encrypted: ['Encryption', false, 'Cluster storage is not encrypted'] },
  aws_rds_cluster_instance: { publicly_accessible: ['Network exposure', true, 'Database instance is publicly accessible'] },
  aws_ebs_volume: { encrypted: ['Encryption', false, 'EBS volume is not encrypted'] },
  aws_ebs_encryption_by_default: { enabled: ['Encryption', false, 'Turns off EBS encryption by default'] },
  aws_cloudtrail: { enable_logging: ['Logging', false, 'CloudTrail logging is off'] },
  aws_guardduty_detector: { enable: ['Logging', false, 'GuardDuty detector is disabled'] },
  aws_config_configuration_recorder_status: { is_enabled: ['Logging', false, 'AWS Config recording is off'] },
};
// Arguments that make Aurora take its encryption from a source instead of storage_encrypted.
const CLUSTER_SOURCES = ['snapshot_identifier', 'replication_source_identifier', 'global_cluster_identifier', 'restore_to_point_in_time', 's3_import'];

const asArray = (v) => (Array.isArray(v) ? v : v == null ? [] : [v]);

function parsePolicy(doc) {
  if (typeof doc !== 'string' || doc === '') return null;
  try {
    return JSON.parse(doc);
  } catch {
    return null;
  }
}

const allowStatements = (doc) => asArray(parsePolicy(doc)?.Statement).filter((s) => s && s.Effect === 'Allow');

// One form for equivalent JSON: sorted keys, sorted unique arrays, and a one-item array as its item.
function canonical(v) {
  if (Array.isArray(v)) {
    const items = [...new Set(v.map((x) => JSON.stringify(canonical(x))))].sort().map((x) => JSON.parse(x));
    return items.length === 1 ? items[0] : items;
  }
  if (v && typeof v === 'object') return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  // AWS returns condition values as strings; jsonencode keeps booleans and numbers.
  return typeof v === 'boolean' || typeof v === 'number' ? String(v) : v;
}

// A statement's identity regardless of Sid and of how AWS or jsonencode serialized it.
function statementKey(s) {
  const { Sid, ...rest } = s;
  if (rest.Principal === '*') rest.Principal = { AWS: '*' };
  return JSON.stringify(canonical(rest));
}

// --- Ingress ---------------------------------------------------------------------------------

// The provider stores some protocols by name and others by number; compare one form.
const PROTOCOL_NAMES = { 6: 'tcp', 17: 'udp', 1: 'icmp', 58: 'icmpv6', all: '-1', '-1': '-1', gre: '47', esp: '50', ah: '51', sctp: '132' };
const KNOWN_PROTOCOL = /^(tcp|udp|icmp|icmpv6|\d{1,3}|[a-z][a-z0-9-]{0,19})$/;
const ALL_TRAFFIC = '-1';
const PORT_PROTOCOLS = new Set(['tcp', 'udp']);
const ICMP = new Set(['icmp', 'icmpv6']);
const int = (v) => (v == null || v === '' || !Number.isInteger(Number(v)) ? null : Number(v));

// A protocol from the plan, reduced to a fixed set so it is safe to show and to compare.
function protocolOf(p) {
  const s = String(p ?? 'tcp').toLowerCase();
  if (PROTOCOL_NAMES[s]) return PROTOCOL_NAMES[s];
  return KNOWN_PROTOCOL.test(s) ? s : 'other';
}

const unknownPortsIn = (u, protocolAttr) => Boolean(u && (u === true || u.from_port || u.to_port || u[protocolAttr]));

// Open ingress rules as { cidr, protocol, from, to, unknownPorts }. For ICMP, from and to are
// the type and code; other protocols without ports allow the whole protocol.
function openRules(type, obj, unknown) {
  if (!obj) return [];
  const rules = [];
  const add = (rawProtocol, rawFrom, rawTo, cidrs, unknownPorts) => {
    const protocol = protocolOf(rawProtocol);
    const hasPorts = PORT_PROTOCOLS.has(protocol) || ICMP.has(protocol);
    const [from, to] = hasPorts ? [int(rawFrom), int(rawTo)] : [null, null];
    for (const cidr of asArray(cidrs)) {
      if (OPEN_CIDRS.has(cidr)) rules.push({ cidr, protocol, from, to, unknownPorts: hasPorts && unknownPorts });
    }
  };
  if (SECURITY_GROUPS.has(type)) {
    asArray(obj.ingress).forEach((r, i) => {
      const u = unknownPortsIn(asArray(unknown?.ingress)[i], 'protocol');
      add(r?.protocol, r?.from_port, r?.to_port, [...asArray(r?.cidr_blocks), ...asArray(r?.ipv6_cidr_blocks)], u);
    });
  } else if (type === 'aws_security_group_rule' && obj.type === 'ingress') {
    add(obj.protocol, obj.from_port, obj.to_port, [...asArray(obj.cidr_blocks), ...asArray(obj.ipv6_cidr_blocks)], unknownPortsIn(unknown, 'protocol'));
  } else if (type === 'aws_vpc_security_group_ingress_rule') {
    add(obj.ip_protocol, obj.from_port, obj.to_port, [obj.cidr_ipv4, obj.cidr_ipv6], unknownPortsIn(unknown, 'ip_protocol'));
  }
  return rules;
}

const allPorts = (r) => r.protocol === ALL_TRAFFIC || r.from == null || (PORT_PROTOCOLS.has(r.protocol) && r.from <= 0 && r.to >= 65535);

// True when earlier rules on the same CIDR, taken together, already allowed everything the new rule allows.
function covered(rule, earlier) {
  const same = earlier.filter((old) => old.cidr === rule.cidr && !old.unknownPorts);
  if (same.some((old) => old.protocol === ALL_TRAFFIC)) return true;
  if (rule.protocol === 'other') return false;
  const sameProtocol = same.filter((old) => old.protocol === rule.protocol);
  if (sameProtocol.some(allPorts)) return true;
  // Ports known only after apply could be any port, and all traffic needs an all-traffic rule.
  if (rule.unknownPorts || rule.protocol === ALL_TRAFFIC) return false;
  if (ICMP.has(rule.protocol)) {
    const any = (v) => v == null || v === -1;
    return sameProtocol.some((old) => any(old.from) || (old.from === rule.from && (any(old.to) || old.to === rule.to)));
  }
  const [from, to] = allPorts(rule) ? [0, 65535] : [rule.from, rule.to];
  if (!sameProtocol.length || from > to) return false;
  let next = from;
  for (const old of sameProtocol.sort((a, b) => a.from - b.from)) {
    if (old.from > next) break;
    next = Math.max(next, old.to + 1);
  }
  return next > to;
}

function portLabel(r) {
  if (r.unknownPorts) return 'ports known after apply';
  if (r.protocol === ALL_TRAFFIC) return 'all traffic';
  if (ICMP.has(r.protocol)) {
    if (r.from == null || r.from === -1) return `${r.protocol}, all types`;
    return r.to == null || r.to === -1 ? `${r.protocol} type ${r.from}` : `${r.protocol} type ${r.from} code ${r.to}`;
  }
  if (!PORT_PROTOCOLS.has(r.protocol)) return r.protocol === 'other' ? 'unrecognized protocol' : `protocol ${r.protocol}`;
  if (allPorts(r)) return `${r.protocol}, all ports`;
  return r.from === r.to ? `${r.protocol}/${r.from}` : `${r.protocol}/${r.from}-${r.to}`;
}

const groupId = (type, obj) => (obj ? (SECURITY_GROUPS.has(type) ? obj.id : obj.security_group_id) : undefined);

// --- Policies --------------------------------------------------------------------------------

const ALL_ACTIONS = 'Policy allows all actions ("*")';
const NOT_ACTION = 'Policy uses Allow with NotAction';
const ALL_IAM = 'Policy allows all IAM actions ("iam:*")';

// Risky identity statements as { key, message, statement }.
function identityRisks(docs) {
  const risks = [];
  for (const s of asArray(docs).flatMap(allowStatements)) {
    const actions = asArray(s.Action).map((a) => String(a).toLowerCase());
    let message = null;
    if (actions.some((a) => a === '*' || a === '*:*')) message = ALL_ACTIONS;
    else if (s.NotAction !== undefined) message = NOT_ACTION;
    else if (actions.includes('iam:*')) message = ALL_IAM;
    if (message) risks.push({ key: statementKey(s), message, statement: s });
  }
  return risks;
}

const glob = (pattern, flags) => new RegExp(`^${String(pattern).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, flags);
const hasWildcard = (v) => /[*?]/.test(v);
const lower = (v) => asArray(v).map((x) => String(x).toLowerCase());

// True when pattern `b` matches everything pattern `a` matches. A wildcard in `a` is covered
// only by the same pattern, by "*", or by a prefix ending in "*"; "?" never absorbs "*".
function patternCovers(b, a, flags) {
  if (!hasWildcard(a)) return glob(b, flags).test(a);
  const [x, y] = flags ? [a.toLowerCase(), b.toLowerCase()] : [a, b];
  if (x === y || y === '*') return true;
  return y.endsWith('*') && !hasWildcard(y.slice(0, -1)) && x.startsWith(y.slice(0, -1));
}
const coveredByAny = (a, patterns, flags) => patterns.some((b) => patternCovers(b, a, flags));

// True when no action matched by `x` can be one of the `excluded` patterns.
function outsideExcluded(x, excluded) {
  if (!hasWildcard(x)) return !excluded.some((e) => glob(e, 'i').test(x));
  const service = (p) => p.split(':')[0];
  return !hasWildcard(service(x)) && excluded.every((e) => !hasWildcard(service(e)) && service(e) !== service(x));
}

// Operators whose values are ORed, so fewer values grant less.
const SET_OPERATORS = /^(ForAnyValue:)?(StringEquals|StringEqualsIgnoreCase|StringLike|ArnEquals|ArnLike|IpAddress|Bool)$/i;
const conditionMap = (c) => Object.fromEntries(Object.entries(c ?? {}).map(([op, block]) => [
  op, Object.fromEntries(Object.entries(block ?? {}).map(([k, v]) => [k.toLowerCase(), lower(canonical(asArray(v))).sort()])),
]));

// True when statement `a` grants nothing beyond statement `b`: its actions, resources and
// conditions are all within b's. Anything this can't prove counts as not covered.
function statementCovers(b, a) {
  const bActions = lower(b.Action);
  const aActions = lower(a.Action);
  let actions;
  if (bActions.includes('*')) actions = true;
  else if (b.NotAction !== undefined) {
    const excluded = lower(b.NotAction);
    actions = a.NotAction !== undefined
      ? excluded.every((x) => lower(a.NotAction).includes(x))
      : aActions.length > 0 && aActions.every((x) => outsideExcluded(x, excluded));
  } else {
    actions = a.NotAction === undefined && aActions.length > 0 && aActions.every((x) => coveredByAny(x, bActions, 'i'));
  }
  if (!actions) return false;

  let resources;
  if (b.NotResource === undefined && asArray(b.Resource).includes('*')) resources = true;
  else if (b.NotResource !== undefined) resources = a.NotResource !== undefined && asArray(b.NotResource).every((r) => asArray(a.NotResource).includes(r));
  else resources = a.NotResource === undefined && asArray(a.Resource).length > 0 && asArray(a.Resource).every((r) => coveredByAny(String(r), asArray(b.Resource).map(String), ''));
  if (!resources) return false;

  // Every condition of b must also be in a, with the same values or, for ORed operators, fewer.
  const bc = conditionMap(b.Condition);
  const ac = conditionMap(a.Condition);
  return Object.entries(bc).every(([op, block]) => Object.entries(block).every(([key, values]) => {
    const other = ac[op]?.[key];
    if (!other) return false;
    return SET_OPERATORS.test(op) ? other.every((v) => values.includes(v)) : JSON.stringify(other) === JSON.stringify(values);
  }));
}

// A plain statement split into one statement per action and resource, so merging two
// statements into one is judged pair by pair.
function statementPairs(s) {
  if (s.NotAction !== undefined || s.NotResource !== undefined) return [s];
  const actions = asArray(s.Action);
  const resources = asArray(s.Resource);
  if (actions.length * resources.length > 400) return [s];
  return actions.flatMap((Action) => resources.map((Resource) => ({ ...s, Action, Resource })));
}

function newIdentityRisks(before, after) {
  const keys = new Set(before.map((r) => r.key));
  const messages = new Set();
  for (const r of after) {
    if (keys.has(r.key)) continue;
    if (before.some((b) => statementCovers(b.statement, r.statement))) continue;
    if (statementPairs(r.statement).every((pair) => before.some((b) => statementCovers(b.statement, pair)))) continue;
    messages.add(r.message);
  }
  return messages;
}

// A condition value that pins the caller down. Under a Like operator a wildcard is allowed only
// outside the account or organization id; an IP range must be narrower than /8 (IPv6 /32).
function restrictingValue(operator, key, value) {
  const v = String(value);
  if (/^ipaddress$/i.test(operator.replace(/^ForAnyValue:/i, ''))) {
    const prefix = Number(v.split('/')[1] ?? (v.includes(':') ? 128 : 32));
    return v.includes(':') ? prefix >= 32 : prefix >= 8;
  }
  // ArnEquals accepts wildcards just like ArnLike.
  if (!/(like|arnequals)$/i.test(operator) || !/[*?]/.test(v)) return v !== '';
  if (v.startsWith('arn:')) return /^\d{12}$/.test(v.split(':')[4] ?? '');
  if (key === 'aws:principalorgpaths' || key === 'aws:sourceorgpaths') return /^o-[a-z0-9]+$/.test(v.split('/')[0]);
  return false;
}

function restrictsCaller(condition) {
  if (!condition || typeof condition !== 'object') return false;
  return Object.entries(condition).some(([operator, block]) => {
    if (!RESTRICTING_OPERATORS.test(operator) || !block || typeof block !== 'object') return false;
    return Object.entries(block).some(([rawKey, values]) => {
      const key = rawKey.toLowerCase();
      const list = asArray(values);
      return RESTRICTING_CONDITION_KEYS.has(key) && list.length > 0 && list.every((v) => restrictingValue(operator, key, v));
    });
  });
}

function isPublicPrincipal(s) {
  if (s.NotPrincipal !== undefined) return true;
  const p = s.Principal;
  if (p === '*') return true;
  return Boolean(p && typeof p === 'object' && asArray(p.AWS).includes('*'));
}

// Keys of the public statements with no condition that limits the caller.
function publicStatements(doc) {
  return new Set(allowStatements(doc).filter((s) => isPublicPrincipal(s) && !restrictsCaller(s.Condition)).map(statementKey));
}

// Known inline policies of a role; one that is known only after apply is skipped.
function inlinePolicies(obj, unknown) {
  return asArray(obj?.inline_policy).filter((_, i) => !asArray(unknown?.inline_policy)[i]?.policy).map((p) => p?.policy);
}

function bucketAclPublic(obj) {
  if (!obj) return false;
  if (PUBLIC_ACLS.has(obj.acl)) return true;
  const grants = [...asArray(obj.grant), ...asArray(obj.access_control_policy).flatMap((p) => asArray(p?.grant))];
  return grants.some((g) => PUBLIC_GRANTEES.test(g?.uri ?? '') || asArray(g?.grantee).some((e) => PUBLIC_GRANTEES.test(e?.uri ?? '')));
}

const grantsAdmin = (type, obj) => asArray(obj?.[POLICY_ATTACHMENTS[type]]).some((arn) => ADMIN_POLICY.test(String(arn)));
const attachmentTargets = (type, obj) =>
  (ATTACHMENT_TARGETS[type] ?? []).flatMap(([kind, attr]) => asArray(obj?.[attr]).map((name) => `${kind}:${name}`));

function unencryptedBlockDevice(type, obj) {
  if (!obj) return false;
  if (type === 'aws_instance') return [...asArray(obj.root_block_device), ...asArray(obj.ebs_block_device)].some((d) => d?.encrypted === false);
  if (type === 'aws_launch_template') {
    return asArray(obj.block_device_mappings).some((m) => asArray(m?.ebs).some((e) => e?.encrypted === false || e?.encrypted === 'false'));
  }
  return false;
}

// --- Plan context ----------------------------------------------------------------------------

// What the rest of the plan does, so one resource's change is judged in context: children
// deleted with their parent, open rules moved between resources of the same security group,
// and AdministratorAccess moved between attachment resources of the same principal.
// Strips instance keys, so "module.m[\"a\"].aws_x.y[0]" matches its configuration address.
const configAddress = (address) => String(address).replace(/\["(?:[^"\\]|\\.)*"\]|\[\d+\]/g, '');

// The module instance path of an address, such as 'module.m["a"].'.
const modulePrefix = (address) => String(address).match(/^((?:module\.[^.[]+(?:\[(?:"(?:[^"\\]|\\.)*"|\d+)\])?\.)*)/)[1];

// For each rule resource in the configuration, the resources its security_group_id refers to.
function groupReferences(configuration) {
  const refs = new Map();
  const walk = (mod, prefix) => {
    for (const r of mod?.resources ?? []) {
      const list = r.expressions?.security_group_id?.references;
      if (list) refs.set(prefix + r.address, list.map((x) => prefix + x));
    }
    for (const [name, call] of Object.entries(mod?.module_calls ?? {})) walk(call?.module, `${prefix}module.${name}.`);
  };
  walk(configuration?.root_module, '');
  return refs;
}

export function planContext(resourceChanges, configuration) {
  const deletedBuckets = new Set();
  const deletedParents = new Set();
  const openBefore = new Map();
  const replacedOpen = new Map();
  const adminBefore = new Set();
  for (const rc of resourceChanges ?? []) {
    const actions = rc.change?.actions ?? [];
    const before = rc.change?.before;
    if (!before) continue;
    const deleted = actions.includes('delete');
    if (deleted && !actions.includes('create')) {
      if (rc.type === 'aws_s3_bucket') for (const v of [before.bucket, before.id]) if (v) deletedBuckets.add(v);
      if (FLOW_LOG_PARENTS.has(rc.type) && before.id) deletedParents.add(before.id);
    }
    const rules = openRules(rc.type, before);
    const gid = groupId(rc.type, before);
    if (gid) openBefore.set(gid, [...(openBefore.get(gid) ?? []), ...rules]);
    if (SECURITY_GROUPS.has(rc.type) && deleted && actions.includes('create')) {
      const key = configAddress(rc.address);
      replacedOpen.set(key, [...(replacedOpen.get(key) ?? []), { address: rc.address, rules }]);
    }
    if (POLICY_ATTACHMENTS[rc.type] && grantsAdmin(rc.type, before)) for (const t of attachmentTargets(rc.type, before)) adminBefore.add(t);
  }
  return { deletedBuckets, deletedParents, openBefore, replacedOpen, adminBefore, references: groupReferences(configuration) };
}

const EMPTY_CONTEXT = planContext([]);

// A child deleted together with its bucket, VPC, subnet or interface removes nothing that stays.
function deletedWithParent(rc, ctx) {
  const before = rc.change?.before ?? {};
  if (rc.type.startsWith('aws_s3_bucket_')) return ctx.deletedBuckets.has(before.bucket);
  if (rc.type === 'aws_flow_log') return FLOW_LOG_TARGETS.some((attr) => before[attr] && ctx.deletedParents.has(before[attr]));
  return false;
}

// --- Rules -----------------------------------------------------------------------------------

export function securityFindings(rc, ctx = EMPTY_CONTEXT) {
  const change = rc.change ?? {};
  const actions = change.actions ?? [];
  const findings = [];
  const add = (category, message) => findings.push({ address: rc.address, category, message });

  // Data sources, no-ops and "forget" (removed from state only) change nothing in AWS.
  if (rc.mode === 'data' || !actions.some((a) => a === 'create' || a === 'update' || a === 'delete')) return findings;

  const before = change.before ?? null;
  const unknown = change.after_unknown ?? {};

  if (!actions.includes('create') && !actions.includes('update')) {
    const entry = PROTECTIVE_RESOURCES[rc.type];
    if (entry && !deletedWithParent(rc, ctx)) add(...entry);
    return findings;
  }
  const after = change.after ?? {};

  if (rc.type === 'aws_kms_key' && actions.includes('delete')) {
    add('Encryption', 'Replaces the KMS key; the old key is scheduled for deletion');
  }

  // New open rules not covered by earlier rules on this resource or on the same group. A rule
  // whose group id is known only after apply is matched, through the configuration, to the
  // group it refers to when this plan replaces that group.
  const gid = groupId(rc.type, after);
  const replacedGroup = () => {
    // The narrowest reference must name exactly one replaced instance in the rule's own module
    // instance; anything ambiguous is judged without earlier rules.
    const prefix = modulePrefix(rc.address);
    let best = null;
    for (const ref of ctx.references.get(configAddress(rc.address)) ?? []) {
      const index = ref.match(/(\[(?:"(?:[^"\\]|\\.)*"|\d+)\])(\.[^.[\]]+)?$/)?.[1];
      const found = (ctx.replacedOpen.get(configAddress(ref).replace(/\.(id|arn)$/, '')) ?? [])
        .filter((g) => modulePrefix(g.address) === prefix && (!index || g.address.endsWith(index)));
      if (found.length && (!best || found.length < best.length)) best = found;
    }
    return best?.length === 1 ? best[0].rules : [];
  };
  const sameGroup = gid ? ctx.openBefore.get(gid) ?? [] : unknown.security_group_id ? replacedGroup() : [];
  const earlier = [...openRules(rc.type, before), ...sameGroup];
  const reported = new Set();
  for (const rule of openRules(rc.type, after, unknown)) {
    if (covered(rule, earlier)) continue;
    const message = `Ingress open to the internet (${rule.cidr}): ${portLabel(rule)}`;
    if (!reported.has(message)) add('Network exposure', message);
    reported.add(message);
  }

  const identityAttr = IDENTITY_POLICIES[rc.type];
  if (identityAttr && !unknown[identityAttr]) {
    for (const m of newIdentityRisks(identityRisks(before?.[identityAttr]), identityRisks(after[identityAttr]))) add('IAM', m);
  }
  if (rc.type === 'aws_iam_role' && unknown.inline_policy !== true) {
    for (const m of newIdentityRisks(identityRisks(inlinePolicies(before)), identityRisks(inlinePolicies(after, unknown)))) add('IAM', m);
  }

  const policyAttr = RESOURCE_POLICIES[rc.type];
  if (policyAttr && !unknown[policyAttr]) {
    const old = publicStatements(before?.[policyAttr]);
    if ([...publicStatements(after[policyAttr])].some((key) => !old.has(key))) {
      add('Data exposure', policyAttr === 'assume_role_policy'
        ? 'Trust policy lets any principal assume the role'
        : 'Policy allows any principal without a condition that limits the caller');
    }
  }

  if (POLICY_ATTACHMENTS[rc.type] && grantsAdmin(rc.type, after)) {
    // New access is a principal that had no AdministratorAccess anywhere in the plan's before
    // state; a principal known only after apply counts as new.
    const targets = attachmentTargets(rc.type, after);
    const unknownTarget = (ATTACHMENT_TARGETS[rc.type] ?? []).some(([, attr]) => unknown[attr]);
    if (unknownTarget || (!targets.length && !grantsAdmin(rc.type, before)) || targets.some((t) => !ctx.adminBefore.has(t))) {
      add('IAM', 'Attaches the AdministratorAccess policy');
    }
  }

  if (rc.type === 'aws_lambda_permission') {
    const open = (obj, u = {}) => obj?.principal === '*'
      && !['source_arn', 'source_account', 'principal_org_id'].some((attr) => obj[attr] || u[attr]);
    // Earlier openness counts only for the same function and qualifier.
    const sameTarget = !unknown.function_name && !unknown.qualifier && before?.function_name === after.function_name && (before?.qualifier ?? null) === (after.qualifier ?? null);
    if (open(after, unknown) && !(sameTarget && open(before))) add('Data exposure', 'Lambda permission allows any principal to invoke the function');
  }

  if (PUBLIC_ACCESS_BLOCKS.has(rc.type)) {
    for (const flag of PUBLIC_ACCESS_FLAGS) {
      if (after[flag] === false && before?.[flag] !== false) add('Data exposure', `Turns off ${flag}`);
    }
  }

  if ((rc.type === 'aws_s3_bucket_acl' || rc.type === 'aws_s3_bucket') && bucketAclPublic(after) && !bucketAclPublic(before)) {
    add('Data exposure', 'Bucket ACL grants public access');
  }

  for (const [attr, [category, risky, message]] of Object.entries(RISKY_FLAGS[rc.type] ?? {})) {
    if (after[attr] === risky && before?.[attr] !== risky) add(category, message);
  }

  // Aurora creates a provisioned cluster unencrypted when storage_encrypted is not set.
  if (rc.type === 'aws_rds_cluster' && actions.includes('create') && after.storage_encrypted == null && after.engine_mode !== 'serverless'
    && !CLUSTER_SOURCES.some((attr) => unknown[attr] === true || asArray(after[attr]).length > 0)) {
    add('Encryption', 'Cluster storage is not encrypted');
  }

  if (unencryptedBlockDevice(rc.type, after) && !unencryptedBlockDevice(rc.type, before)) {
    add('Encryption', rc.type === 'aws_instance' ? 'Instance block device is not encrypted' : 'Launch template block device is not encrypted');
  }

  if (rc.type === 'aws_kms_key' && (after.customer_master_key_spec ?? 'SYMMETRIC_DEFAULT') === 'SYMMETRIC_DEFAULT') {
    if (after.enable_key_rotation === false && before?.enable_key_rotation !== false) add('Encryption', 'KMS key rotation is off');
  }

  if (rc.type === 'aws_eks_cluster') {
    // 'open' when the CIDRs include the internet, 'unknown' when they are known only after apply
    // (AWS uses 0.0.0.0/0 when none are set).
    const exposure = (obj, u) => {
      const vpc = asArray(obj?.vpc_config)[0];
      if (!vpc?.endpoint_public_access) return null;
      const cidrs = asArray(vpc.public_access_cidrs);
      if (cidrs.some((c) => OPEN_CIDRS.has(c))) return 'open';
      return cidrs.length === 0 && asArray(u?.vpc_config)[0]?.public_access_cidrs === true ? 'unknown' : null;
    };
    const now = exposure(after, unknown);
    const was = exposure(before);
    if (now === 'open' && was !== 'open') add('Network exposure', 'EKS API endpoint is public to the whole internet');
    if (now === 'unknown' && !was) add('Network exposure', 'EKS API endpoint is public; allowed CIDRs are known after apply (AWS defaults to 0.0.0.0/0)');
  }

  return findings;
}

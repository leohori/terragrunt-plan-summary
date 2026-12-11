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
  'aws:sourceaccount', 'aws:sourcearn', 'aws:sourceorgid', 'aws:sourceorgpaths', 'aws:sourcevpc', 'aws:sourcevpce',
  'aws:sourceip', 'aws:userid', 'kms:calleraccount', 'aws:resourceorgid',
]);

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
  aws_sqs_queue_policy: 'policy',
  aws_sqs_queue: 'policy',
  aws_sns_topic_policy: 'policy',
  aws_sns_topic: 'policy',
  aws_kms_key: 'policy',
  aws_ecr_repository_policy: 'policy',
  aws_secretsmanager_secret_policy: 'policy',
  aws_secretsmanager_secret: 'policy',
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

// --- Ingress ---------------------------------------------------------------------------------

const ALL_PROTOCOLS = new Set(['-1', 'all']);

// Open ingress rules as { cidr, protocol, from, to, unknownPorts }.
function openRules(type, obj, unknown) {
  if (!obj) return [];
  const rules = [];
  const add = (protocol, from, to, cidrs, unknownPorts = false) => {
    for (const cidr of asArray(cidrs)) {
      if (OPEN_CIDRS.has(cidr)) rules.push({ cidr, protocol: String(protocol ?? 'tcp').toLowerCase(), from, to, unknownPorts });
    }
  };
  if (SECURITY_GROUPS.has(type)) {
    for (const r of asArray(obj.ingress)) {
      add(r?.protocol, r?.from_port, r?.to_port, r?.cidr_blocks);
      add(r?.protocol, r?.from_port, r?.to_port, r?.ipv6_cidr_blocks);
    }
  } else if (type === 'aws_security_group_rule' && obj.type === 'ingress') {
    const u = Boolean(unknown?.from_port || unknown?.to_port || unknown?.protocol);
    add(obj.protocol, obj.from_port, obj.to_port, obj.cidr_blocks, u);
    add(obj.protocol, obj.from_port, obj.to_port, obj.ipv6_cidr_blocks, u);
  } else if (type === 'aws_vpc_security_group_ingress_rule') {
    const u = Boolean(unknown?.from_port || unknown?.to_port || unknown?.ip_protocol);
    add(obj.ip_protocol, obj.from_port, obj.to_port, [obj.cidr_ipv4, obj.cidr_ipv6], u);
  }
  return rules;
}

const allPorts = (r) => ALL_PROTOCOLS.has(r.protocol) || r.from == null || (r.from <= 0 && r.to >= 65535);

// True when an earlier rule on the same CIDR already allowed everything the new rule allows.
function covers(old, rule) {
  if (old.cidr !== rule.cidr) return false;
  if (rule.unknownPorts || ALL_PROTOCOLS.has(old.protocol)) return true;
  if (old.protocol !== rule.protocol) return false;
  if (allPorts(old)) return true;
  return rule.from != null && old.from <= rule.from && old.to >= rule.to;
}

function portLabel(r) {
  if (r.unknownPorts) return 'ports known after apply';
  if (ALL_PROTOCOLS.has(r.protocol)) return 'all traffic';
  if (allPorts(r)) return `${r.protocol}, all ports`;
  return r.from === r.to ? `${r.protocol}/${r.from}` : `${r.protocol}/${r.from}-${r.to}`;
}

const groupId = (type, obj) => (obj ? (SECURITY_GROUPS.has(type) ? obj.id : obj.security_group_id) : undefined);

// --- Policies --------------------------------------------------------------------------------

const ALL_ACTIONS = 'Policy allows all actions ("*")';
const NOT_ACTION = 'Policy uses Allow with NotAction';
const ALL_IAM = 'Policy allows all IAM actions ("iam:*")';
// Narrowing "*" to "iam:*" or NotAction is not new risk.
const RANK = { [ALL_ACTIONS]: 3, [NOT_ACTION]: 2, [ALL_IAM]: 1 };

// Risky statements as a map of "message|statement" keys to messages, so a new risky statement
// is found even when the policy already had another one with the same message.
function identityRisks(docs) {
  const keys = new Map();
  for (const s of asArray(docs).flatMap(allowStatements)) {
    const actions = asArray(s.Action).map((a) => String(a).toLowerCase());
    let message = null;
    if (actions.some((a) => a === '*' || a === '*:*')) message = ALL_ACTIONS;
    else if (s.NotAction !== undefined) message = NOT_ACTION;
    else if (actions.includes('iam:*')) message = ALL_IAM;
    if (message) keys.set(`${message}|${JSON.stringify(s)}`, message);
  }
  return keys;
}

function restrictsCaller(condition) {
  if (!condition || typeof condition !== 'object') return false;
  return Object.values(condition).some(
    (block) => block && typeof block === 'object' && Object.keys(block).some((k) => RESTRICTING_CONDITION_KEYS.has(k.toLowerCase())),
  );
}

function isPublicPrincipal(s) {
  if (s.NotPrincipal !== undefined) return true;
  const p = s.Principal;
  if (p === '*') return true;
  return Boolean(p && typeof p === 'object' && asArray(p.AWS).includes('*'));
}

function resourceRisks(doc, attr) {
  const message = attr === 'assume_role_policy'
    ? 'Trust policy lets any principal assume the role'
    : 'Policy allows any principal without a condition that limits the caller';
  const keys = new Map();
  for (const s of allowStatements(doc)) {
    if (isPublicPrincipal(s) && !restrictsCaller(s.Condition)) keys.set(`${message}|${JSON.stringify(s)}`, message);
  }
  return keys;
}

// Messages for risky statements that are new in `after`.
function newRisks(beforeKeys, afterKeys) {
  const oldRank = Math.max(0, ...[...beforeKeys.values()].map((m) => RANK[m] ?? 0));
  const messages = new Set();
  for (const [key, message] of afterKeys) {
    if (beforeKeys.has(key)) continue;
    if (RANK[message] && RANK[message] <= oldRank) continue;
    messages.add(message);
  }
  return messages;
}

const inlinePolicies = (obj) => asArray(obj?.inline_policy).map((p) => p?.policy);

function bucketAclPublic(obj) {
  if (!obj) return false;
  if (PUBLIC_ACLS.has(obj.acl)) return true;
  const grants = [...asArray(obj.grant), ...asArray(obj.access_control_policy).flatMap((p) => asArray(p?.grant))];
  return grants.some((g) => PUBLIC_GRANTEES.test(g?.uri ?? '') || asArray(g?.grantee).some((e) => PUBLIC_GRANTEES.test(e?.uri ?? '')));
}

// --- Plan context ----------------------------------------------------------------------------

// What the rest of the plan does, so one resource's change is judged in context: children
// deleted with their parent, and open rules moved between resources of the same security group.
export function planContext(resourceChanges) {
  const deletedBuckets = new Set();
  const deletedVpcs = new Set();
  const openBefore = new Map();
  for (const rc of resourceChanges ?? []) {
    const actions = rc.change?.actions ?? [];
    const before = rc.change?.before;
    if (!before) continue;
    if (actions.includes('delete') && !actions.includes('create')) {
      if (rc.type === 'aws_s3_bucket') for (const v of [before.bucket, before.id]) if (v) deletedBuckets.add(v);
      if (rc.type === 'aws_vpc' && before.id) deletedVpcs.add(before.id);
    }
    const gid = groupId(rc.type, before);
    if (gid) openBefore.set(gid, [...(openBefore.get(gid) ?? []), ...openRules(rc.type, before)]);
  }
  return { deletedBuckets, deletedVpcs, openBefore };
}

const EMPTY_CONTEXT = planContext([]);

// A child deleted together with its bucket or VPC removes nothing that stays.
function deletedWithParent(rc, ctx) {
  const before = rc.change?.before ?? {};
  if (rc.type.startsWith('aws_s3_bucket_')) return ctx.deletedBuckets.has(before.bucket);
  if (rc.type === 'aws_flow_log') return ctx.deletedVpcs.has(before.vpc_id);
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

  // New open rules not covered by an earlier rule on this resource or on the same group.
  const gid = groupId(rc.type, after);
  const earlier = [...openRules(rc.type, before), ...(gid ? ctx.openBefore.get(gid) ?? [] : [])];
  const reported = new Set();
  for (const rule of openRules(rc.type, after, unknown)) {
    if (earlier.some((old) => covers(old, rule))) continue;
    const message = `Ingress open to the internet (${rule.cidr}): ${portLabel(rule)}`;
    if (!reported.has(message)) add('Network exposure', message);
    reported.add(message);
  }

  const identityAttr = IDENTITY_POLICIES[rc.type];
  if (identityAttr && !unknown[identityAttr]) {
    for (const m of newRisks(identityRisks(before?.[identityAttr]), identityRisks(after[identityAttr]))) add('IAM', m);
  }
  if (rc.type === 'aws_iam_role' && !unknown.inline_policy) {
    for (const m of newRisks(identityRisks(inlinePolicies(before)), identityRisks(inlinePolicies(after)))) add('IAM', m);
  }

  const policyAttr = RESOURCE_POLICIES[rc.type];
  if (policyAttr && !unknown[policyAttr]) {
    for (const m of newRisks(resourceRisks(before?.[policyAttr], policyAttr), resourceRisks(after[policyAttr], policyAttr))) add('Data exposure', m);
  }

  const arnAttr = POLICY_ATTACHMENTS[rc.type];
  if (arnAttr) {
    const admin = (obj) => asArray(obj?.[arnAttr]).some((arn) => ADMIN_POLICY.test(String(arn)));
    if (admin(after) && !admin(before)) add('IAM', 'Attaches the AdministratorAccess policy');
  }

  if (rc.type === 'aws_lambda_permission' && after.principal === '*' && !after.source_arn && !after.source_account && before?.principal !== '*') {
    add('Data exposure', 'Lambda permission allows any principal to invoke the function');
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

  if (rc.type === 'aws_kms_key' && (after.customer_master_key_spec ?? 'SYMMETRIC_DEFAULT') === 'SYMMETRIC_DEFAULT') {
    if (after.enable_key_rotation === false && before?.enable_key_rotation !== false) add('Encryption', 'KMS key rotation is off');
  }

  if (rc.type === 'aws_eks_cluster') {
    // When public_access_cidrs is not set, AWS opens the public endpoint to 0.0.0.0/0.
    const open = (obj, u) => {
      const vpc = asArray(obj?.vpc_config)[0];
      if (!vpc?.endpoint_public_access) return false;
      const cidrs = asArray(vpc.public_access_cidrs);
      if (cidrs.some((c) => OPEN_CIDRS.has(c))) return true;
      return cidrs.length === 0 && Boolean(asArray(u?.vpc_config)[0]?.public_access_cidrs);
    };
    if (open(after, unknown) && !open(before)) add('Network exposure', 'EKS API endpoint is public to the whole internet');
  }

  return findings;
}

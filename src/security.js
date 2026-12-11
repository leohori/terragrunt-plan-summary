// Flags security-sensitive AWS changes in a plan. A rule reports only risk that the change
// introduces: comparing before and after keeps an already-open resource from being reported
// on every pull request. Messages never include attribute values from the plan.

const OPEN_CIDRS = new Set(['0.0.0.0/0', '::/0']);
const PUBLIC_ACLS = new Set(['public-read', 'public-read-write', 'authenticated-read']);
const ADMIN_POLICY = /:policy\/AdministratorAccess$/;

const POLICY_ATTACHMENTS = new Set([
  'aws_iam_role_policy_attachment',
  'aws_iam_user_policy_attachment',
  'aws_iam_group_policy_attachment',
  'aws_iam_policy_attachment',
]);
const IDENTITY_POLICIES = new Set(['aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy', 'aws_iam_group_policy']);
// Resource policies, keyed by the attribute that holds the policy document.
const RESOURCE_POLICIES = {
  aws_s3_bucket_policy: 'policy',
  aws_sqs_queue_policy: 'policy',
  aws_sns_topic_policy: 'policy',
  aws_kms_key: 'policy',
  aws_ecr_repository_policy: 'policy',
  aws_secretsmanager_secret_policy: 'policy',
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

function portLabel(protocol, from, to) {
  if (protocol === '-1' || protocol === 'all') return 'all traffic';
  const proto = protocol ?? 'tcp';
  if (from == null || (from === 0 && to === 65535)) return `${proto}, all ports`;
  return from === to ? `${proto}/${from}` : `${proto}/${from}-${to}`;
}

// Open ingress rules as "port label|cidr" keys, so before and after can be compared.
function openIngress(type, obj) {
  if (!obj) return new Set();
  const keys = [];
  const add = (protocol, from, to, cidrs) => {
    for (const cidr of asArray(cidrs)) if (OPEN_CIDRS.has(cidr)) keys.push(`${portLabel(protocol, from, to)}|${cidr}`);
  };
  if (type === 'aws_security_group') {
    for (const r of asArray(obj.ingress)) {
      add(r.protocol, r.from_port, r.to_port, r.cidr_blocks);
      add(r.protocol, r.from_port, r.to_port, r.ipv6_cidr_blocks);
    }
  } else if (type === 'aws_security_group_rule' && obj.type === 'ingress') {
    add(obj.protocol, obj.from_port, obj.to_port, obj.cidr_blocks);
    add(obj.protocol, obj.from_port, obj.to_port, obj.ipv6_cidr_blocks);
  } else if (type === 'aws_vpc_security_group_ingress_rule') {
    add(obj.ip_protocol, obj.from_port, obj.to_port, [obj.cidr_ipv4, obj.cidr_ipv6]);
  }
  return new Set(keys);
}

function parsePolicy(doc) {
  if (typeof doc !== 'string' || doc === '') return null;
  try {
    return JSON.parse(doc);
  } catch {
    return null;
  }
}

function allowStatements(doc) {
  const policy = parsePolicy(doc);
  return asArray(policy?.Statement).filter((s) => s && s.Effect === 'Allow');
}

// Risky grants in an identity policy, as messages.
function identityPolicyRisks(doc) {
  const risks = new Set();
  for (const s of allowStatements(doc)) {
    const actions = asArray(s.Action);
    if (actions.some((a) => a === '*' || a === '*:*')) risks.add('Policy allows all actions ("*")');
    else if (actions.some((a) => typeof a === 'string' && a.toLowerCase() === 'iam:*')) risks.add('Policy allows all IAM actions ("iam:*")');
    if (s.NotAction !== undefined) risks.add('Policy uses Allow with NotAction');
  }
  return risks;
}

function isPublicPrincipal(principal) {
  if (principal === '*') return true;
  if (principal && typeof principal === 'object') return asArray(principal.AWS).includes('*');
  return false;
}

// Resource policies that allow any principal without a condition.
function resourcePolicyRisks(doc, attr) {
  const risks = new Set();
  for (const s of allowStatements(doc)) {
    if (isPublicPrincipal(s.Principal) && !s.Condition) {
      risks.add(attr === 'assume_role_policy' ? 'Trust policy lets any principal assume the role' : 'Policy allows any principal ("*") without a condition');
    }
  }
  return risks;
}

const isUnknown = (change, key) => change.after_unknown?.[key] === true;

export function securityFindings(rc) {
  const change = rc.change ?? {};
  const actions = change.actions ?? [];
  const before = change.before ?? null;
  const after = actions.includes('delete') && !actions.includes('create') ? null : change.after ?? null;
  const findings = [];
  const add = (category, message) => findings.push({ address: rc.address, category, message });

  if (rc.mode === 'data' || actions.every((a) => a === 'no-op' || a === 'read')) return findings;

  if (after === null) {
    const entry = PROTECTIVE_RESOURCES[rc.type];
    if (entry) add(...entry);
    return findings;
  }

  if (rc.type === 'aws_kms_key' && actions.includes('delete')) {
    add('Encryption', 'Replaces the KMS key; the old key is scheduled for deletion');
  }

  const wasOpen = openIngress(rc.type, before);
  for (const key of openIngress(rc.type, after)) {
    if (wasOpen.has(key)) continue;
    const [ports, cidr] = key.split('|');
    add('Network exposure', `Ingress open to the internet (${cidr}): ${ports}`);
  }

  if (IDENTITY_POLICIES.has(rc.type) && !isUnknown(change, 'policy')) {
    const old = identityPolicyRisks(before?.policy);
    for (const m of identityPolicyRisks(after.policy)) if (!old.has(m)) add('IAM', m);
  }

  const policyAttr = RESOURCE_POLICIES[rc.type];
  if (policyAttr && !isUnknown(change, policyAttr)) {
    const old = resourcePolicyRisks(before?.[policyAttr], policyAttr);
    for (const m of resourcePolicyRisks(after[policyAttr], policyAttr)) if (!old.has(m)) add('Data exposure', m);
  }

  if (POLICY_ATTACHMENTS.has(rc.type) && ADMIN_POLICY.test(after.policy_arn ?? '') && !ADMIN_POLICY.test(before?.policy_arn ?? '')) {
    add('IAM', 'Attaches the AdministratorAccess policy');
  }

  if (PUBLIC_ACCESS_BLOCKS.has(rc.type)) {
    for (const flag of PUBLIC_ACCESS_FLAGS) {
      if (after[flag] === false && before?.[flag] !== false) add('Data exposure', `Turns off ${flag}`);
    }
  }

  if (rc.type === 'aws_s3_bucket_acl' && PUBLIC_ACLS.has(after.acl) && after.acl !== before?.acl) {
    add('Data exposure', `Bucket ACL grants public access (${after.acl})`);
  }

  for (const [attr, [category, risky, message]] of Object.entries(RISKY_FLAGS[rc.type] ?? {})) {
    if (after[attr] === risky && before?.[attr] !== risky) add(category, message);
  }

  if (rc.type === 'aws_kms_key' && (after.customer_master_key_spec ?? 'SYMMETRIC_DEFAULT') === 'SYMMETRIC_DEFAULT') {
    if (after.enable_key_rotation === false && before?.enable_key_rotation !== false) add('Encryption', 'KMS key rotation is off');
  }

  if (rc.type === 'aws_eks_cluster') {
    const open = (obj) => {
      const vpc = asArray(obj?.vpc_config)[0];
      return Boolean(vpc?.endpoint_public_access && asArray(vpc.public_access_cidrs).some((c) => OPEN_CIDRS.has(c)));
    };
    if (open(after) && !open(before)) add('Network exposure', 'EKS API endpoint is public to the whole internet');
  }

  return findings;
}

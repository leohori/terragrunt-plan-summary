import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { planContext, securityFindings } from '../src/security.js';

// Fixtures are real plans from the AWS provider (mock credentials, -refresh=false), sensitive values removed.
function findingsFor(name) {
  const file = path.resolve(import.meta.dirname, 'fixtures/security', name, 'tfplan.json');
  const plan = JSON.parse(readFileSync(file, 'utf8'));
  const ctx = planContext(plan.resource_changes);
  return plan.resource_changes.flatMap((rc) => securityFindings(rc, ctx)).map((f) => `${f.address}: ${f.message}`).sort();
}

const rc = (type, actions, before, after, extra = {}) => ({ address: `${type}.x`, mode: 'managed', type, change: { actions, before, after, after_unknown: {} }, ...extra });

test('flags every risky resource created, and none of the safe ones', () => {
  assert.deepEqual(findingsFor('creates'), [
    'aws_cloudtrail.off: CloudTrail logging is off',
    'aws_db_instance.public: Database is publicly accessible',
    'aws_db_instance.public: Database storage is not encrypted',
    'aws_ebs_volume.plain: EBS volume is not encrypted',
    'aws_eks_cluster.open: EKS API endpoint is public to the whole internet',
    'aws_guardduty_detector.off: GuardDuty detector is disabled',
    'aws_iam_policy.admin: Policy allows all actions ("*")',
    'aws_iam_role_policy_attachment.admin: Attaches the AdministratorAccess policy',
    'aws_kms_key.norotate: KMS key rotation is off',
    'aws_s3_bucket_acl.public: Bucket ACL grants public access',
    'aws_s3_bucket_policy.public: Policy allows any principal without a condition that limits the caller',
    'aws_s3_bucket_public_access_block.open: Turns off block_public_acls',
    'aws_s3_bucket_public_access_block.open: Turns off block_public_policy',
    'aws_security_group.web: Ingress open to the internet (0.0.0.0/0): tcp/22',
    'aws_security_group_rule.rdp: Ingress open to the internet (::/0): tcp/3389',
    'aws_vpc_security_group_ingress_rule.all: Ingress open to the internet (0.0.0.0/0): all traffic',
  ]);
});

test('reports only the risk an update introduces', () => {
  // aws_security_group.legacy was already open on port 80 and only changes tags.
  assert.deepEqual(findingsFor('updates'), [
    'aws_kms_key.data: KMS key rotation is off',
    'aws_s3_bucket_public_access_block.logs: Turns off block_public_policy',
    'aws_security_group.app: Ingress open to the internet (0.0.0.0/0): tcp/22',
  ]);
});

test('flags deletions that remove protection or logging, not other deletions', () => {
  assert.deepEqual(findingsFor('deletes'), [
    'aws_cloudtrail.org: Deletes a CloudTrail trail',
    'aws_guardduty_detector.main: Deletes the GuardDuty detector',
    'aws_kms_key.old: Schedules the KMS key for deletion; data encrypted with it becomes unrecoverable',
    'aws_s3_bucket_public_access_block.data: Removes the bucket public access block',
    "aws_s3_bucket_server_side_encryption_configuration.data: Removes the bucket's encryption configuration",
  ]);
});

test('flags replacing a KMS key', () => {
  const f = securityFindings(rc('aws_kms_key', ['delete', 'create'], { enable_key_rotation: true }, { enable_key_rotation: true }));
  assert.deepEqual(f.map((x) => x.message), ['Replaces the KMS key; the old key is scheduled for deletion']);
});

test('does not ask for rotation on asymmetric KMS keys', () => {
  const f = securityFindings(rc('aws_kms_key', ['create'], null, { enable_key_rotation: false, customer_master_key_spec: 'RSA_2048' }));
  assert.deepEqual(f, []);
});

test('flags IAM wildcards and NotAction, but not scoped policies', () => {
  const policy = (statement) => JSON.stringify({ Version: '2012-10-17', Statement: statement });
  const iam = securityFindings(rc('aws_iam_role_policy', ['create'], null, { policy: policy([{ Effect: 'Allow', Action: ['iam:*'], Resource: '*' }]) }));
  assert.deepEqual(iam.map((x) => x.message), ['Policy allows all IAM actions ("iam:*")']);
  const notAction = securityFindings(rc('aws_iam_policy', ['create'], null, { policy: policy([{ Effect: 'Allow', NotAction: 's3:*', Resource: '*' }]) }));
  assert.deepEqual(notAction.map((x) => x.message), ['Policy uses Allow with NotAction']);
  const deny = securityFindings(rc('aws_iam_policy', ['create'], null, { policy: policy([{ Effect: 'Deny', Action: '*', Resource: '*' }]) }));
  assert.deepEqual(deny, []);
});

test('flags public principals only without a condition', () => {
  const policy = (s) => JSON.stringify({ Statement: [s] });
  const open = securityFindings(rc('aws_sqs_queue_policy', ['create'], null, { policy: policy({ Effect: 'Allow', Principal: { AWS: ['*'] }, Action: 'sqs:SendMessage' }) }));
  assert.equal(open.length, 1);
  const conditioned = securityFindings(rc('aws_sqs_queue_policy', ['create'], null, {
    policy: policy({ Effect: 'Allow', Principal: '*', Action: 'sqs:SendMessage', Condition: { ArnEquals: { 'aws:SourceArn': 'arn:aws:sns:us-east-1:123456789012:t' } } }),
  }));
  assert.deepEqual(conditioned, []);
  const trust = securityFindings(rc('aws_iam_role', ['create'], null, { assume_role_policy: policy({ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }) }));
  assert.deepEqual(trust.map((x) => x.message), ['Trust policy lets any principal assume the role']);
});

test('skips a policy whose value is not known until apply', () => {
  const change = rc('aws_iam_policy', ['create'], null, {});
  change.change.after_unknown = { policy: true };
  assert.deepEqual(securityFindings(change), []);
});

test('ignores data sources and no-op resources', () => {
  assert.deepEqual(securityFindings({ ...rc('aws_iam_policy', ['read'], null, { policy: '{"Statement":[{"Effect":"Allow","Action":"*"}]}' }), mode: 'data' }), []);
  assert.deepEqual(securityFindings(rc('aws_ebs_volume', ['no-op'], { encrypted: false }, { encrypted: false })), []);
});

// Regressions from the review of the first version.

test('a removed block with destroy = false (forget) is not a deletion', () => {
  for (const type of ['aws_kms_key', 'aws_cloudtrail', 'aws_flow_log']) {
    assert.deepEqual(securityFindings(rc(type, ['forget'], { id: 'x' }, null)), []);
  }
});

test('narrowing an open rule is not new exposure', () => {
  const sg = (ingress) => ({ id: 'sg-1', ingress });
  const all = { protocol: '-1', from_port: 0, to_port: 0, cidr_blocks: ['0.0.0.0/0'] };
  const https = { protocol: 'tcp', from_port: 443, to_port: 443, cidr_blocks: ['0.0.0.0/0'] };
  assert.deepEqual(securityFindings(rc('aws_security_group', ['update'], sg([all]), sg([https]))), []);
  const rule = (from, to) => ({ type: 'ingress', protocol: 'tcp', from_port: from, to_port: to, cidr_blocks: ['0.0.0.0/0'], security_group_id: 'sg-1' });
  assert.deepEqual(securityFindings(rc('aws_security_group_rule', ['delete', 'create'], rule(0, 65535), rule(443, 443))), []);
  // Widening is still reported.
  assert.equal(securityFindings(rc('aws_security_group_rule', ['delete', 'create'], rule(443, 443), rule(0, 65535))).length, 1);
});

test('moving an open rule to a separate rule resource is not new exposure', () => {
  const changes = [
    rc('aws_security_group', ['update'], { id: 'sg-1', ingress: [{ protocol: 'tcp', from_port: 443, to_port: 443, cidr_blocks: ['0.0.0.0/0'] }] }, { id: 'sg-1', ingress: [] }),
    rc('aws_vpc_security_group_ingress_rule', ['create'], null, { security_group_id: 'sg-1', ip_protocol: 'tcp', from_port: 443, to_port: 443, cidr_ipv4: '0.0.0.0/0' }),
  ];
  const ctx = planContext(changes);
  assert.deepEqual(changes.flatMap((c) => securityFindings(c, ctx)), []);
});

test('children deleted with their bucket or VPC are not reported', () => {
  const changes = [
    rc('aws_s3_bucket', ['delete'], { id: 'b1', bucket: 'b1' }, null),
    rc('aws_s3_bucket_public_access_block', ['delete'], { bucket: 'b1' }, null),
    rc('aws_s3_bucket_server_side_encryption_configuration', ['delete'], { bucket: 'b1' }, null),
    rc('aws_vpc', ['delete'], { id: 'vpc-1' }, null),
    rc('aws_flow_log', ['delete'], { vpc_id: 'vpc-1' }, null),
  ];
  const ctx = planContext(changes);
  assert.deepEqual(changes.flatMap((c) => securityFindings(c, ctx)), []);
});

test('narrowing a policy from "*" to "iam:*" is not new risk, a second public statement is', () => {
  const doc = (...statements) => JSON.stringify({ Statement: statements });
  const star = { Effect: 'Allow', Action: '*', Resource: '*' };
  const iamStar = { Effect: 'Allow', Action: 'iam:*', Resource: '*' };
  assert.deepEqual(securityFindings(rc('aws_iam_policy', ['update'], { policy: doc(star) }, { policy: doc(iamStar) })), []);
  const pub = (action) => ({ Effect: 'Allow', Principal: '*', Action: action, Resource: '*' });
  const f = securityFindings(rc('aws_s3_bucket_policy', ['update'], { policy: doc(pub('s3:GetObject')) }, { policy: doc(pub('s3:GetObject'), pub('s3:PutObject')) }));
  assert.equal(f.length, 1);
});

test('checks inline and managed policies on aws_iam_role', () => {
  const doc = JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] });
  const f = securityFindings(rc('aws_iam_role', ['create'], null, {
    assume_role_policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }] }),
    inline_policy: [{ name: 'p', policy: doc }],
    managed_policy_arns: ['arn:aws:iam::aws:policy/AdministratorAccess'],
  }));
  assert.deepEqual(f.map((x) => x.message).sort(), ['Attaches the AdministratorAccess policy', 'Policy allows all actions ("*")']);
});

test('checks exclusive and SSO attachments, and inline resource policies', () => {
  const admin = 'arn:aws:iam::aws:policy/AdministratorAccess';
  assert.equal(securityFindings(rc('aws_iam_role_policy_attachments_exclusive', ['create'], null, { policy_arns: [admin] })).length, 1);
  assert.equal(securityFindings(rc('aws_ssoadmin_managed_policy_attachment', ['create'], null, { managed_policy_arn: admin })).length, 1);
  const pub = JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: '*', Action: 'sqs:SendMessage' }] });
  for (const type of ['aws_sqs_queue', 'aws_sns_topic', 'aws_secretsmanager_secret', 'aws_s3_bucket']) {
    assert.equal(securityFindings(rc(type, ['create'], null, { policy: pub })).length, 1, type);
  }
});

test('flags the default security group, NotPrincipal and public ACL grants', () => {
  assert.equal(securityFindings(rc('aws_default_security_group', ['update'], { id: 'sg-d', ingress: [] }, { id: 'sg-d', ingress: [{ protocol: '-1', from_port: 0, to_port: 0, cidr_blocks: ['0.0.0.0/0'] }] })).length, 1);
  const notPrincipal = JSON.stringify({ Statement: [{ Effect: 'Allow', NotPrincipal: { AWS: 'arn:aws:iam::123456789012:root' }, Action: 's3:GetObject' }] });
  assert.equal(securityFindings(rc('aws_s3_bucket_policy', ['create'], null, { policy: notPrincipal })).length, 1);
  const grants = { access_control_policy: [{ grant: [{ permission: 'READ', grantee: [{ type: 'Group', uri: 'http://acs.amazonaws.com/groups/global/AllUsers' }] }] }] };
  assert.deepEqual(securityFindings(rc('aws_s3_bucket_acl', ['create'], null, grants)).map((x) => x.message), ['Bucket ACL grants public access']);
});

test('a condition only hides a public principal when it limits the caller', () => {
  const doc = (condition) => JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Condition: condition }] });
  assert.equal(securityFindings(rc('aws_s3_bucket_policy', ['create'], null, { policy: doc({ Bool: { 'aws:SecureTransport': 'true' } }) })).length, 1);
  assert.equal(securityFindings(rc('aws_s3_bucket_policy', ['create'], null, { policy: doc({}) })).length, 1);
  assert.deepEqual(securityFindings(rc('aws_s3_bucket_policy', ['create'], null, { policy: doc({ StringEquals: { 'aws:PrincipalOrgID': 'o-123' } }) })), []);
});

test('an EKS public endpoint with the default CIDRs is open', () => {
  const change = rc('aws_eks_cluster', ['create'], null, { vpc_config: [{ endpoint_public_access: true, public_access_cidrs: null }] });
  change.change.after_unknown = { vpc_config: [{ public_access_cidrs: true }] };
  assert.equal(securityFindings(change).length, 1);
});

test('deleting the Config recorder status stops recording', () => {
  assert.deepEqual(securityFindings(rc('aws_config_configuration_recorder_status', ['delete'], { is_enabled: true }, null)).map((x) => x.message), ['Stops AWS Config recording']);
});

test('an open rule with ports unknown until apply is labelled, and covered only by an all-ports rule', () => {
  const rule = { type: 'ingress', protocol: 'tcp', from_port: null, to_port: null, cidr_blocks: ['0.0.0.0/0'] };
  const unknownPorts = (c) => { c.change.after_unknown = { from_port: true, to_port: true }; return c; };
  const label = ['Ingress open to the internet (0.0.0.0/0): ports known after apply'];
  assert.deepEqual(securityFindings(unknownPorts(rc('aws_security_group_rule', ['create'], null, rule))).map((x) => x.message), label);
  // The unknown ports could be 22, so an earlier rule on port 80 does not cover them.
  const narrow = unknownPorts(rc('aws_security_group_rule', ['update'], { ...rule, from_port: 80, to_port: 80 }, rule));
  assert.deepEqual(securityFindings(narrow).map((x) => x.message), label);
  const wide = unknownPorts(rc('aws_security_group_rule', ['update'], { ...rule, from_port: 0, to_port: 65535 }, rule));
  assert.deepEqual(securityFindings(wide), []);
});

// Regressions from the second review.

const doc = (...statements) => JSON.stringify({ Version: '2012-10-17', Statement: statements });
const messages = (changes, configuration) => {
  const ctx = planContext(changes, configuration);
  return changes.flatMap((c) => securityFindings(c, ctx)).map((f) => f.message);
};
const withUnknown = (change, unknown) => { change.change.after_unknown = unknown; return change; };

test('an already-public statement is not new when only its Sid or serialization changes', () => {
  const imported = { Sid: 'Old', Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' };
  const encoded = { Action: ['s3:GetObject'], Effect: 'Allow', Principal: { AWS: '*' }, Resource: 'arn:aws:s3:::b/*', Sid: 'New' };
  const tls = { Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: 'arn:aws:s3:::b/*', Condition: { Bool: { 'aws:SecureTransport': 'false' } } };
  assert.deepEqual(messages([rc('aws_s3_bucket_policy', ['update'], { policy: doc(imported) }, { policy: doc(encoded, tls) })]), []);
  // Changing what the public statement allows is still new.
  assert.equal(messages([rc('aws_s3_bucket_policy', ['update'], { policy: doc(imported) }, { policy: doc({ ...imported, Action: 's3:*' }) })]).length, 1);
});

test('SourceOwner and access point conditions restrict the caller', () => {
  const sns = { Effect: 'Allow', Principal: { AWS: '*' }, Action: 'SNS:Publish', Resource: '*', Condition: { StringEquals: { 'AWS:SourceOwner': '111111111111' } } };
  const s3 = { Effect: 'Allow', Principal: { AWS: '*' }, Action: '*', Resource: '*', Condition: { StringEquals: { 's3:DataAccessPointAccount': '111111111111' } } };
  assert.deepEqual(messages([rc('aws_sns_topic_policy', ['create'], null, { policy: doc(sns) }), rc('aws_s3_bucket_policy', ['create'], null, { policy: doc(s3) })]), []);
});

test('negated, IfExists, ForAllValues and wildcard conditions do not restrict the caller', () => {
  const conditions = [
    { NotIpAddress: { 'aws:SourceIp': '10.0.0.0/8' } },
    { StringNotEquals: { 'aws:PrincipalAccount': '111111111111' } },
    { StringEqualsIfExists: { 'aws:SourceAccount': '111111111111' } },
    { StringLike: { 'aws:PrincipalOrgID': '*' } },
    { 'ForAllValues:StringLike': { 'aws:PrincipalOrgPaths': 'o-abc/*' } },
    { IpAddress: { 'aws:SourceIp': '0.0.0.0/0' } },
  ];
  for (const Condition of conditions) {
    const policy = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition });
    assert.equal(messages([rc('aws_s3_bucket_policy', ['create'], null, { policy })]).length, 1, JSON.stringify(Condition));
    const trust = doc({ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole', Condition });
    assert.deepEqual(messages([rc('aws_iam_role', ['create'], null, { assume_role_policy: trust })]), ['Trust policy lets any principal assume the role']);
  }
  const orgPaths = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: { 'ForAnyValue:StringLike': { 'aws:PrincipalOrgPaths': 'o-abc/*' } } });
  assert.deepEqual(messages([rc('aws_s3_bucket_policy', ['create'], null, { policy: orgPaths })]), []);
});

test('Lambda permissions: principal_org_id restricts, and dropping source_arn on a replace is new', () => {
  assert.deepEqual(messages([rc('aws_lambda_permission', ['create'], null, { principal: '*', principal_org_id: 'o-abc123', source_arn: null })]), []);
  const replace = rc('aws_lambda_permission', ['delete', 'create'], { principal: '*', source_arn: 'arn:aws:execute-api:us-east-1:1:a/*' }, { principal: '*', source_arn: null, source_account: null });
  assert.deepEqual(messages([replace]), ['Lambda permission allows any principal to invoke the function']);
  // A source ARN known only after apply still restricts.
  assert.deepEqual(messages([withUnknown(rc('aws_lambda_permission', ['create'], null, { principal: '*' }), { source_arn: true })]), []);
});

test('AdministratorAccess moved to another attachment of the same principal is not new', () => {
  const admin = 'arn:aws:iam::aws:policy/AdministratorAccess';
  assert.deepEqual(messages([
    rc('aws_iam_role', ['no-op'], { name: 'r', managed_policy_arns: [admin] }, { name: 'r', managed_policy_arns: [admin] }),
    rc('aws_iam_role_policy_attachments_exclusive', ['create'], null, { role_name: 'r', policy_arns: [admin] }),
  ]), []);
  assert.deepEqual(messages([
    rc('aws_iam_role_policy_attachment', ['delete'], { role: 'r', policy_arn: admin }, null),
    rc('aws_iam_role_policy_attachment', ['create'], null, { role: 'r', policy_arn: admin }),
  ]), []);
  // Another role, or a role known only after apply, is new access.
  assert.equal(messages([
    rc('aws_iam_role_policy_attachment', ['delete'], { role: 'r', policy_arn: admin }, null),
    rc('aws_iam_role_policy_attachment', ['create'], null, { role: 'other', policy_arn: admin }),
  ]).length, 1);
  assert.equal(messages([rc('aws_iam_role_policy_attachment', ['create'], null, { policy_arn: admin })]).length, 1);
});

test('inline security group rules with ports known after apply are labelled as such', () => {
  const change = rc('aws_security_group', ['create'], null, { ingress: [{ protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }] });
  assert.deepEqual(messages([withUnknown(change, { id: true, ingress: [{ from_port: true, to_port: true }] })]), ['Ingress open to the internet (0.0.0.0/0): ports known after apply']);
});

test('an EKS endpoint with CIDRs known after apply is not called open to the whole internet', () => {
  const change = withUnknown(rc('aws_eks_cluster', ['create'], null, { vpc_config: [{ endpoint_public_access: true }] }), { vpc_config: [{ public_access_cidrs: true }] });
  assert.deepEqual(messages([change]), ['EKS API endpoint is public; allowed CIDRs are known after apply (AWS defaults to 0.0.0.0/0)']);
});

test('flow logs on a subnet or interface deleted with it are not reported', () => {
  assert.deepEqual(messages([
    rc('aws_vpc', ['delete'], { id: 'vpc-1' }, null),
    rc('aws_subnet', ['delete'], { id: 'subnet-1', vpc_id: 'vpc-1' }, null),
    rc('aws_flow_log', ['delete'], { subnet_id: 'subnet-1', vpc_id: null }, null),
    rc('aws_network_interface', ['delete'], { id: 'eni-1' }, null),
    rc('aws_flow_log', ['delete'], { eni_id: 'eni-1' }, null),
  ]), []);
});

test('open rules: replaced groups, merged ranges and protocol numbers are not new exposure', () => {
  const https = { protocol: 'tcp', from_port: 443, to_port: 443, cidr_blocks: ['0.0.0.0/0'] };
  // The configuration ties the new rule to the group being replaced.
  const replaced = [
    { ...withUnknown(rc('aws_security_group', ['create', 'delete'], { id: 'sg-1', ingress: [https] }, { ingress: [] }), { id: true }), address: 'module.m.aws_security_group.alb[0]' },
    { ...withUnknown(rc('aws_vpc_security_group_ingress_rule', ['create'], null, { ip_protocol: 'tcp', from_port: 443, to_port: 443, cidr_ipv4: '0.0.0.0/0' }), { security_group_id: true }), address: 'module.m.aws_vpc_security_group_ingress_rule.https["a"]' },
  ];
  const configuration = { root_module: { module_calls: { m: { module: { resources: [
    { address: 'aws_vpc_security_group_ingress_rule.https', expressions: { security_group_id: { references: ['aws_security_group.alb[0].id', 'aws_security_group.alb[0]', 'aws_security_group.alb'] } } },
  ] } } } } };
  assert.deepEqual(messages(replaced, configuration), []);
  // Without that link, or for a rule on an unrelated new group, the rule is new exposure.
  assert.equal(messages(replaced).length, 1);
  const range = (from, to) => ({ protocol: 'tcp', from_port: from, to_port: to, cidr_blocks: ['0.0.0.0/0'] });
  assert.deepEqual(messages([rc('aws_security_group', ['update'], { id: 'sg-1', ingress: [range(0, 1023), range(1024, 65535)] }, { id: 'sg-1', ingress: [range(0, 65535)] })]), []);
  // A gap in the old ranges is still new exposure.
  assert.equal(messages([rc('aws_security_group', ['update'], { id: 'sg-1', ingress: [range(0, 1000), range(1024, 65535)] }, { id: 'sg-1', ingress: [range(0, 65535)] })]).length, 1);
  assert.deepEqual(messages([
    rc('aws_security_group_rule', ['delete'], { type: 'ingress', security_group_id: 'sg-1', ...https }, null),
    rc('aws_vpc_security_group_ingress_rule', ['create'], null, { security_group_id: 'sg-1', ip_protocol: '6', from_port: 443, to_port: 443, cidr_ipv4: '0.0.0.0/0' }),
  ]), []);
});

test('a protocol from the plan never reaches the message as free text', () => {
  const change = rc('aws_security_group_rule', ['create'], null, { type: 'ingress', protocol: 'tcp | **x** [link](https://evil)\n| a', from_port: 22, to_port: 22, cidr_blocks: ['0.0.0.0/0'] });
  assert.deepEqual(messages([change]), ['Ingress open to the internet (0.0.0.0/0): unrecognized protocol']);
});

test('a new full-admin statement is reported even when the policy already had a narrower one', () => {
  const bucketStar = { Effect: 'Allow', Action: '*', Resource: 'arn:aws:s3:::b/*' };
  const star = { Effect: 'Allow', Action: '*', Resource: '*' };
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(bucketStar) }, { policy: doc(bucketStar, star) })]).length, 1);
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(bucketStar) }, { policy: doc(star) })]).length, 1);
  const iamRole = { Effect: 'Allow', Action: 'iam:*', Resource: 'arn:aws:iam::1:role/x' };
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(iamRole) }, { policy: doc({ ...iamRole, Resource: '*' }) })]).length, 1);
  const role = (...policies) => ({ inline_policy: policies.map((p, i) => ({ name: `p${i}`, policy: doc(p) })) });
  assert.equal(messages([rc('aws_iam_role', ['update'], role(bucketStar), role(bucketStar, star))]).length, 1);
});

test('role inline policies are checked with realistic after_unknown shapes', () => {
  const star = doc({ Effect: 'Allow', Action: '*', Resource: '*' });
  const known = withUnknown(rc('aws_iam_role', ['update'], { inline_policy: [] }, { inline_policy: [{ name: 'p', policy: star }] }), { inline_policy: [{}] });
  assert.deepEqual(messages([known]), ['Policy allows all actions ("*")']);
  const partly = withUnknown(rc('aws_iam_role', ['update'], { inline_policy: [] }, { inline_policy: [{ name: 'a', policy: star }, { name: 'b' }] }), { inline_policy: [{}, { policy: true }] });
  assert.deepEqual(messages([partly]), ['Policy allows all actions ("*")']);
});

test('checks standalone KMS key and access point policies', () => {
  const pub = doc({ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'kms:*', Resource: '*' });
  assert.equal(messages([rc('aws_kms_key_policy', ['create'], null, { key_id: 'k', policy: pub })]).length, 1);
  assert.equal(messages([rc('aws_s3_access_point', ['create'], null, { policy: pub })]).length, 1);
});

test('flags Aurora clusters created without storage encryption, and unencrypted instance volumes', () => {
  assert.deepEqual(messages([withUnknown(rc('aws_rds_cluster', ['create'], null, { engine: 'aurora-postgresql' }), { storage_encrypted: true })]), ['Cluster storage is not encrypted']);
  assert.deepEqual(messages([rc('aws_rds_cluster', ['create'], null, { engine: 'aurora-postgresql', storage_encrypted: true })]), []);
  assert.deepEqual(messages([rc('aws_rds_cluster', ['create'], null, { engine: 'aurora-postgresql', snapshot_identifier: 'snap' })]), []);
  assert.deepEqual(messages([rc('aws_instance', ['create'], null, { root_block_device: [{ encrypted: false }] })]), ['Instance block device is not encrypted']);
  assert.deepEqual(messages([rc('aws_launch_template', ['create'], null, { block_device_mappings: [{ ebs: [{ encrypted: 'false' }] }] })]), ['Launch template block device is not encrypted']);
});

// Regressions from the verification of the second round.

test('tightening an existing "*" or "iam:*" statement is not new risk; widening a NotAction is', () => {
  const star = { Effect: 'Allow', Action: '*', Resource: '*' };
  assert.deepEqual(messages([rc('aws_iam_policy', ['update'], { policy: doc(star) }, { policy: doc({ ...star, Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }) })]), []);
  const iam = { Effect: 'Allow', Action: 'iam:*', Resource: '*' };
  assert.deepEqual(messages([rc('aws_iam_role_policy', ['update'], { policy: doc(iam) }, { policy: doc({ ...iam, Resource: 'arn:aws:iam::111111111111:role/app/*' }) })]), []);
  const powerUser = { Effect: 'Allow', NotAction: ['iam:*', 'organizations:*', 'account:*'], Resource: '*' };
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(powerUser) }, { policy: doc(powerUser, iam) })]).length, 1);
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(powerUser) }, { policy: doc({ ...powerUser, NotAction: ['organizations:*'] }) })]).length, 1);
});

test('a condition value written as a boolean matches the string AWS returns', () => {
  const pub = (secure) => ({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: { Bool: { 'aws:SecureTransport': secure } } });
  const deny = { Effect: 'Deny', Principal: '*', Action: 's3:DeleteObject', Resource: '*' };
  assert.deepEqual(messages([rc('aws_s3_bucket_policy', ['update'], { policy: doc(pub('true')) }, { policy: doc(pub(true), deny) })]), []);
});

test('ICMP type and code, and protocols without ports, are compared correctly', () => {
  const sg = (...ingress) => ({ id: 'sg-1', ingress });
  const icmp = (from, to) => ({ protocol: 'icmp', from_port: from, to_port: to, cidr_blocks: ['0.0.0.0/0'] });
  assert.deepEqual(messages([rc('aws_security_group', ['update'], sg(icmp(-1, -1)), sg(icmp(3, 4)))]), []);
  assert.deepEqual(messages([rc('aws_security_group', ['update'], sg(icmp(3, -1)), sg(icmp(3, 4)))]), []);
  assert.deepEqual(messages([rc('aws_security_group', ['update'], sg(icmp(8, 0)), sg(icmp(3, 4)))]), ['Ingress open to the internet (0.0.0.0/0): icmp type 3 code 4']);
  // from > to is normal for ICMP (type 8, code 0) and must still be reported.
  assert.deepEqual(messages([rc('aws_vpc_security_group_ingress_rule', ['create'], null, { security_group_id: 'sg-1', ip_protocol: 'icmp', from_port: 8, to_port: 0, cidr_ipv4: '0.0.0.0/0' })]), ['Ingress open to the internet (0.0.0.0/0): icmp type 8 code 0']);
  assert.deepEqual(messages([
    rc('aws_security_group', ['update'], sg({ protocol: '50', from_port: 0, to_port: 0, cidr_blocks: ['0.0.0.0/0'] }), sg()),
    rc('aws_vpc_security_group_ingress_rule', ['create'], null, { security_group_id: 'sg-1', ip_protocol: '50', from_port: null, to_port: null, cidr_ipv4: '0.0.0.0/0' }),
  ]), []);
});

test('partial wildcards and split ranges in conditions do not restrict the caller', () => {
  const conditions = [
    { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:*' } },
    { ArnLike: { 'aws:PrincipalArn': 'arn:aws:*' } },
    { StringLike: { 'aws:PrincipalOrgID': 'o-*' } },
    { StringLike: { 'aws:SourceVpce': 'vpce-*' } },
    { 'ForAnyValue:StringLike': { 'aws:PrincipalOrgPaths': 'o-*/*' } },
    { IpAddress: { 'aws:SourceIp': ['0.0.0.0/1', '128.0.0.0/1'] } },
  ];
  for (const Condition of conditions) {
    const policy = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition });
    assert.equal(messages([rc('aws_s3_bucket_policy', ['create'], null, { policy })]).length, 1, JSON.stringify(Condition));
  }
  const pinned = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::111111111111:role/*' } } });
  assert.deepEqual(messages([rc('aws_s3_bucket_policy', ['create'], null, { policy: pinned })]), []);
});

test('AdministratorAccess moved to a new principal on an existing attachment is reported', () => {
  const admin = 'arn:aws:iam::aws:policy/AdministratorAccess';
  assert.equal(messages([rc('aws_iam_policy_attachment', ['update'], { policy_arn: admin, roles: ['ops'] }, { policy_arn: admin, roles: ['ops', 'app'] })]).length, 1);
  assert.equal(messages([rc('aws_iam_role_policy_attachment', ['delete', 'create'], { role: 'ops', policy_arn: admin }, { role: 'app', policy_arn: admin })]).length, 1);
  assert.deepEqual(messages([rc('aws_iam_policy_attachment', ['update'], { policy_arn: admin, roles: ['ops'], name: 'a' }, { policy_arn: admin, roles: ['ops'], name: 'b' })]), []);
});

test('an open Lambda permission moved to another function is reported', () => {
  const change = rc('aws_lambda_permission', ['delete', 'create'], { function_name: 'status-page', principal: '*' }, { function_name: 'billing-admin', principal: '*' });
  assert.deepEqual(messages([change]), ['Lambda permission allows any principal to invoke the function']);
});

// Regressions from the last verification.

test('statement coverage is proved, not assumed', () => {
  const powerUser = { Effect: 'Allow', NotAction: ['organizations:*', 'account:*'], Resource: '*' };
  // "*:Delete*" reaches organizations:DeleteOrganization, which the NotAction excluded.
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(powerUser) }, { policy: doc(powerUser, { Effect: 'Allow', Action: ['iam:*', '*:Delete*'], Resource: '*' }) })]).length, 1);
  const iam = (Resource) => ({ Effect: 'Allow', Action: 'iam:*', Resource });
  // "?" matches one character, never a whole "*".
  assert.equal(messages([rc('aws_iam_policy', ['update'], { policy: doc(iam('arn:aws:iam::123456789012:role/?')) }, { policy: doc(iam('arn:aws:iam::123456789012:role/*')) })]).length, 1);
  // Tightening: fewer condition values, a NotResource exclusion, or merging two statements.
  const regions = (list) => ({ Effect: 'Allow', Action: '*', Resource: '*', Condition: { StringEquals: { 'aws:RequestedRegion': list } } });
  assert.deepEqual(messages([rc('aws_iam_policy', ['update'], { policy: doc(regions(['us-east-1', 'us-east-2'])) }, { policy: doc(regions(['us-east-1'])) })]), []);
  const star = { Effect: 'Allow', Action: '*', Resource: '*' };
  assert.deepEqual(messages([rc('aws_iam_policy', ['update'], { policy: doc(star) }, { policy: doc({ Effect: 'Allow', Action: '*', NotResource: 'arn:aws:s3:::secret/*' }) })]), []);
  assert.deepEqual(messages([rc('aws_iam_policy', ['update'], { policy: doc(iam('arn:aws:iam::1:role/a'), iam('arn:aws:iam::1:role/b')) }, { policy: doc(iam(['arn:aws:iam::1:role/a', 'arn:aws:iam::1:role/b'])) })]), []);
});

test('ArnEquals with wildcards does not restrict the caller', () => {
  for (const value of ['arn:aws:iam::*:*', '*']) {
    const policy = doc({ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: { ArnEquals: { 'aws:PrincipalArn': value } } });
    assert.equal(messages([rc('aws_s3_bucket_policy', ['create'], null, { policy })]).length, 1, value);
  }
});

test('a replaced group instance only vouches for rules on that same instance', () => {
  const https = { protocol: 'tcp', from_port: 443, to_port: 443, cidr_blocks: ['0.0.0.0/0'] };
  const group = (key, ingress) => ({ ...withUnknown(rc('aws_security_group', ['create', 'delete'], { id: `sg-${key}`, ingress }, { ingress: [] }), { id: true }), address: `module.sg["${key}"].aws_security_group.this` });
  const rule = { ...withUnknown(rc('aws_vpc_security_group_ingress_rule', ['create'], null, { ip_protocol: 'tcp', from_port: 443, to_port: 443, cidr_ipv4: '0.0.0.0/0' }), { security_group_id: true }), address: 'module.sg["b"].aws_vpc_security_group_ingress_rule.public[0]' };
  const configuration = { root_module: { module_calls: { sg: { module: { resources: [
    { address: 'aws_vpc_security_group_ingress_rule.public', expressions: { security_group_id: { references: ['aws_security_group.this.id', 'aws_security_group.this'] } } },
  ] } } } } };
  // Group "a" was open, group "b" was not: the new rule on "b" is new exposure.
  assert.deepEqual(messages([group('a', [https]), group('b', []), rule], configuration), ['Ingress open to the internet (0.0.0.0/0): tcp/443']);
  assert.deepEqual(messages([group('a', []), group('b', [https]), rule], configuration), []);
});

test('different named protocols are not the same open rule', () => {
  const sg = (...protocols) => ({ id: 'sg-1', ingress: protocols.map((protocol) => ({ protocol, from_port: 0, to_port: 0, cidr_blocks: ['0.0.0.0/0'] })) });
  assert.deepEqual(messages([rc('aws_security_group', ['update'], sg('gre'), sg('gre', 'esp'))]), ['Ingress open to the internet (0.0.0.0/0): protocol 50']);
  assert.deepEqual(messages([rc('aws_security_group', ['update'], sg('50'), sg('esp'))]), []);
});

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

test('an open rule with ports unknown until apply is labelled, and skipped when the CIDR was already open', () => {
  const rule = { type: 'ingress', protocol: 'tcp', from_port: null, to_port: null, cidr_blocks: ['0.0.0.0/0'] };
  const change = rc('aws_security_group_rule', ['create'], null, rule);
  change.change.after_unknown = { from_port: true, to_port: true };
  assert.deepEqual(securityFindings(change).map((x) => x.message), ['Ingress open to the internet (0.0.0.0/0): ports known after apply']);
  const update = rc('aws_security_group_rule', ['update'], { ...rule, from_port: 80, to_port: 80 }, rule);
  update.change.after_unknown = { from_port: true, to_port: true };
  assert.deepEqual(securityFindings(update), []);
});

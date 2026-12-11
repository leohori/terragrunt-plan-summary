import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { securityFindings } from '../src/security.js';

// Fixtures are real plans from the AWS provider (mock credentials, -refresh=false), sensitive values removed.
function findingsFor(name) {
  const file = path.resolve(import.meta.dirname, 'fixtures/security', name, 'tfplan.json');
  const plan = JSON.parse(readFileSync(file, 'utf8'));
  return plan.resource_changes.flatMap(securityFindings).map((f) => `${f.address}: ${f.message}`).sort();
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
    'aws_s3_bucket_acl.public: Bucket ACL grants public access (public-read)',
    'aws_s3_bucket_policy.public: Policy allows any principal ("*") without a condition',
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

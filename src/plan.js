// Turns a `terraform show -json` plan into per-action counts and a resource list.

import { planContext, securityFindings } from './security.js';
import { protectionMatcher } from './protect.js';
import { changeReason } from './reason.js';

export const ACTIONS = ['replace', 'delete', 'update', 'create', 'forget', 'import', 'move'];

export function actionOf(actions) {
  const key = [...actions].sort().join(',');
  switch (key) {
    case 'create':
      return 'create';
    case 'update':
      return 'update';
    case 'delete':
      return 'delete';
    case 'create,delete':
      return 'replace';
    case 'forget':
      return 'forget';
    case 'read':
      return 'read';
    default:
      return 'no-op';
  }
}

// Imports and moves keep the "no-op" action list, so they are detected from their own fields.
function resourceAction(rc) {
  const action = actionOf(rc.change?.actions ?? []);
  if (action !== 'no-op') return action;
  if (rc.change?.importing) return 'import';
  if (rc.previous_address && rc.previous_address !== rc.address) return 'move';
  return 'no-op';
}

export function summarizePlan(plan, { security = true, protectedPatterns = [] } = {}) {
  const isProtected = protectionMatcher(protectedPatterns);
  const summary = { resources: [], security: [], protected: [], unchanged: 0, terraformVersion: plan.terraform_version ?? null, errored: Boolean(plan.errored) };
  for (const a of ACTIONS) summary[a] = 0;
  const ctx = security ? planContext(plan.resource_changes, plan.configuration) : null;

  for (const rc of plan.resource_changes ?? []) {
    if (rc.mode === 'data') continue;
    if (security) summary.security.push(...securityFindings(rc, ctx));
    const action = resourceAction(rc);
    if (action === 'no-op') summary.unchanged += 1;
    if (!ACTIONS.includes(action)) continue;
    summary[action] += 1;
    const from = rc.previous_address && rc.previous_address !== rc.address ? rc.previous_address : undefined;
    const why = action === 'delete' || action === 'replace' ? changeReason(rc) : {};
    summary.resources.push({ address: rc.address, action, from: action === 'move' ? from : undefined, ...why });
    if ((action === 'delete' || action === 'replace') && isProtected({ type: rc.type, address: rc.address, from })) {
      summary.protected.push({ address: rc.address, action, ...why });
    }
  }

  summary.protected.sort((a, b) => a.address.localeCompare(b.address));
  summary.resources.sort(
    (a, b) => ACTIONS.indexOf(a.action) - ACTIONS.indexOf(b.action) || a.address.localeCompare(b.address),
  );
  summary.outputs = Object.entries(plan.output_changes ?? {})
    .filter(([, o]) => actionOf(o.actions ?? []) !== 'no-op')
    .map(([name]) => name)
    .sort();
  summary.other = summary.forget + summary.import + summary.move;
  summary.hasChanges = summary.resources.length > 0 || summary.outputs.length > 0;
  return summary;
}

// Why Terraform replaces or deletes a resource, from the plan's action_reason and replace_paths.
// Paths show attribute names and list indices only: map keys and set elements can be values,
// so they are shown as […].

const REASONS = {
  replace_because_cannot_update: 'cannot be updated in place',
  replace_because_tainted: 'tainted',
  replace_by_request: 'requested with -replace',
  replace_by_triggers: 'replace_triggered_by',
  delete_because_no_resource_config: 'removed from the configuration',
  delete_because_no_module: 'its module was removed',
  delete_because_wrong_repetition: 'count or for_each was added or removed',
  delete_because_count_index: 'count index out of range',
  delete_because_each_key: 'for_each key removed',
  delete_because_no_move_target: 'a moved block points here, but this address has no configuration',
};

const IDENT = /^[A-Za-z_][\w-]*$/;
const MAX_PATH = 100;

// [["ebs_block_device", 0, "volume_size"]] -> 'ebs_block_device[0].volume_size'. A string step is
// shown as an attribute name only first, or right after a list index or an object set element;
// anywhere else it may be a map key or a set element, which can be a value.
export function attributePath(path) {
  if (!Array.isArray(path) || typeof path[0] !== 'string' || !IDENT.test(path[0])) return null;
  let out = path[0];
  let afterIndex = false;
  for (const step of path.slice(1)) {
    if (Number.isInteger(step)) {
      out += `[${step}]`;
      afterIndex = true;
    } else if (typeof step === 'string' && afterIndex && IDENT.test(step)) {
      out += `.${step}`;
      afterIndex = false;
    } else {
      // A set element that is an object is followed by attribute names; a hidden string key is
      // a map key or set element, and what follows it can be a key too.
      out += '[…]';
      afterIndex = step !== null && typeof step === 'object';
    }
  }
  return out.length > MAX_PATH ? `${out.slice(0, MAX_PATH - 1)}…` : out;
}

// { reason, forcedBy } for a replace or delete, each only when the plan has it; reason is
// Terraform's raw action_reason.
export function changeReason(rc) {
  const paths = Array.isArray(rc.change?.replace_paths) ? rc.change.replace_paths : [];
  const forcedBy = [...new Set(paths.map(attributePath).filter(Boolean))].sort();
  return {
    ...(typeof rc.action_reason === 'string' && rc.action_reason && { reason: rc.action_reason }),
    ...(forcedBy.length && { forcedBy }),
  };
}

// One short line, e.g. 'forced by engine, availability_zone' or 'tainted'. Terraform fills
// replace_paths for a taint, -replace or trigger too, so the attributes name the cause only when
// the reason is that the resource cannot be updated.
export function describeReason({ reason, forcedBy = [] }, { cap = 3, format = (s) => s } = {}) {
  if (forcedBy.length && (!reason || reason === 'replace_because_cannot_update')) {
    const shown = forcedBy.slice(0, cap).map(format).join(', ');
    return `forced by ${shown}${forcedBy.length > cap ? ` and ${forcedBy.length - cap} more` : ''}`;
  }
  return REASONS[reason] ?? '';
}

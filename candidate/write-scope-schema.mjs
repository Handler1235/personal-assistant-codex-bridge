import { WRITE_SCOPE_IDS } from './write-scopes.mjs';

const projectReference = 'project-v1:([a-z][a-z0-9-]{0,47}):([a-f0-9]{64})';
export const REGISTERED_WRITE_SCOPE_PATTERN = new RegExp(`^${projectReference}$`);

const fixedScopes = WRITE_SCOPE_IDS.map(id => id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
const bindingId = { type: 'string', pattern: '^[A-Za-z0-9_-]{1,96}$' };

// The approved project references form a static wire type. Authority remains
// with the protected registry and is checked by the Host for each admission.
export const WRITE_SCOPE_SCHEMA = Object.freeze({
  type: 'object',
  properties: {
    scope_id: {
      type: 'string',
      pattern: `^(?:${[...fixedScopes, projectReference].join('|')})$`,
      description: 'An existing fixed scope ID or a project-v1 reference to an approved project revision.',
    },
    task_id: { ...bindingId },
    target_version: { ...bindingId },
  },
  required: ['scope_id', 'task_id', 'target_version'],
  additionalProperties: false,
});

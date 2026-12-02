// The two inherited scopes plus the explicitly isolated engineering scope.
// No registration, filesystem/process access or startup side effects.
export const WRITE_SCOPE_ID='example-project-a-scope-v1';
export const WRITE_ROOTS=Object.freeze(['C:/BridgeExample/fixtures/example-project-a/candidate','C:/BridgeExample/fixtures/example-project-a/evidence']);
export const FILM_SCOPE_ID='example-project-b-scope-v1';
const FILM_ROOTS=Object.freeze(['C:/BridgeExample/projects/example-project-b/example-project-b-candidate','C:/BridgeExample/projects/example-project-b/example-project-b-evidence']);
export const DIRECT_ENGINEERING_SCOPE_ID='direct-r131-candidate-evidence-v1';
const DIRECT_ROOTS=Object.freeze(['C:/BridgeExample/project/candidate','C:/BridgeExample/project/evidence']);
const grants=Object.freeze({[WRITE_SCOPE_ID]:Object.freeze({roots:WRITE_ROOTS,exact_cwd:false}),[FILM_SCOPE_ID]:Object.freeze({roots:FILM_ROOTS,exact_cwd:true}),[DIRECT_ENGINEERING_SCOPE_ID]:Object.freeze({roots:DIRECT_ROOTS,exact_cwd:true})});
export const WRITE_SCOPE_IDS=Object.freeze(Object.keys(grants));
export function fixedScope(scope_id){if(typeof scope_id!=='string'||!Object.hasOwn(grants,scope_id))throw Error('WRITE_SCOPE_NOT_APPROVED');return grants[scope_id];}
export function scopeRoots(scope_id){return [...fixedScope(scope_id).roots];}

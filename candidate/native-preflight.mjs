// Fixed read-only helper entry. No arbitrary root, writes, launch, attach or signal.
import path from 'node:path';import {fileURLToPath} from 'node:url';
import {INSTALL_ROOT} from './config.mjs';import {samePath} from './generation-validation.mjs';import {readControlBundle} from './generation-preflight.mjs';
try{
 const root=path.dirname(fileURLToPath(import.meta.url));if(!samePath(root,INSTALL_ROOT))throw Error('FIXED_INSTALLED_ROOT_REQUIRED');
 if(process.argv.length!==7)throw Error('FIXED_PREFLIGHT_ARGUMENTS');
 const [kind,instance,request,generation,action]=process.argv.slice(2),r=readControlBundle(root,kind,instance,request,generation,action);
 process.stdout.write(JSON.stringify(r));
}catch(e){process.stderr.write(/^[A-Z0-9_]{1,100}$/.test(e.message)?e.message:'GENERATION_PREFLIGHT_FAILED_NO_CONTENT');process.exitCode=1;}

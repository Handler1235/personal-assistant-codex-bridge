import fs from 'node:fs';
export const BRIDGE_VERSION='0.12.50-r131-project-scope-registry.r1.2-p01';
export const PROTECTED_LOGIN_OPERATION='r131-project-continuity-20261201-r1';
export const INSTALL_ROOT='C:/BridgeExample/project/candidate';
export const CLI={path:'C:/Program Files/ExampleBridge Direct Codex/runtime/codex/bin/codex.exe',sha256:'2b4599512048add5cbdbac0f3e17910c53bbe9417c3c629d042c525606513d68',version:'0.171.0'};
export const MODEL_SELECTION_ENABLED=true;
export function validateModelDefaults(value){
 const keys=['model','model_reasoning_effort','service_tier'];
 if(!value||typeof value!=='object'||Object.keys(value).sort().join('|')!==keys.join('|')||
    keys.some(k=>typeof value[k]!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value[k]))||
    (value.model==='gpt-6.2-astra'&&value.service_tier!=='default'))throw Error('INVALID_MODEL_SETTINGS');
 return Object.freeze({...value});
}
function loadModelDefaults(){
 const file=new URL('./model-settings.json',import.meta.url);
 const st=fs.lstatSync(file);
 if(!st.isFile()||st.nlink!==1||st.size>1024)throw Error('INVALID_MODEL_SETTINGS_FILE');
 let value;
 try{value=JSON.parse(fs.readFileSync(file,'utf8'));}catch{throw Error('INVALID_MODEL_SETTINGS_FILE');}
 return validateModelDefaults(value);
}
export const CLI_DEFAULTS=loadModelDefaults();
export function matchesLaunchDefaults(model,effort,tier){
 return model===CLI_DEFAULTS.model&&effort===CLI_DEFAULTS.model_reasoning_effort&&
  (tier===CLI_DEFAULTS.service_tier||(CLI_DEFAULTS.service_tier==='fast'&&tier==='priority'));
}
export const NODE={path:'C:/Program Files/nodejs/node.exe',sha256:'b90faa38e59a7382777e8a246f9279e5a2f0580b30c4388b257aca35af696379'};
export const OWNER={machine_id:'example-host',computer_name:'EXAMPLE-DESKTOP',user_name:'EXAMPLE-DESKTOP\\ExampleUser',user_sid:'S-1-5-21-111111111-222222222-333333333-1001'};
export function validateSettings(s,root){
 const expected=['version','install_root','machine_id','computer_name','user_name','user_sid','deployment_change_ref'];
 if(!s||Object.keys(s).sort().join('|')!==expected.sort().join('|')||s.version!==1||s.install_root!==INSTALL_ROOT||root.replaceAll('\\','/').toLowerCase()!==INSTALL_ROOT.toLowerCase())throw new Error('FIXED_DEPLOYMENT_CONFIG_REQUIRED');
 for(const [k,v]of Object.entries(OWNER))if(s[k]!==v)throw new Error('FIXED_OWNER_REQUIRED');
 if(typeof s.deployment_change_ref!=='string'||s.deployment_change_ref.startsWith('REPLACE_')||!/^[A-Za-z0-9_.:-]{1,128}$/.test(s.deployment_change_ref))throw new Error('NONSECRET_CHANGE_REFERENCE_REQUIRED');
 return s; // Audit/settings, not a platform permission token or bypass flag.
}
export function validateUser(facts,s){
 if(facts?.found!==true||facts.computer_name!==s.computer_name||facts.current_user_sid!==s.user_sid||facts.target_owner_sid!==s.user_sid||facts.user_name!==s.user_name||!Number.isInteger(facts.session_id)||facts.session_id<=0||facts.session_id!==facts.probe_session_id||facts.current_user_sid==='S-1-5-18')throw new Error('INTERACTIVE_EXPECTED_USER_SESSION_REQUIRED');
 return facts;
}

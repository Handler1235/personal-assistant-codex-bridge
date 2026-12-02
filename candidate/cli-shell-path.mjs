// Fixed ExampleBridge future-CLI environment. No process startup or environment mutation at import.
export const CLI_ENTITY_POWERSHELL=Object.freeze({
 path:'C:/Program Files/ExampleBridge Direct Codex/runtime/powershell/pwsh.exe',
 directory:'C:/Program Files/ExampleBridge Direct Codex/runtime/powershell',
 sha256:'fbd5841c5b83786c2e525c68d20e3ab657009eb0b01ebd6360169d5fd938f6d9'
});

export function futureCliSpawnOptions(options,hashFile,inherited=process.env){
 if('env' in options)throw Error('CLI_CHILD_ENV_OPTIONS_CONFLICT');
 if(hashFile(CLI_ENTITY_POWERSHELL.path)!==CLI_ENTITY_POWERSHELL.sha256)throw Error('CLI_ENTITY_SHELL_PIN_MISMATCH');
 // Read only PATH. Other variables remain an opaque inherited view for native spawn.
 const current=inherited.PATH??inherited.Path??inherited.path;
 if(typeof current!=='string'||current.length===0||current.includes('\0'))throw Error('CLI_PROCESS_PATH_UNAVAILABLE');
 const env=Object.create(inherited);
 // Uppercase PATH wins Node's documented Windows case-insensitive key ordering.
 Object.defineProperty(env,'PATH',{value:CLI_ENTITY_POWERSHELL.directory+';'+current,enumerable:true});
 return {...options,env};
}

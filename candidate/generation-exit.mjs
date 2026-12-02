import {validateExit} from './generation-validation.mjs';
export function exactGenerationExit(row,kind){
 const proof=row[kind+'_exit'],process=row[kind];validateExit(proof,process,{normal:false});
 if(proof.generation_id!==row.generation_id||proof.connection_id!==row.connection_id)throw Error('GENERATION_EXIT_CONNECTION_MISMATCH');return true;
}
export function effectiveGenerationPhase(row){
 if(row.persistence_failure||row.exit_invalid)return 'UNKNOWN_NO_REPLAY';
 if(row.backend_exit||row.proxy_exit){try{exactGenerationExit(row,'backend');exactGenerationExit(row,'proxy');return 'EXITED';}catch{return 'UNKNOWN_NO_REPLAY';}}
 return row.phase==='EXITED'?'UNKNOWN_NO_REPLAY':row.phase;
}
export function backendOutputComplete(runtime){
 return runtime?.state==='EXITED' && runtime.output_counters_final===true;
}
export function generationMaintenanceEntry(ticket,durable,local){
 const outputPending=(durable.runtime?.exit!=null || durable.phase==='EXITED') && durable.output_complete!==true;
 return {instance_id:ticket.instance_id,generation_id:ticket.generation_id,phase:durable.phase,faults:durable.faults,
  output_pending:outputPending,fully_exited:durable.phase==='EXITED' && durable.output_complete===true &&
  local.phase==='EXITED' && !local.persistence_failure && effectiveGenerationPhase(local)==='EXITED'};
}

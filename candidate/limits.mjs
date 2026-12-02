// Coordinated bounds for a complete JSONL/WebSocket message and its stored event.
export const MAX_WIRE_MESSAGE_BYTES=32*1024*1024;
export const MAX_EVENT_RECORD_BYTES=MAX_WIRE_MESSAGE_BYTES+1024*1024;
export const MAX_READ_CHUNK_BYTES=256*1024;
export const MAX_RAW_ARCHIVE_BYTES=256*1024*1024;
export const MAX_EVENT_ARCHIVE_BYTES=320*1024*1024;
export function enforceArchiveLimit(current,additional,limit,code){
 if(!Number.isSafeInteger(current)||current<0||!Number.isSafeInteger(additional)||additional<0||!Number.isSafeInteger(limit)||limit<0||current+additional>limit){
  const e=Object.assign(new Error(code),{code,current_bytes:current,additional_bytes:additional,limit_bytes:limit,direction:'incoming_persistence'});throw e;
 }
}

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <node_api.h>

namespace {
constexpr DWORD kGateAccess = SYNCHRONIZE | MUTEX_MODIFY_STATE;

napi_value Refuse(napi_env env, const char* code) {
    napi_throw_error(env, code, code);
    return nullptr;
}

napi_value TryRun(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2], receiver, result;
    napi_valuetype kind;
    char16_t name[MAX_PATH + 1];
    size_t length;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok ||
        argc != 2 || napi_typeof(env, args[1], &kind) != napi_ok || kind != napi_function ||
        napi_get_value_string_utf16(env, args[0], nullptr, 0, &length) != napi_ok ||
        length == 0 || length > MAX_PATH ||
        napi_get_value_string_utf16(env, args[0], name, MAX_PATH + 1, &length) != napi_ok ||
        napi_get_undefined(env, &receiver) != napi_ok) {
        return Refuse(env, "NATIVE_START_GATE_UNAVAILABLE");
    }

    HANDLE gate = CreateMutexExW(nullptr, reinterpret_cast<LPCWSTR>(name), 0, kGateAccess);
    if (!gate) return Refuse(env, "NATIVE_START_GATE_UNAVAILABLE");

    const DWORD state = WaitForSingleObject(gate, 0);
    if (state == WAIT_OBJECT_0) {
        // The libuv process creation call runs synchronously on this same thread.
        const napi_status called = napi_call_function(env, receiver, args[1], 0, nullptr, &result);
        const BOOL released = ReleaseMutex(gate);
        CloseHandle(gate);
        if (called == napi_pending_exception) return nullptr;
        if (called != napi_ok || !released) return Refuse(env, "NATIVE_START_GATE_UNAVAILABLE");
        return result;
    }
    if (state == WAIT_ABANDONED) {
        // Abandonment grants ownership, never authority to create a child.
        ReleaseMutex(gate);
        CloseHandle(gate);
        return Refuse(env, "NATIVE_START_GATE_ABANDONED");
    }

    CloseHandle(gate);
    if (state == WAIT_TIMEOUT) return receiver;
    return Refuse(env, "NATIVE_START_GATE_UNAVAILABLE");
}
}

NAPI_MODULE_INIT() {
    napi_value run;
    if (napi_create_function(env, "tryRun", NAPI_AUTO_LENGTH, TryRun, nullptr, &run) != napi_ok ||
        napi_set_named_property(env, exports, "tryRun", run) != napi_ok) {
        return Refuse(env, "NATIVE_START_GATE_UNAVAILABLE");
    }
    return exports;
}

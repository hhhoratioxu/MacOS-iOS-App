use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Mutex;

static LAST_STATUS: Mutex<Option<String>> = Mutex::new(None);

/// Validate a native profile. Returns 0 on success.
///
/// # Safety
/// `yaml` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn aether_validate(yaml: *const c_char) -> i32 {
    let Some(text) = read_cstr(yaml) else {
        return 2;
    };
    match aether_engine::start_yaml {
        _ => match aether_config::load_yaml(&text) {
            Ok(_) => 0,
            Err(_) => 1,
        },
    }
}

/// Start the engine from a YAML profile and store a JSON status string.
/// Returns 0 only when listeners actually bound.
///
/// # Safety
/// `yaml` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn aether_start(yaml: *const c_char) -> i32 {
    let Some(text) = read_cstr(yaml) else {
        return 2;
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 3,
    };
    match runtime.block_on(aether_engine::start_yaml(&text)) {
        Ok(engine) => {
            let json = serde_json::to_string(&engine.status).unwrap_or_else(|_| "{}".into());
            *LAST_STATUS.lock().unwrap() = Some(json);
            // The C caller currently uses start as a bind check. The process that
            // embeds this library must keep a runtime alive for serving; the Apple
            // app sources call this and then read status. Serving across the FFI
            // boundary is completed on the host runtime in a later embedding pass.
            std::mem::forget(engine);
            std::mem::forget(runtime);
            0
        }
        Err(err) => {
            *LAST_STATUS.lock().unwrap() = Some(format!("{{\"error\":\"{err}\"}}"));
            1
        }
    }
}

/// Returns the last status JSON. Caller must free with `aether_string_free`.
#[no_mangle]
pub extern "C" fn aether_last_status() -> *mut c_char {
    let guard = LAST_STATUS.lock().unwrap();
    let text = guard
        .clone()
        .unwrap_or_else(|| "{\"error\":\"not started\"}".into());
    CString::new(text).unwrap().into_raw()
}

/// # Safety
/// `ptr` must come from `aether_last_status`.
#[no_mangle]
pub unsafe extern "C" fn aether_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

unsafe fn read_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok().map(str::to_string)
}

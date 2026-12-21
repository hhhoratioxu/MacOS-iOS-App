use aether_core::{generate_token, AppConfig, EngineHandle};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::sync::Mutex;
use tokio::runtime::Runtime;

struct FfiState {
    runtime: Runtime,
    handle: Option<EngineHandle>,
    token: String,
}

static STATE: Mutex<Option<FfiState>> = Mutex::new(None);

fn write_error(err_ptr: *mut c_char, err_len: usize, message: &str) {
    if err_ptr.is_null() || err_len == 0 {
        return;
    }
    let bytes = message.as_bytes();
    let copy = bytes.len().min(err_len.saturating_sub(1));
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), err_ptr as *mut u8, copy);
        *err_ptr.add(copy) = 0;
    }
}

#[no_mangle]
pub extern "C" fn aether_start(config_path: *const c_char, err_ptr: *mut c_char, err_len: usize) -> i32 {
    let path = match unsafe { CStr::from_ptr(config_path) }.to_str() {
        Ok(path) => path.to_string(),
        Err(_) => {
            write_error(err_ptr, err_len, "配置路径不是有效 UTF-8");
            return 1;
        }
    };
    let runtime = match Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            write_error(err_ptr, err_len, &err.to_string());
            return 2;
        }
    };
    let config = match AppConfig::load(&path) {
        Ok(cfg) => cfg,
        Err(err) => {
            write_error(err_ptr, err_len, &err.to_string());
            return 3;
        }
    };
    let token = generate_token();
    let started = runtime.block_on(EngineHandle::start(config, token.clone()));
    match started {
        Ok(handle) => {
            *STATE.lock().unwrap() = Some(FfiState {
                runtime,
                handle: Some(handle),
                token,
            });
            0
        }
        Err(err) => {
            write_error(err_ptr, err_len, &err.to_string());
            4
        }
    }
}

#[no_mangle]
pub extern "C" fn aether_stop() {
    if let Ok(mut guard) = STATE.lock() {
        if let Some(state) = guard.as_mut() {
            if let Some(handle) = state.handle.take() {
                state.runtime.block_on(handle.stop());
            }
        }
        *guard = None;
    }
}

#[no_mangle]
pub extern "C" fn aether_status_json() -> *mut c_char {
    let guard = match STATE.lock() {
        Ok(guard) => guard,
        Err(_) => return ptr::null_mut(),
    };
    let Some(state) = guard.as_ref() else {
        return ptr::null_mut();
    };
    let Some(handle) = state.handle.as_ref() else {
        return ptr::null_mut();
    };
    let status = state.runtime.block_on(handle.status());
    let mut value = serde_json::to_value(status).unwrap_or(serde_json::json!({}));
    if let Some(obj) = value.as_object_mut() {
        obj.insert("token".into(), serde_json::json!(state.token));
    }
    match CString::new(value.to_string()) {
        Ok(s) => s.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn aether_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

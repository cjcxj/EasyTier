//! Protect socket callback JNI bridge.
//!
//! Android 上 VpnService.protect(fd) 必须在 ET 创建的每个 socket 的
//! bind/connect 之前调用，否则 socket 流量会被 VPN 的 0.0.0.0/0 路由捕获
//! 形成环回。ET Rust 侧通过 `easytier::common::global_ctx::set_protect_socket_cb`
//! 注册全局回调，在 `tunnel::common::bind`、`protected_udp_bind`、
//! `tcp::connect_with_default_bind` 等 socket 创建点调用。
//!
//! 本模块把 Java 侧的 `ProtectSocketCallback.onProtect(int fd): boolean`
//! 适配为 Rust 的 `Arc<dyn Fn(i32) -> bool + Send + Sync>`，注入到 ET。

use std::sync::Arc;

use easytier::common::global_ctx;
use jni::JNIEnv;
use jni::objects::{GlobalRef, JObject, JValue};
use jni::sys::jint;

use crate::error;

struct JniProtectSocketCallback {
    java_vm: jni::JavaVM,
    callback: GlobalRef,
}

impl JniProtectSocketCallback {
    fn on_protect(&self, fd: i32) -> bool {
        let mut env = match self.java_vm.attach_current_thread() {
            Ok(env) => env,
            Err(e) => {
                error::set_callback_error(format!(
                    "Failed to attach thread for protect callback: {:?}",
                    e
                ));
                return false;
            }
        };

        let result = env.call_method(
            self.callback.as_obj(),
            "onProtect",
            "(I)Z",
            &[JValue::from(fd)],
        );

        match result {
            Ok(value) => match value.z() {
                Ok(b) => b,
                Err(e) => {
                    error::set_callback_error(format!(
                        "Unexpected return type from onProtect: {:?}",
                        e
                    ));
                    false
                }
            },
            Err(e) => {
                let msg = format!("Failed to call protect callback: {:?}", e);
                match env.exception_check() {
                    Ok(true) => {
                        if let Err(clear_err) = env.exception_clear() {
                            error::set_callback_error(format!(
                                "{}; failed to clear pending exception: {:?}",
                                msg, clear_err
                            ));
                        } else {
                            error::set_callback_error(msg);
                        }
                    }
                    Ok(false) => error::set_callback_error(msg),
                    Err(check_err) => error::set_callback_error(format!(
                        "{}; failed to check pending exception: {:?}",
                        msg, check_err
                    )),
                }
                false
            }
        }
    }
}

/// 注册或清除 protect socket 回调。
///
/// Java 签名：`EasyTierJNI.setProtectSocketCallback(callback: ProtectSocketCallback?): Int`
///
/// `callback` 为 null 时清除已注册的回调。非 null 时必须实现
/// `boolean onProtect(int fd)` 方法，返回 true 表示 protect 成功。
/// 失败返回 -1 并抛出 RuntimeException。
pub(crate) fn set_protect_socket_callback_jni(env: &mut JNIEnv, callback: JObject) -> jint {
    if callback.is_null() {
        global_ctx::set_protect_socket_cb(None);
        log::info!("Cleared protect socket callback");
        return 0;
    }

    let java_vm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(e) => {
            let msg = format!("Failed to get JavaVM for protect callback: {:?}", e);
            error::set_callback_error(msg.clone());
            error::throw_exception(env, &msg);
            return -1;
        }
    };

    let global_ref = match env.new_global_ref(callback) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("Failed to create global ref for protect callback: {:?}", e);
            error::set_callback_error(msg.clone());
            error::throw_exception(env, &msg);
            return -1;
        }
    };

    let jni_cb = Arc::new(JniProtectSocketCallback {
        java_vm,
        callback: global_ref,
    });

    // 把 JniProtectSocketCallback 包装成闭包，注入 ET 全局回调。
    // Arc<JniProtectSocketCallback> 被 move 进闭包，GlobalRef 的生命周期由 Arc 保持。
    let protect_fn: Arc<dyn Fn(i32) -> bool + Send + Sync> =
        Arc::new(move |fd| jni_cb.on_protect(fd));

    global_ctx::set_protect_socket_cb(Some(protect_fn));
    log::info!("Registered protect socket callback");
    0
}

# EasyTier 跨平台应用级网络 SDK 开发指南

> 适用版本：EasyTier 2.6.x  
> 覆盖平台：Windows / Linux / Android  
> 文档定位：作为 EasyTier SDK 集成者的核心架构与操作手册，可直接作为 Wiki 或 README 使用。

---

## 1. 项目概述

EasyTier SDK 是一个建立在 EasyTier 核心之上的应用级网络接入方案。它把 EasyTier 的 P2P 虚拟网络能力封装为一组标准的 C ABI 与 JNI 接口，允许任何应用在 **无 Root / 免管理员权限、免安装虚拟网卡（No-TUN 模式）** 的情况下，直接在应用层接入 EasyTier 的 P2P 虚拟网络。

### 1.1 适用场景

- 企业级安全通信：内网穿透、零信任访问、移动办公安全隧道。
- 跨平台联机游戏：在游戏进程内嵌 P2P 联机大厅，无需中心化服务器中转。
- 去中心化应用（DApp）：作为底层点对点通信通道。
- IoT / 边缘设备互联：在受限设备之间建立加密的虚拟子网。

### 1.2 架构对标

| 对标产品 | 对应能力 |
| --- | --- |
| ZeroTier `libzt` | 应用层虚拟网络接入，无需虚拟网卡 |
| Tailscale `tsnet` | 进程内嵌的 Tailscale 节点 |
| EasyTier SDK | 应用层 P2P 虚拟子网 + 数据面 Socket API |

### 1.3 仓库结构

```
EasyTier/
├── easytier/                          # Rust 核心 crate（库 + easytier-core 二进制）
├── easytier-web/                      # Web 管理后端
├── easytier-gui/                      # Tauri GUI 客户端
└── easytier-contrib/
    ├── easytier-ffi/                  # ★ C ABI 封装层（cdylib + rlib）
    │   ├── Cargo.toml
    │   ├── src/                       # lib.rs / instance_api.rs / data_plane*.rs ...
    │   └── examples/                  # C / C# / Go 调用示例
    ├── easytier-android-jni/          # ★ Android JNI 封装层
    │   ├── Cargo.toml
    │   ├── build.sh                   # 一键交叉编译脚本（cargo-ndk）
    │   ├── src/                       # network_api.rs / data_plane_api.rs ...
    │   └── kotlin/com/easytier/jni/   # Kotlin 绑定（EasyTierJNI.kt 等）
    └── easytier-ohrs/                 # OpenHarmony 鸿蒙绑定（需要 ohrs SDK，本文不覆盖）
```

SDK 集成者主要关注 `easytier-contrib/easytier-ffi` 与 `easytier-contrib/easytier-android-jni` 两个 crate。

---

## 2. 核心架构与流量接管方案

SDK 采用 **Rust 核心 + C-FFI 标准接口 + 各平台语言绑定** 的三层架构。

```
┌──────────────────────────────────────────────┐
│  应用层 (C# / Java / Kotlin / Go / Python)    │
│  ┌────────────┐  ┌─────────────┐             │
│  │ 业务代码    │  │ OkHttp/reqwest 等标准库  │
│  └─────┬──────┘  └──────┬──────┘             │
└────────┼────────────────┼────────────────────┘
         │ FFI / JNI      │ data_plane_* socket
         ▼                ▼
┌──────────────────────────────────────────────┐
│  easytier-ffi (C ABI)  /  easytier-android-jni│
│  - parse_config / run_network_instance        │
│  - data_plane_tcp_*  /  data_plane_udp_*      │
│  - call_json_rpc / config_server_client       │
└────────────────────┬─────────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────────┐
│  easytier (Rust 核心)                          │
│  - Peer 管理 / 加密 / NAT 穿透 / 路由         │
│  - Tokio 多线程运行时                          │
└──────────────────────────────────────────────┘
```

### 2.1 流量接管方案

EasyTier SDK 提供 **三种** 流量走法，按推荐度排序：

#### 方案 A：`data_plane_*` Socket API（推荐，已实现）

- **原理**：通过 `data_plane_tcp_connect / data_plane_tcp_bind / data_plane_udp_bind` 等 API，在 EasyTier 实例的虚拟子网内直接打开 TCP/UDP Socket。所有读写都走 EasyTier 的虚拟网卡数据面，但完全在用户态完成，不依赖系统 TUN 设备。
- **优势**：
  - 无需 Root / 管理员权限。
  - 无需修改系统路由表，与应用共存性好。
  - 既兼容同步阻塞模型，也提供异步 op-handle 模型（`*_start / *_finish / async_op_*`）。
  - 与 EasyTier 的 RPC 服务（`call_json_rpc`）天然打通。
- **劣势**：需要业务方显式使用 SDK 提供的 Socket API，不能直接复用系统 `connect()`。

#### 方案 B：SOCKS5 / HTTP 代理模式（手动配置）

- **原理**：EasyTier 主程序（`easytier-core`）支持启动一个内置 SOCKS5 服务端，应用层通过 `OkHttp`、`URLSession`、`reqwest` 等标准库把代理指向该端口。
- **优势**：跨平台一致性极高，可复用任意标准网络库。
- **劣势**：
  - 需要应用方手动配置代理（如 `URLSessionConfiguration.connectionProxyDictionary`）。
  - 当前 `easytier-ffi` C ABI 不直接暴露 SOCKS5 端口；如果需要此模式，需要在配置 TOML 中显式启用 `socks5` 服务，并通过 `collect_network_infos` 或 `call_json_rpc` 查询端口。
- **适用场景**：业务方希望零侵入接入，且不需要 UDP 自定义协议。

#### 方案 C：TUN 设备接管（需要 Root / 管理员权限）

- **原理**：通过 `set_tun_fd` 把系统 TUN 文件描述符交给 EasyTier 实例，由 EasyTier 接管虚拟网卡的读写。
- **优势**：完全透明，所有系统流量都可走 EasyTier。
- **劣势**：
  - Linux 需要 `CAP_NET_ADMIN`。
  - Android 需要继承 `VpnService` 并通过 `builder.establish()` 拿到 `ParcelFileDescriptor`。
  - Windows 需要安装 wintun 驱动并加载。
- **适用场景**：Android `VpnService`、桌面端系统级 VPN 客户端。

> **本文档重点覆盖方案 A**，并在 Android 章节补充方案 C（VpnService）的集成方式。

---

## 3. 跨平台编译产物矩阵

### 3.1 编译目标矩阵

| 平台 | 目标 Triple | 产物类型 | 文件名 | 主要适用语言 |
| --- | --- | --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-msvc` | 动态库 | `easytier_ffi.dll` | C# / C++ / Node.js / Python |
| Windows x86_64 (静态) | `x86_64-pc-windows-msvc` | 静态库 | `easytier_ffi.lib` | C++ / Rust |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | 动态库 | `libeasytier_ffi.so` | C / C++ / Go / Python |
| Linux aarch64 | `aarch64-unknown-linux-gnu` | 动态库 | `libeasytier_ffi.so` | C / C++ / Go |
| Android arm64-v8a | `aarch64-linux-android` | 动态库 | `libeasytier_android_jni.so` + `libeasytier_ffi.so` | Java / Kotlin |
| Android armeabi-v7a | `armv7-linux-androideabi` | 动态库 | 同上 | Java / Kotlin |
| Android x86_64 | `x86_64-linux-android` | 动态库 | 同上 | Java / Kotlin (模拟器) |
| Android x86 | `i686-linux-android` | 动态库 | 同上 | Java / Kotlin (模拟器) |

> Android 端实际集成时，应用只需要 `libeasytier_android_jni.so`；`libeasytier_ffi.so` 是它的依赖项，必须一并打包到 `jniLibs/<abi>/` 目录。

### 3.2 Cargo 配置

`easytier-ffi/Cargo.toml`（已存在）：

```toml
[lib]
crate-type = ["cdylib", "rlib"]

[features]
default = ["c-abi", "ffi-dataplane"]
c-abi = []
ffi-dataplane = ["easytier/ffi-dataplane"]
```

要点：

- `cdylib`：产出 C ABI 动态库（`.dll` / `.so` / `.dylib`）。
- `rlib`：允许其他 Rust crate（如 `easytier-android-jni`）以依赖形式引用。
- `c-abi` feature：开启 `#[unsafe(no_mangle)]` 导出符号，发布给 C 调用方。
- `ffi-dataplane` feature：开启 `data_plane_*` 全部数据面 API。**正式集成时务必启用**，否则这些符号不会导出。

`easytier-android-jni/Cargo.toml`（已存在）：

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
jni = "0.21"
android_logger = "0.13"
easytier = { path = "../../easytier" }
easytier-ffi = { path = "../easytier-ffi", default-features = false, features = ["ffi-dataplane"] }
```

要点：JNI 层依赖 `easytier-ffi` 但关闭 `c-abi`（因为 JNI 不需要 C no_mangle 符号），仅启用 `ffi-dataplane` 复用其内部实现。

---

## 4. 核心 C-FFI 接口参考

完整的导出符号定义在 [`easytier-contrib/easytier-ffi/src/lib.rs`](easytier-ffi/src/lib.rs)。下面按功能模块列出，所有函数均使用 `cdecl` 调用约定。

### 4.1 数据结构

```c
typedef struct {
    const char* key;
    const char* value;
} KeyValuePair;

typedef void (*config_server_event_callback)(
    const char* event_json,
    void* user_data
);
```

### 4.2 网络管理 API

| 函数 | 签名 | 返回 | 说明 |
| --- | --- | --- | --- |
| `parse_config` | `int parse_config(const char* cfg_str)` | `0` 成功 / `-1` 失败 | 仅校验 TOML 配置，不启动实例 |
| `run_network_instance` | `int run_network_instance(const char* cfg_str)` | `0` 成功 / `-1` 失败 | 启动一个网络实例，`inst_name` 必须唯一 |
| `retain_network_instance` | `int retain_network_instance(const char** names, size_t length)` | `0` 成功 / `-1` 失败 | 保留指定实例，停止其他；`length=0` 停止全部 |
| `delete_network_instance` | `int delete_network_instance(const char** names, size_t length)` | `0` 成功 / `-1` 失败 | 停止指定实例 |
| `list_instance` | `int list_instance(KeyValuePair* infos, size_t max_length)` | 写入条数 / `-1` | 列出实例名与实例 ID |
| `collect_network_infos` | `int collect_network_infos(KeyValuePair* infos, size_t max_length)` | 写入条数 / `-1` | 收集运行信息，value 为 JSON |
| `set_tun_fd` | `int set_tun_fd(const char* inst_name, int fd)` | `0` 成功 / `-1` | 把 TUN 文件描述符挂到指定实例 |
| `call_json_rpc` | `int call_json_rpc(const char* service, const char* method, const char* domain, const char* payload, const char** out_response)` | `0` 成功 / `-1` | 通用 RPC 桥接，不支持实例生命周期 RPC |

### 4.3 配置服务器客户端 API

| 函数 | 说明 |
| --- | --- |
| `start_config_server_client(url, hostname, machine_id, secure_mode, callback, user_data)` | 启动远程配置客户端；与数据面互斥 |
| `stop_config_server_client()` | 停止客户端及其管理的实例 |
| `is_config_server_client_connected()` | 返回 `1` 已连接 / `0` 未连接 |

### 4.4 数据面 API（同步，需启用 `ffi-dataplane`）

| 函数 | 返回 | 说明 |
| --- | --- | --- |
| `data_plane_tcp_connect(inst_name, dst_ip, dst_port, timeout_ms, out_local_ip, out_local_port)` | 非 0 句柄 / `0` 失败 | 主动连出 TCP 流 |
| `data_plane_tcp_bind(inst_name, local_port, timeout_ms, out_local_ip, out_local_port)` | 非 0 句柄 / `0` 失败 | 绑定 TCP 监听器 |
| `data_plane_tcp_accept(handle, timeout_ms, out_local_*, out_peer_*)` | 非 0 流句柄 / `0` 失败 | 接受一个 TCP 连接 |
| `data_plane_tcp_read(handle, buf, len, timeout_ms)` | 字节数 / `-1` | 阻塞读取 |
| `data_plane_tcp_write(handle, buf, len, timeout_ms)` | `len` / `-1` | 阻塞写入（保证写完） |
| `data_plane_tcp_close(handle)` | `0` / `-1` | 关闭 TCP 流 |
| `data_plane_tcp_listener_close(handle)` | `0` / `-1` | 关闭 TCP 监听器 |
| `data_plane_udp_bind(inst_name, local_port, timeout_ms, out_local_*)` | 非 0 句柄 / `0` 失败 | 绑定 UDP 套接字 |
| `data_plane_udp_send_to(handle, dst_ip, dst_port, buf, len, timeout_ms)` | 字节数 / `-1` | 发送一个 UDP 数据报 |
| `data_plane_udp_recv_from(handle, buf, len, out_ip, out_port, timeout_ms)` | 字节数 / `-1` | 接收一个 UDP 数据报 |
| `data_plane_udp_close(handle)` | `0` / `-1` | 关闭 UDP 套接字 |

### 4.5 数据面 API（异步 op-handle 模型）

异步模型采用 `start → poll/wait → finish → free` 四步：

| 阶段 | 函数 |
| --- | --- |
| 状态查询 | `data_plane_async_op_status(handle)` → `0` PENDING / `1` READY / `-1` FAILED / `-2` INVALID |
| 等待完成 | `data_plane_async_op_wait(handle, timeout_ms)` |
| 取消 | `data_plane_async_op_cancel(handle)` |
| 释放 | `data_plane_async_op_free(handle)` |
| TCP 连出 | `data_plane_tcp_connect_start` / `data_plane_tcp_connect_finish` |
| TCP 绑定 | `data_plane_tcp_bind_start` / `data_plane_tcp_bind_finish` |
| TCP 接受 | `data_plane_tcp_accept_start` / `data_plane_tcp_accept_finish` |
| TCP 读 | `data_plane_tcp_read_start` / `data_plane_tcp_read_finish`（输出由库分配，需用 `data_plane_free_bytes` 释放） |
| TCP 写 | `data_plane_tcp_write_start` / `data_plane_tcp_write_finish`（输入在 start 时拷贝） |
| UDP 绑定 | `data_plane_udp_bind_start` / `data_plane_udp_bind_finish` |
| UDP 发送 | `data_plane_udp_send_to_start` / `data_plane_udp_send_to_finish` |
| UDP 接收 | `data_plane_udp_recv_from_start` / `data_plane_udp_recv_from_finish` |
| 释放缓冲区 | `data_plane_free_bytes(ptr, len)` |

> 异步模型适合 GUI / Game Loop / 协程环境；同步模型适合脚本和快速原型。两者底层共享同一份数据面实现，可按需混用。

### 4.6 共享辅助 API

| 函数 | 说明 |
| --- | --- |
| `get_error_msg(const char** out)` | 把线程本地错误字符串写到 `out`；无错则写 `NULL`。返回的字符串必须用 `free_string` 释放 |
| `free_string(const char* s)` | 释放库分配的 C 字符串；传 `NULL` 安全 |

> 重要：所有失败路径（返回 `-1` 或 `0`）必须在 **同一线程** 立即调用 `get_error_msg` 取回错误，跨线程不可靠。

---

## 5. Windows 平台集成

### 5.1 工具链准备

```powershell
# 1. 安装 Rust（MSVC 工具链）
# https://rustup.rs/
rustup default stable-x86_64-pc-windows-msvc

# 2. 安装 Visual Studio Build Tools
# 必须勾选 "Desktop development with C++"，包含 MSVC、Windows SDK

# 3. 验证
rustc --version
cargo --version
```

### 5.2 编译 FFI 库

```powershell
# 在仓库根目录执行
cargo build --release -p easytier-ffi --features ffi-dataplane
```

产物路径：

```
target\release\easytier_ffi.dll
target\release\easytier_ffi.dll.lib   # 导入库，链接时使用
```

> 注意：Windows 上 `cdylib` 默认产出 `.dll` 与导入库 `.dll.lib`。如果你的 C++ 项目需要静态链接，可改为 `crate-type = ["staticlib"]` 重新编译得到 `easytier_ffi.lib`，但需自行处理 Rust 运行时依赖。

### 5.3 C# / .NET 集成（P/Invoke）

参考已有示例：[`easytier-ffi/examples/csharp.cs`](easytier-ffi/examples/csharp.cs)。

```csharp
using System;
using System.Runtime.InteropServices;

public static class EasyTierFFI
{
    private const string DllName = "easytier_ffi.dll";

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int parse_config([MarshalAs(UnmanagedType.LPStr)] string cfgStr);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int run_network_instance([MarshalAs(UnmanagedType.LPStr)] string cfgStr);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern int collect_network_infos(IntPtr infos, int maxLength);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void get_error_msg(out IntPtr errorMsg);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    private static extern void free_string(IntPtr str);

    [StructLayout(LayoutKind.Sequential)]
    public struct KeyValuePair
    {
        public IntPtr Key;
        public IntPtr Value;
    }

    public static void Run(string tomlConfig)
    {
        if (parse_config(tomlConfig) != 0) throw new Exception(GetErr());
        if (run_network_instance(tomlConfig) != 0) throw new Exception(GetErr());
    }

    private static string GetErr()
    {
        get_error_msg(out IntPtr p);
        if (p == IntPtr.Zero) return "unknown";
        string s = Marshal.PtrToStringAnsi(p);
        free_string(p);
        return s;
    }
}
```

部署：把 `easytier_ffi.dll` 复制到输出目录（`bin\Release\net8.0\`），或在 csproj 中：

```xml
<ItemGroup>
  <None Include="..\..\native\easytier_ffi.dll" CopyToOutputDirectory="PreserveNewest" />
</ItemGroup>
```

Unity 集成：把 `easytier_ffi.dll` 放到 `Assets/Plugins/x86_64/`，在 Inspector 中勾选平台，使用上述 P/Invoke 代码即可。

### 5.4 C++ 集成（MSVC）

```cpp
// easytier_sdk.h
#pragma once
#include <cstdint>
#include <cstddef>

extern "C" {
    int parse_config(const char* cfg_str);
    int run_network_instance(const char* cfg_str);
    int collect_network_infos(struct KeyValuePair* infos, size_t max_length);
    void get_error_msg(const char** out);
    void free_string(const char* s);

    uint64_t data_plane_tcp_connect(const char* inst_name,
                                    const char* dst_ip,
                                    uint16_t dst_port,
                                    uint64_t timeout_ms,
                                    const char** out_local_ip,
                                    uint16_t* out_local_port);
    int data_plane_tcp_read(uint64_t handle, uint8_t* buf, uint32_t len, uint64_t timeout_ms);
    int data_plane_tcp_write(uint64_t handle, const uint8_t* buf, uint32_t len, uint64_t timeout_ms);
    int data_plane_tcp_close(uint64_t handle);
}

struct KeyValuePair { const char* key; const char* value; };
```

编译命令（与 `easytier_ffi.dll` 链接）：

```powershell
cl /EHsc /std:c++17 my_app.cpp /link easytier_ffi.lib
```

运行时确保 `easytier_ffi.dll` 在可执行文件同目录或 PATH 中。

### 5.5 Node.js / Electron 集成

推荐使用 [`koffi`](https://github.com/Koromix/koffi)（替代已废弃的 `ffi-napi`）：

```js
const koffi = require('koffi');
const lib = koffi.load('./easytier_ffi.dll');

const parseConfig       = lib.func('int parse_config(const char *)');
const runNetworkInstance= lib.func('int run_network_instance(const char *)');
const getErrorMsg       = lib.func('void get_error_msg(char **)');
const freeString        = lib.func('void free_string(const char *)');
const dataPlaneTcpConnect = lib.func('uint64_t data_plane_tcp_connect(const char *, const char *, uint16_t, uint64_t, char **, uint16_t *)');
const dataPlaneTcpRead  = lib.func('int data_plane_tcp_read(uint64_t, uint8_t *, uint32_t, uint64_t)');
const dataPlaneTcpWrite = lib.func('int data_plane_tcp_write(uint64_t, const uint8_t *, uint32_t, uint64_t)');
const dataPlaneTcpClose = lib.func('int data_plane_tcp_close(uint64_t)');

const config = `
inst_name = "node_a"
ipv4 = "10.144.144.1"
[network_identity]
network_name = "test_net"
network_secret = "secret"
[flags]
no_tun = true
`;
if (runNetworkInstance(config) !== 0) throw new Error('start failed');
```

### 5.6 Python 集成（ctypes）

```python
import ctypes, sys

lib = ctypes.CDLL('./easytier_ffi.dll')

lib.parse_config.argtypes = [ctypes.c_char_p]
lib.parse_config.restype  = ctypes.c_int
lib.run_network_instance.argtypes = [ctypes.c_char_p]
lib.run_network_instance.restype  = ctypes.c_int

cfg = b'''
inst_name = "py_node"
ipv4 = "10.144.144.2"
[network_identity]
network_name = "test_net"
network_secret = "secret"
[flags]
no_tun = true
'''
assert lib.parse_config(cfg) == 0
assert lib.run_network_instance(cfg) == 0
```

---

## 6. Linux 平台集成

### 6.1 工具链准备

```bash
# 1. 安装 Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# 2. 安装 C/C++ 工具链（以 Ubuntu/Debian 为例）
sudo apt-get update
sudo apt-get install -y build-essential pkg-config

# 3. （可选）交叉编译 aarch64
rustup target add aarch64-unknown-linux-gnu
sudo apt-get install -y gcc-aarch64-linux-gnu
```

### 6.2 编译 FFI 库

```bash
# x86_64
cargo build --release -p easytier-ffi --features ffi-dataplane
# 产物：target/release/libeasytier_ffi.so

# aarch64 交叉编译
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
cargo build --release -p easytier-ffi --features ffi-dataplane --target aarch64-unknown-linux-gnu
# 产物：target/aarch64-unknown-linux-gnu/release/libeasytier_ffi.so
```

### 6.3 C/C++ 集成

```bash
# 编译示例
gcc example_ffi_call.c -L./target/release -leasytier_ffi -o example \
  -Wl,-rpath,./target/release
./example
```

运行期库搜索路径建议使用 `-Wl,-rpath,<path>` 写死，或安装到 `/usr/local/lib` 后运行 `ldconfig`。

### 6.4 Go 集成

仓库已提供完整的 Go 绑定示例，位于 [`easytier-ffi/examples/go/`](easytier-ffi/examples/go)。其中 `easytier_async.go` 把异步 op-handle 模型封装为标准 `net.Conn` / `net.Listener`，可直接用 `http.Client`、`grpc.Dial` 等标准库。

```bash
cd easytier-contrib/easytier-ffi
cargo build --features ffi-dataplane

cd examples/go
CGO_ENABLED=0 go test -v ./...
```

环境变量示例：

```bash
export EASYTIER_FFI_CONFIG='instance_name = "default"
ipv4 = "10.0.0.1"
[network_identity]
network_name = "testnet"
network_secret = "mysecret"
[flags]
no_tun = true
bind_device = false
[[peer]]
uri = "tcp://123.123.123.123:11010"
'
export EASYTIER_FFI_INSTANCE=default
export EASYTIER_FFI_TARGET=10.0.0.2:22
```

### 6.5 Python 集成

```python
import ctypes
lib = ctypes.CDLL('./libeasytier_ffi.so')
# API 与 Windows 端完全一致，参考 5.6 节
```

### 6.6 动态库部署建议

- **应用私有目录**：放置到 `/opt/<app>/lib/` 并通过 `LD_LIBRARY_PATH` 或 `RPATH` 加载，避免污染系统。
- **系统目录**：`/usr/local/lib/` + `sudo ldconfig`，适合分发为系统级 SDK。
- **AppImage / Flatpak**：把 `libeasytier_ffi.so` 打包进应用 bundle，使用 `$ORIGIN` 作为 RPATH。

---

## 7. Android 平台集成

Android 端通过 `easytier-android-jni` crate 提供专门的 JNI 绑定，相比直接调用 C ABI 更符合 Android 工程惯例，并自带 `android_logger` 日志输出。

### 7.1 工具链准备

```bash
# 1. 安装 Rust 与 Android 目标
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android

# 2. 安装 Android NDK r21+（推荐 r25c）
#    下载地址：https://developer.android.com/ndk/downloads
export ANDROID_NDK_ROOT=/path/to/android-ndk

# 3. 安装 cargo-ndk（自动处理 NDK 工具链配置）
cargo install cargo-ndk
```

### 7.2 一键编译所有 ABI

仓库自带脚本 [`easytier-android-jni/build.sh`](easytier-android-jni/build.sh)：

```bash
cd easytier-contrib/easytier-android-jni
./build.sh
```

默认只编译 `arm64-v8a`。如果需要全 ABI，编辑脚本：

```bash
ANDROID_TARGETS=("arm64-v8a" "armeabi-v7a" "x86" "x86_64")
```

产物：

```
target/android/
├── arm64-v8a/
│   ├── libeasytier_android_jni.so
│   └── libeasytier_ffi.so
├── armeabi-v7a/
│   ├── libeasytier_android_jni.so
│   └── libeasytier_ffi.so
├── x86/
│   └── ...
└── x86_64/
    └── ...
```

### 7.3 JNI 接口说明

完整 Kotlin 绑定位于 [`easytier-android-jni/kotlin/com/easytier/jni/`](easytier-android-jni/kotlin/com/easytier/jni)：

| 文件 | 用途 |
| --- | --- |
| `EasyTierJNI.kt` | 网络实例管理 + 配置服务器 + 通用 RPC |
| `EasyTierDataPlaneJNI.kt` | 数据面 TCP/UDP API（同步 + 异步） |
| `EasyTierManager.kt` | 高级封装（启动 / 停止 / 状态查询） |
| `EasyTierVpnService.kt` | VpnService 集成示例 |

`EasyTierJNI` 主要方法（节选）：

```kotlin
object EasyTierJNI {
    init { System.loadLibrary("easytier_android_jni") }

    @JvmStatic external fun parseConfig(config: String): Int
    @JvmStatic external fun runNetworkInstance(config: String): Int
    @JvmStatic external fun retainNetworkInstance(instanceNames: Array<String>?): Int
    @JvmStatic external fun collectNetworkInfos(maxLength: Int): String?
    @JvmStatic external fun listInstances(maxLength: Int): String?
    @JvmStatic external fun setTunFd(instanceName: String, fd: Int): Int
    @JvmStatic external fun callJsonRpc(
        serviceName: String, methodName: String,
        domainName: String?, payloadJson: String
    ): String?
    @JvmStatic external fun startConfigServerClient(
        url: String, hostname: String?, machineId: String,
        secureMode: Boolean, callback: ConfigServerEventCallback?
    ): Int
    @JvmStatic external fun stopConfigServerClient(): Int
    @JvmStatic external fun isConfigServerClientConnected(): Boolean
    @JvmStatic external fun getLastError(): String?

    fun stopAllInstances(): Int = retainNetworkInstance(null)
    fun retainSingleInstance(name: String): Int = retainNetworkInstance(arrayOf(name))
}
```

### 7.4 Android 项目集成步骤

#### 7.4.1 复制 .so 到 jniLibs

```
app/src/main/jniLibs/
├── arm64-v8a/
│   ├── libeasytier_android_jni.so
│   └── libeasytier_ffi.so
├── armeabi-v7a/
│   ├── libeasytier_android_jni.so
│   └── libeasytier_ffi.so
└── x86_64/  (可选，模拟器用)
    └── ...
```

#### 7.4.2 复制 Kotlin 绑定

把 `kotlin/com/easytier/jni/` 目录整体复制到 `app/src/main/java/com/easytier/jni/`，或在 `build.gradle` 中配置 sourceSets。

#### 7.4.3 配置 build.gradle

```gradle
android {
    defaultConfig {
        ndk {
            abiFilters 'arm64-v8a', 'armeabi-v7a', 'x86_64'
        }
    }
    // 解决 .so 文件压缩导致加载失败的问题
    packagingOptions {
        jniLibs {
            useLegacyPackaging true
        }
    }
}
```

#### 7.4.4 添加权限

```xml
<!-- AndroidManifest.xml -->
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
<uses-permission android:name="android.permission.CHANGE_NETWORK_STATE" />

<!-- 如果使用 VpnService 方案，还需要 -->
<service
    android:name=".EasyTierVpnService"
    android:permission="android.permission.BIND_VPN_SERVICE"
    android:exported="false">
    <intent-filter>
        <action android:name="android.net.VpnService" />
    </intent-filter>
</service>
```

### 7.5 基本使用（方案 A：数据面 Socket）

```kotlin
import com.easytier.jni.EasyTierJNI
import com.easytier.jni.EasyTierDataPlaneJNI

fun startNode() {
    val config = """
        inst_name = "android_node"
        ipv4 = "10.144.144.5"
        [network_identity]
        network_name = "my_net"
        network_secret = "secret"
        [flags]
        no_tun = true
        [[peer]]
        uri = "tcp://123.123.123.123:11010"
    """.trimIndent()

    if (EasyTierJNI.parseConfig(config) != 0) {
        throw RuntimeException("parse config: ${EasyTierJNI.getLastError()}")
    }
    if (EasyTierJNI.runNetworkInstance(config) != 0) {
        throw RuntimeException("run instance: ${EasyTierJNI.getLastError()}")
    }

    // 通过数据面 TCP 连接到虚拟网络中的另一节点
    val streamHandle = EasyTierDataPlaneJNI.tcpConnect(
        "android_node", "10.144.144.2", 22, 5000
    )
    if (streamHandle == 0L) {
        throw RuntimeException("connect: ${EasyTierJNI.getLastError()}")
    }
    // ... 后续 read / write / close
}
```

### 7.6 VpnService 集成（方案 C：TUN 接管）

参考 [`easytier-android-jni/kotlin/com/easytier/jni/EasyTierVpnService.kt`](easytier-android-jni/kotlin/com/easytier/jni/EasyTierVpnService.kt)：

```kotlin
class EasyTierVpnService : VpnService() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val builder = Builder()
            .setMtu(1500)
            .addAddress("10.144.144.5", 24)
            .addRoute("0.0.0.0", 0)
            .setSession("EasyTier VPN")
        val pfd = builder.establish() ?: return START_NOT_STICKY

        // 把 TUN fd 注入已启动的 EasyTier 实例
        EasyTierJNI.setTunFd("android_node", pfd.fd)
        return START_STICKY
    }
}
```

启动 VpnService 前需要请求用户授权：

```kotlin
val intent = VpnService.prepare(context)
if (intent != null) {
    startActivityForResult(intent, VPN_REQUEST_CODE)
} else {
    startService(Intent(context, EasyTierVpnService::class.java))
}
```

### 7.7 配置服务器客户端模式

适合企业场景：由中心配置服务器统一下发配置，Android 端只作为执行者。

```kotlin
val callback = ConfigServerEventCallback { eventJson ->
    Log.i("EasyTier", "config server event: $eventJson")
}
EasyTierJNI.startConfigServerClient(
    url = "https://config.example.com",
    hostname = null,                  // 使用系统主机名
    machineId = getPersistentMachineId(), // 必须调用方持久化
    secureMode = true,
    callback = callback
)

// 查询连接状态
if (EasyTierJNI.isConfigServerClientConnected()) {
    // ...
}

// 退出时
EasyTierJNI.stopConfigServerClient()
```

> 重要：`start_config_server_client` 与 `data_plane_*` 互斥。如果业务需要数据面 + 远程配置同时使用，目前只能在 Android 端用 `runNetworkInstance` + `setTunFd` 方案，配合外部拉取配置后写本地 TOML。

### 7.8 ABI 与包体优化

- 实际发布时建议只打包 `arm64-v8a` 与 `armeabi-v7a`，可减少 60% 以上 SDK 体积。
- 用 APK Split 或 AAB 上传 Google Play 让系统按设备分发。
- `libeasytier_ffi.so` 与 `libeasytier_android_jni.so` 必须同 ABI 成对存在，否则 `UnsatisfiedLinkError`。

---

## 8. 配置参考（TOML 格式）

EasyTier SDK 使用与 `easytier-core` 二进制相同的 TOML 配置，不是 JSON。完整字段参见 `easytier/src/proto/config.rs`，下面给出最常用的 No-TUN 节点配置：

```toml
inst_name = "my_node"
ipv4 = "10.144.144.1"

[network_identity]
network_name = "my_network"
network_secret = "my_secret"

[flags]
no_tun = true            # ★ SDK 集成必须开启，避免依赖系统 TUN
bind_device = false      # 测试本地环路时可关闭；生产建议 true

[[peer]]
uri = "tcp://123.123.123.123:11010"

# 多个 peer 可叠加
[[peer]]
uri = "udp://peer.example.com:11010"

# 可选：启用内置 SOCKS5（用于方案 B）
[socks5]
enable = true
port = 0                 # 0 = 随机端口，启动后用 collect_network_infos 查询
```

校验流程：

```c
// 1. 先 parse_config 校验语法
if (parse_config(toml) != 0) {
    const char* err = NULL; get_error_msg(&err);
    fprintf(stderr, "config error: %s\n", err);
    free_string(err);
    return -1;
}
// 2. 通过后再 run_network_instance
if (run_network_instance(toml) != 0) { /* ... */ }
```

---

## 9. 最佳实践与注意事项

### 9.1 字符串生命周期

- 调用方传入的 C 字符串只需在调用期间有效（除非显式说明，如异步 `*_start` 的输入 buffer 已被库拷贝）。
- 库返回的字符串（`get_error_msg`、`collect_network_infos` 的 `key/value`、数据面输出 IP）必须用 `free_string` 释放。
- 异步读返回的字节缓冲区必须用 `data_plane_free_bytes` 释放，不能用 `free_string`。

### 9.2 错误处理

- 线程本地存储：失败后必须在 **同一线程** 立即取回错误，否则会被后续调用覆盖。
- 配置服务器回调错误会存在全局缓冲区，主线程也能通过 `get_error_msg` 读到。
- JNI 层会自动把错误转为 `RuntimeException`，调用方用 `try/catch` 处理。

### 9.3 Tokio 运行时

EasyTier 内部使用 Tokio 多线程运行时，由 `easytier-ffi` 在首次调用 `run_network_instance` 时懒加载，进程级别全局共享。注意事项：

- 不要在静态析构器 / `atexit` 中调用 FFI 接口，运行时可能已被释放。
- Android 进程被 `lowmemorykiller` 杀掉时不会走正常析构，业务层要做好状态持久化。
- 多实例共享同一个运行时，调用方不需要也不应该自己 spawn Tokio。

### 9.4 No-TUN 模式 DNS

方案 A（数据面）下，业务通过 IP 直接通信即可。如果需要通过域名访问虚拟网络内的服务：

- 推荐做法：在虚拟子网内部署一个 DNS 服务（如 `10.144.144.53`），业务通过 `data_plane_udp_send_to` 向该地址发 DNS 查询，自行解析。
- 方案 B（SOCKS5）：使用 `socks5h://` 前缀让代理端做 DNS 解析，业务侧无需改动。
- 当前 SDK 不内置 DNS 劫持。

### 9.5 并发与线程安全

- 网络管理 API（`parse_config / run_network_instance / retain_*`）内部加锁，多线程安全。
- 数据面句柄（`tcp_stream / udp_socket`）一旦返回就属于调用方，建议在固定线程上使用。
- JNI 层方法均加了全局锁，**不要从回调里反向调用 JNI 方法**，会死锁。

### 9.6 资源释放顺序

退出 / 卸载实例的推荐顺序：

```c
// 1. 关闭所有数据面句柄
data_plane_tcp_close(stream);
data_plane_tcp_listener_close(listener);
data_plane_udp_close(sock);

// 2. 停止实例
const char* names[] = { "my_node" };
delete_network_instance(names, 1);
// 或停止所有：retain_network_instance(NULL, 0);

// 3. （如果开启了）停止配置服务器客户端
stop_config_server_client();
```

### 9.7 日志

- 桌面端：设置 `RUST_LOG=easytier=info` 环境变量。
- Android：`adb logcat -s EasyTier-JNI rustlog`，已通过 `android_logger` 输出到 logcat。
- 通过 `call_json_rpc("api.logger.LoggerRpcService", "get_logger_config", "{}")` 可动态调整级别。

---

## 10. 故障排查

| 现象 | 可能原因 | 解决方案 |
| --- | --- | --- |
| `UnsatisfiedLinkError` (Android) | `libeasytier_ffi.so` 缺失或 ABI 不匹配 | 把两个 `.so` 都放到 `jniLibs/<abi>/`，确认 `abiFilters` 包含目标 ABI |
| Windows 加载 DLL 失败 | 缺少 MSVC 运行时 | 安装 [VC++ Redistributable](https://aka.ms/vs/17/release/vc_redist.x64.exe)，或静态链接 CRT |
| Linux `GLIBC_x.xx not found` | 目标系统 glibc 版本低于编译机 | 在老发行版上编译（如 CentOS 7），或用 `cross` 工具链 |
| `parse_config` 返回 -1 | TOML 语法错误或字段非法 | 立即调用 `get_error_msg` 查看行号 |
| 实例之间无法互通 | 防火墙、`bind_device` 或网络名/密钥不匹配 | 检查 `network_identity` 是否一致，公网 peer 是否可达 |
| `data_plane_*` 返回 0 | 与 `config_server_client` 互斥，或实例名不存在 | 确认实例已通过 `run_network_instance` 启动，且未启动配置服务器客户端 |
| Android 启动崩溃 | `android_logger` 在低版本初始化失败 | 升级 `android_logger`，或检查 minSdkVersion ≥ 21 |

---

## 11. 实施路线图（建议）

### 阶段一：桌面端 POC（1 周）

1. 在 Windows / Linux 上 `cargo build -p easytier-ffi --features ffi-dataplane`。
2. 用 C 示例 [`example_ffi_call.c`](easytier-ffi/examples/example_ffi_call.c) 跑通 `parse_config → run_network_instance → collect_network_infos`。
3. 用 Python 或 Go 跑通 [`example_data_plane_async.c`](easytier-ffi/examples/example_data_plane_async.c) 等价的异步数据面流程。
4. 验证两个节点能通过虚拟 IP 互相 `data_plane_tcp_connect`。

### 阶段二：Android 集成（1–2 周）

1. `cargo-ndk` 编译 `arm64-v8a` 与 `armeabi-v7a`。
2. 把 `.so` 与 Kotlin 绑定集成到 demo App。
3. 选择方案 A（数据面）或方案 C（VpnService）跑通最小连通性。

### 阶段三：业务封装与发布（2 周）

1. 在 C#/Kotlin/Go 上做一层面向业务的封装（连接管理、重连、统计）。
2. 接入企业配置服务器（`start_config_server_client`）做集中下发。
3. CI 自动化多 ABI 编译，发布到内部 Maven / NuGet 仓库。

---

## 12. 参考资源

- 主项目 README：[`/README.md`](../README.md)
- C ABI 源码：[`easytier-ffi/src/lib.rs`](easytier-ffi/src/lib.rs)
- JNI 源码：[`easytier-android-jni/src/lib.rs`](easytier-android-jni/src/lib.rs)
- C 调用示例：[`easytier-ffi/examples/example_ffi_call.c`](easytier-ffi/examples/example_ffi_call.c)
- C 异步示例：[`easytier-ffi/examples/example_data_plane_async.c`](easytier-ffi/examples/example_data_plane_async.c)
- C# 示例：[`easytier-ffi/examples/csharp.cs`](easytier-ffi/examples/csharp.cs)
- Go 绑定：[`easytier-ffi/examples/go/`](easytier-ffi/examples/go)
- Android Kotlin 绑定：[`easytier-android-jni/kotlin/com/easytier/jni/`](easytier-android-jni/kotlin/com/easytier/jni)
- Android 构建脚本：[`easytier-android-jni/build.sh`](easytier-android-jni/build.sh)

---

文档版本：1.0  
最后更新：2026-07-05  
维护者：EasyTier SDK 团队

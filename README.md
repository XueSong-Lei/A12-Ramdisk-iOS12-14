<h1 align="center">A12-Ramdisk</h1>

<p align="center"><strong>A12 系列 iPhone / iPad SSH Ramdisk 制作与启动工具</strong></p>

<p align="center">面向 x86 macOS · 共享工具资源 · 按机型独立管理构建与运行状态</p>

<p align="center">
  <img alt="Platform: macOS x86_64" src="https://img.shields.io/badge/Platform-macOS%20x86__64-20232A?style=flat-square&amp;logo=apple&amp;logoColor=white" />
  <img alt="Chip: A12 / T8020" src="https://img.shields.io/badge/Chip-A12%20%2F%20T8020-2875B9?style=flat-square" />
  <img alt="iOS: 12–14" src="https://img.shields.io/badge/iOS-12%20%E2%80%93%2014-9064CC?style=flat-square" />
  <img alt="Firmware: Restore IPSW" src="https://img.shields.io/badge/Firmware-Restore%20IPSW-3B8B75?style=flat-square" />
</p>

<p align="center">
  <img src="./effect.png" alt="A12-Ramdisk 设备展示：iPhone 密码界面与蓝色 iPhone XR" width="960" />
</p>

<p align="center"><sub>仅适用于仍运行 iOS 12.0–14.8.1 的、下述支持范围内的设备。</sub></p>

---

## 项目简介

**A12-Ramdisk** 用于在 **x86 macOS** 上，为 A12（T8020）设备制作并启动 SSH Ramdisk。工具采用共享工具资源，并按机型动态建立状态目录，避免在不同设备间混用启动文件。



- **固件来源明确**：仅从用户本次选择的 **Restore IPSW** 提取所需固件组件。
- **机型严格匹配**：启动前检查产品代码、板型代码、CPID / BDID 及全部实际生成的组件。
- **版本流程独立**：iOS 12、13、14 分别使用独立的构建与启动流程。
- **状态独立保存**：制作、导入、启动和挂载结果按所选机型保存，便于定位问题。

## 支持设备

| 设备 | 产品代码 |
| :--- | :--- |
| iPhone XR | — |
| iPhone XS | — |
| iPhone XS Max | `iPhone11,4` / `iPhone11,6` |
| iPad mini 5 | — |
| iPad Air 3 | — |
| iPad 第 8 代 | — |

> **系统范围：**仅涵盖至今仍运行 **iOS 12.0–14.8.1** 的上述 iPhone 与 iPad。请选择与实际设备一致的产品代码、板型代码及固件版本。


## 使用场景
#如果你的A12设备忘记密码，且想保留旧版操作系统，请使用他制作对应版本的启动盘，工具会帮你挂载可读写的Data分区，你需要手动拉取/FairPlay,wireless,activation_records,得到必要的文件后使用"E"清除数据，随后在设备"Hello"时，通过3UTools把文件放在/var/mobile/Media中，回到之前制作的Ramdisk版本，利用mnt2下文件可以移动的特性送回原本的文件夹，重启，设备会以为自己被激活，允许你通过设置向导了
对于只有"Hello"的设备，或许你可以修改MobileGestalt来骗过设备

#如果你使用[新太极激活工具]处理iOS14，设置向导会异常设置导致频繁唤起，这款工具能解决它

#iOS15以上请使用ICH-Ramdisk的宽容改版/分支

## 快速开始

### 1. 启动菜单

在 macOS 终端运行：

```bash
bash 启动菜单.command
```

按提示选择**准确的产品代码和板型代码**。

### 2. 检查并制作 Ramdisk

- 按 **`S`** 查看当前资源与启动文件状态。
- 按 **`1`** 选择 iOS 12、13 或 14 的 **Restore IPSW** 并执行制作。所有固件组件均来自**此次选择的 IPSW**。

### 3. 启动 Ramdisk

使用 **usbliter8** 使设备进入 **pwn DFU**，然后在菜单中按 **`2`** 启动。

### 4. 挂载与 SSH 访问

SSH Ramdisk 启动后，按 **`3`** 执行挂载：

| 卷 | 挂载方式 | 说明 |
| :--- | :--- | :--- |
| **System** | 只读 | 保持系统分区只读 |
| **Data** | 尝试读写 | 工具尝试以读写方式挂载，并通过日志报告结果 |

后续文件操作由用户自行在 SSH 终端执行；**工具不会因挂载成功而自动写入文件**。

如需其他 SSH 客户端连接，可按 **`4`** 开启并保留本机端口转发：

```text
127.0.0.1:2222  →  iPhone:22
```

可使用 FinalShell 连接，账号信息为 `root / alpine`。**只有菜单 `4` 会占用并保留本机 2222 端口**；启动和挂载操作不会占用该端口。

### 菜单速览

| 选项 | 功能 |
| :---: | :--- |
| **`S`** | 查看资源及当前启动文件 |
| **`1`** | 选择 Restore IPSW 并制作 |
| **`2`** | 启动 SSH Ramdisk |
| **`3`** | 尝试挂载 System / Data |
| **`4`** | 开启并保留 `127.0.0.1:2222` SSH 端口转发 |
| **`E`** | 在明确输入 `ERASE` 后设置**下次重启抹除**标志 |

> [!CAUTION]
> **菜单 `E` 涉及数据抹除风险。**只有用户明确输入 `ERASE` 后，工具才写入“下次重启抹除”标志；该操作本身**不会发送重启命令**。请在操作前确认设备及数据状况。

## 设计边界

### 固件与设备校验

- 仅接受 **Restore IPSW**，不使用 OTA、预制固件或其他设备缓存的启动文件。
- 启动前校验启动材料所对应的产品代码、板型代码、**CPID / BDID**，以及全部实际生成的组件。
- iOS 12、13、14 的制作与启动顺序分别保存在独立文件中，由主程序按系统大版本分派。

### 不同 iOS 版本的流程

| 系统版本 | 构建与启动策略 |
| :--- | :--- |
| **iOS 12** | 保留已验证的 **DeviceTree → Ramdisk** 旧顺序。 |
| **iOS 13** | 使用非持久的 `setenvnp`，并执行完整的阶段等待。 (没有对应版本的设备，大概率失败)|
| **iOS 14** | 根据 **iBEC 的实际结构**选择补丁，不按具体机型或构建号分支；固定 iBoot 启动参数路径、固件优先顺序，并逐项确认 iBoot 控制台响应。SSH 出现前完成一次 **xART / Gigalocker / Preboot SEP / Data 解锁流程**；不执行 `saveenv`。 |

iOS 14 的 Data 解锁会在启动前读取**活动 Preboot** 中的 SEP；流程**不比较或拦截**已安装版本与所选构建的差异。

### NVRAM 与状态目录

- **制作、启动、挂载均不写入 NVRAM。**仅菜单 **`E`** 在用户明确输入 `ERASE` 后写入下次重启抹除标志。
- 工具结果统一保存至：

```text
devices/
└── model-state/
    └── <所选机型>/
        └── results/
```

- 该目录保存建立、导入、启动及挂载结果，属于**运行时生成状态**，不包含在发布包中。
- **SSH 已连接不代表 Data 已成功读写挂载**；空的挂载目录同样不能作为成功依据。菜单应以实际成功标记与结果日志作出判定。

## 结果判定与故障排查

| 阶段 | 成功依据 |
| :--- | :--- |
| **System 挂载** | 工具尝试读取并显示挂载后的 `SystemVersion.plist`。 |
| **Data 挂载** | `results` 日志明确确认 Data **以读写方式挂载**；不会自动执行文件写入。 |

如果任何阶段失败，请保留对应机型 `results` 目录中**最新一次运行的文件夹**，以便排查。**不要在失败后反复发送 `bootx`。**

---

<p align="center"><sub>A12-Ramdisk · iOS 12–14 · x86 macOS · GPT 5.6-Terra</sub></p>

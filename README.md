# DHCP Server Finder

一个带图形界面的 DHCP 服务器发现工具，**无需依赖 Npcap/WinPcap** 即可在 Windows 上运行。

## 功能

- 发现局域网内所有 DHCP 服务器
- 显示 DHCP 服务器的 IP 地址和 MAC 地址
- 自动列出系统所有网卡
- 自动获取选中网卡的 MAC 地址
- 图形界面操作简单直观
- **不依赖 Npcap**，单文件可直接运行

## 下载

可直接从 [Releases](../../releases) 下载编译好的单文件 EXE，无需安装 Python 和依赖，直接以管理员身份运行即可。

## 编译

如果你想自己编译：

```bash
# 安装依赖
pip install -r requirements.txt

# 编译为单文件 EXE
pyinstaller --onefile --windowed --name "DHCP-Server-Finder" "dhcp server finder.py" \
  --hidden-import=scapy.layers.dhcp \
  --hidden-import=scapy.layers.inet \
  --hidden-import=scapy.layers.l2
```

编译输出在 `dist/DHCP-Server-Finder.exe`

## 使用方法

1. **必须以管理员身份运行**（绑定端口 68 需要管理员权限）
2. 在下拉框中选择你要探测的网卡
3. 点击"开始 DHCP Discover"
4. 等待 5 秒，会列出所有发现的 DHCP 服务器

## 技术说明

### 如何做到不依赖 Npcap？

传统的实现使用 Scapy 的二层抓包 (`sendp`/`sniff`)，这需要 Npcap 驱动。本项目采用不同方案：

1. 使用 Python 标准库 `socket` 通过 UDP 发送 DHCP Discover 广播包（三层发送）
2. 使用 `socket` 直接接收 DHCP Offer 响应
3. 得到 DHCP 服务器 IP 后，通过 Windows 内置 `arp` 命令查询 MAC 地址
4. Scapy 仅用于内存中的数据包构造和解析，不需要 Npcap

### 依赖

- `scapy` - 数据包构造和解析（仅用API，不需要Npcap）
- `psutil` - 获取网卡信息
- `pyinstaller` - 编译为 EXE

## 注意事项

- **必须以管理员身份运行**，否则无法绑定端口 68
- MAC 地址通过 ARP 获取，对于局域网内 DHCP 服务器结果准确
- 如果显示 MAC 为 `Unknown`，通常是因为 ARP 缓存还没更新，多扫一次一般就能得到

## 许可证

MIT

import threading
import ctypes
import re
import random
import psutil
import tkinter as tk
from tkinter import ttk, messagebox

from scapy.all import (
    Ether, IP, UDP, BOOTP, DHCP,
    sendp, sniff
)

# =========================================================
# 管理员权限检测
# =========================================================
def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


# =========================================================
# MAC 工具函数（唯一可信来源）
# =========================================================
def normalize_mac(mac: str) -> tuple[str, bytes]:
    """
    输入:
      34-5A-60-C7-5C-58
      34:5a:60:c7:5c:58
      345a60c75c58

    输出:
      ("34:5a:60:c7:5c:58", b'\x34\x5a\x60\xc7\x5c\x58')
    """
    if not mac:
        raise ValueError("MAC 地址为空")

    mac = mac.strip().lower()
    hex_str = re.sub(r'[^0-9a-f]', '', mac)

    if len(hex_str) != 12:
        raise ValueError(f"非法 MAC 地址格式: {mac}")

    mac_colon = ":".join(hex_str[i:i+2] for i in range(0, 12, 2))
    mac_bytes = bytes.fromhex(hex_str)

    return mac_colon, mac_bytes


def get_interface_mac(iface: str) -> str | None:
    addrs = psutil.net_if_addrs().get(iface)
    if not addrs:
        return None

    for addr in addrs:
        if addr.family == psutil.AF_LINK and addr.address:
            return addr.address

    return None


# =========================================================
# DHCP Discover（完全修正版）
# =========================================================
def dhcp_discover(
    iface: str,
    mac_input: str,
    on_server_found,
    timeout: int = 5
):
    # 🔑 统一、唯一的 MAC 来源
    mac_colon, mac_bytes = normalize_mac(mac_input)

    xid = random.randint(1, 0xFFFFFFFF)

    discover_pkt = (
        Ether(
            dst="ff:ff:ff:ff:ff:ff",
            src=mac_colon          # ✅ 冒号格式，Scapy 正确解析
        ) /
        IP(src="0.0.0.0", dst="255.255.255.255") /
        UDP(sport=68, dport=67) /
        BOOTP(
            chaddr=mac_bytes,     # ✅ bytes，DHCP Server 识别用
            xid=xid,
            flags=0x8000
        ) /
        DHCP(options=[
            ("message-type", "discover"),
            ("param_req_list", [1, 3, 6, 15, 28, 51, 58, 59]),
            ("hostname", "dhcp-discover-gui"),
            "end"
        ])
    )

    sendp(discover_pkt, iface=iface, verbose=False)

    found = set()

    def handle(pkt):
        if not pkt.haslayer(DHCP) or not pkt.haslayer(BOOTP):
            return

        if pkt[BOOTP].xid != xid:
            return

        for opt in pkt[DHCP].options:
            if opt[0] == "message-type" and opt[1] == 2:  # Offer
                server_ip = pkt[IP].src
                server_mac = pkt[Ether].src

                key = (server_ip, server_mac)
                if key not in found:
                    found.add(key)
                    on_server_found(server_ip, server_mac)

    sniff(
        iface=iface,
        filter="udp and (port 67 or 68)",
        timeout=timeout,
        prn=handle,
        store=False
    )


# =========================================================
# GUI
# =========================================================
class DHCPDiscoverGUI(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("DHCP Server Discover")
        self.geometry("650x400")
        self.resizable(False, False)

        self.admin = is_admin()

        self._build_ui()
        self._load_interfaces()
        self._warn_if_not_admin()

    # ---------------- UI ----------------
    def _build_ui(self):
        status = tk.Frame(self, height=24)
        status.pack(fill=tk.X)

        self.lbl_status = tk.Label(
            status,
            text="管理员权限：已获取" if self.admin else "管理员权限：未获取（抓包必失败）",
            fg="green" if self.admin else "red",
            anchor=tk.W,
            padx=10
        )
        self.lbl_status.pack(fill=tk.X)

        ctrl = ttk.Frame(self, padding=10)
        ctrl.pack(fill=tk.X)

        ttk.Label(ctrl, text="网卡：").grid(row=0, column=0, sticky=tk.W)
        self.cmb_iface = ttk.Combobox(ctrl, state="readonly", width=35)
        self.cmb_iface.grid(row=0, column=1, padx=5)
        self.cmb_iface.bind("<<ComboboxSelected>>", self._update_mac)

        ttk.Label(ctrl, text="本机 MAC：").grid(row=1, column=0, sticky=tk.W)
        self.var_mac = tk.StringVar()
        ttk.Entry(ctrl, textvariable=self.var_mac, state="readonly", width=37)\
            .grid(row=1, column=1, padx=5)

        self.btn_scan = ttk.Button(
            ctrl,
            text="开始 DHCP Discover",
            command=self._start_scan
        )
        self.btn_scan.grid(row=2, column=1, pady=8, sticky=tk.W)

        self.tree = ttk.Treeview(
            self,
            columns=("ip", "mac"),
            show="headings",
            height=11
        )
        self.tree.heading("ip", text="DHCP Server IP")
        self.tree.heading("mac", text="DHCP Server MAC")
        self.tree.column("ip", width=260)
        self.tree.column("mac", width=260)
        self.tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

    # ---------------- 逻辑 ----------------
    def _load_interfaces(self):
        ifaces = list(psutil.net_if_addrs().keys())
        self.cmb_iface["values"] = ifaces

        if ifaces:
            self.cmb_iface.current(0)
            self._update_mac()

    def _update_mac(self, event=None):
        iface = self.cmb_iface.get()
        mac = get_interface_mac(iface)
        self.var_mac.set(mac if mac else "")

    def _warn_if_not_admin(self):
        if not self.admin:
            messagebox.showwarning(
                "权限不足",
                "当前未以管理员权限运行。\n\n"
                "DHCP Discover 抓包在 Windows 下必须管理员权限。"
            )

    def _add_server_safe(self, ip, mac):
        self.after(0, lambda: self.tree.insert("", tk.END, values=(ip, mac)))

    def _start_scan(self):
        if not self.admin:
            messagebox.showerror("权限不足", "请以管理员身份运行程序")
            return

        iface = self.cmb_iface.get()
        mac = self.var_mac.get()

        try:
            normalize_mac(mac)
        except Exception as e:
            messagebox.showerror("MAC 错误", str(e))
            return

        self.tree.delete(*self.tree.get_children())
        self.btn_scan.config(state=tk.DISABLED)

        def worker():
            try:
                dhcp_discover(iface, mac, self._add_server_safe)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("运行错误", str(e)))
            finally:
                self.after(0, lambda: self.btn_scan.config(state=tk.NORMAL))

        threading.Thread(target=worker, daemon=True).start()


# =========================================================
# 启动
# =========================================================
if __name__ == "__main__":
    app = DHCPDiscoverGUI()
    app.mainloop()

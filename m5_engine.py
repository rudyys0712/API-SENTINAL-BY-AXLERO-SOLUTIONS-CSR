import time
import re
import subprocess
from collections import defaultdict, deque
import requests

class BehavioralSecurityEngine:
    def __init__(self, ebpf_daemon_url="http://127.0.0.1:9000/block", use_cli_ebpf=False):
        self.ebpf_daemon_url = ebpf_daemon_url
        self.use_cli_ebpf = use_cli_ebpf
        
        # 1. BOLA Ownership Database: { "object_id": "owner_user_id" }
        self.object_owners = {
            "inv_101": "user_101",
            "inv_102": "user_102",
            "inv_103": "user_103",
            "order_501": "user_101"
        }
        
        # 2. BFLA Role Database: { "user_id": "role" }
        self.user_roles = {
            "user_101": "customer",
            "user_102": "customer",
            "admin_01": "admin"
        }
        
        # 3. Rate Limiting State: { "src_ip": deque([timestamps]) }
        self.request_logs = defaultdict(deque)
        self.RATE_LIMIT_MAX_REQS = 5
        self.RATE_LIMIT_WINDOW = 5.0
        
        # 4. Active Kernel Blocklist Tracker
        self.blocked_ips = set()

    def extract_object_id(self, endpoint: str):
        match = re.search(r'/(inv_\d+|order_\d+|user_\d+|\d+)$', endpoint)
        return match.group(1) if match else None

    def check_bola(self, user_id: str, endpoint: str) -> bool:
        obj_id = self.extract_object_id(endpoint)
        if not obj_id or not user_id:
            return False
        if obj_id not in self.object_owners:
            self.object_owners[obj_id] = user_id
            return False
        return self.object_owners[obj_id] != user_id

    def check_bfla(self, user_id: str, method: str, endpoint: str) -> bool:
        role = self.user_roles.get(user_id, "customer")
        if "/admin" in endpoint or "/debug" in endpoint or method == "DELETE":
            if role != "admin":
                return True
        return False

    def check_rate_limit(self, src_ip: str) -> bool:
        now = time.time()
        timestamps = self.request_logs[src_ip]
        timestamps.append(now)
        while timestamps and now - timestamps[0] > self.RATE_LIMIT_WINDOW:
            timestamps.popleft()
        return len(timestamps) > self.RATE_LIMIT_MAX_REQS

    def trigger_ebpf_block(self, src_ip: str, reason: str) -> str:
        if src_ip in self.blocked_ips:
            return "DROPPED_BY_EBPF_KERNEL"
        self.blocked_ips.add(src_ip)
        if self.use_cli_ebpf:
            try:
                subprocess.run(["echo", f"[eBPF-MAP-UPDATE] Blocking IP {src_ip} for {reason}"], check=False)
            except Exception:
                pass
        else:
            try:
                requests.post(self.ebpf_daemon_url, json={"ip": src_ip, "reason": reason}, timeout=0.1)
            except Exception:
                pass
        return "DROPPED_BY_EBPF_KERNEL"

    def analyze_request(self, packet_data: dict, inventory_status: str = "VERIFIED") -> dict:
        src_ip = packet_data.get("src_ip", "0.0.0.0")
        user_id = packet_data.get("user_id", "anonymous")
        method = packet_data.get("method", "GET")
        endpoint = packet_data.get("endpoint", "/")

        bola_flag = self.check_bola(user_id, endpoint)
        bfla_flag = self.check_bfla(user_id, method, endpoint)
        rate_flag = self.check_rate_limit(src_ip)

        owasp_category = "NONE (Normal Behavior)"
        severity = "LOW"
        enforcement = "ALLOWED"

        if bola_flag:
            owasp_category = "API1:2025/2026 - Broken Object Level Authorization (BOLA)"
            severity = "CRITICAL"
            enforcement = self.trigger_ebpf_block(src_ip, "BOLA_ATTACK")
        elif bfla_flag:
            owasp_category = "API5:2025/2026 - Broken Function Level Authorization (BFLA)"
            severity = "CRITICAL"
            enforcement = self.trigger_ebpf_block(src_ip, "BFLA_ATTACK")
        elif rate_flag:
            owasp_category = "API4:2025/2026 - Unrestricted Resource Consumption"
            severity = "HIGH"
            enforcement = self.trigger_ebpf_block(src_ip, "RATE_LIMIT_EXCEEDED")
        elif inventory_status in ["SHADOW_API", "ZOMBIE_API"]:
            owasp_category = "API9:2025/2026 - Improper Inventory Management"
            severity = "HIGH" if inventory_status == "SHADOW_API" else "MEDIUM"
            enforcement = "MONITORED_ALERT"

        return {
            "inventory_status": inventory_status,
            "bola_detected": bola_flag,
            "bfla_detected": bfla_flag,
            "rate_limit_exceeded": rate_flag,
            "owasp_category": owasp_category,
            "severity": severity,
            "enforcement_action": enforcement
        }
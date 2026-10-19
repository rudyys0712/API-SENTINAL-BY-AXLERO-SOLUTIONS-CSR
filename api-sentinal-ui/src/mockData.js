export const mockEvents = [
  {
    id: "evt-1",
    timestamp: "12:30:45",
    src_ip: "192.168.1.105",
    user_id: "user_101",
    method: "GET",
    endpoint: "/api/v1/products",
    status_code: 200,
    ebpf_latency_ms: 1.2,
    payload_masked: '{"category": "electronics"}',
    security_analysis: {
      inventory_status: "VERIFIED",
      bola_detected: false,
      owasp_category: "None",
      severity: "LOW",
      enforcement_action: "ALLOWED"
    }
  },
  {
    id: "evt-2",
    timestamp: "12:30:48",
    src_ip: "10.0.0.42",
    user_id: "user_888",
    method: "GET",
    endpoint: "/api/v1/admin/debug-dump",
    status_code: 200,
    ebpf_latency_ms: 1.8,
    payload_masked: '{"token": "Bearer *********"}',
    security_analysis: {
      inventory_status: "SHADOW_API",
      bola_detected: false,
      owasp_category: "API9: Improper Inventory Management",
      severity: "HIGH",
      enforcement_action: "FLAGGED"
    }
  },
  {
    id: "evt-3",
    timestamp: "12:30:52",
    src_ip: "185.220.101.5",
    user_id: "attacker_x",
    method: "GET",
    endpoint: "/api/v1/billing/inv_999",
    status_code: 403,
    ebpf_latency_ms: 0.9,
    payload_masked: '{"card": "****-****-****-4242"}',
    security_analysis: {
      inventory_status: "VERIFIED",
      bola_detected: true,
      owasp_category: "API1: Broken Object Level Authorization",
      severity: "CRITICAL",
      enforcement_action: "DROPPED_BY_EBPF_KERNEL"
    }
  }
];

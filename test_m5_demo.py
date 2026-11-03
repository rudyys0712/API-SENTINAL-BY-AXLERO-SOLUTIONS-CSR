import json
from m5_engine import BehavioralSecurityEngine

engine = BehavioralSecurityEngine()

test_scenarios = [
    {
        "title": "TEST 1: Normal Valid Request (User_101 accessing own invoice inv_101)",
        "packet": {"src_ip": "192.168.1.10", "user_id": "user_101", "method": "GET", "endpoint": "/api/v1/billing/inv_101"},
        "inventory": "VERIFIED"
    },
    {
        "title": "TEST 2: BOLA Attack! (User_101 trying to steal User_102's invoice inv_102)",
        "packet": {"src_ip": "192.168.1.55", "user_id": "user_101", "method": "GET", "endpoint": "/api/v1/billing/inv_102"},
        "inventory": "VERIFIED"
    },
    {
        "title": "TEST 3: BFLA + Shadow API Attack! (Normal user hitting undocumented Admin route)",
        "packet": {"src_ip": "192.168.1.77", "user_id": "user_102", "method": "GET", "endpoint": "/api/v1/admin/debug-dump"},
        "inventory": "SHADOW_API"
    }
]

print("=" * 65)
print("🛡️  API-SENTINEL: M5 BEHAVIORAL SECURITY ENGINE TEST SUITE")
print("=" * 65)

for case in test_scenarios:
    print(f"\n▶ {case['title']}")
    result = engine.analyze_request(case["packet"], inventory_status=case["inventory"])
    print(json.dumps(result, indent=2))

print("\n▶ TEST 4: Rate Limiting / Bot Flood Attack (6 rapid requests from 192.168.1.99)")
for i in range(6):
    flood_pkt = {"src_ip": "192.168.1.99", "user_id": "user_103", "method": "GET", "endpoint": "/api/v1/products"}
    res = engine.analyze_request(flood_pkt, inventory_status="VERIFIED")
    if i == 5:
        print("Result on 6th rapid request:")
        print(json.dumps(res, indent=2))
print('\n>>> TEST 5: Valid Admin Endpoint Access (admin_01)')
admin_pkt = {'src_ip': '192.168.1.200', 'user_id': 'admin_01', 'endpoint': '/api/v1/admin/users', 'method': 'GET'}
print(json.dumps(engine.analyze_request(admin_pkt, inventory_status='VERIFIED'), indent=2))

print('\n>>> TEST 6: Unauthorized Order Access Attempt (BOLA on order_501)')
order_pkt = {'src_ip': '192.168.1.88', 'user_id': 'user_102', 'endpoint': '/api/v1/orders/order_501', 'method': 'GET'}
print(json.dumps(engine.analyze_request(order_pkt, inventory_status='VERIFIED'), indent=2))

import datetime

def log_security_event(event_type: str, src_ip: str, user_id: str, details: str):
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = f'[{timestamp}] [M5-ALERT] [{event_type}] IP={src_ip} User={user_id} | {details}'
    return log_entry

import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "backend"))

from app.services.database_service import get_connection

event_ids = (38, 39)

queries = [
    ("security_events",
     "SELECT * FROM security_events WHERE id IN (%s, %s) ORDER BY id"),
    ("threat_predictions",
     "SELECT * FROM threat_predictions WHERE event_id IN (%s, %s) ORDER BY event_id"),
    ("defence_decisions",
     "SELECT * FROM defence_decisions WHERE event_id IN (%s, %s) ORDER BY event_id"),
    ("defence_outcomes",
     "SELECT * FROM defence_outcomes WHERE event_id IN (%s, %s) ORDER BY event_id"),
]

try:
    with get_connection() as conn:
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            print("PostgreSQL connection: SUCCESS")

            for table, query in queries:
                rows = conn.execute(query, event_ids).fetchall()
                print(f"\n--- {table}: {len(rows)} record(s) ---")
                print(json.dumps(
                    [dict(row) for row in rows],
                    indent=2,
                    default=str
                ))

except Exception as exc:
    print("Verification failed:", type(exc).__name__)
    print(str(exc))

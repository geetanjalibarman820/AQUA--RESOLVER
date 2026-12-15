"""Database initialization, connection helpers, and demo seeding for AquaResolver."""

from datetime import datetime, timedelta, timezone
import os
import sqlite3
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

ROLE_LABELS = {
    "student": "Student",
    "admin": "Admin",
    "maintenance_staff": "Maintenance Staff",
}

PROBLEM_TYPES = (
    "Leakage",
    "No Water Supply",
    "Dirty Water",
    "Low Pressure",
    "Other",
)

URGENCY_LEVELS = ("Low", "Medium", "High", "Critical")

URGENCY_ORDER = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}

STATUS_FLOW = ("Submitted", "Assigned", "In Progress", "Resolved")


def get_db_path():
    """Return the configured SQLite database file path."""
    return os.environ.get("DB_PATH") or os.path.join(BASE_DIR, "aquaresolver.db")


def utc_now():
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def format_ts(dt):
    """Format a datetime as YYYY-MM-DD HH:MM:SS UTC string."""
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def now_str():
    """Return the current UTC timestamp formatted for SQLite storage."""
    return format_ts(utc_now())


def parse_ts(ts_str):
    """Parse a SQLite UTC timestamp string into an aware UTC datetime."""
    if not ts_str:
        return None
    return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def hash_password(raw_password):
    """Hash a password using PBKDF2-SHA256 for broad Linux/Render compatibility and low memory."""
    return generate_password_hash(raw_password, method="pbkdf2:sha256")


def get_db():
    """Open a SQLite connection configured with row factory and foreign keys."""
    db_path = get_db_path()
    db_dir = os.path.dirname(os.path.abspath(db_path))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    """Create tables if missing and seed initial demo data on first run."""
    conn = get_db()
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('student', 'admin', 'maintenance_staff')),
                hostel_or_unit TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                block TEXT NOT NULL,
                floor TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                UNIQUE(name, block, floor)
            );

            CREATE TABLE IF NOT EXISTS complaints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                complaint_code TEXT NOT NULL UNIQUE,
                student_id INTEGER NOT NULL,
                assigned_staff_id INTEGER,
                location_id INTEGER NOT NULL,
                problem_type TEXT NOT NULL CHECK(problem_type IN ('Leakage', 'No Water Supply', 'Dirty Water', 'Low Pressure', 'Other')),
                urgency TEXT NOT NULL CHECK(urgency IN ('Low', 'Medium', 'High', 'Critical')),
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Submitted' CHECK(status IN ('Submitted', 'Assigned', 'In Progress', 'Resolved')),
                resolution_remarks TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                assigned_at TEXT DEFAULT '',
                resolved_at TEXT DEFAULT '',
                FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (assigned_staff_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (location_id) REFERENCES locations(id) ON DELETE RESTRICT
            );

            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                complaint_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                note TEXT NOT NULL,
                changed_by_id INTEGER,
                changed_by_name TEXT NOT NULL,
                changed_by_role TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
                FOREIGN KEY (changed_by_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS followups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                complaint_id INTEGER NOT NULL,
                student_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                staff_response TEXT DEFAULT '',
                responded_by_id INTEGER,
                created_at TEXT NOT NULL,
                responded_at TEXT DEFAULT '',
                FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
                FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (responded_by_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                complaint_id INTEGER NOT NULL UNIQUE,
                student_id INTEGER NOT NULL,
                rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
                comment TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
                FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                complaint_id INTEGER,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE
            );
            """
        )

        conn.execute("BEGIN IMMEDIATE")
        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing_users == 0:
            _seed_demo_data(conn)

        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
    finally:
        conn.close()


def _seed_demo_data(conn):
    """Populate initial demo users, locations, complaints, history, follow-ups, feedback, and alerts."""
    now = utc_now()
    t_72h = format_ts(now - timedelta(hours=72))
    t_60h = format_ts(now - timedelta(hours=60))
    t_55h = format_ts(now - timedelta(hours=55))
    t_52h = format_ts(now - timedelta(hours=52))
    t_45h = format_ts(now - timedelta(hours=45))
    t_40h = format_ts(now - timedelta(hours=40))
    t_30h = format_ts(now - timedelta(hours=30))
    t_20h = format_ts(now - timedelta(hours=20))
    t_12h = format_ts(now - timedelta(hours=12))
    t_10h = format_ts(now - timedelta(hours=10))
    t_8h = format_ts(now - timedelta(hours=8))
    t_3h = format_ts(now - timedelta(hours=3))

    users_seed = [
        ("Dr. Ananya Verma", "admin@aquaresolver.edu", "admin123", "admin", "Campus Administration", "9800000001"),
        ("Ramesh Kumar", "ramesh@aquaresolver.edu", "maintenance123", "maintenance_staff", "Plumbing & Pipelines", "9800000101"),
        ("Sunita Meena", "sunita@aquaresolver.edu", "maintenance123", "maintenance_staff", "Water Filtration & Pumps", "9800000102"),
        ("Imran Khan", "imran@aquaresolver.edu", "maintenance123", "maintenance_staff", "Hostel Supply Lines", "9800000103"),
        ("Aarav Sharma", "aarav@aquaresolver.edu", "student123", "student", "Kaveri Hostel - Room 204", "9800000201"),
        ("Priya Nair", "priya@aquaresolver.edu", "student123", "student", "Narmada Hostel - Room 112", "9800000202"),
    ]

    user_ids = {}
    for name, email, raw_pw, role, unit, phone in users_seed:
        cur = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, hostel_or_unit, phone, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (name, email, hash_password(raw_pw), role, unit, phone, t_72h),
        )
        user_ids[email] = cur.lastrowid

    locations_seed = [
        ("Kaveri Hostel Washroom Wing", "Block A", "2nd Floor"),
        ("Narmada Girls Hostel", "Block B", "1st Floor"),
        ("Main Academic Building", "East Wing", "Ground Floor"),
        ("Central Library Drinking Point", "Library Block", "3rd Floor"),
        ("Campus Dining Hall & Kitchen", "Mess Complex", "Ground Floor"),
    ]

    loc_ids = []
    for name, block, floor in locations_seed:
        cur = conn.execute(
            """
            INSERT INTO locations (name, block, floor, is_active, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (name, block, floor, t_72h),
        )
        loc_ids.append(cur.lastrowid)

    admin_id = user_ids["admin@aquaresolver.edu"]
    ramesh_id = user_ids["ramesh@aquaresolver.edu"]
    sunita_id = user_ids["sunita@aquaresolver.edu"]
    imran_id = user_ids["imran@aquaresolver.edu"]
    aarav_id = user_ids["aarav@aquaresolver.edu"]
    priya_id = user_ids["priya@aquaresolver.edu"]

    complaints_seed = [
        {
            "code": "AR1001",
            "student_id": aarav_id,
            "staff_id": None,
            "location_id": loc_ids[0],
            "problem_type": "Leakage",
            "urgency": "High",
            "description": "Continuous pipe joint leakage behind the third sink in the 2nd floor washroom, flooding the corridor.",
            "status": "Submitted",
            "remarks": "",
            "created_at": t_3h,
            "updated_at": t_3h,
            "assigned_at": "",
            "resolved_at": "",
        },
        {
            "code": "AR1002",
            "student_id": priya_id,
            "staff_id": ramesh_id,
            "location_id": loc_ids[1],
            "problem_type": "No Water Supply",
            "urgency": "Critical",
            "description": "Complete water outage in Block B 1st floor since early morning; overhead tank valve appears shut or jammed.",
            "status": "Assigned",
            "remarks": "",
            "created_at": t_60h,
            "updated_at": t_55h,
            "assigned_at": t_55h,
            "resolved_at": "",
        },
        {
            "code": "AR1003",
            "student_id": aarav_id,
            "staff_id": sunita_id,
            "location_id": loc_ids[3],
            "problem_type": "Dirty Water",
            "urgency": "High",
            "description": "Drinking water cooler near the reading room is dispensing muddy, brownish water with sediment.",
            "status": "In Progress",
            "remarks": "Flushed primary sediment filter; ordering replacement RO cartridge and checking inlet line.",
            "created_at": t_52h,
            "updated_at": t_20h,
            "assigned_at": t_45h,
            "resolved_at": "",
        },
        {
            "code": "AR1004",
            "student_id": priya_id,
            "staff_id": imran_id,
            "location_id": loc_ids[4],
            "problem_type": "Low Pressure",
            "urgency": "Medium",
            "description": "Very weak water pressure at the handwashing taps outside the mess dining hall during lunch hours.",
            "status": "Assigned",
            "remarks": "",
            "created_at": t_10h,
            "updated_at": t_8h,
            "assigned_at": t_8h,
            "resolved_at": "",
        },
        {
            "code": "AR1005",
            "student_id": aarav_id,
            "staff_id": ramesh_id,
            "location_id": loc_ids[2],
            "problem_type": "Leakage",
            "urgency": "Medium",
            "description": "Main restroom inlet valve dripping continuously onto the floor near the East Wing staircase.",
            "status": "Resolved",
            "remarks": "Replaced worn rubber washer and tightened brass coupling; pressure tested with zero leaks.",
            "created_at": t_72h,
            "updated_at": t_40h,
            "assigned_at": t_60h,
            "resolved_at": t_40h,
        },
        {
            "code": "AR1006",
            "student_id": priya_id,
            "staff_id": sunita_id,
            "location_id": loc_ids[2],
            "problem_type": "Other",
            "urgency": "Low",
            "description": "Push-button tap on the ground floor water cooler stays stuck open unless pulled back manually.",
            "status": "Resolved",
            "remarks": "Installed a new spring-loaded push tap assembly and sanitized the spout.",
            "created_at": t_30h,
            "updated_at": t_12h,
            "assigned_at": t_20h,
            "resolved_at": t_12h,
        },
    ]

    comp_ids = {}
    for c in complaints_seed:
        cur = conn.execute(
            """
            INSERT INTO complaints (
                complaint_code, student_id, assigned_staff_id, location_id,
                problem_type, urgency, description, status, resolution_remarks,
                created_at, updated_at, assigned_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                c["code"],
                c["student_id"],
                c["staff_id"],
                c["location_id"],
                c["problem_type"],
                c["urgency"],
                c["description"],
                c["status"],
                c["remarks"],
                c["created_at"],
                c["updated_at"],
                c["assigned_at"],
                c["resolved_at"],
            ),
        )
        comp_ids[c["code"]] = cur.lastrowid

    history_seed = [
        (comp_ids["AR1001"], "Submitted", "Complaint submitted by Student.", aarav_id, "Aarav Sharma", "Student", t_3h),
        (comp_ids["AR1002"], "Submitted", "Complaint submitted by Student.", priya_id, "Priya Nair", "Student", t_60h),
        (comp_ids["AR1002"], "Assigned", "Assigned to Maintenance Staff: Ramesh Kumar.", admin_id, "Dr. Ananya Verma", "Admin", t_55h),
        (comp_ids["AR1003"], "Submitted", "Complaint submitted by Student.", aarav_id, "Aarav Sharma", "Student", t_52h),
        (comp_ids["AR1003"], "Assigned", "Assigned to Maintenance Staff: Sunita Meena.", admin_id, "Dr. Ananya Verma", "Admin", t_45h),
        (comp_ids["AR1003"], "In Progress", "Started inspection of the Library Block cooler filtration unit.", sunita_id, "Sunita Meena", "Maintenance Staff", t_20h),
        (comp_ids["AR1004"], "Submitted", "Complaint submitted by Student.", priya_id, "Priya Nair", "Student", t_10h),
        (comp_ids["AR1004"], "Assigned", "Assigned to Maintenance Staff: Imran Khan.", admin_id, "Dr. Ananya Verma", "Admin", t_8h),
        (comp_ids["AR1005"], "Submitted", "Complaint submitted by Student.", aarav_id, "Aarav Sharma", "Student", t_72h),
        (comp_ids["AR1005"], "Assigned", "Assigned to Maintenance Staff: Ramesh Kumar.", admin_id, "Dr. Ananya Verma", "Admin", t_60h),
        (comp_ids["AR1005"], "In Progress", "Checked East Wing valve assembly and isolated supply.", ramesh_id, "Ramesh Kumar", "Maintenance Staff", t_52h),
        (comp_ids["AR1005"], "Resolved", "Replaced worn rubber washer and tightened brass coupling; pressure tested with zero leaks.", ramesh_id, "Ramesh Kumar", "Maintenance Staff", t_40h),
        (comp_ids["AR1006"], "Submitted", "Complaint submitted by Student.", priya_id, "Priya Nair", "Student", t_30h),
        (comp_ids["AR1006"], "Assigned", "Assigned to Maintenance Staff: Sunita Meena.", admin_id, "Dr. Ananya Verma", "Admin", t_20h),
        (comp_ids["AR1006"], "In Progress", "Removed jammed tap mechanism for replacement.", sunita_id, "Sunita Meena", "Maintenance Staff", t_12h),
        (comp_ids["AR1006"], "Resolved", "Installed a new spring-loaded push tap assembly and sanitized the spout.", sunita_id, "Sunita Meena", "Maintenance Staff", t_12h),
    ]
    conn.executemany(
        """
        INSERT INTO history (complaint_id, status, note, changed_by_id, changed_by_name, changed_by_role, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        history_seed,
    )

    conn.execute(
        """
        INSERT INTO followups (complaint_id, student_id, message, staff_response, responded_by_id, created_at, responded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            comp_ids["AR1002"],
            priya_id,
            "Any update? Students on the 1st floor still have no water for morning use.",
            "",
            None,
            t_40h,
            "",
        ),
    )

    conn.execute(
        """
        INSERT INTO followups (complaint_id, student_id, message, staff_response, responded_by_id, created_at, responded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            comp_ids["AR1003"],
            aarav_id,
            "Water still looked slightly cloudy this afternoon after the first flush.",
            "We are replacing the internal RO membrane this evening and will test TDS before closing.",
            sunita_id,
            t_20h,
            t_12h,
        ),
    )

    conn.execute(
        """
        INSERT INTO feedback (complaint_id, student_id, rating, comment, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            comp_ids["AR1005"],
            aarav_id,
            5,
            "Quick repair and clean workspace left behind. No more dripping!",
            t_30h,
        ),
    )

    notifications_seed = [
        (aarav_id, comp_ids["AR1003"], "Complaint AR1003 is now In Progress (Maintenance Staff: Sunita Meena).", 0, t_20h),
        (aarav_id, comp_ids["AR1003"], "Maintenance Staff Sunita Meena replied to your follow-up on AR1003.", 0, t_12h),
        (aarav_id, comp_ids["AR1005"], "Complaint AR1005 has been marked Resolved. Please share your feedback.", 1, t_40h),
        (priya_id, comp_ids["AR1002"], "Complaint AR1002 was assigned to Maintenance Staff Ramesh Kumar.", 0, t_55h),
        (priya_id, comp_ids["AR1006"], "Complaint AR1006 has been marked Resolved. Please rate the resolution.", 0, t_12h),
        (ramesh_id, comp_ids["AR1002"], "New assignment: AR1002 (Critical - No Water Supply) at Narmada Girls Hostel.", 0, t_55h),
        (sunita_id, comp_ids["AR1003"], "Student follow-up received on AR1003.", 1, t_20h),
        (imran_id, comp_ids["AR1004"], "New assignment: AR1004 (Medium - Low Pressure) at Campus Dining Hall & Kitchen.", 0, t_8h),
    ]
    conn.executemany(
        """
        INSERT INTO notifications (user_id, complaint_id, message, is_read, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        notifications_seed,
    )

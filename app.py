"""AquaResolver Flask Application — Campus & Hostel Water Complaint Management System."""

from functools import wraps
import hmac
import os
import re
import secrets
import sqlite3

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from db import (
    PROBLEM_TYPES,
    ROLE_LABELS,
    STATUS_FLOW,
    URGENCY_LEVELS,
    URGENCY_ORDER,
    get_db,
    hash_password,
    init_db,
    now_str,
    parse_ts,
    utc_now,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Ensure database tables and demo seed records exist on startup (including Gunicorn).
init_db()


def get_csrf_token():
    """Return the session's CSRF token, creating one if needed."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def dashboard_endpoint_for_role(role):
    """Map a database role value to its dashboard route endpoint."""
    mapping = {
        "student": "student_dashboard",
        "admin": "admin_dashboard",
        "maintenance_staff": "maintenance_dashboard",
    }
    return mapping.get(role, "login")


def get_current_user():
    """Load the currently signed-in active user from SQLite, cached on flask.g."""
    if hasattr(g, "current_user"):
        return g.current_user
    user_id = session.get("user_id")
    if not user_id:
        g.current_user = None
        return None
    conn = get_db()
    try:
        row = conn.execute(
            """
            SELECT id, name, email, role, hostel_or_unit, phone, is_active, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    finally:
        conn.close()
    if not row or row["is_active"] != 1:
        g.current_user = None
        return None
    g.current_user = dict(row)
    return g.current_user


@app.before_request
def security_checks():
    """Enforce CSRF validation on every POST/mutating request and verify active session user."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        session_token = session.get("_csrf_token")
        submitted_token = (
            request.form.get("csrf_token")
            or request.headers.get("X-CSRFToken")
            or ""
        )
        if (
            not session_token
            or not submitted_token
            or not hmac.compare_digest(str(session_token), str(submitted_token))
        ):
            abort(403, description="Invalid or missing CSRF token. Please refresh the page and try again.")

    if session.get("user_id") and not get_current_user():
        session.clear()
        flash("Your account is inactive or no longer available. Please sign in again.", "warning")
        return redirect(url_for("login"))


@app.context_processor
def inject_template_globals():
    """Expose user info, role labels, CSRF token, and unread notifications to all templates."""
    user = get_current_user()
    unread_count = 0
    recent_notifications = []
    if user:
        conn = get_db()
        try:
            unread_count = conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0",
                (user["id"],),
            ).fetchone()[0]
            rows = conn.execute(
                """
                SELECT n.id, n.complaint_id, n.message, n.is_read, n.created_at,
                       c.complaint_code
                FROM notifications n
                LEFT JOIN complaints c ON c.id = n.complaint_id
                WHERE n.user_id = ?
                ORDER BY n.created_at DESC, n.id DESC
                LIMIT 8
                """,
                (user["id"],),
            ).fetchall()
            recent_notifications = [dict(r) for r in rows]
        finally:
            conn.close()

    return {
        "csrf_token": get_csrf_token(),
        "current_user": user,
        "role_labels": ROLE_LABELS,
        "current_role_label": ROLE_LABELS.get(user["role"], "") if user else "",
        "unread_notifications_count": unread_count,
        "recent_notifications": recent_notifications,
        "status_flow": STATUS_FLOW,
        "problem_types": PROBLEM_TYPES,
        "urgency_levels": URGENCY_LEVELS,
    }


def login_required(fn):
    """Require an authenticated user for a route."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_current_user():
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def role_required(*allowed_roles):
    """Restrict a route to specific user roles."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if user["role"] not in allowed_roles:
                abort(
                    403,
                    description=(
                        f"Access denied. This page is restricted to "
                        f"{', '.join(ROLE_LABELS[r] for r in allowed_roles)}."
                    ),
                )
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def format_duration(hours):
    """Format elapsed hours into a concise human-readable duration."""
    total_minutes = max(0, int(hours * 60))
    days, rem_min = divmod(total_minutes, 1440)
    hrs, mins = divmod(rem_min, 60)
    if days > 0:
        return f"{days}d {hrs}h"
    if hrs > 0:
        return f"{hrs}h {mins}m"
    if mins > 0:
        return f"{mins}m"
    return "Just now"


def enrich_complaint(row):
    """Convert a SQLite complaint row into a template-friendly dict with age, overdue, and pipe progress."""
    item = dict(row)
    created_dt = parse_ts(item.get("created_at"))
    resolved_dt = parse_ts(item.get("resolved_at")) if item.get("resolved_at") else None
    end_dt = resolved_dt if item["status"] == "Resolved" and resolved_dt else utc_now()
    hours_open = max(0.0, (end_dt - created_dt).total_seconds() / 3600.0) if created_dt else 0.0

    item["hours_open"] = round(hours_open, 1)
    item["age_display"] = format_duration(hours_open)
    item["is_overdue"] = item["status"] != "Resolved" and hours_open > 48.0

    step_map = {
        "Submitted": 1,
        "Assigned": 2,
        "In Progress": 3,
        "Resolved": 4,
    }
    fill_map = {
        "Submitted": 14,
        "Assigned": 44,
        "In Progress": 74,
        "Resolved": 100,
    }
    item["status_step"] = step_map.get(item["status"], 1)
    item["pipe_fill_percent"] = fill_map.get(item["status"], 14)
    return item


def create_notification(conn, user_id, complaint_id, message):
    """Persist an alert notification for a user."""
    conn.execute(
        """
        INSERT INTO notifications (user_id, complaint_id, message, is_read, created_at)
        VALUES (?, ?, ?, 0, ?)
        """,
        (user_id, complaint_id, message, now_str()),
    )


def add_history(conn, complaint_id, status, note, user):
    """Record a status/activity entry in the complaint history timeline."""
    conn.execute(
        """
        INSERT INTO history (complaint_id, status, note, changed_by_id, changed_by_name, changed_by_role, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            complaint_id,
            status,
            note,
            user["id"],
            user["name"],
            ROLE_LABELS.get(user["role"], user["role"]),
            now_str(),
        ),
    )


def fetch_complaint_by_identifier(conn, identifier):
    """Fetch a single joined complaint by complaint_code (e.g. AR1001) or numeric ID."""
    base_query = """
        SELECT c.*,
               l.name AS location_name,
               l.block AS location_block,
               l.floor AS location_floor,
               s.name AS student_name,
               s.email AS student_email,
               s.hostel_or_unit AS student_unit,
               m.name AS assigned_staff_name,
               m.email AS assigned_staff_email,
               m.hostel_or_unit AS assigned_staff_unit,
               f.rating AS feedback_rating,
               f.comment AS feedback_comment,
               f.created_at AS feedback_created_at
        FROM complaints c
        JOIN locations l ON l.id = c.location_id
        JOIN users s ON s.id = c.student_id
        LEFT JOIN users m ON m.id = c.assigned_staff_id
        LEFT JOIN feedback f ON f.complaint_id = c.id
    """
    ident = str(identifier).strip()
    if ident.isdigit():
        row = conn.execute(base_query + " WHERE c.id = ?", (int(ident),)).fetchone()
    else:
        row = conn.execute(base_query + " WHERE UPPER(c.complaint_code) = UPPER(?)", (ident,)).fetchone()
    return enrich_complaint(row) if row else None


def safe_redirect_back(default_endpoint):
    """Redirect back to a safe local path or the provided fallback endpoint."""
    next_url = request.form.get("next") or request.referrer
    if next_url and next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    if next_url and request.host_url and next_url.startswith(request.host_url):
        return redirect(next_url)
    return redirect(url_for(default_endpoint))


# ============================================================
# Error Handlers
# ============================================================

@app.errorhandler(403)
def forbidden(error):
    """Render clean 403 error page."""
    return render_template(
        "error.html",
        code=403,
        title="Access Restricted",
        message=getattr(error, "description", "You do not have permission to perform this action."),
    ), 403


@app.errorhandler(404)
def not_found(error):
    """Render clean 404 error page."""
    return render_template(
        "error.html",
        code=404,
        title="Page Not Found",
        message=getattr(error, "description", "The requested resource could not be found."),
    ), 404


@app.errorhandler(500)
def internal_error(error):
    """Log unexpected exceptions and render a clean 500 error page."""
    app.logger.exception("Unhandled server error: %s", error)
    return render_template(
        "error.html",
        code=500,
        title="Server Error",
        message="Something went wrong while processing your request. Please try again.",
    ), 500


# ============================================================
# Public & Authentication Routes
# ============================================================

@app.route("/")
def index():
    """Route authenticated users to their role dashboard, otherwise show login."""
    user = get_current_user()
    if user:
        return redirect(url_for(dashboard_endpoint_for_role(user["role"])))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate Student, Admin, or Maintenance Staff users."""
    user = get_current_user()
    if user:
        return redirect(url_for(dashboard_endpoint_for_role(user["role"])))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter both your email address and password.", "error")
            return render_template("login.html", entered_email=email), 400

        conn = get_db()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE LOWER(email) = ?",
                (email,),
            ).fetchone()
        finally:
            conn.close()

        if not row or not check_password_hash(row["password_hash"], password):
            flash("Invalid email or password. Please check your credentials.", "error")
            return render_template("login.html", entered_email=email), 401

        if row["is_active"] != 1:
            flash("This account has been deactivated by the Admin. Please contact campus administration.", "error")
            return render_template("login.html", entered_email=email), 403

        session.clear()
        session["user_id"] = row["id"]
        session["role"] = row["role"]
        session["_csrf_token"] = secrets.token_hex(32)

        flash(f"Welcome back, {row['name']} ({ROLE_LABELS[row['role']]}).", "success")
        return redirect(url_for(dashboard_endpoint_for_role(row["role"])))

    return render_template("login.html", entered_email="")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Self-registration for new Student accounts."""
    user = get_current_user()
    if user:
        return redirect(url_for(dashboard_endpoint_for_role(user["role"])))

    form_data = {"name": "", "email": "", "hostel_or_unit": "", "phone": ""}

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        hostel_or_unit = request.form.get("hostel_or_unit", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        form_data = {
            "name": name,
            "email": email,
            "hostel_or_unit": hostel_or_unit,
            "phone": phone,
        }

        errors = []
        if len(name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("register.html", form_data=form_data), 400

        conn = get_db()
        try:
            existing = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = ?",
                (email,),
            ).fetchone()
            if existing:
                flash("An account with this email already exists. Please log in.", "error")
                return render_template("register.html", form_data=form_data), 400

            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (name, email, password_hash, role, hostel_or_unit, phone, is_active, created_at)
                    VALUES (?, ?, ?, 'student', ?, ?, 1, ?)
                    """,
                    (name, email, hash_password(password), hostel_or_unit, phone, now_str()),
                )
                new_user_id = cur.lastrowid
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                flash("An account with this email already exists. Please log in.", "error")
                return render_template("register.html", form_data=form_data), 400
        finally:
            conn.close()

        session.clear()
        session["user_id"] = new_user_id
        session["role"] = "student"
        session["_csrf_token"] = secrets.token_hex(32)

        flash("Student account created successfully! Welcome to AquaResolver.", "success")
        return redirect(url_for("student_dashboard"))

    return render_template("register.html", form_data=form_data)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Sign out the current user."""
    session.clear()
    flash("You have been logged out safely.", "success")
    return redirect(url_for("login"))


@app.route("/notifications/mark-read", methods=["POST"])
@login_required
def mark_notifications_read():
    """Mark one or all notifications as read for the current user."""
    user = get_current_user()
    notif_id = request.form.get("notification_id", "").strip()
    conn = get_db()
    try:
        if notif_id.isdigit():
            conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
                (int(notif_id), user["id"]),
            )
        else:
            conn.execute(
                "UPDATE notifications SET is_read = 1 WHERE user_id = ?",
                (user["id"],),
            )
        conn.commit()
    finally:
        conn.close()
    return safe_redirect_back(dashboard_endpoint_for_role(user["role"]))


# ============================================================
# Student Routes
# ============================================================

@app.route("/student/dashboard")
@role_required("student")
def student_dashboard():
    """Student home: status summary, issue reporting form, alerts, and complaint history."""
    user = get_current_user()
    status_filter = request.args.get("status", "all").strip()
    conn = get_db()
    try:
        locations = conn.execute(
            "SELECT id, name, block, floor FROM locations WHERE is_active = 1 ORDER BY name, block, floor"
        ).fetchall()

        all_rows = conn.execute(
            """
            SELECT c.*,
                   l.name AS location_name,
                   l.block AS location_block,
                   l.floor AS location_floor,
                   m.name AS assigned_staff_name,
                   f.rating AS feedback_rating,
                   (SELECT COUNT(*) FROM followups fu WHERE fu.complaint_id = c.id) AS followup_count
            FROM complaints c
            JOIN locations l ON l.id = c.location_id
            LEFT JOIN users m ON m.id = c.assigned_staff_id
            LEFT JOIN feedback f ON f.complaint_id = c.id
            WHERE c.student_id = ?
            ORDER BY c.created_at DESC, c.id DESC
            """,
            (user["id"],),
        ).fetchall()
    finally:
        conn.close()

    all_complaints = [enrich_complaint(r) for r in all_rows]
    counts = {status: 0 for status in STATUS_FLOW}
    for comp in all_complaints:
        counts[comp["status"]] = counts.get(comp["status"], 0) + 1
    counts["Total"] = len(all_complaints)

    if status_filter in STATUS_FLOW:
        complaints = [c for c in all_complaints if c["status"] == status_filter]
    else:
        status_filter = "all"
        complaints = all_complaints

    return render_template(
        "student_dashboard.html",
        counts=counts,
        locations=[dict(l) for l in locations],
        complaints=complaints,
        status_filter=status_filter,
    )


@app.route("/student/complaints", methods=["POST"])
@role_required("student")
def submit_complaint():
    """Create a new water complaint with unique AR100X ID and notify Admins."""
    user = get_current_user()
    location_id = request.form.get("location_id", "").strip()
    problem_type = request.form.get("problem_type", "").strip()
    urgency = request.form.get("urgency", "").strip()
    description = request.form.get("description", "").strip()

    errors = []
    if not location_id.isdigit():
        errors.append("Please select a valid campus or hostel location.")
    if problem_type not in PROBLEM_TYPES:
        errors.append("Please select a valid water problem type.")
    if urgency not in URGENCY_LEVELS:
        errors.append("Please select an urgency level.")
    if len(description) < 10:
        errors.append("Please provide a description of at least 10 characters.")
    elif len(description) > 2000:
        errors.append("Description must be 2000 characters or fewer.")

    if errors:
        for err in errors:
            flash(err, "error")
        return redirect(url_for("student_dashboard"))

    conn = get_db()
    try:
        loc = conn.execute(
            "SELECT id, name, block, floor FROM locations WHERE id = ? AND is_active = 1",
            (int(location_id),),
        ).fetchone()
        if not loc:
            flash("The selected location is unavailable. Please choose another.", "error")
            return redirect(url_for("student_dashboard"))

        ts = now_str()
        temp_code = f"TMP-{secrets.token_hex(6)}"
        cur = conn.execute(
            """
            INSERT INTO complaints (
                complaint_code, student_id, location_id, problem_type, urgency,
                description, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'Submitted', ?, ?)
            """,
            (temp_code, user["id"], loc["id"], problem_type, urgency, description, ts, ts),
        )
        complaint_id = cur.lastrowid
        complaint_code = f"AR{1000 + complaint_id}"
        conn.execute(
            "UPDATE complaints SET complaint_code = ? WHERE id = ?",
            (complaint_code, complaint_id),
        )

        add_history(
            conn,
            complaint_id,
            "Submitted",
            f"Reported {problem_type} ({urgency} urgency) at {loc['name']} ({loc['block']}, {loc['floor']}).",
            user,
        )

        admins = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchall()
        for admin in admins:
            create_notification(
                conn,
                admin["id"],
                complaint_id,
                f"New complaint {complaint_code} ({urgency} - {problem_type}) reported at {loc['name']}.",
            )
        conn.commit()
    finally:
        conn.close()

    flash(f"Complaint {complaint_code} submitted successfully! You can track its progress below.", "success")
    return redirect(url_for("complaint_detail", code=complaint_code))


@app.route("/student/complaints/<code>/followup", methods=["POST"])
@role_required("student")
def post_followup(code):
    """Allow the owning Student to send a follow-up while complaint is not Resolved."""
    user = get_current_user()
    message = request.form.get("message", "").strip()

    if len(message) < 3 or len(message) > 1000:
        flash("Follow-up message must be between 3 and 1000 characters.", "error")
        return redirect(url_for("complaint_detail", code=code))

    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["student_id"] != user["id"]:
            abort(403, description="You can only send follow-ups for your own complaints.")
        if complaint["status"] == "Resolved":
            flash("Follow-ups are closed once a complaint is Resolved. You can submit feedback below.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            """
            INSERT INTO followups (complaint_id, student_id, message, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (complaint["id"], user["id"], message, ts),
        )
        conn.execute(
            "UPDATE complaints SET updated_at = ? WHERE id = ?",
            (ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            complaint["status"],
            f"Student sent a follow-up: \"{message[:120]}\"",
            user,
        )

        if complaint["assigned_staff_id"]:
            create_notification(
                conn,
                complaint["assigned_staff_id"],
                complaint["id"],
                f"Student follow-up received on {complaint['complaint_code']}.",
            )
        else:
            admins = conn.execute("SELECT id FROM users WHERE role = 'admin' AND is_active = 1").fetchall()
            for admin in admins:
                create_notification(
                    conn,
                    admin["id"],
                    complaint["id"],
                    f"Student follow-up on unassigned complaint {complaint['complaint_code']}.",
                )
        conn.commit()
    finally:
        conn.close()

    flash("Follow-up sent! Maintenance Staff will respond soon.", "success")
    return redirect(url_for("complaint_detail", code=code))


@app.route("/student/complaints/<code>/feedback", methods=["POST"])
@role_required("student")
def submit_feedback(code):
    """Allow the owning Student to rate (1-5) and review a Resolved complaint."""
    user = get_current_user()
    rating_raw = request.form.get("rating", "").strip()
    comment = request.form.get("comment", "").strip()

    if not rating_raw.isdigit() or not (1 <= int(rating_raw) <= 5):
        flash("Please choose a valid rating between 1 and 5 stars.", "error")
        return redirect(url_for("complaint_detail", code=code))
    if len(comment) > 1000:
        flash("Feedback comment must be 1000 characters or fewer.", "error")
        return redirect(url_for("complaint_detail", code=code))

    rating = int(rating_raw)

    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["student_id"] != user["id"]:
            abort(403, description="You can only rate your own complaints.")
        if complaint["status"] != "Resolved":
            flash("Feedback can only be submitted after the complaint is Resolved.", "error")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        existing = conn.execute(
            "SELECT id FROM feedback WHERE complaint_id = ?",
            (complaint["id"],),
        ).fetchone()
        if existing:
            flash("You have already submitted feedback for this complaint.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            """
            INSERT INTO feedback (complaint_id, student_id, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (complaint["id"], user["id"], rating, comment, ts),
        )
        add_history(
            conn,
            complaint["id"],
            "Resolved",
            f"Student submitted {rating}/5 feedback.",
            user,
        )

        if complaint["assigned_staff_id"]:
            create_notification(
                conn,
                complaint["assigned_staff_id"],
                complaint["id"],
                f"Student rated {complaint['complaint_code']} {rating}/5 stars.",
            )
        conn.commit()
    finally:
        conn.close()

    flash("Thank you for your feedback!", "success")
    return redirect(url_for("complaint_detail", code=code))


# ============================================================
# Admin Routes
# ============================================================

@app.route("/admin/dashboard")
@role_required("admin")
def admin_dashboard():
    """Admin overview: analytics, filtered complaint list, Maintenance Staff assignment, and feedback."""
    status_filter = request.args.get("status", "all").strip()
    problem_filter = request.args.get("problem_type", "all").strip()
    urgency_filter = request.args.get("urgency", "all").strip()
    staff_filter = request.args.get("staff_id", "all").strip()
    overdue_filter = request.args.get("overdue", "").strip()
    search_q = request.args.get("q", "").strip()

    conn = get_db()
    try:
        all_rows = conn.execute(
            """
            SELECT c.*,
                   l.name AS location_name,
                   l.block AS location_block,
                   l.floor AS location_floor,
                   s.name AS student_name,
                   m.name AS assigned_staff_name,
                   f.rating AS feedback_rating,
                   f.comment AS feedback_comment
            FROM complaints c
            JOIN locations l ON l.id = c.location_id
            JOIN users s ON s.id = c.student_id
            LEFT JOIN users m ON m.id = c.assigned_staff_id
            LEFT JOIN feedback f ON f.complaint_id = c.id
            ORDER BY c.created_at DESC, c.id DESC
            """
        ).fetchall()

        staff_rows = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.hostel_or_unit,
                   SUM(CASE WHEN c.id IS NOT NULL AND c.status != 'Resolved' THEN 1 ELSE 0 END) AS open_jobs
            FROM users u
            LEFT JOIN complaints c ON c.assigned_staff_id = u.id
            WHERE u.role = 'maintenance_staff' AND u.is_active = 1
            GROUP BY u.id
            ORDER BY open_jobs ASC, u.name ASC
            """
        ).fetchall()

        feedback_rows = conn.execute(
            """
            SELECT fb.id, fb.rating, fb.comment, fb.created_at,
                   c.complaint_code, c.problem_type,
                   s.name AS student_name,
                   m.name AS assigned_staff_name,
                   l.name AS location_name, l.block AS location_block, l.floor AS location_floor
            FROM feedback fb
            JOIN complaints c ON c.id = fb.complaint_id
            JOIN users s ON s.id = fb.student_id
            LEFT JOIN users m ON m.id = c.assigned_staff_id
            JOIN locations l ON l.id = c.location_id
            ORDER BY fb.created_at DESC, fb.id DESC
            """
        ).fetchall()
    finally:
        conn.close()

    all_complaints = [enrich_complaint(r) for r in all_rows]
    status_counts = {st: 0 for st in STATUS_FLOW}
    problem_counts = {pt: 0 for pt in PROBLEM_TYPES}
    overdue_count = 0

    for comp in all_complaints:
        status_counts[comp["status"]] = status_counts.get(comp["status"], 0) + 1
        problem_counts[comp["problem_type"]] = problem_counts.get(comp["problem_type"], 0) + 1
        if comp["is_overdue"]:
            overdue_count += 1

    feedback_list = [dict(r) for r in feedback_rows]
    avg_rating = (
        round(sum(f["rating"] for f in feedback_list) / len(feedback_list), 2)
        if feedback_list
        else None
    )

    filtered = []
    q_lower = search_q.lower()
    for comp in all_complaints:
        if status_filter in STATUS_FLOW and comp["status"] != status_filter:
            continue
        if problem_filter in PROBLEM_TYPES and comp["problem_type"] != problem_filter:
            continue
        if urgency_filter in URGENCY_LEVELS and comp["urgency"] != urgency_filter:
            continue
        if staff_filter == "unassigned" and comp["assigned_staff_id"] is not None:
            continue
        if staff_filter.isdigit() and comp["assigned_staff_id"] != int(staff_filter):
            continue
        if overdue_filter == "1" and not comp["is_overdue"]:
            continue
        if q_lower:
            haystack = " ".join(
                [
                    comp["complaint_code"],
                    comp["description"],
                    comp["location_name"],
                    comp["location_block"],
                    comp["student_name"],
                    comp.get("assigned_staff_name") or "",
                ]
            ).lower()
            if q_lower not in haystack:
                continue
        filtered.append(comp)

    stats = {
        "total": len(all_complaints),
        "status_counts": status_counts,
        "problem_counts": problem_counts,
        "overdue_count": overdue_count,
        "avg_rating": avg_rating,
        "rating_count": len(feedback_list),
    }

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        complaints=filtered,
        maintenance_staff_list=[dict(s) for s in staff_rows],
        feedback_list=feedback_list,
        filters={
            "status": status_filter,
            "problem_type": problem_filter,
            "urgency": urgency_filter,
            "staff_id": staff_filter,
            "overdue": overdue_filter,
            "q": search_q,
        },
    )


@app.route("/admin/complaints/<code>/assign", methods=["POST"])
@role_required("admin")
def assign_complaint(code):
    """Assign or reassign a complaint to an active Maintenance Staff member."""
    admin = get_current_user()
    staff_id_raw = request.form.get("staff_id", "").strip()

    if not staff_id_raw.isdigit():
        flash("Please select a Maintenance Staff member.", "error")
        return safe_redirect_back("admin_dashboard")

    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["status"] == "Resolved":
            flash("Resolved complaints cannot be reassigned.", "warning")
            return safe_redirect_back("admin_dashboard")

        staff_member = conn.execute(
            """
            SELECT id, name, role, is_active
            FROM users
            WHERE id = ? AND role = 'maintenance_staff' AND is_active = 1
            """,
            (int(staff_id_raw),),
        ).fetchone()
        if not staff_member:
            flash("Selected Maintenance Staff member is not active or does not exist.", "error")
            return safe_redirect_back("admin_dashboard")

        ts = now_str()
        was_assigned = complaint["assigned_staff_id"] is not None
        action_verb = "Reassigned" if was_assigned else "Assigned"

        conn.execute(
            """
            UPDATE complaints
            SET assigned_staff_id = ?, status = 'Assigned', assigned_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (staff_member["id"], ts, ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            "Assigned",
            f"{action_verb} to Maintenance Staff: {staff_member['name']}.",
            admin,
        )

        create_notification(
            conn,
            complaint["student_id"],
            complaint["id"],
            f"Complaint {complaint['complaint_code']} was {action_verb.lower()} to Maintenance Staff {staff_member['name']}.",
        )
        create_notification(
            conn,
            staff_member["id"],
            complaint["id"],
            f"New assignment: {complaint['complaint_code']} ({complaint['urgency']} - {complaint['problem_type']}) at {complaint['location_name']}.",
        )
        conn.commit()
    finally:
        conn.close()

    flash(
        f"Complaint {complaint['complaint_code']} {action_verb.lower()} to Maintenance Staff {staff_member['name']}.",
        "success",
    )
    return safe_redirect_back("admin_dashboard")


@app.route("/admin/locations")
@role_required("admin")
def admin_locations():
    """Manage campus and hostel locations."""
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT l.*,
                   COUNT(c.id) AS total_complaints,
                   SUM(CASE WHEN c.id IS NOT NULL AND c.status != 'Resolved' THEN 1 ELSE 0 END) AS open_complaints
            FROM locations l
            LEFT JOIN complaints c ON c.location_id = l.id
            GROUP BY l.id
            ORDER BY l.is_active DESC, l.name ASC, l.block ASC, l.floor ASC
            """
        ).fetchall()
    finally:
        conn.close()

    return render_template("admin_locations.html", locations=[dict(r) for r in rows])


@app.route("/admin/locations/add", methods=["POST"])
@role_required("admin")
def add_location():
    """Add a new campus/hostel location with name, block, and floor."""
    name = request.form.get("name", "").strip()
    block = request.form.get("block", "").strip()
    floor = request.form.get("floor", "").strip()

    if len(name) < 2 or not block or not floor:
        flash("Please provide Location Name, Block, and Floor.", "error")
        return redirect(url_for("admin_locations"))

    conn = get_db()
    try:
        existing = conn.execute(
            """
            SELECT id FROM locations
            WHERE LOWER(name) = LOWER(?) AND LOWER(block) = LOWER(?) AND LOWER(floor) = LOWER(?)
            """,
            (name, block, floor),
        ).fetchone()
        if existing:
            flash("This location (Name, Block, and Floor) already exists.", "error")
            return redirect(url_for("admin_locations"))

        conn.execute(
            """
            INSERT INTO locations (name, block, floor, is_active, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (name, block, floor, now_str()),
        )
        conn.commit()
    finally:
        conn.close()

    flash(f"Location '{name} ({block}, {floor})' added.", "success")
    return redirect(url_for("admin_locations"))


@app.route("/admin/locations/<int:loc_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_location(loc_id):
    """Activate or deactivate a campus location."""
    conn = get_db()
    try:
        loc = conn.execute("SELECT * FROM locations WHERE id = ?", (loc_id,)).fetchone()
        if not loc:
            abort(404, description="Location not found.")
        new_state = 0 if loc["is_active"] == 1 else 1
        conn.execute("UPDATE locations SET is_active = ? WHERE id = ?", (new_state, loc_id))
        conn.commit()
        state_word = "activated" if new_state == 1 else "deactivated"
        flash(f"Location '{loc['name']}' {state_word}.", "success")
    finally:
        conn.close()
    return redirect(url_for("admin_locations"))


@app.route("/admin/users")
@role_required("admin")
def admin_users():
    """Manage Students and Maintenance Staff accounts."""
    role_filter = request.args.get("role", "all").strip()
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.hostel_or_unit, u.phone, u.is_active, u.created_at,
                   SUM(CASE WHEN c.id IS NOT NULL AND c.status != 'Resolved' THEN 1 ELSE 0 END) AS open_jobs
            FROM users u
            LEFT JOIN complaints c ON (
                (u.role = 'maintenance_staff' AND c.assigned_staff_id = u.id) OR
                (u.role = 'student' AND c.student_id = u.id)
            )
            GROUP BY u.id
            ORDER BY CASE u.role WHEN 'admin' THEN 1 WHEN 'maintenance_staff' THEN 2 ELSE 3 END,
                     u.is_active DESC, u.name ASC
            """
        ).fetchall()
    finally:
        conn.close()

    users_list = []
    for r in rows:
        item = dict(r)
        item["role_label"] = ROLE_LABELS.get(item["role"], item["role"])
        if role_filter in ROLE_LABELS and item["role"] != role_filter:
            continue
        users_list.append(item)

    return render_template("admin_users.html", users=users_list, role_filter=role_filter)


@app.route("/admin/users/add", methods=["POST"])
@role_required("admin")
def add_user():
    """Create a new Maintenance Staff or Student account."""
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    role = request.form.get("role", "").strip()
    hostel_or_unit = request.form.get("hostel_or_unit", "").strip()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    if role not in ("maintenance_staff", "student"):
        flash("Role must be either Maintenance Staff or Student.", "error")
        return redirect(url_for("admin_users"))
    if len(name) < 2:
        flash("Name must be at least 2 characters.", "error")
        return redirect(url_for("admin_users"))
    if not EMAIL_RE.match(email):
        flash("Please enter a valid email address.", "error")
        return redirect(url_for("admin_users"))
    if len(password) < 6:
        flash("Initial password must be at least 6 characters.", "error")
        return redirect(url_for("admin_users"))

    conn = get_db()
    try:
        existing = conn.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,)).fetchone()
        if existing:
            flash("A user with this email address already exists.", "error")
            return redirect(url_for("admin_users"))

        try:
            conn.execute(
                """
                INSERT INTO users (name, email, password_hash, role, hostel_or_unit, phone, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (name, email, hash_password(password), role, hostel_or_unit, phone, now_str()),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            flash("A user with this email address already exists.", "error")
            return redirect(url_for("admin_users"))
    finally:
        conn.close()

    flash(f"{ROLE_LABELS[role]} account '{name}' created.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:target_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user(target_id):
    """Deactivate or reactivate a Maintenance Staff or Student account."""
    admin = get_current_user()
    if target_id == admin["id"]:
        flash("You cannot deactivate your own Admin account.", "error")
        return redirect(url_for("admin_users"))

    conn = get_db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            abort(404, description="User not found.")
        if target["role"] == "admin":
            flash("Admin accounts cannot be deactivated here.", "error")
            return redirect(url_for("admin_users"))

        new_state = 0 if target["is_active"] == 1 else 1
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, target_id))
        conn.commit()
        action = "reactivated" if new_state == 1 else "deactivated"
        flash(f"{ROLE_LABELS[target['role']]} '{target['name']}' {action}.", "success")
    finally:
        conn.close()

    return redirect(url_for("admin_users"))


# ============================================================
# Maintenance Staff Routes
# ============================================================

@app.route("/maintenance/dashboard")
@role_required("maintenance_staff")
def maintenance_dashboard():
    """Maintenance Staff dashboard showing Open/Resolved counts and assigned queue."""
    staff_user = get_current_user()
    view_tab = request.args.get("view", "open").strip()

    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT c.*,
                   l.name AS location_name,
                   l.block AS location_block,
                   l.floor AS location_floor,
                   s.name AS student_name,
                   s.hostel_or_unit AS student_unit,
                   (SELECT COUNT(*) FROM followups fu WHERE fu.complaint_id = c.id) AS followup_count,
                   (SELECT COUNT(*) FROM followups fu WHERE fu.complaint_id = c.id AND fu.staff_response = '') AS pending_followups
            FROM complaints c
            JOIN locations l ON l.id = c.location_id
            JOIN users s ON s.id = c.student_id
            WHERE c.assigned_staff_id = ?
            """,
            (staff_user["id"],),
        ).fetchall()
    finally:
        conn.close()

    all_jobs = [enrich_complaint(r) for r in rows]

    # Sort with most urgent first, then oldest first (earliest created_at)
    all_jobs.sort(
        key=lambda c: (
            1 if c["status"] == "Resolved" else 0,
            -URGENCY_ORDER.get(c["urgency"], 0),
            c["created_at"],
            c["id"],
        )
    )

    open_jobs = [j for j in all_jobs if j["status"] != "Resolved"]
    resolved_jobs = [j for j in all_jobs if j["status"] == "Resolved"]
    overdue_jobs = [j for j in open_jobs if j["is_overdue"]]

    if view_tab == "resolved":
        displayed_jobs = resolved_jobs
    elif view_tab == "overdue":
        displayed_jobs = overdue_jobs
    elif view_tab == "all":
        displayed_jobs = all_jobs
    else:
        view_tab = "open"
        displayed_jobs = open_jobs

    counts = {
        "open": len(open_jobs),
        "resolved": len(resolved_jobs),
        "overdue": len(overdue_jobs),
        "total": len(all_jobs),
    }

    return render_template(
        "staff_dashboard.html",
        counts=counts,
        jobs=displayed_jobs,
        view_tab=view_tab,
    )


@app.route("/maintenance/complaints/<code>/start", methods=["POST"])
@role_required("maintenance_staff")
def start_work(code):
    """Move an assigned complaint from Assigned to In Progress and notify Student."""
    staff_user = get_current_user()
    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["assigned_staff_id"] != staff_user["id"]:
            abort(403, description="You can only update complaints assigned to you.")
        if complaint["status"] != "Assigned":
            flash(f"Complaint {complaint['complaint_code']} is currently {complaint['status']}.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            "UPDATE complaints SET status = 'In Progress', updated_at = ? WHERE id = ?",
            (ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            "In Progress",
            f"Maintenance Staff {staff_user['name']} checked location and started work.",
            staff_user,
        )
        create_notification(
            conn,
            complaint["student_id"],
            complaint["id"],
            f"Complaint {complaint['complaint_code']} is now In Progress (Maintenance Staff: {staff_user['name']}).",
        )
        conn.commit()
    finally:
        conn.close()

    flash(f"Complaint {complaint['complaint_code']} moved to In Progress. Student has been notified.", "success")
    return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))


@app.route("/maintenance/complaints/<code>/remarks", methods=["POST"])
@role_required("maintenance_staff")
def save_remarks(code):
    """Add or update resolution remarks while work is ongoing."""
    staff_user = get_current_user()
    remarks = request.form.get("resolution_remarks", "").strip()

    if len(remarks) < 5 or len(remarks) > 2000:
        flash("Resolution remarks must be between 5 and 2000 characters.", "error")
        return redirect(url_for("complaint_detail", code=code))

    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["assigned_staff_id"] != staff_user["id"]:
            abort(403, description="You can only update complaints assigned to you.")
        if complaint["status"] == "Resolved":
            flash("This complaint is already Resolved.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            "UPDATE complaints SET resolution_remarks = ?, updated_at = ? WHERE id = ?",
            (remarks, ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            complaint["status"],
            f"Resolution remarks updated by Maintenance Staff: {remarks}",
            staff_user,
        )
        create_notification(
            conn,
            complaint["student_id"],
            complaint["id"],
            f"Maintenance Staff {staff_user['name']} added work remarks on {complaint['complaint_code']}.",
        )
        conn.commit()
    finally:
        conn.close()

    flash("Resolution remarks saved.", "success")
    return redirect(url_for("complaint_detail", code=code))


@app.route("/maintenance/followups/<int:followup_id>/respond", methods=["POST"])
@role_required("maintenance_staff")
def respond_followup(followup_id):
    """Respond to a student's follow-up so work can continue while unresolved."""
    staff_user = get_current_user()
    response_text = request.form.get("staff_response", "").strip()

    if len(response_text) < 3 or len(response_text) > 1000:
        flash("Response must be between 3 and 1000 characters.", "error")
        return safe_redirect_back("maintenance_dashboard")

    conn = get_db()
    try:
        followup = conn.execute(
            "SELECT * FROM followups WHERE id = ?",
            (followup_id,),
        ).fetchone()
        if not followup:
            abort(404, description="Follow-up not found.")

        complaint = fetch_complaint_by_identifier(conn, followup["complaint_id"])
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["assigned_staff_id"] != staff_user["id"]:
            abort(403, description="You can only respond to follow-ups on your assigned complaints.")
        if complaint["status"] == "Resolved":
            flash("This complaint is already Resolved.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            """
            UPDATE followups
            SET staff_response = ?, responded_by_id = ?, responded_at = ?
            WHERE id = ?
            """,
            (response_text, staff_user["id"], ts, followup_id),
        )
        conn.execute(
            "UPDATE complaints SET updated_at = ? WHERE id = ?",
            (ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            complaint["status"],
            f"Maintenance Staff {staff_user['name']} responded to follow-up: \"{response_text[:120]}\"",
            staff_user,
        )
        create_notification(
            conn,
            complaint["student_id"],
            complaint["id"],
            f"Maintenance Staff {staff_user['name']} replied to your follow-up on {complaint['complaint_code']}.",
        )
        conn.commit()
    finally:
        conn.close()

    flash(f"Follow-up response sent for {complaint['complaint_code']}. Work continues until resolved.", "success")
    return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))


@app.route("/maintenance/complaints/<code>/resolve", methods=["POST"])
@role_required("maintenance_staff")
def resolve_complaint(code):
    """Resolve an In Progress complaint (only allowed with non-empty resolution remarks)."""
    staff_user = get_current_user()
    remarks_input = request.form.get("resolution_remarks", "").strip()

    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")
        if complaint["assigned_staff_id"] != staff_user["id"]:
            abort(403, description="You can only resolve complaints assigned to you.")
        if complaint["status"] == "Resolved":
            flash(f"Complaint {complaint['complaint_code']} is already Resolved.", "warning")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))
        if complaint["status"] != "In Progress":
            flash("Please click 'Start Work (In Progress)' before resolving this complaint.", "error")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        final_remarks = remarks_input or (complaint["resolution_remarks"] or "").strip()
        if len(final_remarks) < 5:
            flash("Resolution remarks are required before marking a complaint as Resolved (minimum 5 characters).", "error")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))
        if len(final_remarks) > 2000:
            flash("Resolution remarks must be 2000 characters or fewer.", "error")
            return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))

        ts = now_str()
        conn.execute(
            """
            UPDATE complaints
            SET status = 'Resolved', resolution_remarks = ?, resolved_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (final_remarks, ts, ts, complaint["id"]),
        )
        add_history(
            conn,
            complaint["id"],
            "Resolved",
            final_remarks,
            staff_user,
        )
        create_notification(
            conn,
            complaint["student_id"],
            complaint["id"],
            f"Your complaint {complaint['complaint_code']} has been Resolved by Maintenance Staff {staff_user['name']}. Please submit your feedback.",
        )
        conn.commit()
    finally:
        conn.close()

    flash(
        f"Resolution confirmed! Complaint {complaint['complaint_code']} is now Resolved and the student has been notified.",
        "success",
    )
    return redirect(url_for("complaint_detail", code=complaint["complaint_code"]))


# ============================================================
# Shared Complaint Detail Route
# ============================================================

@app.route("/complaints/<code>")
@login_required
def complaint_detail(code):
    """Role-scoped complaint details, pipe progress tracker, history, follow-ups, and actions."""
    user = get_current_user()
    conn = get_db()
    try:
        complaint = fetch_complaint_by_identifier(conn, code)
        if not complaint:
            abort(404, description="Complaint not found.")

        if user["role"] == "student" and complaint["student_id"] != user["id"]:
            abort(403, description="You can only view your own complaints.")
        if user["role"] == "maintenance_staff" and complaint["assigned_staff_id"] != user["id"]:
            abort(403, description="You can only view complaints assigned to you.")

        history_rows = conn.execute(
            """
            SELECT * FROM history
            WHERE complaint_id = ?
            ORDER BY created_at ASC, id ASC
            """,
            (complaint["id"],),
        ).fetchall()

        followup_rows = conn.execute(
            """
            SELECT f.*,
                   s.name AS student_name,
                   m.name AS responder_name
            FROM followups f
            JOIN users s ON s.id = f.student_id
            LEFT JOIN users m ON m.id = f.responded_by_id
            WHERE f.complaint_id = ?
            ORDER BY f.created_at ASC, f.id ASC
            """,
            (complaint["id"],),
        ).fetchall()

        maintenance_staff_list = []
        if user["role"] == "admin":
            staff_rows = conn.execute(
                """
                SELECT u.id, u.name, u.hostel_or_unit,
                       SUM(CASE WHEN c.id IS NOT NULL AND c.status != 'Resolved' THEN 1 ELSE 0 END) AS open_jobs
                FROM users u
                LEFT JOIN complaints c ON c.assigned_staff_id = u.id
                WHERE u.role = 'maintenance_staff' AND u.is_active = 1
                GROUP BY u.id
                ORDER BY open_jobs ASC, u.name ASC
                """
            ).fetchall()
            maintenance_staff_list = [dict(s) for s in staff_rows]
    finally:
        conn.close()

    return render_template(
        "complaint_detail.html",
        complaint=complaint,
        history=[dict(h) for h in history_rows],
        followups=[dict(f) for f in followup_rows],
        maintenance_staff_list=maintenance_staff_list,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=os.environ.get("FLASK_DEBUG") == "1")

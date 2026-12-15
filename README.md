# AquaResolver

**AquaResolver** is a campus and hostel water-complaint management web application built with **Python Flask**, **SQLite (`sqlite3`)**, **Jinja2**, **plain CSS**, and **vanilla JavaScript**.

It replaces verbal and paper water complaints with a single tracked workflow (`Submitted → Assigned → In Progress → Resolved`), unique complaint IDs (`AR1001`, `AR1002`, ...), a flowing-water pipe progress tracker, follow-ups, alerts, and student feedback.

---

## Roles & Features

AquaResolver has three distinct roles: **Student**, **Admin**, and **Maintenance Staff**.

### 1. Student
- Self-register and log in securely (Werkzeug password hashing + CSRF-protected forms).
- Dashboard showing complaint counts by status (`Submitted`, `Assigned`, `In Progress`, `Resolved`, and `Total`).
- Report water issues (`Leakage`, `No Water Supply`, `Dirty Water`, `Low Pressure`, `Other`) with location dropdown, urgency level, and validated description.
- Track each complaint with a unique ID (`AR1001`, ...) and an animated pipe-style progress tracker.
- View full complaint history timeline and alerts for status updates.
- Send follow-up messages while a complaint is not yet resolved.
- Rate (1–5 stars) and comment on resolved complaints.

### 2. Admin
- Statistics dashboard: counts by status, counts by problem type, complaints overdue by more than 48 hours, and average student rating.
- View, search, and filter all complaints (by status, problem type, urgency, Maintenance Staff member, or overdue >48h).
- Assign or reassign complaints to **Maintenance Staff** (dropdown displays each member's current open jobs count).
- Manage campus and hostel locations (name, block, floor) and activate/deactivate locations.
- Add **Maintenance Staff** and **Student** accounts, and deactivate or reactivate them.
- View all student feedback and ratings.

### 3. Maintenance Staff
- Dedicated **Maintenance Staff Dashboard** displaying **Open jobs**, **Resolved jobs**, and **Overdue (>48h)** counts.
- View only complaints assigned to the signed-in Maintenance Staff member (strictly isolated from other Maintenance Staff queues and all Admin pages).
- Queue sorted with **most urgent and oldest first**, flagging any open complaint older than 48 hours.
- Inspect complaint details and reported location (**Location Name**, **Block**, and **Floor** clearly highlighted).
- Move status from `Assigned` → `In Progress` (automatically notifies the student).
- Add work/resolution remarks and respond to student follow-ups while work continues.
- Mark complaints as `Resolved` (enforced only when resolution remarks are provided), notifying the student and confirming resolution.

---

## Demo Accounts

All demo data (1 Admin, 3 Maintenance Staff members, 2 Students, 5 locations, and sample complaints across all statuses) is seeded automatically on first start.

| Role | Name | Email | Password |
| :--- | :--- | :--- | :--- |
| **Student** | Aarav Sharma | `aarav@aquaresolver.edu` | `student123` |
| **Student** | Priya Nair | `priya@aquaresolver.edu` | `student123` |
| **Admin** | Dr. Ananya Verma | `admin@aquaresolver.edu` | `admin123` |
| **Maintenance Staff** | Ramesh Kumar | `ramesh@aquaresolver.edu` | `maintenance123` |
| **Maintenance Staff** | Sunita Meena | `sunita@aquaresolver.edu` | `maintenance123` |
| **Maintenance Staff** | Imran Khan | `imran@aquaresolver.edu` | `maintenance123` |

---

## Folder Structure

```text
aquaresolver/
├── app.py                  # Flask application, routes, CSRF, session auth, role guards
├── db.py                   # SQLite schema, connection helper, automatic demo seeding
├── requirements.txt        # Flask and gunicorn
├── Procfile                # web: gunicorn app:app
├── render.yaml             # Render free Python web service blueprint
├── .gitignore              # Ignores *.db, __pycache__/, .env, venv/
├── README.md               # Project documentation & deployment guide
├── static/
│   ├── css/
│   │   └── style.css       # Ocean blue, aqua & copper theme, pipe tracker, dark/light mode
│   └── js/
│       └── main.js         # Light/dark toggle, demo login autofill, star rating picker
└── templates/
    ├── base.html
    ├── login.html
    ├── register.html
    ├── student_dashboard.html
    ├── admin_dashboard.html
    ├── admin_locations.html
    ├── admin_users.html
    ├── staff_dashboard.html
    ├── complaint_detail.html
    ├── _pipe_tracker.html
    └── error.html
```

---

## Running Locally

### 1. Create a virtual environment and install dependencies

```bash
python -m venv venv
```

Activate it:
- **Windows (PowerShell):** `.\venv\Scripts\Activate.ps1`
- **macOS / Linux:** `source venv/bin/activate`

Install packages:

```bash
pip install -r requirements.txt
```

### 2. Set environment variables (optional locally, recommended for production)

- `SECRET_KEY`: Secret key for signing Flask session cookies (if omitted locally, a random key is generated at startup).
- `DB_PATH`: Path to the SQLite file (defaults to `aquaresolver.db` in the project directory).
- `PORT`: Port to bind (defaults to `5000`).

### 3. Run the app

- **With Gunicorn (Linux / macOS / Render):**
  ```bash
  gunicorn app:app
  ```
- **With Flask directly (Windows / cross-platform local dev):**
  ```bash
  python app.py
  ```

Then open `http://127.0.0.1:5000` (or `http://127.0.0.1:8000` with Gunicorn) in your browser.

---

## Deploying to Render (Free Web Service)

1. Push this project folder to a GitHub or GitLab repository.
2. Log in to [Render](https://render.com) and click **New + → Blueprint** (to use `render.yaml`) or **New + → Web Service**.
3. If creating manually:
   - **Runtime:** Python 3
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app`
   - **Plan:** Free
4. Under **Environment Variables**, ensure:
   - `SECRET_KEY` is generated (handled automatically by `render.yaml` via `generateValue: true`).
   - `DB_PATH` is set (defaults to `aquaresolver.db`; note that Render's free filesystem resets on redeploy/spin-down, and AquaResolver will automatically recreate and re-seed the database on startup).
5. Click **Create Web Service** and wait for the build to go live.

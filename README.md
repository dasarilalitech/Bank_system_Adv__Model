# My Bank — Flask Banking Demo

A demo banking web app built with Flask + SQLite.

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Visit http://127.0.0.1:5000

A demo admin account is created automatically:
- username: `admin`
- password: `Admin@123`

## Features

### Easy Improvements
- Deposit / Withdraw money, with balance checks
- Account details page (account number, type, balance, created date, status)
- Profile management (change username, email, password)
- Search transactions by account number, date range, amount range

### Medium-Level Features
- Transaction types: deposit, withdrawal, transfer, interest, fixed_deposit, loan_disbursement
- Download statement as CSV or PDF
- Email notifications after transfers (**simulated** — no SMTP is configured; see `send_email_notification()` in `app.py`. Printed to console as a placeholder. Wire up Flask-Mail/SES/SMTP for real delivery.)
- Beneficiary management (save/remove frequently used accounts, quick-pick on transfer)
- Daily transfer limit per account (default Rs. 50,000/day)

### Security Enhancements
- OTP verification on transfers (two-step: details -> OTP confirm). **OTP delivery is simulated** and shown directly on screen via flash message for demo purposes — wire up SMS/email for production.
- Password strength checker (live meter on register/profile, enforced server-side too)
- Account lockout after 5 failed login attempts (15-minute lockout)
- CSRF protection via Flask-WTF on every form
- Session timeout: auto logout after 10 minutes of inactivity

### Advanced Features
- Admin dashboard: view all users, all accounts, all transactions, freeze/unfreeze accounts
- Loan management: apply for a loan, admin approve/reject, automatic disbursement to account on approval
- Fixed Deposit module: open an FD from any account, view maturity date/amount
- Interest calculation: savings accounts earn monthly interest automatically (checked on dashboard load, or trigger manually from Admin -> "Run Monthly Interest")
- Bank analytics dashboard: total users, total transactions, total money transferred, Chart.js charts (daily transfer volume + transaction type breakdown)

## Notes
This is a learning/demo project, not production-hardened. Before deploying for real:
  - Set a strong `SECRET_KEY` environment variable
  - Hook up a real email/SMS provider for OTP and notifications
  - Use a production database (Postgres/MySQL) instead of SQLite
  - Add HTTPS, rate limiting, and proper logging/monitoring

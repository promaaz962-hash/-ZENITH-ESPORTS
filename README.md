# ZENITH ESPORTS

Flask + SQLite tournament website starter, designed to be deployed on Render.

## Included
- Player registration and login with Werkzeug password hashing
- Message when an email is not registered
- Tournament listing and player registration
- Player dashboard
- Deposit/withdrawal request submission and manual admin review
- Admin tournament creation, payment review, user suspension/reactivation
- Activity log
- Mobile-friendly layout
- Render deployment Blueprint

## Run locally
Python 3.10+:
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Android/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000.

## First admin
Before any admin exists, visit `/admin/bootstrap` and create the first admin with a strong password. Do this immediately after deployment. Do not share the link or credentials. The route closes after an admin exists.

## Deploy on Render from GitHub
1. Upload all project files to a GitHub repository.
2. In Render, choose New > Blueprint and connect the repository.
3. Render reads `render.yaml`, installs dependencies, and deploys.
4. Keep the persistent disk enabled for SQLite data.
5. Visit your live site and open `/admin/bootstrap` once to create the Super Admin.

## Important limitations / production checklist
- Wallet deposits and withdrawals are request records only. No payment is transferred and no coins are automatically credited. Admin must verify transaction evidence externally.
- Email OTP password reset, Brevo SMTP integration, image uploads, team management, match scheduling/room publishing, result verification, leaderboard, and advanced analytics are not implemented in this starter and must be added before treating the site as feature-complete.
- SQLite is suitable for a small initial deployment; back up the persistent disk regularly. Consider managed PostgreSQL before scaling.
- Configure a strong `SECRET_KEY` and HTTPS in production. Never commit credentials or API keys.

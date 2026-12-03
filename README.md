# Local Transport Timing Tracker
Run: `pip install -r requirements.txt` then `uvicorn main:app --reload` and open http://localhost:8000
(works on a phone via your PC's IP; "Add to Home Screen" installs the PWA).
- Admin login (Passenger tab): phone `admin`, password `admin123` - change it. Approves drivers and can add routes via POST /api/admin/routes (see /docs).
- Test indoors: `REQUIRE_GPS=0 uvicorn main:app`. Set `SECRET_KEY` before deploying.
- Seed route stop coordinates are approximate placeholders - replace with real ones.
- Rules: GPS within 500 m, 30 logs/day, 10-min duplicate block; driver logs auto-verify (weight 3x); public logs verify via plausibility (+-20 min of learned schedule) or a second user's confirmation (+-10 min).
- Credits: signup 3, verified public log +1, driver +2, unlock a route 1 credit for 24 h. Drivers view timings free.

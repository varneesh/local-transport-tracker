"""Local Transport Timing Tracker - FastAPI backend (serves the PWA too)."""
import os, math, uuid, hashlib, hmac, statistics, datetime as dt
import jwt
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi.responses import FileResponse
from fastapi.security import HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, Date, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker, Session

SECRET = os.getenv("SECRET_KEY", "change-me-in-production")
REQUIRE_GPS = os.getenv("REQUIRE_GPS", "1") == "1"   # set 0 to test indoors
GPS_RADIUS_M, CONFIRM_MIN, PLAUSIBLE_MIN, DAILY_LIMIT = 500, 10, 20, 30
DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is missing")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    connect_args={"connect_timeout": 10},
)


SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True); name = Column(String); phone = Column(String, unique=True)
    pw = Column(String); role = Column(String)            # public | driver | admin
    credits = Column(Integer, default=3); reliability = Column(Float, default=1.0)
    approved = Column(Boolean, default=True)              # drivers need admin approval
class Route(Base):
    __tablename__ = "routes"
    id = Column(Integer, primary_key=True); name = Column(String)
class Stop(Base):
    __tablename__ = "stops"
    id = Column(Integer, primary_key=True); name = Column(String); lat = Column(Float); lng = Column(Float)
class RouteStop(Base):
    __tablename__ = "route_stops"
    id = Column(Integer, primary_key=True); route_id = Column(Integer); stop_id = Column(Integer)
    ord = Column(Integer); mins = Column(Integer, default=0)   # usual minutes from previous stop
class Bus(Base):
    __tablename__ = "buses"
    id = Column(Integer, primary_key=True); name = Column(String); number = Column(String)
    type = Column(String); photo = Column(String); route_id = Column(Integer)
class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True); bus_id = Column(Integer); stop_id = Column(Integer)
    user_id = Column(Integer); t = Column(String)          # HH:MM the bus was at the stop
    log_date = Column(Date); created_at = Column(DateTime, default=dt.datetime.utcnow)  # always stored
    lat = Column(Float); lng = Column(Float); dist = Column(Float); weight = Column(Integer)
    status = Column(String); credited = Column(Boolean, default=False)
class Unlock(Base):
    __tablename__ = "unlocks"
    id = Column(Integer, primary_key=True); user_id = Column(Integer); route_id = Column(Integer); expires = Column(DateTime)
class Tx(Base):
    __tablename__ = "credit_tx"
    id = Column(Integer, primary_key=True); user_id = Column(Integer); amount = Column(Integer)
    reason = Column(String); at = Column(DateTime, default=dt.datetime.utcnow)
try:
    Base.metadata.create_all(engine)
except Exception as exc:
    print(f"WARN: create_all failed at import time: {exc}")


def hpw(p, salt=None):
    salt = salt or os.urandom(8).hex()
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
def check_pw(p, stored):
    return hmac.compare_digest(hpw(p, stored.split("$")[0]), stored)
def db():
    s = SessionLocal()
    try: yield s
    finally: s.close()
bearer = HTTPBearer(auto_error=False)
def me(cred=Depends(bearer), s: Session = Depends(db)) -> User:
    try: uid = jwt.decode(cred.credentials, SECRET, algorithms=["HS256"])["uid"]
    except Exception: raise HTTPException(401, "Please log in again")
    u = s.get(User, uid)
    if not u: raise HTTPException(401, "Please log in again")
    return u
def admin(u: User = Depends(me)):
    if u.role != "admin": raise HTTPException(403, "Admins only")
    return u
def mins(t): h, m = t.split(":"); return int(h) * 60 + int(m)
def hav(a, b, c, d):
    p = math.pi / 180; x = math.sin((c - a) * p / 2) ** 2 + math.cos(a * p) * math.cos(c * p) * math.sin((d - b) * p / 2) ** 2
    return 12742000 * math.asin(math.sqrt(x))
def daytype(d): return "weekend" if d.weekday() >= 5 else "weekday"
def credit(s, u, n, why):
    u.credits += n; s.add(Tx(user_id=u.id, amount=n, reason=why))

def learned(s, bus_id, stop_id, dtype):
    """Weighted median of verified arrival times (driver logs count 3x), last 60 days."""
    since = dt.date.today() - dt.timedelta(days=60); vals = []
    for l in s.query(Log).filter(Log.bus_id == bus_id, Log.stop_id == stop_id, Log.status == "verified", Log.log_date >= since):
        if daytype(l.log_date) == dtype: vals += [mins(l.t)] * l.weight
    return (round(statistics.median(vals)), len(vals)) if vals else (None, 0)
def fmt(m): return None if m is None else f"{m // 60 % 24:02d}:{m % 60:02d}"

app = FastAPI(title="Local Transport Timing Tracker")

class Auth(BaseModel):
    phone: str; password: str; name: str = ""; role: str = "public"
def token(u): return {"token": jwt.encode({"uid": u.id}, SECRET, algorithm="HS256"), "user": prof(u)}
def prof(u): return dict(id=u.id, name=u.name, role=u.role, credits=u.credits, approved=u.approved, reliability=round(u.reliability, 2))

@app.post("/api/signup")
def signup(a: Auth, s: Session = Depends(db)):
    if a.role not in ("public", "driver"): raise HTTPException(400, "Role must be public or driver")
    if len(a.password) < 6 or len(a.phone) < 5 or not a.name: raise HTTPException(400, "Enter name, phone and a password of 6+ characters")
    if s.query(User).filter_by(phone=a.phone).first(): raise HTTPException(400, "This phone is already registered")
    u = User(name=a.name, phone=a.phone, pw=hpw(a.password), role=a.role, approved=a.role == "public")
    s.add(u); s.commit(); s.add(Tx(user_id=u.id, amount=3, reason="signup")); s.commit()
    return token(u)
@app.post("/api/login")
def login(a: Auth, s: Session = Depends(db)):
    u = s.query(User).filter_by(phone=a.phone).first()
    if not u or not check_pw(a.password, u.pw): raise HTTPException(400, "Wrong phone or password")
    if a.role == "driver" and u.role != "driver" or a.role == "public" and u.role == "driver":
        raise HTTPException(400, "Use the " + ("driver" if u.role == "driver" else "public") + " login for this account")
    return token(u)
@app.get("/api/me")
def get_me(u: User = Depends(me)): return prof(u)

@app.get("/api/routes")
def routes(s: Session = Depends(db), u: User = Depends(me)):
    out = []
    for r in s.query(Route):
        rs = s.query(RouteStop).filter_by(route_id=r.id).order_by(RouteStop.ord).all()
        out.append(dict(id=r.id, name=r.name, stops=[dict(id=x.stop_id, name=s.get(Stop, x.stop_id).name) for x in rs]))
    return out

class NewRoute(BaseModel):
    name: str
    stops: list[dict] = []

def _create_route(r: NewRoute, s: Session, u: User | None = None):
    if not r.name or not r.name.strip():
        raise HTTPException(400, "Route name is required")

    try:
        rt = Route(name=r.name.strip())
        s.add(rt)
        s.flush()

        for i, st in enumerate(r.stops):
            stop_name = str(st.get("name", "")).strip()

            if not stop_name:
                raise HTTPException(400, "Every stop must have a name")

            lat = st.get("lat")
            lng = st.get("lng")

            if lat is None or lng is None:
                raise HTTPException(400, "Stop coordinates are required")

            sp = Stop(
                name=stop_name,
                lat=float(lat),
                lng=float(lng)
            )

            s.add(sp)
            s.flush()

            s.add(RouteStop(
                route_id=rt.id,
                stop_id=sp.id,
                ord=i,
                mins=int(st.get("mins", 0))
            ))

        s.commit()

        return {
            "id": rt.id,
            "credits": u.credits if u is not None else None
        }

    except HTTPException:
        s.rollback()
        raise
    except Exception:
        s.rollback()
        raise HTTPException(500, "Unable to create route")

@app.post("/api/routes")
def create_route(
    r: NewRoute,
    s: Session = Depends(db),
    u: User = Depends(me)
):
    return _create_route(r, s, u)

@app.post("/api/admin/routes")
def add_route(
    r: NewRoute,
    s: Session = Depends(db),
    _=Depends(admin)
):
    return _create_route(r, s, None)


@app.get("/api/admin/drivers")
def pending(s: Session = Depends(db), _=Depends(admin)):
    return [dict(id=u.id, name=u.name, phone=u.phone) for u in s.query(User).filter_by(role="driver", approved=False)]
@app.post("/api/admin/drivers/{uid}/approve")
def approve(uid: int, s: Session = Depends(db), _=Depends(admin)):
    u = s.get(User, uid); u.approved = True; s.commit(); return {"ok": True}


@app.post("/api/buses")
def add_bus(
    name: str = Form(...),
    route_id: int = Form(...),
    number: str = Form(""),
    type: str = Form(""),
    photo: UploadFile = File(None),
    s: Session = Depends(db),
    u: User = Depends(me)
):
    if not name or not name.strip():
        raise HTTPException(400, "Bus name is required")

    route = s.get(Route, route_id)

    if not route:
        raise HTTPException(404, "Route not found")

    if type and type not in ("govt", "private"):
        raise HTTPException(400, "Invalid bus type")

    path = None

    if photo and photo.filename:
        ext = os.path.splitext(photo.filename)[1].lower()

        if ext not in (".jpg", ".jpeg", ".png", ".webp"):
            raise HTTPException(
                400,
                "Photo must be JPG, PNG or WEBP"
            )

        os.makedirs("static/uploads", exist_ok=True)

        fn = uuid.uuid4().hex + ext
        filepath = os.path.join("static", "uploads", fn)

        with open(filepath, "wb") as f:
            f.write(photo.file.read())

        path = "/uploads/" + fn

    try:
        b = Bus(
            name=name.strip(),
            number=number.strip() or None,
            type=type or None,
            photo=path,
            route_id=route_id
        )

       s.add(b)
credit(s, u, 1, "new bus")
s.commit()
s.refresh(b)

return {
    "id": b.id,
    "credits": u.credits,
    "message": "New bus added successfully! +1 credit earned."
}

    except Exception:
        s.rollback()
        raise HTTPException(500, "Unable to create bus")


def bus_card(b):
    return dict(
        id=b.id,
        name=b.name,
        number=b.number,
        type=b.type,
        photo=b.photo
    )

def bus_card(b): return dict(id=b.id, name=b.name, number=b.number, type=b.type, photo=b.photo)
def unlocked(s, u, rid):
    return u.role in ("driver", "admin") or s.query(Unlock).filter(Unlock.user_id == u.id, Unlock.route_id == rid, Unlock.expires > dt.datetime.utcnow()).first() is not None
@app.get("/api/routes/{rid}/buses")        # list only - timings stay hidden
def buses(rid: int, s: Session = Depends(db), u: User = Depends(me)):
    return dict(unlocked=unlocked(s, u, rid), buses=[bus_card(b) for b in s.query(Bus).filter_by(route_id=rid)])
@app.post("/api/routes/{rid}/unlock")
def unlock(rid: int, s: Session = Depends(db), u: User = Depends(me)):
    if unlocked(s, u, rid): return {"ok": True, "credits": u.credits}
    if u.credits < 1: raise HTTPException(402, "No credits left. Log a bus arrival to earn more")
    credit(s, u, -1, f"unlock route {rid}"); s.add(Unlock(user_id=u.id, route_id=rid, expires=dt.datetime.utcnow() + dt.timedelta(hours=24)))
    s.commit(); return {"ok": True, "credits": u.credits}

@app.get("/api/routes/{rid}/timings")
def timings(rid: int, s: Session = Depends(db), u: User = Depends(me)):
    if not unlocked(s, u, rid):
        raise HTTPException(
            402,
            "Unlock this route with 1 credit to see timings"
        )

    today = dt.date.today()
    dtype = daytype(today)

    rs = (
        s.query(RouteStop)
        .filter_by(route_id=rid)
        .order_by(RouteStop.ord)
        .all()
    )

    out = []

    for b in s.query(Bus).filter_by(route_id=rid):
        stops = []
        last = None

        for x in rs:
            med, n = learned(s, b.id, x.stop_id, dtype)

            stop = s.get(Stop, x.stop_id)

            lg = s.query(Log).filter(
                Log.bus_id == b.id,
                Log.stop_id == x.stop_id,
                Log.log_date == today,
                Log.status == "verified"
            ).order_by(Log.created_at.desc()).first()

            stops.append(dict(
                stop_id=x.stop_id,
                name=stop.name if stop else "Unknown stop",
                usual=fmt(med),
                last_seen=lg.t if lg else None,
                samples=n
            ))

            if lg and med is not None:
                if last is None or x.ord > last[0]:
                    last = (
                        x.ord,
                        mins(lg.t) - med,
                        lg.t,
                        stop.name if stop else "Unknown stop"
                    )

        if last:
            for i, x in enumerate(rs):
                if x.ord > last[0] and stops[i]["usual"]:
                    stops[i]["expected"] = fmt(
                        mins(stops[i]["usual"]) + max(last[1], 0)
                    )

        out.append(dict(
            bus=bus_card(b),
            stops=stops,
            status=None if not last else dict(
                stop=last[3],
                at=last[2],
                delay=last[1]
            )
        ))

    return out


class NewLog(BaseModel):
    bus_id: int | None = None; stop_id: int | None = None; route_id: int | None = None
    bus_name: str | None = None; bus_number: str | None = None; bus_type: str | None = None
    stop_name: str | None = None; time: str; date: str | None = None; lat: float | None = None; lng: float | None = None

class NewLog(BaseModel):
    bus_id: int | None = None
    stop_id: int | None = None
    route_id: int | None = None
    bus_name: str | None = None
    bus_number: str | None = None
    bus_type: str | None = None
    stop_name: str | None = None
    time: str
    date: str | None = None
    lat: float | None = None
    lng: float | None = None


@app.post("/api/logs")
def add_log(l: NewLog, s: Session = Depends(db), u: User = Depends(me)):

    if not u.approved:
        raise HTTPException(403, "Your driver account is waiting for admin approval")

    try:
        day = dt.date.fromisoformat(l.date) if l.date else dt.date.today()
        mins(l.time)
    except Exception:
        raise HTTPException(400, "Enter a valid time (HH:MM)")

    if not (0 <= int(l.time[:2]) <= 23 and 0 <= int(l.time[3:]) <= 59):
        raise HTTPException(400, "Enter a valid time (HH:MM)")

    if not l.route_id:
        raise HTTPException(400, "Select a route")

    route = s.get(Route, l.route_id)
    if not route:
        raise HTTPException(404, "Route not found")

    try:
        b = s.get(Bus, l.bus_id) if l.bus_id else None
        new_bus_created = False

        if b and b.route_id != route.id:
            raise HTTPException(400, "Bus does not belong to this route")

        if not b and l.bus_name:
            b = s.query(Bus).filter(
                Bus.route_id == route.id,
                Bus.name.ilike(l.bus_name.strip())
            ).first()

            if not b:
                b = Bus(
                    name=l.bus_name.strip(),
                    number=(l.bus_number or "").strip() or None,
                    type=l.bus_type or None,
                    route_id=route.id
                )
                s.add(b)
                s.flush()
                new_bus_created = True

        st = s.get(Stop, l.stop_id) if l.stop_id else None

        if not st and l.stop_name:
            st = s.query(Stop).filter(
                Stop.name.ilike(l.stop_name.strip())
            ).first()

            if not st:
                if l.lat is None or l.lng is None:
                    raise HTTPException(400, "Allow GPS to save a new stop")

                st = Stop(
                    name=l.stop_name.strip(),
                    lat=l.lat,
                    lng=l.lng
                )
                s.add(st)
                s.flush()

                mx = s.query(RouteStop).filter_by(
                    route_id=route.id
                ).count()

                s.add(RouteStop(
                    route_id=route.id,
                    stop_id=st.id,
                    ord=mx,
                    mins=0
                ))

        if not b or not st:
            raise HTTPException(404, "Bus or stop not found")

        if not s.query(RouteStop).filter_by(
            route_id=route.id,
            stop_id=st.id
        ).first():
            raise HTTPException(400, "Stop does not belong to this route")

        dist = (
            hav(l.lat, l.lng, st.lat, st.lng)
            if l.lat is not None and l.lng is not None
            else None
        )

        if REQUIRE_GPS and (dist is None or dist > GPS_RADIUS_M):
            raise HTTPException(
                400,
                "You must be near this stop to log it (turn on location)"
            )

        now = dt.datetime.utcnow()

        if s.query(Log).filter(
            Log.user_id == u.id,
            Log.created_at > now - dt.timedelta(days=1)
        ).count() >= DAILY_LIMIT:
            raise HTTPException(429, "Daily log limit reached")

        if s.query(Log).filter(
            Log.user_id == u.id,
            Log.bus_id == b.id,
            Log.stop_id == st.id,
            Log.created_at > now - dt.timedelta(minutes=10)
        ).first():
            raise HTTPException(429, "You already logged this bus here a moment ago")

        w = 3 if u.role in ("driver", "admin") else 1
        status = "verified" if w == 3 else "pending"

        if status == "pending":
            med, _ = learned(s, b.id, st.id, daytype(day))

            if med is not None and abs(mins(l.time) - med) <= PLAUSIBLE_MIN:
                status = "verified"

            for o in s.query(Log).filter(
                Log.bus_id == b.id,
                Log.stop_id == st.id,
                Log.log_date == day,
                Log.user_id != u.id,
                Log.status != "rejected"
            ):
                if abs(mins(o.t) - mins(l.time)) <= CONFIRM_MIN:
                    status = "verified"

                  
                    if o.status == "pending":
                        o.status = "verified"
                        ou = s.get(User, o.user_id)

                        if ou:
                            ou.reliability += 0.05
                            o.credited = False

        row = Log(
            bus_id=b.id,
            stop_id=st.id,
            user_id=u.id,
            t=l.time,
            log_date=day,
            lat=l.lat,
            lng=l.lng,
            dist=dist,
            weight=w,
            status=status
        )

        if status == "verified":
    u.reliability += 0.05
    row.credited = False

if new_bus_created:
    credit(s, u, 1, "new bus")
        if new_bus_created:
            credit(s, u, 1, "new bus")

        s.add(row)
        s.commit()

        msg = (
            "New bus added successfully! +1 credit earned."
            if new_bus_created
            else (
                "Bus timing verified successfully."
                if status == "verified"
                else "Saved. Your bus timing is waiting for confirmation."
            )
        )

        return {
            "status": status,
            "credits": u.credits,
            "new_bus": new_bus_created,
            "message": msg
        }

    except HTTPException:
        s.rollback()
        raise
    except Exception:
        s.rollback()
        raise HTTPException(500, "Unable to save bus log")

    msg = "New bus added (+1 credit)!" if new_bus_created else ("Thanks! Credit added." if status == "verified" else "Saved. You earn a credit once another person confirms it.")
    return {"status": status, "credits": u.credits, "new_bus": new_bus_created, "message": msg}

def seed():   # demo data: edit coordinates to the real stops (admin API or here)
    s = SessionLocal()
    if not s.query(User).first():
        s.add(User(name="Admin", phone="admin", pw=hpw("admin123"), role="admin", approved=True, credits=99))
        r = Route(name="Salem New Bus Stand - Tharamangalam via Steel Plant"); s.add(r); s.flush()
        for i, (n, la, ln, m) in enumerate([("Salem New Bus Stand", 11.6643, 78.1460, 0), ("Steel Plant", 11.7000, 78.0700, 20), ("Tharamangalam", 11.7110, 77.9990, 25)]):
            sp = Stop(name=n, lat=la, lng=ln); s.add(sp); s.flush(); s.add(RouteStop(route_id=r.id, stop_id=sp.id, ord=i, mins=m))
        s.add(Bus(name="College Bus", route_id=r.id, type="private")); s.commit()
    s.close()
seed()
os.makedirs("static/uploads", exist_ok=True)
@app.get("/")
def index(): return FileResponse("static/index.html")
app.mount("/", StaticFiles(directory="static"), name="static")

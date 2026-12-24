# -*- coding: utf-8 -*-
import ctypes, ctypes.wintypes, datetime, json, os, sys, urllib.error, urllib.request
from typing import Any, Dict, List, Optional, Tuple

if os.name == "nt":
    import msvcrt
else:
    import select, termios, tty

TICKET_TEMPLATE = """ПОЕЗД №{train_number} {train_name}
МАРШРУТ: {route}
СООБЩЕНИЕ: {message}
ОТ: {origin_station} -> ДО: {destination_station}
ДАТА: {departure_date} | ОТПР: {departure_time} | ПРИБ: {arrival_time}
{seat_line}
ПАССАЖИР: {passenger_fio}
БИЛЕТ №{ticket_number}
"""

CATEGORY_COLORS = {
    "Международные": "\033[97m", "Межрегиональные": "\033[96m", "Бизнес-класса": "\033[93m",
    "Эконом-класса": "\033[97m", "Региональные": "\033[94m", "Городские": "\033[92m",
    "Пригородные электропоезда": "\033[36m",
}
RESET, BG_BLACK, FG_WHITE = "\033[0m", "\033[40m", "\033[97m"
FG_GREEN, FG_YELLOW, FG_RED = "\033[92m", "\033[93m", "\033[91m"
REVERSE, BOLD = "\033[7m", "\033[1m"

UPDATE_URL = "https://raw.githubusercontent.com/maxbchh/terminal/main/main.py"
TERMINAL_API_URL = "https://yycaxmfljqzfkjukplkz.supabase.co/functions/v1/terminal-api"
TERMINAL_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Inl5Y2F4bWZsanF6ZmtqdWtwbGt6Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTM3OTM1MDEsImV4cCI6MjEwOTM2OTUwMX0.S9y6--cPU-c0uSxNHWdO6ede8uXm65iRhCyWYIKio6Y"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_FILE, TICKETS_FILE = os.path.join(DATA_DIR, "trains_db.json"), os.path.join(DATA_DIR, "tickets_db.json")
PK_DEFAULT = (1, 3, 9, 21)

KUBAN_6703_STOPS = [
    "Краснодар-1", "о.п. МЖК", "о.п. Табаккомбинат", "о.п. Фабрика кожизделий", "Краснодар-2",
    "о.п. ЗИП", "о.п. Сады", "Витаминкомбинат", "Титаровка", "о.п. Мышастовка", "о.п. 48км",
    "Ведмидивка", "о.п. Кубанец", "о.п. 63км", "о.п. Сахарный завод", "о.п. Электродепо",
    "Тимашевский обход", "Тимашевская-1",
]
KUBAN_6704_STOPS = list(reversed(KUBAN_6703_STOPS))
KUBAN_MAIN_FWD = [
    "Краснодар-1", "Краснодар-2", "Витаминкомбинат", "Титаровка", "Ведмидивка",
    "Тимашевский обход", "Тимашевская-1", "Брюховецкая", "Новоминская", "Придорожная",
    "Каневская", "Деревянковка", "Албаши", "Староминская-Тим",
]
KUBAN_MAIN_REV = list(reversed(KUBAN_MAIN_FWD))
KX_MAIN_FWD = [
    "Москва-Пассажирская-Киевская", "Москва-Сорт-Киевская", "Очаково", "Солнечная",
    "Внуково", "Лесной Городок", "Толстопальцево", "Крекшино", "Апрелевка", "Бекасово-1",
    "Нара (Наро-Фоминск)", "Латышская", "Балабаново", "Обнинское", "Малоярославец",
    "Суходрев", "Тихонова пустынь", "Калуга-2", "Воротынск", "Бабынино", "Кудринская",
    "Сухиничи-Узловые", "Сухиничи-Главные",
]
KX_MAIN_REV = list(reversed(KX_MAIN_FWD))


def is_unseated_train(train: Dict[str, Any] | str) -> bool:
    if isinstance(train, dict) and "unseated" in train:
        return bool(train["unseated"])
    digits = "".join(c for c in (train.get("number", "") if isinstance(train, dict) else str(train)) if c.isdigit())
    return len(digits) == 4 and digits.startswith(("6", "7"))


def _credential_path() -> str:
    root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    folder = os.path.join(root, "Terminal")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "admin_key.dpapi")


def _dpapi_protect(data: bytes, decrypt: bool = False) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Защищённое хранилище доступно только в Windows.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptProtectData.restype = ctypes.wintypes.BOOL
    crypt.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptUnprotectData.restype = ctypes.wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    source_buf = ctypes.create_string_buffer(data)
    source = DATA_BLOB(len(data), ctypes.cast(source_buf, ctypes.POINTER(ctypes.c_ubyte)))
    target = DATA_BLOB()
    if decrypt:
        ok = crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0x1, ctypes.byref(target))
    else:
        ok = crypt.CryptProtectData(ctypes.byref(source), "Terminal admin key", None, None, None, 0x1, ctypes.byref(target))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel.LocalFree(ctypes.cast(target.pbData, ctypes.c_void_p))


def load_saved_admin_key() -> str:
    path = _credential_path()
    if not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        encrypted = f.read()
    return _dpapi_protect(encrypted, decrypt=True).decode("utf-8")


def save_admin_key(key: str) -> None:
    encrypted = _dpapi_protect(key.encode("utf-8"))
    path = _credential_path()
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(encrypted)
    os.replace(tmp, path)


def init_cmd_style() -> None:
    if os.name != "nt":
        return
    try:
        k32 = ctypes.windll.kernel32
        h, mode = k32.GetStdHandle(-11), ctypes.c_uint32()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            k32.SetConsoleMode(h, mode.value | 0x0004)
        hwnd = k32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 3)
    except Exception:
        pass


def clear() -> None:
    sys.stdout.write(f"{BG_BLACK}{FG_WHITE}\033[2J\033[H")
    sys.stdout.flush()


def read_key() -> str:
    if os.name == "nt":
        try:
            ch = msvcrt.getwch()
        except OSError:
            return input().strip()
        if ch in ("\x00", "\xe0"):
            ext = msvcrt.getwch()
            return {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT", "\x0f": "SHIFT_TAB"}.get(ext, "")
        return {"\t": "TAB", "\r": "ENTER", "\n": "ENTER", "\x1b": "ESC", "\x08": "BACKSPACE"}.get(ch, ch)

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            r, _, _ = select.select([sys.stdin], [], [], 0.05)
            if not r:
                return "ESC"
            seq = sys.stdin.read(2)
            return {"[A": "UP", "[B": "DOWN", "[C": "RIGHT", "[D": "LEFT", "[Z": "SHIFT_TAB"}.get(seq, "ESC")
        return {"\t": "TAB", "\r": "ENTER", "\n": "ENTER", "\x7f": "BACKSPACE", "\x08": "BACKSPACE"}.get(ch, ch)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def confirm_enter_esc(prompt: str) -> bool:
    sys.stdout.write(f"\n{FG_WHITE}{BOLD}{prompt} [ENTER / ESC]{RESET}\n")
    sys.stdout.flush()
    while (k := read_key()) not in ("ENTER", "ESC"):
        pass
    return k == "ENTER"


def ask(label: str, allow_empty: bool = False) -> str:
    while True:
        sys.stdout.write(f"\n{FG_WHITE}{label} {RESET}")
        sys.stdout.flush()
        try:
            v = input().strip()
        except EOFError:
            return ""
        if v or allow_empty:
            return v


def self_update() -> None:
    clear()
    sys.stdout.write(f"ОБНОВЛЕНИЕ С GITHUB...\n{UPDATE_URL}\n\n")
    sys.stdout.flush()
    try:
        req = urllib.request.Request(UPDATE_URL, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            code = resp.read().decode("utf-8")
        if "def main()" not in code or len(code) < 1000:
            raise ValueError("Получен некорректный файл")
        target = os.path.abspath(__file__)
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(code)
        os.replace(tmp, target)
        sys.stdout.write(f"{FG_GREEN}ОБНОВЛЕНО! ПЕРЕЗАПУСК...{RESET}\n")
        sys.stdout.flush()
        os.execv(sys.executable, [sys.executable, target])
    except Exception as e:
        sys.stdout.write(f"{FG_RED}ОШИБКА ОБНОВЛЕНИЯ: {e}{RESET}\nНажмите любую клавишу...")
        read_key()


def make_consist(count: int = 21, pk_cars: Tuple[int, ...] = PK_DEFAULT) -> List[Dict[str, Any]]:
    pk_set = set(pk_cars)
    return [
        {
            "car_number": i,
            "car_type": "ПК+" if i in pk_set else "К",
            "car_label": "Купейный(ПК+)" if i in pk_set else "Купейный(К)",
            "seats_count": 36,
        }
        for i in range(1, count + 1)
    ]


def make_emu_consist(count: int = 8) -> List[Dict[str, Any]]:
    return [{"car_number": i, "car_type": "ЭП", "car_label": "Электропоезд", "seats_count": 0} for i in range(1, count + 1)]


def renumber_consist(cars: List[Dict[str, Any]]) -> None:
    for i, c in enumerate(cars):
        c["car_number"] = i + 1


def _stops_from_pairs(pairs: List[tuple]) -> List[Dict[str, Any]]:
    return [{"station": st, "arrival": arr, "departure": dep} for st, arr, dep in pairs]


def _linear_stops(stations: List[str], dep_start: str, arr_end: str) -> List[Dict[str, Any]]:
    to_min = lambda t: int(t.split(":")[0]) * 60 + int(t.split(":")[1])
    to_str = lambda m: f"{(m % 1440) // 60:02d}:{(m % 1440) % 60:02d}"
    if len(stations) == 1:
        return [{"station": stations[0], "arrival": None, "departure": dep_start}]
    s_min, e_min = to_min(dep_start), to_min(arr_end)
    if e_min < s_min:
        e_min += 1440
    span = max(1, e_min - s_min)
    out = []
    for i, st in enumerate(stations):
        if i == 0:
            out.append({"station": st, "arrival": None, "departure": dep_start})
        elif i == len(stations) - 1:
            out.append({"station": st, "arrival": arr_end, "departure": None})
        else:
            t_arr = s_min + (span * i) // len(stations)
            out.append({"station": st, "arrival": to_str(t_arr), "departure": to_str(min(e_min, t_arr + 1))})
    return out


def _mk_train(
    num: str, name: str, cat: str, dep: str, arr: str,
    stations: Optional[List[str]] = None, stops: Optional[List[Dict[str, Any]]] = None,
    unseated: Optional[bool] = None, cars: Optional[List[Dict[str, Any]]] = None,
    route_code: Optional[str] = None, route: Optional[str] = None, message: Optional[str] = None,
    effective_from: str = "2026-10-10",
) -> Dict[str, Any]:
    un = is_unseated_train(num) if unseated is None else unseated
    st_list = stations or [s["station"] for s in (stops or [])] or ["Краснодар-1", "Тимашевская-1"]
    d: Dict[str, Any] = {
        "number": num, "name": name, "category": cat,
        "route": route or f"{st_list[0]}-{st_list[-1]}",
        "message": message or f"{st_list[0]} — {st_list[-1]}",
        "unseated": un, "cancelled": False, "effective_from": effective_from,
        "stops": stops if stops is not None else _linear_stops(st_list, dep, arr),
        "consist": cars if cars is not None else (make_emu_consist(8) if un else make_consist(21)),
    }
    if route_code:
        d["route_code"] = route_code
    return d


def build_db() -> Dict[str, Any]:
    kx_trains: List[Dict[str, Any]] = [
        _mk_train(
            "133Ч", "СОЮЗ", "Международные", "09:03", "11:09",
            stops=_stops_from_pairs([
                ("Москва-Пассажирская-Киевская", None, "09:03"),
                ("Апрелевка", "09:41", "09:43"),
                ("Бекасово-1", "09:49", "09:51"),
                ("Малоярославец", "10:15", "10:17"),
                ("Калуга-2", "10:42", "10:44"),
                ("Сухиничи-Главные", "11:09", None),
            ]),
            unseated=False, cars=make_consist(21), route="Минск-Москва", message="Москва-Сухиничи",
        ),
        _mk_train(
            "134Ч", "СОЮЗ", "Международные", "13:09", "15:21",
            stops=_stops_from_pairs([
                ("Сухиничи-Главные", None, "13:09"),
                ("Калуга-2", "13:37", "13:39"),
                ("Малоярославец", "14:04", "14:06"),
                ("Бекасово-1", "14:34", "14:36"),
                ("Апрелевка", "14:43", "14:45"),
                ("Москва-Пассажирская-Киевская", "15:21", None),
            ]),
            unseated=False, cars=make_consist(21), route="Москва-Минск", message="Сухиничи-Москва",
        ),
    ]
    kx_specs = [
        ("65", "Содружество", "Международные", "15:36", "17:40", KX_MAIN_FWD),
        ("66", "Содружество", "Международные", "18:15", "20:26", KX_MAIN_REV),
        ("5102", "Технический", "Региональные", "18:22", "18:46", KX_MAIN_FWD[-5:]),
        ("5101", "Технический", "Региональные", "17:08", "17:32", KX_MAIN_REV[:5]),
        ("126", "Скорый", "Межрегиональные", "16:10", "18:22", KX_MAIN_REV),
        ("171", "Скорый", "Межрегиональные", "19:52", "21:38", KX_MAIN_FWD[:18]),
        ("172", "Скорый", "Межрегиональные", "14:38", "16:24", KX_MAIN_REV[-18:]),
        ("125", "Скорый", "Межрегиональные", "17:34", "19:40", KX_MAIN_FWD),
        ("296", "Двухэтажный", "Эконом-класса", "15:00", "17:22", KX_MAIN_REV),
        ("295", "Двухэтажный", "Эконом-класса", "18:38", "20:54", KX_MAIN_FWD),
        ("563", "Пассажирский", "Эконом-класса", "16:40", "19:14", KX_MAIN_FWD),
        ("564", "Пассажирский", "Эконом-класса", "16:26", "19:08", KX_MAIN_REV),
        ("741", "Иван Паристый", "Бизнес-класса", "14:38", "16:44", KX_MAIN_FWD),
        ("742", "Иван Паристый", "Бизнес-класса", "17:35", "19:46", KX_MAIN_REV),
        ("744", "Иван Паристый", "Бизнес-класса", "15:54", "18:06", KX_MAIN_REV),
        ("743", "Иван Паристый", "Бизнес-класса", "19:22", "21:28", KX_MAIN_FWD),
        ("749", "Аврора", "Бизнес-класса", "15:58", "18:00", KX_MAIN_FWD),
        ("750", "Аврора", "Бизнес-класса", "18:50", "20:58", KX_MAIN_REV),
        ("7141", "Аэроэкспресс", "Пригородные электропоезда", "15:00", "15:35", ["Москва-Пассажирская-Киевская", "Очаково", "Внуково", "а/п Внуково"]),
        ("7142", "Аэроэкспресс", "Пригородные электропоезда", "16:00", "16:35", ["а/п Внуково", "Внуково", "Очаково", "Москва-Пассажирская-Киевская"]),
        ("7143", "Аэроэкспресс", "Пригородные электропоезда", "17:00", "17:35", ["Москва-Пассажирская-Киевская", "Очаково", "Внуково", "а/п Внуково"]),
        ("7144", "Аэроэкспресс", "Пригородные электропоезда", "18:00", "18:35", ["а/п Внуково", "Внуково", "Очаково", "Москва-Пассажирская-Киевская"]),
        ("7145", "Аэроэкспресс", "Пригородные электропоезда", "19:00", "19:35", ["Москва-Пассажирская-Киевская", "Очаково", "Внуково", "а/п Внуково"]),
        ("7146", "Аэроэкспресс", "Пригородные электропоезда", "20:00", "20:35", ["а/п Внуково", "Внуково", "Очаково", "Москва-Пассажирская-Киевская"]),
        ("7005", "Фирменный экспресс", "Пригородные электропоезда", "16:12", "17:46", KX_MAIN_FWD[:18]),
        ("7006", "Фирменный экспресс", "Пригородные электропоезда", "18:22", "19:58", KX_MAIN_REV[-18:]),
        ("7191", "РЭКС", "Пригородные электропоезда", "18:20", "19:37", KX_MAIN_FWD[:15]),
        ("7192", "РЭКС", "Пригородные электропоезда", "16:20", "17:40", KX_MAIN_REV[-15:]),
        ("6018", "Пригородный ЭП", "Городские", "14:56", "15:18", KX_MAIN_REV[-6:]),
        ("6019", "Пригородный ЭП", "Городские", "15:48", "16:08", KX_MAIN_FWD[:6]),
        ("6020", "Пригородный ЭП", "Городские", "19:50", "20:12", KX_MAIN_REV[-6:]),
        ("6021", "Пригородный ЭП", "Городские", "19:12", "19:32", KX_MAIN_FWD[:6]),
        ("6501", "Пригородный ЭП", "Пригородные электропоезда", "15:40", "16:30", KX_MAIN_FWD[:9]),
        ("6502", "Пригородный ЭП", "Пригородные электропоезда", "14:40", "15:36", KX_MAIN_REV[-9:]),
        ("6503", "Пригородный ЭП", "Пригородные электропоезда", "16:22", "17:12", KX_MAIN_FWD[:9]),
        ("6504", "Пригородный ЭП", "Пригородные электропоезда", "15:10", "16:06", KX_MAIN_REV[-9:]),
        ("6505", "Пригородный ЭП", "Пригородные электропоезда", "17:17", "18:08", KX_MAIN_FWD[:9]),
        ("6506", "Пригородный ЭП", "Пригородные электропоезда", "16:20", "17:16", KX_MAIN_REV[-9:]),
        ("6507", "Пригородный ЭП", "Пригородные электропоезда", "17:43", "18:33", KX_MAIN_FWD[:9]),
        ("6508", "Пригородный ЭП", "Пригородные электропоезда", "17:10", "18:06", KX_MAIN_REV[-9:]),
        ("6509", "Пригородный ЭП", "Пригородные электропоезда", "19:05", "19:55", KX_MAIN_FWD[:9]),
        ("6510", "Пригородный ЭП", "Пригородные электропоезда", "17:55", "18:51", KX_MAIN_REV[-9:]),
        ("6511", "Пригородный ЭП", "Пригородные электропоезда", "20:14", "21:04", KX_MAIN_FWD[:9]),
        ("6512", "Пригородный ЭП", "Пригородные электропоезда", "18:50", "19:46", KX_MAIN_REV[-9:]),
        ("6513", "Пригородный ЭП", "Пригородные электропоезда", "20:42", "21:32", KX_MAIN_FWD[:9]),
        ("6514", "Пригородный ЭП", "Пригородные электропоезда", "19:26", "20:22", KX_MAIN_REV[-9:]),
        ("6516", "Пригородный ЭП", "Пригородные электропоезда", "20:32", "21:28", KX_MAIN_REV[-9:]),
        ("6101", "Пригородный ЭП", "Пригородные электропоезда", "14:50", "16:58", KX_MAIN_FWD[:18]),
        ("6102", "Пригородный ЭП", "Пригородные электропоезда", "14:48", "16:58", KX_MAIN_REV[-18:]),
        ("6103", "Пригородный ЭП", "Пригородные электропоезда", "18:00", "20:08", KX_MAIN_FWD[:18]),
        ("6104", "Пригородный ЭП", "Пригородные электропоезда", "17:18", "19:28", KX_MAIN_REV[-18:]),
        ("6251", "Пригородный ЭП", "Пригородные электропоезда", "15:26", "16:00", KX_MAIN_FWD[:7]),
        ("6252", "Пригородный ЭП", "Пригородные электропоезда", "16:24", "17:04", KX_MAIN_REV[-7:]),
        ("6253", "Пригородный ЭП", "Пригородные электропоезда", "17:27", "18:01", KX_MAIN_FWD[:7]),
        ("6254", "Пригородный ЭП", "Пригородные электропоезда", "18:38", "19:18", KX_MAIN_REV[-7:]),
        ("6255", "Пригородный ЭП", "Пригородные электропоезда", "19:49", "20:23", KX_MAIN_FWD[:7]),
        ("6256", "Пригородный ЭП", "Пригородные электропоезда", "20:34", "21:14", KX_MAIN_REV[-7:]),
        ("6401", "Пригородный ЭП", "Пригородные электропоезда", "15:08", "16:09", KX_MAIN_FWD[:11]),
        ("6402", "Пригородный ЭП", "Пригородные электропоезда", "14:38", "15:45", KX_MAIN_REV[-11:]),
        ("6403", "Пригородный ЭП", "Пригородные электропоезда", "16:17", "17:20", KX_MAIN_FWD[:11]),
        ("6404", "Пригородный ЭП", "Пригородные электропоезда", "15:40", "16:47", KX_MAIN_REV[-11:]),
        ("6405", "Пригородный ЭП", "Пригородные электропоезда", "17:08", "18:11", KX_MAIN_FWD[:11]),
        ("6406", "Пригородный ЭП", "Пригородные электропоезда", "17:56", "19:03", KX_MAIN_REV[-11:]),
        ("6407", "Пригородный ЭП", "Пригородные электропоезда", "18:26", "19:23", KX_MAIN_FWD[:11]),
        ("6408", "Пригородный ЭП", "Пригородные электропоезда", "19:43", "20:50", KX_MAIN_REV[-11:]),
        ("6409", "Пригородный ЭП", "Пригородные электропоезда", "19:34", "20:33", KX_MAIN_FWD[:11]),
        ("6301", "Пригородный ЭП", "Пригородные электропоезда", "15:20", "17:01", KX_MAIN_FWD[:15]),
        ("6302", "Пригородный ЭП", "Пригородные электропоезда", "14:42", "16:33", KX_MAIN_REV[-15:]),
        ("6303", "Пригородный ЭП", "Пригородные электропоезда", "16:50", "18:25", KX_MAIN_FWD[:15]),
        ("6304", "Пригородный ЭП", "Пригородные электропоезда", "17:15", "18:56", KX_MAIN_REV[-15:]),
        ("6305", "Пригородный ЭП", "Пригородные электропоезда", "20:04", "21:39", KX_MAIN_FWD[:15]),
        ("6306", "Пригородный ЭП", "Пригородные электропоезда", "19:55", "21:36", KX_MAIN_REV[-15:]),
        ("6223", "Пригородный ЭП", "Пригородные электропоезда", "20:34", "21:31", KX_MAIN_FWD[:10]),
        ("6224", "Пригородный ЭП", "Пригородные электропоезда", "15:08", "16:10", KX_MAIN_REV[-10:]),
        ("6131", "Пригородный ЭП", "Пригородные электропоезда", "16:40", "17:25", KX_MAIN_REV[:6]),
        ("6132", "Пригородный ЭП", "Пригородные электропоезда", "15:20", "16:05", KX_MAIN_FWD[-6:]),
        ("6133", "Пригородный ЭП", "Пригородные электропоезда", "17:50", "18:35", KX_MAIN_REV[:6]),
        ("6134", "Пригородный ЭП", "Пригородные электропоезда", "17:45", "18:30", KX_MAIN_FWD[-6:]),
        ("6135", "Пригородный ЭП", "Пригородные электропоезда", "20:00", "20:45", KX_MAIN_REV[:6]),
        ("6136", "Пригородный ЭП", "Пригородные электропоезда", "19:00", "19:45", KX_MAIN_FWD[-6:]),
        ("7631", "Резервный", "Региональные", "18:55", "19:05", ["Калуга-2", "Воротынск"]),
        ("7632", "Резервный", "Региональные", "17:25", "17:35", ["Воротынск", "Калуга-2"]),
        ("7691", "Резервный", "Региональные", "21:02", "21:14", KX_MAIN_FWD[:3]),
        ("7692", "Резервный", "Региональные", "17:34", "17:48", KX_MAIN_REV[-3:]),
        ("7741", "Резервный", "Региональные", "14:40", "14:55", KX_MAIN_FWD[5:9]),
        ("7742", "Резервный", "Региональные", "21:15", "21:30", KX_MAIN_REV[-9:-5]),
        ("7743", "Резервный", "Региональные", "15:04", "15:24", KX_MAIN_FWD[8:11]),
        ("7744", "Резервный", "Региональные", "16:38", "16:54", KX_MAIN_REV[-11:-8]),
        ("7746", "Резервный", "Региональные", "18:40", "18:56", KX_MAIN_REV[-11:-8]),
    ]
    for num, name, cat, dep, arr, st_list in kx_specs:
        kx_trains.append(_mk_train(num, name, cat, dep, arr, stations=st_list, effective_from="2026-10-10"))

    kuban_trains: List[Dict[str, Any]] = [
        _mk_train("6703", "Кубань", "Пригородные электропоезда", "09:37", "11:00", stations=KUBAN_6703_STOPS, unseated=True, cars=make_emu_consist(8), route_code="29", effective_from="2026-08-05"),
        _mk_train("6704", "Кубань", "Пригородные электропоезда", "07:10", "08:29", stations=KUBAN_6704_STOPS, unseated=True, cars=make_emu_consist(8), route_code="29", effective_from="2026-08-05"),
    ]
    kuban_specs = [
        ("29", "Премиум", "Межрегиональные", "06:37", "08:46", KUBAN_MAIN_FWD),
        ("30", "Премиум", "Межрегиональные", "09:43", "11:55", KUBAN_MAIN_REV),
        ("35", "Северная Пальмира", "Эконом-класса", "09:20", "11:29", KUBAN_MAIN_FWD),
        ("36", "Северная Пальмира", "Эконом-класса", "12:20", "14:32", KUBAN_MAIN_REV),
        ("91", "Таврия", "Межрегиональные", "11:00", "13:12", KUBAN_MAIN_FWD),
        ("92", "Таврия", "Межрегиональные", "07:38", "09:53", KUBAN_MAIN_REV),
        ("103", "Двухэтажный", "Эконом-класса", "08:38", "10:50", KUBAN_MAIN_FWD),
        ("104", "Двухэтажный", "Эконом-класса", "10:32", "12:47", KUBAN_MAIN_REV),
        ("107", "Ночной экспресс", "Бизнес-класса", "07:18", "09:45", KUBAN_MAIN_FWD),
        ("108", "Ночной экспресс", "Бизнес-класса", "14:30", "17:00", KUBAN_MAIN_REV),
        ("151", "Двухэтажный", "Эконом-класса", "13:43", "16:00", KUBAN_MAIN_FWD),
        ("152", "Двухэтажный", "Эконом-класса", "11:40", "14:02", KUBAN_MAIN_REV),
        ("173", "Таврия", "Межрегиональные", "11:18", "13:33", KUBAN_MAIN_FWD),
        ("174", "Таврия", "Межрегиональные", "08:04", "10:22", KUBAN_MAIN_REV),
        ("215", "Пассажирский", "Эконом-класса", "12:05", "14:56", KUBAN_MAIN_FWD),
        ("216", "Пассажирский", "Эконом-класса", "13:02", "15:56", KUBAN_MAIN_REV),
        ("303", "Пассажирский", "Эконом-класса", "14:12", "16:41", KUBAN_MAIN_FWD),
        ("304", "Пассажирский", "Эконом-класса", "06:44", "09:16", KUBAN_MAIN_REV),
        ("471", "Пассажирский", "Эконом-класса", "08:54", "11:49", KUBAN_MAIN_FWD),
        ("472", "Пассажирский", "Эконом-класса", "11:55", "14:54", KUBAN_MAIN_REV),
        ("545", "Пассажирский", "Эконом-класса", "07:04", "10:00", KUBAN_MAIN_FWD),
        ("546", "Пассажирский", "Эконом-класса", "13:40", "16:39", KUBAN_MAIN_REV),
        ("577", "Пассажирский", "Эконом-класса", "14:30", "17:36", KUBAN_MAIN_FWD[:7]),
        ("578", "Пассажирский", "Эконом-класса", "09:10", "12:21", KUBAN_MAIN_REV[-7:]),
        ("637", "Пригородный", "Региональные", "16:20", "17:22", KUBAN_MAIN_FWD[:7]),
        ("638", "Пригородный", "Региональные", "06:50", "07:50", KUBAN_MAIN_REV[-7:]),
        ("641", "Пригородный", "Региональные", "06:45", "08:19", KUBAN_MAIN_REV[-8:]),
        ("642", "Пригородный", "Региональные", "15:45", "17:21", KUBAN_MAIN_FWD[:8]),
        ("6701", "Кубань", "Пригородные электропоезда", "07:27", "08:50", KUBAN_6703_STOPS),
        ("6702", "Кубань", "Пригородные электропоезда", "09:14", "10:45", KUBAN_6704_STOPS),
        ("6705", "Кубань", "Пригородные электропоезда", "12:52", "14:15", KUBAN_6703_STOPS),
        ("6706", "Кубань", "Пригородные электропоезда", "15:08", "16:27", KUBAN_6704_STOPS),
        ("6707", "Кубань", "Пригородные электропоезда", "15:00", "16:23", KUBAN_6704_STOPS),
        ("6708", "Кубань", "Пригородные электропоезда", "12:48", "14:22", KUBAN_6703_STOPS),
        ("6761", "Кубань", "Пригородные электропоезда", "07:40", "09:28", KUBAN_MAIN_FWD[6:]),
        ("6762", "Кубань", "Пригородные электропоезда", "09:50", "11:42", KUBAN_MAIN_REV[:-6]),
        ("6763", "Кубань", "Пригородные электропоезда", "12:20", "14:08", KUBAN_MAIN_FWD[6:]),
        ("6764", "Кубань", "Пригородные электропоезда", "14:45", "16:37", KUBAN_MAIN_REV[:-6]),
        ("6801", "Кубань", "Пригородные электропоезда", "08:14", "08:47", KUBAN_6703_STOPS[:9]),
        ("6802", "Кубань", "Пригородные электропоезда", "09:02", "09:33", KUBAN_6704_STOPS[-9:]),
        ("6803", "Кубань", "Пригородные электропоезда", "11:43", "12:16", KUBAN_6703_STOPS[:9]),
        ("6804", "Кубань", "Пригородные электропоезда", "12:35", "13:06", KUBAN_6704_STOPS[-9:]),
        ("6805", "Кубань", "Пригородные электропоезда", "16:02", "16:35", KUBAN_6703_STOPS[:9]),
        ("6806", "Кубань", "Пригородные электропоезда", "16:50", "17:21", KUBAN_6704_STOPS[-9:]),
        ("6291", "Кубань", "Пригородные электропоезда", "07:53", "11:19", KUBAN_MAIN_FWD),
        ("6292", "Кубань", "Пригородные электропоезда", "12:30", "15:42", KUBAN_MAIN_REV),
        ("6293", "Кубань", "Пригородные электропоезда", "12:25", "15:34", KUBAN_MAIN_FWD),
        ("6294", "Кубань", "Пригородные электропоезда", "08:27", "11:39", KUBAN_MAIN_REV),
        ("7721", "Резервный", "Региональные", "16:40", "17:00", ["Тимашевская-1", "Брюховецкая"]),
        ("7722", "Резервный", "Региональные", "06:40", "07:00", ["Брюховецкая", "Тимашевская-1"]),
    ]
    for num, name, cat, dep, arr, st_list in kuban_specs:
        un = is_unseated_train(num)
        kuban_trains.append(_mk_train(
            num, name, cat, dep, arr, stations=st_list, unseated=un,
            cars=make_emu_consist(8) if un else make_consist(21),
            route_code="29", effective_from="2026-08-05",
        ))

    return {
        "sections": {
            "kiev_course": {"title": "Киевский ход", "active": True, "trains": kx_trains},
            "kuban": {"title": "Кубань", "active": True, "trains": kuban_trains},
            "uspensk": {"title": "Успенск", "active": False, "trains": []},
            "chernyshevsk": {"title": "Чернышевск", "active": False, "trains": []},
        }
    }


class Store:
    def __init__(self) -> None:
        self.cloud_ready = False
        self.admin_key = ""
        self.last_cloud_error = ""
        os.makedirs(DATA_DIR, exist_ok=True)
        if not os.path.exists(DB_FILE):
            self.db = build_db()
            self._save_db_local()
        else:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                self.db = json.load(f)
            self._migrate()
        if not os.path.exists(TICKETS_FILE):
            self.tickets: List[Dict[str, Any]] = []
            self._save_tickets_local()
        else:
            with open(TICKETS_FILE, "r", encoding="utf-8") as f:
                self.tickets = json.load(f)
        self.connect_cloud()

    def _migrate(self) -> None:
        changed = False
        secs = self.db.setdefault("sections", {})
        fresh = build_db()["sections"]
        for key in ("kiev_course", "kuban"):
            if key not in secs:
                secs[key] = fresh[key]
                changed = True
        for t in self.trains():
            t.setdefault("cancelled", False)
            t["unseated"] = t.get("unseated", is_unseated_train(t.get("number", "")))
            digits = "".join(c for c in t.get("number", "") if c.isdigit())
            if not t["unseated"] and digits in ("133", "134") and len(t.get("consist", [])) != 21:
                t["consist"] = make_consist(21)
                changed = True
            elif t["unseated"] and not t.get("consist"):
                t["consist"] = make_emu_consist(8)
                changed = True
            for idx, c in enumerate(t.get("consist", [])):
                if "car_label" not in c and not t["unseated"]:
                    is_pk = (idx + 1) in PK_DEFAULT
                    c["car_type"], c["car_label"] = ("ПК+", "Купейный(ПК+)") if is_pk else ("К", "Купейный(К)")
                    changed = True
        if changed:
            self.save_db()

    def _save_db_local(self) -> None:
        with open(DB_FILE, "w", encoding="utf-8") as f:
            json.dump(self.db, f, ensure_ascii=False, indent=2)

    def _save_tickets_local(self) -> None:
        with open(TICKETS_FILE, "w", encoding="utf-8") as f:
            json.dump(self.tickets, f, ensure_ascii=False, indent=2)

    def cloud_request(self, action: str, payload: Optional[Dict[str, Any]] = None, admin: bool = False) -> Dict[str, Any]:
        url = f"{TERMINAL_API_URL}?action={action}"
        headers = {
            "apikey": TERMINAL_ANON_KEY,
            "Authorization": f"Bearer {TERMINAL_ANON_KEY}",
            "Content-Type": "application/json",
        }
        if admin:
            headers["x-terminal-admin"] = self.admin_key
        data = None
        method = "GET"
        if payload is not None:
            body = {"action": action, **payload}
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            method = "POST"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {detail[:400]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Нет соединения с Supabase: {exc.reason}") from exc

    def connect_cloud(self) -> None:
        if not sys.stdin.isatty():
            self.last_cloud_error = "Интерактивный ввод ключа недоступен."
            return
        try:
            credential_path = _credential_path()
            try:
                self.admin_key = load_saved_admin_key()
            except Exception as load_exc:
                self.admin_key = ""
                sys.stdout.write(f"Не удалось прочитать сохранённый ключ ({credential_path}): {load_exc}\\n")
            if self.admin_key:
                sys.stdout.write(f"Используется сохранённый ключ Windows: {credential_path}\\n")
            else:
                sys.stdout.write(f"Хранилище ключа: {credential_path}\\n")
                self.admin_key = input("Ключ администратора Terminal (вставка Ctrl+V): ").strip()
            if not self.admin_key:
                self.last_cloud_error = "Ключ администратора не введён."
                return
            snapshot = self.cloud_request("admin_snapshot", {}, admin=True)
            if not isinstance(snapshot.get("db"), dict) or not isinstance(snapshot.get("tickets"), list):
                raise RuntimeError("Общая база вернула неполный ответ.")
            self.db = snapshot["db"]
            self.tickets = snapshot["tickets"]
            self._save_db_local()
            self._save_tickets_local()
            try:
                save_admin_key(self.admin_key)
                sys.stdout.write("Ключ сохранён в защищённом хранилище Windows.\\n")
            except Exception as save_exc:
                sys.stdout.write(f"Не удалось сохранить ключ: {save_exc}\\n")
            self.cloud_ready = True
            self.last_cloud_error = ""
        except Exception as exc:
            self.cloud_ready = False
            self.last_cloud_error = str(exc)
            sys.stdout.write(f"\n{FG_RED}ОБЛАЧНАЯ БАЗА НЕ ПОДКЛЮЧЕНА: {self.last_cloud_error}{RESET}\n")
            sys.stdout.write("Терминал откроется в режиме просмотра локальной копии. Продажа и редактор будут недоступны.\n")
            read_key()

    def refresh_cloud(self) -> None:
        if not self.cloud_ready:
            return
        try:
            snapshot = self.cloud_request("admin_snapshot", {}, admin=True)
            if isinstance(snapshot.get("db"), dict) and isinstance(snapshot.get("tickets"), list):
                self.db = snapshot["db"]
                self.tickets = snapshot["tickets"]
                self._save_db_local()
                self._save_tickets_local()
        except Exception as exc:
            self.cloud_ready = False
            self.last_cloud_error = str(exc)
            sys.stdout.write(f"\n{FG_RED}СВЯЗЬ С ОБЩЕЙ БАЗОЙ ПОТЕРЯНА: {self.last_cloud_error}{RESET}\n")
            read_key()

    def save_db(self) -> None:
        self._save_db_local()
        if self.cloud_ready:
            try:
                self.cloud_request("save_catalog", {"db": self.db}, admin=True)
                self.last_cloud_error = ""
            except Exception as exc:
                self.cloud_ready = False
                self.last_cloud_error = str(exc)
                sys.stdout.write(f"\n{FG_RED}НЕ УДАЛОСЬ СОХРАНИТЬ В ОБЩУЮ БАЗУ: {self.last_cloud_error}{RESET}\n")
                read_key()

    def save_tickets(self) -> None:
        self._save_tickets_local()

    def issue_ticket(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if not self.cloud_ready:
            raise RuntimeError("Общая база не подключена. Продажа отменена.")
        result = self.cloud_request("issue_ticket", {"record": record}, admin=True)
        ticket = result.get("ticket")
        if not isinstance(ticket, dict) or not ticket.get("ticket_number"):
            raise RuntimeError("Сервер не вернул номер билета.")
        return ticket

    def trains(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for sec in self.db.get("sections", {}).values():
            out.extend(sec.get("trains", []))
        return out

    def find_train(self, raw_num: str) -> Optional[Dict[str, Any]]:
        q = raw_num.strip().upper()
        for t in self.trains():
            if t["number"].upper() == q:
                return t
        digits = "".join(c for c in q if c.isdigit())
        return next((t for t in self.trains() if digits and "".join(c for c in t["number"] if c.isdigit()) == digits), None)

    def is_busy(self, train_num: str, date_str: str, car_no: int, seat: int, o_idx: int, d_idx: int) -> bool:
        for tk in self.tickets:
            if tk.get("train_number") != train_num or tk.get("departure_date") != date_str:
                continue
            if tk.get("car_number") != car_no:
                continue
            seats = tk.get("seats_list") or [tk.get("seat_number")]
            if not any(x is not None and int(x) == seat for x in seats):
                continue
            if max(o_idx, int(tk.get("origin_index", 0))) < min(d_idx, int(tk.get("dest_index", 999))):
                return True
        return False


def _apply_car_type(car: Dict[str, Any], raw_type: str) -> None:
    t = raw_type.strip().upper()
    if t in ("ПК+", "ПК"):
        car["car_type"], car["car_label"] = "ПК+", "Купейный(ПК+)"
        car["seats_count"] = car.get("seats_count") or 36
    elif t == "ЭП":
        car["car_type"], car["car_label"], car["seats_count"] = "ЭП", "Электропоезд", 0
    else:
        car["car_type"], car["car_label"] = "К", "Купейный(К)"
        car["seats_count"] = car.get("seats_count") or 36


def edit_consist(store: Store, train: Dict[str, Any]) -> None:
    cars, idx = train["consist"], 0
    while True:
        clear()
        sys.stdout.write(f"ПОЕЗД {train['number']} {train['name']} | {'БЕЗ МЕСТ' if train.get('unseated') else 'С МЕСТАМИ'} | ВАГОНОВ: {len(cars)}\n\n")
        for i, c in enumerate(cars):
            sel = REVERSE if i == idx else ""
            sys.stdout.write(f"{sel} №{c['car_number']}  {c.get('car_label', c.get('car_type'))}  мест: {c['seats_count']} {RESET}\n")
        sys.stdout.write("\nUP/DOWN  N кол-во  P пресет ПК+(1,3,9,21)  T тип  S места  A +вагон  D -вагон  U без мест  ESC\n")
        k = read_key().upper()
        if k == "ESC":
            break
        if k == "UP" and cars:
            idx = (idx - 1) % len(cars)
        elif k == "DOWN" and cars:
            idx = (idx + 1) % len(cars)
        elif k == "N" and (raw := ask("Вагонов (1-24):")).isdigit():
            cnt = max(1, min(24, int(raw)))
            train["consist"] = make_emu_consist(cnt) if train.get("unseated") else make_consist(cnt)
            cars, idx = train["consist"], 0
            store.save_db()
        elif k == "P":
            pk_raw = ask("Номера ПК+ через запятую (ENTER = 1,3,9,21):", allow_empty=True)
            pk = tuple(int(x) for x in pk_raw.split(",") if x.strip().isdigit()) if pk_raw else PK_DEFAULT
            train["consist"] = make_consist(len(cars) or 21, pk)
            cars = train["consist"]
            store.save_db()
        elif k == "A":
            t_in = (ask("Тип (ПК+/К/ЭП):", allow_empty=True) or "К").upper()
            s_in = ask("Мест (ENTER = 36/0):", allow_empty=True)
            car = {"car_number": len(cars) + 1, "car_type": "К", "car_label": "Купейный(К)", "seats_count": int(s_in) if s_in.isdigit() else (0 if t_in == "ЭП" else 36)}
            _apply_car_type(car, t_in)
            cars.append(car); renumber_consist(cars); idx = len(cars) - 1; store.save_db()
        elif k == "D" and cars:
            cars.pop(idx); renumber_consist(cars); idx = max(0, min(idx, len(cars) - 1)); store.save_db()
        elif k == "T" and cars and (t_in := ask("Тип (ПК+/К/ЭП):")):
            _apply_car_type(cars[idx], t_in); store.save_db()
        elif k == "S" and cars and (s_in := ask("Мест:")).isdigit():
            cars[idx]["seats_count"] = int(s_in); store.save_db()
        elif k == "U":
            train["unseated"] = not bool(train.get("unseated")); store.save_db()


def station_schedule(store: Store) -> None:
    clear()
    st_q = ask("Станция (часть названия):").lower()
    rows = []
    for t in store.trains():
        for i, s in enumerate(t.get("stops", [])):
            if st_q in s["station"].lower():
                rows.append((s.get("arrival") or s.get("departure") or "00:00", t, s, i))
    rows.sort(key=lambda x: x[0])
    clear()
    sys.stdout.write(f"РАСПИСАНИЕ ПО СТАНЦИИ: {st_q.upper()} ({len(rows)})\n\n")
    for _, t, s, _ in rows:
        flag = f" {FG_RED}[СНЯТ]{RESET}" if t.get("cancelled") else ""
        sys.stdout.write(f"{s.get('arrival') or '--:--'} -> {s.get('departure') or '--:--'}  №{t['number']} {t['name']} ({s['station']}){flag}\n")
    read_key()


def admin_menu(store: Store) -> None:
    if not store.cloud_ready:
        clear()
        sys.stdout.write(f"{FG_RED}АДМИНКА НЕДОСТУПНА: нет подключения к общей базе Terminal.{RESET}\n")
        read_key()
        return
    while True:
        clear()
        sys.stdout.write("1 создать поезд  2 удалить  3 состав  4 расписание по станции  5 снять/вернуть с рейса  6 билеты  7 ОБНОВИТЬ  ESC\n")
        k = read_key().upper()
        if k == "ESC":
            break
        if k == "1":
            sec = ask("Раздел (kiev_course/kuban):", allow_empty=True) or "kuban"
            sec = sec if sec in store.db["sections"] else "kiev_course"
            num = ask("Номер:").upper()
            name = ask("Название:", allow_empty=True) or "Пассажирский"
            cat = ask("Категория:", allow_empty=True) or ("Пригородные электропоезда" if is_unseated_train(num) else "Международные")
            dep = ask("Отправление (ЧЧ:ММ):", allow_empty=True) or "09:00"
            arr = ask("Прибытие (ЧЧ:ММ):", allow_empty=True) or "11:00"
            st_raw = ask("Станции через запятую:", allow_empty=True)
            stations = [x.strip() for x in st_raw.split(",") if x.strip()] or ["Краснодар-1", "Тимашевская-1"]
            unseated = is_unseated_train(num) or confirm_enter_esc("Сделать поезд БЕЗ МЕСТ (электричка)?")
            if unseated:
                cnt = int(ask("Вагонов ЭП (по умолч. 8):", allow_empty=True) or "8")
                cars = make_emu_consist(max(1, cnt))
            else:
                cnt = int(ask("Вагонов (по умолч. 21):", allow_empty=True) or "21")
                pk_raw = ask("ПК+ вагоны (ENTER = 1,3,9,21):", allow_empty=True)
                pk = tuple(int(x) for x in pk_raw.split(",") if x.strip().isdigit()) if pk_raw else PK_DEFAULT
                cars = make_consist(max(1, cnt), pk)
            tr = _mk_train(num, name, cat, dep, arr, stations=stations, unseated=unseated, cars=cars, route_code="29" if sec == "kuban" else None)
            store.db["sections"][sec]["trains"].append(tr)
            store.save_db()
            if confirm_enter_esc("Открыть редактор состава?"):
                edit_consist(store, tr)
        elif k == "2":
            num = ask("Номер:").upper()
            for sec in store.db["sections"].values():
                sec["trains"] = [t for t in sec["trains"] if t["number"].upper() != num]
            store.save_db()
        elif k == "3":
            if tr := store.find_train(ask("Номер поезда:")):
                edit_consist(store, tr)
        elif k == "4":
            station_schedule(store)
        elif k == "5":
            if tr := store.find_train(ask("Номер поезда:")):
                tr["cancelled"] = not bool(tr.get("cancelled"))
                store.save_db()
                sys.stdout.write(f"\nСтатус {tr['number']}: {'СНЯТ С РЕЙСА' if tr['cancelled'] else 'В ГРАФИКЕ'}\n")
                read_key()
        elif k == "6":
            clear()
            for tk in store.tickets[-20:]:
                sys.stdout.write(f"{tk['ticket_number']}  {tk['train_number']}  {tk['departure_date']}  {tk['passenger_fio']}\n")
            read_key()
        elif k == "7":
            if confirm_enter_esc("Скачать обновление с GitHub и перезапустить?"):
                self_update()


def pick_car(store: Store, train: Dict[str, Any], date_str: str, o_idx: int, d_idx: int) -> Optional[int]:
    cars, idx = train["consist"], 0
    while True:
        clear()
        for i, c in enumerate(cars):
            busy = sum(1 for s in range(1, c["seats_count"] + 1) if store.is_busy(train["number"], date_str, c["car_number"], s, o_idx, d_idx))
            col = FG_RED if busy >= c["seats_count"] else (FG_YELLOW if busy > 0 else FG_GREEN)
            sys.stdout.write(f"{REVERSE if i == idx else ''} №{c['car_number']} {c.get('car_label', c.get('car_type'))} {col}[{busy}/{c['seats_count']}]{RESET}\n")
        k = read_key()
        if k in ("TAB", "DOWN"): idx = (idx + 1) % len(cars)
        elif k in ("SHIFT_TAB", "UP"): idx = (idx - 1) % len(cars)
        elif k == "ENTER": return idx
        elif k == "ESC": return None


def pick_seat(store: Store, train: Dict[str, Any], car_idx: int, date_str: str, o_idx: int, d_idx: int) -> Optional[int]:
    car = train["consist"][car_idx]
    total = int(car.get("seats_count", 36))
    if total <= 0: return None
    rows = [list(range(i, min(i + 4, total + 1))) for i in range(1, total + 1, 4)]
    r = c = 0
    while True:
        clear()
        sys.stdout.write(f"ВАГОН №{car['car_number']} {car.get('car_label', car.get('car_type'))}\n\n")
        for ri, row in enumerate(rows):
            parts = [f"{REVERSE if ri == r and ci == c else ''}{FG_RED if store.is_busy(train['number'], date_str, car['car_number'], s, o_idx, d_idx) else FG_GREEN}{s:02d}{RESET}" for ci, s in enumerate(row)]
            sys.stdout.write(f"К{ri + 1}  " + "  ".join(parts) + "\n")
        k = read_key()
        if k == "UP": r = (r - 1) % len(rows); c = min(c, len(rows[r]) - 1)
        elif k == "DOWN": r = (r + 1) % len(rows); c = min(c, len(rows[r]) - 1)
        elif k in ("LEFT", "SHIFT_TAB"): c = (c - 1) % len(rows[r])
        elif k in ("RIGHT", "TAB"): c = (c + 1) % len(rows[r])
        elif k == "ENTER" and not store.is_busy(train["number"], date_str, car["car_number"], rows[r][c], o_idx, d_idx): return rows[r][c]
        elif k == "ESC": return None


def sell_ticket(store: Store) -> None:
    if not store.cloud_ready:
        clear()
        sys.stdout.write(f"{FG_RED}ПРОДАЖА НЕДОСТУПНА: подключи общую базу Terminal.{RESET}\n")
        read_key()
        return
    clear()
    train = store.find_train(ask("ВВЕДИТЕ НОМЕР ПОЕЗДА:"))
    if not train:
        sys.stdout.write(f"\n{FG_RED}НЕ НАЙДЕН{RESET}\n"); read_key(); return
    if train.get("cancelled"):
        sys.stdout.write(f"\n{FG_RED}ПОЕЗД СНЯТ С РЕЙСА{RESET}\n"); read_key(); return
    unseated = is_unseated_train(train)
    col = CATEGORY_COLORS.get(train.get("category", ""), FG_WHITE)
    clear()
    sys.stdout.write(f"{col}{BOLD}{train['number']}{RESET}  {train['name']}  |  {train['route']}\n")
    if not confirm_enter_esc("ПОДТВЕРДИТЬ ПОЕЗД"): return
    stops = train["stops"]
    clear()
    for i, s in enumerate(stops):
        sys.stdout.write(f"{i + 1:02d}. {s['station']}  [{s.get('arrival') or '—'} - {s.get('departure') or '—'}]\n")
    o_idx = int(ask("СТАНЦИЯ ОТПРАВЛЕНИЯ:") or "0") - 1
    d_idx = int(ask("СТАНЦИЯ НАЗНАЧЕНИЯ:") or "0") - 1
    if not (0 <= o_idx < d_idx < len(stops)): return
    date_in = ask("ДАТА ГГГГ-ММ-ДД:", allow_empty=True) or datetime.date.today().isoformat()
    try: date_fmt = datetime.date.fromisoformat(date_in).strftime("%d.%m.%Y")
    except ValueError: return
    dep = stops[o_idx].get("departure") or stops[0].get("departure") or ""
    arr = stops[d_idx].get("arrival") or stops[-1].get("arrival") or ""
    if unseated:
        car_no = seat = None; car_label = ""
        seat_line = f"МЕСТО: БЕЗ МЕСТА (ВАГ: {len(train.get('consist', []))})"
        fio = (ask("Ф.И.О. (ENTER = БЕЗ ФИО):", allow_empty=True) or "БЕЗ ФИО").upper()
    else:
        car_idx = pick_car(store, train, date_fmt, o_idx, d_idx)
        if car_idx is None: return
        seat = pick_seat(store, train, car_idx, date_fmt, o_idx, d_idx)
        if seat is None: return
        fio = ask("Ф.И.О.:").upper()
        car = train["consist"][car_idx]; car_no = car["car_number"]
        car_label = car.get("car_label") or f"Купейный({car.get('car_type', 'К')})"
        seat_line = f"ВАГОН №{car_no} {car_label} | МЕСТО {seat}"
    if not confirm_enter_esc(f"ОФОРМИТЬ БИЛЕТ {fio} ({seat_line})?"): return
    record = {
        "ticket_number": "", "source": "terminal",
        "train_number": train["number"], "train_name": train["name"],
        "route": train["route"], "message": train["message"], "origin_station": stops[o_idx]["station"],
        "destination_station": stops[d_idx]["station"], "origin_index": o_idx, "dest_index": d_idx,
        "departure_date": date_fmt, "departure_time": dep, "arrival_time": arr, "car_number": car_no,
        "car_label": car_label, "seat_number": seat, "seats_list": [seat] if seat is not None else [],
        "seat_line": seat_line, "passenger_fio": fio,
    }
    try:
        record.update(store.issue_ticket(record))
    except Exception as exc:
        clear()
        sys.stdout.write(f"{FG_RED}ОШИБКА ОФОРМЛЕНИЯ: {exc}{RESET}\n")
        read_key()
        return
    store.tickets.append(record)
    store.save_tickets()
    clear(); sys.stdout.write(TICKET_TEMPLATE.format(**record)); read_key()


def main() -> None:
    init_cmd_style()
    store = Store()
    while True:
        store.refresh_cloud()
        clear()
        cloud_status = f"{FG_GREEN}ОБЛАКО OK{RESET}" if store.cloud_ready else f"{FG_RED}ОФЛАЙН{RESET}"
        sys.stdout.write(f"КАССА  {len(store.trains())}  |  БИЛЕТОВ {len(store.tickets)}  |  {cloud_status}\n\n1 ПРОДАЖА\n2 БИЛЕТ\n3 АДМИН\nESC ВЫХОД\n")
        k = read_key().upper()
        if k == "ESC": clear(); break
        if k == "1": sell_ticket(store)
        elif k == "2":
            no = ask("НОМЕР БИЛЕТА:")
            tk = next((x for x in store.tickets if x["ticket_number"] == no), None)
            clear(); sys.stdout.write(TICKET_TEMPLATE.format(**tk) if tk else "НЕ НАЙДЕН\n"); read_key()
        elif k == "3": admin_menu(store)


if __name__ == "__main__":
    main()
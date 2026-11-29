#!/usr/bin/env python3
"""
وب سرور HTTP سفارشی ساخته شده از ابتدا (From-Scratch HTTP Server)
------------------------------------------------------------------
این اسکریپت بدون استفاده از هیچ فریم‌ورک سطح بالایی (Flask/Django/
FastAPI) و حتی بدون ماژول داخلی http.server، یک وب سرور HTTP/1.1
را مستقیماً روی کتابخانه سطح پایین `socket` پیاده‌سازی می‌کند.

سرور به صورت زیر کار می‌کند:
 1) یک TCP socket باز و روی 127.0.0.1:8080 باند (bind) می‌شود.
 2) وارد حالت listen می‌شود و منتظر اتصالات ورودی می‌ماند.
 3) به ازای هر اتصال جدید، یک نخ (thread) جداگانه ساخته می‌شود تا
    درخواست‌های همزمان بدون بلاک شدن سرور مدیریت شوند.
 4) بایت‌های خام درخواست HTTP از سوکت خوانده و دستی parse می‌شوند
    (خط request-line، هدرها، و در صورت وجود body).
 5) بر اساس متد (GET/POST) و مسیر (path) پاسخ مناسب ساخته و به‌صورت
    بایت خام HTTP (status line + headers + body) به کلاینت نوشته می‌شود.

هشدار امنیتی: این سرور صرفاً برای اهداف آموزشی/توسعه محلی است و
برای استفاده در محیط production مناسب نیست (بدون TLS، بدون محافظت
کامل در برابر ورودی‌های مخرب، بدون مدیریت کامل edge-caseهای HTTP).
"""

import socket
import threading
import json
from datetime import datetime, timezone

# ------------------------------------------------------------------
# پیکربندی سرور
# ------------------------------------------------------------------
HOST = "127.0.0.1"
PORT = 8080
BUFFER_SIZE = 4096          # اندازه بافر خواندن از سوکت در هر tick
MAX_HEADER_SIZE = 65536     # سقف حجم هدرها برای جلوگیری از حملات ساده DoS
LISTEN_BACKLOG = 50         # حداکثر تعداد اتصالات صف‌شده قبل از accept

# صفحه HTML پیش‌فرض که برای درخواست‌های GET به مسیر "/" ارسال می‌شود
INDEX_HTML = """<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <title>وب سرور سفارشی</title>
    <style>
        body { font-family: Tahoma, Arial, sans-serif; background:#f4f6f8; margin:0; padding:40px; }
        .card { max-width:640px; margin:0 auto; background:#fff; border-radius:10px;
                padding:30px; box-shadow:0 2px 10px rgba(0,0,0,0.08); }
        h1 { color:#2c3e50; }
        code { background:#eef1f4; padding:2px 6px; border-radius:4px; }
        form { margin-top:20px; }
        input[type=text] { padding:8px; width:60%; }
        button { padding:8px 16px; background:#2c7be5; color:#fff; border:none; border-radius:6px; }
    </style>
</head>
<body>
    <div class="card">
        <h1>سرور HTTP دست‌ساز</h1>
        <p>این صفحه توسط یک سرور HTTP ساخته‌شده از پایه با ماژول <code>socket</code> پایتون سرو می‌شود؛
        هیچ فریم‌ورکی (Flask/Django/FastAPI) در کار نیست.</p>
        <p>یک درخواست POST آزمایشی به مسیر <code>/submit</code> بفرستید:</p>
        <form id="f">
            <input type="text" name="message" placeholder="پیام خود را بنویسید">
            <button type="submit">ارسال (POST)</button>
        </form>
        <pre id="out"></pre>
        <script>
        document.getElementById('f').addEventListener('submit', async (e) => {
            e.preventDefault();
            const msg = e.target.message.value;
            const res = await fetch('/submit', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({message: msg})
            });
            document.getElementById('out').textContent = await res.text();
        });
        </script>
    </div>
</body>
</html>"""


# ------------------------------------------------------------------
# تابع کمکی: ساخت یک پاسخ کامل HTTP به صورت بایت خام
# ------------------------------------------------------------------
def build_http_response(status_code: int, reason: str, body: bytes,
                         content_type: str = "text/html; charset=utf-8",
                         extra_headers: dict | None = None) -> bytes:
    """
    یک پاسخ خام HTTP/1.1 می‌سازد:
        HTTP/1.1 <status_code> <reason>\r\n
        Header-Name: value\r\n
        ...
        \r\n
        <body>
    توجه: طبق استاندارد HTTP، خط status و هر هدر با \r\n جدا می‌شوند و
    یک خط خالی (\r\n\r\n) پایان هدرها و شروع body را مشخص می‌کند.
    """
    headers = {
        "Content-Type": content_type,
        "Content-Length": str(len(body)),
        "Connection": "close",         # پس از هر پاسخ اتصال بسته می‌شود (ساده‌سازی)
        "Server": "CustomPySocketServer/1.0",
        "Date": datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT"),
    }
    if extra_headers:
        headers.update(extra_headers)

    status_line = f"HTTP/1.1 {status_code} {reason}\r\n"
    header_lines = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    response_head = (status_line + header_lines + "\r\n").encode("utf-8")

    return response_head + body


# ------------------------------------------------------------------
# تابع کمکی: خواندن کامل درخواست خام از سوکت (headers + body در صورت وجود)
# ------------------------------------------------------------------
def read_http_request(conn: socket.socket) -> bytes:
    """
    داده را به صورت تکه‌تکه (chunk) از سوکت می‌خواند تا زمانی که به
    جداکننده پایان هدرها (\r\n\r\n) برسد. سپس اگر هدر Content-Length
    وجود داشته باشد (مثلاً در POST)، بایت‌های باقی‌مانده‌ی body را هم
    می‌خواند.
    """
    raw_data = b""

    # مرحله ۱: خواندن تا رسیدن به پایان هدرها
    while b"\r\n\r\n" not in raw_data:
        chunk = conn.recv(BUFFER_SIZE)
        if not chunk:
            break  # کلاینت اتصال را بست
        raw_data += chunk
        if len(raw_data) > MAX_HEADER_SIZE:
            raise ValueError("اندازه هدرهای درخواست بیش از حد مجاز است.")

    if b"\r\n\r\n" not in raw_data:
        return raw_data  # درخواست ناقص/خالی

    header_part, _, body_start = raw_data.partition(b"\r\n\r\n")

    # مرحله ۲: اگر Content-Length مشخص شده، بقیه body را می‌خوانیم
    content_length = 0
    for line in header_part.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = 0
            break

    body = body_start
    while len(body) < content_length:
        chunk = conn.recv(BUFFER_SIZE)
        if not chunk:
            break
        body += chunk

    return header_part + b"\r\n\r\n" + body


# ------------------------------------------------------------------
# تابع کمکی: تجزیه (parse) درخواست خام HTTP به اجزای قابل استفاده
# ------------------------------------------------------------------
def parse_http_request(raw_request: bytes):
    """
    یک درخواست خام HTTP را به (method, path, http_version, headers, body) تجزیه می‌کند.
    فرمت خط اول درخواست (request-line) طبق استاندارد HTTP:
        METHOD /path HTTP/1.1
    و هر خط هدر بعدی به فرم:
        Header-Name: value
    """
    if not raw_request:
        raise ValueError("درخواست خالی است.")

    header_part, _, body = raw_request.partition(b"\r\n\r\n")
    lines = header_part.split(b"\r\n")

    request_line = lines[0].decode("utf-8", errors="replace")
    parts = request_line.split(" ")
    if len(parts) != 3:
        raise ValueError(f"خط درخواست نامعتبر است: {request_line!r}")

    method, path, http_version = parts

    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        key, sep, value = line.decode("utf-8", errors="replace").partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()

    return method.upper(), path, http_version, headers, body


# ------------------------------------------------------------------
# مدیریت هر اتصال کلاینت (این تابع در یک نخ جداگانه اجرا می‌شود)
# ------------------------------------------------------------------
def handle_client(conn: socket.socket, addr):
    client_repr = f"{addr[0]}:{addr[1]}"
    try:
        raw_request = read_http_request(conn)
        if not raw_request:
            return  # کلاینت بدون ارسال داده قطع کرده

        try:
            method, path, http_version, headers, body = parse_http_request(raw_request)
        except ValueError as e:
            # درخواست ناقص یا فرمت نامعتبر -> 400 Bad Request
            error_body = f"400 Bad Request: {e}".encode("utf-8")
            response = build_http_response(400, "Bad Request", error_body, "text/plain; charset=utf-8")
            conn.sendall(response)
            return

        print(f"[{client_repr}] {method} {path} {http_version}")

        # مسیریابی ساده بر اساس متد و مسیر (routing دستی)
        if method == "GET":
            response = handle_get(path)
        elif method == "POST":
            response = handle_post(path, headers, body)
        else:
            error_body = f"متد {method} پشتیبانی نمی‌شود.".encode("utf-8")
            response = build_http_response(405, "Method Not Allowed", error_body,
                                            "text/plain; charset=utf-8",
                                            extra_headers={"Allow": "GET, POST"})

        conn.sendall(response)

    except Exception as e:
        # هر خطای پیش‌بینی‌نشده -> 500 Internal Server Error
        try:
            error_body = f"500 Internal Server Error: {e}".encode("utf-8")
            response = build_http_response(500, "Internal Server Error", error_body,
                                            "text/plain; charset=utf-8")
            conn.sendall(response)
        except OSError:
            pass  # اتصال ممکن است از قبل بسته شده باشد
        print(f"[{client_repr}] خطا: {e}")

    finally:
        conn.close()


# ------------------------------------------------------------------
# مدیریت متد GET
# ------------------------------------------------------------------
def handle_get(path: str) -> bytes:
    # حذف query string احتمالی از مسیر (مثلاً /page?x=1 -> /page)
    clean_path = path.split("?", 1)[0]

    if clean_path in ("/", "/index", "/index.html"):
        body = INDEX_HTML.encode("utf-8")
        return build_http_response(200, "OK", body, "text/html; charset=utf-8")

    if clean_path == "/health":
        body = json.dumps({"status": "ok"}).encode("utf-8")
        return build_http_response(200, "OK", body, "application/json; charset=utf-8")

    # هر مسیر ناشناخته -> 404 Not Found
    not_found_html = f"""<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="UTF-8"><title>404</title></head>
<body><h1>404 - صفحه پیدا نشد</h1><p>مسیر «{clean_path}» روی این سرور وجود ندارد.</p></body></html>"""
    body = not_found_html.encode("utf-8")
    return build_http_response(404, "Not Found", body, "text/html; charset=utf-8")


# ------------------------------------------------------------------
# مدیریت متد POST
# ------------------------------------------------------------------
def handle_post(path: str, headers: dict, body: bytes) -> bytes:
    clean_path = path.split("?", 1)[0]

    if clean_path != "/submit":
        error_body = f"مسیر POST «{clean_path}» پشتیبانی نمی‌شود.".encode("utf-8")
        return build_http_response(404, "Not Found", error_body, "text/plain; charset=utf-8")

    content_type = headers.get("content-type", "")

    try:
        if "application/json" in content_type:
            # تجزیه بدنه JSON
            parsed = json.loads(body.decode("utf-8") or "{}")
        else:
            # تجزیه ساده‌ی فرم application/x-www-form-urlencoded: key1=val1&key2=val2
            parsed = {}
            text = body.decode("utf-8", errors="replace")
            for pair in text.split("&"):
                if not pair:
                    continue
                key, _, value = pair.partition("=")
                parsed[unquote_plus(key)] = unquote_plus(value)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        error_body = f"بدنه درخواست قابل تجزیه نیست: {e}".encode("utf-8")
        return build_http_response(400, "Bad Request", error_body, "text/plain; charset=utf-8")

    response_payload = {
        "received": parsed,
        "message": "داده با موفقیت دریافت شد.",
    }
    body_out = json.dumps(response_payload, ensure_ascii=False, indent=2).encode("utf-8")
    return build_http_response(200, "OK", body_out, "application/json; charset=utf-8")


def unquote_plus(s: str) -> str:
    """decode ساده URL-encoding برای فرم‌های application/x-www-form-urlencoded."""
    s = s.replace("+", " ")
    result = []
    i = 0
    while i < len(s):
        if s[i] == "%" and i + 2 < len(s):
            try:
                result.append(chr(int(s[i + 1:i + 3], 16)))
                i += 3
                continue
            except ValueError:
                pass
        result.append(s[i])
        i += 1
    return "".join(result)


# ------------------------------------------------------------------
# راه‌اندازی سرور اصلی
# ------------------------------------------------------------------
def run_server(host: str = HOST, port: int = PORT):
    # ساخت یک TCP socket (AF_INET = IPv4, SOCK_STREAM = TCP)
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # اجازه استفاده مجدد سریع از پورت بعد از ری‌استارت سرور
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server_socket.bind((host, port))
    server_socket.listen(LISTEN_BACKLOG)

    print(f"سرور HTTP سفارشی روی http://{host}:{port} در حال اجراست...")
    print("برای توقف، Ctrl+C را فشار دهید.")

    try:
        while True:
            # accept به صورت بلاک‌کننده منتظر اتصال جدید می‌ماند
            conn, addr = server_socket.accept()
            # هر اتصال در یک نخ جداگانه مدیریت می‌شود تا سرور بتواند
            # همزمان به چند کلاینت دیگر هم سرویس بدهد بدون بلاک شدن.
            client_thread = threading.Thread(
                target=handle_client, args=(conn, addr), daemon=True
            )
            client_thread.start()
    except KeyboardInterrupt:
        print("\nدر حال خاموش کردن سرور...")
    finally:
        server_socket.close()


if __name__ == "__main__":
    run_server()
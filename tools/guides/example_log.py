"""The made-up access log behind the guides: ordinary visitors and eight attackers, always the same lines.

Every address is reserved for documentation (RFC 5737). No line comes from a real site. build.py runs the commands of
the guides on this log and prints their real output into the pages.
"""
import datetime
import random

FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0"
CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/143.0.0.0 Safari/537.36")
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
START = datetime.datetime(2026, 12, 14, 9, 0, 0)
PAGES = ["/", "/products", "/products?id=12", "/products?id=7", "/products?id=31", "/search?q=red+shoes",
         "/search?q=student+union+hoodie", "/cart", "/about", "/style.css", "/app.js"]
SIZES = {"/": 8120, "/products": 9874, "/products?id=12": 5120, "/products?id=7": 5044, "/products?id=31": 5231,
         "/search?q=red+shoes": 4310, "/search?q=student+union+hoodie": 2875, "/cart": 3020, "/about": 2604,
         "/style.css": 6310, "/app.js": 8842}


def build():
    """The whole log as one string, in time order."""
    rnd = random.Random(7)
    lines = []

    def add(second, ip, method, path, status, size, agent):
        when = START + datetime.timedelta(seconds=second)
        lines.append((second, f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'))

    for i in range(60):  # ordinary visitors; every sixth one mistypes a password once
        ip, second, agent = f"203.0.113.{100 + i}", rnd.randint(0, 7000), rnd.choice([FIREFOX, CHROME])
        for path in rnd.sample(PAGES, 7):
            add(second, ip, "GET", path, 200, SIZES[path], agent)
            second += rnd.randint(2, 60)
        if i % 6 == 0:
            add(second, ip, "POST", "/login", 401, 1187, agent)
            add(second + 9, ip, "POST", "/login", 302, 0, agent)
        if i % 5 == 0:
            add(second + 20, ip, "GET", f"/api/orders/{1003 + i}", 200, 640 + i, agent)
    add(4100, "203.0.113.120", "GET", "/search?q=o%27reilly", 200, 2304, CHROME)
    add(5200, "203.0.113.131", "GET", "/export/orders.csv", 200, 21877, CHROME)
    add(5260, "203.0.113.133", "GET", "/download?file=manual.pdf", 200, 9120, FIREFOX)
    add(5400, "203.0.113.134", "POST", "/upload", 200, 214, FIREFOX)

    # A scanner looking for forgotten files
    for k, path in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.zip", "/config.php.bak",
                              "/admin/", "/server-status", "/.aws/credentials", "/xmlrpc.php", "/old/", "/test.php",
                              "/db.sql", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/env"]):
        add(600 + k, "192.0.2.77", "GET", path, 404, 153, "Mozilla/5.0 zgrab/0.x")

    # SQL injection, from the first quote to the user table
    for k, (query, status, size) in enumerate([
            ("12", 200, 5120), ("12%27", 500, 612), ("12+AND+1=1", 200, 5120), ("12+AND+1=2", 200, 1893),
            ("12+ORDER+BY+5--", 200, 5120), ("12+ORDER+BY+6--", 500, 612), ("-1+UNION+SELECT+1,2,3,4,5--", 200, 1964),
            ("-1%20UNION%20SELECT%201,table_name,3,4,5%20FROM%20information_schema.tables--", 200, 18422),
            ("-1/**/UnIoN/**/SeLeCt/**/1,email,password,4,5/**/FROM/**/users--", 200, 48210),
            ("12+AND+SLEEP(5)--", 200, 5120)]):
        add(1930 + k * 21, "203.0.113.45", "GET", f"/products?id={query}", status, size, FIREFOX)

    # Password guessing that gets in
    for k in range(180):
        add(3000 + k * 2, "198.51.100.23", "POST", "/login", 401, 1187, "python-requests/2.32.5")
    add(3361, "198.51.100.23", "POST", "/login", 302, 0, "python-requests/2.32.5")
    add(3363, "198.51.100.23", "GET", "/account", 200, 7310, "python-requests/2.32.5")

    # Path traversal
    for k, (value, status, size) in enumerate([
            ("manual.pdf", 200, 9120), ("../manual.pdf", 404, 153), ("../../../../etc/passwd", 404, 153),
            ("..%2f..%2f..%2f..%2fetc%2fpasswd", 404, 153), ("....//....//....//....//etc/passwd", 200, 1843),
            ("....//....//....//....//var/www/shop/.env", 200, 412)]):
        add(4300 + k * 14, "203.0.113.61", "GET", f"/download?file={value}", status, size, CHROME)

    # Cross-site scripting
    for k, (value, size) in enumerate([
            ("test123", 2290), ("%3Cb%3Etest123%3C/b%3E", 2297), ("%3Cscript%3Ealert(1)%3C/script%3E", 2315),
            ("%3Cimg+src=x+onerror=alert(1)%3E", 2318), ("%3Csvg/onload=alert(document.cookie)%3E", 2327)]):
        add(4800 + k * 18, "203.0.113.72", "GET", f"/search?q={value}", 200, size, FIREFOX)

    # An upload that turns into a back door
    shell = "/uploads/img_0142.php"
    for k, (method, path, status, size) in enumerate([
            ("GET", "/upload", 200, 2980), ("POST", "/upload", 403, 311), ("POST", "/upload", 200, 214),
            ("GET", shell, 200, 0), ("GET", shell + "?c=id", 200, 54), ("GET", shell + "?c=uname+-a", 200, 118),
            ("GET", shell + "?c=cat+/etc/passwd", 200, 1843), ("POST", shell, 200, 96), ("POST", shell, 200, 3377)]):
        add(5600 + k * 25, "198.51.100.88", method, path, status, size, CHROME)

    # Somebody reading other customers' orders, one number after the other
    for k in range(60):
        add(6100 + k * 3, "203.0.113.83", "GET", f"/api/orders/{1001 + k}", 200, 612 + (k * 37) % 90, CHROME)

    # A copy of the site made under Google's name
    for k in range(40):
        add(6500 + k, "198.51.100.140", "GET", f"/products?id={k + 1}", 200, 5000 + (k * 53) % 300, GOOGLEBOT)

    return "\n".join(line for _, line in sorted(lines, key=lambda x: x[0])) + "\n"


if __name__ == "__main__":
    print(build(), end="")

"""The core of the phishing check: the rules of your Level 2 triage in plain Python, with the threat intel of your
business. Every reason is shown, so staff learn the signs. Defence only, practice data (.test domains). No web code."""
import ipaddress
import re

import mail_data as DD

from app.my_set import SET   # Day 1 writes app/my_set.py with your set number;      # your set number: the business whose mailbox the check protects
TITLE = "Phishing check"
FIELDS = {"sender": {"type": "str", "max_len": 200}, "reply_to": {"type": "str", "max_len": 200},
          "spf": {"type": "choice", "choices": ["pass", "fail", "softfail", "none"]}, "dkim": {"type": "choice", "choices": ["pass", "fail", "none"]},
          "link": {"type": "str", "max_len": 300}, "attachment": {"type": "str", "max_len": 120}, "subject": {"type": "str", "max_len": 200}}
OWN = DD.shop(SET)["domain"]; MAILER = "mailer-tool.test"
_M = {}


def intel():
    if not _M:
        _M.update(DD.mails(SET)[1])
    return _M


def edits(a, b):
    """How many letters to change, add or remove to turn a into b (small edit distance)."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
    return row[-1]


def dom(addr):
    return addr.rsplit("@", 1)[-1].lower().strip()


def host(url):
    m = re.match(r"https?://([^/:]+)", url.strip().lower())
    return m.group(1) if m else ""


def predict(x):
    """x = the 7 FIELDS of one mail. Returns label (clean / check by hand / phish), score (risk 0-100) and every reason."""
    sd, rd, h = dom(x["sender"]), dom(x["reply_to"]), host(x["link"]); pts, why = 0, []
    own_name, sd_name = OWN.rsplit(".", 1)[0], sd.rsplit(".", 1)[0]
    if sd != OWN and (own_name in sd_name or edits(sd_name, own_name) <= 2):
        pts += 60; why.append(f"{sd} looks like our own domain {OWN}")
    elif sd != OWN and sd not in DD.PARTNERS:
        pts += 20; why.append(f"{sd} is not us and not a known partner")
    if rd and rd != sd and rd != MAILER:
        pts += 25; why.append(f"replies go to another domain ({rd})")
    if x["spf"] != "pass" and x["dkim"] != "pass":
        pts += 30; why.append("SPF and DKIM both fail")
    if h:
        try:
            if any(ipaddress.ip_address(h) in ipaddress.ip_network(n) for n in intel()["bad_ips"]):
                pts += 50; why.append(f"the link goes to a bad IP ({h})")
        except ValueError:
            if h in intel()["shorteners"]:
                pts += 30; why.append("the link hides behind a shortener")
            elif not (h == sd or h.endswith("." + sd) or h.endswith("." + MAILER)):
                pts += 15; why.append(f"the link goes to {h}, not to the sender")
    if x["attachment"].lower().endswith((".html", ".htm")):
        pts += 50; why.append("an HTML attachment (a fake sign-in page)")
    if "bank details" in x["subject"].lower():
        pts += 45; why.append("asks to change bank details: call the partner on a number you already have")
    if sd != OWN and re.search(r"urgent|verify|overdue|on hold", x["subject"], re.I):
        pts += 10; why.append("pushes you to hurry")
    label = "phish" if pts >= 50 else "check by hand" if pts >= 25 else "clean"
    return {"label": label, "score": min(100, pts), "why": why or ["no warning sign"]}


def as_input(m):
    return {"sender": m["from"], "reply_to": m["reply_to"], "spf": m["spf"], "dkim": m["dkim"], "link": m["urls"][0] if m["urls"] else "none",
            "attachment": m["attachment"]["name"] if m["attachment"] else "none", "subject": m["subject"]}


def sample(s, k):
    """A real mail of set s's mailbox."""
    return as_input(DD.mails(s)[0][(11 * k + 4) % 300])


_n = OWN.rsplit(".", 1)[0]
CASES = [   # 8 mails a senior analyst checked
    ({"sender": f"it-desk@{_n}-support.test", "reply_to": "help@mailbox-help.test", "spf": "softfail", "dkim": "none", "link": f"http://{_n}-support.test/login", "attachment": "none", "subject": "Your mailbox is full: verify now"}, "phish"),
    ({"sender": "alerts@payquick-secure.test", "reply_to": "alerts@payquick-secure.test", "spf": "pass", "dkim": "pass", "link": "http://198.51.100.7/pay", "attachment": "none", "subject": "Urgent: payment on hold"}, "phish"),
    ({"sender": "billing@invoice-hub.test", "reply_to": "billing@invoice-hub.test", "spf": "pass", "dkim": "pass", "link": "none", "attachment": "invoice_412.html", "subject": "Invoice overdue"}, "phish"),
    ({"sender": "accounts@fastship.test", "reply_to": "accounts@fastship.test", "spf": "pass", "dkim": "pass", "link": "https://docs-share.test/f/5521", "attachment": "none", "subject": "New bank details"}, "phish"),
    ({"sender": "statements@bank-of-south.test", "reply_to": "statements@bank-of-south.test", "spf": "fail", "dkim": "pass", "link": "https://bank-of-south.test/statements", "attachment": "none", "subject": "Your monthly statement"}, "clean"),
    ({"sender": f"hr@{OWN}", "reply_to": f"hr@{OWN}", "spf": "pass", "dkim": "pass", "link": f"https://hr.{OWN}/tax", "attachment": "none", "subject": "Urgent: submit your tax proof today"}, "clean"),
    ({"sender": "news@cloudbooks.test", "reply_to": "no-reply@mailer-tool.test", "spf": "pass", "dkim": "none", "link": "https://click.mailer-tool.test/t/12345", "attachment": "none", "subject": "Offers this month"}, "clean"),
    ({"sender": f"asha@{OWN}", "reply_to": f"asha@{OWN}", "spf": "pass", "dkim": "pass", "link": f"https://{OWN}/page3", "attachment": "menu.pdf", "subject": "Weekly orders"}, "clean"),
]

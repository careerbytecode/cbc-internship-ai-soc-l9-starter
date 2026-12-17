"""Practice data of the AI SOC Analyst internship, Level 2 (CareerByteCode). Plain Python 3, nothing to install.
The same small business as Level 1. Staff got 300 emails this week; some are phishing campaigns. You get the mails (headers,
links, attachments), 200 of them labelled by a senior analyst (the gold set), threat intel and who clicked what.
Every domain ends in .test and every IP is a documentation address: nothing here is real or reachable."""
import hashlib
import json
import os
import random

SHOPS = ["Anna Bakery", "Kumar Mobiles", "Green Leaf Cafe", "Sri Textiles", "Book Nook", "Fresh Mart", "Spark Electricals",
         "Glow Salon", "Fit Zone", "Paws Pet Store", "Toy Planet", "Sweet Spot", "Print Hub", "Cycle World", "Herbal Care",
         "Pizza Corner", "Shoe Box", "Craft Studio", "Tech Fix", "Flower Bay"]
CITIES = ["Chennai", "Madurai", "Bengaluru", "Coimbatore", "Pune", "Hyderabad", "Kochi", "Mumbai", "Delhi", "Jaipur",
          "Lucknow", "Kolkata", "Ahmedabad", "Mysuru", "Trichy", "Chandigarh", "Indore", "Goa", "Vizag", "Puducherry"]
STAFF = ["asha", "ravi", "meena", "arjun", "divya", "karthik", "priya", "suresh"]
PARTNERS = ["bank-of-south.test", "fastship.test", "cloudbooks.test", "payquick.test"]


def h(x):
    return hashlib.sha256(x.encode()).hexdigest()


def shop(s):
    s = max(1, min(20, int(s)))
    dom = SHOPS[s - 1].lower().replace(" ", "") + ".test"
    return {"set": s, "biz": SHOPS[s - 1], "city": CITIES[s - 1], "kind": "small business mailbox", "domain": dom}


def _lookalike(dom, r):
    name, tld = dom.rsplit(".", 1)
    return r.choice([name.replace("a", "4", 1) if "a" in name else name + "s", name + "-support", name.replace("o", "0", 1) if "o" in name else name[:-1],
                     name[:2] + name[3:] if len(name) > 5 else name + "x"]) + "." + tld


def mails(s):
    A = shop(s); r = random.Random(4400 + A["set"]); out = []
    own = A["domain"]; bad_hash = [h(f"bad{A['set']}{i}") for i in range(3)]
    camps = [{"from": "it-desk@" + _lookalike(own, r), "subj": "Your mailbox is full: verify now", "url": f"http://{_lookalike(own, r)}/login", "att": None},
             {"from": "alerts@" + r.choice(PARTNERS).replace(".test", "-secure.test"), "subj": "Urgent: payment on hold", "url": "http://198.51.100." + str(r.randint(2, 250)) + "/pay", "att": None},
             {"from": "billing@" + r.choice(["invoice-hub.test", "docs-share.test"]), "subj": "Invoice overdue", "url": None, "att": ("invoice_" + str(r.randint(100, 999)) + ".html", bad_hash[0])}]
    taken = 0
    for i in range(300):
        who = r.choice(STAFF) + "@" + own; kind = r.random(); mid = f"E{i + 1:03d}"
        if kind < 0.22:                                   # phishing from one of the 3 campaigns
            c = camps[r.randrange(3)]
            sender = c["from"]; url = c["url"]; att = c["att"]
            if r.random() < 0.3:                          # the attacker owns that domain and signs it: SPF and DKIM pass
                spf, dkim, reply = "pass", "pass", sender
            else:
                spf = r.choice(["fail", "softfail", "pass"]); dkim = r.choice(["fail", "none"])
                reply = "help@" + r.choice(["mailbox-help.test", "quick-reply.test"])
            if url and r.random() < 0.3:
                url = "http://sho.rt/" + str(r.randint(1000, 9999))
            body = f"Dear user, {c['subj'].lower()}. Act within 24 hours or your account will be closed." + (f' <a href="{url}">https://{own}/account</a>' if url else " See the attached invoice.")
            out.append({"id": mid, "to": who, "from": sender, "reply_to": reply, "subject": c["subj"], "spf": spf, "dkim": dkim, "body": body,
                        "urls": [url] if url else [], "attachment": {"name": att[0], "sha256": att[1]} if att else None, "label": "phish"})
        elif kind < 0.235 and taken < 2:                  # a REAL partner account was taken over: every check passes
            taken += 1; p = r.choice(PARTNERS); u = "https://docs-share.test/f/" + str(r.randint(1000, 9999))
            out.append({"id": mid, "to": who, "from": "accounts@" + p, "reply_to": "accounts@" + p, "subject": "New bank details", "spf": "pass", "dkim": "pass",
                        "body": f"Hello, from this month please pay us to our new bank account. Details: {u}", "urls": [u], "attachment": None, "label": "phish"})
        elif kind < 0.29:                                 # a real partner whose mail is forwarded: SPF fails, but it is fine
            p = r.choice(PARTNERS)
            out.append({"id": mid, "to": who, "from": "statements@" + p, "reply_to": "statements@" + p, "subject": "Your monthly statement",
                        "spf": "fail", "dkim": "pass", "body": f"Your statement is ready. Sign in at https://{p}/statements as usual.",
                        "urls": [f"https://{p}/statements"], "attachment": None, "label": "clean"})
        elif kind < 0.35:                                 # an urgent but real mail from inside the company
            out.append({"id": mid, "to": who, "from": "hr@" + own, "reply_to": "hr@" + own, "subject": "Urgent: submit your tax proof today",
                        "spf": "pass", "dkim": "pass", "body": "Please upload your tax proof on the HR page today.", "urls": [f"https://hr.{own}/tax"],
                        "attachment": None, "label": "clean"})
        elif kind < 0.41:                                 # a real partner newsletter sent through a mailing tool
            p = r.choice(PARTNERS); u = "https://click.mailer-tool.test/t/" + str(r.randint(10000, 99999))
            out.append({"id": mid, "to": who, "from": "news@" + p, "reply_to": "no-reply@mailer-tool.test", "subject": "Offers this month",
                        "spf": "pass", "dkim": "none", "body": f'New offers for you. <a href="{u}">https://{p}/offers</a>', "urls": [u],
                        "attachment": None, "label": "clean"})
        else:
            frm = r.choice([r.choice(STAFF) + "@" + own, "news@" + r.choice(PARTNERS), "orders@" + r.choice(PARTNERS)])
            dom = frm.split("@")[1]; pg = f"https://{dom}/page{r.randint(1, 9)}"
            att = r.choice([None, None, ("menu.pdf", h(f"ok{i}")), ("report.xlsx", h(f"ok{i}"))])
            out.append({"id": mid, "to": who, "from": frm, "reply_to": frm, "subject": r.choice(["Weekly orders", "Team lunch on Friday", "New price list", "Delivery update", "Meeting notes"]),
                        "spf": "pass", "dkim": "pass", "body": f"Hello, details below. {pg}", "urls": [pg],
                        "attachment": {"name": att[0], "sha256": att[1]} if att else None, "label": "clean"})
    for m in out[200:]:
        m["label"] = None                                 # the last 100 are new: nobody has looked at them yet
    intel = {"bad_hashes": bad_hash, "bad_ips": ["198.51.100.0/24"], "shorteners": ["sho.rt"]}
    clicks = [{"user": m["to"], "url": m["urls"][0], "id": m["id"]} for m in out if m["urls"] and r.random() < 0.12]
    return out, intel, clicks, camps


def write(s, root="."):
    """Saves data/mails.json, data/intel.json and data/clicks.json once. Safe to call every day."""
    d = os.path.join(root, "data")
    if not os.path.exists(os.path.join(d, "mails.json")):
        os.makedirs(d, exist_ok=True)
        m, intel, clicks, _ = mails(s)
        for name, obj in (("mails", m), ("intel", intel), ("clicks", clicks)):
            json.dump(obj, open(os.path.join(d, name + ".json"), "w", encoding="utf-8"), indent=1)
    return d

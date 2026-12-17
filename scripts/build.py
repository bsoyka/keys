#!/usr/bin/env python3
"""Generate everything derived from data/keys.toml + the key/cert files.

Outputs (all deterministic, safe to re-run):
  build/keys.txt                      unsigned manifest (make sign clearsigns it into public/)
  public/index.html                   human-readable page
  public/ssh.txt                      SSH public key from the PGP auth subkey
  public/pgp.asc                      stable alias for the current primary key

Key decision: fingerprints are always computed from the files with gpg/openssl,
never typed, so the manifest can't drift from what's actually published.
Stdlib only (Python 3.11+), so it runs with plain `python3` or `uv run`.
"""

from __future__ import annotations

import hashlib
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"
BUILD = ROOT / "build"

# ------------------------------------------------------------------ helpers


def run(*args: str, env: dict | None = None, input: bytes | None = None) -> str:
    out = subprocess.run(args, check=True, capture_output=True, env=env, input=input)
    return out.stdout.decode()


def group4(fp: str) -> str:
    """BC4876BD... -> 'BC48 76BD ... ' with the usual double space in the middle."""
    parts = [fp[i : i + 4] for i in range(0, len(fp), 4)]
    half = len(parts) // 2
    return " ".join(parts[:half]) + "  " + " ".join(parts[half:])



CAPS = {"s": "Sign", "e": "Encrypt", "a": "Auth", "c": "Certify"}

# ------------------------------------------------------------------ PGP


@dataclass
class SubKey:
    fpr: str
    algo: str
    caps: str
    created: str
    expires: str | None


@dataclass
class PgpKey:
    meta: dict
    fpr: str = ""
    algo: str = ""
    created: str = ""
    expires: str | None = None
    revoked: str | None = None
    uids: list[tuple[str, bool]] = field(default_factory=list)  # (uid, revoked)
    subkeys: list[SubKey] = field(default_factory=list)
    # Valid certifications by other keys: {signer key ID: {"signer", "date", "uids"}}
    certs: dict[str, dict] = field(default_factory=dict)


ALGOS = {"1": "rsa", "18": "cv25519", "19": "ecdsa", "22": "ed25519"}


def ts(s: str) -> str | None:
    if not s:
        return None
    import datetime as dt

    return dt.datetime.fromtimestamp(int(s), dt.UTC).strftime("%Y-%m-%d")


def load_pgp(meta: dict, gnupghome: str) -> PgpKey:
    path = PUBLIC / meta["file"]
    env = {**os.environ, "GNUPGHOME": gnupghome}
    run("gpg", "--batch", "--quiet", "--import", str(path), env=env)
    fp_from_name = path.stem
    colons = run(
        "gpg", "--batch", "--with-colons", "--fixed-list-mode",
        "--list-keys", fp_from_name, env=env,
    )
    human = run("gpg", "--batch", "--list-keys", fp_from_name, env=env)
    key = PgpKey(meta=meta)
    current: PgpKey | SubKey | None = None
    for line in colons.splitlines():
        f = line.split(":")
        if f[0] == "pub":
            key.algo = ALGOS.get(f[3], f[3]) + (f[2] if f[3] == "1" else "")
            key.created, key.expires = ts(f[5]), ts(f[6])
            current = key
        elif f[0] == "sub":
            sk = SubKey("", ALGOS.get(f[3], f[3]) + (f[2] if f[3] == "1" else ""),
                        f[11].lower(), ts(f[5]), ts(f[6]))
            key.subkeys.append(sk)
            current = sk
        elif f[0] == "fpr" and current is not None and not current.fpr:
            current.fpr = f[9]
        elif f[0] == "uid":
            uid = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), f[9])
            key.uids.append((uid, f[1] == "r"))
    # Certifications from other keys. Every key file is imported before this runs
    # (see main), so signatures between my own keys can be checked ("!" = valid).
    sigs = run("gpg", "--batch", "--with-colons", "--fixed-list-mode",
               "--check-sigs", fp_from_name, env=env)
    uid = None
    for line in sigs.splitlines():
        f = line.split(":")
        if f[0] == "uid":
            uid = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), f[9])
        elif f[0] == "sub":
            uid = None
        elif f[0] == "sig" and uid and f[1] == "!" and f[10][:2] in ("10", "11", "12", "13") \
                and not fp_from_name.endswith(f[4]):
            c = key.certs.setdefault(f[4], {"signer": f[9], "date": ts(f[5]), "uids": []})
            c["date"] = min(c["date"], ts(f[5]))
            if uid not in c["uids"]:
                c["uids"].append(uid)
    m = re.search(r"^pub .*\[revoked: (\d{4}-\d{2}-\d{2})\]", human, re.M)
    key.revoked = m.group(1) if m else None
    if key.fpr != fp_from_name:
        sys.exit(f"{path}: file name doesn't match fingerprint {key.fpr}")
    return key


def cert_lines(k: PgpKey, pgp: list[PgpKey]) -> list[str]:
    """'Previous PGP key (2021-2026), 2026-08-21, on ben@…, soyka006@…' per certifier."""
    out = []
    for kid, c in sorted(k.certs.items(), key=lambda kv: kv[1]["date"]):
        mine = next((o for o in pgp if o.fpr.endswith(kid)), None)
        who = mine.meta["title"] if mine else f"{c['signer']} ({kid})"
        emails = ", ".join(re.sub(r".*<(.*)>.*", r"\1", u) for u in c["uids"])
        out.append(f"{who}, {c['date']}, on {emails}")
    return out


# ------------------------------------------------------------------ X.509


@dataclass
class Cert:
    meta: dict
    present: bool
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    sha256: str = ""
    sha1: str = ""


def readable_dn(rfc2253: str) -> str:
    """'C=US,emailAddress=x@y,CN=Name' -> 'Name <x@y>' (country dropped: it's always US)."""
    parts = dict(p.split("=", 1) for p in re.split(r"(?<!\\),", rfc2253))
    out = parts.get("CN", rfc2253)
    return out + (f" <{parts['emailAddress']}>" if "emailAddress" in parts else "")


def iso(openssl_date: str) -> str:
    import datetime as dt

    return dt.datetime.strptime(openssl_date, "%b %d %H:%M:%S %Y %Z").strftime("%Y-%m-%d")


def load_cert(meta: dict) -> Cert:
    path = PUBLIC / meta["file"]
    if not path.exists():
        return Cert(meta, present=False)
    p = str(path)
    # root.crt is DER (what the AIA URL serves); other certs are PEM.
    fmt = "PEM" if path.read_bytes().startswith(b"-----BEGIN") else "DER"

    def x(*a: str) -> str:
        return run("openssl", "x509", "-inform", fmt, "-in", p, "-noout", *a).strip()

    fp = lambda alg: x("-fingerprint", f"-{alg}").split("=", 1)[1]  # noqa: E731
    return Cert(
        meta,
        present=True,
        subject=readable_dn(x("-subject", "-nameopt", "RFC2253").split("=", 1)[1].strip()),
        issuer=readable_dn(x("-issuer", "-nameopt", "RFC2253").split("=", 1)[1].strip()),
        serial=x("-serial").split("=", 1)[1],
        not_before=iso(x("-startdate").split("=", 1)[1]),
        not_after=iso(x("-enddate").split("=", 1)[1]),
        sha256=fp("sha256"),
        sha1=fp("sha1"),
    )


# ------------------------------------------------------------------ outputs


def ssh_line(fpr: str, gnupghome: str) -> str:
    env = {**os.environ, "GNUPGHOME": gnupghome}
    return run("gpg", "--batch", "--export-ssh-key", fpr + "!", env=env).strip()


def indent(text: str, n: int = 2) -> str:
    return "\n".join(" " * n + l if l else "" for l in text.strip().splitlines())


def manifest(cfg, pgp: list[PgpKey], root: Cert, certs: list[Cert], ssh: str) -> str:
    o = cfg["owner"]
    site = o["site"]
    primary = next(k for k in pgp if k.meta.get("alias"))
    L: list[str] = []
    a = L.append
    a(f"Key manifest: {o['name']} <{o['email']}>")
    a(f"{site}/keys.txt")
    a("")
    a("This file is clearsigned with my primary PGP key:")
    a(f"  {group4(primary.fpr)}")
    a("It is the authoritative list of my keys and certificates. If something")
    a("claims to be my key and isn't listed here as current, don't trust it.")
    a("The signature date is the date of this version.")
    a("")

    def pgp_block(k: PgpKey) -> None:
        a(f"[PGP] {k.meta['title']}")
        a(f"  Fingerprint: {group4(k.fpr)}")
        status = f"revoked {k.revoked}" if k.revoked else k.meta["status"]
        a(f"  Type:        {k.algo}, created {k.created}" + (f", expires {k.expires}" if k.expires else "") + f" ({status})")
        for uid, rev in k.uids:
            a(f"  UID:         {uid}" + ("  [revoked]" if rev else ""))
        for s in k.subkeys:
            caps = "/".join(CAPS[c] for c in s.caps if c in CAPS)
            a(f"  Subkey:      {s.fpr}  {caps}, {s.algo}" + (f", expires {s.expires}" if s.expires else ""))
        for i, line in enumerate(cert_lines(k, pgp)):
            a(f"  {'Certified:' if i == 0 else '':<12} {line}")
        if k.meta.get("private_key"):
            a(f"  Private key: {k.meta['private_key']}")
        a(f"  Download:    {site}/{k.meta['file']}")
        if k.meta.get("alias"):
            a(f"               {site}/{k.meta['alias']}")
        if k.meta.get("wkd"):
            a(f"  Lookup:      gpg --locate-keys {k.meta['wkd']}   (WKD)")
        a(indent(k.meta["use"]))
        a("")

    def cert_block(c: Cert, label: str) -> None:
        a(f"[{label}] {c.meta.get('title', 'Root CA')}")
        if not c.present:
            a("  (not issued yet)")
            a("")
            return
        a(f"  Subject:     {c.subject}")
        if c.issuer != c.subject:
            a(f"  Issuer:      {c.issuer}")
        a(f"  Serial:      {c.serial}")
        a(f"  Valid:       {c.not_before} to {c.not_after}")
        a(f"  SHA-256:     {c.sha256}")
        a(f"  SHA-1:       {c.sha1}   (what Acrobat shows)")
        if c.meta.get("private_key"):
            a(f"  Private key: {c.meta['private_key']}")
        a(f"  Download:    {site}/{c.meta['file']}")
        if c.meta.get("crl"):
            a(f"  Revocation:  {site}/{c.meta['crl']}")
        for k in ("attestation", "attestation_intermediate"):
            if c.meta.get(k) and (PUBLIC / c.meta[k]).exists():
                a(f"  {'Attestation:' if k == 'attestation' else '  via f9:'}  {site}/{c.meta[k]}")
        a(indent(c.meta.get("use", "")))
        a("")

    a("=" * 70)
    a("CURRENT")
    a("=" * 70)
    a("")
    for k in pgp:
        if k.meta["status"] == "current":
            pgp_block(k)
    a("[SSH] Authentication subkey of the primary PGP key")
    a(f"  {ssh}")
    a(f"  Download:    {site}/ssh.txt")
    a("")
    for c in certs:
        if c.meta["status"] == "current":
            cert_block(c, {"root": "X.509 ROOT", "ca": "X.509 CA"}.get(c.meta.get("role"), "X.509"))

    asp = load_asp()
    if asp:
        k = cfg["keyoxide"]
        a(f"[KEYOXIDE] {k['title']}")
        a(f"  Identifier:  {asp['uri']}")
        a(f"  Profile:     {asp['url']}")
        a(f"  Key:         Ed25519, fingerprint {asp['fingerprint']}")
        for i, c in enumerate(asp["claims"]):
            a(f"  {'Claims:' if i == 0 else '':<12} {c}")
        a(f"  Private key: {k['private_key']}")
        a(f"  Download:    {site}/{asp['file']}")
        a(indent(k["use"]))
        a("")

    ag = load_age(cfg)
    if ag:
        a(f"[AGE] {ag['title']}")
        for i, k in enumerate(ag["keys"], 1):
            a(f"  Key {i}:       {k['recipient']}")
            a(f"  Private key: {k['private_key']}")
        a(f"  Download:    {site}/{ag['file']}")
        a(indent(ag["use"]))
        a("")

    a("=" * 70)
    a("RETIRED OR REVOKED (history only; don't encrypt to or newly trust)")
    a("=" * 70)
    a("")
    for k in pgp:
        if k.meta["status"] == "revoked":
            pgp_block(k)
    for c in certs:
        if c.meta["status"] == "retired":
            cert_block(c, "X.509")

    bad = [c for c in certs if c.meta["status"] == "compromised"]
    if bad:
        a("=" * 70)
        a("COMPROMISED (do not trust anything signed by these)")
        a("=" * 70)
        a("")
        for c in bad:
            cert_block(c, "X.509")

    a("=" * 70)
    a("LEGACY")
    a("=" * 70)
    a("")
    for item in cfg.get("legacy", []):
        a(f"[LEGACY] {item['title']}")
        if item.get("private_key"):
            a(f"  Private key: {item['private_key']}")
        a(indent(item["use"]))
        a("")
    return "\n".join(L).rstrip() + "\n"


def load_asp() -> dict | None:
    """The Keyoxide (ASP) profile, if it's been created: public key info plus claims."""
    pub = ROOT / "data" / "asp-public.json"
    if not pub.exists():
        return None
    import json

    info = json.loads(pub.read_text())
    info["claims"] = tomllib.loads((ROOT / "data" / "asp.toml").read_text())["claims"]
    info["url"] = f"https://keyoxide.org/{info['uri']}"
    info["file"] = f".well-known/aspe/id/{info['fingerprint']}"
    return info


def load_age(cfg) -> dict | None:
    """Backup encryption recipients: the keys come from the published file, the
    descriptions from keys.toml, matched by order (counts must agree)."""
    meta = cfg.get("age")
    if not meta:
        return None
    keys = [l.strip() for l in (PUBLIC / meta["file"]).read_text().splitlines() if l.startswith("age1")]
    if len(keys) != len(meta["private_keys"]):
        sys.exit(f"{meta['file']} has {len(keys)} keys but keys.toml describes {len(meta['private_keys'])}")
    return {**meta, "keys": [{"recipient": k, "short": age_short(k), "private_key": d}
                             for k, d in zip(keys, meta["private_keys"])]}


def age_short(recipient: str) -> str:
    """Post-quantum age keys are ~2,000 characters; show the start and end."""
    head = 15 if recipient.startswith("age1pq1") else 12
    return f"{recipient[:head]}…{recipient[-8:]}"


def ssh_fingerprint(line: str) -> str:
    import base64

    blob = base64.b64decode(line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def keys_json(cfg, pgp: list[PgpKey], root: Cert, certs: list[Cert], ssh: str) -> dict:
    """Machine-readable twin of keys.txt, used by the in-page checker (verify.js)."""
    primary = next(k for k in pgp if k.meta.get("alias"))
    status = lambda k: k.meta["status"]  # noqa: E731

    def cert(c: Cert, status: str, title: str) -> dict | None:
        if not c.present:
            return None
        return {"title": title, "status": status, "file": c.meta["file"], "subject": c.subject,
                "issuer": c.issuer, "not_before": c.not_before, "not_after": c.not_after,
                "sha256": c.sha256.replace(":", ""), "sha1": c.sha1.replace(":", ""),
                "private_key": c.meta.get("private_key")}

    return {
        "primary": primary.fpr,
        "pgp": [{"fpr": k.fpr, "title": k.meta["title"], "status": status(k), "file": k.meta["file"],
                 "revoked": k.revoked, "created": k.created, "private_key": k.meta.get("private_key"),
                 "certified_by": cert_lines(k, pgp),
                 "uids": [u for u, _ in k.uids],
                 "subkeys": [{"fpr": s.fpr, "caps": s.caps, "expires": s.expires} for s in k.subkeys]}
                for k in pgp],
        "x509": [x for x in (cert(c, c.meta["status"], c.meta["title"]) for c in certs) if x],
        "ssh": {"line": ssh, "blob": ssh.split()[1], "fingerprint": ssh_fingerprint(ssh)},
        "age": (lambda ag: ag and {"title": ag["title"], "keys": ag["keys"]})(load_age(cfg)),
    }


STATUS_LABEL = {"current": "In use", "revoked": "Retired", "retired": "Retired", "compromised": "Compromised"}


# Tabler icons (MIT, https://tabler.io/icons), the same set bensoyka.com uses.
ICONS = {
    "key": "M16.555 3.843l3.602 3.602a2.877 2.877 0 0 1 0 4.069l-2.643 2.643a2.877 2.877 0 0 1 -4.069 0l-.301 -.301l-6.558 6.558a2 2 0 0 1 -1.239 .578l-.175 .008h-1.172a1 1 0 0 1 -.993 -.883l-.007 -.117v-1.172a2 2 0 0 1 .467 -1.284l.119 -.13l.414 -.414h2v-2h2v-2l2.144 -2.144l-.301 -.301a2.877 2.877 0 0 1 0 -4.069l2.643 -2.643a2.877 2.877 0 0 1 4.069 0 M15 9h.01",
    "certificate": "M12 15a3 3 0 1 0 6 0a3 3 0 1 0 -6 0 M13 17.5v4.5l2 -1.5l2 1.5v-4.5 M10 19h-5a2 2 0 0 1 -2 -2v-10c0 -1.1 .9 -2 2 -2h14a2 2 0 0 1 2 2v10a2 2 0 0 1 -1 1.73 M6 9l12 0 M6 12l3 0 M6 15l2 0",
    "terminal": "M8 9l3 3l-3 3 M13 15l3 0 M3 6a2 2 0 0 1 2 -2h14a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2l0 -12",
    "list": "M3.5 5.5l1.5 1.5l2.5 -2.5 M3.5 11.5l1.5 1.5l2.5 -2.5 M3.5 17.5l1.5 1.5l2.5 -2.5 M11 6l9 0 M11 12l9 0 M11 18l9 0",
    "signature": "M3 17c3.333 -3.333 5 -6 5 -8c0 -3 -1 -3 -2 -3s-2.032 1.085 -2 3c.034 2.048 1.658 4.877 2.5 6c1.5 2 2.5 2.5 3.5 1l2 -3c.333 2.667 1.333 4 3 4c.53 0 2.639 -2 3 -2c.517 0 1.517 .667 3 2",
    "revoked": "M12.876 12.881a3 3 0 0 0 4.243 4.243m.588 -3.42a3.012 3.012 0 0 0 -1.437 -1.423 M13 17.5v4.5l2 -1.5l2 1.5v-4.5 M10 19h-5a2 2 0 0 1 -2 -2v-10c0 -1.1 .9 -2 2 -2m4 0h10a2 2 0 0 1 2 2v10 M6 9h3m4 0h5 M6 12h3 M6 15h2 M3 3l18 18",
}


def download(icon: str, url: str, title: str, note: str) -> str:
    return (f'<li><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="{ICONS[icon]}"/></svg>'
            f'<div><a href="{html.escape(url)}">{title}</a> <span>{note}</span></div></li>')


HEADER = """<header class="span-3">
  <a class="logo" href="https://bensoyka.com"><picture>
    <source srcset="https://assets.bensoyka.com/logo/personal/horizontal-on-dark.svg" media="(prefers-color-scheme: dark)">
    <img src="https://assets.bensoyka.com/logo/personal/horizontal-on-light.svg" alt="Ben Soyka">
  </picture></a>
</header>
"""


def page(cfg, pgp: list[PgpKey], root: Cert, certs: list[Cert], ssh: str) -> str:
    """The human page. Styling comes from assets.bensoyka.com/brand.css and public/style.css,
    behaviour in public/verify.js; this only fills in the data."""
    e = html.escape
    o = cfg["owner"]
    primary = next(k for k in pgp if k.meta.get("alias"))
    wiki = next((k for k in pgp if k is not primary and k.meta["status"] == "current"), None)

    def fp(s: str) -> str:
        return f'<code class="fp">{e(s)}</code>'

    def row(label: str, value: str) -> str:
        return f"<dt>{label}</dt><dd>{value}</dd>"

    def pill(status: str) -> str:
        return f'<span class="pill {status}">{STATUS_LABEL[status]}</span>'

    def pgp_item(k: PgpKey) -> str:
        st = k.meta["status"]
        rows = [row("Fingerprint", fp(group4(k.fpr))),
                row("Download", f'<a href="/{k.meta["file"]}">{k.fpr[-16:]}.asc</a>')]
        more = [row("Identities", "<br>".join(e(u) for u, _ in k.uids))]
        when = f"Created {k.created}"
        if k.revoked:
            when += f", retired {k.revoked}"
        elif k.subkeys and k.subkeys[0].expires:
            when += f", renewed before {k.subkeys[0].expires}"
        more.append(row("Dates", when))
        if k.subkeys:
            more.append(row("Parts", "<br>".join(
                f"{'/'.join(CAPS[c] for c in s.caps if c in CAPS)}: <code class=\"fp\">{s.fpr}</code>" for s in k.subkeys)))
        if k.certs:
            more.append(row("Vouched for by", "<br>".join(e(l) for l in cert_lines(k, pgp))))
        if k.meta.get("private_key"):
            more.append(row("Private key", e(k.meta["private_key"])))
        return item(k.meta["title"], st, k.meta["use"], rows, more)

    def cert_item(c: Cert, title: str, use: str, status: str, extra: list[str] = ()) -> str:
        if not c.present:
            return item(title, status, use, [row("Status", "Not issued yet")])
        links = [f'<a href="/{c.meta["file"]}">{e(c.meta["file"].split("/")[-1])}</a>']
        if c.meta.get("crl"):
            links.append(f'<a href="/{c.meta["crl"]}">revocation list</a>')
        for k, label in (("attestation", "attestation"), ("attestation_intermediate", "attestation chain")):
            if c.meta.get(k) and (PUBLIC / c.meta[k]).exists():
                links.append(f'<a href="/{c.meta[k]}">{label}</a>')
        rows = [row("SHA-256", fp(c.sha256)), row("Download", " · ".join(links + list(extra)))]
        more = [row("SHA-1", fp(c.sha1)), row("Valid", f"{c.not_before} to {c.not_after}"),
                row("Subject", e(c.subject))]
        if c.issuer != c.subject:
            more.append(row("Issued by", e(c.issuer)))
        if c.meta.get("private_key"):
            more.append(row("Private key", e(c.meta["private_key"])))
        return item(title, status, use, rows, more)

    def item(title: str, status: str, use: str, rows: list[str], more: list[str] = ()) -> str:
        extra = (f'<details class="more"><summary>More details</summary><dl>{"".join(more)}</dl></details>'
                 if more else "")
        return (f'<article class="key"><h3>{e(title)} {pill(status)}</h3>'
                f'<p>{e(" ".join(use.split()))}</p><dl>{"".join(rows)}</dl>{extra}</article>')

    current = [pgp_item(primary)]
    current += [cert_item(c, c.meta["title"], c.meta["use"], "current") for c in certs
                if c.meta["status"] == "current"]
    current.append(item("SSH key", "current", "The authentication part of my main PGP key.",
                        [row("Fingerprint", fp(ssh_fingerprint(ssh))),
                         row("Download", '<a href="/ssh.txt">ssh.txt</a>')],
                        [row("Key", f'<code class="fp">{e(ssh)}</code>')]))
    if wiki:
        current.append(pgp_item(wiki))
    asp = load_asp()
    if asp:
        kx = cfg["keyoxide"]
        current.append(item(kx["title"], "current", kx["use"],
                            [row("Profile", f'<a href="{e(asp["url"])}">keyoxide.org</a>'),
                             row("Identifier", fp(asp["uri"]))],
                            [row("Claims", "<br>".join(e(c) for c in asp["claims"])),
                             row("Private key", e(kx["private_key"]))]))
    ag = load_age(cfg)
    if ag:
        current.append(item(ag["title"], "current", ag["use"],
                            [row(f"Key {i}", fp(k["short"])) for i, k in enumerate(ag["keys"], 1)]
                            + [row("Download", f'<a href="/{ag["file"]}">{e(ag["file"].split("/")[-1])}</a>')],
                            [row(f"Key {i} private key", e(k["private_key"])) for i, k in enumerate(ag["keys"], 1)]))
    old = [pgp_item(k) for k in pgp if k.meta["status"] == "revoked"]
    old += [cert_item(c, c.meta["title"], c.meta["use"], c.meta["status"]) for c in certs
            if c.meta["status"] in ("retired", "compromised")]
    old += [item(i["title"], "retired", i["use"], [],
                 [row("Private key", e(i["private_key"]))] if i.get("private_key") else []) for i in cfg.get("legacy", [])]

    root_sha1 = fp(root.sha1) if root.present else "<em>(listed below once issued)</em>"
    notary_link = ('\n  <p>Checking a document I notarized? See <a href="/notary">notarized documents</a>.</p>'
                   if cfg.get("notary") else "")
    keyoxide_url = asp["url"] if asp else f"https://keyoxide.org/{primary.fpr}"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Keys — Ben Soyka</title>
<meta name="description" content="Check that a signature, key or document really came from {e(o['name'])}.">
<link rel="canonical" href="{e(o['site'])}/">
<link rel="icon" href="https://assets.bensoyka.com/logo/personal/tile-blue.svg" type="image/svg+xml">
<link rel="stylesheet" href="https://assets.bensoyka.com/brand.css">
<link rel="stylesheet" href="/style.css">
<script type="module" src="/verify.js"></script>
</head>
<body>
<div id="alert" class="alert" role="alert" hidden></div>
<main class="grid">
{HEADER}
<section class="card span-2 intro">
  <h1>Keys</h1>
  <p>These are the digital keys I use to sign and protect things. If you've got
  something that says it's from me, like a signed PDF, a signed email or a code
  commit, this page helps you check that it's genuine and hasn't been changed.</p>
</section>

<section class="card cool downloads">
  <h2>Downloads</h2>
  <ul class="links">
    {download('key', '/pgp.asc', 'PGP key', "for email and files")}
    {download('certificate', '/' + root.meta['file'], 'Root certificate', "for PDFs")}
    {download('terminal', '/ssh.txt', 'SSH key', "for servers")}
    {download('list', '/keys.txt', 'keys.txt', "signed list of everything")}
  </ul>
</section>

<section class="card span-3" id="check">
  <h2>Check something</h2>
  <p>Paste a signed message, a signature, a key, a certificate or a fingerprint,
  or drop a file here. It's checked in your browser; nothing is uploaded.</p>
  <form id="checker" class="checker">
    <label class="drop">
      <textarea id="input" rows="6" spellcheck="false" autocomplete="off"
        placeholder="-----BEGIN PGP SIGNED MESSAGE-----&#10;…or a fingerprint like BC48 76BD …, or drop a .asc / .sig / .crt file"></textarea>
    </label>
    <div id="signed-wrap" class="signed" hidden>
      <p><b>That's a signature on its own.</b> Add what was signed, as text or a file:</p>
      <textarea id="signed" rows="4" spellcheck="false" placeholder="Paste the signed text"></textarea>
      <input type="file" id="signed-file">
    </div>
    <div class="actions">
      <button type="submit" class="btn primary">Check</button>
      <input type="file" id="file" accept=".asc,.sig,.gpg,.pgp,.crt,.cer,.pem,.der,.txt,.pub">
    </div>
    <div id="result" class="result" role="status" aria-live="polite" hidden></div>
  </form>
  <p class="fine">This is a convenience. If you need certainty, verify
  <a href="/keys.txt">keys.txt</a> yourself with my PGP key from another source
  (see <a href="#trust">how to trust this page</a>).</p>
</section>

<section class="card task">
  <h2>Signed PDFs</h2>
  <p>Adobe Acrobat may say my signature's identity is unknown. That's expected:
  my certificate comes from my own certificate authority rather than a paid one.
  To trust it once for every document I sign:</p>
  <ol>
    <li>Click my signature, then <b>Signature Properties</b> → <b>Show Signer's Certificate</b>.</li>
    <li>Select the top certificate and check its SHA-1 matches {root_sha1}.</li>
    <li>On the <b>Trust</b> tab, choose <b>Add to Trusted Certificates</b> and tick
    <b>Use this certificate as a trusted root</b>.</li>
  </ol>{notary_link}
</section>

<section class="card task">
  <h2>Email and files</h2>
  <p>Use my <a href="/pgp.asc">PGP key</a> to send me something encrypted or to
  check something I've signed. Most PGP tools can fetch it from my email address:</p>
  <pre>gpg --locate-keys {e(primary.meta['wkd'])}</pre>
  <p>Its fingerprint is {fp(group4(primary.fpr))}</p>
</section>

<section class="card task">
  <h2>Code and servers</h2>
  <p>My Git commits are signed with my PGP key, so GitHub marks them
  <b>Verified</b>. To give me SSH access, add my <a href="/ssh.txt">SSH key</a>:</p>
  <pre>curl -s {e(o['site'])}/ssh.txt &gt;&gt; ~/.ssh/authorized_keys</pre>
</section>

<section class="card span-3" id="keys">
  <h2>All my keys</h2>
  <div class="keys">{''.join(current)}</div>
  <details>
    <summary>Retired and compromised ({len(old)})</summary>
    <p>Kept so old signatures can still be checked. Don't encrypt to these or
    start trusting them.</p>
    <div class="keys">{''.join(old)}</div>
  </details>
</section>

<section class="card span-3 warm" id="trust">
  <h2>How to trust this page</h2>
  <p>Everything here comes from <a href="/keys.txt">keys.txt</a>, which is signed
  with my main PGP key. A website can be tampered with, so for anything important,
  get my key from somewhere else too (<a href="https://keys.openpgp.org/search?q={e(primary.fpr)}">keys.openpgp.org</a>,
  <a href="https://github.com/bsoyka.gpg">GitHub</a>, or me in person) and check:</p>
  <pre>curl -s {e(o['site'])}/keys.txt | gpg --verify</pre>
  <p>The signature should come from {fp(group4(primary.fpr))}.</p>
  <p>My domains and accounts are linked to this key on
  <a href="{e(keyoxide_url)}">Keyoxide</a>, which checks each link independently.</p>
</section>

<section class="card span-3 legal">
  <ul>
    <li>&copy; 2026 Ben Soyka</li>
    <li><a href="https://bensoyka.com">bensoyka.com</a></li>
    <li><a href="https://github.com/bsoyka/keys">Source</a></li>
    <li><a href="mailto:{e(o['email'])}">Email me</a></li>
  </ul>
</section>

</main>
</body>
</html>
"""


def notary_page(cfg, certs: list[Cert]) -> str:
    """keys.bensoyka.com/notary: how to check a document I notarized. Printed on every
    electronic notarial certificate, so it's written for someone who has never
    seen this site: steps first, details after. Same stylesheet as the main page;
    no script, because nothing here needs one."""
    e = html.escape
    o, n = cfg["owner"], cfg["notary"]
    by_file = {c.meta["file"]: c for c in certs}
    ca, cert = by_file[n["ca"]], by_file[n["cert"]]

    def fp(s: str) -> str:
        return f'<code class="fp">{e(s)}</code>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Notarized documents — Ben Soyka</title>
<meta name="description" content="How to check a document notarized by {e(n['name'])}, Minnesota notary public.">
<link rel="canonical" href="{e(o['site'])}/notary">
<link rel="icon" href="https://assets.bensoyka.com/logo/personal/tile-blue.svg" type="image/svg+xml">
<link rel="stylesheet" href="https://assets.bensoyka.com/brand.css">
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main class="grid">
{HEADER}
<section class="card span-2 intro">
  <p class="eyebrow"><a href="/">Keys</a></p>
  <h1>Notarized documents</h1>
  <p>I'm a Minnesota notary public (commission {e(n['commission'])}, expires
  {e(n['expires'])}). When I notarize a document electronically, I sign it with a
  certificate I use for nothing else. This page shows how to check one.</p>
</section>

<section class="card cool downloads">
  <h2>Downloads</h2>
  <ul class="links">
    {download('certificate', '/' + ca.meta['file'], 'Notary certificate authority', "the one to trust")}
    {download('signature', '/' + cert.meta['file'], 'Notary certificate', "what I sign with")}
    {download('revoked', '/' + ca.meta['crl'], 'Revocation list', "certificates I've cancelled")}
  </ul>
</section>

<section class="card task">
  <h2>Check a document</h2>
  <ol>
    <li>Open the PDF in <b>Adobe Acrobat</b> (a browser's preview won't show signatures properly).</li>
    <li>Click my signature on the notarial certificate page.</li>
    <li>It should say the document <b>has not been modified</b> since the signature
    was applied, and name the signer as {e(n['name'])}.</li>
  </ol>
  <p>If Acrobat says the document was changed after I signed, don't rely on it.</p>
</section>

<section class="card task">
  <h2>Make Acrobat recognize me</h2>
  <p>Acrobat may say my identity is unknown. That's expected: my certificate comes
  from my own certificate authority rather than a paid one. To trust it, once:</p>
  <ol>
    <li>Click my signature, then <b>Signature Properties</b> → <b>Show Signer's Certificate</b>.</li>
    <li>Select <b>{e(ca.subject)}</b> and check its SHA-1 matches {fp(ca.sha1)}.</li>
    <li>On the <b>Trust</b> tab, choose <b>Add to Trusted Certificates</b> and tick
    <b>Use this certificate as a trusted root</b>. Leave the other boxes unticked.</li>
  </ol>
  <p>If you already trust my <a href="/">root certificate</a>, you can skip this.</p>
</section>

<section class="card task">
  <h2>Confirm my commission</h2>
  <p>The Minnesota Secretary of State lists every notary. My record should show
  the same name and commission number as my stamp and signature:</p>
  <p><a href="{e(n['lookup'])}">Look me up at notary.sos.mn.gov</a></p>
</section>

<section class="card span-2">
  <h2>Fingerprints</h2>
  <div class="keys"><article class="key"><h3>Notary certificate authority</h3>
  <p>Issues only my notary certificate. Trusting it doesn't extend to anything else I sign.</p>
  <dl><dt>SHA-256</dt><dd>{fp(ca.sha256)}</dd><dt>SHA-1</dt><dd>{fp(ca.sha1)}</dd>
  <dt>Valid</dt><dd>{ca.not_before} to {ca.not_after}</dd></dl></article>
  <article class="key"><h3>Notary certificate</h3>
  <p>Its private key lives in my computer's secure hardware and can't be copied out.</p>
  <dl><dt>SHA-256</dt><dd>{fp(cert.sha256)}</dd><dt>SHA-1</dt><dd>{fp(cert.sha1)}</dd>
  <dt>Valid</dt><dd>{cert.not_before} to {cert.not_after}</dd></dl></article></div>
  <p class="fine">These also appear in <a href="/keys.txt">keys.txt</a>, the list signed with my PGP key.</p>
</section>

<section class="card warm">
  <h2>What my signature means</h2>
  <p>It shows that I performed the notarial act the certificate describes, and
  that the file hasn't changed since. It doesn't vouch for what the document says.</p>
  <p>Something look wrong? <a href="mailto:{e(o['email'])}">Email me</a> before relying on it.</p>
</section>

<section class="card span-3 legal">
  <ul>
    <li>&copy; 2026 Ben Soyka</li>
    <li><a href="/">All my keys</a></li>
    <li><a href="https://bensoyka.com">bensoyka.com</a></li>
    <li><a href="mailto:{e(o['email'])}">Email me</a></li>
  </ul>
</section>

</main>
</body>
</html>
"""


def main() -> None:
    cfg = tomllib.loads((ROOT / "data" / "keys.toml").read_text())
    BUILD.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as gh:
        os.chmod(gh, 0o700)
        for m in cfg["pgp"]:  # all first, so cross-certifications can be checked
            run("gpg", "--batch", "--quiet", "--import", str(PUBLIC / m["file"]),
                env={**os.environ, "GNUPGHOME": gh})
        pgp = [load_pgp(m, gh) for m in cfg["pgp"]]
        primary = next(k for k in pgp if k.meta.get("alias"))
        ssh = ssh_line(primary.meta["ssh_subkey"], gh)
    shutil.copyfile(PUBLIC / primary.meta["file"], PUBLIC / primary.meta["alias"])
    (PUBLIC / "ssh.txt").write_text(ssh + "\n")
    certs = [load_cert(m) for m in cfg["x509"]]
    root = next(c for c in certs if c.meta.get("role") == "root")
    (BUILD / "keys.txt").write_text(manifest(cfg, pgp, root, certs, ssh))
    (PUBLIC / "index.html").write_text(page(cfg, pgp, root, certs, ssh))
    if cfg.get("notary"):   # no extension, so the address is keys.bensoyka.com/notary
        (PUBLIC / "notary").write_text(notary_page(cfg, certs))
    import json

    (PUBLIC / "keys.json").write_text(json.dumps(keys_json(cfg, pgp, root, certs, ssh), indent=1) + "\n")
    print("built: build/keys.txt (unsigned), public/index.html, keys.json, ssh.txt, pgp.asc")


if __name__ == "__main__":
    main()

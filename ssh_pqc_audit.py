#!/usr/bin/env python3
"""SSH Post-Quantum Audit & Hardening Lab (quantum-ssh-audit-lab).

Reads what an SSH server *offers* in its SSH_MSG_KEXINIT (RFC 4253) before any
login happens, classifies post-quantum and legacy algorithms, rates GRC risk,
and writes ssh_pqc_report.json plus a 99-pqc-hardening.conf sshd drop-in.
Pure Python standard library. Only scan hosts you own or public services.
"""
import argparse, json, os, socket, struct, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

CLIENT_BANNER = b"SSH-2.0-OpenSSH_10.3"
DEFAULT_TARGETS = ["github.com", "gitlab.com", "git.savannah.gnu.org"]
# Hybrid post-quantum key exchange methods (classical X25519 + a PQ KEM)
PQC_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
SHA1_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
KEXINIT_FIELDS = ["kex_algorithms", "server_host_key_algorithms",
                  "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
                  "mac_algorithms_client_to_server", "mac_algorithms_server_to_client",
                  "compression_algorithms_client_to_server", "compression_algorithms_server_to_client"]


def build_packet(payload):
    """Wrap a payload in an unencrypted RFC 4253 binary packet (length, pad length, payload, padding)."""
    pad = 8 - ((5 + len(payload)) % 8)
    pad += 8 if pad < 4 else 0  # padding must be at least 4 bytes
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def build_kexinit(kex, hostkey, enc, mac):
    """Build an SSH_MSG_KEXINIT (message type 20) payload."""
    p = bytes([20]) + os.urandom(16)  # message type + 16-byte random cookie
    for names in [kex, hostkey, enc, enc, mac, mac, ["none"], ["none"], [], []]:
        raw = ",".join(names).encode()
        p += struct.pack(">I", len(raw)) + raw
    return p + b"\x00" + struct.pack(">I", 0)  # first_kex_packet_follows, reserved


def parse_kexinit(payload):
    """Parse a KEXINIT payload into a dict of algorithm name-lists."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT payload")
    out, i = {}, 17
    for field in KEXINIT_FIELDS:
        n = struct.unpack(">I", payload[i:i + 4])[0]
        if i + 4 + n > len(payload):
            raise ValueError("truncated KEXINIT name-list")
        out[field] = [a for a in payload[i + 4:i + 4 + n].decode("ascii", "replace").split(",") if a]
        i += 4 + n
    return out


class BufReader:
    """Socket reader that keeps bytes already received (banner and KEXINIT can arrive together)."""
    def __init__(self, sock, buf=b""):
        self.sock, self.buf = sock, buf

    def fill(self):
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed by server")
        self.buf += chunk

    def take(self, n):
        while len(self.buf) < n:
            self.fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def read_banner(r):
    """Read the server identification line, skipping any pre-banner lines (RFC 4253 4.2)."""
    for _ in range(100):
        while b"\n" not in r.buf:
            r.fill()
            if len(r.buf) > 16384:
                raise ValueError("no SSH banner within 16 KiB")
        line, r.buf = r.buf.split(b"\n", 1)
        if line.startswith(b"SSH-"):
            return line.rstrip(b"\r").decode("utf-8", "replace")
    raise ValueError("too many pre-banner lines")


def read_server_kexinit(r):
    """Return the first SSH_MSG_KEXINIT payload, skipping any other packets."""
    for _ in range(10):
        length = struct.unpack(">I", r.take(4))[0]
        if not 2 <= length <= 35000:
            raise ValueError(f"invalid SSH packet length {length}")
        body = r.take(length)
        payload = body[1:length - body[0]]  # strip padding_length byte and padding
        if payload[:1] == b"\x14":  # 20 = SSH_MSG_KEXINIT
            return payload
        if payload[:1] == b"\x01":  # 1 = SSH_MSG_DISCONNECT
            raise ConnectionError("server sent SSH_MSG_DISCONNECT")
    raise ValueError("no KEXINIT received")


def probe(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        r = BufReader(sock)
        banner = read_banner(r)
        client_kex = build_kexinit(sorted(PQC_KEX) + ["curve25519-sha256"], ["ssh-ed25519"],
                                   ["chacha20-poly1305@openssh.com"], ["hmac-sha2-256-etm@openssh.com"])
        sock.sendall(CLIENT_BANNER + b"\r\n" + build_packet(client_kex))
        return banner, parse_kexinit(read_server_kexinit(r))


def classify(algs):
    """Classify parsed KEXINIT algorithms: PQC/HNDL status, weak algorithms, GRC rating."""
    kex = algs["kex_algorithms"]
    pqc = [k for k in kex if k in PQC_KEX]
    weak = ["kex:" + k for k in kex if k in SHA1_KEX or k.endswith("-sha1")]
    for d in ("client_to_server", "server_to_client"):
        weak += ["cipher:" + c for c in algs["encryption_algorithms_" + d]
                 if c.endswith("-cbc") or c.startswith(("3des", "arcfour"))]
        weak += ["mac:" + m for m in algs["mac_algorithms_" + d]
                 if m.startswith(("hmac-md5", "hmac-sha1", "umac-64"))]
    weak = sorted(set(weak))
    rating = "HIGH" if weak else ("MEDIUM" if not pqc else "LOW")
    hostkeys = algs["server_host_key_algorithms"]
    return {"hybrid_pqc_kex_offered": pqc,
            "pqc_status": "PROTECTED (Hybrid PQC KEX)" if pqc else "VULNERABLE (Classical-only KEX)",
            "weak_legacy_algorithms": weak, "host_key_algorithms": hostkeys,
            "legacy_ssh_rsa_host_key_offered": "ssh-rsa" in hostkeys,
            "pq_hybrid_host_key_offered": [h for h in hostkeys if "mldsa" in h or "sphincs" in h],
            "grc_risk_rating": rating}


def local_openssh_check():
    """Check whether this machine's ssh client supports the hybrid PQC key exchanges."""
    info = {"ssh_version": None, "supported_kex": []}
    try:
        v = subprocess.run(["ssh", "-V"], capture_output=True, text=True, timeout=10)
        info["ssh_version"] = (v.stderr or v.stdout).strip()
        info["supported_kex"] = subprocess.run(["ssh", "-Q", "kex"], capture_output=True,
                                               text=True, timeout=10).stdout.split()
    except (OSError, subprocess.SubprocessError) as e:
        info["error"] = f"could not run ssh: {e}"
    info["supports_mlkem768x25519"] = "mlkem768x25519-sha256" in info["supported_kex"]
    info["supports_sntrup761x25519"] = any(k.startswith("sntrup761x25519") for k in info["supported_kex"])
    return info


def parse_target(t):
    if t.startswith("["):  # [IPv6]:port
        host, _, port = t[1:].partition("]")
        return host, int(port.lstrip(":") or 22)
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, 22


def audit(target, timeout):
    result = {"target": target}
    try:
        banner, algs = probe(*parse_target(target), timeout)
        result.update({"reachable": True, "server_banner": banner, "algorithms": algs}, **classify(algs))
    except (OSError, ValueError, struct.error) as e:  # never crash the whole scan
        result.update({"reachable": False, "error": f"{type(e).__name__}: {e}", "grc_risk_rating": "UNKNOWN"})
    return result


HARDENING_CONF = """# 99-pqc-hardening.conf
# Generated by ssh_pqc_audit.py (quantum-ssh-audit-lab) - REVIEW BEFORE USE.
# Install: copy to /etc/ssh/sshd_config.d/99-pqc-hardening.conf, then run
#   sudo sshd -t && sudo systemctl reload ssh
# OpenSSH reads the FIRST value it finds for each keyword, so this file must be
# read before other drop-ins that set KexAlgorithms/Ciphers/MACs.

# Hybrid post-quantum key exchange: ML-KEM-768 + X25519 (NIST FIPS 203), plus
# Streamlined NTRU Prime + X25519 for clients that only know sntrup761.
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com

# Compatibility: if older clients (OpenSSH before 9.0, some appliances) must
# connect, append classical fallbacks, e.g. keep curve25519-sha256:
# KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org

# Strong AEAD ciphers only (drops CBC, 3DES, and separate-MAC CTR modes).
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com

# Strong encrypt-then-MAC SHA-2 MACs (drops hmac-sha1, hmac-md5, umac-64).
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
"""


def print_result(r):
    print(f"\n=== {r['target']} ===")
    if not r["reachable"]:
        print(f"  ERROR: {r['error']}")
        return
    a = r["algorithms"]
    for label, value in [("Server banner", r["server_banner"]),
                         ("KEX offered", ", ".join(a["kex_algorithms"])),
                         ("Host keys", ", ".join(a["server_host_key_algorithms"])),
                         ("Ciphers (s->c)", ", ".join(a["encryption_algorithms_server_to_client"])),
                         ("MACs (s->c)", ", ".join(a["mac_algorithms_server_to_client"])),
                         ("Hybrid PQC KEX", ", ".join(r["hybrid_pqc_kex_offered"]) or "none"),
                         ("PQC / HNDL", r["pqc_status"]),
                         ("Weak/legacy", ", ".join(r["weak_legacy_algorithms"]) or "none")]:
        print(f"  {label:<16}: {value}")
    if r["legacy_ssh_rsa_host_key_offered"]:
        print("  Note            : offers ssh-rsa host key signatures (SHA-1 based, legacy)")
    print(f"  {'GRC risk rating':<16}: {r['grc_risk_rating']}")


def self_test():
    """Offline check: synthetic KEXINIT packets -> parser -> classifier -> GRC rating."""
    enc, mac = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"], ["hmac-sha2-512-etm@openssh.com"]
    cases = [  # name, kex, ciphers, macs, expected pqc, expected status, expected weak, expected rating
        ("PQC-hardened", ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"], enc, mac,
         ["mlkem768x25519-sha256", "sntrup761x25519-sha512"], "PROTECTED (Hybrid PQC KEX)", [], "LOW"),
        ("Classical-only", ["curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"],
         enc, mac, [], "VULNERABLE (Classical-only KEX)", [], "MEDIUM"),
        ("Legacy SHA-1/CBC", ["curve25519-sha256", "diffie-hellman-group14-sha1"],
         ["aes128-ctr", "aes128-cbc", "3des-cbc"], ["hmac-sha2-256", "hmac-sha1", "hmac-md5"], [],
         "VULNERABLE (Classical-only KEX)", ["cipher:3des-cbc", "cipher:aes128-cbc",
         "kex:diffie-hellman-group14-sha1", "mac:hmac-md5", "mac:hmac-sha1"], "HIGH")]
    failures = 0
    for name, kex, ciphers, macs, exp_pqc, exp_status, exp_weak, exp_rating in cases:
        pkt = build_packet(build_kexinit(kex, ["ssh-ed25519", "rsa-sha2-512"], ciphers, macs))
        length = struct.unpack(">I", pkt[:4])[0]
        algs = parse_kexinit(pkt[5:4 + length - pkt[4]])  # unwrap the binary packet
        c = classify(algs)
        checks = {"packet multiple of 8": len(pkt) % 8 == 0, "kex parsed": algs["kex_algorithms"] == kex,
                  "ciphers parsed": algs["encryption_algorithms_server_to_client"] == ciphers,
                  "macs parsed": algs["mac_algorithms_client_to_server"] == macs,
                  "hybrid PQC": c["hybrid_pqc_kex_offered"] == exp_pqc, "PQC status": c["pqc_status"] == exp_status,
                  "weak/legacy": c["weak_legacy_algorithms"] == exp_weak, "GRC rating": c["grc_risk_rating"] == exp_rating}
        ok = all(checks.values())
        failures += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rating={c['grc_risk_rating']} status={c['pqc_status']}")
        for label, passed in checks.items():
            if not passed:
                print(f"       failed check: {label}")
    print(f"Self-test: {len(cases) - failures}/{len(cases)} cases passed")
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser(description="SSH post-quantum key exchange audit (read-only KEXINIT probe).")
    ap.add_argument("targets", nargs="*", help="host or host:port (default: github.com gitlab.com git.savannah.gnu.org)")
    ap.add_argument("--self-test", action="store_true", help="run offline parser/classifier tests and exit")
    ap.add_argument("--timeout", type=float, default=6.0, help="socket timeout in seconds (default 6)")
    ap.add_argument("--out-dir", default=".", help="directory for output files (default: current dir)")
    args = ap.parse_args()
    if args.self_test:
        return self_test()

    local = local_openssh_check()
    print("SSH Post-Quantum Audit & Hardening Lab")
    print(f"Local OpenSSH     : {local['ssh_version']}")
    print(f"  mlkem768x25519-sha256 supported : {local['supports_mlkem768x25519']}")
    print(f"  sntrup761x25519-sha512 supported: {local['supports_sntrup761x25519']}")
    results = [audit(t, args.timeout) for t in (args.targets or DEFAULT_TARGETS)]
    for r in results:
        print_result(r)

    ok = [r for r in results if r["reachable"]]
    summary = {"targets_scanned": len(results), "reachable": len(ok),
               "hybrid_pqc_protected": sum(bool(r["hybrid_pqc_kex_offered"]) for r in ok),
               "classical_only_kex": sum(not r["hybrid_pqc_kex_offered"] for r in ok),
               "weak_legacy_found": sum(bool(r["weak_legacy_algorithms"]) for r in ok)}
    for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        summary["grc_" + level.lower()] = sum(r["grc_risk_rating"] == level for r in results)
    print("\n=== Summary ===")
    for k, v in summary.items():
        print(f"  {k}: {v}")
    print("  Note: host keys (ssh-ed25519, rsa-sha2-*, ecdsa-*) are classical authentication\n"
          "        keys. They are not exposed to harvest-now-decrypt-later, but will need\n"
          "        post-quantum migration later. This audit reads OFFERS, not negotiation.")

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    report = {"generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "tool": "ssh_pqc_audit.py", "local_openssh": local, "results": results, "summary": summary}
    (out / "ssh_pqc_report.json").write_text(json.dumps(report, indent=2) + "\n")
    (out / "99-pqc-hardening.conf").write_text(HARDENING_CONF)
    print(f"\nWrote {out / 'ssh_pqc_report.json'} and {out / '99-pqc-hardening.conf'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

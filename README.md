# quantum-ssh-audit-lab

**SSH Post-Quantum Audit & Hardening Lab** - a beginner-friendly, read-only audit of the key exchange, cipher, and MAC algorithms that SSH servers *offer*, with a focus on post-quantum (hybrid) key exchange and a ready-to-review OpenSSH hardening drop-in.

Built and tested on Kali Linux 2026.2 (Python 3.13.12, OpenSSH 10.3p1, OpenSSL 3.6.3). Uses **only the Python standard library**, so there is nothing to `pip install`.

## What it does

1. **Probes each SSH server the way a real client starts a session.** It connects over TCP, reads the server's identification banner (skipping any pre-banner lines, per RFC 4253 section 4.2), sends its own banner (`SSH-2.0-OpenSSH_10.3`) plus a minimal `SSH_MSG_KEXINIT` packet, and parses the server's `SSH_MSG_KEXINIT`. It **never logs in** and disconnects right after the algorithm lists are read.
2. **Classifies post-quantum key exchange.** Hybrid PQC methods detected:
   - `mlkem768x25519-sha256` - ML-KEM-768 (NIST FIPS 203) + X25519
   - `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com` - Streamlined NTRU Prime + X25519
3. **Flags harvest-now, decrypt-later (HNDL) exposure.**
   - `PROTECTED (Hybrid PQC KEX)` if at least one hybrid PQC KEX is offered
   - `VULNERABLE (Classical-only KEX)` if only classical KEX (`curve25519`, `ecdh-*`, `diffie-hellman-*`) is offered
4. **Flags weak/legacy algorithms:** SHA-1 key exchange (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`), weak ciphers (`*-cbc`, `3des*`, `arcfour*`), and weak MACs (`hmac-md5*`, `hmac-sha1*`, `umac-64*`).
5. **Assigns a GRC risk rating:**
   | Rating | Meaning |
   | --- | --- |
   | `HIGH` | Weak/legacy SHA-1, CBC, 3DES, or MD5 algorithms are advertised |
   | `MEDIUM` | No weak legacy algorithms, but classical-only KEX (HNDL-exposed) |
   | `LOW` | Hybrid PQC KEX offered and no weak/legacy algorithms |
   | `UNKNOWN` | Target unreachable or did not speak SSH |
6. **Checks the local OpenSSH client** with `ssh -V` and `ssh -Q kex` for `mlkem768x25519-sha256` and `sntrup761x25519-sha512` support.
7. **Writes two files:**
   - `ssh_pqc_report.json` - UTC timestamp, local OpenSSH check, per-target banner and algorithm lists, PQC status, weak algorithms, host key notes, GRC rating, and summary counts
   - `99-pqc-hardening.conf` - a commented `sshd_config.d` drop-in that allows only hybrid PQC KEX, AEAD ciphers (`aes256-gcm@openssh.com`, `chacha20-poly1305@openssh.com`), and strong MACs (`hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`), with a commented fallback line that keeps `curve25519-sha256` if older clients still need to connect

## Why this matters

- **Harvest now, decrypt later.** An attacker can record SSH sessions today and try to decrypt them later with a quantum computer. The session keys come from the **key exchange**, so classical KEX (X25519, ECDH, finite-field DH) is the part exposed to Shor's algorithm. Hybrid KEX mixes a classical secret with a post-quantum secret, so the session stays safe unless *both* are broken.
- **OpenSSH timeline.** `sntrup761x25519-sha512@openssh.com` became the default in OpenSSH 9.0 (April 2022). `mlkem768x25519-sha256` was added in OpenSSH 9.9 (September 2024) and became the **default key agreement in OpenSSH 10.0 (April 9, 2025)**. See the [OpenSSH 10.0 release notes](https://www.openssh.com/txt/release-10.0).
- **NIST standard.** ML-KEM was standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), published August 13, 2024.
- **Host keys are different.** Server host keys (`ssh-ed25519`, `rsa-sha2-*`, `ecdsa-*`) are **authentication** keys. They sign the handshake; they do not encrypt archived traffic, so they are not HNDL-exposed today. They will still need post-quantum migration later. Some servers already offer a hybrid post-quantum host key such as `ssh-mldsa44-ed25519`, which the report records under `pq_hybrid_host_key_offered`.
- **SOC / GRC angle.** This is a small crypto inventory for SSH: which servers offer hybrid PQC, which still advertise legacy SHA-1/CBC/MD5 algorithms, and a prioritized rating you can drop into a risk register or a PQC migration plan.

## Usage

```bash
python3 ssh_pqc_audit.py --self-test          # offline parser/classifier tests
python3 ssh_pqc_audit.py                      # default targets
python3 ssh_pqc_audit.py github.com 127.0.0.1:22   # your own targets, optional :port
python3 ssh_pqc_audit.py --timeout 10 host    # longer timeout
python3 ssh_pqc_audit.py --out-dir reports    # write output files elsewhere
```

Self-test builds three synthetic RFC 4253 `SSH_MSG_KEXINIT` packets (PQC-hardened, classical-only, legacy SHA-1/CBC), runs them through the packet unwrapping, parser, and classifier, and checks the exact expected results. Exit code 0 means all passed, 1 means a failure.

## Sample output (default targets, December 19, 2026)

```text
SSH Post-Quantum Audit & Hardening Lab
Local OpenSSH     : OpenSSH_10.3p1 Debian-4, OpenSSL 3.6.3 9 Jun 2026
  mlkem768x25519-sha256 supported : True
  sntrup761x25519-sha512 supported: True

=== github.com ===
  Hybrid PQC KEX  : mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com
  PQC / HNDL      : PROTECTED (Hybrid PQC KEX)
  Weak/legacy     : none
  Note            : offers ssh-rsa host key signatures (SHA-1 based, legacy)
  GRC risk rating : LOW

=== gitlab.com ===
  Server banner   : SSH-2.0-GitLab-SSHD
  Hybrid PQC KEX  : mlkem768x25519-sha256
  PQC / HNDL      : PROTECTED (Hybrid PQC KEX)
  Weak/legacy     : kex:diffie-hellman-group14-sha1, mac:hmac-sha1, mac:hmac-sha1-96
  Note            : offers ssh-rsa host key signatures (SHA-1 based, legacy)
  GRC risk rating : HIGH

=== git.savannah.gnu.org ===
  Server banner   : SSH-2.0-OpenSSH_7.6p1 Trisquel_GNU/Linux_9.0-1
  Hybrid PQC KEX  : none
  PQC / HNDL      : VULNERABLE (Classical-only KEX)
  Weak/legacy     : kex:diffie-hellman-group14-sha1, mac:hmac-sha1, mac:hmac-sha1-etm@openssh.com, mac:umac-64-etm@openssh.com, mac:umac-64@openssh.com
  Note            : offers ssh-rsa host key signatures (SHA-1 based, legacy)
  GRC risk rating : HIGH

=== Summary ===
  targets_scanned: 3
  reachable: 3
  hybrid_pqc_protected: 2
  classical_only_kex: 1
  weak_legacy_found: 2
  grc_high: 2
  grc_medium: 0
  grc_low: 1
  grc_unknown: 0
```

## Testing the hardening file in a lab

Only apply hardening on a machine you control, and keep a second session open in case you lock yourself out.

```bash
sudo sshd -t                                   # check current config syntax
sudo cp 99-pqc-hardening.conf /etc/ssh/sshd_config.d/
sudo sshd -t && sudo systemctl reload ssh
sudo sshd -T | grep -Ei '^(kexalgorithms|ciphers|macs) '
python3 ssh_pqc_audit.py 127.0.0.1:22          # confirm the new offers
```

## Scope and limitations

- The audit reads what a server **offers**, not what a particular client **negotiates**. A modern OpenSSH client prefers hybrid PQC when both sides support it, even if the server also lists legacy algorithms for compatibility.
- Default OpenSSH servers advertise some SHA-1 and umac-64 MACs for compatibility, so they can rate HIGH even when PQC KEX is offered. That is a conservative, offer-based rating.
- `ssh-rsa` host key signatures (SHA-1 based) are noted but do not change the rating.
- It does not test logins, credentials, or vulnerabilities, and it makes one short connection per target.
- Only scan systems you own (such as your home lab) or public services that accept SSH connections, and keep scans small.

## Files

| File | Purpose |
| --- | --- |
| `ssh_pqc_audit.py` | The audit tool |
| `ssh_pqc_report.json` | JSON report from the default scan |
| `99-pqc-hardening.conf` | Generated sshd hardening drop-in |

# Ransomware-attack-and-mitigation-project
Detection and Incident Response pipeline for ransomware behavior. CSCE 5550 (Intro to Cyber Security), UNT, Fall 2025.


# Ransomware Behavior and Defensive Response Study

A writeup of an academic project studying ransomware attack mechanics and building a complete detection and incident response pipeline in an isolated lab environment.

> **About this repository:** This repository contains the project writeup, design notes, and defensive code excerpts only. The offensive components (encryptor, infection vector, decryptor) are intentionally not published. See [Scope and Safety](#scope-and-safety) below.

**Course:** CSCE 5550 — Introduction to Cyber Security
**Institution:** University of North Texas
**Semester:** Fall 2025

---

## Project Goals

The project was assigned to deepen understanding of how ransomware actually works — at the file system, process, and cryptographic levels — so that defensive tooling could be designed against realistic attacker behavior rather than abstract textbook descriptions.

The deliverable was a full lifecycle study with three connected parts:

1. **Attack model** — a sandboxed implementation of a file-encrypting attack to reproduce the artifacts and behaviors that real ransomware leaves behind.
2. **Detection** — a behavioral detection engine that identifies ransomware activity from those artifacts without prior knowledge of the specific malware.
3. **Response** — an automated mitigation pipeline that reacts to a confirmed detection the way a SOC analyst would: contain, preserve evidence, restore service.

The defensive components are the focus of this writeup.

---

## Architecture

```
                  ┌──────────────────────┐
                  │   File System Events │
                  │   (monitored dir)    │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │   SQLite Event Log   │
                  │   (monitor.db)       │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │  Detection Engine    │
                  │                      │
                  │  • Rapid mod bursts  │
                  │  • Extension pattern │
                  │  • Ransom note scan  │
                  └──────────┬───────────┘
                             │ (detection confirmed)
                             ▼
                  ┌──────────────────────┐
                  │  Response Pipeline   │
                  │                      │
                  │  1. Emergency backup │
                  │  2. Kill processes   │
                  │  3. Quarantine       │
                  │  4. Alert            │
                  │  5. Restore          │
                  └──────────────────────┘
```

Each stage maps to behavior a real SOC tool would perform — file integrity monitoring (FIM), behavioral analytics, host-based incident response.

---

## Detection Engine

The detector watches a directory and looks for three independent indicator classes. A real attack typically trips multiple indicators within seconds of each other, which is the basis for the alerting threshold.

### Indicator 1 — Rapid file modification bursts

Ransomware encrypts user files quickly. Legitimate user activity rarely modifies more than a handful of files per minute. The detector flags activity exceeding a configurable threshold (default: 5 modifications within 60 seconds).

This is a behavioral indicator — it works regardless of the specific ransomware family, because *all* file-encrypting malware has to write a lot of files in a short window.

### Indicator 2 — Suspicious file extensions

Once encrypted, ransomware typically renames files with a distinctive extension (`.encrypted`, `.locked`, `.crypt`, family-specific names like `.wcry`, etc.). The detector scans recent events for unusual extensions appearing in bulk.

The threshold (default: 3 files within a 5-minute window) is set low because legitimate processes essentially never produce many `.encrypted` files at once.

### Indicator 3 — Ransom note artifacts

Ransomware drops a note file in the affected directory — `README.txt`, `RANSOM_NOTE.txt`, or family-specific names. The detector walks the directory tree looking for these filenames.

This is the highest-confidence indicator because legitimate software does not create files with these names.

### Detection logic

Each indicator returns a structured result with severity (`HIGH` or `CRITICAL`). When the continuous-monitoring mode is running, any confirmed detection triggers the response pipeline immediately rather than waiting for additional confirmations — for ransomware, a few seconds of delay can mean hundreds more files encrypted.

```python
# Simplified detection orchestrator
def run_detection(self, watch_dir):
    detections = []
    for method in [
        self.detect_rapid_modifications(),
        self.detect_encryption_pattern(),
        self.detect_ransom_note(watch_dir),
    ]:
        if method['detected']:
            detections.append(method)
    return detections
```

---

## Response Pipeline

Once a detection is confirmed, the mitigation system runs a five-step response. The ordering matters and follows incident response best practice.

### Step 1 — Emergency backup *before doing anything else*

The very first action is a snapshot of the affected directory. This is counterintuitive — you might think the first move is to stop the attack — but it isn't. If the ransomware is mid-encryption, you want to capture state before further damage, and you also want forensic evidence preserved before processes are killed.

### Step 2 — Terminate malicious processes

Using `pgrep` to identify processes matching the known attack signature, then `kill -9` to stop them. In a real environment this step would involve more careful process identification (parent/child trees, command-line argument matching) rather than a fixed signature, but the principle is the same.

### Step 3 — Quarantine artifacts

Move the ransom note, encrypted files, and any other attack artifacts to a quarantine directory with timestamped names. This serves two purposes: (a) it prevents the artifacts from causing further confusion in the affected directory, and (b) it preserves them for analysis.

### Step 4 — Generate alert

Write a structured alert containing the time, location, indicators that fired, mitigation actions taken, and recovery options. In a production system this would push to SIEM, PagerDuty, email, or all three.

### Step 5 — Restore from clean backup

If a known-good backup exists, restore the affected directory from it. The system specifically uses the backup taken in Step 1 — meaning even in the worst case (no prior backup existed), some recovery is possible.

---

## What I Learned

A few things stood out from doing this end-to-end rather than just reading about it.

**Behavioral detection beats signature detection for novel families.** I didn't need to know what specific ransomware was running to detect it — the *pattern of behavior* was enough. Real EDR/XDR products lean heavily on this for the same reason.

**Response sequencing is non-obvious.** My instinct was "stop the attack first." But backing up first preserves forensic evidence and captures state, and the few extra seconds of encryption rarely change the recovery outcome much when good backups exist. The correct ordering came from reading actual IR playbooks, not from intuition.

**Cryptography is the smallest part of ransomware.** The encryption itself is a few lines using a standard library. The reason ransomware is hard to defend against is everything *around* the encryption — delivery, persistence, key management, ransom infrastructure. Understanding that reframed how I think about defensive priorities.

**Logging is the foundation.** Almost every defensive capability in this project ultimately depends on having a clean event log to query. Without the SQLite event store, none of the behavioral detection would work. This is true of real security tooling too — telemetry collection is the unsexy thing that everything else stands on.

---

## Mapping to MITRE ATT&CK

For reference, the attack model touches the following ATT&CK techniques:

| Technique | ID | Where |
|---|---|---|
| Data Encrypted for Impact | T1486 | Core encryption behavior |
| File and Directory Discovery | T1083 | Walking the target directory |
| Inhibit System Recovery | (partial) T1490 | Discussed but not implemented |

The defensive side maps to detection of these techniques via file integrity monitoring and behavioral analytics.

---

## Tools and Libraries

- **Python 3** — primary language for all components
- **SQLite** — event store for the detection engine
- **cryptography (Fernet)** — symmetric encryption primitive for the attack model (AES-128-CBC + HMAC-SHA256)
- **Standard library** — `os.walk`, `subprocess`, `shutil`, `datetime` for file ops, process control, and backup/restore
- **Kali Linux / Ubuntu VMs** — isolated lab environment

---

## Scope and Safety

This is a public writeup of academic coursework. **The offensive components of the project (the file encryptor, the infection-vector shell script, and the decryption tool) are deliberately not included in this repository.** They were developed and tested only in isolated virtual machines with no network access and are retained privately for academic purposes.

The defensive code excerpts shown here are illustrative and have been simplified from the full implementation.

If you are studying ransomware defense, the best learning resources are:
- The MITRE ATT&CK framework
- CISA's StopRansomware guide
- The annual Verizon DBIR

If you found this repo while looking for working ransomware — you won't find it here, and I'd encourage you to study defense instead.

---

## About Me

I'm a graduate student in Cyber Security at the University of North Texas.

- LinkedIn: [Simon Richards](https://www.linkedin.com/in/simon-richards-0a65b216a/)
- Email: symon.510@gmail.com
